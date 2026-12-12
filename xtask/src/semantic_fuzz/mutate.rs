//! Deliberate semantic faults in a decompiled translation unit.
//!
//! These measure the harness, not the decompiler: a reconstruction that ran
//! Equivalent is changed in one place, recompiled and run again, and the
//! harness must report the change. A harness that only ever says Equivalent
//! would pass every correct example and catch nothing; the share of these
//! faults it reports is its detection rate.
//!
//! Every operator edits code inside the definition of a generated function
//! (`func_N`), never a declaration, a comment or a string. A mutant that
//! does not compile is excluded from the rate, and one that still runs
//! Equivalent counts as missed (it may be an equivalent mutant, e.g. an edit
//! in dead code; the report says so rather than dropping it).

use super::csource::{code_chars, generated_definitions};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Operator {
    /// A binary `+` becomes `-`.
    Arithmetic,
    /// A cast to an unsigned type becomes the signed type of the same width
    /// (and back).
    Signedness,
    /// A cast becomes a cast to `unsigned char`.
    Truncation,
    /// `>>` becomes `<<` and `<<` becomes `>>`.
    Shift,
    /// `if (c)` becomes `if (!(c))`.
    Branch,
    /// A store statement (`g = ...;`, `*p = ...;`) is deleted.
    DropStore,
    /// `return e;` becomes `return (e) ^ 1;`.
    ReturnValue,
    /// `<` becomes `<=`, `>` becomes `>=`, `==` becomes `!=`.
    Comparison,
}

pub const OPERATORS: [Operator; 8] = [
    Operator::Arithmetic,
    Operator::Signedness,
    Operator::Truncation,
    Operator::Shift,
    Operator::Branch,
    Operator::DropStore,
    Operator::ReturnValue,
    Operator::Comparison,
];

impl Operator {
    pub fn name(self) -> &'static str {
        match self {
            Operator::Arithmetic => "arithmetic",
            Operator::Signedness => "signedness",
            Operator::Truncation => "truncation",
            Operator::Shift => "shift",
            Operator::Branch => "branch",
            Operator::DropStore => "drop_store",
            Operator::ReturnValue => "return_value",
            Operator::Comparison => "comparison",
        }
    }

    #[cfg(test)]
    pub fn parse(name: &str) -> Option<Operator> {
        OPERATORS.into_iter().find(|op| op.name() == name)
    }
}

/// One place an operator can apply: replace `start..end` with `replacement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Site {
    pub start: usize,
    pub end: usize,
    pub replacement: String,
}

impl Site {
    pub fn apply(&self, source: &str) -> String {
        format!(
            "{}{}{}",
            &source[..self.start],
            self.replacement,
            &source[self.end..]
        )
    }

    /// 1-based line of the edit, for the report.
    pub fn line(&self, source: &str) -> usize {
        source[..self.start].matches('\n').count() + 1
    }
}

/// Byte ranges of generated function bodies (from the `{` line to the `}`).
fn body_ranges(source: &str) -> Vec<(usize, usize)> {
    let Ok(definitions) = generated_definitions(source) else {
        return Vec::new();
    };
    let mut line_starts = vec![0usize];
    line_starts.extend(source.match_indices('\n').map(|(i, _)| i + 1));
    definitions
        .iter()
        .filter_map(|definition| {
            let start = *line_starts.get(definition.first_line + 1)?;
            let end = line_starts
                .get(definition.last_line + 1)
                .copied()
                .unwrap_or(source.len());
            Some((start, end))
        })
        .collect()
}

const UNSIGNED_SIGNED: [(&str, &str); 7] = [
    ("unsigned long long", "long long"),
    ("unsigned char", "char"),
    ("uchar", "char"),
    ("ushort", "short"),
    ("uint", "int"),
    ("ulong", "long"),
    ("unsigned int", "int"),
];

/// Every site `operator` can apply to, in source order.
pub fn sites(source: &str, operator: Operator) -> Vec<Site> {
    let bodies = body_ranges(source);
    let in_body = |offset: usize| bodies.iter().any(|&(s, e)| (s..e).contains(&offset));
    let code: Vec<(usize, char)> = code_chars(source)
        .into_iter()
        .filter(|&(offset, _)| in_body(offset))
        .collect();
    let bytes = source.as_bytes();
    let at = |offset: usize| bytes.get(offset).copied().map(char::from).unwrap_or(' ');
    let previous_significant = |index: usize| {
        code[..index]
            .iter()
            .rev()
            .map(|&(_, c)| c)
            .find(|c| !c.is_whitespace())
    };
    let mut found = Vec::new();
    match operator {
        Operator::Arithmetic => {
            // Binary `+ - ^ | &` (not `++`, `--`, `->`, `||`, `&&`,
            // compound assignment, unary minus or address-of): an operand
            // must come before.
            for (index, &(offset, c)) in code.iter().enumerate() {
                let replacement = match c {
                    '+' => "-",
                    '-' => "+",
                    '^' => "|",
                    '|' => "^",
                    '&' => "|",
                    _ => continue,
                };
                let next = at(offset + 1);
                let prev = at(offset.wrapping_sub(1));
                if next == c || prev == c || next == '=' || next == '>' {
                    continue;
                }
                let operand_before = previous_significant(index)
                    .is_some_and(|p| p.is_ascii_alphanumeric() || p == '_' || p == ')' || p == ']');
                if operand_before {
                    found.push(Site {
                        start: offset,
                        end: offset + 1,
                        replacement: replacement.into(),
                    });
                }
            }
        }
        Operator::Shift => {
            for &(offset, c) in &code {
                let pair = (c, at(offset + 1), at(offset + 2));
                let (first, second, third) = pair;
                if (first == '<' || first == '>')
                    && second == first
                    && third != '='
                    && at(offset.wrapping_sub(1)) != first
                {
                    let flipped = if first == '<' { ">>" } else { "<<" };
                    found.push(Site {
                        start: offset,
                        end: offset + 2,
                        replacement: flipped.into(),
                    });
                }
            }
        }
        Operator::Comparison => {
            for &(offset, c) in &code {
                let next = at(offset + 1);
                let prev = at(offset.wrapping_sub(1));
                let site = match c {
                    '<' | '>' if next != c && prev != c && next != '=' && prev != '-' => {
                        Some((1, format!("{c}=")))
                    }
                    '<' | '>' if next == '=' && prev != c => Some((2, c.to_string())),
                    '!' if next == '=' => Some((2, "==".to_string())),
                    '=' if next == '=' && !matches!(prev, '=' | '!' | '<' | '>') => {
                        Some((2, "!=".to_string()))
                    }
                    _ => None,
                };
                if let Some((len, replacement)) = site {
                    found.push(Site {
                        start: offset,
                        end: offset + len,
                        replacement,
                    });
                }
            }
        }
        Operator::Signedness | Operator::Truncation => {
            for &(offset, c) in &code {
                if c != '(' {
                    continue;
                }
                let Some(close) = source[offset..].find(')') else {
                    continue;
                };
                let inner = source[offset + 1..offset + close].trim();
                let pointer_or_empty = inner.is_empty() || inner.contains('*');
                if pointer_or_empty || !is_integer_type(inner) {
                    continue;
                }
                // A cast is followed by an operand, not by an operator.
                let after = source[offset + close + 1..]
                    .trim_start()
                    .chars()
                    .next()
                    .unwrap_or(';');
                if !(after.is_ascii_alphanumeric()
                    || after == '_'
                    || after == '('
                    || after == '-'
                    || after == '~'
                    || after == '*')
                {
                    continue;
                }
                let replacement = match operator {
                    Operator::Truncation => {
                        (inner != "uchar" && inner != "unsigned char" && inner != "char")
                            .then(|| "(uchar)".to_string())
                    }
                    _ => UNSIGNED_SIGNED.iter().find_map(|&(unsigned, signed)| {
                        if inner == unsigned {
                            Some(format!("({signed})"))
                        } else if inner == signed {
                            Some(format!("({unsigned})"))
                        } else {
                            None
                        }
                    }),
                };
                if let Some(replacement) = replacement {
                    found.push(Site {
                        start: offset,
                        end: offset + close + 1,
                        replacement,
                    });
                }
            }
        }
        Operator::Branch => {
            for (index, &(offset, c)) in code.iter().enumerate() {
                if c != 'i' || at(offset + 1) != 'f' {
                    continue;
                }
                let word_start = index == 0 || {
                    let p = code[index - 1].1;
                    !(p.is_ascii_alphanumeric() || p == '_')
                };
                let rest = &source[offset + 2..];
                let open = rest.len() - rest.trim_start().len();
                if !word_start || !rest.trim_start().starts_with('(') {
                    continue;
                }
                let open_at = offset + 2 + open;
                if let Some(close_at) = matching_paren(source, open_at) {
                    let condition = &source[open_at + 1..close_at];
                    found.push(Site {
                        start: open_at,
                        end: close_at + 1,
                        replacement: format!("(!({condition}))"),
                    });
                }
            }
        }
        Operator::DropStore | Operator::ReturnValue => {
            let mut line_start = 0;
            for line in source.split_inclusive('\n') {
                let offset = line_start;
                line_start += line.len();
                if !in_body(offset) {
                    continue;
                }
                let trimmed = line.trim();
                let indent = line.len() - line.trim_start().len();
                let statement_start = offset + indent;
                let statement_end = statement_start + trimmed.len();
                if operator == Operator::ReturnValue {
                    if let Some(value) = trimmed
                        .strip_prefix("return ")
                        .and_then(|v| v.strip_suffix(';'))
                    {
                        found.push(Site {
                            start: statement_start,
                            end: statement_end,
                            replacement: format!("return ({value}) ^ 1;"),
                        });
                    }
                } else if is_store(trimmed) {
                    found.push(Site {
                        start: statement_start,
                        end: statement_end,
                        replacement: ";".to_string(),
                    });
                }
            }
        }
    }
    found
}

/// A whole-line assignment to a global (`g_N = ...;`) or through a pointer
/// (`*... = ...;`): a store to memory outside the frame.
fn is_store(statement: &str) -> bool {
    if !statement.ends_with(';') {
        return false;
    }
    let Some((target, _)) = statement.split_once(" = ") else {
        return false;
    };
    let target = target.trim();
    let global = target.starts_with("g_")
        && target[2..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '[' || c == ']' || c == '.');
    global || target.starts_with('*')
}

fn is_integer_type(text: &str) -> bool {
    const TYPES: [&str; 22] = [
        "char",
        "uchar",
        "unsigned char",
        "signed char",
        "short",
        "ushort",
        "unsigned short",
        "int",
        "uint",
        "unsigned int",
        "long",
        "ulong",
        "unsigned long",
        "long long",
        "unsigned long long",
        "int8_t",
        "uint8_t",
        "int16_t",
        "uint16_t",
        "int32_t",
        "uint32_t",
        "undefined4",
    ];
    TYPES.contains(&text)
        || matches!(
            text,
            "int64_t" | "uint64_t" | "undefined8" | "undefined2" | "undefined1" | "byte"
        )
}

fn matching_paren(source: &str, open_at: usize) -> Option<usize> {
    let mut depth = 0i64;
    for (relative, c) in code_chars(&source[open_at..]) {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open_at + relative);
                }
            }
            _ => {}
        }
    }
    None
}

/// Up to `count` sites spread evenly over the list (deterministic).
pub fn pick(sites: &[Site], count: usize) -> Vec<Site> {
    if sites.len() <= count {
        return sites.to_vec();
    }
    (0..count)
        .map(|i| sites[i * sites.len() / count].clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DECOMPILED: &str = "\
typedef unsigned int uint;
uint g_2;
uint g_3[4];
int helper(int a, int b);
// a comment with + and if (x) in it
int func_1(int param_1)
{
    uint uVar1;
    int iVar2;

    uVar1 = (uint)param_1 + 7;
    iVar2 = param_1 << 3;
    if (uVar1 < 5) {
        g_2 = uVar1 >> 1;
    }
    uVar1++;
    *(int *)(&g_3) = iVar2 == 4;
    return (int)uVar1;
}
";

    fn apply_all(operator: Operator) -> Vec<String> {
        sites(DECOMPILED, operator)
            .iter()
            .map(|site| {
                let line = site.line(DECOMPILED);
                site.apply(DECOMPILED)
                    .lines()
                    .nth(line - 1)
                    .unwrap()
                    .trim()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn arithmetic_flips_binary_operators_only() {
        let source = "int func_2(int a, int b)\n{\n    g_1 = a - b ^ (a & b) | -1;\n    \
                      if (a && b || a->c) {\n        a += 1;\n    }\n    return a;\n}\n";
        let edited: Vec<String> = sites(source, Operator::Arithmetic)
            .iter()
            .map(|site| {
                site.apply(source)
                    .lines()
                    .nth(2)
                    .unwrap()
                    .trim()
                    .to_string()
            })
            .collect();
        assert_eq!(
            edited,
            [
                "g_1 = a + b ^ (a & b) | -1;",
                "g_1 = a - b | (a & b) | -1;",
                "g_1 = a - b ^ (a | b) | -1;",
                "g_1 = a - b ^ (a & b) ^ -1;",
            ]
        );
    }

    #[test]
    fn arithmetic_flips_binary_plus_in_the_sample() {
        assert_eq!(
            apply_all(Operator::Arithmetic),
            ["uVar1 = (uint)param_1 - 7;"]
        );
    }

    #[test]
    fn shifts_flip_direction() {
        assert_eq!(
            apply_all(Operator::Shift),
            ["iVar2 = param_1 >> 3;", "g_2 = uVar1 << 1;"]
        );
    }

    #[test]
    fn comparisons_change_and_shifts_and_arrows_are_left_alone() {
        assert_eq!(
            apply_all(Operator::Comparison),
            ["if (uVar1 <= 5) {", "*(int *)(&g_3) = iVar2 != 4;"]
        );
    }

    #[test]
    fn signedness_flips_casts_but_not_declarations_or_pointer_casts() {
        assert_eq!(
            apply_all(Operator::Signedness),
            ["uVar1 = (int)param_1 + 7;", "return (uint)uVar1;"]
        );
    }

    #[test]
    fn truncation_narrows_integer_casts() {
        assert_eq!(
            apply_all(Operator::Truncation),
            ["uVar1 = (uchar)param_1 + 7;", "return (uchar)uVar1;"]
        );
    }

    #[test]
    fn branches_are_negated() {
        assert_eq!(apply_all(Operator::Branch), ["if (!(uVar1 < 5)) {"]);
    }

    #[test]
    fn stores_to_globals_and_through_pointers_are_dropped() {
        assert_eq!(apply_all(Operator::DropStore), [";", ";"]);
        let sites = sites(DECOMPILED, Operator::DropStore);
        assert_eq!(sites[0].line(DECOMPILED), 14);
        assert_eq!(sites[1].line(DECOMPILED), 17);
    }

    #[test]
    fn return_values_change() {
        assert_eq!(
            apply_all(Operator::ReturnValue),
            ["return ((int)uVar1) ^ 1;"]
        );
    }

    #[test]
    fn nothing_outside_a_generated_function_body_is_mutated() {
        for operator in OPERATORS {
            for site in sites(DECOMPILED, operator) {
                assert!(
                    site.line(DECOMPILED) >= 8,
                    "{operator:?} at line {}",
                    site.line(DECOMPILED)
                );
            }
        }
    }

    #[test]
    fn picking_spreads_over_the_sites() {
        let all: Vec<Site> = (0..10)
            .map(|i| Site {
                start: i,
                end: i,
                replacement: String::new(),
            })
            .collect();
        let picked: Vec<usize> = pick(&all, 3).iter().map(|s| s.start).collect();
        assert_eq!(picked, [0, 3, 6]);
        assert_eq!(pick(&all[..2], 3).len(), 2);
    }

    #[test]
    fn operator_names_round_trip() {
        for operator in OPERATORS {
            assert_eq!(Operator::parse(operator.name()), Some(operator));
        }
    }
}
