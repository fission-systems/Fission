//! Function definitions in a Csmith program and in Fission's project output.
//!
//! Both print a definition the same way, at the left margin:
//!
//! ```c
//! static uint8_t  func_1(void)      // Csmith
//! { /* block id: 0 */
//!     ...
//! }
//!
//! int func_1(void)                  // fission_cli decomp --project
//! {
//!     ...
//! }
//! ```
//!
//! A definition is a header line that names the function and ends with `)`,
//! a next line that opens with `{`, and the first `}` at the left margin after
//! it. The braces between must balance (outside comments, strings and
//! character literals); a source that breaks the layout is reported, never
//! guessed at.

use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Definition {
    pub name: String,
    /// Index of the header line.
    pub first_line: usize,
    /// Index of the closing `}` line.
    pub last_line: usize,
}

/// `func_<digits>`, Csmith's name for a generated function.
pub fn is_generated_function(name: &str) -> bool {
    name.strip_prefix("func_")
        .is_some_and(|digits| !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()))
}

/// Every definition of a generated function (`func_N`) in `source`.
pub fn generated_definitions(source: &str) -> Result<Vec<Definition>, String> {
    let lines: Vec<&str> = source.lines().collect();
    let mut found = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        let Some(name) = header_name(line) else {
            index += 1;
            continue;
        };
        let opens = lines
            .get(index + 1)
            .is_some_and(|next| next.starts_with('{'));
        if !opens {
            index += 1;
            continue;
        }
        let Some(close) = (index + 2..lines.len()).find(|&i| lines[i].trim_end() == "}") else {
            return Err(format!(
                "definition of {name} at line {} never closes",
                index + 1
            ));
        };
        let body = lines[index + 1..=close].join("\n");
        if brace_depth(&body) != Some(0) {
            return Err(format!(
                "braces of {name} (lines {}..{}) do not balance at its closing line",
                index + 1,
                close + 1
            ));
        }
        found.push(Definition {
            name,
            first_line: index,
            last_line: close,
        });
        index = close + 1;
    }
    let mut seen = BTreeSet::new();
    for definition in &found {
        if !seen.insert(&definition.name) {
            return Err(format!("{} is defined twice", definition.name));
        }
    }
    Ok(found)
}

/// The generated function a definition header line names, if the line is one:
/// at the left margin, not a declaration, ending in `)`.
fn header_name(line: &str) -> Option<String> {
    if line.starts_with(char::is_whitespace) || line.starts_with('#') || line.starts_with("//") {
        return None;
    }
    let trimmed = line.trim_end();
    if !trimmed.ends_with(')') || trimmed.starts_with("extern ") {
        return None;
    }
    let open = trimmed.find('(')?;
    let before = trimmed[..open].trim_end();
    let name_start = before
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    let name = &before[name_start..];
    is_generated_function(name).then(|| name.to_string())
}

/// Net `{` minus `}` outside comments, strings and character literals, or
/// `None` when it goes negative.
pub fn brace_depth(text: &str) -> Option<i64> {
    let mut depth = 0i64;
    for (_, c) in code_chars(text) {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            _ => {}
        }
    }
    Some(depth)
}

/// The characters of `text` that are code: comments, string literals and
/// character literals are skipped. Yields byte offsets.
pub fn code_chars(text: &str) -> Vec<(usize, char)> {
    #[derive(PartialEq)]
    enum State {
        Code,
        LineComment,
        BlockComment,
        Str,
        Char,
    }
    let mut out = Vec::new();
    let mut state = State::Code;
    let mut chars = text.char_indices().peekable();
    while let Some((offset, c)) = chars.next() {
        match state {
            State::Code => match c {
                '/' if chars.peek().map(|&(_, n)| n) == Some('/') => {
                    chars.next();
                    state = State::LineComment;
                }
                '/' if chars.peek().map(|&(_, n)| n) == Some('*') => {
                    chars.next();
                    state = State::BlockComment;
                }
                '"' => state = State::Str,
                '\'' => state = State::Char,
                c => out.push((offset, c)),
            },
            State::LineComment => {
                if c == '\n' {
                    state = State::Code;
                    out.push((offset, c));
                }
            }
            State::BlockComment => {
                if c == '*' && chars.peek().map(|&(_, n)| n) == Some('/') {
                    chars.next();
                    state = State::Code;
                }
            }
            State::Str | State::Char => {
                let close = if state == State::Str { '"' } else { '\'' };
                if c == '\\' {
                    chars.next();
                } else if c == close {
                    state = State::Code;
                }
            }
        }
    }
    out
}

/// `source` without the definitions of `names` (their forward declarations
/// stay). Every name must be defined.
pub fn without_definitions(source: &str, names: &BTreeSet<String>) -> Result<String, String> {
    let definitions = generated_definitions(source)?;
    let removed: Vec<&Definition> = definitions
        .iter()
        .filter(|definition| names.contains(&definition.name))
        .collect();
    for name in names {
        if !removed.iter().any(|definition| &definition.name == name) {
            return Err(format!("{name} is not defined in the source"));
        }
    }
    Ok(drop_lines(source, &removed))
}

/// `source` keeping, of the generated functions, only the definitions of
/// `names` (everything else of the file stays).
pub fn only_definitions(source: &str, names: &BTreeSet<String>) -> Result<String, String> {
    let definitions = generated_definitions(source)?;
    let removed: Vec<&Definition> = definitions
        .iter()
        .filter(|definition| !names.contains(&definition.name))
        .collect();
    Ok(drop_lines(source, &removed))
}

/// Drops each removed definition but keeps its header as a prototype: a
/// minimized program may have lost the forward declaration Csmith wrote, and
/// clang rejects a call to an undeclared function.
fn drop_lines(source: &str, removed: &[&Definition]) -> String {
    let mut out = String::with_capacity(source.len());
    for (index, line) in source.lines().enumerate() {
        let header = removed
            .iter()
            .any(|definition| definition.first_line == index);
        let inside = removed
            .iter()
            .any(|definition| (definition.first_line..=definition.last_line).contains(&index));
        if header {
            out.push_str(line.trim_end());
            out.push_str(";\n");
        } else if !inside {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSMITH: &str = "\
#include \"csmith.h\"
static int32_t g_2 = 1L;
static uint8_t  func_1(void);
static int16_t  func_7(uint16_t  p_8);
/* ------------------------------------------ */
/*
 * reads : g_2
 */
static uint8_t  func_1(void)
{ /* block id: 0 */
    const char *s = \"}{\";
    if (g_2) { /* block id: 1 */
        g_2 = func_7(g_2);
    }
    return '}';
}


/* ------------------------------------------ */
static int16_t  func_7(uint16_t  p_8)
{ /* block id: 2 */
    return p_8;
}

int main (void)
{
    func_1();
    return 0;
}
";

    fn names(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn csmith_definitions_are_found_with_their_extent() {
        let definitions = generated_definitions(CSMITH).unwrap();
        let found: Vec<(&str, usize, usize)> = definitions
            .iter()
            .map(|d| (d.name.as_str(), d.first_line, d.last_line))
            .collect();
        assert_eq!(found, [("func_1", 8, 15), ("func_7", 19, 22)]);
    }

    #[test]
    fn removing_a_definition_keeps_its_declaration_and_main() {
        let rest = without_definitions(CSMITH, &names(&["func_1"])).unwrap();
        assert!(rest.contains("static uint8_t  func_1(void);"));
        assert!(!rest.contains("block id: 0"));
        assert!(rest.contains("block id: 2"));
        assert!(rest.contains("int main (void)"));
        assert_eq!(generated_definitions(&rest).unwrap().len(), 1);
    }

    #[test]
    fn a_removed_definition_leaves_a_prototype() {
        let reduced = "#include \"csmith.h\"\nuint16_t  func_1()\n{ \n    return 1;\n}\nint main ()\n{\n    func_1();\n}\n";
        let rest = without_definitions(reduced, &names(&["func_1"])).unwrap();
        assert!(rest.contains("uint16_t  func_1();\nint main"), "{rest}");
        assert!(!rest.contains("return 1"));
        assert!(generated_definitions(&rest).unwrap().is_empty());
    }

    #[test]
    fn keeping_only_some_definitions_removes_the_others() {
        let only = only_definitions(CSMITH, &names(&["func_7"])).unwrap();
        assert!(!only.contains("block id: 0"));
        assert!(only.contains("block id: 2"));
    }

    #[test]
    fn a_missing_name_is_an_error_not_a_silent_no_op() {
        let error = without_definitions(CSMITH, &names(&["func_99"])).unwrap_err();
        assert!(error.contains("func_99"), "{error}");
    }

    #[test]
    fn fission_project_definitions_use_the_same_layout() {
        let fission = "typedef unsigned int uint;\nuint g_2;\n\
                       extern unsigned long long func_7(unsigned long long); /* inferred from calls */\n\
                       int func_1(void);\n\nint func_1(void)\n{\n    uint x;\n\n    x = g_2;\n    return x;\n}\n";
        let definitions = generated_definitions(fission).unwrap();
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0].name, "func_1");
        assert_eq!(
            (definitions[0].first_line, definitions[0].last_line),
            (5, 11)
        );
    }

    #[test]
    fn unbalanced_braces_are_reported() {
        let broken = "int func_1(void)\n{\n    if (x) {\n}\n";
        assert!(generated_definitions(broken).is_err());
        let early = "int func_1(void)\n{\n    {\n}\n  }\n}\n";
        assert!(generated_definitions(early).is_err());
    }

    #[test]
    fn comments_strings_and_chars_are_not_code() {
        let code: String = code_chars("a /* { */ b \"}\" '{' // }\nc")
            .into_iter()
            .map(|(_, c)| c)
            .collect();
        assert_eq!(code, "a  b   \nc");
    }

    #[test]
    fn a_definition_appearing_twice_is_an_error() {
        let twice = "int func_1(void)\n{\n}\nint func_1(void)\n{\n}\n";
        assert!(
            generated_definitions(twice)
                .unwrap_err()
                .contains("defined twice")
        );
    }
}
