//! How many arguments a format string lets a call have.
//!
//! A variadic call says nothing about its own length, so argument recovery
//! keeps every register that holds a value. `lea rdx, fmt; mov rdi, rdx; call
//! scanf` leaves the format in the third argument register as well, and the
//! call printed `scanf("%d", &v, "%d")`. The format says where the arguments
//! end, counted in the slots recovery lists them by: a 64-bit value takes two
//! of them on a 32-bit target.

use super::*;

/// What the calls of one function need to have their formats counted.
#[derive(Default)]
pub(super) struct FormatArguments {
    calling_convention: CallingConvention,
    is_64bit: bool,
    /// The variables that hold one string literal wherever they are read.
    literals: HashMap<String, String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FormatFamily {
    Printf,
    Scanf,
}

/// The format argument of a runtime entry that reads a narrow format.
fn format_argument(target: &str) -> Option<(usize, FormatFamily)> {
    if let Some(index) = scanf_style_format_string_arg_index(target) {
        return Some((index, FormatFamily::Scanf));
    }
    // `wsprintfW` counts wide characters: read as bytes, `L"%d"` is `"%"`.
    if canonical_variadic_runtime_symbol(target).starts_with("wsprintf") {
        return None;
    }
    printf_style_format_string_arg_index(target).map(|index| (index, FormatFamily::Printf))
}

/// The C library's own entry, not a function of the program that shares its
/// name and may read its arguments any other way.
///
/// The provenance is not enough: a callee whose name the signature tables
/// know is marked as an import on that ground alone. They declare it variadic
/// only where the loader names it as one.
fn is_imported(target: &str, summaries: &indexmap::IndexMap<String, CallSummary>) -> bool {
    summaries.get(target).is_some_and(|summary| {
        summary.target.is_import_locked() && summary.prototype.variadic_fixed_arity.is_some()
    })
}

impl FormatArguments {
    pub(super) fn of(func: &PreHirFunction) -> Self {
        let calls_a_formatter = func.callee_summaries.keys().any(|target| {
            is_imported(target, &func.callee_summaries) && format_argument(target).is_some()
        });
        if !calls_a_formatter {
            return Self::default();
        }
        Self {
            calling_convention: func.calling_convention,
            is_64bit: func.is_64bit,
            literals: literal_variables(func),
        }
    }

    /// The most arguments the call can have, or None when its format does not
    /// say. Only a bound: what the arguments up to there are is not checked.
    pub(super) fn most_arguments(
        &self,
        target: &str,
        args: &[PreHirExpr],
        summaries: &indexmap::IndexMap<String, CallSummary>,
    ) -> Option<usize> {
        let (index, family) = format_argument(target)?;
        if !is_imported(target, summaries) {
            return None;
        }
        // The list may go on past leftovers in the registers the tail skipped.
        if self
            .calling_convention
            .argument_registers_a_variadic_tail_may_skip()
            .is_some_and(|registers| args.len() > registers)
        {
            return None;
        }
        let pointer_bytes = if self.is_64bit { 8 } else { 4 };
        let mut slots = index + 1;
        for bytes in argument_widths(self.literal(args.get(index)?)?, family, pointer_bytes)? {
            slots += self
                .calling_convention
                .max_variadic_argument_slots(bytes, self.is_64bit)?;
        }
        Some(slots)
    }

    fn literal<'a>(&'a self, expr: &'a PreHirExpr) -> Option<&'a str> {
        match expr {
            PreHirExpr::AddressOfGlobal(name) => quoted_string_literal_text(name),
            PreHirExpr::Var(name) => self.literals.get(name).map(String::as_str),
            PreHirExpr::Cast { expr, .. } => self.literal(expr),
            _ => None,
        }
    }
}

/// The variables assigned once in the function, from a string literal, whose
/// address is not taken: whoever reads one after that reads the literal.
fn literal_variables(func: &PreHirFunction) -> HashMap<String, String> {
    let mut sources = HashMap::default();
    for_each_literal_assignment(&func.body, &mut |name, literal| {
        sources.insert(name.to_string(), literal.to_string());
    });
    if sources.is_empty() {
        return sources;
    }
    let mut definitions = HashMap::default();
    super::super::type_flow::collect_definition_counts(&func.body, &mut definitions);
    let address_taken = crate::analysis::defuse::collect_address_taken_locals(&func.body);
    sources.retain(|name, _| {
        definitions.get(name) == Some(&1)
            && !address_taken.contains(name)
            && func.locals.iter().any(|local| local.name == *name)
    });
    sources
}

fn for_each_literal_assignment(stmts: &[PreHirStmt], visit: &mut dyn FnMut(&str, &str)) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => {
                let mut value = rhs;
                while let PreHirExpr::Cast { expr, .. } = value {
                    value = expr;
                }
                if let PreHirExpr::AddressOfGlobal(literal) = value
                    && let Some(text) = quoted_string_literal_text(literal)
                {
                    visit(name, text);
                }
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => for_each_literal_assignment(body, visit),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                for_each_literal_assignment(then_body, visit);
                for_each_literal_assignment(else_body, visit);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    for_each_literal_assignment(&case.body, visit);
                }
                for_each_literal_assignment(default, visit);
            }
            _ => {}
        }
    }
}

/// The width in bytes of each argument the conversions of `format` take, in
/// order. None when a conversion is positional (`%2$d`), malformed, or not one
/// of C's: the count is then not known.
///
/// `format` is the literal as it is spelled in C. An escape spells a character
/// that is no part of a conversion, except in a scanf set, where it stands for
/// itself.
fn argument_widths(format: &str, family: FormatFamily, pointer_bytes: u32) -> Option<Vec<u32>> {
    let mut widths = Vec::new();
    let mut rest = format.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        rest = match byte {
            b'\\' => tail.get(1..)?,
            b'%' => match tail.strip_prefix(b"%") {
                Some(tail) => tail,
                None => conversion_widths(tail, family, pointer_bytes, &mut widths)?,
            },
            _ => tail,
        };
    }
    Some(widths)
}

/// Read one conversion after its `%`, and return what follows it.
fn conversion_widths<'a>(
    spec: &'a [u8],
    family: FormatFamily,
    pointer_bytes: u32,
    widths: &mut Vec<u32>,
) -> Option<&'a [u8]> {
    const INT: u32 = 4;
    let mut rest = spec;
    let mut suppressed = false;
    match family {
        FormatFamily::Printf => {
            rest = skip_while(rest, |byte| b"-+ #0'".contains(&byte));
            // `*` takes the width, and then the precision, from an `int`.
            for part in [&b""[..], b"."] {
                let Some(value) = rest.strip_prefix(part) else {
                    continue;
                };
                rest = match value.strip_prefix(b"*") {
                    Some(tail) => {
                        widths.push(INT);
                        tail
                    }
                    None => skip_while(value, |byte| byte.is_ascii_digit()),
                };
            }
        }
        FormatFamily::Scanf => {
            if let Some(tail) = rest.strip_prefix(b"*") {
                suppressed = true;
                rest = tail;
            }
            rest = skip_while(rest, |byte| byte.is_ascii_digit());
        }
    }
    let length = ["hh", "ll", "h", "l", "j", "z", "t", "L"]
        .into_iter()
        .find(|length| rest.starts_with(length.as_bytes()))
        .unwrap_or("");
    let (&conversion, rest) = rest[length.len()..].split_first()?;
    let width = match (family, conversion) {
        (FormatFamily::Scanf, b'[') => {
            if !suppressed {
                widths.push(pointer_bytes);
            }
            return after_scan_set(rest);
        }
        (_, b'd' | b'i' | b'o' | b'u' | b'x' | b'X') => match length {
            "ll" | "j" | "L" => 8,
            "l" | "z" | "t" => pointer_bytes,
            _ => INT,
        },
        (_, b'a' | b'A' | b'e' | b'E' | b'f' | b'F' | b'g' | b'G') => match length {
            "L" => 16,
            _ => 8,
        },
        (_, b'c' | b's' | b'p' | b'n') => pointer_bytes,
        _ => return None,
    };
    match family {
        FormatFamily::Printf => widths.push(width),
        FormatFamily::Scanf if suppressed => {}
        FormatFamily::Scanf => widths.push(pointer_bytes),
    }
    Some(rest)
}

/// What follows a scanf set: its first character may be `]` itself.
fn after_scan_set(set: &[u8]) -> Option<&[u8]> {
    let set = set.strip_prefix(b"^").unwrap_or(set);
    let set = set.strip_prefix(b"]").unwrap_or(set);
    let end = set.iter().position(|&byte| byte == b']')?;
    set.get(end + 1..)
}

fn skip_while(text: &[u8], skip: impl Fn(u8) -> bool) -> &[u8] {
    let end = text
        .iter()
        .position(|&byte| !skip(byte))
        .unwrap_or(text.len());
    &text[end..]
}

#[cfg(test)]
mod tests {
    use super::super::tests::{
        imported_variadic_summary, translated_error_fixture, unsigned_binding,
    };
    use super::*;

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn literal(text: &str) -> PreHirExpr {
        PreHirExpr::AddressOfGlobal(format!("\"{text}\""))
    }

    fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs,
        }
    }

    /// What the loader's import list and the signature tables say of `target`.
    fn imported(target: &str) -> CallSummary {
        let mut summary = imported_variadic_summary(target, 1);
        summary.prototype.variadic_fixed_arity = Some(1);
        summary
    }

    /// `before; target(args);` with `target` imported.
    fn caller(
        convention: CallingConvention,
        before: Vec<PreHirStmt>,
        target: &str,
        args: Vec<PreHirExpr>,
    ) -> PreHirFunction {
        let mut body = before;
        body.push(PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: target.to_string(),
                args,
                ty: NirType::Unknown,
            },
            Default::default(),
        ));
        PreHirFunction {
            body,
            locals: vec![unsigned_binding("fmt", 64, Some(NirBindingOrigin::Temp))],
            calling_convention: convention,
            is_64bit: matches!(
                convention,
                CallingConvention::SystemVAmd64
                    | CallingConvention::WindowsX64
                    | CallingConvention::AArch64
            ),
            callee_summaries: std::sync::Arc::new(indexmap::IndexMap::from([(
                target.to_string(),
                imported(target),
            )])),
            ..translated_error_fixture()
        }
    }

    /// The arguments the pass leaves the last statement's call.
    fn passed(mut func: PreHirFunction) -> Vec<PreHirExpr> {
        apply_callsite_type_prop_pass(&mut func);
        match func.body.pop() {
            Some(PreHirStmt::Expr(PreHirExpr::Call { args, .. }, _)) => args,
            other => panic!("expected the call, got {other:?}"),
        }
    }

    fn passed_count(
        convention: CallingConvention,
        target: &str,
        format: &str,
        tail: usize,
    ) -> usize {
        let index = format_argument(target).map_or(0, |(index, _)| index);
        let args = (0..index)
            .map(|slot| var(&format!("fixed_{slot}")))
            .chain([literal(format)])
            .chain((0..tail).map(|slot| var(&format!("slot_{slot}"))))
            .collect();
        passed(caller(convention, Vec::new(), target, args)).len() - index - 1
    }

    #[test]
    fn a_register_left_over_from_staging_is_not_an_argument() {
        // lea rdx, fmt; mov rsi, &v; mov rdi, rdx; call scanf
        for target in ["scanf", "__isoc99_scanf"] {
            let func = caller(
                CallingConvention::SystemVAmd64,
                vec![assign("fmt", literal("%d"))],
                target,
                vec![
                    var("fmt"),
                    PreHirExpr::AddressOfLocal("v".to_string()),
                    var("fmt"),
                ],
            );
            assert_eq!(
                passed(func),
                [var("fmt"), PreHirExpr::AddressOfLocal("v".to_string())]
            );
        }
        assert_eq!(
            passed_count(CallingConvention::WindowsX64, "printf", "%lld %d", 3),
            2
        );
    }

    #[test]
    fn a_wide_value_keeps_both_of_its_slots_on_a_32_bit_target() {
        for format in ["%lld %d", "%f %d", "%jx %d"] {
            assert_eq!(
                passed_count(CallingConvention::X86_32, "printf", format, 3),
                3,
                "{format}"
            );
            assert_eq!(
                passed_count(CallingConvention::X86_32, "sprintf", format, 4),
                3,
                "{format}"
            );
            // The pair may start one register later.
            for convention in [CallingConvention::Arm32, CallingConvention::Mips32] {
                assert_eq!(passed_count(convention, "printf", format, 4), 4, "{format}");
            }
        }
        assert_eq!(
            passed_count(CallingConvention::X86_32, "printf", "%ld %d", 3),
            2
        );
    }

    #[test]
    fn a_format_nothing_proves_leaves_the_call_alone() {
        let count = |format| passed_count(CallingConvention::SystemVAmd64, "printf", format, 5);
        for format in ["%2$d %1$d", "%m", "%y", "100%", "%*3$d"] {
            assert_eq!(count(format), 5, "{format}");
        }
        // No ABI table, and a tail that may sit on the stack.
        assert_eq!(
            passed_count(CallingConvention::Generic, "printf", "%d", 3),
            3
        );
        assert_eq!(
            passed_count(CallingConvention::AArch64, "printf", "%d", 9),
            9
        );
        assert_eq!(
            passed_count(CallingConvention::AArch64, "printf", "%d", 3),
            1
        );
    }

    #[test]
    fn a_format_variable_written_twice_is_not_one_literal() {
        let func = caller(
            CallingConvention::SystemVAmd64,
            vec![
                assign("fmt", literal("%d")),
                assign("fmt", literal("%d %d")),
            ],
            "printf",
            vec![var("fmt"), var("a"), var("b")],
        );
        assert_eq!(passed(func).len(), 3);
    }

    #[test]
    fn a_function_of_the_program_with_the_same_name_keeps_its_arguments() {
        for declared_variadic in [false, true] {
            let mut func = caller(
                CallingConvention::SystemVAmd64,
                Vec::new(),
                "printf",
                vec![literal("start"), var("a"), var("b")],
            );
            let mut summary = imported("printf");
            summary.target.provenance = CallTargetProvenance::Direct;
            if !declared_variadic {
                summary.prototype.variadic_fixed_arity = None;
            }
            func.callee_summaries =
                std::sync::Arc::new(indexmap::IndexMap::from([("printf".to_string(), summary)]));
            // The earlier pass that takes `printf` for the API by its name.
            crate::types::apply_interproc_callsite_arity_pass(&mut func);
            assert_eq!(
                passed(func).len(),
                3,
                "declared variadic: {declared_variadic}"
            );
        }
    }

    #[test]
    fn conversions_are_read_as_c_reads_them() {
        let printf = |format| argument_widths(format, FormatFamily::Printf, 4);
        assert_eq!(printf("%d %s %%"), Some(vec![4, 4]));
        assert_eq!(printf("%-*.*f"), Some(vec![4, 4, 8]));
        assert_eq!(printf("%08llx %.3Lf %hhu"), Some(vec![8, 16, 4]));
        assert_eq!(printf("tab\\t%d\\\"%zu\\\"\\n"), Some(vec![4, 4]));
        assert_eq!(printf("no conversion"), Some(vec![]));
        let scanf = |format| argument_widths(format, FormatFamily::Scanf, 8);
        assert_eq!(scanf("%*d %5lf %[^]a] %[]x]%n"), Some(vec![8; 4]));
        assert_eq!(scanf("%*[a-z]%c"), Some(vec![8]));
        assert_eq!(scanf("%[abc"), None);
        assert_eq!(scanf("%ms"), None);
    }
}
