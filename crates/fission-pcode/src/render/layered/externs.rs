//! Forward declarations for called externs.

use super::*;

/// Call-site evidence used only for forward declarations in the emitted C.
pub(super) struct CalledExtern<'a> {
    pub(super) return_type: NirType,
    pub(super) arguments: Vec<&'a [HirExpr]>,
}

impl CalledExtern<'_> {
    pub(super) fn inferred_parameters(
        &self,
        argument_type: &impl Fn(&HirExpr) -> Option<String>,
        callee: Option<&NirCallPrototypeSummary>,
    ) -> Option<Vec<String>> {
        let variadic = callee.and_then(|summary| summary.variadic_fixed_arity);
        let fixed = callee.and_then(|summary| summary.locked_exact_arity);
        if variadic == Some(0) {
            return None;
        }
        let mut sites = self.arguments.iter();
        let parameter_types = |args: &&[HirExpr]| {
            if fixed.is_some_and(|arity| args.len() != arity) {
                return None;
            }
            let args = args.get(..variadic.unwrap_or(args.len()))?;
            args.iter().map(argument_type).collect::<Option<Vec<_>>>()
        };
        let mut first = parameter_types(sites.next()?)?;
        if !sites.all(|args| parameter_types(args).as_ref() == Some(&first)) {
            return None;
        }
        if variadic.is_some() {
            first.push("...".into());
        }
        Some(first)
    }
}

/// Declarations follow what the printer prints for an internal sentinel
/// call target. An opaque indirect call prints as a call through its pointer
/// in every profile, so nothing is declared for it. In the output profile an
/// unresolved indirect jump prints the same way, and the unrecovered-argument
/// marker prints under its surface name, which is the one declared.
pub(super) fn declare_internal_sentinels_as_printed(
    calls: &mut BTreeMap<String, CalledExtern<'_>>,
    profile: PrintProfile,
) {
    use fission_midend_core::labels::{
        OPAQUE_INDIRECT_CALL, UNRECOVERED_ARGUMENT, UNRECOVERED_ARGUMENT_SURFACE, is_indirect_jump,
    };
    calls.remove(OPAQUE_INDIRECT_CALL);
    if !matches!(profile, PrintProfile::Hir) {
        return;
    }
    calls.retain(|name, _| !is_indirect_jump(name));
    if let Some(call) = calls.remove(UNRECOVERED_ARGUMENT) {
        calls.insert(UNRECOVERED_ARGUMENT_SURFACE.to_string(), call);
    }
}

pub(super) fn collect_called_externs(hir: &HirFunction) -> BTreeMap<String, CalledExtern<'_>> {
    let mut calls = BTreeMap::new();
    collect_called_externs_from_stmts(&hir.body, &mut calls);
    for initializer in hir
        .locals
        .iter()
        .filter_map(|local| local.initializer.as_ref())
    {
        collect_called_externs_from_expr(initializer, &mut calls);
    }
    calls.retain(|name, _| {
        *name != hir.name
            && !hir
                .params
                .iter()
                .chain(&hir.locals)
                .any(|binding| *name == binding.name)
    });
    calls
}

pub(super) fn collect_called_externs_from_stmts<'a>(
    stmts: &'a [HirStmt],
    calls: &mut BTreeMap<String, CalledExtern<'a>>,
) {
    for stmt in stmts {
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => {
                match lhs {
                    HirLValue::Var(_) => {}
                    HirLValue::Deref { ptr: base, .. } | HirLValue::FieldAccess { base, .. } => {
                        collect_called_externs_from_expr(base, calls);
                    }
                    HirLValue::Index { base, index, .. } => {
                        collect_called_externs_from_expr(base, calls);
                        collect_called_externs_from_expr(index, calls);
                    }
                }
                collect_called_externs_from_expr(rhs, calls);
            }
            HirStmt::VaStart { va_list: expr, .. }
            | HirStmt::Expr(expr, _)
            | HirStmt::Return(Some(expr), _) => collect_called_externs_from_expr(expr, calls),
            HirStmt::Block(body) => collect_called_externs_from_stmts(body, calls),
            HirStmt::While { cond, body, .. } | HirStmt::DoWhile { cond, body, .. } => {
                collect_called_externs_from_expr(cond, calls);
                collect_called_externs_from_stmts(body, calls);
            }
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_called_externs_from_expr(cond, calls);
                collect_called_externs_from_stmts(then_body, calls);
                collect_called_externs_from_stmts(else_body, calls);
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                for stmt in [init, update].into_iter().flatten() {
                    collect_called_externs_from_stmts(std::slice::from_ref(stmt.as_ref()), calls);
                }
                if let Some(cond) = cond {
                    collect_called_externs_from_expr(cond, calls);
                }
                collect_called_externs_from_stmts(body, calls);
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                collect_called_externs_from_expr(expr, calls);
                for case in cases {
                    collect_called_externs_from_stmts(&case.body, calls);
                }
                collect_called_externs_from_stmts(default, calls);
            }
            HirStmt::Label(_)
            | HirStmt::Goto(_)
            | HirStmt::Return(None, _)
            | HirStmt::Break
            | HirStmt::Continue => {}
        }
    }
}

pub(super) fn collect_called_externs_from_expr<'a>(
    expr: &'a HirExpr,
    calls: &mut BTreeMap<String, CalledExtern<'a>>,
) {
    match expr {
        HirExpr::Call {
            target, args, ty, ..
        } => {
            if is_c_identifier(target) || target.starts_with("__pcodeop_") {
                let name = if target.starts_with("__pcodeop_") {
                    sanitize_c_identifier(target)
                } else {
                    target.clone()
                };
                let call = calls.entry(name).or_insert_with(|| CalledExtern {
                    return_type: ty.clone(),
                    arguments: Vec::new(),
                });
                if target.starts_with("__pcodeop_") {
                    call.return_type = merge_opaque_pcodeop_return_type(&call.return_type, ty);
                } else if matches!(call.return_type, NirType::Unknown)
                    && !matches!(ty, NirType::Unknown)
                {
                    call.return_type = ty.clone();
                }
                call.arguments.push(args);
            }
            for arg in args {
                collect_called_externs_from_expr(arg, calls);
            }
        }
        HirExpr::Binary { lhs, rhs, .. }
        | HirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            collect_called_externs_from_expr(lhs, calls);
            collect_called_externs_from_expr(rhs, calls);
        }
        HirExpr::Unary { expr: inner, .. }
        | HirExpr::Cast { expr: inner, .. }
        | HirExpr::Load { ptr: inner, .. }
        | HirExpr::PtrOffset { base: inner, .. }
        | HirExpr::AggregateCopy { src: inner, .. }
        | HirExpr::FieldAccess { base: inner, .. } => {
            collect_called_externs_from_expr(inner, calls)
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            collect_called_externs_from_expr(cond, calls);
            collect_called_externs_from_expr(then_expr, calls);
            collect_called_externs_from_expr(else_expr, calls);
        }
        HirExpr::Var(_)
        | HirExpr::Const(_, _)
        | HirExpr::AddressOfGlobal(_)
        | HirExpr::AddressOfLocal(_) => {}
    }
}

pub(super) fn merge_opaque_pcodeop_return_type(existing: &NirType, next: &NirType) -> NirType {
    if existing == next || *next == NirType::Unknown {
        return existing.clone();
    }
    if *existing == NirType::Unknown {
        return next.clone();
    }
    match (existing, next) {
        (NirType::Aggregate { .. }, _) | (_, NirType::Aggregate { .. }) => existing.clone(),
        (NirType::Ptr(_), _) | (_, NirType::Ptr(_)) => existing.clone(),
        (
            NirType::Int {
                bits: existing_bits,
                signed: existing_signed,
            },
            NirType::Int {
                bits: next_bits,
                signed: next_signed,
            },
        ) => NirType::Int {
            bits: (*existing_bits).max(*next_bits),
            signed: *existing_signed || *next_signed,
        },
        (
            NirType::Float {
                bits: existing_bits,
            },
            NirType::Float { bits: next_bits },
        ) => NirType::Float {
            bits: (*existing_bits).max(*next_bits),
        },
        _ => existing.clone(),
    }
}

/// Explicit declarations and modeled runtime prototypes take precedence over
/// call-site evidence. Only consistent argument lists get a fixed prototype.
pub(super) fn render_called_extern(
    target: &str,
    return_ty: &NirType,
    declared: Option<&String>,
    inferred_params: Option<Vec<String>>,
) -> String {
    if let Some(declaration) = declared {
        return format!("extern {declaration};\n");
    }
    if let Some(signature) = known_variadic_api_signature(target) {
        let mut params = signature
            .params
            .iter()
            .enumerate()
            .filter(|param| {
                !param.1.type_name.trim().eq_ignore_ascii_case("void")
                    || !param.1.name.trim().is_empty()
            })
            .map(|(index, param)| {
                let ty = runtime_api_parameter_surface_type(target, index, &param.type_name);
                let name = param.name.trim();
                if name.is_empty() {
                    ty
                } else {
                    format!("{ty} {name}")
                }
            })
            .collect::<Vec<_>>();
        if !params.is_empty() {
            params.push("...".to_string());
            return format!(
                "extern {} {target}({});\n",
                signature.return_type.trim(),
                params.join(", ")
            );
        }
    }
    let return_type = match return_ty {
        NirType::Unknown => "unsigned long long".to_string(),
        _ => print_type(return_ty),
    };
    let Some(params) = inferred_params.filter(|_| !is_known_variadic_runtime_symbol(target)) else {
        return print_unknown_arity_extern(&return_type, target);
    };
    print_inferred_extern(&return_type, target, &params)
}

/// Emit a trusted import declaration from the API database when its surface
/// types are available without importing a platform-specific typedef corpus.
pub(super) fn render_imported_api_extern(
    target: &str,
    signature: &ApiSignature,
    options: &MlilPreviewOptions,
) -> Option<String> {
    let return_type = render_api_type_name(&signature.return_type, options)?;
    let mut params = signature
        .params
        .iter()
        .enumerate()
        .map(|(index, param)| {
            let surface = runtime_api_parameter_surface_type(target, index, &param.type_name);
            let ty = render_api_type_name(&surface, options)?;
            let name = sanitize_c_identifier(&param.name);
            Some(if name.is_empty() || param.name.trim().is_empty() {
                ty
            } else {
                format!("{ty} {name}")
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let variadic = signature.is_variadic || is_known_variadic_runtime_symbol(target);
    if variadic {
        params.push("...".to_string());
    }
    let params = if params.is_empty() {
        "void".to_string()
    } else {
        params.join(", ")
    };
    Some(format!("extern {return_type} {target}({params});\n"))
}

fn render_api_type_name(surface: &str, options: &MlilPreviewOptions) -> Option<String> {
    let surface = surface.trim();
    if surface.is_empty() {
        return None;
    }
    let windows_target = options.format.starts_with("PE");
    let mut rendered = String::with_capacity(surface.len());
    let mut token = String::new();
    let flush = |token: &mut String, rendered: &mut String| -> Option<()> {
        if token.is_empty() {
            return Some(());
        }
        let replacement = match token.as_str() {
            "ssize_t" if windows_target => Some(if options.is_64bit { "long long" } else { "int" }),
            "size_t" if windows_target => Some(if options.is_64bit {
                "unsigned long long"
            } else {
                "unsigned int"
            }),
            _ => None,
        };
        let valid = replacement.is_some()
            || matches!(
                token.as_str(),
                "void"
                    | "char"
                    | "short"
                    | "int"
                    | "long"
                    | "float"
                    | "double"
                    | "signed"
                    | "unsigned"
                    | "_Bool"
                    | "bool"
                    | "const"
                    | "volatile"
                    | "restrict"
                    | "size_t"
                    | "ssize_t"
                    | "ptrdiff_t"
                    | "intptr_t"
                    | "uintptr_t"
                    | "uint"
                    | "schar"
                    | "uchar"
                    | "ushort"
                    | "ulong"
                    | "int8_t"
                    | "int16_t"
                    | "int32_t"
                    | "int64_t"
                    | "uint8_t"
                    | "uint16_t"
                    | "uint32_t"
                    | "uint64_t"
                    | "FILE"
                    | "__int128"
            );
        if !valid {
            return None;
        }
        rendered.push_str(replacement.unwrap_or(token.as_str()));
        token.clear();
        Some(())
    };
    for ch in surface.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            token.push(ch);
        } else {
            flush(&mut token, &mut rendered)?;
            rendered.push(ch);
        }
    }
    flush(&mut token, &mut rendered)?;
    Some(rendered)
}
