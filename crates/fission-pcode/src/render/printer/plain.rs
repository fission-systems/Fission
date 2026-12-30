//! Context-free statement, lvalue and expression printing (no declarations
//! consulted).

use super::*;

pub(crate) fn print_stmt(stmt: &HirStmt) -> String {
    match stmt {
        HirStmt::Assign { lhs, rhs, .. } => {
            format!(
                "{} = {};",
                print_lvalue(lhs, 0),
                print_expr(expr_fallback(rhs, 0))
            )
        }
        HirStmt::VaStart {
            va_list,
            last_named_param,
        } => format!(
            "va_start({}, {});",
            print_expr(expr_fallback(va_list, 0)),
            last_named_param
        ),
        HirStmt::Expr(expr, _) => format!("{};", print_expr(expr_fallback(expr, 0))),
        HirStmt::Label(label) => format!("{}:", label),
        HirStmt::Goto(label) if label == crate::render::SWITCH_FALLTHROUGH_SENTINEL => {
            "/* fallthrough */".to_string()
        }
        HirStmt::Goto(label) => format!("goto {};", label),
        HirStmt::Block(_) => "{ ... }".to_string(),
        HirStmt::Switch { .. } => "switch (...) { ... }".to_string(),
        HirStmt::If { .. } => "if (...) { ... }".to_string(),
        HirStmt::While { .. } => "while (...) { ... }".to_string(),
        HirStmt::DoWhile { .. } => "do { ... } while (...);".to_string(),
        HirStmt::For { .. } => "for (...) { ... }".to_string(),
        HirStmt::Return(Some(expr), _) => format!("return {};", print_expr(expr_fallback(expr, 0))),
        HirStmt::Return(None, _) => "return;".to_string(),
        HirStmt::Break => "break;".to_string(),
        HirStmt::Continue => "continue;".to_string(),
    }
}

pub(super) fn print_stmt_with_indent(
    stmt: &HirStmt,
    indent: usize,
    depth: usize,
    out: &mut String,
) {
    let pad = "    ".repeat(indent);
    if depth > MAX_PRINT_STMT_DEPTH {
        out.push_str(&pad);
        out.push_str("/* [FISSION] RECURSION TOO DEEP (statement printer guard) */\n");
        return;
    }
    match stmt {
        HirStmt::Assign { .. }
        | HirStmt::VaStart { .. }
        | HirStmt::Expr(_, _)
        | HirStmt::Return(_, _)
        | HirStmt::Break
        | HirStmt::Continue
        | HirStmt::Goto(_) => {
            out.push_str(&pad);
            out.push_str(&print_stmt(stmt));
            out.push('\n');
        }
        HirStmt::Label(label) => {
            out.push_str(label);
            out.push_str(":\n");
        }
        HirStmt::Block(stmts) => {
            out.push_str(&pad);
            out.push_str("{\n");
            for stmt in stmts {
                print_stmt_with_indent(stmt, indent + 1, depth + 1, out);
            }
            super::terminate_trailing_label(out);
            out.push_str(&pad);
            out.push_str("}\n");
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            out.push_str(&pad);
            out.push_str(&format!("switch ({}) {{\n", print_expr(expr)));
            for (c_idx, case) in cases.iter().enumerate() {
                let next_label = if c_idx + 1 < cases.len() {
                    cases[c_idx + 1].body.first().and_then(|s| match s {
                        HirStmt::Label(l) => Some(l.as_str()),
                        _ => None,
                    })
                } else if !default.is_empty() {
                    default.first().and_then(|s| match s {
                        HirStmt::Label(l) => Some(l.as_str()),
                        _ => None,
                    })
                } else {
                    None
                };

                for value in &case.values {
                    out.push_str(&pad);
                    out.push_str("    ");
                    out.push_str(&format!("case {}:\n", value));
                }
                for (s_idx, stmt) in case.body.iter().enumerate() {
                    if s_idx + 1 == case.body.len() {
                        if let HirStmt::Goto(label) = stmt {
                            if Some(label.as_str()) == next_label {
                                out.push_str(&pad);
                                out.push_str("        /* fallthrough */\n");
                                continue;
                            }
                        }
                    }
                    print_stmt_with_indent(stmt, indent + 2, depth + 1, out);
                }
                if !matches!(
                    case.body.last(),
                    Some(HirStmt::Break | HirStmt::Return(_, _) | HirStmt::Goto(_))
                ) {
                    out.push_str(&pad);
                    out.push_str("        break;\n");
                }
            }
            if !default.is_empty() {
                out.push_str(&pad);
                out.push_str("    default:\n");
                for stmt in default {
                    print_stmt_with_indent(stmt, indent + 2, depth + 1, out);
                }
                if !matches!(
                    default.last(),
                    Some(HirStmt::Break | HirStmt::Return(_, _) | HirStmt::Goto(_))
                ) {
                    out.push_str(&pad);
                    out.push_str("        break;\n");
                }
            }
            out.push_str(&pad);
            out.push_str("}\n");
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            out.push_str(&pad);
            out.push_str(&format!("if ({}) {{\n", print_expr_prec(cond, 0, 0)));
            for stmt in then_body {
                print_stmt_with_indent(stmt, indent + 1, depth + 1, out);
            }
            super::terminate_trailing_label(out);
            out.push_str(&pad);
            out.push('}');
            if else_body.is_empty() {
                out.push('\n');
            } else {
                out.push_str(" else {\n");
                for stmt in else_body {
                    print_stmt_with_indent(stmt, indent + 1, depth + 1, out);
                }
                super::terminate_trailing_label(out);
                out.push_str(&pad);
                out.push_str("}\n");
            }
        }
        HirStmt::While { cond, body, .. } => {
            out.push_str(&pad);
            out.push_str(&format!("while ({}) {{\n", print_expr_prec(cond, 0, 0)));
            for stmt in body {
                print_stmt_with_indent(stmt, indent + 1, depth + 1, out);
            }
            super::terminate_trailing_label(out);
            out.push_str(&pad);
            out.push_str("}\n");
        }
        HirStmt::DoWhile { body, cond, .. } => {
            out.push_str(&pad);
            out.push_str("do {\n");
            for stmt in body {
                print_stmt_with_indent(stmt, indent + 1, depth + 1, out);
            }
            super::terminate_trailing_label(out);
            out.push_str(&pad);
            out.push_str(&format!("}} while ({});\n", print_expr_prec(cond, 0, 0)));
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            out.push_str(&pad);
            out.push_str("for (");
            if let Some(i) = init {
                let init_s = print_stmt(i);
                out.push_str(init_s.trim_end_matches(';'));
            }
            out.push_str("; ");
            if let Some(c) = cond {
                out.push_str(&print_expr_prec(c, 0, 0));
            }
            out.push_str("; ");
            if let Some(u) = update {
                let upd_s = print_stmt(u);
                out.push_str(upd_s.trim_end_matches(';'));
            }
            out.push_str(") {\n");
            for stmt in body {
                print_stmt_with_indent(stmt, indent + 1, depth + 1, out);
            }
            super::terminate_trailing_label(out);
            out.push_str(&pad);
            out.push_str("}\n");
        }
    }
}

pub(super) fn print_lvalue(lhs: &HirLValue, depth: usize) -> String {
    if depth > MAX_PRINT_EXPR_DEPTH {
        return "/* [FISSION] RECURSION TOO DEEP */".to_string();
    }
    match lhs {
        HirLValue::Var(name) => name.clone(),
        HirLValue::Deref { ptr, ty } => {
            if let Some(target) = peel_simple_deref_target(ptr) {
                format!("*{}", print_literal_name(target))
            } else {
                format!(
                    "*({} *)({})",
                    print_type(ty),
                    print_expr_prec(ptr, 0, depth + 1)
                )
            }
        }
        HirLValue::Index {
            base,
            index,
            elem_ty,
        } => {
            let inner = print_expr_prec(base, 0, depth + 1);
            let index = print_expr_prec(index, 0, depth + 1);
            // Always cast when the element type is a recovered aggregate so
            // `base[i].field_0` compiles even if `base` is still declared as
            // `uint *` / `int *` in the binding list.
            if matches!(elem_ty, NirType::Aggregate { .. }) {
                format!("(({} *)({inner}))[{index}]", print_type(elem_ty))
            } else {
                match base.as_ref() {
                    HirExpr::Var(name)
                    | HirExpr::AddressOfGlobal(name)
                    | HirExpr::AddressOfLocal(name) => {
                        format!("{}[{index}]", print_literal_name(name))
                    }
                    _ => format!("(({} *)({inner}))[{index}]", print_type(elem_ty)),
                }
            }
        }
        HirLValue::FieldAccess {
            base, field_name, ..
        } => {
            let inner = print_member_base(base, depth + 1);
            let is_ptr = matches!(expr_type(base), NirType::Ptr(_));
            let op = if is_ptr { "->" } else { "." };
            format!("{inner}{op}{field_name}")
        }
    }
}

/// The object of `.` or `->`, which bind tighter than a cast.
fn print_member_base(base: &HirExpr, depth: usize) -> String {
    match base {
        // Also when the sum was converted back to a pointer, which binds like
        // a cast.
        HirExpr::Binary { .. } => format!("({})", print_expr_prec(base, 0, depth)),
        HirExpr::Cast { .. } => {
            let text = print_expr_prec(base, 110, depth);
            if crate::render::globals::is_c_identifier(&text) {
                text
            } else {
                format!("({text})")
            }
        }
        _ => print_expr_prec(base, 110, depth),
    }
}

/// Whether `expr` prints as a pointer using only what the node itself says.
///
/// The ctx-free printer has no declarations to consult, so this sees less than
/// [`PrintCtx::operand_prints_as_pointer`] -- but `&global` and a cast to a
/// pointer type are unambiguous without one, and those are what reach a bitop
/// or a subtraction in practice.
fn expr_prints_as_pointer_ctx_free(expr: &HirExpr) -> bool {
    match expr {
        HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_) => true,
        HirExpr::Cast { ty, .. } => matches!(ty, NirType::Ptr(_)),
        HirExpr::Load { ty, .. } | HirExpr::Index { elem_ty: ty, .. } => {
            matches!(ty, NirType::Ptr(_))
        }
        HirExpr::Binary {
            op: HirBinaryOp::Add,
            lhs,
            rhs,
            ..
        } => expr_prints_as_pointer_ctx_free(lhs) || expr_prints_as_pointer_ctx_free(rhs),
        HirExpr::Binary {
            op: HirBinaryOp::Sub,
            lhs,
            rhs,
            ..
        } => expr_prints_as_pointer_ctx_free(lhs) && !expr_prints_as_pointer_ctx_free(rhs),
        _ => false,
    }
}

pub(crate) fn print_expr(expr: &HirExpr) -> String {
    print_expr_prec(expr, 0, 0)
}

pub(super) fn print_expr_prec(expr: &HirExpr, parent_prec: u8, depth: usize) -> String {
    if depth > MAX_PRINT_EXPR_DEPTH {
        return "0 /* [FISSION] RECURSION TOO DEEP (expression printer guard) */".to_string();
    }
    let (text, prec) = match expr {
        HirExpr::AddressOfLocal(name) => (format!("&{name}"), 110),
        HirExpr::AddressOfGlobal(name) => {
            if fission_midend_core::ir::is_string_literal_name(name) {
                (print_literal_name(name).into_owned(), 120)
            } else {
                (format!("&{name}"), 110)
            }
        }
        HirExpr::Var(name) => (print_literal_name(name).into_owned(), 120),
        HirExpr::Const(value, ty) => (print_const(*value, ty), 120),
        HirExpr::Cast { ty, expr } => {
            if matches!(ty, NirType::Ptr(_))
                && let HirExpr::Const(value, source_ty) = expr.as_ref()
                && source_ty == ty
            {
                (format!("({})0x{:x}", print_type(ty), *value as u64), 110)
            } else {
                let inner = widened_constant_literal(ty, expr)
                    .unwrap_or_else(|| print_expr_prec(expr, 110, depth + 1));
                (format!("({}){}", print_type(ty), inner), 110)
            }
        }
        HirExpr::Unary { op, expr, .. } => {
            let symbol = match op {
                HirUnaryOp::Neg => "-",
                HirUnaryOp::Not => "!",
                HirUnaryOp::BitNot => "~",
            };
            let inner = separate_unary_minus(symbol, print_expr_prec(expr, 110, depth + 1));
            (format!("{symbol}{inner}"), 110)
        }
        HirExpr::Binary { op, lhs, rhs, ty } => {
            let prec = binary_precedence(*op);
            // Arithmetic right shift (Sar) requires the left operand to be
            // a signed integer.  If the expression type is unsigned (or unknown)
            // we emit an explicit signed cast on the lhs so the semantics are
            // preserved in the C output.
            if *op == HirBinaryOp::Sar {
                let bits = match ty {
                    NirType::Int { bits, .. } => *bits,
                    _ => 32,
                };
                let lhs_is_signed = matches!(ty, NirType::Int { signed: true, .. });
                let rhs_str = print_expr_prec(rhs, prec + 1, depth + 1);
                let lhs_out = if node_pointer(lhs).is_some() {
                    format!("(long long){}", print_expr_prec(lhs, 110, depth + 1))
                } else if lhs_is_signed {
                    print_expr_prec(lhs, prec, depth + 1)
                } else {
                    format!("(int{bits}_t){}", print_expr_prec(lhs, prec, depth + 1))
                };
                (format!("{lhs_out} >> {rhs_str}"), prec)
            } else {
                let rhs_parent_prec = binary_rhs_parent_precedence(*op, rhs, prec + 1);
                // No bindings here: a bare variable's type is unknown, so a
                // comparison with one keeps its operands as they are.
                let operand_ty = |operand: &HirExpr| compare_operand_type(operand, |_| None);
                let lhs_ty = if matches!(*op, HirBinaryOp::Shl | HirBinaryOp::Shr) {
                    shift_operand_type(lhs, |_| None)
                } else {
                    operand_ty(lhs)
                };
                let [lhs_cast, rhs_cast] =
                    operand_casts(*op, ty, [(lhs, &lhs_ty), (rhs, &operand_ty(rhs))]);
                // What each side is wrapped in is decided before it is printed,
                // once: printing an operand again doubles the work at every
                // level of a chain.
                let additive = matches!(*op, HirBinaryOp::Add | HirBinaryOp::Sub);
                // An integer node counts bytes: step a pointer whose elements
                // are wider through `uint8_t *`, and convert the result back.
                let wide = |operand: &HirExpr| {
                    node_pointer(operand)
                        .filter(|pointer| !pointer.byte)
                        .filter(|_| additive && matches!(ty, NirType::Int { .. }))
                };
                let (stepped, lhs_steps) = if let Some(pointer) = wide(lhs) {
                    (Some(pointer), true)
                } else if *op == HirBinaryOp::Add
                    && !expr_prints_as_pointer_ctx_free(lhs)
                    && let Some(pointer) = wide(rhs)
                {
                    (Some(pointer), false)
                } else {
                    (None, false)
                };
                let rhs_steps = stepped.is_some() && !lhs_steps;
                // A signed operator reads a pointer as a signed integer, with
                // nothing unsigned on top.
                let signed_read = matches!(
                    op,
                    HirBinaryOp::SLt | HirBinaryOp::SLe | HirBinaryOp::SGt | HirBinaryOp::SGe
                ) || matches!(op, HirBinaryOp::Div | HirBinaryOp::Mod)
                    && matches!(ty, NirType::Int { signed: true, .. });
                let print_operand = |operand: &HirExpr,
                                     replaced: Option<&str>,
                                     cast: Option<&str>,
                                     parent_prec,
                                     integer: bool| {
                    if let Some(prefix) = replaced {
                        return format!("{prefix}{}", print_expr_prec(operand, 110, depth + 1));
                    }
                    let text = match cast {
                        Some(cast) => {
                            format!("({cast}){}", print_expr_prec(operand, 110, depth + 1))
                        }
                        None => print_expr_prec(operand, parent_prec, depth + 1),
                    };
                    if integer {
                        format!("(unsigned long long){text}")
                    } else {
                        text
                    }
                };
                let signed = |operand: &HirExpr| {
                    (signed_read && node_pointer(operand).is_some()).then_some("(long long)")
                };
                let lhs_replaced = if lhs_steps {
                    Some("(uint8_t *)")
                } else {
                    signed(lhs)
                };
                // A second pointer the predicate below does not see is read as
                // an integer too.
                let second_pointer = lhs_steps
                    && node_pointer(rhs).is_some()
                    && !expr_prints_as_pointer_ctx_free(rhs);
                let rhs_replaced = if rhs_steps {
                    Some("(uint8_t *)")
                } else if second_pointer {
                    Some("(unsigned long long)")
                } else {
                    signed(rhs)
                };
                // Same rule the ctx-aware path applies: a pointer cannot be an
                // operand of `* / % & | ^ << >>`, and cannot sit on the right
                // of `-` or opposite another pointer under `+`.
                let rhs_integer = expr_prints_as_pointer_ctx_free(rhs)
                    && (rejects_pointer_operands(*op)
                        || matches!(*op, HirBinaryOp::Sub)
                        || (matches!(*op, HirBinaryOp::Add)
                            && expr_prints_as_pointer_ctx_free(lhs)));
                let lhs_integer =
                    rejects_pointer_operands(*op) && expr_prints_as_pointer_ctx_free(lhs);
                let mut lhs_str = print_operand(lhs, lhs_replaced, lhs_cast, prec, lhs_integer);
                let mut rhs_str =
                    print_operand(rhs, rhs_replaced, rhs_cast, rhs_parent_prec, rhs_integer);
                if additive {
                    lhs_str = as_byte_address(lhs, lhs_str);
                    rhs_str = as_byte_address(rhs, rhs_str);
                }
                if matches!(*op, HirBinaryOp::Shr | HirBinaryOp::Shl) {
                    let (rendered, precedence) = if let Some(count) = width_minus_shift_count(rhs) {
                        let count_str = print_expr_prec(count, 60, depth + 1);
                        (
                            format!(
                                "{count_str} == 0 ? 0 : {lhs_str} {} {rhs_str}",
                                print_binary_op(*op)
                            ),
                            20,
                        )
                    } else {
                        (
                            format!("{lhs_str} {} {rhs_str}", print_binary_op(*op)),
                            prec,
                        )
                    };
                    if *op == HirBinaryOp::Shl {
                        wrap_narrow_shift_left(rendered, ty, precedence)
                    } else {
                        (rendered, precedence)
                    }
                } else {
                    let text = format!("{lhs_str} {} {rhs_str}", print_binary_op(*op));
                    match stepped {
                        Some(pointer) => (format!("({})({text})", pointer.name), 110),
                        None => (text, prec),
                    }
                }
            }
        }
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            let prec = 20;
            // The conditional operator is right-associative: its condition
            // cannot itself be an unparenthesized conditional expression.
            let cond = print_expr_prec(cond, prec + 1, depth + 1);
            let then_expr = print_expr_prec(then_expr, prec, depth + 1);
            let else_expr = print_expr_prec(else_expr, prec, depth + 1);
            (format!("{cond} ? {then_expr} : {else_expr}"), prec)
        }
        HirExpr::Call {
            target, args, ty, ..
        } => {
            if target == fission_midend_core::labels::OPAQUE_INDIRECT_CALL && !args.is_empty() {
                let fn_ptr = print_expr_prec(&args[0], 0, depth + 1);
                let remaining_args = args[1..]
                    .iter()
                    .map(|arg| print_expr_prec(arg, 0, depth + 1))
                    .collect::<Vec<_>>()
                    .join(", ");
                // Cast scalar/unknown function-pointer carriers to a callable
                // type so `(*(ulonglong)fp)(...)` is valid C (register CallInd).
                let ret_ty = match ty {
                    NirType::Unknown => "unsigned long long".to_string(),
                    other => {
                        let printed = print_type(other);
                        if printed.is_empty() || printed == "void" {
                            "unsigned long long".to_string()
                        } else {
                            printed
                        }
                    }
                };
                (
                    // An empty function-pointer parameter list is a C11
                    // non-prototype type, so the call keeps its observed args
                    // without asserting a signature that was not recovered.
                    format!("(({ret_ty} (*)())({fn_ptr}))({remaining_args})"),
                    120,
                )
            } else {
                let target = print_callable_target(target, args, ty, None);
                let args = args
                    .iter()
                    .map(|arg| print_expr_prec(arg, 0, depth + 1))
                    .collect::<Vec<_>>()
                    .join(", ");
                (format!("{target}({args})"), 120)
            }
        }
        HirExpr::Load { ptr, ty } => {
            if let Some(target) = peel_simple_deref_target(ptr) {
                (format!("*{}", print_literal_name(target)), 110)
            } else {
                let inner = print_expr_prec(ptr, 0, depth + 1);
                (format!("*({} *)({inner})", print_type(ty)), 110)
            }
        }
        HirExpr::PtrOffset { base, offset } => {
            let inner = print_expr_prec(base, 0, depth + 1);
            let text = if *offset == 0 {
                inner
            } else if *offset > 0 {
                format!("(uint8_t *)({inner}) + {offset}")
            } else {
                format!("(uint8_t *)({inner}) - {}", offset.unsigned_abs())
            };
            (text, 60)
        }
        HirExpr::Index {
            base,
            index,
            elem_ty,
        } => {
            let inner = print_expr_prec(base, 0, depth + 1);
            let index = print_expr_prec(index, 0, depth + 1);
            let text = if matches!(elem_ty, NirType::Aggregate { .. }) {
                format!("(({} *)({inner}))[{index}]", print_type(elem_ty))
            } else {
                match base.as_ref() {
                    HirExpr::Var(name)
                    | HirExpr::AddressOfGlobal(name)
                    | HirExpr::AddressOfLocal(name) => {
                        format!("{}[{index}]", print_literal_name(name))
                    }
                    _ => format!("(({} *)({inner}))[{index}]", print_type(elem_ty)),
                }
            };
            (text, 120)
        }
        HirExpr::FieldAccess {
            base, field_name, ..
        } => {
            let inner = print_member_base(base, depth + 1);
            let is_ptr = matches!(expr_type(base), NirType::Ptr(_));
            let op = if is_ptr { "->" } else { "." };
            (format!("{inner}{op}{field_name}"), 110)
        }
        HirExpr::AggregateCopy { src, size } => {
            let inner = print_expr_prec(src, 0, depth + 1);
            (
                format!("*({} *)({inner})", aggregate_type_name(*size, false)),
                110,
            )
        }
    };

    if prec < parent_prec {
        format!("({text})")
    } else {
        text
    }
}

pub(crate) fn peel_simple_deref_target(expr: &HirExpr) -> Option<&str> {
    match expr {
        // `*&g` is `g` itself, not `*g`, which reads through `g`'s value.
        // A same-width access was already spelled `g` by global symbol
        // recovery; what reaches here reads part of `g`, or its bits under
        // another type, and keeps its cast. The same goes for a local.
        HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_) => None,
        HirExpr::Var(name) => Some(name),
        HirExpr::Cast { expr, .. } => peel_simple_deref_target(expr),
        HirExpr::PtrOffset { base, offset } if *offset == 0 => peel_simple_deref_target(base),
        HirExpr::AggregateCopy { src, .. } => peel_simple_deref_target(src),
        _ => None,
    }
}

pub(super) fn expr_fallback<'a>(expr: &'a HirExpr, _depth: usize) -> &'a HirExpr {
    expr
}
