//! Which names a callee or a store through a pointer can change.

use crate::HashSet;
use crate::prelude::*;
use fission_midend_core::ir::FrameReach;

/// The names whose value a call or a store through a pointer can change with no
/// assignment to them: the locals whose address `func` takes anywhere, the
/// stack slots such an address reaches ([`FrameReach`]), and the file-scope
/// storage the body names.
///
/// The address need not be an argument of the call at hand. `use(&local_20)`
/// may write the next field of the object, `local_18`, and an address stored in
/// memory (`q = &x; give(&q)`) or kept by an earlier callee is as good.
pub(crate) fn exposed_names(func: &PreHirFunction) -> HashSet<String> {
    let mut exposed = exposed_locals(func);
    exposed.extend(crate::pipeline::storage_named_in(&func.body));
    exposed
}

/// [`exposed_names`] without the file-scope storage.
pub(crate) fn exposed_locals(func: &PreHirFunction) -> HashSet<String> {
    let mut exposed = HashSet::default();
    crate::global_opt::collect_address_taken_in_func(func, &mut exposed);
    extend_with_reached_slots(&mut exposed, func);
    exposed
}

/// Add the stack slots that the addresses of `addressed` reach.
pub(crate) fn extend_with_reached_slots(addressed: &mut HashSet<String>, func: &PreHirFunction) {
    let locals = func.locals.iter().map(|l| (l.name.as_str(), l.origin));
    let reached: Vec<&str> = FrameReach::new(locals)
        .from_addresses(|name| addressed.contains(name))
        .collect();
    addressed.extend(reached.into_iter().map(str::to_string));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::global_opt::{apply_conditional_const_pass, apply_sccp_pass};

    const U32: NirType = NirType::Int {
        bits: 32,
        signed: false,
    };

    fn call(target: &str, args: Vec<PreHirExpr>) -> PreHirStmt {
        let call = PreHirExpr::Call {
            origin: None,
            target: target.to_string(),
            args,
            ty: U32,
        };
        PreHirStmt::Expr(call, Default::default())
    }

    fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs,
        }
    }

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn address(name: &str) -> PreHirExpr {
        PreHirExpr::AddressOfLocal(name.to_string())
    }

    fn ret(expr: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Return(Some(expr), Default::default())
    }

    /// A frame with `local_28`, `local_20`, `local_18` and `local_10`, lowest first.
    fn func(body: Vec<PreHirStmt>) -> PreHirFunction {
        let slot = |(name, offset): (&str, i64)| PreHirBinding {
            name: name.to_string(),
            ty: U32,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::StackOffset(offset)),
            initializer: None,
        };
        let slots = [
            ("local_28", -40),
            ("local_20", -32),
            ("local_18", -24),
            ("local_10", -16),
        ];
        PreHirFunction {
            locals: slots.into_iter().map(slot).collect(),
            body,
            ..Default::default()
        }
    }

    /// What SCCP makes of `slot = 7; <body>; return slot`.
    fn sccp_return(slot: &str, body: Vec<PreHirStmt>) -> PreHirStmt {
        let mut stmts = vec![assign(slot, PreHirExpr::Const(7, U32))];
        stmts.extend(body);
        stmts.push(ret(var(slot)));
        let mut func = func(stmts);
        apply_sccp_pass(&mut func);
        func.body.pop().unwrap()
    }

    #[test]
    fn a_call_changes_the_fields_after_the_address_it_gets() {
        let body = || vec![call("fill", vec![address("local_20")])];
        assert_eq!(sccp_return("local_18", body()), ret(var("local_18")));
        let below = sccp_return("local_28", body());
        assert_eq!(below, ret(PreHirExpr::Const(7, U32)));
    }

    #[test]
    fn a_call_changes_a_local_whose_address_is_in_memory() {
        // local_28 = &local_10; give(&local_28); step();
        let body = vec![
            assign("local_28", address("local_10")),
            call("give", vec![address("local_28")]),
            call("step", vec![]),
        ];
        assert_eq!(sccp_return("local_10", body), ret(var("local_10")));
    }

    #[test]
    fn a_branch_constant_does_not_outlive_a_call_that_can_change_it() {
        // if (<slot> == 7) { fill(&local_20); return <slot>; }
        let returned = |slot: &str| {
            let cond = PreHirExpr::Binary {
                op: PreHirBinaryOp::Eq,
                lhs: Box::new(var(slot)),
                rhs: Box::new(PreHirExpr::Const(7, U32)),
                ty: NirType::Bool,
            };
            let mut func = func(vec![PreHirStmt::If {
                origin: Default::default(),
                cond,
                then_body: std::rc::Rc::new(vec![
                    call("fill", vec![address("local_20")]),
                    ret(var(slot)),
                ]),
                else_body: Default::default(),
            }]);
            apply_conditional_const_pass(&mut func);
            let Some(PreHirStmt::If { then_body, .. }) = func.body.pop() else {
                panic!("the branch is gone");
            };
            then_body[1].clone()
        };
        assert_eq!(returned("local_18"), ret(var("local_18")));
        assert_eq!(returned("local_28"), ret(PreHirExpr::Const(7, U32)));
    }
}
