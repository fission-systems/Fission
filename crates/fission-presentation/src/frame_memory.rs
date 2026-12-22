//! Which locals are memory that a callee or a pointer can reach.

use super::*;
use fission_midend_core::ir::FrameReach;

/// Locals that something other than their own name may write: those whose
/// address is taken anywhere, and the stack slots such an address reaches
/// ([`FrameReach`]).
///
/// A register that is read but never written may be the stack pointer
/// (`use(rsp - 40)`), so it reaches every slot, unless the prologue only saves
/// it ([`saves_of_entry_values`]).
pub(super) fn exposed_locals(func: &HirFunction, globals: &HashSet<String>) -> HashSet<String> {
    let mut addressed = HashSet::new();
    let mut reads = HashMap::<String, usize>::new();
    let mut visit = |name: &str, how: NameUse| match how {
        NameUse::Address => {
            addressed.insert(name.to_string());
        }
        NameUse::Read => *reads.entry(name.to_string()).or_default() += 1,
    };
    visit_names_in_stmts(&func.body, &mut visit);
    for initializer in func.locals.iter().filter_map(|l| l.initializer.as_ref()) {
        visit_names_in_expr(initializer, &mut visit);
    }

    let frame = FrameReach::new(func.locals.iter().map(|l| (l.name.as_str(), l.origin)));
    let reached = frame.from_addresses(|name| addressed.contains(name));
    let mut exposed: HashSet<String> = reached.map(str::to_string).collect();
    exposed.extend(addressed);

    let slots: HashSet<&str> = frame.all().collect();
    let private = |slot: &str| slots.contains(slot) && !exposed.contains(slot);
    let saves = saves_of_entry_values(func, |slot| private(slot) && !reads.contains_key(slot));
    reads.retain(|name, count| *count > saves.get(name.as_str()).copied().unwrap_or(0));
    if reads_an_unknown_value(func, globals, &slots, &reads) {
        exposed.extend(slots.into_iter().map(str::to_string));
    }
    exposed
}

/// How often the body stores a variable, as it is, to a slot that `is_unread`:
/// the prologue saving a register (`local_8 = ra`). Whatever such a value is,
/// nothing in the function uses it as an address.
fn saves_of_entry_values(
    func: &HirFunction,
    is_unread: impl Fn(&str) -> bool,
) -> HashMap<&str, usize> {
    let mut saves = HashMap::new();
    for stmt in &func.body {
        if let HirStmt::Assign {
            lhs: HirLValue::Var(slot),
            rhs: HirExpr::Var(register),
            ..
        } = stmt
            && is_unread(slot)
        {
            *saves.entry(register.as_str()).or_default() += 1;
        }
    }
    saves
}

/// Whether the body reads a name nothing gives a value: not a parameter, not a
/// global, not a slot, and never assigned.
fn reads_an_unknown_value(
    func: &HirFunction,
    globals: &HashSet<String>,
    slots: &HashSet<&str>,
    reads: &HashMap<String, usize>,
) -> bool {
    let mut assigned = HashMap::new();
    count_defs_in_stmts(&func.body, &mut assigned);
    let initialized = func.locals.iter().filter(|l| l.initializer.is_some());
    let known: HashSet<&str> = func
        .params
        .iter()
        .chain(initialized)
        .map(|binding| binding.name.as_str())
        .chain(assigned.keys().chain(globals).map(String::as_str))
        .chain(slots.iter().copied())
        .collect();
    reads.keys().any(|name| !known.contains(name.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_midend_core::ir::NirBinding;

    const INT: NirType = NirType::Int {
        bits: 32,
        signed: true,
    };

    fn var(name: &str) -> HirExpr {
        HirExpr::Var(name.into())
    }

    fn call(target: &str, args: Vec<HirExpr>) -> HirStmt {
        let call = HirExpr::Call {
            origin: None,
            target: target.into(),
            args,
            ty: INT,
        };
        HirStmt::Expr(call, Default::default())
    }

    fn assign(name: &str, rhs: HirExpr) -> HirStmt {
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var(name.into()),
            rhs,
        }
    }

    /// What the return of `slot = 7; <body>; return slot` prints as, in a frame
    /// with `local_28`, `local_20`, `local_18` and `local_10`, lowest first.
    fn returned(slot: &str, body: Vec<HirStmt>) -> HirExpr {
        let local = |(name, offset): (&str, i64)| NirBinding {
            name: name.into(),
            ty: INT,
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
        let mut stmts = vec![assign(slot, HirExpr::Const(7, INT))];
        stmts.extend(body);
        stmts.push(HirStmt::Return(Some(var(slot)), Default::default()));
        let mut func = HirFunction {
            params: vec![NirBinding {
                name: "list".into(),
                ty: NirType::Ptr(Box::new(INT)),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: slots.into_iter().map(local).collect(),
            return_type: INT,
            body: stmts,
            ..Default::default()
        };
        apply_hir_presentation(&mut func);
        match func.body.pop() {
            Some(HirStmt::Return(Some(expr), _)) => expr,
            other => panic!("expected a return, got {other:?}"),
        }
    }

    #[test]
    fn a_value_is_not_moved_across_a_call_that_can_change_it() {
        // `local_18` is the field after the one the address names.
        let fill = || {
            vec![call(
                "fill",
                vec![HirExpr::AddressOfLocal("local_20".into())],
            )]
        };
        assert_eq!(returned("local_18", fill()), var("local_18"));
        // Control: nothing leads from `local_20` down to `local_28`.
        assert_eq!(returned("local_28", fill()), HirExpr::Const(7, INT));
    }

    #[test]
    fn the_address_need_not_be_an_argument_of_the_call() {
        // p = &local_20; *slot = p; step();
        let body = vec![
            assign("p", HirExpr::AddressOfLocal("local_20".into())),
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(var("list")),
                    ty: INT,
                },
                rhs: var("p"),
            },
            call("step", vec![]),
        ];
        assert_eq!(returned("local_18", body), var("local_18"));
    }

    #[test]
    fn the_raw_stack_pointer_reaches_every_slot() {
        let body = |arg: HirExpr| vec![call("fill", vec![arg])];
        assert_eq!(returned("local_18", body(var("rsp"))), var("local_18"));
        // Control: a call without an address changes no local.
        let constant = HirExpr::Const(1, INT);
        assert_eq!(returned("local_18", body(constant)), HirExpr::Const(7, INT));
    }

    #[test]
    fn a_register_the_prologue_saves_is_not_an_address() {
        let save = |rest: Vec<HirStmt>| {
            let mut body = vec![assign("local_10", var("ra"))];
            body.extend(rest);
            body
        };
        let step = || call("step", vec![]);
        let kept = var("local_18");
        let folded = HirExpr::Const(7, INT);
        assert_eq!(returned("local_18", save(vec![step()])), folded);
        // Controls: the value is read back, or a callee can find it.
        let read_back = call("fill", vec![var("local_10")]);
        assert_eq!(returned("local_18", save(vec![read_back])), kept);
        let found = call("fill", vec![HirExpr::AddressOfLocal("local_10".into())]);
        assert_eq!(returned("local_18", save(vec![found])), kept);
    }
}
