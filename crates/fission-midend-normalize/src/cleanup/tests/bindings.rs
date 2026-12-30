use super::*;
mod frame_reach;

#[test]
fn constant_ptr_recovery_recovers_symbolic_addresses() {
    use crate::memory::apply_constant_ptr_recovery_pass;
    use crate::pipeline::{GLOBAL_SYMBOL_CONTEXT, GlobalSymbolContext};
    use std::collections::HashMap;

    let mut names = HashMap::default();
    names.insert(0x140003000, "g_data".to_string());
    names.insert(0x140004000, "g_exact".to_string());

    let mut sizes = HashMap::default();
    sizes.insert(0x140003000, 100);
    sizes.insert(0x140004000, 10);

    let context = GlobalSymbolContext {
        names: names.into(),
        sizes: sizes.into(),
        ..Default::default()
    };
    GLOBAL_SYMBOL_CONTEXT.with(|ctx| {
        *ctx.borrow_mut() = Some(context);
    });

    let mut func = PreHirFunction {
        variadic_fixed_arity: None,
        name: "test_constant_ptr".to_string(),
        int_param_offsets: Vec::new(),
        float_param_offsets: Vec::new(),
        float_param_regs: Vec::new(),
        float_shares_int_slots: false,
        abi_register_names: Default::default(),
        body: vec![
            // Exact match
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("p1".to_string()),
                rhs: PreHirExpr::Const(0x140004000, int(64)),
            },
            // Inside bounds (offset 8)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("p2".to_string()),
                rhs: PreHirExpr::Const(0x140003008, int(64)),
            },
            // Outside any bounds / no match
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("p3".to_string()),
                rhs: PreHirExpr::Const(0x140005000, int(64)),
            },
        ],
        params: Vec::new(),
        locals: Vec::new(),
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        calling_convention: Default::default(),
        is_64bit: true,
        is_big_endian: false,
        suppress_entry_register_params: false,
        callee_observed_max_arity: Default::default(),
        callee_summaries: Default::default(),
    };

    assert!(apply_constant_ptr_recovery_pass(&mut func));

    GLOBAL_SYMBOL_CONTEXT.with(|ctx| {
        *ctx.borrow_mut() = None;
    });

    assert_eq!(func.body.len(), 3);

    // Assert exact match: AddressOfGlobal("g_exact")
    let PreHirStmt::Assign { rhs: rhs1, .. } = &func.body[0] else {
        panic!();
    };
    assert_eq!(rhs1, &PreHirExpr::AddressOfGlobal("g_exact".to_string()));

    // Assert offset match: PtrOffset { base: AddressOfGlobal("g_data"), offset: 8 }
    let PreHirStmt::Assign { rhs: rhs2, .. } = &func.body[1] else {
        panic!();
    };
    assert!(
        matches!(rhs2, PreHirExpr::PtrOffset { base, offset: 8 } if matches!(base.as_ref(), PreHirExpr::AddressOfGlobal(name) if name == "g_data"))
    );

    // Assert no match: stays Const(0x140005000)
    let PreHirStmt::Assign { rhs: rhs3, .. } = &func.body[2] else {
        panic!();
    };
    assert_eq!(rhs3, &PreHirExpr::Const(0x140005000, int(64)));
}

#[test]
fn rescue_undeclared_bindings_declares_stack_local_names() {
    let mut func = PreHirFunction {
        name: "f".to_string(),
        int_param_offsets: Vec::new(),
        locals: vec![],
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("local_0".to_string()),
                rhs: PreHirExpr::Var("param_2".to_string()),
            },
            PreHirStmt::Return(
                Some(PreHirExpr::Var("local_0".to_string())),
                Default::default(),
            ),
        ],
        ..Default::default()
    };
    assert!(rescue_undeclared_bindings(&mut func));
    assert!(
        func.locals.iter().any(|b| b.name == "local_0"),
        "local_0 must be declared: {:?}",
        func.locals
    );
}

/// Slot surfacing moves `*(fs_offset + 40)` out of the body into the
/// initializer of `slot_28`, so the body names `fs_offset` no more. A name
/// only an initializer uses is still used: left undeclared, the tree reads a
/// variable nothing defines (`hir: interp: read of undeclared variable`).
#[test]
fn rescue_undeclared_bindings_declares_a_thread_pointer_only_an_initializer_reads() {
    let ulong = || NirType::Int {
        bits: 64,
        signed: false,
    };
    let slot = PreHirBinding {
        name: "slot_28".to_string(),
        ty: NirType::Ptr(Box::new(ulong())),
        surface_type_name: None,
        origin: None,
        initializer: Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("fs_offset".to_string())),
            rhs: Box::new(PreHirExpr::Const(40, ulong())),
            ty: ulong(),
        }),
    };
    let mut func = PreHirFunction {
        name: "f".to_string(),
        is_64bit: true,
        abi_register_names: AbiRegisterNames {
            thread_pointer: vec!["fs_offset".to_string(), "gs_offset".to_string()],
            ..AbiRegisterNames::default()
        },
        locals: vec![slot],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Load {
                ptr: Box::new(PreHirExpr::Var("slot_28".to_string())),
                ty: ulong(),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    assert!(rescue_undeclared_bindings(&mut func));
    let declared = func
        .locals
        .iter()
        .find(|binding| binding.name == "fs_offset")
        .unwrap_or_else(|| panic!("fs_offset must be declared: {:?}", func.locals));
    assert_eq!(declared.ty, ulong(), "an address is pointer-sized");
}

#[test]
fn rescue_undeclared_bindings_thread_pointer_variants_and_non_candidate() {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let u64_ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    let abi_tp = |names: &[&str]| AbiRegisterNames {
        thread_pointer: names.iter().map(|s| (*s).to_string()).collect(),
        ..AbiRegisterNames::default()
    };

    // `gs_offset` on 32-bit gets a 32-bit unsigned pointer-width type.
    let mut f32_gs = PreHirFunction {
        name: "f32_gs".to_string(),
        is_64bit: false,
        abi_register_names: abi_tp(&["fs_offset", "gs_offset"]),
        locals: vec![PreHirBinding {
            name: "slot_14".to_string(),
            ty: NirType::Ptr(Box::new(u32_ty.clone())),
            surface_type_name: None,
            origin: None,
            initializer: Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("gs_offset".to_string())),
                rhs: Box::new(PreHirExpr::Const(20, u32_ty.clone())),
                ty: u32_ty.clone(),
            }),
        }],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("slot_14".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    assert!(rescue_undeclared_bindings(&mut f32_gs));
    let gs = f32_gs
        .locals
        .iter()
        .find(|b| b.name == "gs_offset")
        .expect("gs_offset must be declared");
    assert_eq!(gs.ty, u32_ty);

    // Parameter initializer referencing a thread pointer (`tpidr_el0` on AArch64)
    // is scanned and declared at 64-bit width.
    let mut param_init = PreHirFunction {
        name: "param_tp".to_string(),
        is_64bit: true,
        abi_register_names: abi_tp(&["tpidr_el0"]),
        params: vec![PreHirBinding {
            name: "p0".to_string(),
            ty: u64_ty.clone(),
            surface_type_name: None,
            origin: None,
            initializer: Some(PreHirExpr::Var("tpidr_el0".to_string())),
        }],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("p0".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    assert!(rescue_undeclared_bindings(&mut param_init));
    let tp = param_init
        .locals
        .iter()
        .find(|b| b.name == "tpidr_el0")
        .expect("tpidr_el0 from param initializer must be declared");
    assert_eq!(tp.ty, u64_ty);

    // A non-candidate name must remain undeclared.
    let mut non_cand = PreHirFunction {
        name: "non_cand".to_string(),
        is_64bit: true,
        abi_register_names: abi_tp(&["fs_offset"]),
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("not_a_reg_name".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };
    assert!(!rescue_undeclared_bindings(&mut non_cand));
    assert!(non_cand.locals.iter().all(|b| b.name != "not_a_reg_name"));
}

/// `rl_point` is a global and `rbx` a register. The register test admits
/// any name that starts with `r` or `e`, and declaring the global as a local
/// cut every read and write of it off from the object.
#[test]
fn rescue_undeclared_bindings_leaves_globals_to_file_scope() {
    use crate::pipeline::{GLOBAL_SYMBOL_CONTEXT, GlobalSymbolContext};

    let rescued = |symbol: bool, storage: bool| {
        let mut names = std::collections::HashMap::default();
        if symbol {
            names.insert(0x1400_3000_u64, "rl_point".to_string());
        }
        let storage_names = storage.then(|| "rl_point".to_string());
        GLOBAL_SYMBOL_CONTEXT.with(|slot| {
            *slot.borrow_mut() = Some(GlobalSymbolContext {
                names: names.into(),
                storage_names: storage_names.into_iter().collect(),
                ..Default::default()
            });
        });
        let mut func = PreHirFunction {
            name: "f".to_string(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("rl_point".to_string()),
                    rhs: PreHirExpr::Var("rbx".to_string()),
                },
                PreHirStmt::Return(None, Default::default()),
            ],
            ..Default::default()
        };
        rescue_undeclared_bindings(&mut func);
        GLOBAL_SYMBOL_CONTEXT.with(|slot| *slot.borrow_mut() = None);
        func.locals
            .iter()
            .map(|binding| binding.name.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(rescued(true, false), vec!["rbx".to_string()]);
    // A global the symbol table does not name is known by its storage.
    assert_eq!(rescued(false, true), vec!["rbx".to_string()]);
    // Control: a name nothing knows as a global is still rescued.
    assert!(rescued(false, false).contains(&"rl_point".to_string()));
}

#[test]
fn rescue_undeclared_bindings_declares_simd_lane_names() {
    let mut func = PreHirFunction {
        name: "f".to_string(),
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("xmm1_wh".to_string()),
                rhs: PreHirExpr::Const(0x1234, int(16)),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("ymm2_db".to_string()),
                rhs: PreHirExpr::Const(0x1234_5678, int(32)),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("zmm3_qword_1".to_string()),
                rhs: PreHirExpr::Const(0x1234_5678, int(64)),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("xmm_register".to_string()),
                rhs: PreHirExpr::Const(0, int(32)),
            },
        ],
        ..Default::default()
    };

    assert!(rescue_undeclared_bindings(&mut func));
    for (name, bits) in [("xmm1_wh", 16), ("ymm2_db", 32), ("zmm3_qword_1", 64)] {
        assert_eq!(
            func.locals
                .iter()
                .find(|binding| binding.name == name)
                .map(|binding| &binding.ty),
            Some(&int(bits)),
            "{name} should be declared with its first assigned type: {:?}",
            func.locals
        );
    }
    assert!(
        !func
            .locals
            .iter()
            .any(|binding| binding.name == "xmm_register"),
        "the SIMD-family spelling without a numeric register index is not a register name"
    );
    assert!(
        func.locals
            .windows(2)
            .all(|pair| pair[0].name <= pair[1].name),
        "rescued declarations must have deterministic name order: {:?}",
        func.locals
    );
    assert!(!rescue_undeclared_bindings(&mut func));
}

#[test]
fn prune_unused_dead_local_bindings_then_rescue_redeclares_write_only_stack_homes() {
    // `local_18 = param_3` with no RHS uses: `prune_unused_dead_local_bindings`
    // alone drops the (now-dead) binding -- keeping it declared indefinitely
    // instead regressed real structuring tests (a stack-resident shadow of a
    // variable heritage had already promoted to a register stuck around long
    // enough to confuse loop-condition folding elsewhere). The matrix_multiply
    // undeclared-identifier bug this was meant to fix is instead closed by
    // `rescue_undeclared_bindings` re-declaring any still-referenced-but-
    // undeclared name at pipeline end (`run_stage_cleanup`'s final pass) --
    // by which point the fold/prune passes that this exception broke have
    // already run, so it can't interfere with them.
    let mut func = PreHirFunction {
        name: "f".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![PreHirBinding {
            name: "param_3".to_string(),
            ty: NirType::Ptr(Box::new(NirType::Int {
                bits: 32,
                signed: false,
            })),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(2)),
            initializer: None,
        }],
        locals: vec![PreHirBinding {
            name: "local_18".to_string(),
            ty: NirType::Ptr(Box::new(NirType::Int {
                bits: 32,
                signed: false,
            })),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::StackOffset(-0x18)),
            initializer: None,
        }],
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("local_18".to_string()),
                rhs: PreHirExpr::Var("param_3".to_string()),
            },
            PreHirStmt::Return(
                Some(PreHirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                Default::default(),
            ),
        ],
        ..Default::default()
    };
    prune_unused_dead_local_bindings(&mut func);
    assert!(
        !func.locals.iter().any(|b| b.name == "local_18"),
        "dead write-only local_18 should be pruned here: {:?}",
        func.locals
    );
    assert!(
        matches!(
            func.body.first(),
            Some(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            }) if name == "local_18"
        ),
        "the (now-orphaned) assign itself must survive pruning -- rescue \
         re-declares it below: {:?}",
        func.body
    );

    rescue_undeclared_bindings(&mut func);
    assert!(
        func.locals.iter().any(|b| b.name == "local_18"),
        "rescue must re-declare local_18 so it's not an undeclared identifier: {:?}",
        func.locals
    );
}

#[test]
fn canonicalize_orphaned_stack_slot_name_renames_binding_and_uses() {
    let mut claimant = stack_binding("local_8_7", -8);
    claimant.initializer = Some(PreHirExpr::Var("local_8_7".to_string()));
    let mut func = PreHirFunction {
        locals: vec![claimant],
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("local_8_7".to_string())),
            Default::default(),
        )],
        ..Default::default()
    };

    assert!(canonicalize_orphaned_stack_slot_names(&mut func));
    assert_eq!(func.locals[0].name, "local_8");
    assert!(matches!(
        func.locals[0].initializer.as_ref(),
        Some(PreHirExpr::Var(name)) if name == "local_8"
    ));
    assert!(matches!(
        func.body.as_slice(),
        [PreHirStmt::Return(Some(PreHirExpr::Var(name)), _)] if name == "local_8"
    ));
}

#[test]
fn canonicalize_orphaned_stack_slot_name_preserves_live_base_collision() {
    let mut func = PreHirFunction {
        locals: vec![stack_binding("local_8", -8), stack_binding("local_8_7", -8)],
        ..Default::default()
    };

    assert!(!canonicalize_orphaned_stack_slot_names(&mut func));
    assert_eq!(
        func.locals
            .iter()
            .map(|binding| binding.name.as_str())
            .collect::<Vec<_>>(),
        vec!["local_8", "local_8_7"]
    );
}

#[test]
fn canonicalize_orphaned_stack_slot_name_preserves_ambiguous_claimants() {
    let mut func = PreHirFunction {
        locals: vec![
            stack_binding("local_8_1", -8),
            stack_binding("local_8_2", -8),
        ],
        ..Default::default()
    };

    assert!(!canonicalize_orphaned_stack_slot_names(&mut func));
    assert_eq!(
        func.locals
            .iter()
            .map(|binding| binding.name.as_str())
            .collect::<Vec<_>>(),
        vec!["local_8_1", "local_8_2"]
    );
}

fn initializer_test_binding(
    name: &str,
    bits: u32,
    initializer: Option<PreHirExpr>,
) -> PreHirBinding {
    PreHirBinding {
        name: name.to_string(),
        ty: NirType::Int {
            bits,
            signed: false,
        },
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer,
    }
}

fn cast_of(name: &str, bits: u32) -> PreHirExpr {
    PreHirExpr::Cast {
        ty: NirType::Int {
            bits,
            signed: false,
        },
        expr: Box::new(PreHirExpr::Var(name.to_string())),
    }
}

fn returning(name: &str, locals: Vec<PreHirBinding>) -> PreHirFunction {
    PreHirFunction {
        name: "f".to_string(),
        locals,
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Var(name.to_string())),
            Default::default(),
        )],
        ..PreHirFunction::default()
    }
}

fn local_names(func: &PreHirFunction) -> Vec<&str> {
    func.locals.iter().map(|b| b.name.as_str()).collect()
}

/// A binding whose only reader is another binding's initializer is live: the
/// subvariable-flow narrowing declares `x_sub32 = (uint)x` and rewrites every
/// body read of `x` onto `x_sub32`, leaving `x` read only by that initializer.
#[test]
fn prune_unused_temp_bindings_keeps_a_binding_read_by_an_initializer() {
    let mut func = returning(
        "xVar1_sub32",
        vec![
            initializer_test_binding("xVar1", 64, None),
            initializer_test_binding("xVar1_sub32", 32, Some(cast_of("xVar1", 32))),
        ],
    );

    prune_unused_temp_bindings(&mut func);

    assert_eq!(local_names(&func), vec!["xVar1", "xVar1_sub32"]);
}

/// A chain: `xVar2` is read only by `xVar1`'s initializer, and `xVar1` is
/// itself read by nothing, so it goes, and `xVar2` goes with it. A single pass
/// that counted initializer reads from every binding would keep `xVar2`.
#[test]
fn prune_unused_temp_bindings_drops_a_chain_read_only_by_pruned_initializers() {
    let mut func = returning(
        "xVar9",
        vec![
            initializer_test_binding("xVar2", 64, None),
            initializer_test_binding("xVar1", 32, Some(cast_of("xVar2", 32))),
            initializer_test_binding("xVar9", 32, None),
        ],
    );

    assert!(prune_unused_temp_bindings(&mut func));

    assert_eq!(local_names(&func), vec!["xVar9"]);
}

/// The dead-local sweep has the same body-only count and the same blind spot.
#[test]
fn prune_unused_dead_local_bindings_keeps_a_binding_read_by_an_initializer() {
    let mut func = returning(
        "xVar1_sub32",
        vec![
            initializer_test_binding("local_20", 64, None),
            initializer_test_binding("xVar1_sub32", 32, Some(cast_of("local_20", 32))),
        ],
    );

    prune_unused_dead_local_bindings(&mut func);

    assert_eq!(local_names(&func), vec!["local_20", "xVar1_sub32"]);
}

/// PowerPC `r1` is the stack pointer: like x86 `rsp`, a body that still names
/// it gets no register binding for it, while `r3` does.
#[test]
fn ppc_r1_is_not_declared_as_a_register_binding() {
    let mut func = PreHirFunction {
        name: "f".to_string(),
        calling_convention: CallingConvention::PowerPc32,
        abi_register_names: AbiRegisterNames {
            stack_pointer: vec!["r1".to_owned()],
            frame_pointer: vec!["r31".to_owned()],
            return_values: vec!["r3".to_owned()],
            ..AbiRegisterNames::default()
        },
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("r3".to_string()),
                rhs: PreHirExpr::Var("r1".to_string()),
            },
            PreHirStmt::Return(Some(PreHirExpr::Var("r3".to_string())), Default::default()),
        ],
        ..Default::default()
    };
    assert!(rescue_undeclared_bindings(&mut func));
    let declared: Vec<&str> = func.locals.iter().map(|b| b.name.as_str()).collect();
    assert!(declared.contains(&"r3"), "{declared:?}");
    assert!(!declared.contains(&"r1"), "{declared:?}");
}
