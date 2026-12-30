use fission_core::CallingConvention;
use fission_midend_core::ir::{
    NirBindingOrigin, NirType, SsaDynamicGuard, SsaDynamicGuardKind, SsaGuardRangePrecision,
    SsaMemoryEffect, SsaMemoryRegion, SsaMemoryStorageKey, SsaOpSite,
};
use fission_midend_normalize::{
    AliasAnalysisContext, AliasQueryStats, AliasResult, ByteInterval, EscapeStatus,
    MemoryAddressSpace, MemoryObjectId, OffsetPrecision, PreHirFunction, PreHirStmt,
    apply_redundant_load_elimination, global_opt::apply_dead_store_elimination,
    memory::apply_memory_heritage,
};
use fission_midend_prehir::ir::{PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirLValue};
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

fn u16_ty() -> NirType {
    NirType::Int {
        bits: 16,
        signed: false,
    }
}

fn u32_ty() -> NirType {
    NirType::Int {
        bits: 32,
        signed: false,
    }
}

fn f32_ty() -> NirType {
    NirType::Float { bits: 32 }
}

fn u64_ty() -> NirType {
    NirType::Int {
        bits: 64,
        signed: false,
    }
}

fn ptr_to(ty: NirType) -> NirType {
    NirType::Ptr(Box::new(ty))
}

fn binding(
    name: &str,
    ty: NirType,
    origin: Option<NirBindingOrigin>,
    initializer: Option<PreHirExpr>,
) -> PreHirBinding {
    PreHirBinding {
        name: name.to_string(),
        ty,
        surface_type_name: None,
        origin,
        initializer,
    }
}

fn base_func(
    is_64bit: bool,
    params: Vec<PreHirBinding>,
    locals: Vec<PreHirBinding>,
    body: Vec<PreHirStmt>,
) -> PreHirFunction {
    PreHirFunction {
        name: "alias_test".to_string(),
        params,
        locals,
        body,
        calling_convention: CallingConvention::default(),
        is_64bit,
        ..Default::default()
    }
}

fn deref_store(ptr: PreHirExpr, ty: NirType, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Deref {
            ptr: Box::new(ptr),
            ty,
        },
        rhs,
    }
}

fn load_into(var: &str, ptr: PreHirExpr, ty: NirType) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(var.to_string()),
        rhs: PreHirExpr::Load {
            ptr: Box::new(ptr),
            ty,
        },
    }
}

#[test]
fn object_identity_and_alias_survive_arbitrary_variable_renaming() {
    let make = |a: &str, b: &str| {
        base_func(
            true,
            vec![],
            vec![
                binding(
                    a,
                    u32_ty(),
                    Some(NirBindingOrigin::StackOffset(-0x10)),
                    None,
                ),
                binding(
                    b,
                    u32_ty(),
                    Some(NirBindingOrigin::StackOffset(-0x0c)),
                    None,
                ),
                binding("v1", u32_ty(), Some(NirBindingOrigin::Temp), None),
                binding("v2", u32_ty(), Some(NirBindingOrigin::Temp), None),
            ],
            vec![
                load_into("v1", PreHirExpr::AddressOfLocal(a.to_string()), u32_ty()),
                deref_store(
                    PreHirExpr::AddressOfLocal(b.to_string()),
                    u32_ty(),
                    PreHirExpr::Const(77, u32_ty()),
                ),
                load_into("v2", PreHirExpr::AddressOfLocal(a.to_string()), u32_ty()),
                PreHirStmt::Return(Some(PreHirExpr::Var("v2".to_string())), Default::default()),
            ],
        )
    };

    let mut f_orig = make("local_10", "local_c");
    let mut f_renamed = make("renamed_slot_alpha", "renamed_slot_beta");

    {
        let c1 = AliasAnalysisContext::for_function(&f_orig);
        let c2 = AliasAnalysisContext::for_function(&f_renamed);
        let d1_a = c1.describe_load(&PreHirExpr::AddressOfLocal("local_10".into()), &u32_ty());
        let d1_b = c1.describe_deref(&PreHirExpr::AddressOfLocal("local_c".into()), &u32_ty());
        let d2_a = c2.describe_load(
            &PreHirExpr::AddressOfLocal("renamed_slot_alpha".into()),
            &u32_ty(),
        );
        let d2_b = c2.describe_deref(
            &PreHirExpr::AddressOfLocal("renamed_slot_beta".into()),
            &u32_ty(),
        );

        assert_eq!(d1_a.address_space, MemoryAddressSpace::StackFrame);
        assert_eq!(d1_a.object, MemoryObjectId::StackFrame);
        assert_eq!(d2_a.object, MemoryObjectId::StackFrame);
        assert_eq!(
            d1_a.interval,
            Some(ByteInterval {
                start: -16,
                end_exclusive: -12
            })
        );
        assert_eq!(d2_a.interval, d1_a.interval);
        assert_eq!(d1_b.interval, d2_b.interval);
        assert_eq!(c1.alias(&d1_a, &d1_b), AliasResult::NoAlias);
        assert_eq!(c2.alias(&d2_a, &d2_b), AliasResult::NoAlias);
    }

    assert!(apply_redundant_load_elimination(&mut f_orig));
    assert!(apply_redundant_load_elimination(&mut f_renamed));
    assert_eq!(
        f_orig.body[2],
        load_into(
            "v2",
            PreHirExpr::AddressOfLocal("local_10".into()),
            u32_ty()
        )
        .into_var_fallback("v1")
    );
    assert_eq!(
        f_renamed.body[2],
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("v2".to_string()),
            rhs: PreHirExpr::Var("v1".to_string()),
        }
    );
}

trait StmtTestExt {
    fn into_var_fallback(self, v: &str) -> PreHirStmt;
}
impl StmtTestExt for PreHirStmt {
    fn into_var_fallback(self, v: &str) -> PreHirStmt {
        match self {
            PreHirStmt::Assign { lhs, .. } => PreHirStmt::Assign {
                origin: Default::default(),
                lhs,
                rhs: PreHirExpr::Var(v.to_string()),
            },
            other => other,
        }
    }
}

#[test]
fn cross_slot_frame_offsets_classify_must_partial_and_no_alias() {
    let func = base_func(
        true,
        vec![],
        vec![
            binding(
                "slot16",
                u64_ty(),
                Some(NirBindingOrigin::StackOffset(-16)),
                None,
            ),
            binding(
                "slot12",
                u32_ty(),
                Some(NirBindingOrigin::StackOffset(-12)),
                None,
            ),
            binding(
                "out_arg",
                u32_ty(),
                Some(NirBindingOrigin::OutgoingArgSlot(0)),
                None,
            ),
        ],
        vec![],
    );
    let ctx = AliasAnalysisContext::for_function(&func);

    let s16_plus_4 = ctx.describe_load(
        &PreHirExpr::PtrOffset {
            base: Box::new(PreHirExpr::AddressOfLocal("slot16".into())),
            offset: 4,
        },
        &u32_ty(),
    );
    let s12_plus_0 = ctx.describe_load(&PreHirExpr::AddressOfLocal("slot12".into()), &u32_ty());
    let s16_plus_2 = ctx.describe_deref(
        &PreHirExpr::PtrOffset {
            base: Box::new(PreHirExpr::AddressOfLocal("slot16".into())),
            offset: 2,
        },
        &u32_ty(),
    );
    let s16_plus_0 = ctx.describe_load(&PreHirExpr::AddressOfLocal("slot16".into()), &u32_ty());
    let out0 = ctx.describe_load(&PreHirExpr::AddressOfLocal("out_arg".into()), &u32_ty());

    assert_eq!(ctx.alias(&s16_plus_4, &s12_plus_0), AliasResult::MustAlias);
    assert_eq!(
        ctx.alias(&s16_plus_2, &s12_plus_0),
        AliasResult::PartialAlias
    );
    assert_eq!(ctx.alias(&s16_plus_0, &s12_plus_0), AliasResult::NoAlias);
    assert_eq!(ctx.alias(&s16_plus_0, &out0), AliasResult::NoAlias);
}

#[test]
fn spelling_alone_never_proves_stack_locality_or_disjointness() {
    let mut func = base_func(
        true,
        vec![binding(
            "param_1",
            ptr_to(u32_ty()),
            Some(NirBindingOrigin::ParamIndex(0)),
            None,
        )],
        vec![
            binding("local_18", ptr_to(u32_ty()), None, None),
            binding(
                "stack_20",
                ptr_to(u32_ty()),
                Some(NirBindingOrigin::Temp),
                None,
            ),
            binding(
                "local_10",
                ptr_to(u32_ty()),
                Some(NirBindingOrigin::StackOffset(-0x10)),
                Some(PreHirExpr::Var("param_1".into())),
            ),
            binding("r1", u32_ty(), Some(NirBindingOrigin::Temp), None),
            binding("r2", u32_ty(), Some(NirBindingOrigin::Temp), None),
        ],
        vec![
            load_into("r1", PreHirExpr::Var("local_18".into()), u32_ty()),
            load_into("r2", PreHirExpr::Var("local_18".into()), u32_ty()),
        ],
    );

    let ctx = AliasAnalysisContext::for_function(&func);
    let d_local_prefix = ctx.describe_load(&PreHirExpr::Var("local_18".into()), &u32_ty());
    let d_stack_prefix = ctx.describe_load(&PreHirExpr::Var("stack_20".into()), &u32_ty());
    let d_spilled = ctx.describe_load(&PreHirExpr::Var("local_10".into()), &u32_ty());
    let d_param = ctx.describe_load(&PreHirExpr::Var("param_1".into()), &u32_ty());

    assert_eq!(d_local_prefix.object, MemoryObjectId::Unknown);
    assert_eq!(d_stack_prefix.object, MemoryObjectId::Unknown);
    assert!(!d_local_prefix.is_rle_cacheable());
    assert!(!d_stack_prefix.is_rle_cacheable());
    assert_eq!(
        d_spilled.object,
        MemoryObjectId::ParameterBase { param_index: 0 }
    );
    assert!(d_spilled.through_pointer_value);
    assert_eq!(ctx.alias(&d_local_prefix, &d_param), AliasResult::MayAlias);
    assert_eq!(
        ctx.alias(&d_local_prefix, &d_stack_prefix),
        AliasResult::MayAlias
    );
    assert_eq!(ctx.alias(&d_spilled, &d_param), AliasResult::MustAlias);

    // RLE must NOT cache or eliminate loads through un-proven `"local_18"`.
    assert!(!apply_redundant_load_elimination(&mut func));
    assert!(matches!(
        &func.body[1],
        PreHirStmt::Assign {
            rhs: PreHirExpr::Load { .. },
            ..
        }
    ));
}

#[test]
fn pointer_copies_spills_escapes_globals_and_no_strict_aliasing() {
    let func = base_func(
        true,
        vec![
            binding(
                "p_int",
                ptr_to(u32_ty()),
                Some(NirBindingOrigin::ParamIndex(0)),
                None,
            ),
            binding(
                "p_float",
                ptr_to(f32_ty()),
                Some(NirBindingOrigin::ParamIndex(1)),
                None,
            ),
            binding(
                "pp",
                ptr_to(ptr_to(u32_ty())),
                Some(NirBindingOrigin::ParamIndex(2)),
                None,
            ),
        ],
        vec![
            // Below `esc`, whose address escapes, and so out of its reach.
            binding(
                "a",
                u32_ty(),
                Some(NirBindingOrigin::StackOffset(-32)),
                None,
            ),
            // Above it: `sink` may see `esc` and this as one object.
            binding(
                "after_esc",
                u32_ty(),
                Some(NirBindingOrigin::StackOffset(-12)),
                None,
            ),
            binding(
                "esc",
                u32_ty(),
                Some(NirBindingOrigin::StackOffset(-16)),
                None,
            ),
            binding("alloc_x", u32_ty(), None, None),
            binding("alloc_y", u32_ty(), None, None),
            binding(
                "spilled_ptr",
                ptr_to(u32_ty()),
                Some(NirBindingOrigin::StackOffset(-24)),
                None,
            ),
            binding(
                "p_copy",
                ptr_to(u32_ty()),
                Some(NirBindingOrigin::Temp),
                None,
            ),
            binding(
                "p_trans",
                ptr_to(u32_ty()),
                Some(NirBindingOrigin::Temp),
                None,
            ),
            binding(
                "p_deref",
                ptr_to(u32_ty()),
                Some(NirBindingOrigin::Temp),
                None,
            ),
            binding("i", u32_ty(), Some(NirBindingOrigin::Temp), None),
        ],
        vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("p_copy".into()),
                rhs: PreHirExpr::AddressOfLocal("a".into()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("p_trans".into()),
                rhs: PreHirExpr::AddressOfLocal("esc".into()),
            },
            // Transitive escape through call argument
            PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "sink".into(),
                    args: vec![PreHirExpr::Var("p_trans".into())],
                    ty: NirType::Unknown,
                },
                Default::default(),
            ),
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("p_deref".into()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("pp".into())),
                    ty: ptr_to(u32_ty()),
                },
            },
        ],
    );

    let ctx = AliasAnalysisContext::for_function(&func);

    // 1. Pointer copy traces to `&a` (AddressTakenLocal, NOT Escaped)
    let direct_a = ctx.describe_load(&PreHirExpr::AddressOfLocal("a".into()), &u32_ty());
    let via_p_copy = ctx.describe_deref(&PreHirExpr::Var("p_copy".into()), &u32_ty());
    assert_eq!(direct_a.escape, EscapeStatus::AddressTakenLocal);
    let after_esc = PreHirExpr::AddressOfLocal("after_esc".into());
    let after_esc = ctx.describe_load(&after_esc, &u32_ty());
    assert_eq!(after_esc.escape, EscapeStatus::Escaped);
    assert!(via_p_copy.through_pointer_value);
    assert_eq!(ctx.alias(&direct_a, &via_p_copy), AliasResult::MustAlias);

    // 2. Transitive escape `&esc -> p_trans -> sink(p_trans)` marks `esc` Escaped
    let d_esc = ctx.describe_load(&PreHirExpr::AddressOfLocal("esc".into()), &u32_ty());
    assert_eq!(d_esc.escape, EscapeStatus::Escaped);
    assert!(!d_esc.is_rle_cacheable());

    // 3. Pointer-to-pointer `p_deref = *pp` stays Unknown / MayAlias
    let d_p_deref = ctx.describe_load(&PreHirExpr::Var("p_deref".into()), &u32_ty());
    assert_eq!(d_p_deref.object, MemoryObjectId::Unknown);
    assert_eq!(ctx.alias(&d_p_deref, &d_esc), AliasResult::MayAlias);

    // 4. Spilled pointer accessed via FieldAccess / Index / arithmetic -> Unknown pointee, not its own stack slot
    let spilled_field =
        ctx.describe_field_access(&PreHirExpr::Var("spilled_ptr".into()), 4, &u32_ty());
    let spilled_own_slot = ctx.describe_load(
        &PreHirExpr::AddressOfLocal("spilled_ptr".into()),
        &ptr_to(u32_ty()),
    );
    assert_eq!(spilled_field.object, MemoryObjectId::Unknown);
    assert_eq!(
        ctx.alias(&spilled_field, &spilled_own_slot),
        AliasResult::MayAlias
    );

    // 5. No source-language strict aliasing between distinct parameter pointers of different types
    let p_int = ctx.describe_load(&PreHirExpr::Var("p_int".into()), &u32_ty());
    let p_float = ctx.describe_load(&PreHirExpr::Var("p_float".into()), &f32_ty());
    assert!(!p_int.assumptions.strict_aliasing_assumed);
    assert!(!p_int.assumptions.distinct_params_noalias_assumed);
    assert_eq!(ctx.alias(&p_int, &p_float), AliasResult::MayAlias);

    // Same parameter at disjoint fields IS NoAlias
    let p_int_f0 = ctx.describe_field_access(&PreHirExpr::Var("p_int".into()), 0, &u32_ty());
    let p_int_f4 = ctx.describe_field_access(&PreHirExpr::Var("p_int".into()), 4, &u32_ty());
    let p_int_dyn = ctx.describe_index_access(
        &PreHirExpr::Var("p_int".into()),
        &PreHirExpr::Var("i".into()),
        &u32_ty(),
    );
    assert_eq!(ctx.alias(&p_int_f0, &p_int_f4), AliasResult::NoAlias);
    assert_eq!(ctx.alias(&p_int_f0, &p_int_dyn), AliasResult::MayAlias);

    // 6. Distinct non-escaping LocalAllocation objects are NoAlias; distinct globals are MayAlias;
    // non-escaping stack vs global is NoAlias.
    let ax = ctx.describe_load(&PreHirExpr::AddressOfLocal("alloc_x".into()), &u32_ty());
    let ay = ctx.describe_load(&PreHirExpr::AddressOfLocal("alloc_y".into()), &u32_ty());
    let g1 = ctx.describe_load(&PreHirExpr::AddressOfGlobal("g1".into()), &u32_ty());
    let g2 = ctx.describe_load(&PreHirExpr::AddressOfGlobal("g2".into()), &u32_ty());
    let g1_4 = ctx.describe_load(
        &PreHirExpr::PtrOffset {
            base: Box::new(PreHirExpr::AddressOfGlobal("g1".into())),
            offset: 4,
        },
        &u32_ty(),
    );
    assert_eq!(ctx.alias(&ax, &ay), AliasResult::NoAlias);
    assert_eq!(ctx.alias(&g1, &g2), AliasResult::MayAlias);
    assert_eq!(ctx.alias(&g1, &g1_4), AliasResult::NoAlias);
    assert_eq!(ctx.alias(&ax, &g1), AliasResult::NoAlias);

    // 7. Unknown type or zero-size aggregate stays MayAlias even on same location
    let a_unknown = ctx.describe_load(&PreHirExpr::AddressOfLocal("a".into()), &NirType::Unknown);
    let a_zero = ctx.describe_aggregate_copy(&PreHirExpr::AddressOfLocal("a".into()), 0);
    assert_eq!(ctx.alias(&a_unknown, &direct_a), AliasResult::MayAlias);
    assert_eq!(ctx.alias(&a_zero, &direct_a), AliasResult::MayAlias);
}

#[test]
fn architecture_width_modular_wraparound_and_revision_mismatch() {
    let mut f32 = base_func(
        false,
        vec![],
        vec![binding(
            "slot4",
            u32_ty(),
            Some(NirBindingOrigin::StackOffset(-8)),
            None,
        )],
        vec![],
    );
    let ctx32 = AliasAnalysisContext::for_function(&f32);
    let ram_ok_a = ctx32.describe_load(&PreHirExpr::Const(0x40_4000, u32_ty()), &u32_ty());
    let ram_ok_b = ctx32.describe_load(&PreHirExpr::Const(0x40_4004, u32_ty()), &u32_ty());
    let ram_wrap = ctx32.describe_load(&PreHirExpr::Const(0xffff_fffe, u32_ty()), &u32_ty());
    let ram_lo = ctx32.describe_load(&PreHirExpr::Const(0x0000_0000, u32_ty()), &u16_ty());

    assert_eq!(ctx32.pointer_bytes(), 4);
    assert_eq!(ctx32.alias(&ram_ok_a, &ram_ok_b), AliasResult::NoAlias);
    // 0xfffffffe + 4 wraps the 32-bit address space -> must downgrade to Unknown/MayAlias
    assert_eq!(ram_wrap.precision, OffsetPrecision::Unknown);
    assert_eq!(ctx32.alias(&ram_wrap, &ram_lo), AliasResult::MayAlias);

    // Revision mismatch check
    f32.locals.push(binding("extra", u32_ty(), None, None));
    let ctx32_next = AliasAnalysisContext::for_function(&f32);
    assert_ne!(ctx32.revision(), ctx32_next.revision());
    let d_new = ctx32_next.describe_load(&PreHirExpr::AddressOfLocal("slot4".into()), &u32_ty());
    assert!(ctx32_next.try_alias(&ram_ok_a, &d_new).is_err());
    assert_eq!(ctx32_next.alias(&ram_ok_a, &d_new), AliasResult::MayAlias);
}

#[test]
fn ssa_memory_facts_and_dynamic_guards_integrate_under_validated_correspondence() {
    let func = base_func(
        true,
        vec![],
        vec![binding(
            "s16",
            u32_ty(),
            Some(NirBindingOrigin::StackOffset(-16)),
            None,
        )],
        vec![],
    );
    let ctx = AliasAnalysisContext::for_function(&func);
    let s16_desc = ctx.describe_load(&PreHirExpr::AddressOfLocal("s16".into()), &u32_ty());

    // Matching SsaMemoryStorageKey -> StackFrame[-16, -12) -> MustAlias
    let ssa_key = SsaMemoryStorageKey {
        region: SsaMemoryRegion::Stack,
        space_id: 1,
        offset: -16,
        size: 4,
    };
    let ssa_desc = ctx
        .descriptor_from_ssa_memory_storage(&ssa_key, 8)
        .expect("valid 64-bit SSA stack key");
    assert_eq!(ctx.alias(&s16_desc, &ssa_desc), AliasResult::MustAlias);
    // Mismatched pointer width fails closed
    assert!(
        ctx.descriptor_from_ssa_memory_storage(&ssa_key, 4)
            .is_none()
    );

    let mk_guard =
        |min: i128, max: Option<i128>, prec: SsaGuardRangePrecision, reg| SsaDynamicGuard {
            site: SsaOpSite { block: 0, op: 0 },
            kind: SsaDynamicGuardKind::Store,
            effect: SsaMemoryEffect::Write,
            region: reg,
            space_id: Some(1),
            minimum_offset: min,
            maximum_offset_exclusive: max,
            step: 1,
            precision: prec,
            call_target: None,
            call_effect_source: None,
        };

    let disjoint_guard = mk_guard(
        -32,
        Some(-16),
        SsaGuardRangePrecision::Bounded,
        Some(SsaMemoryRegion::Stack),
    );
    let partial_guard = mk_guard(
        -20,
        Some(-14),
        SsaGuardRangePrecision::Bounded,
        Some(SsaMemoryRegion::Stack),
    );
    let exact_guard = mk_guard(
        -16,
        Some(-12),
        SsaGuardRangePrecision::Exact,
        Some(SsaMemoryRegion::Stack),
    );
    let unbounded_guard = mk_guard(
        -32,
        None,
        SsaGuardRangePrecision::Bounded,
        Some(SsaMemoryRegion::Stack),
    );
    let unknown_region_guard = mk_guard(-32, Some(-16), SsaGuardRangePrecision::Bounded, None);

    assert_eq!(
        ctx.alias_with_ssa_dynamic_guard(&s16_desc, &disjoint_guard, 8),
        AliasResult::NoAlias
    );
    assert_eq!(
        ctx.alias_with_ssa_dynamic_guard(&s16_desc, &partial_guard, 8),
        AliasResult::PartialAlias
    );
    assert_eq!(
        ctx.alias_with_ssa_dynamic_guard(&s16_desc, &exact_guard, 8),
        AliasResult::MustAlias
    );
    assert_eq!(
        ctx.alias_with_ssa_dynamic_guard(&s16_desc, &unbounded_guard, 8),
        AliasResult::MayAlias
    );
    assert_eq!(
        ctx.alias_with_ssa_dynamic_guard(&s16_desc, &unknown_region_guard, 8),
        AliasResult::MayAlias
    );
    assert_eq!(
        ctx.alias_with_ssa_dynamic_guard(&s16_desc, &disjoint_guard, 4),
        AliasResult::MayAlias
    );
}

// ── Independent Concrete PreHIR Byte-Memory Interpreter Oracle ──────────────

struct ConcreteState {
    vars: HashMap<String, i64>,
    mem: BTreeMap<i64, u8>,
    frame_addrs: HashMap<String, i64>,
}

impl ConcreteState {
    fn write_bytes(&mut self, addr: i64, val: i64, size: u32) {
        let bytes = val.to_le_bytes();
        for i in 0..(size.min(8) as usize) {
            self.mem.insert(addr + i as i64, bytes[i]);
        }
    }

    fn read_bytes(&self, addr: i64, size: u32) -> i64 {
        let mut buf = [0u8; 8];
        for i in 0..(size.min(8) as usize) {
            buf[i] = *self.mem.get(&(addr + i as i64)).unwrap_or(&0);
        }
        match size {
            1 => i64::from(buf[0]),
            2 => i64::from(u16::from_le_bytes([buf[0], buf[1]])),
            4 => i64::from(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])),
            _ => i64::from_le_bytes(buf),
        }
    }

    fn eval(&self, expr: &PreHirExpr) -> i64 {
        match expr {
            PreHirExpr::Var(n) => *self.vars.get(n).unwrap_or(&0),
            PreHirExpr::AddressOfLocal(n) => *self
                .frame_addrs
                .get(n)
                .unwrap_or_else(|| panic!("missing frame addr for {n}")),
            PreHirExpr::Const(v, _) => *v,
            PreHirExpr::Cast { expr, .. } => self.eval(expr),
            PreHirExpr::PtrOffset { base, offset } => self.eval(base) + *offset,
            PreHirExpr::FieldAccess {
                base, offset, ty, ..
            } => {
                let addr = self.eval(base) + i64::from(*offset);
                self.read_bytes(addr, ty_size(ty))
            }
            PreHirExpr::Index {
                base,
                index,
                elem_ty,
            } => {
                let sz = ty_size(elem_ty);
                let addr = self.eval(base) + self.eval(index) * i64::from(sz);
                self.read_bytes(addr, sz)
            }
            PreHirExpr::Load { ptr, ty } => {
                let addr = self.eval(ptr);
                self.read_bytes(addr, ty_size(ty))
            }
            PreHirExpr::Binary { op, lhs, rhs, .. } => {
                let l = self.eval(lhs);
                let r = self.eval(rhs);
                match op {
                    PreHirBinaryOp::Add => l.wrapping_add(r),
                    PreHirBinaryOp::Sub => l.wrapping_sub(r),
                    PreHirBinaryOp::Mul => l.wrapping_mul(r),
                    _ => panic!("unsupported binary op {op:?}"),
                }
            }
            other => panic!("unsupported expr {other:?}"),
        }
    }

    fn exec_stmts(&mut self, stmts: &[PreHirStmt]) -> Option<i64> {
        for stmt in stmts {
            match stmt {
                PreHirStmt::Assign { lhs, rhs, .. } => {
                    let val = self.eval(rhs);
                    match lhs {
                        PreHirLValue::Var(n) => {
                            self.vars.insert(n.clone(), val);
                        }
                        PreHirLValue::Deref { ptr, ty } => {
                            let addr = self.eval(ptr);
                            self.write_bytes(addr, val, ty_size(ty));
                        }
                        PreHirLValue::FieldAccess {
                            base, offset, ty, ..
                        } => {
                            let addr = self.eval(base) + i64::from(*offset);
                            self.write_bytes(addr, val, ty_size(ty));
                        }
                        PreHirLValue::Index {
                            base,
                            index,
                            elem_ty,
                        } => {
                            let sz = ty_size(elem_ty);
                            let addr = self.eval(base) + self.eval(index) * i64::from(sz);
                            self.write_bytes(addr, val, sz);
                        }
                    }
                }
                PreHirStmt::Return(Some(e), _) => return Some(self.eval(e)),
                PreHirStmt::Block(body) => {
                    if let Some(r) = self.exec_stmts(body) {
                        return Some(r);
                    }
                }
                other => panic!("unsupported stmt {other:?}"),
            }
        }
        None
    }
}

fn ty_size(ty: &NirType) -> u32 {
    match ty {
        NirType::Int { bits, .. } | NirType::Float { bits } => bits.div_ceil(8),
        NirType::Ptr(_) => 8,
        NirType::Bool => 1,
        _ => 4,
    }
}

fn run_concrete(
    func: &PreHirFunction,
    param_vals: &[(&str, i64)],
    init_mem: &[(i64, u8)],
) -> (Option<i64>, BTreeMap<i64, u8>) {
    let frame_base: i64 = 0x7fff_0000;
    let frame_addrs = func
        .locals
        .iter()
        .filter_map(|local| match local.origin {
            Some(NirBindingOrigin::StackOffset(off)) => {
                Some((local.name.clone(), frame_base + off))
            }
            _ => None,
        })
        .collect();
    let mut state = ConcreteState {
        vars: param_vals
            .iter()
            .map(|&(name, val)| (name.to_string(), val))
            .collect(),
        mem: init_mem.iter().copied().collect(),
        frame_addrs,
    };
    // A binding's initializer is a declaration: it runs before the body.
    let declarations = func
        .locals
        .iter()
        .filter_map(|local| Some((&local.name, local.initializer.as_ref()?)));
    for (name, init) in declarations {
        let value = state.eval(init);
        state.vars.insert(name.clone(), value);
    }
    let ret = state.exec_stmts(&func.body);
    (ret, state.mem)
}

#[test]
fn concrete_execution_oracle_confirms_rle_soundness_across_pointer_copy_partial_overlap_and_aliasing_params()
 {
    // Case A: pointer copy overwrites stack slot (`p = &slot_a; *p = 0x5566;`)
    // plus overlapping 2-byte write (`slot_a + 2 = 0x7788`). RLE must NOT keep stale v1.
    let orig_a = base_func(
        true,
        vec![],
        vec![
            binding(
                "slot_a",
                u32_ty(),
                Some(NirBindingOrigin::StackOffset(-0x10)),
                None,
            ),
            binding(
                "slot_b",
                u32_ty(),
                Some(NirBindingOrigin::StackOffset(-0x08)),
                None,
            ),
            binding("p", ptr_to(u32_ty()), Some(NirBindingOrigin::Temp), None),
            binding("v1", u32_ty(), Some(NirBindingOrigin::Temp), None),
            binding("v2", u32_ty(), Some(NirBindingOrigin::Temp), None),
            binding("v3", u32_ty(), Some(NirBindingOrigin::Temp), None),
        ],
        vec![
            deref_store(
                PreHirExpr::AddressOfLocal("slot_a".into()),
                u32_ty(),
                PreHirExpr::Const(0x1122_3344, u32_ty()),
            ),
            deref_store(
                PreHirExpr::AddressOfLocal("slot_b".into()),
                u32_ty(),
                PreHirExpr::Const(9, u32_ty()),
            ),
            load_into("v1", PreHirExpr::AddressOfLocal("slot_a".into()), u32_ty()),
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("p".into()),
                rhs: PreHirExpr::AddressOfLocal("slot_a".into()),
            },
            deref_store(
                PreHirExpr::Var("p".into()),
                u32_ty(),
                PreHirExpr::Const(0x0000_5566, u32_ty()),
            ),
            load_into("v2", PreHirExpr::AddressOfLocal("slot_a".into()), u32_ty()),
            // Partial overlapping 2-byte store at slot_a + 2
            deref_store(
                PreHirExpr::PtrOffset {
                    base: Box::new(PreHirExpr::AddressOfLocal("slot_a".into())),
                    offset: 2,
                },
                u16_ty(),
                PreHirExpr::Const(0x7788, u16_ty()),
            ),
            load_into("v3", PreHirExpr::AddressOfLocal("slot_a".into()), u32_ty()),
            PreHirStmt::Return(
                Some(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("v2".into())),
                    rhs: Box::new(PreHirExpr::Var("v3".into())),
                    ty: u32_ty(),
                }),
                Default::default(),
            ),
        ],
    );
    let mut opt_a = orig_a.clone();
    apply_redundant_load_elimination(&mut opt_a);
    let before = run_concrete(&orig_a, &[], &[]);
    let after = run_concrete(&opt_a, &[], &[]);
    assert_eq!(before, after);
    assert_eq!(before.0, Some(0x0000_5566 + 0x7788_5566));

    // Case B: renamed disjoint stack write leaves cached load valid and concrete execution identical
    let orig_b = base_func(
        true,
        vec![],
        vec![
            binding(
                "alpha",
                u32_ty(),
                Some(NirBindingOrigin::StackOffset(-0x10)),
                None,
            ),
            binding(
                "beta",
                u32_ty(),
                Some(NirBindingOrigin::StackOffset(-0x0c)),
                None,
            ),
            binding("v1", u32_ty(), Some(NirBindingOrigin::Temp), None),
            binding("v2", u32_ty(), Some(NirBindingOrigin::Temp), None),
        ],
        vec![
            deref_store(
                PreHirExpr::AddressOfLocal("alpha".into()),
                u32_ty(),
                PreHirExpr::Const(100, u32_ty()),
            ),
            load_into("v1", PreHirExpr::AddressOfLocal("alpha".into()), u32_ty()),
            deref_store(
                PreHirExpr::AddressOfLocal("beta".into()),
                u32_ty(),
                PreHirExpr::Const(200, u32_ty()),
            ),
            load_into("v2", PreHirExpr::AddressOfLocal("alpha".into()), u32_ty()),
            PreHirStmt::Return(
                Some(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("v1".into())),
                    rhs: Box::new(PreHirExpr::Var("v2".into())),
                    ty: u32_ty(),
                }),
                Default::default(),
            ),
        ],
    );
    let mut opt_b = orig_b.clone();
    assert!(apply_redundant_load_elimination(&mut opt_b));
    assert_eq!(
        run_concrete(&orig_b, &[], &[]),
        run_concrete(&opt_b, &[], &[])
    );

    // Case C: aliasing parameter pointers passed equal addresses `(q0 = 0x2000, q1 = 0x2000)`
    let orig_c = base_func(
        true,
        vec![
            binding(
                "q0",
                ptr_to(u32_ty()),
                Some(NirBindingOrigin::ParamIndex(0)),
                None,
            ),
            binding(
                "q1",
                ptr_to(f32_ty()),
                Some(NirBindingOrigin::ParamIndex(1)),
                None,
            ),
        ],
        vec![
            binding("x1", u32_ty(), Some(NirBindingOrigin::Temp), None),
            binding("x2", u32_ty(), Some(NirBindingOrigin::Temp), None),
        ],
        vec![
            deref_store(
                PreHirExpr::Var("q0".into()),
                u32_ty(),
                PreHirExpr::Const(10, u32_ty()),
            ),
            load_into("x1", PreHirExpr::Var("q0".into()), u32_ty()),
            deref_store(
                PreHirExpr::Var("q1".into()),
                f32_ty(),
                PreHirExpr::Const(42, f32_ty()),
            ),
            load_into("x2", PreHirExpr::Var("q0".into()), u32_ty()),
            PreHirStmt::Return(Some(PreHirExpr::Var("x2".into())), Default::default()),
        ],
    );
    let mut opt_c = orig_c.clone();
    assert!(!apply_redundant_load_elimination(&mut opt_c));
    assert_eq!(
        run_concrete(&orig_c, &[("q0", 0x2000), ("q1", 0x2000)], &[]),
        run_concrete(&opt_c, &[("q0", 0x2000), ("q1", 0x2000)], &[])
    );
    assert_eq!(
        run_concrete(&opt_c, &[("q0", 0x2000), ("q1", 0x2000)], &[]).0,
        Some(42)
    );
}

#[test]
fn alias_query_precision_unknown_rate_and_timing_report() {
    let func = base_func(
        true,
        vec![
            binding(
                "p0",
                ptr_to(u32_ty()),
                Some(NirBindingOrigin::ParamIndex(0)),
                None,
            ),
            binding(
                "p1",
                ptr_to(u32_ty()),
                Some(NirBindingOrigin::ParamIndex(1)),
                None,
            ),
        ],
        vec![
            binding(
                "s0",
                u64_ty(),
                Some(NirBindingOrigin::StackOffset(-16)),
                None,
            ),
            binding(
                "s1",
                u32_ty(),
                Some(NirBindingOrigin::StackOffset(-12)),
                None,
            ),
            binding("unk", ptr_to(u32_ty()), None, None),
        ],
        vec![],
    );

    let start = Instant::now();
    let ctx = AliasAnalysisContext::for_function(&func);
    let descriptors = [
        ctx.describe_load(&PreHirExpr::AddressOfLocal("s0".into()), &u64_ty()),
        ctx.describe_load(&PreHirExpr::AddressOfLocal("s0".into()), &u32_ty()),
        ctx.describe_load(
            &PreHirExpr::PtrOffset {
                base: Box::new(PreHirExpr::AddressOfLocal("s0".into())),
                offset: 4,
            },
            &u32_ty(),
        ),
        ctx.describe_load(&PreHirExpr::AddressOfLocal("s1".into()), &u32_ty()),
        ctx.describe_load(&PreHirExpr::Var("p0".into()), &u32_ty()),
        ctx.describe_load(&PreHirExpr::Var("p1".into()), &u32_ty()),
        ctx.describe_load(&PreHirExpr::AddressOfGlobal("g_a".into()), &u32_ty()),
        ctx.describe_load(&PreHirExpr::Var("unk".into()), &u32_ty()),
    ];

    let mut stats = AliasQueryStats::default();
    for lhs in &descriptors {
        for rhs in &descriptors {
            let _ = ctx.alias_with_stats(lhs, rhs, &mut stats);
        }
    }
    let elapsed = start.elapsed();

    assert_eq!(stats.queries, 64);
    assert!(stats.no_alias > 0);
    assert!(stats.may_alias > 0);
    assert!(stats.partial_alias > 0);
    assert!(stats.must_alias > 0);
    assert_eq!(stats.revision_mismatches, 0);
    assert!(stats.unknown_rate() < 0.25);
    eprintln!(
        "canonical_alias stats: queries={} no_alias={} may_alias={} partial_alias={} must_alias={} unknown_rate={:.3} elapsed={:?}",
        stats.queries,
        stats.no_alias,
        stats.may_alias,
        stats.partial_alias,
        stats.must_alias,
        stats.unknown_rate(),
        elapsed
    );
}

/// `*(u64*)&local_10` reads the slot; `*local_10` reads whatever the value
/// held in the slot points to. A bare `Var` is the held value, never the slot,
/// so the two must not alias and RLE must not forward one to the other. The
/// verdict must not depend on the recovered type of the slot.
fn slot_versus_pointee_func(slot_ty: NirType) -> PreHirFunction {
    base_func(
        true,
        vec![],
        vec![
            binding(
                "local_10",
                slot_ty,
                Some(NirBindingOrigin::StackOffset(-0x10)),
                None,
            ),
            binding("v1", u64_ty(), None, None),
            binding("v2", u64_ty(), None, None),
        ],
        vec![
            load_into(
                "v1",
                PreHirExpr::AddressOfLocal("local_10".into()),
                u64_ty(),
            ),
            load_into("v2", PreHirExpr::Var("local_10".into()), u64_ty()),
        ],
    )
}

fn assert_slot_and_pointee_are_distinct(slot_ty: NirType) {
    let func = slot_versus_pointee_func(slot_ty);
    let ctx = AliasAnalysisContext::for_function(&func);
    let slot = ctx.describe_load(&PreHirExpr::AddressOfLocal("local_10".into()), &u64_ty());
    let pointee = ctx.describe_load(&PreHirExpr::Var("local_10".into()), &u64_ty());
    assert_ne!(ctx.alias(&slot, &pointee), AliasResult::MustAlias);
    assert_ne!(ctx.alias(&pointee, &slot), AliasResult::MustAlias);

    let mut rewritten = func.clone();
    apply_redundant_load_elimination(&mut rewritten);
    let PreHirStmt::Assign { rhs, .. } = &rewritten.body[1] else {
        panic!()
    };
    assert!(
        matches!(rhs, PreHirExpr::Load { .. }),
        "the pointee load must not be forwarded from the slot load: {rhs:?}"
    );
}

#[test]
fn pointer_typed_frame_slot_and_its_pointee_are_not_must_alias() {
    assert_slot_and_pointee_are_distinct(ptr_to(u64_ty()));
}

#[test]
fn int_typed_frame_slot_and_its_pointee_are_not_must_alias() {
    assert_slot_and_pointee_are_distinct(u64_ty());
}

#[test]
fn describe_var_access_maps_named_locals_into_canonical_frame_coordinates() {
    let func = base_func(
        true,
        vec![binding(
            "p0",
            ptr_to(u32_ty()),
            Some(NirBindingOrigin::ParamIndex(0)),
            None,
        )],
        vec![
            binding(
                "local_10",
                u64_ty(),
                Some(NirBindingOrigin::StackOffset(-0x10)),
                None,
            ),
            binding(
                "local_c",
                u32_ty(),
                Some(NirBindingOrigin::StackOffset(-0xc)),
                None,
            ),
            binding(
                "local_18",
                u32_ty(),
                Some(NirBindingOrigin::StackOffset(-0x18)),
                None,
            ),
            binding(
                "local_unk",
                NirType::Unknown,
                Some(NirBindingOrigin::StackOffset(-0x20)),
                None,
            ),
            binding(
                "out0",
                u32_ty(),
                Some(NirBindingOrigin::OutgoingArgSlot(0)),
                None,
            ),
            binding("tmp", u32_ty(), Some(NirBindingOrigin::Temp), None),
        ],
        vec![],
    );

    let ctx = AliasAnalysisContext::for_function(&func);
    let local_c_var = ctx.describe_var_access("local_c").expect("stack-backed");
    let local_10_var = ctx.describe_var_access("local_10").expect("stack-backed");
    let local_18_var = ctx.describe_var_access("local_18").expect("stack-backed");
    let local_unk_var = ctx.describe_var_access("local_unk").expect("stack-backed");
    let out0_var = ctx.describe_var_access("out0").expect("outgoing arg");

    let local_10_plus_4 = ctx.describe_load(
        &PreHirExpr::PtrOffset {
            base: Box::new(PreHirExpr::AddressOfLocal("local_10".into())),
            offset: 4,
        },
        &u32_ty(),
    );

    assert_eq!(
        ctx.alias(&local_c_var, &local_10_plus_4),
        AliasResult::MustAlias
    );
    assert_eq!(
        ctx.alias(&local_10_var, &local_10_plus_4),
        AliasResult::PartialAlias
    );
    assert_eq!(
        ctx.alias(&local_18_var, &local_10_plus_4),
        AliasResult::NoAlias
    );
    assert_eq!(
        ctx.alias(&local_unk_var, &local_10_plus_4),
        AliasResult::MayAlias
    );
    assert_eq!(ctx.alias(&out0_var, &local_10_plus_4), AliasResult::NoAlias);
    assert!(ctx.describe_var_access("tmp").is_none());
    assert!(ctx.describe_var_access("p0").is_none());
    assert!(ctx.describe_var_access("missing").is_none());
}

#[test]
fn overlapping_stack_locals_propagate_escape_status_deterministically() {
    let func = base_func(
        true,
        vec![],
        vec![
            binding(
                "local_10",
                u64_ty(),
                Some(NirBindingOrigin::StackOffset(-0x10)),
                None,
            ),
            binding(
                "local_c",
                u32_ty(),
                Some(NirBindingOrigin::StackOffset(-0xc)),
                None,
            ),
            binding(
                "local_18",
                u32_ty(),
                Some(NirBindingOrigin::StackOffset(-0x18)),
                None,
            ),
        ],
        vec![PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "escape_ptr".into(),
                args: vec![PreHirExpr::AddressOfLocal("local_c".into())],
                ty: NirType::Unknown,
            },
            Default::default(),
        )],
    );

    let ctx = AliasAnalysisContext::for_function(&func);
    let d_10 = ctx.describe_load(&PreHirExpr::AddressOfLocal("local_10".into()), &u64_ty());
    let d_c = ctx.describe_load(&PreHirExpr::AddressOfLocal("local_c".into()), &u32_ty());
    let d_18 = ctx.describe_load(&PreHirExpr::AddressOfLocal("local_18".into()), &u32_ty());

    assert_eq!(d_c.escape, EscapeStatus::Escaped);
    assert_eq!(d_10.escape, EscapeStatus::Escaped);
    assert_eq!(d_18.escape, EscapeStatus::NonEscaping);
}

// ── An address held in a binding initializer ────────────────────────────────

/// The slot pass rewrites `*(&buf + 16)` to `*slot` and leaves the address in
/// the declaration of `slot`. From then on the body names that address nowhere,
/// while every access through `slot` still reaches `buf`.
fn frame_with_alias(alias_offset: i64, body: Vec<PreHirStmt>) -> PreHirFunction {
    let frame = NirType::Aggregate {
        size: 40,
        fields: vec![],
    };
    let address = PreHirExpr::Cast {
        ty: ptr_to(u64_ty()),
        expr: Box::new(PreHirExpr::PtrOffset {
            base: Box::new(PreHirExpr::AddressOfLocal("buf".into())),
            offset: alias_offset,
        }),
    };
    base_func(
        true,
        vec![
            binding("p", u64_ty(), None, None),
            binding("i", u64_ty(), None, None),
        ],
        vec![
            binding(
                "buf",
                frame,
                Some(NirBindingOrigin::StackOffset(-0x30)),
                None,
            ),
            binding("slot", ptr_to(u64_ty()), None, Some(address)),
        ],
        body,
    )
}

fn buf_at(offset: i64) -> PreHirExpr {
    PreHirExpr::PtrOffset {
        base: Box::new(PreHirExpr::AddressOfLocal("buf".into())),
        offset,
    }
}

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_string())
}

fn returns(expr: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Return(Some(expr), Default::default())
}

fn load_through_slot() -> PreHirExpr {
    PreHirExpr::Load {
        ptr: Box::new(var("slot")),
        ty: u64_ty(),
    }
}

const PARAMS: [(&str, i64); 2] = [("p", 0x1122_3344_5566_7788), ("i", 1)];

fn assert_heritage_preserves_the_result(mut func: PreHirFunction, expected: i64) {
    assert_eq!(run_concrete(&func, &PARAMS, &[]).0, Some(expected), "input");
    apply_memory_heritage(&mut func);
    assert_eq!(
        run_concrete(&func, &PARAMS, &[]).0,
        Some(expected),
        "after heritage: {:#?}",
        func.body
    );
}

#[test]
fn heritage_keeps_a_narrow_store_read_through_an_initializer_alias() {
    // *slot = p; *(u32 *)(&buf + 20) = 0; return *slot;
    let func = frame_with_alias(
        16,
        vec![
            deref_store(var("slot"), u64_ty(), var("p")),
            deref_store(buf_at(20), u32_ty(), PreHirExpr::Const(0, u32_ty())),
            returns(load_through_slot()),
        ],
    );
    assert_heritage_preserves_the_result(func, 0x5566_7788);
}

#[test]
fn heritage_keeps_a_store_read_by_indexing_an_initializer_alias() {
    // *(u64 *)(&buf + 8) = p; return slot[i];
    let func = frame_with_alias(
        0,
        vec![
            deref_store(buf_at(8), u64_ty(), var("p")),
            returns(PreHirExpr::Index {
                base: Box::new(var("slot")),
                index: Box::new(var("i")),
                elem_ty: u64_ty(),
            }),
        ],
    );
    assert_heritage_preserves_the_result(func, PARAMS[0].1);
}

#[test]
fn dead_store_elimination_keeps_a_store_a_callee_reads_through_an_initializer_alias() {
    // *(u32 *)(&buf + 20) = 0; use(slot);
    let store = deref_store(buf_at(20), u32_ty(), PreHirExpr::Const(0, u32_ty()));
    let mut func = frame_with_alias(
        16,
        vec![
            store.clone(),
            PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "use".into(),
                    args: vec![var("slot")],
                    ty: u32_ty(),
                },
                Default::default(),
            ),
        ],
    );
    apply_dead_store_elimination(&mut func);
    assert_eq!(func.body.first(), Some(&store), "{:#?}", func.body);
}

#[test]
fn heritage_still_promotes_a_slot_no_initializer_addresses() {
    // `slot` holds the address of another object: *(u64 *)(&buf + 8) = p;
    let mut func = frame_with_alias(
        0,
        vec![
            deref_store(buf_at(8), u64_ty(), var("p")),
            returns(var("p")),
        ],
    );
    func.locals.push(binding(
        "other",
        u64_ty(),
        // Above `buf`, so its address reaches nothing of `buf`.
        Some(NirBindingOrigin::StackOffset(-0x08)),
        None,
    ));
    func.locals[1].initializer = Some(PreHirExpr::AddressOfLocal("other".into()));
    assert!(apply_memory_heritage(&mut func), "{:#?}", func.body);
    assert!(
        matches!(
            func.body.first(),
            Some(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(_),
                ..
            })
        ),
        "{:#?}",
        func.body
    );
}
