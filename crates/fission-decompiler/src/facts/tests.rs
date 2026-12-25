use super::call_arity::{collect_raw_call_arities, unique_call_target_addrs_by_name};
use super::type_context::build_base_nir_type_context_uncached;
use super::{
    build_nir_call_param_rules, build_nir_call_result_facts,
    build_nir_import_call_prototype_summaries, direct_callee_instruction_limit,
    direct_callee_preview_options, direct_callee_stable_prefix_instruction_limit,
    expose_preview_callsite_copy_sources, merge_nir_function_hints,
    merge_preview_argument_register_writes, merge_preview_pointer_evidence,
    record_interprocedural_arity_facts, record_unambiguous_register_type_hint,
    resolve_nir_struct_name, summarize_modified_argument_register_slots,
    summarize_preview_callee_effects,
};
use crate::{
    CallEdgeKind, CallEffectSummarySource, CallTargetProvenance, CallTargetRef,
    NirCallEffectSummary, NirCallPointerPointee, NirCallPrototypeSummary, NirFunctionHints,
    NirTypeContext, PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode,
};
use fission_core::CallingConvention;
use fission_loader::loader::types::{
    DataBuffer, DwarfFrameBase, DwarfFunctionInfo, DwarfLocation, DwarfParamInfo,
    LoadedBinaryBuilder,
};
use fission_midend_normalize::prelude::{
    NirBindingOrigin, NirType, PreHirBinding, PreHirExpr, PreHirFunction, PreHirLValue, PreHirStmt,
    pre_hir_function_expr_nodes_fit_budget,
};
use fission_pcode::UseropClass;
use fission_pcode::midend::cspec::register_namer_for_abi;
use fission_signatures::win_types::WindowsStructures;
use fission_static::analysis::decomp::facts::FactStore;
use std::collections::{BTreeSet, HashMap, HashSet};

fn type_context_with_call_target(addr: u64, name: &str) -> NirTypeContext {
    let mut ctx = NirTypeContext::default();
    ctx.call_targets.insert(addr, name.to_string());
    ctx
}

#[test]
fn transitive_no_return_is_recorded_under_the_symbol_the_renderer_prints() {
    let named_addr = 0x401146;
    let anonymous_addr = 0x401200;
    let refs = HashMap::from([(
        named_addr,
        CallTargetRef {
            address: Some(named_addr),
            symbol: "die".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    )]);
    // A later-resolved symbol must not be overwritten by the default entry.
    let mut result = HashMap::from([(
        "die".to_string(),
        NirCallEffectSummary {
            source: Some(CallEffectSummarySource::CallTargetRef),
            ..NirCallEffectSummary::default()
        },
    )]);

    super::record_transitive_no_return(&mut result, &refs, [named_addr, anonymous_addr]);

    for key in ["die", "sub_401146", "sub_401200"] {
        assert_eq!(result[key].may_exit, Some(true), "{key}");
        assert_eq!(
            result[key].source,
            Some(CallEffectSummarySource::TransitiveNoReturnAnalysis),
            "{key}"
        );
    }
    assert_eq!(result.len(), 3);
}

#[test]
fn explicit_dwarf_variadic_marker_survives_prototype_and_hint_merging() {
    let address = 0x401000;
    let mut binary = LoadedBinaryBuilder::new(
        "variadic-helper.exe".to_string(),
        DataBuffer::Heap(Vec::new()),
    )
    .format("PE")
    .arch_spec("x86:LE:64:default")
    .entry_point(address)
    .image_base(0x400000)
    .is_64bit(true)
    .build()
    .expect("build variadic helper fixture");
    let debug = DwarfFunctionInfo {
        address,
        name: "defined_helper".to_string(),
        return_type: Some("void".to_string()),
        params: vec![DwarfParamInfo {
            byte_size: None,
            name: "format".to_string(),
            type_name: "const char *".to_string(),
            location: DwarfLocation::Unknown,
        }],
        variadic: true,
        local_vars: Vec::new(),
        frame_base: DwarfFrameBase::Unknown,
        size: 0,
    };
    binary.dwarf_functions = std::sync::Arc::new(HashMap::from([(address, debug.clone())]));

    let summaries = super::build_nir_call_prototype_summaries(&HashMap::new(), &binary);
    let summary = &summaries["defined_helper"];
    assert_eq!(summary.min_arity, 1);
    assert_eq!(summary.variadic_fixed_arity, Some(1));
    assert_eq!(summary.locked_exact_arity, None);

    let structural = NirFunctionHints {
        param_names: (1..=4).map(|index| format!("param_{index}")).collect(),
        param_type_names: HashMap::from([
            (1, "unsigned long long".to_string()),
            (2, "unsigned long long".to_string()),
            (3, "unsigned long long".to_string()),
        ]),
        ..Default::default()
    };
    let hints = super::merge_nir_function_hints(
        super::nir_hints_from_debug_function(&debug, &binary),
        Some(&structural),
    )
    .expect("declaration metadata should produce function hints");
    assert_eq!(hints.variadic_fixed_arity, Some(1));
    assert_eq!(hints.param_names, ["format"]);
    assert!(hints.param_type_names.keys().all(|index| *index == 0));
}

/// Two debug-info functions share a name with different arities. The
/// name-keyed summary used to keep whichever `HashMap` iteration reached
/// first, so the arity of every call to the name changed between runs.
/// Each fresh `HashMap` has fresh random keys, so rebuilding many times
/// in one process exposes the order dependence.
#[test]
fn same_named_debug_functions_summarise_in_address_order() {
    let debug = |address: u64, arity: usize| DwarfFunctionInfo {
        address,
        name: "primary".to_string(),
        return_type: Some("int".to_string()),
        params: (0..arity)
            .map(|index| DwarfParamInfo {
                byte_size: None,
                name: format!("p{index}"),
                type_name: "int".to_string(),
                location: DwarfLocation::Unknown,
            })
            .collect(),
        variadic: false,
        local_vars: Vec::new(),
        frame_base: DwarfFrameBase::Unknown,
        size: 0,
    };
    let arities = (0..64)
        .map(|_| {
            let mut binary = LoadedBinaryBuilder::new(
                "shared-name.elf".to_string(),
                DataBuffer::Heap(Vec::new()),
            )
            .format("ELF")
            .arch_spec("x86:LE:64:default")
            .entry_point(0x535a)
            .is_64bit(true)
            .build()
            .expect("build shared-name fixture");
            binary.dwarf_functions = std::sync::Arc::new(HashMap::from([
                (0x535a, debug(0x535a, 4)),
                (0x18a83, debug(0x18a83, 1)),
            ]));
            let summaries = super::build_nir_call_prototype_summaries(&HashMap::new(), &binary);
            summaries["primary"].locked_exact_arity
        })
        .collect::<BTreeSet<_>>();

    assert_eq!(arities, BTreeSet::from([Some(4)]));
}

/// Summaries are keyed by the *sanitized* name, so two spellings that differ
/// in the loader (`primary(token, val, op, noeval)` from a demangled or
/// prototype-bearing symbol, `primary` from a plain one) collide on one
/// key. The winner must be chosen by address, not by `HashMap` order: the
/// lowest-addressed DWARF function (first insert wins) and the
/// highest-addressed user signature (later `insert` overwrites).
#[test]
fn sanitized_name_collisions_summarise_in_address_order() {
    let debug = |address: u64, name: &str, arity: usize| DwarfFunctionInfo {
        address,
        name: name.to_string(),
        return_type: Some("int".to_string()),
        params: (0..arity)
            .map(|index| DwarfParamInfo {
                byte_size: None,
                name: format!("p{index}"),
                type_name: "int".to_string(),
                location: DwarfLocation::Unknown,
            })
            .collect(),
        variadic: false,
        local_vars: Vec::new(),
        frame_base: DwarfFrameBase::Unknown,
        size: 0,
    };
    let signature = |arity: usize| fission_loader::loader::types::UserSignature {
        return_type: Some("int".to_string()),
        param_types: vec!["int".to_string(); arity],
        param_names: Vec::new(),
    };
    let outcomes = (0..64)
        .map(|_| {
            let mut binary = LoadedBinaryBuilder::new(
                "sanitized-collision.elf".to_string(),
                DataBuffer::Heap(Vec::new()),
            )
            .format("ELF")
            .arch_spec("x86:LE:64:default")
            .entry_point(0x535a)
            .is_64bit(true)
            .add_function(fission_loader::loader::types::FunctionInfo {
                name: "helper(int, int)".to_string(),
                address: 0x7000,
                ..Default::default()
            })
            .add_function(fission_loader::loader::types::FunctionInfo {
                name: "helper".to_string(),
                address: 0x9000,
                ..Default::default()
            })
            .build()
            .expect("build sanitized-collision fixture");
            binary.dwarf_functions = std::sync::Arc::new(HashMap::from([
                (0x535a, debug(0x535a, "primary(token, val, op, noeval)", 4)),
                (0x18a83, debug(0x18a83, "primary", 1)),
            ]));
            binary.user_signatures =
                HashMap::from([(0x7000, signature(2)), (0x9000, signature(3))]);
            let summaries = super::build_nir_call_prototype_summaries(&HashMap::new(), &binary);
            (
                summaries["primary"].locked_exact_arity,
                summaries["helper"].locked_exact_arity,
            )
        })
        .collect::<BTreeSet<_>>();

    assert_eq!(outcomes, BTreeSet::from([(Some(4), Some(3))]));
}

/// `__set_thread_area` of `x64_xor_gate_o2.elf` is `mov rsi, rdi; ...;
/// syscall; ret`, sixteen bytes in a stripped image that gives it no size.
/// Every path of it was lifted, so its argument count is proven; before,
/// only a body that filled its sized window counted, and the caller's
/// `call` printed `__set_thread_area()` with the register it passed (`ptr`)
/// left out.
#[test]
fn a_callee_the_symbol_table_gives_no_size_still_proves_its_arity() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-causal/fixtures/x64_xor_gate_o2.elf");
    let binary = fission_loader::loader::LoadedBinary::from_file(&path)
        .unwrap_or_else(|e| panic!("load committed fixture {}: {e}", path.display()));
    let target = 0x100191c;
    assert_eq!(
        binary.function_at_exact(target).map(|f| f.size),
        Some(0),
        "the premise: the fixture's symbol table gives the callee no size"
    );
    let mut ctx = NirTypeContext::default();
    let facts = super::build_preview_callee_summaries(
        &binary,
        target,
        "__set_thread_area",
        &mut ctx,
        0,
        &mut Vec::new(),
    )
    .expect("callee summary");
    let (_, prototype) = facts.summaries.expect("within budget");
    let prototype = prototype.expect("a prototype");
    assert!(
        prototype.proven_min_arity == Some(1) || prototype.locked_exact_arity == Some(1),
        "{prototype:?}"
    );
}

#[test]
fn direct_callee_budget_covers_each_bounded_byte() {
    assert_eq!(direct_callee_instruction_limit(1), 32);
    assert_eq!(direct_callee_instruction_limit(117), 117);
    assert_eq!(direct_callee_instruction_limit(420), 420);
    assert_eq!(direct_callee_instruction_limit(4096), 512);
    assert_eq!(direct_callee_stable_prefix_instruction_limit(117), 32);
    assert_eq!(direct_callee_stable_prefix_instruction_limit(420), 105);
}

#[test]
fn direct_callee_prototype_previews_force_linear_structuring() {
    let mut base = crate::NirRenderOptions::default();
    base.force_linear_structuring = false;

    assert!(direct_callee_preview_options(&base).force_linear_structuring);
}

#[test]
fn typed_preview_expr_budget_counts_nested_nodes() {
    let ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let func = PreHirFunction {
        body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Binary {
                op: fission_midend_normalize::prelude::PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Const(1, ty.clone())),
                rhs: Box::new(PreHirExpr::Const(2, ty.clone())),
                ty,
            }),
            Default::default(),
        )],
        ..Default::default()
    };

    assert!(pre_hir_function_expr_nodes_fit_budget(&func, 3));
    assert!(!pre_hir_function_expr_nodes_fit_budget(&func, 2));
}

#[test]
fn preview_reapplies_call_contract_after_run_copy_exposes_source() {
    let uint64 = NirType::Int {
        bits: 64,
        signed: false,
    };
    let mut callee = PreHirFunction {
        name: "callee".to_string(),
        params: vec![PreHirBinding {
            name: "param_1".to_string(),
            ty: uint64.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![
            PreHirBinding {
                name: "xVar1".to_string(),
                ty: uint64.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
            PreHirBinding {
                name: "local_8".to_string(),
                ty: uint64.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::StackOffset(-8)),
                initializer: None,
            },
        ],
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("xVar1".to_string()),
                rhs: PreHirExpr::Const(0, uint64.clone()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("xVar1".to_string()),
                rhs: PreHirExpr::Var("param_1".to_string()),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("local_8".to_string()),
                rhs: PreHirExpr::Var("xVar1".to_string()),
            },
            PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "strlen".to_string(),
                    args: vec![PreHirExpr::Var("local_8".to_string())],
                    ty: uint64,
                },
                Default::default(),
            ),
        ],
        ..Default::default()
    };

    // The ordinary callsite pass cannot cross a reused PreHIR name.
    assert!(fission_midend_normalize::apply_callsite_type_prop_pass(
        &mut callee
    ));
    assert!(callee.params[0].surface_type_name.is_none());

    // Run-local propagation proves which definition reaches this call,
    // exposes the source formal, and lets the same exact contract apply.
    assert!(expose_preview_callsite_copy_sources(&mut callee));
    assert_eq!(callee.params[0].surface_type_name.as_deref(), Some("char*"));
}

#[test]
fn stable_prefix_only_supplements_missing_pointer_evidence() {
    let concrete = NirCallPointerPointee::Int {
        bits: 64,
        signed: true,
    };
    let mut complete = NirCallPrototypeSummary {
        param_exceeds_stack_slot: Vec::new(),
        min_arity: 2,
        max_arity: 2,
        locked_exact_arity: Some(2),
        proven_min_arity: None,
        variadic_fixed_arity: None,
        returns_void: false,
        param_pointer_pointees: vec![None, Some(concrete.clone())],
        param_surface_type_names: vec![None, Some("long*".to_string())],
    };
    let supplemental = NirCallPrototypeSummary {
        param_exceeds_stack_slot: Vec::new(),
        min_arity: 3,
        max_arity: 3,
        locked_exact_arity: Some(3),
        proven_min_arity: None,
        variadic_fixed_arity: None,
        returns_void: false,
        param_pointer_pointees: vec![
            Some(NirCallPointerPointee::Unknown),
            Some(NirCallPointerPointee::Unknown),
            Some(NirCallPointerPointee::Unknown),
        ],
        param_surface_type_names: vec![
            Some("char*".to_string()),
            Some("void*".to_string()),
            Some("char*".to_string()),
        ],
    };

    merge_preview_pointer_evidence(&mut complete, supplemental);

    assert_eq!(complete.max_arity, 2);
    assert_eq!(complete.locked_exact_arity, Some(2));
    assert_eq!(
        complete.param_pointer_pointees,
        vec![Some(NirCallPointerPointee::Unknown), Some(concrete)]
    );
    assert_eq!(
        complete.param_surface_type_names,
        vec![Some("char*".to_string()), Some("long*".to_string())]
    );
}

#[test]
fn exact_void_signature_marks_abi_result_as_non_source() {
    let call_targets = HashMap::from([(
        0x401000,
        CallTargetRef {
            address: Some(0x401000),
            symbol: "free".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    )]);

    let facts = build_nir_call_result_facts(&call_targets);
    assert_eq!(facts.get("free"), Some(&false));
}

#[test]
fn imported_prototypes_transport_exact_but_not_variadic_arity() {
    let call_targets = HashMap::from([
        (
            0x401000,
            CallTargetRef {
                address: Some(0x401000),
                symbol: "fstat".to_string(),
                provenance: CallTargetProvenance::Import,
                edge_kind: CallEdgeKind::Import,
                confidence: 255,
            },
        ),
        (
            0x402000,
            CallTargetRef {
                address: Some(0x402000),
                symbol: "printf".to_string(),
                provenance: CallTargetProvenance::Import,
                edge_kind: CallEdgeKind::Import,
                confidence: 255,
            },
        ),
        (
            0x403000,
            CallTargetRef {
                address: Some(0x403000),
                symbol: "open".to_string(),
                provenance: CallTargetProvenance::Import,
                edge_kind: CallEdgeKind::Import,
                confidence: 255,
            },
        ),
    ]);

    let summaries = build_nir_import_call_prototype_summaries(&call_targets, true);
    assert_eq!(summaries["fstat"].locked_exact_arity, Some(2));
    assert_eq!(summaries["fstat"].variadic_fixed_arity, None);
    assert_eq!(summaries["printf"].locked_exact_arity, None);
    assert_eq!(summaries["printf"].variadic_fixed_arity, Some(1));
    assert_eq!(summaries["open"].locked_exact_arity, None);
    assert_eq!(summaries["open"].variadic_fixed_arity, Some(2));
}

#[test]
fn direct_internal_symbol_does_not_receive_import_prototype() {
    let call_targets = HashMap::from([(
        0x401000,
        CallTargetRef {
            address: Some(0x401000),
            symbol: "fstat".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 224,
        },
    )]);

    assert!(build_nir_import_call_prototype_summaries(&call_targets, true).is_empty());
}

fn raw_hir_calling(callee_name: &str, arg_count: usize) -> fission_pcode::PreHirFunction {
    use fission_pcode::{NirType, PreHirExpr, PreHirStmt};
    let args = (0..arg_count)
        .map(|i| PreHirExpr::Const(i as i64, NirType::Unknown))
        .collect();
    fission_pcode::PreHirFunction {
        body: vec![PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: callee_name.to_string(),
                args,
                ty: NirType::Unknown,
            },
            Default::default(),
        )],
        ..Default::default()
    }
}

#[test]
fn observed_variadic_call_arity_does_not_seed_a_fixed_signature() {
    let mut facts = FactStore::default();
    let mut ctx = type_context_with_call_target(0x401000, "fprintf");
    ctx.call_target_refs.insert(
        0x401000,
        CallTargetRef {
            address: Some(0x401000),
            symbol: "fprintf".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );
    let raw_hir = raw_hir_calling("fprintf", 7);

    record_interprocedural_arity_facts(&mut facts, &ctx, &raw_hir, 0x400000);

    assert!(facts.structuring_hints(0x401000).is_none());

    let mut unannotated_facts = FactStore::default();
    let unannotated_ctx = type_context_with_call_target(0x401000, "fprintf");
    record_interprocedural_arity_facts(
        &mut unannotated_facts,
        &unannotated_ctx,
        &raw_hir,
        0x400000,
    );
    assert!(unannotated_facts.structuring_hints(0x401000).is_none());
}

#[test]
fn records_observed_arity_for_resolved_callee() {
    let mut facts = FactStore::default();
    let ctx = type_context_with_call_target(0x401000, "target_fn");
    let raw_hir = raw_hir_calling("target_fn", 3);

    record_interprocedural_arity_facts(&mut facts, &ctx, &raw_hir, 0x400000);

    let hints = facts.structuring_hints(0x401000).expect("hints recorded");
    assert_eq!(hints.param_names.len(), 3);
}

#[test]
fn skips_zero_arity() {
    let mut facts = FactStore::default();
    let ctx = type_context_with_call_target(0x401000, "target_fn");
    let raw_hir = raw_hir_calling("target_fn", 0);

    record_interprocedural_arity_facts(&mut facts, &ctx, &raw_hir, 0x400000);

    assert!(facts.structuring_hints(0x401000).is_none());
}

#[test]
fn skips_unresolved_callee_name() {
    let mut facts = FactStore::default();
    let ctx = type_context_with_call_target(0x401000, "target_fn");
    let raw_hir = raw_hir_calling("some_other_fn", 2);

    record_interprocedural_arity_facts(&mut facts, &ctx, &raw_hir, 0x400000);

    assert!(facts.structuring_hints(0x401000).is_none());
}

#[test]
fn skips_self_recursive_call() {
    let mut facts = FactStore::default();
    // The function being built (0x400000) calls itself.
    let ctx = type_context_with_call_target(0x400000, "self_fn");
    let raw_hir = raw_hir_calling("self_fn", 4);

    record_interprocedural_arity_facts(&mut facts, &ctx, &raw_hir, 0x400000);

    assert!(facts.structuring_hints(0x400000).is_none());
}

#[test]
fn debug_hints_keep_precedence_over_structuring_overlay() {
    let debug = crate::NirFunctionHints {
        param_names: vec!["debug_name".into()],
        param_type_names: HashMap::from([(0, "int".into())]),
        register_local_type_names: HashMap::from([(0x20, "long".into())]),
        return_type_name: Some("int".into()),
        ..Default::default()
    };
    let structural = crate::NirFunctionHints {
        param_names: vec!["structural_name".into(), "second".into()],
        param_type_names: HashMap::from([(0, "uint32_t".into()), (1, "char *".into())]),
        register_local_type_names: HashMap::from([
            (0x20, "unsigned long".into()),
            (0x28, "size_t".into()),
        ]),
        return_type_name: Some("uint32_t".into()),
        ..Default::default()
    };

    let merged = merge_nir_function_hints(Some(debug), Some(&structural)).unwrap();
    assert_eq!(merged.param_names, ["debug_name", "second"]);
    assert_eq!(merged.param_type_names[&0], "int");
    assert_eq!(merged.param_type_names[&1], "char *");
    assert_eq!(merged.register_local_type_names[&0x20], "long");
    assert_eq!(merged.register_local_type_names[&0x28], "size_t");
    assert_eq!(merged.return_type_name.as_deref(), Some("int"));
}

#[test]
fn conflicting_register_local_types_are_rejected_for_the_whole_offset() {
    let mut types = HashMap::new();
    let mut conflicts = HashSet::new();

    record_unambiguous_register_type_hint(&mut types, &mut conflicts, 0x20, "int");
    record_unambiguous_register_type_hint(&mut types, &mut conflicts, 0x20, "int");
    assert_eq!(types.get(&0x20).map(String::as_str), Some("int"));

    record_unambiguous_register_type_hint(&mut types, &mut conflicts, 0x20, "char *");
    record_unambiguous_register_type_hint(&mut types, &mut conflicts, 0x20, "int");
    assert!(!types.contains_key(&0x20));
    assert!(conflicts.contains(&0x20));

    record_unambiguous_register_type_hint(&mut types, &mut conflicts, 0x28, "size_t");
    assert_eq!(types.get(&0x28).map(String::as_str), Some("size_t"));
}

// -------------------------------------------------------------------------
// GDT pattern matching: resolve_nir_struct_name
// -------------------------------------------------------------------------

#[test]
fn gdt_pattern_match_lp_prefix_resolves_to_struct() {
    let ws = WindowsStructures::try_new().expect("structures.json must be loadable from workspace");
    assert_eq!(
        resolve_nir_struct_name("PSECURITY_DESCRIPTOR", &ws),
        Some("SECURITY_DESCRIPTOR".to_string()),
        "PSECURITY_DESCRIPTOR -> SECURITY_DESCRIPTOR via P-prefix strip"
    );
}

#[test]
fn gdt_pattern_match_p_prefix_resolves_sid() {
    let ws = WindowsStructures::try_new().expect("structures.json must be loadable from workspace");
    assert_eq!(
        resolve_nir_struct_name("PSID", &ws),
        Some("SID".to_string()),
        "PSID -> SID via P-prefix strip"
    );
}

#[test]
fn gdt_pattern_match_lp_prefix_resolves_critical_section() {
    let ws = WindowsStructures::try_new().expect("structures.json must be loadable from workspace");
    assert_eq!(
        resolve_nir_struct_name("LPCRITICAL_SECTION", &ws),
        Some("CRITICAL_SECTION".to_string()),
        "LPCRITICAL_SECTION -> CRITICAL_SECTION via LP-prefix strip"
    );
}

#[test]
fn gdt_pattern_match_pointer_star_returns_none() {
    let ws = WindowsStructures::try_new().expect("structures.json must be loadable from workspace");
    assert_eq!(
        resolve_nir_struct_name("SECURITY_DESCRIPTOR*", &ws),
        None,
        "pointer-star types must be rejected"
    );
}

#[test]
fn gdt_pattern_match_bare_type_no_prefix_returns_none() {
    let ws = WindowsStructures::try_new().expect("structures.json must be loadable from workspace");
    assert_eq!(
        resolve_nir_struct_name("UINT", &ws),
        None,
        "bare scalar type without LP/P prefix must not match"
    );
}

#[test]
fn gdt_pattern_match_p_prefix_unknown_struct_returns_none() {
    let ws = WindowsStructures::try_new().expect("structures.json must be loadable from workspace");
    assert_eq!(
        resolve_nir_struct_name("PVOID", &ws),
        None,
        "PVOID -> VOID is not a known struct"
    );
}

// -------------------------------------------------------------------------
// GDT pattern matching: build_nir_call_param_rules (end-to-end)
// -------------------------------------------------------------------------

fn make_call_target_refs(entries: &[(u64, &str)]) -> HashMap<u64, CallTargetRef> {
    entries
        .iter()
        .map(|&(addr, name)| {
            (
                addr,
                CallTargetRef {
                    address: Some(addr),
                    symbol: name.to_string(),
                    provenance: CallTargetProvenance::Import,
                    edge_kind: CallEdgeKind::Import,
                    confidence: 255,
                },
            )
        })
        .collect()
}

#[test]
fn gdt_call_param_rules_generated_for_known_win32_api() {
    let refs = make_call_target_refs(&[(0x1000, "AccessCheckAndAuditAlarmA")]);
    let rules = build_nir_call_param_rules(&refs);
    assert!(
        !rules.is_empty(),
        "expected at least one NirCallParamRule for AccessCheckAndAuditAlarmA \
         (has PSECURITY_DESCRIPTOR param)"
    );
    let sd_rule = rules.iter().find(|r| {
        r.callee_name == "AccessCheckAndAuditAlarmA" && r.pointee_alias == "SECURITY_DESCRIPTOR"
    });
    assert!(
        sd_rule.is_some(),
        "expected a rule for SECURITY_DESCRIPTOR param of AccessCheckAndAuditAlarmA"
    );
}

#[test]
fn gdt_call_param_rules_empty_for_unknown_function() {
    let refs = make_call_target_refs(&[(0x2000, "NonExistentFunctionXYZ")]);
    let rules = build_nir_call_param_rules(&refs);
    let matched: Vec<_> = rules
        .iter()
        .filter(|r| r.callee_name == "NonExistentFunctionXYZ")
        .collect();
    assert!(
        matched.is_empty(),
        "unknown function must produce no param rules"
    );
}

#[test]
fn gdt_call_param_rules_no_address_when_not_in_refs() {
    let refs = HashMap::new();
    let rules = build_nir_call_param_rules(&refs);
    let no_addr_rules: Vec<_> = rules
        .iter()
        .filter(|r| r.callee_address.is_none())
        .collect();
    assert!(
        !no_addr_rules.is_empty(),
        "rules without a resolved address must still be emitted for signature-only coverage"
    );
}

fn op(seq_num: u32, opcode: PcodeOpcode) -> PcodeOp {
    PcodeOp {
        seq_num,
        opcode,
        address: 0x401000 + seq_num as u64,
        output: None,
        inputs: Vec::new(),
        asm_mnemonic: None,
    }
}

fn constant_call_op(seq_num: u32, target: u64) -> PcodeOp {
    PcodeOp {
        seq_num,
        opcode: PcodeOpcode::Call,
        address: 0x401000 + seq_num as u64,
        output: None,
        inputs: vec![Varnode::constant(target as i64, 8)],
        asm_mnemonic: None,
    }
}

fn test_pcode(ops: Vec<PcodeOp>) -> PcodeFunction {
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: Vec::new(),
            ops,
        }],
    }
}

#[test]
fn preview_callee_effect_summary_marks_leaf_return_as_non_exiting() {
    let pcode = test_pcode(vec![op(0, PcodeOpcode::Copy), op(1, PcodeOpcode::Return)]);
    let (summary, detail) = summarize_preview_callee_effects(&pcode, &Default::default());
    assert_eq!(summary.reads_memory, Some(false));
    assert_eq!(summary.writes_memory, Some(false));
    assert_eq!(summary.may_call_unknown, Some(false));
    assert_eq!(summary.may_exit, Some(false));
    assert_eq!(detail.return_count, 1);
}

#[test]
fn preview_callee_effect_summary_marks_store_and_nested_call_as_unsafe() {
    let pcode = test_pcode(vec![
        op(0, PcodeOpcode::Load),
        op(1, PcodeOpcode::Store),
        constant_call_op(2, 0x500000),
        op(3, PcodeOpcode::Return),
    ]);
    let (summary, detail) = summarize_preview_callee_effects(&pcode, &Default::default());
    assert_eq!(summary.reads_memory, Some(true));
    assert_eq!(summary.writes_memory, Some(true));
    assert_eq!(summary.may_call_unknown, Some(true));
    assert_eq!(summary.may_exit, None);
    assert_eq!(detail.store_count, 1);
    assert_eq!(detail.call_count, 1);
    assert_eq!(detail.first_store, Some((0x401001, PcodeOpcode::Store)));
    assert_eq!(
        detail.first_call,
        Some((0x401002, Some(0x500000), PcodeOpcode::Call))
    );
}

fn userop(seq_num: u32, index: u32) -> PcodeOp {
    let mut userop = op(seq_num, PcodeOpcode::CallOther);
    userop.inputs = vec![Varnode::constant(index.into(), 4)];
    userop
}

#[test]
fn preview_callee_effect_summary_reads_an_ordered_user_operation_as_a_memory_access() {
    let pcode = test_pcode(vec![userop(0, 3), op(1, PcodeOpcode::Return)]);

    let classes = HashMap::from([(3, UseropClass::Ordered)]);
    let (summary, _) = summarize_preview_callee_effects(&pcode, &classes);
    assert_eq!(summary.reads_memory, Some(true));
    assert_eq!(summary.writes_memory, Some(true));
    assert_eq!(summary.may_call_unknown, Some(false));
    assert_eq!(summary.may_exit, Some(false));

    let (summary, _) = summarize_preview_callee_effects(&pcode, &Default::default());
    assert_eq!(summary.may_call_unknown, Some(true));
    assert_eq!(summary.may_exit, Some(true));
}

#[test]
fn preview_callee_register_effect_survives_an_ordered_user_operation() {
    let mut register_namer = register_namer_for_abi(CallingConvention::WindowsX64);
    register_namer.int_param_offsets = vec![0x08, 0x10];
    let mut rcx_write = op(0, PcodeOpcode::Copy);
    rcx_write.output = Some(Varnode {
        space_id: 1,
        offset: 0x08,
        size: 8,
        is_constant: false,
        constant_val: 0,
    });
    let leaf = test_pcode(vec![rcx_write, userop(1, 3), op(2, PcodeOpcode::Return)]);
    let slots = |classes: &HashMap<u32, UseropClass>| {
        summarize_modified_argument_register_slots(&leaf, &register_namer, classes, true)
    };

    assert_eq!(
        slots(&HashMap::from([(3, UseropClass::Ordered)])),
        Some(vec![0])
    );
    assert_eq!(slots(&HashMap::new()), None);
}

#[test]
fn preview_callee_register_effect_requires_complete_leaf_control_flow() {
    let mut register_namer = register_namer_for_abi(CallingConvention::WindowsX64);
    register_namer.int_param_offsets = vec![0x08, 0x10, 0x80, 0x88];
    let mut rcx_write = op(0, PcodeOpcode::Copy);
    rcx_write.output = Some(Varnode {
        space_id: 1,
        offset: 0x08,
        size: 8,
        is_constant: false,
        constant_val: 0,
    });
    let mut r8_write = op(1, PcodeOpcode::IntAdd);
    r8_write.output = Some(Varnode {
        space_id: 1,
        offset: 0x80,
        size: 4,
        is_constant: false,
        constant_val: 0,
    });
    let leaf = test_pcode(vec![rcx_write, r8_write, op(2, PcodeOpcode::Return)]);

    assert_eq!(
        summarize_modified_argument_register_slots(
            &leaf,
            &register_namer,
            &Default::default(),
            true
        ),
        Some(vec![0, 2])
    );
    assert_eq!(
        summarize_modified_argument_register_slots(
            &leaf,
            &register_namer,
            &Default::default(),
            false
        ),
        None,
        "a truncated or recovery decode cannot claim an exact write set"
    );

    let mut conditional_branch = op(0, PcodeOpcode::CBranch);
    conditional_branch.inputs = vec![
        Varnode {
            space_id: 3,
            offset: 0x401001,
            size: 8,
            is_constant: false,
            constant_val: 0,
        },
        Varnode {
            space_id: 2,
            offset: 0x100,
            size: 1,
            is_constant: false,
            constant_val: 0,
        },
    ];
    conditional_branch.address = 0x401000;
    let mut conditional_rcx_write = op(1, PcodeOpcode::Copy);
    conditional_rcx_write.address = 0x401001;
    conditional_rcx_write.output = Some(Varnode {
        space_id: 1,
        offset: 0x08,
        size: 8,
        is_constant: false,
        constant_val: 0,
    });
    let mut conditional_return = op(2, PcodeOpcode::Return);
    conditional_return.address = 0x401002;
    let intra_instruction_branch = test_pcode(vec![
        conditional_branch,
        conditional_rcx_write,
        conditional_return,
    ]);
    assert_eq!(
        summarize_modified_argument_register_slots(
            &intra_instruction_branch,
            &register_namer,
            &Default::default(),
            true,
        ),
        Some(vec![0]),
        "a direct p-code branch to a decoded instruction inside the same block is complete"
    );

    let mut fallthrough_write = op(0, PcodeOpcode::Copy);
    fallthrough_write.output = Some(Varnode {
        space_id: 1,
        offset: 0x08,
        size: 8,
        is_constant: false,
        constant_val: 0,
    });
    let fallthrough = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x401000,
                successors: vec![1],
                ops: vec![fallthrough_write.clone(), op(1, PcodeOpcode::IntAdd)],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x401002,
                successors: Vec::new(),
                ops: vec![op(2, PcodeOpcode::Return)],
            },
        ],
    };
    assert_eq!(
        summarize_modified_argument_register_slots(
            &fallthrough,
            &register_namer,
            &Default::default(),
            true
        ),
        Some(vec![0]),
        "a non-control block with one forward edge to the next block is a complete fallthrough"
    );

    let ambiguous_fallthrough = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x401000,
                successors: vec![1, 2],
                ops: vec![fallthrough_write, op(1, PcodeOpcode::IntAdd)],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x401002,
                successors: Vec::new(),
                ops: vec![op(2, PcodeOpcode::Return)],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x401004,
                successors: Vec::new(),
                ops: vec![op(3, PcodeOpcode::Return)],
            },
        ],
    };
    assert_eq!(
        summarize_modified_argument_register_slots(
            &ambiguous_fallthrough,
            &register_namer,
            &Default::default(),
            true,
        ),
        None,
        "an unterminated block with multiple successors cannot prove a write set"
    );

    let nested_call = test_pcode(vec![
        constant_call_op(0, 0x500000),
        op(1, PcodeOpcode::Return),
    ]);
    assert_eq!(
        summarize_modified_argument_register_slots(
            &nested_call,
            &register_namer,
            &Default::default(),
            true
        ),
        None,
        "nested calls can modify any caller-saved argument slot"
    );
}

#[test]
fn same_symbol_preview_register_effects_merge_conservatively() {
    let existing = NirCallEffectSummary {
        modified_argument_register_slots: Some(vec![1]),
        source: Some(CallEffectSummarySource::PreviewCalleeAnalysis),
        ..Default::default()
    };
    let incoming = NirCallEffectSummary {
        modified_argument_register_slots: Some(vec![0, 2]),
        source: Some(CallEffectSummarySource::PreviewCalleeAnalysis),
        ..Default::default()
    };
    let merged = merge_preview_argument_register_writes(&existing, incoming);
    assert_eq!(merged.modified_argument_register_slots, Some(vec![0, 1, 2]));

    let unknown = NirCallEffectSummary {
        modified_argument_register_slots: None,
        source: Some(CallEffectSummarySource::PreviewCalleeAnalysis),
        ..Default::default()
    };
    let merged = merge_preview_argument_register_writes(&merged, unknown);
    assert_eq!(merged.modified_argument_register_slots, None);
}

#[test]
fn collect_raw_call_arities_collects_calls_in_loop_control_expressions() {
    let mut arities = HashMap::new();
    let stmts = vec![
        PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Call {
                origin: None,
                target: "has_next".into(),
                args: vec![PreHirExpr::Const(
                    1,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                )],
                ty: NirType::Bool,
            },
            body: std::rc::Rc::new(vec![]),
        },
        PreHirStmt::For {
            origin: Default::default(),
            init: Some(Box::new(PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "list_head".into(),
                    args: vec![PreHirExpr::Const(
                        1,
                        NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    )],
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                },
                Default::default(),
            ))),
            cond: Some(PreHirExpr::Call {
                origin: None,
                target: "list_valid".into(),
                args: vec![
                    PreHirExpr::Const(
                        1,
                        NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    ),
                    PreHirExpr::Const(
                        2,
                        NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    ),
                ],
                ty: NirType::Bool,
            }),
            update: Some(Box::new(PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "list_next".into(),
                    args: vec![
                        PreHirExpr::Const(
                            1,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        ),
                        PreHirExpr::Const(
                            2,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        ),
                        PreHirExpr::Const(
                            3,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        ),
                    ],
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                },
                Default::default(),
            ))),
            body: std::rc::Rc::new(vec![]),
        },
    ];
    collect_raw_call_arities(&stmts, &mut arities);
    assert_eq!(arities.get("has_next"), Some(&1));
    assert_eq!(arities.get("list_head"), Some(&1));
    assert_eq!(arities.get("list_valid"), Some(&2));
    assert_eq!(arities.get("list_next"), Some(&3));
}

#[test]
fn record_interprocedural_arity_facts_skips_ambiguous_same_named_targets() {
    let mut fact_store = FactStore::default();
    let mut call_targets = HashMap::new();
    call_targets.insert(0x1000, "parse".to_string());
    call_targets.insert(0x5000, "parse".to_string());
    call_targets.insert(0x2000, "unique_fn".to_string());

    let type_context = NirTypeContext {
        call_targets,
        ..Default::default()
    };

    let raw_hir = fission_pcode::PreHirFunction {
        body: vec![
            PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "parse".into(),
                    args: vec![
                        PreHirExpr::Const(
                            1,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        ),
                        PreHirExpr::Const(
                            2,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        ),
                    ],
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                },
                Default::default(),
            ),
            PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "unique_fn".into(),
                    args: vec![PreHirExpr::Const(
                        1,
                        NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    )],
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                },
                Default::default(),
            ),
        ],
        ..Default::default()
    };

    record_interprocedural_arity_facts(&mut fact_store, &type_context, &raw_hir, 0x9000);

    // Ambiguous "parse" must not be recorded on either address.
    assert!(fact_store.structuring_hints(0x1000).is_none());
    assert!(fact_store.structuring_hints(0x5000).is_none());

    // Unique target "unique_fn" should be recorded with arity 1.
    let hints = fact_store
        .structuring_hints(0x2000)
        .expect("hints for unique_fn");
    assert_eq!(hints.param_names.len(), 1);
}

#[test]
fn binary_scoped_rules_cache_distinguishes_fact_store_updates_and_bitness() {
    let build_bin = |is_64bit: bool| {
        LoadedBinaryBuilder::new("same_hash.exe".to_string(), DataBuffer::Heap(vec![0u8; 64]))
            .format("PE")
            .is_64bit(is_64bit)
            .build()
            .expect("build test PE")
    };

    let mut bin64 = build_bin(true);
    bin64.hash = "shared_cache_test_hash".to_string();
    let ctx_empty = super::build_nir_type_context(&bin64, &FactStore::default(), 0x1000);
    assert!(!ctx_empty.call_param_rules.iter().any(|r| {
        r.callee_address == Some(0x2000) && r.callee_name == "AccessCheckAndAuditAlarmA"
    }));

    let mut facts = FactStore::default();
    facts.ingest_name_fact(
        0x2000,
        "AccessCheckAndAuditAlarmA".to_string(),
        fission_static::analysis::decomp::facts::FactProvenance::StrongFunctionDb,
    );
    let ctx_enriched = super::build_nir_type_context(&bin64, &facts, 0x1000);
    assert!(
        ctx_enriched.call_param_rules.iter().any(|r| {
            r.callee_address == Some(0x2000)
                && r.callee_name == "AccessCheckAndAuditAlarmA"
                && r.pointer_size == 8
        }),
        "expected enriched FactStore to invalidate cached rules for same binary.hash"
    );

    let mut bin32 = build_bin(false);
    bin32.hash = "shared_cache_test_hash".to_string();
    let ctx32 = super::build_nir_type_context(&bin32, &facts, 0x1000);
    assert!(
        ctx32.call_param_rules.iter().any(|r| {
            r.callee_address == Some(0x2000)
                && r.callee_name == "AccessCheckAndAuditAlarmA"
                && r.pointer_size == 4
        }),
        "expected 32-bit binary with matching hash to receive pointer_size=4 rules"
    );

    let uncached_64 = build_base_nir_type_context_uncached(&bin64, &facts);
    let cached_64 = super::build_nir_type_context(&bin64, &facts, 0x1000);
    assert_eq!(cached_64.call_targets, uncached_64.call_targets);
    assert_eq!(
        cached_64.call_effect_summaries,
        uncached_64.call_effect_summaries
    );
    assert_eq!(
        cached_64.call_prototype_summaries,
        uncached_64.call_prototype_summaries
    );
    assert_eq!(cached_64.call_param_rules, uncached_64.call_param_rules);

    let mut facts_mutated = facts.clone();
    facts_mutated.ingest_name_fact(
        0x3000,
        "extra_helper".to_string(),
        fission_static::analysis::decomp::facts::FactProvenance::StrongFunctionDb,
    );
    let ctx_after_mut = super::build_nir_type_context(&bin64, &facts_mutated, 0x1000);
    assert_eq!(
        ctx_after_mut.call_targets.get(&0x3000).map(String::as_str),
        Some("extra_helper"),
        "mutating FactStore must invalidate cached BaseNirTypeContext"
    );
}

#[test]
fn unique_call_target_addrs_resolves_sanitized_and_skips_duplicates() {
    let mut call_targets = HashMap::new();
    call_targets.insert(0x1000, super::sanitize_nir_symbol_name("worker.isra.0"));
    call_targets.insert(0x2000, "dup_sym".to_string());
    call_targets.insert(0x3000, "dup_sym".to_string());

    let map = unique_call_target_addrs_by_name(&call_targets);
    assert_eq!(map.get("worker.isra.0").copied(), Some(0x1000));
    assert!(!map.contains_key("dup_sym"));

    let mut idx = super::CallTargetIndex::default();
    idx.add(
        0x4000,
        "int __cdecl helper_x(int)",
        super::CandidateClass::Direct,
    );
    let resolved = idx.finish();
    assert_eq!(
        resolved
            .call_target_refs
            .get(&0x4000)
            .map(|r| r.symbol.as_str()),
        Some("helper_x")
    );
}

#[test]
fn name_keyed_call_param_rules_use_32bit_sizes_on_32bit_targets() {
    let rules32 = super::name_keyed_call_param_rules_for_bitness(false);
    let rules64 = super::name_keyed_call_param_rules_for_bitness(true);
    assert!(!rules32.is_empty());
    assert!(rules32.iter().all(|r| r.pointer_size == 4));
    assert!(rules64.iter().all(|r| r.pointer_size == 8));
    let differs = rules32.iter().any(|r32| {
        rules64.iter().any(|r64| {
            r32.callee_name == r64.callee_name
                && r32.arg_index == r64.arg_index
                && r32.pointee_sizes != r64.pointee_sizes
        })
    });
    assert!(
        differs,
        "expected at least one Win32 call_param_rule struct size to differ between 32-bit and 64-bit"
    );
}

/// The runtime reads the shipped files and never looks at the signature
/// tables again, so a table or layout change that is not exported would
/// leave it with the old rules.
#[test]
fn shipped_call_param_rules_match_the_signature_tables() {
    for is_64bit in [true, false] {
        let file = super::call_param_rules_file(is_64bit);
        let shipped = super::shipped_call_param_rules(is_64bit)
            .unwrap_or_else(|| panic!("{file} is not shipped, or does not parse"));
        assert!(
            shipped == super::name_keyed_call_param_rules_for_bitness(is_64bit),
            "{file} is stale: regenerate it with `cargo run -p fission-decompiler \
             --bin export_call_param_rules -- \
             crates/fission-resources/data/signatures/typeinfo/win32`"
        );
    }
}

/// An ELF carrying one function named `name` at 0x1000, imported or not.
fn named_function_binary(name: &str, is_import: bool) -> fission_loader::loader::LoadedBinary {
    LoadedBinaryBuilder::new("named.elf".to_string(), DataBuffer::Heap(vec![0u8; 0x3000]))
        .format("ELF")
        .is_64bit(true)
        .add_section(fission_loader::loader::SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x2000,
            file_offset: 0,
            file_size: 0x2000,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_function(fission_loader::loader::types::FunctionInfo {
            name: name.to_string(),
            address: 0x1000,
            size: 8,
            is_import,
            ..Default::default()
        })
        .build()
        .expect("build named fixture")
}

/// A RISC-V ELF whose `.text` at 0x1000 holds `words`, with `functions`
/// as `(name, address, size)`.
fn rv64_binary(
    words: &[u32],
    functions: &[(&str, u64, u64)],
) -> fission_loader::loader::LoadedBinary {
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let len = code.len() as u64;
    let mut builder = LoadedBinaryBuilder::new("rv64.elf".to_string(), DataBuffer::Heap(code))
        .load_spec(fission_core::architecture::BinaryLoadSpec::new(
            "ELF",
            0x1000,
            "RISCV:LE:64:default",
            "gcc",
            "test",
        ))
        .format("ELF")
        .is_64bit(true)
        .add_section(fission_loader::loader::SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: len,
            file_offset: 0,
            file_size: len,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        });
    for &(name, address, size) in functions {
        builder = builder.add_function(fission_loader::loader::types::FunctionInfo {
            name: name.to_string(),
            address,
            size,
            ..Default::default()
        });
    }
    builder.build().expect("build rv64 fixture")
}

/// `fcvt.wu.d` is a user operation in p-code; left a call, it ends the
/// argument recovery of the call after it.
#[test]
fn an_unsigned_float_conversion_does_not_hide_a_callers_arguments() {
    // caller: li a0,1; li a1,2; fcvt.wu.d a2,fa0,rtz; jal callee; ret
    // callee: ret
    let binary = rv64_binary(
        &[
            0x0010_0513,
            0x0020_0593,
            0xc215_1653,
            0x0080_00ef,
            0x0000_8067,
            0x0000_8067,
        ],
        &[("caller", 0x1000, 20), ("callee", 0x1014, 4)],
    );
    let mut facts = FactStore::from_binary_without_signature_matches(&binary);
    super::seed_whole_program_call_arity_facts(&binary, &mut facts);
    let arity = facts
        .structuring_hints(0x1014)
        .map(|hints| hints.param_names.len());
    assert_eq!(arity, Some(3));
}

/// The same in a callee's typed preview: its pointer parameter is proven
/// by the call it makes after the conversion.
#[test]
fn an_unsigned_float_conversion_does_not_hide_a_callees_pointer_evidence() {
    // outer: fcvt.wu.d a1,fa0,rtz; jal inner; ret
    // inner: sd a1,0(a0); ret
    let binary = rv64_binary(
        &[
            0xc215_15d3,
            0x0080_00ef,
            0x0000_8067,
            0x00b5_3023,
            0x0000_8067,
        ],
        &[("outer", 0x1000, 12), ("inner", 0x100c, 8)],
    );
    let facts = FactStore::from_binary_without_signature_matches(&binary);
    let mut context = super::build_nir_type_context(&binary, &facts, 0);
    let (_, prototype) = super::build_preview_callee_summaries(
        &binary,
        0x1000,
        "outer",
        &mut context,
        super::CALLEE_SUMMARY_TRANSITIVE_DEPTH,
        &mut Vec::new(),
    )
    .and_then(|preview| preview.summaries)
    .expect("a preview of outer");
    let prototype = prototype.expect("a prototype for outer");
    assert!(
        prototype.param_pointer_pointees[0].is_some(),
        "{prototype:?}"
    );
}

const RV_NOP: u32 = 0x0000_0013;
const RV_ADD_A0_A0_A1: u32 = 0x00b5_0533;
const RV_RET: u32 = 0x0000_8067;

/// The prototype the call summary proves for the function at 0x1000 of a
/// RISC-V body, stated as `size` bytes long.
fn rv64_callee_prototype(words: &[u32], size: u64) -> NirCallPrototypeSummary {
    let binary = rv64_binary(words, &[("callee", 0x1000, size)]);
    super::build_preview_callee_summaries(
        &binary,
        0x1000,
        "callee",
        &mut NirTypeContext::default(),
        0,
        &mut Vec::new(),
    )
    .and_then(|facts| facts.summaries)
    .and_then(|(_, prototype)| prototype)
    .expect("a prototype of the callee")
}

/// `count` nops, then a body that reads both argument registers.
fn rv64_long_body(count: usize) -> Vec<u32> {
    let mut words = vec![RV_NOP; count];
    words.extend([RV_ADD_A0_A0_A1, RV_RET]);
    words
}

/// 202 instructions in 808 bytes: more bytes than the 512-instruction limit,
/// fewer instructions. The lift reads all of it, so the count is proven with
/// a size as it is without one.
#[test]
fn a_sized_callee_longer_than_the_instruction_limit_in_bytes_proves_its_arity() {
    let words = rv64_long_body(200);
    let size = 4 * words.len() as u64;
    assert_eq!(
        rv64_callee_prototype(&words, size).locked_exact_arity,
        Some(2)
    );
}

/// Whether the decode the callee facts share counts the function at 0x1000 as
/// read whole: `(complete_decode, lifted_every_path)`.
fn rv64_callee_read_whole(words: &[u32], size: u64, others: &[(&str, u64, u64)]) -> (bool, bool) {
    let mut functions = vec![("callee", 0x1000, size)];
    functions.extend_from_slice(others);
    let binary = rv64_binary(words, &functions);
    let decoded =
        super::decode_direct_callee_cached(&binary, 0x1000, "callee").expect("the callee decodes");
    (decoded.complete_decode, decoded.lifted_every_path)
}

/// #832: a body cut by the instruction limit can read a further argument
/// past the cut, so what was read is no proof, sized or not.
#[test]
fn a_callee_cut_by_the_instruction_limit_does_not_lock_its_arity() {
    // addi a0,a0,1, then 600 instructions before a1 is read.
    let mut words = vec![0x0015_0513];
    words.extend(rv64_long_body(600));
    let size = 4 * words.len() as u64;
    assert_eq!(rv64_callee_read_whole(&words, size, &[]), (false, false));
    let sized = rv64_callee_prototype(&words, size);
    assert_eq!(sized.locked_exact_arity, None, "{sized:?}");

    words[1] = 0x0000_0293; // another program, so no cached decode is reused
    assert_eq!(rv64_callee_read_whole(&words, 0, &[]), (false, false));
    let unsized_callee = rv64_callee_prototype(&words, 0);
    assert_eq!(
        unsized_callee.locked_exact_arity, None,
        "{unsized_callee:?}"
    );
}

/// `beqz a0, ret; j 0x6000; ret`, with the read of a1 at 0x6000: past the
/// 0x4000 bytes a callee decode looks at.
fn rv64_body_leaving_the_window(first: u32) -> Vec<u32> {
    let mut words = vec![RV_NOP; 0x5000 / 4];
    words[0] = first;
    words[1] = 0x0005_0463; // beqz a0, 0x100c
    words[2] = 0x7f90_406f; // j 0x6000
    words[3] = RV_RET;
    words.extend([RV_ADD_A0_A0_A1, RV_RET]);
    words
}

/// The same for the byte window: a path that leaves it was not read.
#[test]
fn a_callee_cut_by_the_byte_window_was_not_read_whole() {
    let words = rv64_body_leaving_the_window(RV_NOP);
    let end = 0x1000 + 4 * words.len() as u64;
    assert_eq!(
        rv64_callee_read_whole(&words, end - 0x1000, &[]),
        (false, false),
        "sized"
    );

    let words = rv64_body_leaving_the_window(0x0000_0293);
    assert_eq!(
        rv64_callee_read_whole(&words, 0, &[]),
        (false, false),
        "no size"
    );

    // With the next function where the window ends, the jump leaves the body:
    // a tail call, and the body itself was read whole.
    let words = rv64_body_leaving_the_window(0x0010_0293);
    assert_eq!(
        rv64_callee_read_whole(&words, 0, &[("next", 0x5000, 0)]),
        (false, true),
        "no size, next function at the window's end"
    );
}

/// A `switch` whose table is not read leaves its cases unread, and one may read
/// a further argument. A sized callee of more than 512 bytes that has one was
/// not read whole. A smaller one, and one without a size, still count as read.
#[test]
fn a_long_sized_callee_with_an_unread_switch_was_not_read_whole() {
    let body = |nops: usize| {
        let mut words = vec![RV_NOP; nops];
        words.extend([
            0x0005_3783, // ld a5, 0(a0)
            0x0007_8067, // jr a5
            RV_ADD_A0_A0_A1,
            RV_RET,
        ]);
        words
    };
    let words = body(200);
    let size = 4 * words.len() as u64;
    assert_eq!(rv64_callee_read_whole(&words, size, &[]), (false, false));
    let sized = rv64_callee_prototype(&words, size);
    assert_eq!(sized.locked_exact_arity, None, "{sized:?}");

    let words = body(201); // another program, so no cached decode is reused
    assert_eq!(
        rv64_callee_read_whole(&words, 0, &[("next", 0x1000 + size + 4, 0)]),
        (false, true),
        "no size"
    );
    let words = body(100);
    let size = 4 * words.len() as u64;
    assert_eq!(
        rv64_callee_read_whole(&words, size, &[]),
        (true, false),
        "small"
    );
}

/// A function whose body is defined in the binary does not take a library
/// prototype because its name matches one: glibc's `void encrypt(char *,
/// int)` made a local `int encrypt(int)` print as `return;`.
#[test]
fn defined_function_takes_no_api_prototype_from_its_name_alone() {
    let binary = named_function_binary("encrypt", false);
    let facts = FactStore::from_binary_without_signature_matches(&binary);
    let ctx = super::build_nir_type_context(&binary, &facts, 0x1000);
    assert!(
        ctx.function_hints.is_none(),
        "a defined function must keep its recovered signature, got {:?}",
        ctx.function_hints
    );
}

/// Negative control: an import is the library function, so the database
/// prototype still names its parameters and return type.
#[test]
fn imported_function_still_takes_its_api_prototype() {
    let binary = named_function_binary("encrypt", true);
    let facts = FactStore::from_binary_without_signature_matches(&binary);
    let ctx = super::build_nir_type_context(&binary, &facts, 0x1000);
    let hints = ctx.function_hints.expect("an import keeps its prototype");
    assert_eq!(hints.return_type_name.as_deref(), Some("void"));
    assert_eq!(hints.param_names.len(), 2);
}

/// Negative control: a statically linked library function that a signature
/// database named is that library function, whatever the symbol table says.
#[test]
fn database_matched_function_still_takes_its_api_prototype() {
    let binary = named_function_binary("encrypt", false);
    let mut facts = FactStore::from_binary_without_signature_matches(&binary);
    facts.ingest_name_fact(
        0x1000,
        "encrypt".to_string(),
        fission_static::analysis::decomp::facts::FactProvenance::StrongFunctionDb,
    );
    let ctx = super::build_nir_type_context(&binary, &facts, 0x1000);
    let hints = ctx
        .function_hints
        .expect("a database match keeps its prototype");
    assert_eq!(hints.return_type_name.as_deref(), Some("void"));
}

/// The call side of the same rule: a call to a defined function is not
/// told its result is void, nor given the library's pointer-parameter
/// rules, because of its name. Calls to the real import still are.
#[test]
fn calls_to_a_defined_function_take_no_api_facts_from_its_name() {
    for name in ["encrypt", "AccessCheckAndAuditAlarmA"] {
        let binary = named_function_binary(name, false);
        let facts = FactStore::from_binary_without_signature_matches(&binary);
        let ctx = super::build_nir_type_context(&binary, &facts, 0x2000);
        assert!(
            ctx.call_result_is_source_value.get(name).is_none(),
            "{name}: a defined function's result is not void by name"
        );
        assert!(
            !ctx.call_param_rules.iter().any(|r| r.callee_name == name),
            "{name}: a defined function takes no library parameter rule by name"
        );
    }
    let binary = named_function_binary("encrypt", true);
    let facts = FactStore::from_binary_without_signature_matches(&binary);
    let ctx = super::build_nir_type_context(&binary, &facts, 0x2000);
    assert_eq!(ctx.call_result_is_source_value.get("encrypt"), Some(&false));
    let binary = named_function_binary("AccessCheckAndAuditAlarmA", true);
    let facts = FactStore::from_binary_without_signature_matches(&binary);
    let ctx = super::build_nir_type_context(&binary, &facts, 0x2000);
    assert!(
        ctx.call_param_rules
            .iter()
            .any(|r| r.callee_name == "AccessCheckAndAuditAlarmA"),
        "an import keeps its parameter rule"
    );
}

#[test]
fn build_nir_call_prototype_summaries_sanitizes_user_and_dwarf_keys() {
    let mut binary =
        LoadedBinaryBuilder::new("proto.elf".to_string(), DataBuffer::Heap(vec![0u8; 0x3000]))
            .format("ELF")
            .is_64bit(true)
            .add_section(fission_loader::loader::SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x1000,
                virtual_size: 0x2000,
                file_offset: 0,
                file_size: 0x2000,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_function(fission_loader::loader::types::FunctionInfo {
                name: "int __cdecl user_sig_fn(int)".to_string(),
                address: 0x1000,
                size: 16,
                ..Default::default()
            })
            .build()
            .expect("build proto fixture");
    binary.user_signatures.insert(
        0x1000,
        fission_loader::loader::types::UserSignature {
            return_type: Some("void".to_string()),
            param_types: vec!["int".to_string(), "const char *".to_string()],
            ..Default::default()
        },
    );
    let debug = DwarfFunctionInfo {
        address: 0x2000,
        name: "__imp_dwarf_helper".to_string(),
        return_type: Some("void".to_string()),
        params: vec![DwarfParamInfo {
            byte_size: None,
            name: "x".to_string(),
            type_name: "int".to_string(),
            location: DwarfLocation::Unknown,
        }],
        variadic: false,
        local_vars: Vec::new(),
        frame_base: DwarfFrameBase::Unknown,
        size: 0,
    };
    binary.dwarf_functions = std::sync::Arc::new(HashMap::from([(0x2000, debug)]));

    let summaries = super::build_nir_call_prototype_summaries(&HashMap::new(), &binary);
    assert_eq!(summaries.get("user_sig_fn").map(|s| s.min_arity), Some(2));
    assert_eq!(summaries.get("dwarf_helper").map(|s| s.min_arity), Some(1));
}

/// A non-void DWARF function with no parameters gets no call prototype, so
/// "no prototype" must not be read as "no declared return type": the
/// definition keeps that type and a `void` call-site summary would
/// contradict it.
#[test]
fn declared_return_types_come_from_user_signatures_and_debug_info() {
    let mut binary = LoadedBinaryBuilder::new(
        "declared.elf".to_string(),
        DataBuffer::Heap(vec![0u8; 0x3000]),
    )
    .format("ELF")
    .is_64bit(true)
    .build()
    .expect("build declared-return fixture");
    let debug = |return_type: Option<&str>| DwarfFunctionInfo {
        address: 0x2000,
        name: "no_params".to_string(),
        return_type: return_type.map(str::to_string),
        params: Vec::new(),
        variadic: false,
        local_vars: Vec::new(),
        frame_base: DwarfFrameBase::Unknown,
        size: 0,
    };
    binary.dwarf_functions = std::sync::Arc::new(HashMap::from([
        (0x2000, debug(Some("int"))),
        (0x2100, debug(None)),
        (0x2200, debug(Some("  "))),
    ]));
    binary.user_signatures.insert(
        0x3000,
        fission_loader::loader::types::UserSignature {
            return_type: Some("char *".to_string()),
            ..Default::default()
        },
    );

    assert!(super::function_has_declared_return_type(&binary, 0x2000));
    assert!(super::function_has_declared_return_type(&binary, 0x3000));
    assert!(!super::function_has_declared_return_type(&binary, 0x2100));
    assert!(!super::function_has_declared_return_type(&binary, 0x2200));
    assert!(!super::function_has_declared_return_type(&binary, 0x9999));
}

/// On a 32-bit target a debug-info parameter is wider than a stack slot by
/// its type's size; without a size, only a name known to fit counts as
/// one slot. Debug info names a struct by its bare tag (`rec`), so a
/// by-value struct with no size must not read as narrow.
#[test]
fn dwarf_parameter_width_uses_the_type_size_and_fails_closed_without_one() {
    let mut binary = LoadedBinaryBuilder::new(
        "proto32.elf".to_string(),
        DataBuffer::Heap(vec![0u8; 0x3000]),
    )
    .format("ELF")
    .is_64bit(false)
    .build()
    .expect("build proto fixture");
    let param = |name: &str, type_name: &str, byte_size| DwarfParamInfo {
        byte_size,
        name: name.to_string(),
        type_name: type_name.to_string(),
        location: DwarfLocation::Unknown,
    };
    let debug = DwarfFunctionInfo {
        address: 0x2000,
        name: "widths".to_string(),
        return_type: Some("void".to_string()),
        params: vec![
            param("a", "u64", Some(8)),
            param("b", "uint32_t", Some(4)),
            param("c", "rec", None),
            param("d", "unsigned int", None),
            param("e", "rec *", None),
        ],
        variadic: false,
        local_vars: Vec::new(),
        frame_base: DwarfFrameBase::Unknown,
        size: 0,
    };
    binary.dwarf_functions = std::sync::Arc::new(HashMap::from([(0x2000, debug)]));

    let summaries = super::build_nir_call_prototype_summaries(&HashMap::new(), &binary);
    assert_eq!(
        summaries["widths"].param_exceeds_stack_slot,
        [true, false, true, false, false]
    );
}

/// A callee that computes a value by a user operation has called
/// nothing: its effect summary stays exact.
#[test]
fn a_value_user_operation_is_not_a_call_in_a_callee_summary() {
    use fission_core::architecture::{
        BinaryLoadSpec, CompilerSpecId, GhidraLanguageId, LanguageCompilerSpecPair,
    };
    // Bytes of its own: the userop table is cached by the binary's hash.
    let binary = LoadedBinaryBuilder::new(
        "value_userop.elf".to_string(),
        DataBuffer::Heap(b"a callee with a value user operation".to_vec()),
    )
    .load_spec(BinaryLoadSpec {
        format: "ELF".to_string(),
        image_base: 0,
        pair: LanguageCompilerSpecPair {
            language_id: GhidraLanguageId("Hexagon:LE:32:default".to_string()),
            compiler_spec_id: CompilerSpecId("default".to_string()),
        },
        preferred: true,
        source: "test".to_string(),
    })
    .build()
    .expect("build test binary");
    let index = crate::pipeline::rust_sleigh::language_userops(&binary)
        .iter()
        .find_map(|(&index, name)| (name == "lane_add").then_some(index))
        .expect("Hexagon declares lane_add");
    let register = |offset| Varnode {
        space_id: 1,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let mut lanes = op(0, PcodeOpcode::CallOther);
    lanes.output = Some(register(0x08));
    lanes.inputs = vec![
        Varnode::constant(index.into(), 4),
        register(0x10),
        register(0x14),
        Varnode::constant(2, 4),
    ];
    let leaf =
        super::with_value_userops(&binary, test_pcode(vec![lanes, op(1, PcodeOpcode::Return)]));

    let (summary, _) = summarize_preview_callee_effects(&leaf, &Default::default());
    assert_eq!(summary.may_call_unknown, Some(false));
    assert_eq!(summary.may_exit, Some(false));
    let mut register_namer = register_namer_for_abi(CallingConvention::WindowsX64);
    register_namer.int_param_offsets = vec![0x00, 0x08];
    assert_eq!(
        summarize_modified_argument_register_slots(
            &leaf,
            &register_namer,
            &Default::default(),
            true
        ),
        Some(vec![1])
    );
}

#[test]
fn summarize_modified_argument_register_slots_accepts_intra_instruction_relative_branch() {
    let mut register_namer = register_namer_for_abi(CallingConvention::WindowsX64);
    register_namer.int_param_offsets = vec![0x08];
    let rel_cbranch = PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::CBranch,
        address: 0x401000,
        output: None,
        inputs: vec![
            Varnode {
                space_id: 0,
                offset: 2,
                size: 4,
                is_constant: true,
                constant_val: 2,
            },
            Varnode {
                space_id: 2,
                offset: 0x100,
                size: 1,
                is_constant: false,
                constant_val: 0,
            },
        ],
        asm_mnemonic: Some("CMOVNZ".to_string()),
    };
    let rcx_write = PcodeOp {
        seq_num: 1,
        opcode: PcodeOpcode::Copy,
        address: 0x401000,
        output: Some(Varnode {
            space_id: 1,
            offset: 0x08,
            size: 8,
            is_constant: false,
            constant_val: 0,
        }),
        inputs: Vec::new(),
        asm_mnemonic: Some("CMOVNZ".to_string()),
    };
    let target_nop = PcodeOp {
        seq_num: 2,
        opcode: PcodeOpcode::Copy,
        address: 0x401000,
        output: None,
        inputs: Vec::new(),
        asm_mnemonic: Some("CMOVNZ".to_string()),
    };
    let ret = PcodeOp {
        seq_num: 3,
        opcode: PcodeOpcode::Return,
        address: 0x401004,
        output: None,
        inputs: Vec::new(),
        asm_mnemonic: None,
    };
    let pcode = test_pcode(vec![rel_cbranch, rcx_write, target_nop, ret]);
    assert_eq!(
        summarize_modified_argument_register_slots(
            &pcode,
            &register_namer,
            &Default::default(),
            true
        ),
        Some(vec![0]),
        "intra-instruction space-0 constant relative branch must not fail slot summary"
    );
}

/// A call graph for the arity resolver, given as each receiver's
/// declaration or body register use.
struct FakeReceivers {
    key: String,
    declared: HashMap<u64, ConsumedArgumentArity>,
    bodies: HashMap<u64, EntryRegisterParamUse>,
}

impl ReceiverFacts for FakeReceivers {
    fn program_key(&self) -> &str {
        &self.key
    }
    fn declared_arity(&self, target: u64) -> Option<ConsumedArgumentArity> {
        self.declared.get(&target).copied()
    }
    fn body_use(&self, target: u64) -> Result<Option<EntryRegisterParamUse>, ()> {
        self.bodies.get(&target).cloned().map(Some).ok_or(())
    }
}

fn body(read_arity: usize, forwarded: &[(ArgumentTransfer, &[usize])]) -> EntryRegisterParamUse {
    EntryRegisterParamUse {
        read_arity: (read_arity > 0).then_some(read_arity),
        forwarded: forwarded
            .iter()
            .map(|(transfer, slots)| crate::ForwardedArgumentSlots {
                transfer: *transfer,
                slots: slots.to_vec(),
            })
            .collect(),
        reads_stack_arguments: false,
    }
}

fn resolve(receivers: &FakeReceivers, root: u64) -> ConsumedArgumentArity {
    let mut resolver = ForwardedArityResolver {
        receivers,
        stack: vec![root],
    };
    resolver.body_arity(&receivers.bodies[&root]).arity
}

fn receivers(
    key: &str,
    bodies: Vec<(u64, EntryRegisterParamUse)>,
    declared: Vec<(u64, ConsumedArgumentArity)>,
) -> FakeReceivers {
    FakeReceivers {
        key: key.to_string(),
        declared: declared.into_iter().collect(),
        bodies: bodies.into_iter().collect(),
    }
}

use super::{
    ConsumedArgumentArity, FORWARDED_ARITY_DEPTH_LIMIT, ForwardedArityResolver, ReceiverFacts,
};
use crate::{ArgumentTransfer, EntryRegisterParamUse};
use ArgumentTransfer::{Direct, Indirect, Opaque};
use ConsumedArgumentArity::{AtLeast, Exact};

#[test]
fn a_slot_handed_to_a_receiver_that_reads_it_is_a_parameter() {
    // `strndup(s, n)` reads `rdi` and hands `rsi` untouched to
    // `strnlen(s, n)`, which reads both: the count is 2, not the 1 its
    // own reads show.
    let graph = receivers(
        "forwarded-consumed",
        vec![
            (0x1000, body(1, &[(Direct(0x2000), &[0, 1, 2, 3, 4, 5])])),
            (0x2000, body(2, &[])),
        ],
        vec![],
    );
    assert_eq!(resolve(&graph, 0x1000), Exact(2));
}

#[test]
fn a_slot_handed_to_a_receiver_that_ignores_it_is_not_a_parameter() {
    // `f(a) { g(a); }` leaves the caller's `rsi` in place at the call.
    // `g` reads one register, so `f` takes one argument -- the case the
    // lock is for, and the one unlocking at every live slot would lose.
    let graph = receivers(
        "forwarded-ignored",
        vec![
            (0x1000, body(1, &[(Direct(0x2000), &[0, 1, 2, 3, 4, 5])])),
            (0x2000, body(1, &[])),
        ],
        vec![],
    );
    assert_eq!(resolve(&graph, 0x1000), Exact(1));
}

#[test]
fn a_forwarding_chain_is_followed_to_the_body_that_reads() {
    // `__tunable_set_val(id, valp, minp, maxp)` is `jmp` to a helper that
    // reads `rdi` then tail-jumps on with the other three untouched.
    let graph = receivers(
        "forwarded-chain",
        vec![
            (0x1000, body(0, &[(Direct(0x2000), &[0, 1, 2, 3, 4, 5])])),
            (0x2000, body(1, &[(Direct(0x3000), &[1, 2, 3, 4, 5])])),
            (0x3000, body(4, &[])),
        ],
        vec![],
    );
    assert_eq!(resolve(&graph, 0x1000), Exact(4));
}

#[test]
fn a_body_that_reads_stack_arguments_is_only_a_lower_bound() {
    // `__syscall_cancel(a1..a6, nr)`: six registers and `nr` on the
    // stack. Locking six told every call site to pass nothing on the
    // stack, and `nr` was dropped.
    let mut stack_reader = body(6, &[]);
    stack_reader.reads_stack_arguments = true;
    let graph = receivers(
        "stack-arguments",
        vec![
            (0x1000, stack_reader),
            (0x2000, body(1, &[(Direct(0x1000), &[1, 2, 3, 4, 5])])),
        ],
        vec![],
    );
    assert_eq!(resolve(&graph, 0x1000), AtLeast { min: 6 });
    // Its receiver's slots are still proven consumed.
    assert_eq!(resolve(&graph, 0x2000), Exact(6));
}

#[test]
fn a_loader_proven_thunk_is_followed_to_its_target() {
    struct Thunked(FakeReceivers);
    impl ReceiverFacts for Thunked {
        fn program_key(&self) -> &str {
            self.0.program_key()
        }
        fn declared_arity(&self, target: u64) -> Option<ConsumedArgumentArity> {
            self.0.declared_arity(target)
        }
        fn body_use(&self, target: u64) -> Result<Option<EntryRegisterParamUse>, ()> {
            self.0.body_use(target)
        }
        fn thunk_target(&self, target: u64) -> Option<u64> {
            (target == 0x2000).then_some(0x3000)
        }
    }
    // `call 0x2000` where 0x2000 is a PLT-style `jmp` to 0x3000, which
    // reads two registers.
    let graph = Thunked(receivers(
        "forwarded-thunk",
        vec![
            (0x1000, body(1, &[(Direct(0x2000), &[1, 2])])),
            (0x3000, body(2, &[])),
        ],
        vec![],
    ));
    let mut resolver = ForwardedArityResolver {
        receivers: &graph,
        stack: vec![0x1000],
    };
    assert_eq!(
        resolver.body_arity(&graph.0.bodies[&0x1000]).arity,
        Exact(2)
    );
}

#[test]
fn only_a_supervisor_call_userop_reads_the_argument_registers() {
    let callother = |index: i64| PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::CallOther,
        address: 0x1000,
        output: None,
        inputs: vec![Varnode::constant(index, 4)],
        asm_mnemonic: None,
    };
    let userops: std::collections::HashMap<u32, String> =
        [(5, "syscall".to_string()), (6, "LOCK".to_string())].into();
    assert!(super::callother_reads_argument_registers(
        &callother(5),
        &userops
    ));
    assert!(!super::callother_reads_argument_registers(
        &callother(6),
        &userops
    ));
    // A name the table does not have could be a supervisor call.
    assert!(super::callother_reads_argument_registers(
        &callother(7),
        &userops
    ));
    assert!(super::callother_reads_argument_registers(
        &callother(6),
        &Default::default()
    ));
}

#[test]
fn a_register_left_untouched_at_a_pointer_call_is_not_counted() {
    // `__fwritex(s, l, f)` ends in `f->write(f, s, l)` with `rcx`
    // untouched; it takes three arguments, not "at least three".
    let graph = receivers(
        "forwarded-indirect",
        vec![(0x1000, body(3, &[(Indirect, &[3, 4, 5])]))],
        vec![],
    );
    assert_eq!(resolve(&graph, 0x1000), Exact(3));
}

#[test]
fn a_declared_receiver_answers_without_its_body() {
    let graph = receivers(
        "forwarded-declared",
        vec![(0x1000, body(1, &[(Direct(0x2000), &[1, 2, 3])]))],
        vec![(0x2000, Exact(3))],
    );
    assert_eq!(resolve(&graph, 0x1000), Exact(3));
}

#[test]
fn a_slot_handed_to_an_unknown_receiver_leaves_a_lower_bound() {
    // A supervisor call, a cycle back into the body, a receiver whose
    // decode failed, and a variadic receiver past its fixed parameters
    // may each read the slot.
    for (label, graph) in [
        (
            "opaque",
            receivers(
                "forwarded-opaque",
                vec![(0x1000, body(1, &[(Opaque, &[0, 1])]))],
                vec![],
            ),
        ),
        (
            "cycle",
            receivers(
                "forwarded-cycle",
                vec![
                    (0x1000, body(1, &[(Direct(0x2000), &[1])])),
                    (0x2000, body(0, &[(Direct(0x1000), &[0, 1])])),
                ],
                vec![],
            ),
        ),
        (
            "undecodable",
            receivers(
                "forwarded-undecodable",
                vec![(0x1000, body(1, &[(Direct(0x2000), &[1])]))],
                vec![],
            ),
        ),
        (
            "variadic",
            receivers(
                "forwarded-variadic",
                vec![(0x1000, body(1, &[(Direct(0x2000), &[1, 2])]))],
                vec![(0x2000, AtLeast { min: 2 })],
            ),
        ),
    ] {
        let expected = if label == "variadic" {
            // Slot 1 is within the fixed parameters; slot 2 may be read.
            AtLeast { min: 2 }
        } else {
            AtLeast { min: 1 }
        };
        assert_eq!(resolve(&graph, 0x1000), expected, "{label}");
    }
}

#[test]
fn a_cached_answer_is_used_only_where_a_fresh_one_would_agree() {
    // FORWARDED_ARITY_DEPTH_LIMIT bodies each tail-jumping to the next,
    // ending in a body that reads two registers. From the top the limit
    // cuts the chain off; from one step down it does not. Asking the
    // shorter chain first caches its answers, and the longer chain must
    // still be cut off at the same place, or the answer would depend on
    // query order.
    let limit = FORWARDED_ARITY_DEPTH_LIMIT as u64;
    let mut bodies = Vec::new();
    for level in 0..limit {
        let address = 0x1000 * (level + 1);
        bodies.push((address, body(1, &[(Direct(address + 0x1000), &[1])])));
    }
    bodies.push((0x1000 * (limit + 1), body(2, &[])));
    let graph = receivers("forwarded-depth", bodies, vec![]);
    let top = 0x1000;
    let cold = resolve(&graph, top);
    assert_eq!(cold, AtLeast { min: 1 });
    assert_eq!(resolve(&graph, 0x2000), Exact(2), "one step down fits");
    assert_eq!(
        resolve(&graph, top),
        cold,
        "a warm cache must not change the answer"
    );
}

#[test]
fn callee_context_key_is_deterministic_and_sensitive_to_prototype_fields() {
    let call_a = PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::Call,
        address: 0x401000,
        output: None,
        inputs: vec![Varnode {
            space_id: 0,
            offset: 0x402000,
            size: 8,
            is_constant: true,
            constant_val: 0x402000,
        }],
        asm_mnemonic: None,
    };
    let call_b = PcodeOp {
        seq_num: 1,
        opcode: PcodeOpcode::Call,
        address: 0x401008,
        output: None,
        inputs: vec![Varnode {
            space_id: 0,
            offset: 0x403000,
            size: 8,
            is_constant: true,
            constant_val: 0x403000,
        }],
        asm_mnemonic: None,
    };
    let pcode_ab = test_pcode(vec![call_a.clone(), call_b.clone()]);
    let pcode_ba = test_pcode(vec![call_b, call_a]);

    let mut ctx = NirTypeContext::default();
    ctx.call_target_refs.insert(
        0x402000,
        CallTargetRef {
            address: Some(0x402000),
            symbol: "callee_a".into(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 200,
        },
    );
    ctx.call_prototype_summaries.insert(
        "callee_a".into(),
        NirCallPrototypeSummary {
            min_arity: 1,
            max_arity: 1,
            locked_exact_arity: Some(1),
            returns_void: false,
            ..Default::default()
        },
    );

    let k1 = super::callee_context_key(&pcode_ab, &ctx);
    let k2 = super::callee_context_key(&pcode_ba, &ctx);
    assert_eq!(k1, k2);
    assert_ne!(k1, 0);

    ctx.call_prototype_summaries
        .get_mut("callee_a")
        .unwrap()
        .returns_void = true;
    let k3 = super::callee_context_key(&pcode_ab, &ctx);
    assert_ne!(k1, k3);
}

#[test]
fn scoped_callee_type_context_restores_hints_and_summary_on_normal_drop_and_unwind() {
    let mut ctx = NirTypeContext::default();
    let original_summary = NirCallPrototypeSummary {
        min_arity: 2,
        max_arity: 2,
        locked_exact_arity: Some(2),
        ..Default::default()
    };
    let original_hints = NirFunctionHints {
        param_names: vec!["orig".to_string()],
        ..Default::default()
    };
    ctx.call_prototype_summaries
        .insert("target_fn".to_string(), original_summary.clone());
    ctx.function_hints = Some(original_hints.clone());

    {
        let scoped = super::ScopedCalleeTypeContext::enter(
            &mut ctx,
            "target_fn",
            NirFunctionHints {
                param_names: vec!["param_1".to_string()],
                ..Default::default()
            },
        );
        assert!(
            !scoped
                .context()
                .call_prototype_summaries
                .contains_key("target_fn")
        );
        assert_eq!(
            scoped
                .context()
                .function_hints
                .as_ref()
                .unwrap()
                .param_names,
            vec!["param_1"]
        );
    }
    assert_eq!(
        ctx.call_prototype_summaries.get("target_fn"),
        Some(&original_summary)
    );
    assert_eq!(ctx.function_hints, Some(original_hints.clone()));

    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _scoped = super::ScopedCalleeTypeContext::enter(
            &mut ctx,
            "target_fn",
            NirFunctionHints::default(),
        );
        panic!("simulated unwind inside callee preview");
    }));
    assert!(res.is_err());
    assert_eq!(
        ctx.call_prototype_summaries.get("target_fn"),
        Some(&original_summary)
    );
    assert_eq!(ctx.function_hints, Some(original_hints));
}

/// The three functions of `fixtures/callee_pointer_chain.c`, by address in
/// the stripped committed binary: `top(p)` calls `mid(p)` calls `leaf(p)`,
/// and only `leaf` dereferences.
const CHAIN_TOP: u64 = 0x401038;
const CHAIN_MID: u64 = 0x401019;
const CHAIN_LEAF: u64 = 0x401000;

fn refine_chain_top() -> NirTypeContext {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("callee_pointer_chain_x86_64.elf");
    let mut binary = fission_loader::loader::LoadedBinary::from_file(&path)
        .unwrap_or_else(|e| panic!("load committed fixture {}: {e}", path.display()));
    // The loader does not discover functions in a stripped image; the
    // pipeline does that above it. Name the three the way it would.
    binary.inner_mut().functions = [(CHAIN_LEAF, 0x19), (CHAIN_MID, 0x1f), (CHAIN_TOP, 0x1f)]
        .into_iter()
        .map(|(address, size)| fission_loader::loader::FunctionInfo {
            name: format!("sub_{address:x}"),
            address,
            size,
            ..Default::default()
        })
        .collect();
    binary.rebuild_function_indices();
    let pcode =
        crate::decode_rust_sleigh_pcode(&binary, "sub_401038", CHAIN_TOP, 0x21, 80, true, true)
            .expect("decode top");
    let mut ctx = NirTypeContext::default();
    super::refine_nir_type_context_with_callee_effect_summaries(&binary, &pcode, &mut ctx);
    ctx
}

/// `top` calls only `mid`, and `mid` only passes its argument on. That
/// `mid`'s parameter is a pointer is proven by `leaf` alone, so `top`'s
/// summary of `mid` has it only if `mid`'s own preview saw `leaf`'s.
#[test]
fn callee_summary_sees_the_pointer_its_callee_hands_the_argument_to() {
    let ctx = refine_chain_top();
    let mid = ctx
        .call_prototype_summaries
        .get(&format!("sub_{CHAIN_MID:x}"))
        .expect("summary of mid");
    assert_eq!(
        mid.param_pointer_pointees,
        vec![Some(NirCallPointerPointee::Int {
            bits: 32,
            signed: false
        })],
        "{mid:?}"
    );
}

#[test]
fn a_callee_that_calls_many_functions_is_not_looked_through() {
    use super::{
        CALLEE_SUMMARY_TRANSITIVE_MAX_CALLEES, callee_fan_out_allows_transitive_summaries,
    };
    assert!(callee_fan_out_allows_transitive_summaries(0));
    assert!(callee_fan_out_allows_transitive_summaries(
        CALLEE_SUMMARY_TRANSITIVE_MAX_CALLEES
    ));
    assert!(!callee_fan_out_allows_transitive_summaries(
        CALLEE_SUMMARY_TRANSITIVE_MAX_CALLEES + 1
    ));
}

/// The levels below a direct callee are scratch for that callee's preview:
/// what `top` is decompiled with must not depend on them, or the output
/// would depend on which functions were decompiled before it.
#[test]
fn callee_summaries_of_inner_levels_do_not_leak_into_the_caller_context() {
    let ctx = refine_chain_top();
    let leaf = format!("sub_{CHAIN_LEAF:x}");
    assert!(!ctx.call_prototype_summaries.contains_key(&leaf), "{ctx:?}");
    assert!(!ctx.call_effect_summaries.contains_key(&leaf), "{ctx:?}");
}
