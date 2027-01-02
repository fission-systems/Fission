use super::*;
use crate::product::AssuranceBand;

fn audit_with(escaped: Vec<EscapedFramePointer>) -> FrameExclusionAudit {
    let spec = FrameExclusionSpec::from_abi(0x7fff_0000, 8, false, 8, 6, &[]);
    FrameExclusionAudit {
        spec,
        endian: fission_emulator::arch::Endianness::Little,
        excluded_write_bytes: 0,
        caller_stack_write_addrs: Vec::new(),
        aliased_input_addrs: Vec::new(),
        escaped_frame_pointers: escaped,
        boundary_overlaps: Vec::new(),
        sp_delta: Some(0),
        clobbered_callee_saved: Vec::new(),
        justification: FrameExclusionJustification::JustifiedPrivateFrame,
    }
}

fn inferred(extent: std::ops::Range<u64>) -> KnownObject {
    KnownObject {
        extent,
        declared: false,
    }
}

#[test]
fn escaped_interior_pointer_reaches_the_whole_object_both_directions() {
    let entry = 0x7fff_0000u64;
    let object = inferred(entry - 0x200..entry - 0x100);
    let audit = audit_with(vec![EscapedFramePointer::Returned(entry - 0x180)]);
    let obs = bound_escaped_frame_objects(&audit, std::slice::from_ref(&object), &BTreeMap::new());
    assert_eq!(obs.observable, vec![object]);
    assert!(obs.unbounded.is_empty());
}

#[test]
fn one_past_the_end_pointer_reaches_the_object_it_ends() {
    let entry = 0x7fff_0000u64;
    let object = inferred(entry - 0x40..entry - 0x20);
    let audit = audit_with(vec![EscapedFramePointer::PassedToCall {
        call_index: 0,
        site: 0x1000,
        ptr: object.extent.end,
    }]);
    let obs = bound_escaped_frame_objects(&audit, std::slice::from_ref(&object), &BTreeMap::new());
    assert_eq!(obs.observable, vec![object]);
}

#[test]
fn overlapping_objects_are_all_observable() {
    let entry = 0x7fff_0000u64;
    let wide = inferred(entry - 0x100..entry - 0x80);
    let narrow = inferred(entry - 0xc0..entry - 0xb8);
    let audit = audit_with(vec![EscapedFramePointer::Returned(entry - 0xbc)]);
    let obs =
        bound_escaped_frame_objects(&audit, &[wide.clone(), narrow.clone()], &BTreeMap::new());
    assert_eq!(obs.observable.len(), 2);
    assert!(obs.observable.contains(&wide) && obs.observable.contains(&narrow));
}

#[test]
fn escaped_address_outside_known_objects_is_unbounded_not_windowed() {
    let entry = 0x7fff_0000u64;
    let audit = audit_with(vec![EscapedFramePointer::StoredExternally {
        at: 0x60_0000,
        target: entry - 0x300,
    }]);
    let obs = bound_escaped_frame_objects(
        &audit,
        &[inferred(entry - 0x40..entry - 0x20)],
        &BTreeMap::new(),
    );
    assert!(obs.observable.is_empty());
    assert_eq!(obs.unbounded.len(), 1);
}

#[test]
fn frame_pointer_held_in_an_escaped_object_is_followed() {
    let entry = 0x7fff_0000u64;
    let outer = inferred(entry - 0x40..entry - 0x20);
    let inner = inferred(entry - 0x100..entry - 0xc0);
    let held = entry - 0xf0;
    let writes: BTreeMap<u64, u8> = held
        .to_le_bytes()
        .iter()
        .enumerate()
        .map(|(i, b)| (outer.extent.start + i as u64, *b))
        .collect();
    let audit = audit_with(vec![EscapedFramePointer::PassedToCall {
        call_index: 0,
        site: 0x1000,
        ptr: outer.extent.start,
    }]);
    let obs = bound_escaped_frame_objects(&audit, &[outer.clone(), inner.clone()], &writes);
    assert!(obs.observable.contains(&outer) && obs.observable.contains(&inner));
    // An unbounded pointer held inside the object is reported, not ignored.
    let obs = bound_escaped_frame_objects(&audit, std::slice::from_ref(&outer), &writes);
    assert_eq!(obs.unbounded.len(), 1, "{obs:?}");
}

#[test]
fn escaped_object_differences_by_provenance() {
    let base = 0x7fff_0000u64 - 0x40;
    let machine: BTreeMap<u64, u8> = [(base, 0x2a)].into_iter().collect();
    let zero = |_: u64| Some(0u8);
    // Machine-only store in an inferred extent: unknown, not a divergence.
    let mut unknown = Vec::new();
    let objects = [inferred(base..base + 8)];
    assert_eq!(
        compare_escaped_objects(
            "hir",
            &BTreeMap::new(),
            &machine,
            &objects,
            zero,
            &mut unknown
        ),
        None
    );
    assert_eq!(unknown.len(), 1);
    // Machine-only store in a declared caller object: divergence.
    let mut unknown = Vec::new();
    let declared = [KnownObject {
        extent: base..base + 8,
        declared: true,
    }];
    assert!(
        compare_escaped_objects(
            "hir",
            &BTreeMap::new(),
            &machine,
            &declared,
            zero,
            &mut unknown
        )
        .is_some()
    );
    // Tree stored a different value: divergence even in an inferred extent.
    let tree: BTreeMap<u64, u8> = [(base, 0x2b)].into_iter().collect();
    assert!(
        compare_escaped_objects("hir", &tree, &machine, &objects, zero, &mut Vec::new()).is_some()
    );
    // Tree stored where the machine left the byte: divergence.
    let tree: BTreeMap<u64, u8> = [(base + 4, 0x01)].into_iter().collect();
    assert!(
        compare_escaped_objects(
            "hir",
            &tree,
            &BTreeMap::new(),
            &objects,
            zero,
            &mut Vec::new()
        )
        .is_some()
    );
    // Agreement.
    let mut unknown = Vec::new();
    assert_eq!(
        compare_escaped_objects("hir", &machine, &machine, &objects, zero, &mut unknown),
        None
    );
    assert!(unknown.is_empty());
}

#[test]
fn frame_wide_difference_sees_bytes_past_an_inferred_extent() {
    let spec = FrameExclusionSpec::from_abi(0x7fff_0000, 8, false, 8, 6, &[]);
    let zero = |_: u64| Some(0u8);
    let past = spec.entry_sp - 0x40;
    let machine: BTreeMap<u64, u8> = [(past, 0x2a)].into_iter().collect();
    assert!(frame_wide_difference("hir", &spec, &BTreeMap::new(), &machine, zero).is_some());
    assert_eq!(
        frame_wide_difference("hir", &spec, &machine, &machine, zero),
        None
    );
    // Bytes above the private frame are not part of this check.
    let caller: BTreeMap<u64, u8> = [(spec.entry_sp + 0x10, 1)].into_iter().collect();
    assert_eq!(
        frame_wide_difference("hir", &spec, &BTreeMap::new(), &caller, zero),
        None
    );
}

#[test]
fn callee_escape_bounded_only_by_inferred_extent_is_flagged() {
    let entry = 0x7fff_0000u64;
    let object = inferred(entry - 0x40..entry - 0x20);
    let audit = audit_with(vec![EscapedFramePointer::PassedToCall {
        call_index: 0,
        site: 0x1000,
        ptr: object.extent.start,
    }]);
    let obs = bound_escaped_frame_objects(&audit, std::slice::from_ref(&object), &BTreeMap::new());
    assert_eq!(obs.inferred_only.len(), 1);
    let declared = KnownObject {
        extent: object.extent.clone(),
        declared: true,
    };
    let obs = bound_escaped_frame_objects(&audit, &[declared], &BTreeMap::new());
    assert!(obs.inferred_only.is_empty());
}

#[test]
fn declared_case_memory_forms_contiguous_objects() {
    let mem = [(0x10, 0u8), (0x11, 0), (0x13, 0), (0x12, 0), (0x20, 0)];
    assert_eq!(declared_objects(&mem), vec![0x10..0x14, 0x20..0x21]);
}

#[test]
fn a_return_register_is_clean_when_its_high_half_is_zero_or_the_sign_extension() {
    let clean = |raw, bits, slot| return_register_extends_cleanly(raw, bits, slot);
    assert!(clean(0x0000_0000_8000_0005, 32, 64));
    assert!(clean(0xffff_ffff_8000_0005, 32, 64), "sign extension");
    assert!(clean(0x0000_0000_0000_0005, 8, 64));
    // The 64-bit argument handed back whole: neither extension.
    assert!(!clean(0x0000_0001_0000_0005, 32, 64));
    assert!(
        !clean(0xffff_ffff_0000_0005, 32, 64),
        "ones above a clear sign bit"
    );
    assert!(!clean(0x8000_0000_0000_0005, 32, 64));
    // A byte or halfword result may be written alone (`setcc %al`): not checked.
    assert!(clean(0x0000_0001_1234_5605, 8, 64));
    assert!(clean(0xffff_ffff_0000_0001, 1, 64));
    // A tree as wide as the register, or a 32-bit register, has no high half.
    assert!(clean(0x0000_0001_0000_0005, 64, 64));
    assert!(clean(0x8000_0005, 32, 32));
}

#[test]
fn denominator_consistency_flags_an_uncounted_divergence() {
    let ok = GroundTruthDenominators {
        planned_runs: 2,
        attempted_runs: 2,
        checked_runs: 1,
        diverged_runs: 1,
        unknown_runs: 1,
        abi_violation_runs: 1,
        ..GroundTruthDenominators::default()
    };
    assert_eq!(ok.consistency_error(), None);
    let missing = GroundTruthDenominators {
        diverged_runs: 0,
        ..ok
    };
    assert!(missing.consistency_error().is_some());
}

#[test]
fn a_budget_stop_must_account_for_every_planned_run() {
    let stopped = GroundTruthDenominators {
        planned_runs: 256,
        attempted_runs: 64,
        unknown_runs: 64,
        budget_stopped_runs: 192,
        ..GroundTruthDenominators::default()
    };
    assert_eq!(stopped.consistency_error(), None);
    // Runs neither attempted nor reported as stopped.
    let lost = GroundTruthDenominators {
        budget_stopped_runs: 100,
        ..stopped
    };
    assert!(lost.consistency_error().is_some());
    // A stop is only for suites where nothing was checked.
    let checked = GroundTruthDenominators {
        checked_runs: 1,
        agreed_runs: 1,
        synthetic_model_runs: 1,
        unknown_runs: 63,
        ..stopped
    };
    assert!(checked.consistency_error().is_some());
}

#[test]
fn budgets_and_unmodeled_divide_traps_are_not_comparable() {
    use TerminationKind as T;
    assert!(unknown_termination_reason(&T::HitBudget, &T::Returned).is_some());
    assert!(unknown_termination_reason(&T::Returned, &T::HitBudget).is_some());
    assert!(
        unknown_termination_reason(&T::Returned, &T::Trap("interp: division by zero".into()))
            .is_some()
    );
    assert!(
        unknown_termination_reason(
            &T::Returned,
            &T::Trap("interp: load from unmapped address 0x0".into())
        )
        .is_none()
    );
    assert!(unknown_termination_reason(&T::ProcessExited, &T::Returned).is_none());
    assert!(unknown_termination_reason(&T::Fault("x".into()), &T::Trap("y".into())).is_some());
}

fn slots_of(params: &[(&str, Option<NirBindingOrigin>)]) -> Vec<usize> {
    param_slots(params.iter().copied())
}

#[test]
fn a_dropped_parameter_leaves_the_rest_in_their_slots() {
    assert_eq!(slots_of(&[("param_1", None), ("param_3", None)]), [0, 2]);
    assert_eq!(
        slots_of(&[
            ("fd", Some(NirBindingOrigin::ParamIndex(1))),
            ("param_4", None)
        ]),
        [1, 3]
    );
    // Explicit ABI slots survive changes in the declaration's order.
    assert_eq!(
        slots_of(&[
            ("second", Some(NirBindingOrigin::ParamIndex(1))),
            ("first", Some(NirBindingOrigin::ParamIndex(0))),
        ]),
        [1, 0]
    );
    assert_eq!(slots_of(&[("param_3", None), ("param_1", None)]), [2, 0]);
    // Missing, duplicate and out-of-range evidence uses the positional fallback.
    assert_eq!(slots_of(&[("argc", None), ("argv", None)]), [0, 1]);
    assert_eq!(slots_of(&[("param_3", None), ("param_3", None)]), [0, 1]);
    assert_eq!(slots_of(&[("param_40", None)]), [0]);
}

/// `compare_calls` with every callee's prototype declared: an argument
/// difference is a difference.
fn declared_compare(calls: &[CallEvent], machine: &[ObservedCall]) -> Option<String> {
    let declared = calls.iter().map(|c| c.target.clone()).collect();
    compare_calls(
        "hir",
        calls,
        machine,
        &declared,
        &BTreeSet::new(),
        &mut None,
        &mut None,
        &mut None,
    )
}

/// At a call whose prototype was recovered, a differing argument is a
/// suspect and the rest of the sequence is still compared: a call that is
/// missing afterwards is a difference outright.
#[test]
fn an_argument_at_a_recovered_prototype_is_a_suspect() {
    let tree = [event(0x10, &[1]), event(0x20, &[2])];
    let mut suspect = None;
    let none = BTreeSet::new();
    assert_eq!(
        compare_calls(
            "hir",
            &tree,
            &[observed(0x10, &[9]), observed(0x20, &[2])],
            &none,
            &BTreeSet::new(),
            &mut None,
            &mut suspect,
            &mut None,
        ),
        None
    );
    assert!(suspect.is_some_and(|s| s.contains("argument 0")));
    let mut suspect = None;
    assert!(
        compare_calls(
            "hir",
            &tree[..1],
            &[observed(0x10, &[9]), observed(0x20, &[2])],
            &none,
            &BTreeSet::new(),
            &mut None,
            &mut suspect,
            &mut None,
        )
        .is_some_and(|d| d.contains("missing from the tree"))
    );
}

#[test]
fn an_unmatched_repeat_of_a_tail_jump_is_unknown() {
    let call = event(0x20, &[2]);
    let calls = [call];
    let machine = [observed(0x20, &[2]), observed(0x20, &[2])];
    let tail_jumps = BTreeSet::from([0x20]);
    let mut unresolved = None;

    assert_eq!(
        compare_calls(
            "hir",
            &calls,
            &machine,
            &BTreeSet::new(),
            &tail_jumps,
            &mut unresolved,
            &mut None,
            &mut None,
        ),
        None
    );
    assert!(unresolved.is_some_and(|reason| {
        reason.contains("repeated tail jump") && reason.contains("call sequence is unknown")
    }));
}

fn event(site: u64, args: &[i64]) -> CallEvent {
    CallEvent {
        site: Some(site),
        target: format!("sub_{site:x}"),
        args: args.to_vec(),
        arg_bits: vec![32; args.len()],
    }
}

fn observed(site: u64, args: &[u64]) -> ObservedCall {
    ObservedCall {
        site,
        args: args.to_vec(),
    }
}

#[test]
fn stack_arguments_are_not_a_successful_register_only_comparison() {
    // i386: no argument registers, even if the tree dropped every arg.
    for args in [&[7_i64, 8][..], &[][..]] {
        let tree = [event(0x10, args)];
        let machine = [observed(0x10, &[])];
        assert_eq!(declared_compare(&tree, &machine), None);
        assert!(
            unobserved_call_arguments("hir", &tree, &machine)
                .is_some_and(|reason| reason.contains("unobserved stack arguments"))
        );
    }

    // Win64: a fifth tree argument is unresolved despite four matches.
    let tree = [event(0x10, &[1, 2, 3, 4, 5])];
    let machine = [observed(0x10, &[1, 2, 3, 4])];
    assert_eq!(declared_compare(&tree, &machine), None);
    assert!(unobserved_call_arguments("hir", &tree, &machine).is_some());

    let register_only = [event(0x10, &[1, 2, 3, 4])];
    assert_eq!(
        unobserved_call_arguments("hir", &register_only, &machine),
        None
    );
    assert_eq!(unobserved_call_arguments("hir", &[], &[]), None);
    assert!(declared_compare(&tree, &[observed(0x10, &[9, 2, 3, 4])]).is_some());
}

#[test]
fn matching_calls_agree_and_register_garbage_above_the_width_is_ignored() {
    let tree = [event(0x10, &[5, -1])];
    let machine = [observed(0x10, &[0xdead_0000_0005, 0xffff_ffff, 0x77])];
    assert_eq!(declared_compare(&tree, &machine), None);
}

#[test]
fn a_32_bit_argument_extended_to_64_is_strict_for_declared_and_uncertain_for_recovered() {
    // `read(-1, ..)`: the tree's int argument sign-extended, the machine's
    // `mov edi, -1` zero-extended. A declared prototype is compared strictly
    // at its declared 64-bit width, so the two are not treated as equal.
    let tree = [CallEvent {
        arg_bits: vec![64],
        ..event(0x10, &[-1])
    }];
    assert!(declared_compare(&tree, &[observed(0x10, &[0xffff_ffff])]).is_some());

    // For a recovered prototype the ABI width-extension allowance still
    // matches, but the match is explicitly recorded as uncertain rather than
    // silently treated as typed agreement.
    let mut uncertainty = None;
    assert_eq!(
        compare_calls(
            "hir",
            &tree,
            &[observed(0x10, &[0xffff_ffff])],
            &BTreeSet::new(),
            &BTreeSet::new(),
            &mut None,
            &mut None,
            &mut uncertainty,
        ),
        None
    );
    assert!(
        uncertainty
            .as_deref()
            .is_some_and(|u| u.contains("recovered-prototype ABI extension allowance")),
        "{uncertainty:?}"
    );

    // A different low half is still a different argument, and a 64-bit
    // value the machine really passed in full is compared in full.
    assert!(declared_compare(&tree, &[observed(0x10, &[0xffff_fffe])]).is_some());
    let wide = [CallEvent {
        arg_bits: vec![64],
        ..event(0x10, &[0x1_0000_0001])
    }];
    assert!(declared_compare(&wide, &[observed(0x10, &[0x1])]).is_some());
}

#[test]
fn a_call_the_tree_dropped_or_an_argument_it_changed_is_reported() {
    let machine = [observed(0x10, &[5]), observed(0x20, &[6])];
    let dropped = [event(0x10, &[5])];
    assert!(
        declared_compare(&dropped, &machine)
            .unwrap()
            .contains("missing")
    );
    let changed = [event(0x10, &[5]), event(0x20, &[7])];
    assert!(
        declared_compare(&changed, &machine)
            .unwrap()
            .contains("argument 0")
    );
    let extra = [event(0x10, &[5]), event(0x20, &[6]), event(0x30, &[1])];
    assert!(declared_compare(&extra, &machine).is_some());
}

#[test]
fn a_store_the_tree_dropped_or_invented_is_reported() {
    let baseline = |addr: u64| (addr < 0x2000).then_some(0u8);
    let machine: BTreeMap<u64, u8> = [(0x1000, 7)].into_iter().collect();
    let same: BTreeMap<u64, u8> = [(0x1000, 7)].into_iter().collect();
    assert_eq!(
        compare_writes("hir", &same, &machine, &HashMap::new(), baseline),
        None
    );
    let dropped = BTreeMap::new();
    assert!(compare_writes("hir", &dropped, &machine, &HashMap::new(), baseline).is_some());
    let invented: BTreeMap<u64, u8> = [(0x1000, 7), (0x1004, 1)].into_iter().collect();
    assert!(compare_writes("hir", &invented, &machine, &HashMap::new(), baseline).is_some());
    // Storing the value already there is no difference.
    let redundant: BTreeMap<u64, u8> = [(0x1000, 7), (0x1004, 0)].into_iter().collect();
    assert_eq!(
        compare_writes("hir", &redundant, &machine, &HashMap::new(), baseline),
        None
    );
}

#[test]
fn ground_truth_report_projects_to_trace_validated_never_proven() {
    let foundation = FoundationIdentity {
        model_version: 1,
        function_address: 0x1000,
        block_count: 1,
        op_count: 2,
        digest: 0x1234,
    };
    let report = GroundTruthReport {
        outcome: VerifyOutcome::Equivalent { checked: 16 },
        policy: InitialStatePolicy::synthetic_default(),
        observation_scope: ConcreteObservationScope::for_function(32, true),
        denominators: GroundTruthDenominators {
            planned_runs: 16,
            attempted_runs: 16,
            checked_runs: 16,
            agreed_runs: 16,
            synthetic_model_runs: 12,
            native_admissible_runs: 4,
            ..GroundTruthDenominators::default()
        },
        assumptions: build_report_assumptions(
            &InitialStatePolicy::synthetic_default(),
            &Grounding::default(),
        ),
        unresolved_effects: Vec::new(),
        witnesses: Vec::new(),
    };
    let assurance = report
        .to_assurance_report(foundation)
        .expect("assurance projection");
    assert!(!assurance.is_proven());
    assert!(!assurance.is_unconditionally_proven());
    assert!(assurance.is_sampled_only());
    assert!(assurance.is_trace_only());
    assert_eq!(
        assurance.band(),
        crate::product::AssuranceBand::TraceValidated
    );
    assert_eq!(report.native_admissible_agreements(), 4);
    assert_eq!(report.synthetic_agreements(), 12);
}

const FOUNDATION_FOR_REPORT_TESTS: FoundationIdentity = FoundationIdentity {
    model_version: 1,
    function_address: 0x1000,
    block_count: 1,
    op_count: 2,
    digest: 0x1234,
};

fn concrete_report_with(
    outcome: VerifyOutcome,
    denominators: GroundTruthDenominators,
    unresolved_effects: Vec<UnresolvedEffect>,
) -> GroundTruthReport {
    GroundTruthReport {
        outcome,
        policy: InitialStatePolicy::synthetic_default(),
        observation_scope: ConcreteObservationScope::for_function(32, true),
        denominators,
        assumptions: Vec::new(),
        unresolved_effects,
        witnesses: Vec::new(),
    }
}

#[test]
fn concrete_scope_projection_preserves_bits_callee_saved_and_comparison_policies() {
    let concrete = ConcreteObservationScope::for_function(32, false);
    let projected = concrete.to_product_scope();
    assert_eq!(projected.return_value, false);
    assert_eq!(projected.return_bits, Some(32));
    assert_eq!(projected.exit_kind, concrete.exit_kind_checked);
    assert_eq!(projected.callee_saved, concrete.callee_saved_checked);
    assert_eq!(
        projected.memory_comparison,
        Some(concrete.memory_comparison)
    );
    assert_eq!(projected.call_comparison, Some(concrete.call_comparison));
    assert_eq!(projected.traps, concrete.traps_and_faults_checked);
    assert_eq!(projected.unsupported_effects, concrete.unsupported_effects);

    // F-015: the final-state memory policy and its order limitation are
    // explicit in the projected contract, not hidden in prose.
    assert!(
        !concrete
            .memory_comparison
            .observes_intermediate_store_order()
    );
    assert!(
        projected
            .unsupported_effects
            .iter()
            .any(|effect| effect.contains("intermediate store ordering")),
        "{:?}",
        projected.unsupported_effects
    );
}

#[test]
fn relation_report_separates_hir_agreement_from_prehir_skip_and_cross_stage_loss() {
    let skipped = concrete_report_with(
        VerifyOutcome::Equivalent { checked: 16 },
        GroundTruthDenominators {
            planned_runs: 16,
            attempted_runs: 16,
            checked_runs: 16,
            agreed_runs: 16,
            native_admissible_runs: 4,
            synthetic_model_runs: 12,
            prehir_skipped_runs: 4,
            ..GroundTruthDenominators::default()
        },
        vec![UnresolvedEffect {
            kind: UnresolvedEffectKind::Other,
            description: "PreHIR could not evaluate 4 of 16 runs".to_string(),
        }],
    );
    let relations = skipped.relation_report();
    assert_eq!(
        relations.machine_to_hir,
        GroundTruthRelationVerdict::Equivalent { checked: 16 }
    );
    assert!(matches!(
        relations.machine_to_prehir,
        GroundTruthRelationVerdict::Inconclusive { checked: 12, .. }
    ));
    assert!(matches!(
        relations.prehir_to_hir,
        GroundTruthRelationVerdict::Inconclusive { checked: 12, .. }
    ));

    // HIR agrees with the machine, PreHIR does not: the layer of loss is
    // PreHIR, and Machine<->HIR remains Equivalent.
    let diverged = concrete_report_with(
        VerifyOutcome::Diverged(vec![Divergence {
            run: Some(0),
            args: vec![1],
            prehir_result: Some(5),
            hir_result: Some(7),
            emulator_result: Some(7),
            detail: None,
        }]),
        GroundTruthDenominators {
            planned_runs: 1,
            attempted_runs: 1,
            checked_runs: 1,
            diverged_runs: 1,
            ..GroundTruthDenominators::default()
        },
        Vec::new(),
    );
    let relations = diverged.relation_report();
    assert_eq!(
        relations.machine_to_hir,
        GroundTruthRelationVerdict::Equivalent { checked: 1 }
    );
    assert_eq!(
        relations.machine_to_prehir,
        GroundTruthRelationVerdict::Diverged {
            witnessed: 1,
            checked: 1
        }
    );
    assert_eq!(
        relations.prehir_to_hir,
        GroundTruthRelationVerdict::Diverged {
            witnessed: 1,
            checked: 1
        }
    );
}

#[test]
fn sampling_evidence_summary_separates_native_and_synthetic_agreement() {
    let base_denoms = GroundTruthDenominators {
        planned_runs: 16,
        attempted_runs: 16,
        checked_runs: 16,
        agreed_runs: 16,
        native_admissible_runs: 0,
        synthetic_model_runs: 16,
        ..GroundTruthDenominators::default()
    };
    let synthetic = concrete_report_with(
        VerifyOutcome::Equivalent { checked: 16 },
        base_denoms,
        Vec::new(),
    );
    let summary = synthetic.sampling_evidence_summary();
    assert_eq!(summary.native_admissible_agreements, 0);
    assert_eq!(summary.synthetic_model_agreements, 16);
    assert_eq!(summary.class, SamplingEvidenceClass::SyntheticModelOnly);
    let assurance = synthetic
        .to_assurance_report(FOUNDATION_FOR_REPORT_TESTS)
        .expect("assurance projection");
    assert_eq!(assurance.band(), AssuranceBand::TraceValidated);
    assert!(
        assurance
            .evidence()
            .unresolved_effects
            .iter()
            .any(|effect| {
                effect.description.contains("SyntheticModel execution")
                    && effect.description.contains("not native-admissible")
            })
    );

    let native = concrete_report_with(
        VerifyOutcome::Equivalent { checked: 16 },
        GroundTruthDenominators {
            native_admissible_runs: 16,
            synthetic_model_runs: 0,
            ..base_denoms
        },
        Vec::new(),
    );
    assert_eq!(
        native.sampling_evidence_summary().class,
        SamplingEvidenceClass::NativeAdmissibleOnly
    );
    assert!(
        native
            .to_assurance_report(FOUNDATION_FOR_REPORT_TESTS)
            .expect("assurance projection")
            .evidence()
            .unresolved_effects
            .iter()
            .all(|effect| !effect.description.contains("SyntheticModel execution"))
    );

    let mixed = concrete_report_with(
        VerifyOutcome::Equivalent { checked: 16 },
        GroundTruthDenominators {
            native_admissible_runs: 4,
            synthetic_model_runs: 12,
            ..base_denoms
        },
        Vec::new(),
    );
    assert_eq!(
        mixed.sampling_evidence_summary().class,
        SamplingEvidenceClass::Mixed
    );
}

#[test]
fn a_slot_request_needs_the_same_site_and_single_word_arguments() {
    use super::compare::requested_call_slots;
    let mut call = event(0x10, &[1, 2, 3, 4, 5]);
    assert_eq!(requested_call_slots(Some(&call), 0x10, 32), 5);
    assert_eq!(requested_call_slots(Some(&call), 0x20, 32), 0);
    call.arg_bits[0] = 64;
    assert_eq!(requested_call_slots(Some(&call), 0x10, 32), 0);
    assert_eq!(requested_call_slots(Some(&call), 0x10, 64), 5);
}
