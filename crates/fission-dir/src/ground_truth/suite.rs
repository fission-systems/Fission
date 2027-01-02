use fission_midend_core::ir::{HirFunction, NirType};
use fission_midend_prehir::PreHirFunction;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::classify::{
    RunSuiteKind, UnextendedRun, build_report_assumptions, classify_interp_err,
    classify_machine_err, classify_run_admissibility, demote_unextended_run, is_floating_abi_type,
    mask_to_width, push_witness_bounded, return_register_extends_cleanly, unanswered_reason,
    unknown_termination_reason,
};
use super::compare::{
    CallEffects, KnownObject, bound_escaped_frame_objects, compare_calls, compare_escaped_objects,
    compare_writes, declared_objects, frame_offsets, frame_resident_locals, frame_slots_of,
    frame_wide_difference, observable_tree_writes, param_slots, prefix_call_difference,
    tree_argument, type_bytes, unobserved_call_arguments,
};
use super::types::{
    BUDGET_STOP_RUNS, ConcreteObservationScope, ConcreteWitness, GroundTruthDenominators,
    GroundTruthReport, Grounding, MAX_INTERP_SYNTHETIC_SAMPLES, MAX_REPORTED_DIVERGENCES,
    StubSummary, TerminationKind, WitnessKind,
};
use crate::call_sites::MachineFlow;
use crate::emu_driver::{
    CallOutcome, CallStub, EmulatorHarness, FrameExclusionJustification, StubbedEnd,
};
use crate::eval::{
    UndefinedRead, World, hir_addressed_locals, hir_free_names, hir_local_addresses_reach_frame,
    hir_mentioned_names, hir_read_unassigned_locals, normalize, prehir_addressed_locals,
    prehir_local_addresses_reach_frame, prehir_read_unassigned_locals, run_hir, run_prehir,
    width_of,
};
use crate::initial_state::{
    InitialState, InitialStateIdentity, InitialStatePolicy, StateAdmissibility,
};
use crate::product::{UnresolvedEffect, UnresolvedEffectKind};
use crate::report::{Divergence, UnsupportedReason, VerifyOutcome};

pub(super) fn run_ground_truth_suite(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &PreHirFunction,
    hir: &HirFunction,
    grounding: &Grounding,
    policy: InitialStatePolicy,
    suite: RunSuiteKind<'_>,
) -> GroundTruthReport {
    let planned_runs = match suite {
        RunSuiteKind::SyntheticPlan(plan) => plan.runs,
        RunSuiteKind::NativeCase(_) => 1,
    };
    let return_bits = if matches!(&hir.return_type, NirType::Ptr(_)) {
        harness.pointer_bits()
    } else {
        width_of(&hir.return_type).clamp(1, 64)
    };
    // A function the binary's debug info declares `void` has no result: the
    // machine's return register holds whatever the last instruction left, and
    // PreHIR, built before the declaration applied, still returns it.
    let returns_nothing = crate::diff::declared_void(hir, grounding.debug_info_declares_void);
    let declares_value = !returns_nothing
        && (!matches!(hir.return_type, NirType::Unknown)
            || !matches!(prehir.return_type, NirType::Unknown));
    let observation_scope = ConcreteObservationScope::for_function(return_bits, declares_value);
    let assumptions = build_report_assumptions(&policy, grounding);

    let early_unsupported = |reason: UnsupportedReason, extra_effect: Option<UnresolvedEffect>| {
        let mut unresolved = Vec::new();
        if let Some(effect) = extra_effect {
            unresolved.push(effect);
        }
        GroundTruthReport {
            outcome: VerifyOutcome::Unsupported(reason),
            policy: policy.clone(),
            observation_scope: observation_scope.clone(),
            denominators: GroundTruthDenominators {
                planned_runs,
                ..GroundTruthDenominators::default()
            },
            assumptions: assumptions.clone(),
            unresolved_effects: unresolved,
            witnesses: Vec::new(),
        }
    };

    if hir.return_type.contains_vector()
        || prehir.return_type.contains_vector()
        || hir.params.iter().any(|p| p.ty.contains_vector())
        || prehir.params.iter().any(|p| p.ty.contains_vector())
    {
        return early_unsupported(
            UnsupportedReason::Construct("vector ABI in scalar ground-truth"),
            Some(UnresolvedEffect {
                kind: UnresolvedEffectKind::UnsupportedOpcode,
                description: "vector parameter or return ABI requires a lane-typed verifier"
                    .to_string(),
            }),
        );
    }

    // The tree's declared signature is the thing being tested. Machine
    // evidence must also be checked, otherwise a lost SIMD signature
    // (e.g. pxor xmm1,xmm0 printed as void f(void)) vacuously agrees.
    if let Some(site) = grounding
        .flow
        .as_ref()
        .and_then(|flow| flow.fp_boundary_site)
    {
        return early_unsupported(
            UnsupportedReason::Construct(
                "floating-point/vector machine operations in ground-truth",
            ),
            Some(UnresolvedEffect {
                kind: UnresolvedEffectKind::UnsupportedOpcode,
                description: format!(
                    "machine operation at {site:#x} moves floating-point/vector state across the function boundary (an argument read before it is written, or a result left unread in a return register); the integer-only verifier cannot observe it"
                ),
            }),
        );
    }

    if is_floating_abi_type(&hir.return_type, hir.surface_return_type_name.as_deref())
        || hir
            .params
            .iter()
            .any(|p| is_floating_abi_type(&p.ty, p.surface_type_name.as_deref()))
        || is_floating_abi_type(
            &prehir.return_type,
            prehir.surface_return_type_name.as_deref(),
        )
        || prehir
            .params
            .iter()
            .any(|p| is_floating_abi_type(&p.ty, p.surface_type_name.as_deref()))
    {
        return early_unsupported(
            UnsupportedReason::Construct("floating-point ABI in ground-truth"),
            Some(UnresolvedEffect {
                kind: UnresolvedEffectKind::UnsupportedOpcode,
                description: "floating-point parameter or return ABI is not modeled".to_string(),
            }),
        );
    }

    if let Some(name) = hir_mentioned_names(hir)
        .into_iter()
        .find(|name| grounding.ambiguous_globals.contains(name))
    {
        return early_unsupported(
            UnsupportedReason::Harness(format!(
                "global '{name}' names several objects; the text does not say which"
            )),
            Some(UnresolvedEffect {
                kind: UnresolvedEffectKind::MemoryAlias,
                description: format!("global '{name}' resolved ambiguously across symbols"),
            }),
        );
    }

    let mut free = hir_free_names(hir);
    free.extend(
        hir.locals
            .iter()
            .filter(|local| local.initializer.is_none())
            .map(|local| local.name.clone()),
    );
    free.extend(
        prehir
            .locals
            .iter()
            .filter(|local| local.initializer.is_none())
            .map(|local| local.name.clone()),
    );
    free.sort();
    free.dedup();
    free.retain(|name| !grounding.globals.contains_key(name));
    let slot_bits = harness.pointer_bits();
    // Only an independent declaration can distinguish a single int from
    // a wide result narrowed by both trees. Scratch bits left by a stub
    // (including a companion register) are outside that declared result.
    let declared_int = grounding.debug_info_declares_int
        && matches!(slot_bits, 32 | 64)
        && matches!(hir.return_type, NirType::Int { bits: 32, .. });
    let word32_extension = harness.word32_extension(hir.calling_convention);
    let slots = param_slots(hir.params.iter().map(|p| (p.name.as_str(), p.origin)));
    let prehir_slots = param_slots(prehir.params.iter().map(|p| (p.name.as_str(), p.origin)));
    let slot_count = slots
        .iter()
        .chain(&prehir_slots)
        .max()
        .map_or(0, |&s| s + 1);

    let hir_local_offsets = match frame_offsets(
        &frame_resident_locals(
            hir_addressed_locals(&hir.body, &hir.locals),
            hir_local_addresses_reach_frame(&hir.body, &hir.locals),
            hir.locals.iter().map(|local| local.name.as_str()),
            &grounding.frame_offsets,
        ),
        &grounding.frame_offsets,
    ) {
        Ok(offsets) => offsets,
        Err(reason) => {
            return early_unsupported(
                UnsupportedReason::Interpreter(format!("hir: {reason}")),
                None,
            );
        }
    };
    let prehir_local_offsets = frame_offsets(
        &frame_resident_locals(
            prehir_addressed_locals(&prehir.body, &prehir.locals),
            prehir_local_addresses_reach_frame(&prehir.body, &prehir.locals),
            prehir.locals.iter().map(|local| local.name.as_str()),
            &grounding.frame_offsets,
        ),
        &grounding.frame_offsets,
    );
    // Locals the tree reads and never writes, at frame slots that may lie
    // above the entry stack pointer: the caller's bytes (the return-address
    // word, stack arguments), which each run's machine state defines.
    let hir_inbound_offsets =
        frame_slots_of(hir_read_unassigned_locals(hir), &grounding.frame_offsets);
    let prehir_inbound_offsets = frame_slots_of(
        prehir_read_unassigned_locals(prehir),
        &grounding.frame_offsets,
    );

    let empty_flow = MachineFlow::default();
    let flow = grounding.flow.as_ref().unwrap_or(&empty_flow);
    let no_placed: HashMap<u64, u8> = HashMap::new();
    let norm = |v: i64| normalize(mask_to_width(v as u64, return_bits), &hir.return_type);

    let mut divergences = Vec::new();
    let mut suspects = Vec::new();
    let mut denominators = GroundTruthDenominators {
        planned_runs,
        ..GroundTruthDenominators::default()
    };
    let mut unresolved_effects = Vec::new();
    let mut witnesses = Vec::new();
    let mut non_error_samples = 0usize;
    let mut first_interpreter_error: Option<String> = None;
    let mut first_unknown: Option<String> = None;
    let mut first_unknown_frame_memory: Option<String> = None;
    let mut unobserved_stack_argument_runs = 0usize;
    let mut first_emulator_error: Option<String> = None;
    let mut recovered_prototype_uncertainty: Option<String> = None;

    let strict_native = matches!(suite, RunSuiteKind::NativeCase(_));
    // Runs that ended Unknown because a step budget ran out on either side.
    let mut budget_unknown_runs = 0usize;

    // A run that handed the machine unextended narrow arguments, and what
    // the suite held before it: if it ends in a difference, that difference
    // is withdrawn into an unresolved run (see `demote_unextended_run`).
    let mut unextended_pending: Option<UnextendedRun> = None;
    let mut unextended_ran = false;
    let unextended_param = hir
        .params
        .iter()
        .any(|p| crate::initial_state::is_extended_narrow_for_abi(&p.ty, word32_extension));
    let comparison_constants = collect_comparison_constants(prehir, hir);
    let mut const_run_cursor = 0usize;

    for run_idx in 0..=planned_runs {
        if let Some(pending) = unextended_pending.take() {
            demote_unextended_run(
                pending,
                &mut divergences,
                &mut witnesses,
                &mut denominators,
                &mut first_unknown,
            );
        }
        if run_idx == planned_runs {
            break;
        }
        if divergences.len() >= MAX_REPORTED_DIVERGENCES {
            break;
        }
        if !strict_native
            && denominators.attempted_runs >= BUDGET_STOP_RUNS
            && budget_unknown_runs == denominators.attempted_runs
        {
            denominators.budget_stopped_runs = planned_runs - run_idx;
            break;
        }
        denominators.attempted_runs += 1;
        if unextended_param
            && matches!(suite, RunSuiteKind::SyntheticPlan(_))
            && crate::initial_state::runs_unextended(run_idx as u32)
        {
            unextended_ran = true;
            unextended_pending = Some(UnextendedRun {
                denominators,
                divergences: divergences.len(),
                witnesses: witnesses.len(),
            });
        }
        let unextended = unextended_pending.is_some();

        let (raw_slots, seed_opt, run_opt, state_opt, image_slice) = match suite {
            RunSuiteKind::SyntheticPlan(plan) => {
                let state = InitialState::new(plan.seed, run_idx as u32);
                let const_override = (!unextended
                    && run_idx >= crate::initial_state::EDGE_RUNS as usize
                    && const_run_cursor < comparison_constants.len())
                .then(|| {
                    let value = comparison_constants[const_run_cursor];
                    const_run_cursor += 1;
                    value
                });
                let raw: Vec<u64> = (0..slot_count)
                    .map(|slot| match slots.iter().position(|&s| s == slot) {
                        Some(i) if unextended => {
                            state.argument_word_unextended(slot, &hir.params[i].ty, slot_bits)
                        }
                        Some(i) => match const_override {
                            Some(value) if !matches!(hir.params[i].ty, NirType::Ptr(_)) => {
                                InitialState::shape_argument_word_for_abi(
                                    value,
                                    &hir.params[i].ty,
                                    slot_bits,
                                    word32_extension,
                                )
                            }
                            _ => state.argument_word_for_abi(
                                slot,
                                &hir.params[i].ty,
                                slot_bits,
                                word32_extension,
                            ),
                        },
                        None => match const_override {
                            Some(value) => InitialState::shape_argument_word_for_abi(
                                value,
                                &NirType::Unknown,
                                slot_bits,
                                word32_extension,
                            ),
                            None => state.argument_word(slot, &NirType::Unknown, slot_bits),
                        },
                    })
                    .collect();
                (
                    raw,
                    Some(plan.seed),
                    Some(run_idx as u32),
                    Some(state),
                    &[][..],
                )
            }
            RunSuiteKind::NativeCase(case) => {
                let mut raw = vec![0u64; slot_count.max(case.args.len())];
                for (i, &slot) in slots.iter().enumerate() {
                    if let Some(&arg) = case.args.get(i) {
                        raw[slot] = arg;
                    }
                }
                if case.args.len() > slots.len() {
                    for (i, &arg) in case.args.iter().enumerate() {
                        raw[i] = arg;
                    }
                }
                (raw, None, Some(0), None, case.initial_memory)
            }
        };

        let args: Vec<i64> = slots
            .iter()
            .zip(&hir.params)
            .map(|(&slot, p)| tree_argument(raw_slots.get(slot).copied().unwrap_or(0), &p.ty))
            .collect();
        let prehir_args: Vec<i64> = prehir_slots
            .iter()
            .zip(&prehir.params)
            .map(|(&slot, p)| tree_argument(raw_slots.get(slot).copied().unwrap_or(0), &p.ty))
            .collect();

        let setup_res = match &state_opt {
            Some(state) => harness.begin_run(address, &raw_slots, state),
            None => harness.begin_native_run(address, &raw_slots),
        };
        if let Err(err) = setup_res {
            let msg = format!("call setup failed: {err}");
            first_emulator_error.get_or_insert_with(|| msg.clone());
            denominators.skipped_emulator_errors += 1;
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::SkippedHarnessError,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary: StubSummary {
                        calls_intercepted: 0,
                        call_sites: Vec::new(),
                        clobbers_enabled: false,
                    },
                    frame_audit: None,
                    memory_audit: None,
                    machine_termination: TerminationKind::Fault(msg.clone()),
                    hir_termination: TerminationKind::Unsupported("not executed".to_string()),
                    prehir_termination: None,
                    machine_return: None,
                    hir_return: None,
                    prehir_return: None,
                    detail: Some(msg),
                },
            );
            continue;
        }

        let bound = harness.registers(&free);
        let below_entry = match harness.frame_below_entry() {
            Ok(range) => range,
            Err(err) => {
                first_emulator_error.get_or_insert_with(|| format!("call setup failed: {err}"));
                denominators.skipped_emulator_errors += 1;
                continue;
            }
        };
        let (cfa, frame) = match (harness.cfa(), harness.frame_range()) {
            (Ok(cfa), Ok(frame)) => (cfa, frame),
            (Err(err), _) | (_, Err(err)) => {
                first_emulator_error.get_or_insert_with(|| format!("call setup failed: {err}"));
                denominators.skipped_emulator_errors += 1;
                continue;
            }
        };

        let place = |offsets: &[(String, i64)]| -> HashMap<String, u64> {
            offsets
                .iter()
                .map(|(name, offset)| (name.clone(), cfa.wrapping_add_signed(*offset)))
                .collect()
        };
        let entry_sp = below_entry.end;
        let place_inbound = |offsets: &[(String, i64)]| -> Vec<(String, i64)> {
            offsets
                .iter()
                .filter(|(_, offset)| cfa.wrapping_add_signed(*offset) >= entry_sp)
                .cloned()
                .collect()
        };
        let mut hir_locals = place(&hir_local_offsets);
        hir_locals.extend(place(&place_inbound(&hir_inbound_offsets)));
        let prehir_locals = prehir_local_offsets.as_deref().map(|offsets| {
            let mut placed = place(offsets);
            placed.extend(place(&place_inbound(&prehir_inbound_offsets)));
            placed
        });
        let tls = harness
            .registers(&["fs_offset".to_string()])
            .first()
            .map(|(_, base)| *base as u64)
            .filter(|base| *base != 0)
            .map(|base| base..base.saturating_add(0x1000));
        let objects: BTreeMap<u64, u64> = hir_locals
            .iter()
            .filter_map(|(name, addr)| {
                let ty = &hir.locals.iter().find(|l| &l.name == name)?.ty;
                Some((*addr, type_bytes(ty)?))
            })
            .chain(grounding.globals.iter().filter_map(|(name, addr)| {
                Some((*addr, type_bytes(grounding.global_types.get(name)?)?))
            }))
            .collect();
        // Objects of known extent a frame address can designate: the tree's
        // addressed locals where the decompiler placed them, and the caller
        // memory an explicit case declares. Every byte of one whose address
        // escapes is observable; nothing else in the frame is assumed to be.
        let mut known_objects: Vec<KnownObject> = hir_locals
            .iter()
            .filter_map(|(name, addr)| {
                let ty = &hir.locals.iter().find(|l| &l.name == name)?.ty;
                let size = type_bytes(ty).filter(|size| *size > 0)?;
                Some(KnownObject {
                    extent: *addr..addr.saturating_add(size),
                    declared: false,
                })
            })
            .collect();
        known_objects.extend(
            declared_objects(image_slice)
                .into_iter()
                .map(|extent| KnownObject {
                    extent,
                    declared: true,
                }),
        );

        let interp_synthetic_reads = RefCell::new(Vec::<u64>::new());
        let interp_read_seeded = std::cell::Cell::new(false);
        let initial_mem_map: HashMap<u64, u8> = image_slice.iter().copied().collect();
        let eval_tree_side = |baseline_src: &EmulatorHarness, is_prehir: bool| {
            let backing = |addr: u64| -> Option<u8> {
                if let Some(byte) = baseline_src.baseline_byte(addr) {
                    if baseline_src.seeded_byte(addr).is_some() {
                        interp_read_seeded.set(true);
                    }
                    return Some(byte);
                }
                if let Some(&byte) = initial_mem_map.get(&addr) {
                    return Some(byte);
                }
                if let Some(state) = &state_opt {
                    let mut log = interp_synthetic_reads.borrow_mut();
                    if log.len() < MAX_INTERP_SYNTHETIC_SAMPLES && !log.contains(&addr) {
                        log.push(addr);
                    }
                    Some(state.memory_byte(addr))
                } else {
                    None
                }
            };
            let call_return_fn = state_opt.as_ref().map(|s| move |n: usize| s.call_result(n));
            let call_effects_state = state_opt.as_ref();
            let call_effects = call_effects_state.map(|state| CallEffects {
                state,
                objects: &objects,
                frame: &frame,
                tls: tls.as_ref(),
                grounding,
            });
            let call_writes_fn = call_effects
                .as_ref()
                .map(|eff| move |n: usize, c_args: &[u64]| eff.writes(n, c_args));
            let call_return_ref: Option<&dyn Fn(usize) -> u64> =
                match (&grounding.flow, &call_return_fn) {
                    (Some(_), Some(f)) => Some(f),
                    _ => None,
                };
            let call_writes_ref: Option<&dyn Fn(usize, &[u64]) -> Vec<(u64, u8)>> = call_writes_fn
                .as_ref()
                .map(|f| f as &dyn Fn(usize, &[u64]) -> Vec<(u64, u8)>);
            if is_prehir {
                match &prehir_locals {
                    Ok(locals) => run_prehir(
                        &prehir.body,
                        &prehir.params,
                        &prehir.locals,
                        &prehir_args,
                        &World {
                            address_bits: Some(slot_bits),
                            big_endian: prehir.is_big_endian,
                            image: image_slice,
                            bound: &bound,
                            backing: Some(&backing),
                            globals: Some(&grounding.globals),
                            global_types: Some(&grounding.global_types),
                            call_return: call_return_ref,
                            flow: Some(flow),
                            local_addresses: Some(locals),
                            call_writes: call_writes_ref,
                            undefined_frame: Some(&below_entry),
                        },
                    ),
                    Err(reason) => Err(anyhow::anyhow!("prehir: {reason}")),
                }
            } else {
                run_hir(
                    &hir.body,
                    &hir.params,
                    &hir.locals,
                    &args,
                    &World {
                        address_bits: Some(slot_bits),
                        big_endian: hir.is_big_endian,
                        image: image_slice,
                        bound: &bound,
                        backing: Some(&backing),
                        globals: Some(&grounding.globals),
                        global_types: Some(&grounding.global_types),
                        call_return: call_return_ref,
                        flow: Some(flow),
                        local_addresses: Some(&hir_locals),
                        call_writes: call_writes_ref,
                        undefined_frame: Some(&below_entry),
                    },
                )
            }
        };

        let hir_r = eval_tree_side(harness, false);
        // `interp_synthetic_reads` is shared with the PreHIR evaluation below,
        // so `interp_used_synthetic` is read only after PreHIR has run.

        let hir_term = match &hir_r {
            Ok(run) if run.ended_in_no_return => TerminationKind::NoReturnCall(
                run.calls.last().and_then(|c| c.site).unwrap_or_default(),
            ),
            Ok(_) => TerminationKind::Returned,
            Err(err) => classify_interp_err(err),
        };

        // Unsupported interpreter constructs cannot meaningfully compare against
        // machine execution; record denominator & sample cleanly without evaluating PreHIR or the emulator.
        if let TerminationKind::Unsupported(msg) = &hir_term {
            let detail_msg = format!("hir: {msg}");
            first_interpreter_error.get_or_insert_with(|| detail_msg.clone());
            denominators.skipped_interpreter_errors += 1;
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::SkippedInterpreterError,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![format!("hir unsupported: {msg}")],
                    },
                    args,
                    stub_summary: StubSummary {
                        calls_intercepted: 0,
                        call_sites: Vec::new(),
                        clobbers_enabled: false,
                    },
                    frame_audit: None,
                    memory_audit: None,
                    machine_termination: TerminationKind::Unsupported(
                        "skipped before run".to_string(),
                    ),
                    hir_termination: hir_term,
                    prehir_termination: None,
                    machine_return: None,
                    hir_return: None,
                    prehir_return: None,
                    detail: Some(detail_msg),
                },
            );
            continue;
        }

        // If HIR hit the step budget, `unknown_termination_reason` classifies this
        // run as `Unknown` regardless of machine outcome, so skip PreHIR and the emulator.
        if !strict_native && hir_term == TerminationKind::HitBudget {
            let msg = "the tree did not finish within the interpreter budget (machine=Skipped); a \
                 budget is not a termination difference"
                .to_string();
            denominators.unknown_runs += 1;
            budget_unknown_runs += 1;
            first_unknown.get_or_insert_with(|| msg.clone());
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Unknown,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary: StubSummary {
                        calls_intercepted: 0,
                        call_sites: Vec::new(),
                        clobbers_enabled: false,
                    },
                    frame_audit: None,
                    memory_audit: None,
                    machine_termination: TerminationKind::Unsupported(
                        "skipped: hir hit budget".to_string(),
                    ),
                    hir_termination: hir_term,
                    prehir_termination: None,
                    machine_return: None,
                    hir_return: None,
                    prehir_return: None,
                    detail: Some(msg),
                },
            );
            continue;
        }

        // Prepare call stub and execute the real emulator even when HIR trapped
        // or hit UndefinedRead so asymmetric traps/faults are caught.
        let stub_result_state = state_opt;
        let zero_stub = |_: usize| 0u64;
        let state_stub_ret = |n: usize| stub_result_state.map_or(0, |s| s.call_result(n));
        let state_stub_clobber =
            |n: usize, index: usize| stub_result_state.map_or(0, |s| s.call_clobber(n, index));
        let state_call_effects = state_opt.as_ref().map(|state| CallEffects {
            state,
            objects: &objects,
            frame: &frame,
            tls: tls.as_ref(),
            grounding,
        });
        // What a callee may write is decided from the arguments the printed
        // call passes, on both sides. The machine's argument registers past
        // that arity hold whatever the function left there, not a value it
        // passes: a stale one that happens to point at a byte the function
        // stored made the stub overwrite it on the machine side only, and the
        // comparison then reported a divergence the decompiled code did not
        // have.
        let tree_calls = hir_r
            .as_ref()
            .ok()
            .map_or(&[][..], |run| run.calls.as_slice());
        let requested = |n: usize, site| {
            super::compare::requested_call_slots(tree_calls.get(n), site, slot_bits)
        };
        let stub_writes = |n: usize, c_args: &[u64]| -> Vec<(u64, u8)> {
            let passed = tree_calls
                .get(n)
                .map_or(c_args, |call| &c_args[..call.args.len().min(c_args.len())]);
            state_call_effects
                .as_ref()
                .map_or_else(Vec::new, |eff| eff.writes(n, passed))
        };
        let stub = if state_opt.is_some() {
            CallStub {
                result: &state_stub_ret,
                clobber: Some(&state_stub_clobber),
                writes: &stub_writes,
            }
        } else {
            CallStub::returning(&zero_stub)
        };

        let machine = match harness.run_prepared_with_slots(flow, &stub, &requested) {
            Ok(run) => run,
            Err(err) => {
                let (m_term, treat_as_fault) = classify_machine_err(&err, strict_native);
                if treat_as_fault {
                    // A fault after a value the environment made up may be
                    // that value's doing: not an asymmetric fault. What the
                    // machine did ahead of that value is still its own, and the
                    // failed run kept those calls.
                    let unanswered = harness.last_run_unanswered().clone();
                    if !unanswered.is_empty() {
                        let (failed_calls, trusted) = harness.last_failed_run_calls();
                        let failed_calls = failed_calls.to_vec();
                        let trusted = trusted.min(failed_calls.len());
                        let prehir_r = eval_tree_side(harness, true);
                        let interp_used_synthetic = !interp_synthetic_reads.borrow().is_empty();
                        let mut prefix_suspect = None;
                        let mut prefix_tail_call_unknown = None;
                        let prefix_diff = prefix_call_difference(
                            &hir_r,
                            &prehir_r,
                            &failed_calls[..trusted],
                            &grounding.declared_callees,
                            &flow.tail_jumps,
                            &mut prefix_tail_call_unknown,
                            &mut prefix_suspect,
                            &mut recovered_prototype_uncertainty,
                        );
                        let hir_ret = hir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
                        let prehir_ret = prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
                        let prehir_term = Some(match &prehir_r {
                            Ok(run) if run.ended_in_no_return => TerminationKind::NoReturnCall(
                                run.calls.last().and_then(|c| c.site).unwrap_or_default(),
                            ),
                            Ok(_) => TerminationKind::Returned,
                            Err(err) => classify_interp_err(err),
                        });
                        let stub_summary = StubSummary {
                            calls_intercepted: failed_calls.len(),
                            call_sites: failed_calls.iter().map(|c| c.site).collect(),
                            clobbers_enabled: state_opt.is_some(),
                        };
                        if let Some(detail) = prefix_diff {
                            let detail = format!(
                                "{detail} (before the machine reached anything nothing answers; \
                                 it then stopped with {m_term:?})"
                            );
                            denominators.checked_runs += 1;
                            denominators.diverged_runs += 1;
                            divergences.push(Divergence {
                                run: run_opt,
                                args: args.clone(),
                                prehir_result: prehir_ret,
                                hir_result: hir_ret,
                                emulator_result: None,
                                detail: Some(detail.clone()),
                            });
                            witnesses.push(ConcreteWitness {
                                kind: WitnessKind::Divergence,
                                initial_state: InitialStateIdentity {
                                    seed: seed_opt,
                                    run: run_opt,
                                    pointer_bits: slot_bits,
                                    raw_slots,
                                    admissibility: if strict_native && !interp_used_synthetic {
                                        StateAdmissibility::NativeAdmissible
                                    } else {
                                        StateAdmissibility::SyntheticModel
                                    },
                                    admissibility_reasons: vec![detail.clone()],
                                },
                                args,
                                stub_summary,
                                frame_audit: None,
                                memory_audit: None,
                                machine_termination: m_term,
                                hir_termination: hir_term,
                                prehir_termination: prehir_term,
                                machine_return: None,
                                hir_return: hir_ret,
                                prehir_return: prehir_ret,
                                detail: Some(detail),
                            });
                            continue;
                        }
                        let msg = format!(
                            "{}; the machine then stopped with {m_term:?}",
                            unanswered_reason(&unanswered)
                        );
                        denominators.unknown_runs += 1;
                        if m_term == TerminationKind::HitBudget
                            || hir_term == TerminationKind::HitBudget
                        {
                            budget_unknown_runs += 1;
                        }
                        first_unknown.get_or_insert_with(|| msg.clone());
                        push_witness_bounded(
                            &mut witnesses,
                            &mut non_error_samples,
                            ConcreteWitness {
                                kind: WitnessKind::Unknown,
                                initial_state: InitialStateIdentity {
                                    seed: seed_opt,
                                    run: run_opt,
                                    pointer_bits: slot_bits,
                                    raw_slots,
                                    admissibility: StateAdmissibility::Unknown,
                                    admissibility_reasons: vec![msg.clone()],
                                },
                                args,
                                stub_summary,
                                frame_audit: None,
                                memory_audit: None,
                                machine_termination: m_term,
                                hir_termination: hir_term,
                                prehir_termination: prehir_term,
                                machine_return: None,
                                hir_return: hir_ret,
                                prehir_return: prehir_ret,
                                detail: Some(msg),
                            },
                        );
                        continue;
                    }
                    if let Some(msg) = unknown_termination_reason(&m_term, &hir_term) {
                        denominators.unknown_runs += 1;
                        if m_term == TerminationKind::HitBudget
                            || hir_term == TerminationKind::HitBudget
                        {
                            budget_unknown_runs += 1;
                        }
                        first_unknown.get_or_insert_with(|| msg.clone());
                        push_witness_bounded(
                            &mut witnesses,
                            &mut non_error_samples,
                            ConcreteWitness {
                                kind: WitnessKind::Unknown,
                                initial_state: InitialStateIdentity {
                                    seed: seed_opt,
                                    run: run_opt,
                                    pointer_bits: slot_bits,
                                    raw_slots,
                                    admissibility: StateAdmissibility::Unknown,
                                    admissibility_reasons: vec![msg.clone()],
                                },
                                args,
                                stub_summary: StubSummary {
                                    calls_intercepted: 0,
                                    call_sites: Vec::new(),
                                    clobbers_enabled: state_opt.is_some(),
                                },
                                frame_audit: None,
                                memory_audit: None,
                                machine_termination: m_term,
                                hir_termination: hir_term,
                                prehir_termination: None,
                                machine_return: None,
                                hir_return: None,
                                prehir_return: None,
                                detail: Some(msg),
                            },
                        );
                        continue;
                    }
                    let prehir_r = eval_tree_side(harness, true);
                    let interp_used_synthetic = !interp_synthetic_reads.borrow().is_empty();
                    if hir_r.is_ok() && prehir_r.is_err() {
                        denominators.prehir_skipped_runs += 1;
                    }
                    let prehir_term = Some(match &prehir_r {
                        Ok(run) if run.ended_in_no_return => TerminationKind::NoReturnCall(
                            run.calls.last().and_then(|c| c.site).unwrap_or_default(),
                        ),
                        Ok(_) => TerminationKind::Returned,
                        Err(err) => classify_interp_err(err),
                    });
                    denominators.checked_runs += 1;
                    denominators.asymmetric_fault_runs += 1;
                    let detail = format!(
                        "asymmetric fault: machine terminated with {m_term:?} while hir \
                         terminated with {hir_term:?}"
                    );
                    let hir_ret = hir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
                    let prehir_ret = prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
                    divergences.push(Divergence {
                        run: run_opt,
                        args: args.clone(),
                        prehir_result: prehir_ret,
                        hir_result: hir_ret,
                        emulator_result: None,
                        detail: Some(detail.clone()),
                    });
                    witnesses.push(ConcreteWitness {
                        kind: WitnessKind::AsymmetricFault,
                        initial_state: InitialStateIdentity {
                            seed: seed_opt,
                            run: run_opt,
                            pointer_bits: slot_bits,
                            raw_slots,
                            admissibility: if strict_native && !interp_used_synthetic {
                                StateAdmissibility::NativeAdmissible
                            } else {
                                StateAdmissibility::SyntheticModel
                            },
                            admissibility_reasons: vec![detail.clone()],
                        },
                        args,
                        stub_summary: StubSummary {
                            calls_intercepted: 0,
                            call_sites: Vec::new(),
                            clobbers_enabled: state_opt.is_some(),
                        },
                        frame_audit: None,
                        memory_audit: None,
                        machine_termination: m_term,
                        hir_termination: hir_term,
                        prehir_termination: prehir_term,
                        machine_return: None,
                        hir_return: hir_ret,
                        prehir_return: prehir_ret,
                        detail: Some(detail),
                    });
                    continue;
                }
                tracing::debug!("emulator run {run_idx} failed: {err}");
                let msg = format!("call failed: {err}");
                first_emulator_error.get_or_insert_with(|| msg.clone());
                denominators.skipped_emulator_errors += 1;
                push_witness_bounded(
                    &mut witnesses,
                    &mut non_error_samples,
                    ConcreteWitness {
                        kind: WitnessKind::SkippedHarnessError,
                        initial_state: InitialStateIdentity {
                            seed: seed_opt,
                            run: run_opt,
                            pointer_bits: slot_bits,
                            raw_slots,
                            admissibility: StateAdmissibility::Unknown,
                            admissibility_reasons: vec![msg.clone()],
                        },
                        args,
                        stub_summary: StubSummary {
                            calls_intercepted: 0,
                            call_sites: Vec::new(),
                            clobbers_enabled: state_opt.is_some(),
                        },
                        frame_audit: None,
                        memory_audit: None,
                        machine_termination: m_term,
                        hir_termination: hir_term,
                        prehir_termination: None,
                        machine_return: None,
                        hir_return: hir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                        prehir_return: None,
                        detail: Some(msg),
                    },
                );
                continue;
            }
        };

        let stub_summary = StubSummary {
            calls_intercepted: machine.calls.len(),
            call_sites: machine.calls.iter().map(|c| c.site).collect(),
            clobbers_enabled: state_opt.is_some(),
        };

        let (machine_term, machine_ret, ended_in_noreturn) = match &machine.end {
            StubbedEnd::Returned(raw) => (TerminationKind::Returned, Some(*raw), false),
            StubbedEnd::NoReturnCall(site) => (TerminationKind::NoReturnCall(*site), None, true),
            StubbedEnd::LeftDecodedCode(pc) => {
                let msg = format!("machine ran {pc:#x}, outside the decoded function");
                first_emulator_error.get_or_insert_with(|| msg.clone());
                denominators.skipped_emulator_errors += 1;
                push_witness_bounded(
                    &mut witnesses,
                    &mut non_error_samples,
                    ConcreteWitness {
                        kind: WitnessKind::SkippedHarnessError,
                        initial_state: InitialStateIdentity {
                            seed: seed_opt,
                            run: run_opt,
                            pointer_bits: slot_bits,
                            raw_slots,
                            admissibility: StateAdmissibility::Unknown,
                            admissibility_reasons: vec![msg.clone()],
                        },
                        args,
                        stub_summary,
                        frame_audit: Some(machine.frame_audit),
                        memory_audit: Some(machine.memory_audit),
                        machine_termination: TerminationKind::LeftDecodedCode(*pc),
                        hir_termination: hir_term,
                        prehir_termination: None,
                        machine_return: None,
                        hir_return: hir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                        prehir_return: None,
                        detail: Some(msg),
                    },
                );
                continue;
            }
            StubbedEnd::Other(CallOutcome::HitBudget) => (TerminationKind::HitBudget, None, false),
            StubbedEnd::Other(CallOutcome::ProcessExited) => {
                if let Some(sig) = machine.exit_signal {
                    (TerminationKind::Fault(format!("signal {sig}")), None, false)
                } else {
                    (TerminationKind::ProcessExited, None, false)
                }
            }
            StubbedEnd::Other(other) => (TerminationKind::Fault(format!("{other:?}")), None, false),
        };

        // Under synthetic `lazy_memory`, `SIGSEGV` (`signal 11`) occurs when a
        // synthetic pointer lands in the emulator's unmappable boundary page
        // (e.g. `u64::MAX`), whereas strict native mode treats every memory
        // fault as a first-class asymmetric fault unless HIR also faulted.
        let synthetic_segfault_skip =
            !strict_native && machine.exit_signal == Some(11) && !hir_term.is_trap_or_fault();
        if synthetic_segfault_skip {
            let msg =
                format!("synthetic unmappable page signal (SIGSEGV) during run {run_idx}; skipped");
            first_emulator_error.get_or_insert_with(|| msg.clone());
            denominators.skipped_emulator_errors += 1;
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::SkippedHarnessError,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: None,
                    machine_return: None,
                    hir_return: hir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                    prehir_return: None,
                    detail: Some(msg),
                },
            );
            continue;
        }

        // Terminations that say nothing about the tree: both sides stopped
        // abnormally, a budget ran out, or the tree traps where the emulator
        // does not model the machine's trap.
        if let Some(msg) = unknown_termination_reason(&machine_term, &hir_term) {
            denominators.unknown_runs += 1;
            if machine_term == TerminationKind::HitBudget || hir_term == TerminationKind::HitBudget
            {
                budget_unknown_runs += 1;
            }
            first_unknown.get_or_insert_with(|| msg.clone());
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Unknown,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: None,
                    machine_return: machine_ret.map(|raw| norm(raw as i64)),
                    hir_return: hir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                    prehir_return: None,
                    detail: Some(msg),
                },
            );
            continue;
        }

        let prehir_r = eval_tree_side(harness, true);
        // Either evaluator may have read synthetic memory.
        // A run that seeded zero-initialized image memory is a model of a
        // program that has already written its globals, not a native start,
        // once anything it did reads or writes those bytes.
        let touched_seeded = harness.seeded_zero_init()
            && (interp_read_seeded.get()
                || machine.read_seeded_zero_init
                || machine
                    .all_writes
                    .keys()
                    .any(|a| harness.seeded_byte(*a).is_some())
                || [hir_r.as_ref().ok(), prehir_r.as_ref().ok()]
                    .into_iter()
                    .flatten()
                    .any(|run| run.writes.keys().any(|a| harness.seeded_byte(*a).is_some())));
        let interp_used_synthetic = !interp_synthetic_reads.borrow().is_empty() || touched_seeded;
        if hir_r.is_ok() && prehir_r.is_err() {
            denominators.prehir_skipped_runs += 1;
        }
        let prehir_term = Some(match &prehir_r {
            Ok(run) if run.ended_in_no_return => TerminationKind::NoReturnCall(
                run.calls.last().and_then(|c| c.site).unwrap_or_default(),
            ),
            Ok(_) => TerminationKind::Returned,
            Err(err) => classify_interp_err(err),
        });

        // A run that went past something nothing answers (a userop, an HLE
        // stub, a syscall) went on with a zero the environment made up. What
        // the machine did after that -- what it returned, wrote, called with,
        // how it ended -- may be that zero's doing, so none of it is a
        // verdict. What it did *before* is its own: a call the machine made
        // ahead of the first such value, with arguments the tree does not
        // pass, is a difference the made-up value cannot explain.
        if !machine.unanswered.is_empty() {
            let trusted = machine.calls_before_unanswered.min(machine.calls.len());
            let mut prefix_suspect = None;
            let mut prefix_tail_call_unknown = None;
            let prefix_diff = prefix_call_difference(
                &hir_r,
                &prehir_r,
                &machine.calls[..trusted],
                &grounding.declared_callees,
                &flow.tail_jumps,
                &mut prefix_tail_call_unknown,
                &mut prefix_suspect,
                &mut recovered_prototype_uncertainty,
            );
            let emulator_val = machine_ret.map(|raw| norm(raw as i64));
            let hir_val = hir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
            let prehir_val = prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
            if let Some(detail) = prefix_diff {
                let detail =
                    format!("{detail} (before the machine reached anything nothing answers)");
                denominators.checked_runs += 1;
                denominators.diverged_runs += 1;
                divergences.push(Divergence {
                    run: run_opt,
                    args: args.clone(),
                    prehir_result: prehir_val,
                    hir_result: hir_val,
                    emulator_result: emulator_val,
                    detail: Some(detail.clone()),
                });
                let (admissibility, reasons) = classify_run_admissibility(
                    strict_native,
                    &machine.calls,
                    &machine.memory_audit,
                    &machine.frame_audit,
                    interp_used_synthetic,
                    false,
                );
                witnesses.push(ConcreteWitness {
                    kind: WitnessKind::Divergence,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility,
                        admissibility_reasons: reasons,
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: emulator_val,
                    hir_return: hir_val,
                    prehir_return: prehir_val,
                    detail: Some(detail),
                });
                continue;
            }
            let msg = unanswered_reason(&machine.unanswered);
            denominators.unknown_runs += 1;
            first_unknown.get_or_insert_with(|| msg.clone());
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Unknown,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: emulator_val,
                    hir_return: hir_val,
                    prehir_return: prehir_val,
                    detail: Some(msg),
                },
            );
            continue;
        }

        // Handle non-normal machine termination (`ProcessExited`, `Fault`).
        if machine_term.is_trap_or_fault() {
            // Machine faulted/exited while HIR finished normally (or read
            // undefined): explicit asymmetric termination divergence.
            denominators.checked_runs += 1;
            denominators.asymmetric_fault_runs += 1;
            let hir_ret = hir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
            let prehir_ret = prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
            let detail = format!(
                "asymmetric termination: machine stopped with {machine_term:?} while hir \
                 finished with {hir_term:?}"
            );
            divergences.push(Divergence {
                run: run_opt,
                args: args.clone(),
                prehir_result: prehir_ret,
                hir_result: hir_ret,
                emulator_result: None,
                detail: Some(detail.clone()),
            });
            let (admissibility, reasons) = classify_run_admissibility(
                strict_native,
                &machine.calls,
                &machine.memory_audit,
                &machine.frame_audit,
                interp_used_synthetic,
                false,
            );
            witnesses.push(ConcreteWitness {
                kind: WitnessKind::AsymmetricFault,
                initial_state: InitialStateIdentity {
                    seed: seed_opt,
                    run: run_opt,
                    pointer_bits: slot_bits,
                    raw_slots,
                    admissibility,
                    admissibility_reasons: reasons,
                },
                args,
                stub_summary,
                frame_audit: Some(machine.frame_audit),
                memory_audit: Some(machine.memory_audit),
                machine_termination: machine_term,
                hir_termination: hir_term,
                prehir_termination: prehir_term,
                machine_return: None,
                hir_return: hir_ret,
                prehir_return: prehir_ret,
                detail: Some(detail),
            });
            continue;
        }

        // HIR trapped while machine returned cleanly -> asymmetric trap divergence!
        if let TerminationKind::Trap(msg) = &hir_term {
            denominators.checked_runs += 1;
            denominators.asymmetric_fault_runs += 1;
            let emulator_val = machine_ret.map(|raw| norm(raw as i64));
            let detail = format!("asymmetric trap: hir trapped ({msg}) while machine returned");
            divergences.push(Divergence {
                run: run_opt,
                args: args.clone(),
                prehir_result: prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                hir_result: None,
                emulator_result: emulator_val,
                detail: Some(detail.clone()),
            });
            let (admissibility, reasons) = classify_run_admissibility(
                strict_native,
                &machine.calls,
                &machine.memory_audit,
                &machine.frame_audit,
                interp_used_synthetic,
                false,
            );
            witnesses.push(ConcreteWitness {
                kind: WitnessKind::AsymmetricFault,
                initial_state: InitialStateIdentity {
                    seed: seed_opt,
                    run: run_opt,
                    pointer_bits: slot_bits,
                    raw_slots,
                    admissibility,
                    admissibility_reasons: reasons,
                },
                args,
                stub_summary,
                frame_audit: Some(machine.frame_audit),
                memory_audit: Some(machine.memory_audit),
                machine_termination: machine_term,
                hir_termination: hir_term,
                prehir_termination: prehir_term,
                machine_return: emulator_val,
                hir_return: None,
                prehir_return: prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                detail: Some(detail),
            });
            continue;
        }

        let tree_undefined = hir_r
            .as_ref()
            .err()
            .and_then(|err| err.downcast_ref::<UndefinedRead>())
            .cloned();
        match (&tree_undefined, machine.undefined_frame_read) {
            (Some(read), Some(at)) => {
                denominators.unknown_runs += 1;
                let msg = format!(
                    "hir: {read}; the machine read frame byte {at:#x}, which nothing wrote"
                );
                first_unknown.get_or_insert_with(|| msg.clone());
                push_witness_bounded(
                    &mut witnesses,
                    &mut non_error_samples,
                    ConcreteWitness {
                        kind: WitnessKind::Unknown,
                        initial_state: InitialStateIdentity {
                            seed: seed_opt,
                            run: run_opt,
                            pointer_bits: slot_bits,
                            raw_slots,
                            admissibility: StateAdmissibility::Unknown,
                            admissibility_reasons: vec![msg.clone()],
                        },
                        args,
                        stub_summary,
                        frame_audit: Some(machine.frame_audit),
                        memory_audit: Some(machine.memory_audit),
                        machine_termination: machine_term,
                        hir_termination: hir_term,
                        prehir_termination: prehir_term,
                        machine_return: machine_ret.map(|raw| norm(raw as i64)),
                        hir_return: None,
                        prehir_return: prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                        detail: Some(msg),
                    },
                );
                continue;
            }
            (Some(read), None) => {
                denominators.checked_runs += 1;
                denominators.diverged_runs += 1;
                let emulator_val = machine_ret.map(|raw| norm(raw as i64));
                let detail = format!("hir: {read}; the machine read only what the run defined");
                divergences.push(Divergence {
                    run: run_opt,
                    args: args.clone(),
                    prehir_result: None,
                    hir_result: None,
                    emulator_result: emulator_val,
                    detail: Some(detail.clone()),
                });
                let (admissibility, reasons) = classify_run_admissibility(
                    strict_native,
                    &machine.calls,
                    &machine.memory_audit,
                    &machine.frame_audit,
                    interp_used_synthetic,
                    false,
                );
                witnesses.push(ConcreteWitness {
                    kind: WitnessKind::Divergence,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility,
                        admissibility_reasons: reasons,
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: emulator_val,
                    hir_return: None,
                    prehir_return: None,
                    detail: Some(detail),
                });
                continue;
            }
            (None, _) => {}
        }

        // The return location is every register the ABI returns the value in,
        // at the width the tree declares. A tree that returns two words reads
        // the pair; a tree that returns one word cannot be told apart from a
        // lost high half when the machine changed the high register.
        let wide_return = matches!(
            hir.return_type,
            NirType::Int { bits, .. } if bits > slot_bits
        );
        let machine_ret = match (machine_ret, machine.return_pair) {
            (Some(_), Some(pair)) if wide_return => Some(pair.low | (pair.high << slot_bits)),
            (primary, _) => primary,
        };
        let word_target = slot_bits == 32;
        let return_width_unresolved = if ended_in_noreturn || !declares_value || declared_int {
            None
        } else if wide_return && machine.return_pair.is_none() {
            Some(format!(
                "the tree returns {return_bits} bits on a {slot_bits}-bit target whose ABI table \
                 names no register pair for a wide return; the machine's value is not comparable"
            ))
        } else if !wide_return && word_target && harness.wide_return_registers().is_none() {
            // Fail closed: a 32-bit convention the table has no pair for may
            // still return two words, and the tree's width cannot say.
            Some(format!(
                "the tree returns {return_bits} bits on a 32-bit target whose ABI table names no \
                 register pair; whether the machine returned a second word is not known, so the \
                 return width is unresolved"
            ))
        } else if let (false, Some(pair)) = (wide_return, machine.return_pair)
            && pair.companion != pair.companion_at_entry
        {
            Some(format!(
                "the tree returns {return_bits} bits but the machine left `{}`, the companion \
                 word of the return location, at {:#x} (entry {:#x}); a dropped half and a \
                 scratch register are indistinguishable from one function, so the return width \
                 is unresolved",
                pair.companion_name, pair.companion, pair.companion_at_entry
            ))
        } else if let Some(raw) = machine_ret.filter(|&raw| {
            !wide_return
                && matches!(hir.return_type, NirType::Int { .. } | NirType::Bool)
                && !return_register_extends_cleanly(raw, return_bits, slot_bits)
        }) {
            Some(format!(
                "the tree returns {return_bits} bits but the machine left {raw:#x} in the \
                 return register, with bits above the result that are neither zero nor \
                 its sign extension; a function that returns a wider value and one that \
                 returns an int and leaves its input in the high half are indistinguishable \
                 from the register, so the return width is unresolved"
            ))
        } else {
            None
        };

        let hir_run = hir_r.as_ref().expect("handled interpreter errors above");
        let prehir_run = prehir_r.as_ref().ok();
        let emulator_val = machine_ret.map(|raw| norm(raw as i64));
        let prehir_val = prehir_run.and_then(|run| run.ret).map(norm);
        let hir_val = hir_run.ret.map(norm);

        let mut detail = None;
        let mut repeated_tail_call_unknown = None;
        let mut suspect: Option<String> = None;
        let mut frame_obs =
            bound_escaped_frame_objects(&machine.frame_audit, &known_objects, &machine.all_writes);
        let baseline = |a: u64| {
            harness
                .baseline_byte(a)
                .or_else(|| initial_mem_map.get(&a).copied())
                .or_else(|| state_opt.map(|s| s.memory_byte(a)))
        };

        let sides = std::iter::once(("hir", hir_run)).chain(prehir_run.map(|run| ("prehir", run)));
        for (side, run) in sides {
            if detail.is_some() {
                break;
            }
            let obs_tree = observable_tree_writes(&machine.frame_audit.spec, run);
            detail = compare_calls(
                side,
                &run.calls,
                &machine.calls,
                &grounding.declared_callees,
                &flow.tail_jumps,
                &mut repeated_tail_call_unknown,
                &mut suspect,
                &mut recovered_prototype_uncertainty,
            )
            .or_else(|| {
                (run.ended_in_no_return != ended_in_noreturn).then(|| {
                    if ended_in_noreturn {
                        format!(
                            "{side}: the machine stopped at a call that does not return; the tree went on"
                        )
                    } else {
                        format!(
                            "{side}: the tree stopped at a call that does not return; the machine went on"
                        )
                    }
                })
            })
            .or_else(|| compare_writes(side, &obs_tree, &machine.writes, &no_placed, baseline))
            .or_else(|| {
                compare_escaped_objects(
                    side,
                    &run.writes,
                    &machine.all_writes,
                    &frame_obs.observable,
                    baseline,
                    &mut frame_obs.unknown_memory,
                )
            });
        }

        let returns_value =
            !returns_nothing && (declares_value || hir_val.is_some() || prehir_val.is_some());
        // A wide tree against a machine that gave no pair has no value to
        // compare; the run is decided below as an unresolved width.
        let return_comparable = !(wide_return && machine.return_pair.is_none());
        let return_differs = repeated_tail_call_unknown.is_none()
            && !ended_in_noreturn
            && return_comparable
            && returns_value
            && (hir_val != emulator_val || prehir_run.is_some() && prehir_val != emulator_val);

        if return_differs || detail.is_some() {
            denominators.checked_runs += 1;
            denominators.diverged_runs += 1;
            divergences.push(Divergence {
                run: run_opt,
                args: args.clone(),
                prehir_result: prehir_val,
                hir_result: hir_val,
                emulator_result: emulator_val,
                detail: detail.clone(),
            });
            let (admissibility, reasons) = classify_run_admissibility(
                strict_native,
                &machine.calls,
                &machine.memory_audit,
                &machine.frame_audit,
                interp_used_synthetic,
                false,
            );
            witnesses.push(ConcreteWitness {
                kind: WitnessKind::Divergence,
                initial_state: InitialStateIdentity {
                    seed: seed_opt,
                    run: run_opt,
                    pointer_bits: slot_bits,
                    raw_slots,
                    admissibility,
                    admissibility_reasons: reasons,
                },
                args,
                stub_summary,
                frame_audit: Some(machine.frame_audit),
                memory_audit: Some(machine.memory_audit),
                machine_termination: machine_term,
                hir_termination: hir_term,
                prehir_termination: prehir_term,
                machine_return: emulator_val,
                hir_return: hir_val,
                prehir_return: prehir_val,
                detail,
            });
            continue;
        }

        // A gap in the observed stack prefix still prevents agreement.
        // In a stack-only convention a tree claiming zero arguments is
        // not independent evidence that the actual call has no arguments.
        let stack_args_unresolved =
            unobserved_call_arguments("hir", &hir_run.calls, &machine.calls).or_else(|| {
                prehir_run
                    .and_then(|run| unobserved_call_arguments("prehir", &run.calls, &machine.calls))
            });
        if stack_args_unresolved.is_some() {
            unobserved_stack_argument_runs += 1;
        }

        // Preserve observed differences and suspects, noting the scope gap.
        let suspect = suspect.map(|mut msg| {
            if let Some(width) = &return_width_unresolved {
                msg.push_str(&format!("; the return width is also unresolved: {width}"));
            }
            if let Some(stack) = &stack_args_unresolved {
                msg.push_str(&format!("; {stack}"));
            }
            msg
        });
        if let Some(suspect_msg) = suspect {
            denominators.checked_runs += 1;
            denominators.suspect_runs += 1;
            if suspects.len() < MAX_REPORTED_DIVERGENCES {
                suspects.push(Divergence {
                    run: run_opt,
                    args: args.clone(),
                    prehir_result: prehir_val,
                    hir_result: hir_val,
                    emulator_result: emulator_val,
                    detail: Some(suspect_msg.clone()),
                });
            }
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Suspect,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::SyntheticModel,
                        admissibility_reasons: vec![suspect_msg.clone()],
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: emulator_val,
                    hir_return: hir_val,
                    prehir_return: prehir_val,
                    detail: Some(suspect_msg),
                },
            );
            continue;
        }

        // Every other comparison above agreed. A missing call-argument
        // or return observation is still undecided, not sampled agreement.
        if let Some(msg) = repeated_tail_call_unknown
            .or(stack_args_unresolved)
            .or(return_width_unresolved)
            .or_else(|| {
                machine.read_unseeded_zero_init.then(|| {
                    "read zero-initialized image memory past the 256 KiB seeding cap; \
                     those bytes stayed zero in every run"
                        .to_string()
                })
            })
        {
            denominators.unknown_runs += 1;
            first_unknown.get_or_insert_with(|| msg.clone());
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Unknown,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: machine_ret.map(|raw| norm(raw as i64)),
                    hir_return: hir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                    prehir_return: prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                    detail: Some(msg),
                },
            );
            continue;
        }

        // Frame exclusion must be justified before counting a positive pass as
        // agreed: an escape it cannot account for, or a frame address no
        // object of known extent bounds, leaves the frame observable beyond
        // what was compared.
        let mut frame_reasons = match &machine.frame_audit.justification {
            FrameExclusionJustification::Unjustified { reasons } => reasons.clone(),
            _ => Vec::new(),
        };
        frame_reasons.extend(frame_obs.unbounded.iter().cloned());
        // A callee escape bounded only by an extent the decompiler inferred:
        // the extent may be too small, and the callee reaches whatever the
        // object really is. Justify agreement by the frame range instead --
        // every byte of the private frame must agree -- or do not agree.
        if frame_reasons.is_empty() && !frame_obs.inferred_only.is_empty() {
            let sides =
                std::iter::once(("hir", hir_run)).chain(prehir_run.map(|run| ("prehir", run)));
            for (side, run) in sides {
                if let Some(diff) = frame_wide_difference(
                    side,
                    &machine.frame_audit.spec,
                    &run.writes,
                    &machine.all_writes,
                    baseline,
                ) {
                    frame_obs.unknown_memory.push(format!(
                        "{} bounded only by the decompiler's inferred extent; private-frame \
                         memory outside that object differs and cannot be attributed safely: {diff}",
                        frame_obs.inferred_only.join(", ")
                    ));
                    break;
                }
            }
        }
        frame_obs.unknown_memory.sort();
        frame_obs.unknown_memory.dedup();
        if !frame_reasons.is_empty() {
            // A genuinely unjustified escape still controls the run's
            // classification, but retain any observed object-byte difference
            // in its diagnostic.
            frame_reasons.extend(frame_obs.unknown_memory.iter().cloned());
        }
        if !frame_reasons.is_empty() {
            let reasons = &frame_reasons;
            denominators.unknown_runs += 1;
            denominators.unjustified_frame_runs += 1;
            let msg = format!("unjustified frame exclusion: {}", reasons.join("; "));
            first_unknown.get_or_insert_with(|| msg.clone());
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Unknown,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: reasons.clone(),
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: emulator_val,
                    hir_return: hir_val,
                    prehir_return: prehir_val,
                    detail: Some(msg),
                },
            );
            continue;
        }
        if !frame_obs.unknown_memory.is_empty() {
            denominators.unknown_runs += 1;
            let reasons = frame_obs.unknown_memory;
            let msg = format!("unknown escaped-frame memory: {}", reasons.join("; "));
            first_unknown_frame_memory.get_or_insert_with(|| msg.clone());
            first_unknown.get_or_insert_with(|| msg.clone());
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Unknown,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: emulator_val,
                    hir_return: hir_val,
                    prehir_return: prehir_val,
                    detail: Some(msg),
                },
            );
            continue;
        }

        // The tree is a C function: it cannot leave a callee-saved register
        // changed. A machine run that does broke the ABI the comparison
        // assumes, so it is not agreement (and, with the callee-saved set
        // taken from the calling-convention table rather than the binary,
        // not a proven counterexample either).
        if !machine.frame_audit.clobbered_callee_saved.is_empty() {
            denominators.unknown_runs += 1;
            denominators.abi_violation_runs += 1;
            let msg = format!(
                "ABI violation: callee-saved register(s) changed across the return: {}",
                machine.frame_audit.clobbered_callee_saved.join(", ")
            );
            first_unknown.get_or_insert_with(|| msg.clone());
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Unknown,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: emulator_val,
                    hir_return: hir_val,
                    prehir_return: prehir_val,
                    detail: Some(msg),
                },
            );
            continue;
        }

        let (admissibility, reasons) = classify_run_admissibility(
            strict_native,
            &machine.calls,
            &machine.memory_audit,
            &machine.frame_audit,
            interp_used_synthetic,
            machine.undefined_frame_read.is_some(),
        );
        denominators.checked_runs += 1;
        denominators.agreed_runs += 1;
        match admissibility {
            StateAdmissibility::NativeAdmissible => denominators.native_admissible_runs += 1,
            StateAdmissibility::SyntheticModel => denominators.synthetic_model_runs += 1,
            StateAdmissibility::Unknown => {}
        }
        push_witness_bounded(
            &mut witnesses,
            &mut non_error_samples,
            ConcreteWitness {
                kind: WitnessKind::AgreedSample,
                initial_state: InitialStateIdentity {
                    seed: seed_opt,
                    run: run_opt,
                    pointer_bits: slot_bits,
                    raw_slots,
                    admissibility,
                    admissibility_reasons: reasons,
                },
                args,
                stub_summary,
                frame_audit: Some(machine.frame_audit),
                memory_audit: Some(machine.memory_audit),
                machine_termination: machine_term,
                hir_termination: hir_term,
                prehir_termination: prehir_term,
                machine_return: emulator_val,
                hir_return: hir_val,
                prehir_return: prehir_val,
                detail: None,
            },
        );
    }

    if unobserved_stack_argument_runs > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::Environment,
            description: format!(
                "{} run(s) had unobserved stack call arguments; the observed integer slots did not establish every argument",
                unobserved_stack_argument_runs,
            ),
        });
    }
    if let Some(detail) = recovered_prototype_uncertainty {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::ExternalCall,
            description: format!(
                "a recovered-prototype call argument matched only under the ABI width-extension allowance (callee parameter type is not independently known): {detail}"
            ),
        });
    }
    if denominators.skipped_emulator_errors > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::Environment,
            description: format!(
                "{} of {} planned runs hit harness/mapping limits{}",
                denominators.skipped_emulator_errors,
                denominators.planned_runs,
                first_emulator_error
                    .as_deref()
                    .map(|e| format!(" (first: {e})"))
                    .unwrap_or_default()
            ),
        });
    }
    if denominators.skipped_interpreter_errors > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::Other,
            description: format!(
                "{} of {} planned runs hit unsupported interpreter constructs{}",
                denominators.skipped_interpreter_errors,
                denominators.planned_runs,
                first_interpreter_error
                    .as_deref()
                    .map(|e| format!(" (first: {e})"))
                    .unwrap_or_default()
            ),
        });
    }
    if denominators.prehir_skipped_runs > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::Other,
            description: format!(
                "PreHIR could not evaluate {} of {} runs (HIR still checked against machine)",
                denominators.prehir_skipped_runs, denominators.planned_runs
            ),
        });
    }
    if denominators.unjustified_frame_runs > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::MemoryAlias,
            description: format!(
                "{} of {} planned run(s) had unjustified private-frame exclusion (returned/stored \
                 frame pointer, frame address with no known bounding object, SP delta, or \
                 boundary overlap)",
                denominators.unjustified_frame_runs, denominators.planned_runs
            ),
        });
    }
    if let Some(reason) = first_unknown_frame_memory {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::MemoryAlias,
            description: format!("escaped-frame memory is unknown: {reason}"),
        });
    }
    if denominators.abi_violation_runs > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::Environment,
            description: format!(
                "{} of {} planned run(s) changed a callee-saved register across the return",
                denominators.abi_violation_runs, denominators.planned_runs
            ),
        });
    }
    if denominators.budget_stopped_runs > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::PathBudget,
            description: format!(
                "stopped after {} run(s) that all exhausted a step budget; {} of {} planned \
                 run(s) were not attempted",
                denominators.attempted_runs,
                denominators.budget_stopped_runs,
                denominators.planned_runs
            ),
        });
    }
    debug_assert_eq!(
        denominators.consistency_error(),
        None,
        "ground-truth denominators must partition the attempted runs"
    );

    let outcome = if !divergences.is_empty() {
        VerifyOutcome::Diverged(divergences)
    } else if !suspects.is_empty() {
        VerifyOutcome::Suspect(suspects)
    } else if denominators.checked_runs == 0 && denominators.unknown_runs > 0 {
        let stopped = if denominators.budget_stopped_runs > 0 {
            format!(
                "; stopped early, {} of {} planned runs not attempted after every run \
                 exhausted a step budget",
                denominators.budget_stopped_runs, denominators.planned_runs
            )
        } else {
            String::new()
        };
        VerifyOutcome::Inconclusive {
            reason: format!(
                "no run could be decided (both sides read state nothing defined, frame exclusion was unjustified, a budget ran out, or the return width/call arguments were unresolved), in {} runs; first: {}{stopped}",
                denominators.unknown_runs,
                first_unknown.unwrap_or_default()
            ),
        }
    } else if denominators.checked_runs == 0 {
        if denominators.skipped_emulator_errors > 0 {
            VerifyOutcome::Unsupported(UnsupportedReason::Harness(
                first_emulator_error.unwrap_or_default(),
            ))
        } else {
            VerifyOutcome::Unsupported(UnsupportedReason::Interpreter(
                first_interpreter_error.unwrap_or_else(|| "no runs".to_string()),
            ))
        }
    } else if denominators.checked_runs < denominators.planned_runs {
        VerifyOutcome::Inconclusive {
            reason: format!(
                "partial sampled agreement: {} of {} planned runs checked ({} unknown, {} interpreter errors, {} emulator errors){}",
                denominators.checked_runs,
                denominators.planned_runs,
                denominators.unknown_runs,
                denominators.skipped_interpreter_errors,
                denominators.skipped_emulator_errors,
                first_unknown
                    .as_deref()
                    .map(|why| format!("; first unknown: {why}"))
                    .unwrap_or_default(),
            ),
        }
    } else if unextended_param && matches!(suite, RunSuiteKind::SyntheticPlan(_)) && !unextended_ran
    {
        // A short plan (`--runs` small) can end before any run leaves a
        // narrow argument's high bits as the caller had them; then nothing
        // here could tell a narrowed parameter from a real one.
        VerifyOutcome::Inconclusive {
            reason: format!(
                "the argument width is unresolved: the tree has a parameter narrower than 32 \
                 bits and none of the {} planned runs left its high bits unextended",
                denominators.planned_runs
            ),
        }
    } else {
        VerifyOutcome::Equivalent {
            checked: denominators.checked_runs,
        }
    };

    GroundTruthReport {
        outcome,
        policy,
        observation_scope,
        denominators,
        assumptions,
        unresolved_effects,
        witnesses,
    }
}

/// Cap on function-specific boundary constants injected into drawn runs so
/// giant switch tables never crowd out general random coverage.
const MAX_COMPARISON_CONSTANTS: usize = 24;

/// Collect integer constants appearing in comparison operators or `switch`
/// cases across both `prehir` and `hir`, along with `c - 1` and `c + 1` to
/// expose off-by-one boundary defects (`x > 3` vs `x >= 3`). Values already
/// in `EDGES` are skipped so the budget covers new boundaries.
fn collect_comparison_constants(prehir: &PreHirFunction, hir: &HirFunction) -> Vec<u64> {
    use fission_midend_core::ir::{HirBinaryOp, HirExpr, HirStmt};
    use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirStmt};

    let mut out = BTreeSet::<u64>::new();
    let mut record = |raw: i64| {
        let val = raw as u64;
        for cand in [val, val.wrapping_sub(1), val.wrapping_add(1)] {
            if !InitialState::is_edge_value(cand) {
                out.insert(cand);
            }
        }
    };
    fn is_hir_cmp(op: HirBinaryOp) -> bool {
        matches!(
            op,
            HirBinaryOp::Eq
                | HirBinaryOp::Ne
                | HirBinaryOp::Lt
                | HirBinaryOp::Le
                | HirBinaryOp::Gt
                | HirBinaryOp::Ge
                | HirBinaryOp::SLt
                | HirBinaryOp::SLe
                | HirBinaryOp::SGt
                | HirBinaryOp::SGe
        )
    }
    fn is_prehir_cmp(op: PreHirBinaryOp) -> bool {
        matches!(
            op,
            PreHirBinaryOp::Eq
                | PreHirBinaryOp::Ne
                | PreHirBinaryOp::Lt
                | PreHirBinaryOp::Le
                | PreHirBinaryOp::Gt
                | PreHirBinaryOp::Ge
                | PreHirBinaryOp::SLt
                | PreHirBinaryOp::SLe
                | PreHirBinaryOp::SGt
                | PreHirBinaryOp::SGe
        )
    }
    fn visit_hir_expr(expr: &HirExpr, record: &mut impl FnMut(i64)) {
        match expr {
            HirExpr::Binary { op, lhs, rhs, .. } => {
                if is_hir_cmp(*op) {
                    for side in [lhs.as_ref(), rhs.as_ref()] {
                        let mut inner = side;
                        while let HirExpr::Cast { expr: e, .. } = inner {
                            inner = e;
                        }
                        if let HirExpr::Const(val, _) = inner {
                            record(*val);
                        }
                    }
                }
                visit_hir_expr(lhs, record);
                visit_hir_expr(rhs, record);
            }
            HirExpr::Unary { expr, .. }
            | HirExpr::Cast { expr, .. }
            | HirExpr::Load { ptr: expr, .. }
            | HirExpr::PtrOffset { base: expr, .. }
            | HirExpr::FieldAccess { base: expr, .. }
            | HirExpr::AggregateCopy { src: expr, .. } => visit_hir_expr(expr, record),
            HirExpr::Index { base, index, .. } => {
                visit_hir_expr(base, record);
                visit_hir_expr(index, record);
            }
            HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                visit_hir_expr(cond, record);
                visit_hir_expr(then_expr, record);
                visit_hir_expr(else_expr, record);
            }
            HirExpr::Call { args, .. } => {
                for arg in args {
                    visit_hir_expr(arg, record);
                }
            }
            _ => {}
        }
    }
    fn visit_hir_stmt(stmt: &HirStmt, record: &mut impl FnMut(i64)) {
        match stmt {
            HirStmt::Assign { rhs, .. }
            | HirStmt::Expr(rhs, _)
            | HirStmt::VaStart { va_list: rhs, .. } => visit_hir_expr(rhs, record),
            HirStmt::Return(Some(expr), _) => visit_hir_expr(expr, record),
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                visit_hir_expr(cond, record);
                for s in then_body.iter().chain(else_body.iter()) {
                    visit_hir_stmt(s, record);
                }
            }
            HirStmt::While { cond, body, .. } | HirStmt::DoWhile { cond, body, .. } => {
                visit_hir_expr(cond, record);
                for s in body {
                    visit_hir_stmt(s, record);
                }
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    visit_hir_stmt(init, record);
                }
                if let Some(cond) = cond {
                    visit_hir_expr(cond, record);
                }
                if let Some(update) = update {
                    visit_hir_stmt(update, record);
                }
                for s in body {
                    visit_hir_stmt(s, record);
                }
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                visit_hir_expr(expr, record);
                for case in cases {
                    for &val in &case.values {
                        record(val);
                    }
                    for s in &case.body {
                        visit_hir_stmt(s, record);
                    }
                }
                for s in default {
                    visit_hir_stmt(s, record);
                }
            }
            HirStmt::Block(body) => {
                for s in body {
                    visit_hir_stmt(s, record);
                }
            }
            _ => {}
        }
    }
    fn visit_prehir_expr(expr: &PreHirExpr, record: &mut impl FnMut(i64)) {
        match expr {
            PreHirExpr::Binary { op, lhs, rhs, .. } => {
                if is_prehir_cmp(*op) {
                    for side in [lhs.as_ref(), rhs.as_ref()] {
                        let mut inner = side;
                        while let PreHirExpr::Cast { expr: e, .. } = inner {
                            inner = e;
                        }
                        if let PreHirExpr::Const(val, _) = inner {
                            record(*val);
                        }
                    }
                }
                visit_prehir_expr(lhs, record);
                visit_prehir_expr(rhs, record);
            }
            PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. } => visit_prehir_expr(expr, record),
            PreHirExpr::Index { base, index, .. } => {
                visit_prehir_expr(base, record);
                visit_prehir_expr(index, record);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                visit_prehir_expr(cond, record);
                visit_prehir_expr(then_expr, record);
                visit_prehir_expr(else_expr, record);
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    visit_prehir_expr(arg, record);
                }
            }
            _ => {}
        }
    }
    fn visit_prehir_stmt(stmt: &PreHirStmt, record: &mut impl FnMut(i64)) {
        match stmt {
            PreHirStmt::Assign { rhs, .. }
            | PreHirStmt::Expr(rhs, _)
            | PreHirStmt::VaStart { va_list: rhs, .. } => visit_prehir_expr(rhs, record),
            PreHirStmt::Return(Some(expr), _) => visit_prehir_expr(expr, record),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                visit_prehir_expr(cond, record);
                for s in then_body.iter().chain(else_body.iter()) {
                    visit_prehir_stmt(s, record);
                }
            }
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
                visit_prehir_expr(cond, record);
                for s in body.iter() {
                    visit_prehir_stmt(s, record);
                }
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    visit_prehir_stmt(init, record);
                }
                if let Some(cond) = cond {
                    visit_prehir_expr(cond, record);
                }
                if let Some(update) = update {
                    visit_prehir_stmt(update, record);
                }
                for s in body.iter() {
                    visit_prehir_stmt(s, record);
                }
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                visit_prehir_expr(expr, record);
                for case in cases {
                    for &val in &case.values {
                        record(val);
                    }
                    for s in case.body.iter() {
                        visit_prehir_stmt(s, record);
                    }
                }
                for s in default.iter() {
                    visit_prehir_stmt(s, record);
                }
            }
            PreHirStmt::Block(body) => {
                for s in body.iter() {
                    visit_prehir_stmt(s, record);
                }
            }
            _ => {}
        }
    }

    for stmt in &prehir.body {
        visit_prehir_stmt(stmt, &mut record);
    }
    for stmt in &hir.body {
        visit_hir_stmt(stmt, &mut record);
    }
    out.into_iter().take(MAX_COMPARISON_CONSTANTS).collect()
}

#[cfg(test)]
mod comparison_constant_tests {
    use super::*;
    use fission_midend_core::ir::{HirBinaryOp, HirExpr, HirStmt};

    #[test]
    fn collects_comparison_constants_and_neighbors_excluding_edges() {
        let i32_ty = NirType::Int {
            bits: 32,
            signed: true,
        };
        let hir = HirFunction {
            body: vec![HirStmt::Return(
                Some(HirExpr::Binary {
                    op: HirBinaryOp::SGt,
                    lhs: Box::new(HirExpr::Var("x".into())),
                    rhs: Box::new(HirExpr::Const(3, i32_ty)),
                    ty: NirType::Bool,
                }),
                Default::default(),
            )],
            ..Default::default()
        };
        let prehir = PreHirFunction::default();
        let consts = collect_comparison_constants(&prehir, &hir);
        assert!(consts.contains(&3), "missing boundary 3: {consts:?}");
        assert!(consts.contains(&4), "missing neighbor 4: {consts:?}");
        assert!(!consts.contains(&2), "2 is already in EDGES: {consts:?}");
    }
}
