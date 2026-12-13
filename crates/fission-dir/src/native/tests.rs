//! Unit tests for the P-code-native DIR slice.

use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction};

use super::verifier::region_assumptions;
use super::*;
use crate::product::{AssuranceBand, AssuranceClassification, AssuranceReport, DirPipeline};

fn varnode(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn arithmetic_foundation() -> (PcodeFoundation, PcodeRegionSelection) {
    let input_a = varnode(2, 0, 4);
    let input_b = varnode(2, 8, 4);
    let temporary = varnode(1, 0x100, 4);
    let output = varnode(2, 16, 4);
    let function = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 7,
            start_address: 0x401000,
            successors: Vec::new(),
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x401000,
                    output: Some(temporary.clone()),
                    inputs: vec![input_a, Varnode::constant(1, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntXor,
                    address: 0x401004,
                    output: Some(output.clone()),
                    inputs: vec![temporary, input_b],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let selection = PcodeRegionSelection {
        block_index: 7,
        first_op: 0,
        op_count: 2,
        output: location_of(&output),
    };
    (PcodeFoundation::new(0x401000, function).unwrap(), selection)
}

/// The composed flag identities, checked against the semantics they stand
/// in for rather than against themselves.
///
/// `IntCarry`, `IntSCarry` and `IntSBorrow` are not modelled as new
/// algebra: each is rewritten into operations the verifier already has.
/// That is only sound if the rewrite *is* the flag, so this evaluates the
/// reconstruction over every 8-bit operand pair and compares against the
/// arithmetic definition -- unsigned wrap for carry, and a signed result
/// that does not fit for the two overflow flags.
#[test]
fn composed_flag_identities_match_their_arithmetic_definitions() {
    fn sign_extend8(v: u64) -> i64 {
        ((v << 56) as i64) >> 56
    }
    for opcode in [
        PcodeOpcode::IntCarry,
        PcodeOpcode::IntSCarry,
        PcodeOpcode::IntSBorrow,
    ] {
        let a_in = varnode(2, 0, 1);
        let b_in = varnode(2, 8, 1);
        let out = varnode(2, 16, 1);
        let function = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x401000,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode,
                    address: 0x401000,
                    output: Some(out.clone()),
                    inputs: vec![a_in, b_in],
                    asm_mnemonic: None,
                }],
            }],
        };
        let selection = PcodeRegionSelection {
            block_index: 0,
            first_op: 0,
            op_count: 1,
            output: location_of(&out),
        };
        let foundation = PcodeFoundation::new(0x401000, function).unwrap();
        let candidates = PcodeNativeReconstructor::new(selection, [1, 2])
            .reconstruct(&foundation)
            .expect("flag region reconstructs");
        let region = match &candidates[0].semantics {
            CandidateSemantics::PcodeNativeRegion(region) => region,
            other => panic!("unexpected candidate semantics: {other:?}"),
        };
        for a in 0u64..=0xff {
            for b in 0u64..=0xff {
                let got = evaluate_expression(&region.expression, &[a, b]);
                let (ai, bi) = (sign_extend8(a), sign_extend8(b));
                let want = match opcode {
                    PcodeOpcode::IntCarry => u64::from(a + b > 0xff),
                    PcodeOpcode::IntSCarry => {
                        u64::from(ai + bi != sign_extend8(a.wrapping_add(b) & 0xff))
                    }
                    PcodeOpcode::IntSBorrow => {
                        u64::from(ai - bi != sign_extend8(a.wrapping_sub(b) & 0xff))
                    }
                    _ => unreachable!(),
                };
                assert_eq!(got, want, "{opcode:?} at a={a} b={b}");
            }
        }
    }
}

/// A region of `Copy` ops, each `(output, input)`, reading `out` last.
fn copy_chain(
    copies: &[(Varnode, Varnode)],
    out: Varnode,
) -> (PcodeFoundation, PcodeRegionSelection) {
    let ops = copies
        .iter()
        .enumerate()
        .map(|(i, (to, from))| PcodeOp {
            seq_num: i as u32,
            opcode: PcodeOpcode::Copy,
            address: 0x401000,
            output: Some(to.clone()),
            inputs: vec![from.clone()],
            asm_mnemonic: None,
        })
        .collect::<Vec<_>>();
    let selection = PcodeRegionSelection {
        block_index: 0,
        first_op: 0,
        op_count: ops.len(),
        output: location_of(&out),
    };
    let function = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: Vec::new(),
            ops,
        }],
    };
    (PcodeFoundation::new(0x401000, function).unwrap(), selection)
}

/// Evaluate a reconstructed region with each live-in set from `values`
/// (keyed by its offset).
fn evaluate_region(candidate: &DirCandidate, values: &[(u64, u64)]) -> u64 {
    let CandidateSemantics::PcodeNativeRegion(region) = &candidate.semantics else {
        panic!("expected a native region");
    };
    let inputs = region
        .inputs
        .iter()
        .map(|input| {
            let offset = input.location().expect("register live-in").offset;
            values
                .iter()
                .find(|(o, _)| *o == offset)
                .expect("input value")
                .1
        })
        .collect::<Vec<_>>();
    evaluate_expression(&region.expression, &inputs)
}

/// Writing a wider register replaces what was recorded for its narrower
/// prefix. `EAX = a; RAX = b; out = EAX` reads the low half of `b`; the
/// map kept the stale `a` under `EAX` and answered with that.
#[test]
fn a_wide_write_replaces_a_narrower_prefix_that_was_written_before_it() {
    let (eax, rax, out) = (
        varnode(2, 0x100, 4),
        varnode(2, 0x100, 8),
        varnode(2, 0x40, 4),
    );
    let (a, b) = (varnode(2, 0x20, 4), varnode(2, 0x28, 8));
    let (foundation, selection) =
        copy_chain(&[(eax.clone(), a), (rax, b), (out.clone(), eax)], out);
    let candidate = PcodeNativeReconstructor::new(selection, [2])
        .reconstruct(&foundation)
        .expect("reconstructs")
        .remove(0);

    let got = evaluate_region(
        &candidate,
        &[(0x20, 0x1111_1111), (0x28, 0x2222_2222_3333_3333)],
    );
    assert_eq!(got, 0x3333_3333);
}

/// Positive control: with no earlier narrow write, reading the low half of
/// a wide register is the truncation of what it was given.
#[test]
fn a_narrow_read_of_a_wide_write_is_its_low_half() {
    let (rax, eax, out) = (
        varnode(2, 0x100, 8),
        varnode(2, 0x100, 4),
        varnode(2, 0x40, 4),
    );
    let b = varnode(2, 0x28, 8);
    let (foundation, selection) = copy_chain(&[(rax, b), (out.clone(), eax)], out);
    let candidate = PcodeNativeReconstructor::new(selection, [2])
        .reconstruct(&foundation)
        .expect("reconstructs")
        .remove(0);

    assert_eq!(
        evaluate_region(&candidate, &[(0x28, 0x2222_2222_3333_3333)]),
        0x3333_3333
    );
}

/// Overwriting only the low half of a wider value is a splice the region
/// model does not make. It has to say so rather than hand back the wide
/// value as if the write had not happened.
#[test]
fn a_partial_overwrite_of_a_wider_value_is_refused() {
    let (rax, eax, out) = (
        varnode(2, 0x100, 8),
        varnode(2, 0x100, 4),
        varnode(2, 0x40, 8),
    );
    let (b, a) = (varnode(2, 0x28, 8), varnode(2, 0x20, 4));
    let (foundation, selection) =
        copy_chain(&[(rax.clone(), b), (eax, a), (out.clone(), rax)], out);
    let result = PcodeNativeReconstructor::new(selection, [2]).reconstruct(&foundation);

    assert!(
        matches!(
            result,
            Err(PcodeNativeReconstructError::PartialOverwrite { .. })
        ),
        "expected a refused partial overwrite, got {result:?}"
    );
}

/// A region the reconstructor builds has to pass the verifier's own
/// contract check. `IntSCarry`/`IntSBorrow` composed their comparisons at
/// 1 bit, a width `validate_expression_bits` refuses, so every such region
/// came back `Unsupported` -- and the evaluation test above, which only
/// runs the expression, could not see it.
#[test]
fn signed_overflow_flag_regions_pass_the_verifier_contract() {
    for opcode in [PcodeOpcode::IntSCarry, PcodeOpcode::IntSBorrow] {
        let out = varnode(2, 16, 1);
        let function = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x401000,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode,
                    address: 0x401000,
                    output: Some(out.clone()),
                    inputs: vec![varnode(2, 0, 1), varnode(2, 8, 1)],
                    asm_mnemonic: None,
                }],
            }],
        };
        let selection = PcodeRegionSelection {
            block_index: 0,
            first_op: 0,
            op_count: 1,
            output: location_of(&out),
        };
        let foundation = PcodeFoundation::new(0x401000, function).unwrap();
        let candidate = PcodeNativeReconstructor::new(selection, [2])
            .reconstruct(&foundation)
            .expect("flag region reconstructs")
            .remove(0);

        let scope = ObservationScope::location_only(selection.output);
        let (verdict, evidence) = PcodeObservationVerifier::default().verify(
            &foundation,
            &candidate,
            &scope,
            ValidationBudget::default(),
        );
        let report = AssuranceReport::new(foundation.identity(), scope, verdict, evidence.clone())
            .expect("valid report");
        assert_eq!(
            report.verdict(),
            ValidationVerdict::Equivalent,
            "{opcode:?}: {}",
            evidence.detail
        );
        // `IntSCarry` / `IntSBorrow` do not yet have symbolic lowering on
        // the foundation side, so this produces trace-only agreement rather
        // than universal proof -- and must not be promoted by consumers.
        assert_eq!(report.band(), AssuranceBand::TraceValidated);
        assert_eq!(
            report.classification(),
            AssuranceClassification::TraceSampledOnly
        );
        assert!(report.is_trace_only());
        assert!(report.is_sampled_only());
        assert!(!report.is_proven());
        assert!(evidence.executed_traces > 0);
        assert_eq!(evidence.explored_paths, 0);
        assert!(!evidence.unresolved_effects.is_empty());
    }
}

/// Width conversions against their p-code definitions, exhaustively at
/// 8 -> 16 bits and at every truncation offset.
///
/// These are the one place the region model cannot compose from what it
/// already has: operand and result differ in width, which the solver
/// tracks as different sorts. So the concrete side is checked directly
/// against the definition rather than against the symbolic side.
/// `PopCount` and the shifts, against their definitions.
///
/// x86 lowers its parity flag as `PopCount(x & 0xff) & 1`, so this is the
/// operation that unlocks parity-carrying comparison chains. It has no
/// solver primitive and expands to a sum of extracted bits; the concrete
/// side is checked against `count_ones` directly.
#[test]
fn popcount_and_shifts_match_their_pcode_definitions() {
    fn region(opcode: PcodeOpcode, inputs: Vec<Varnode>, out: Varnode) -> PcodeNativeRegion {
        let function = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x401000,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode,
                    address: 0x401000,
                    output: Some(out.clone()),
                    inputs,
                    asm_mnemonic: None,
                }],
            }],
        };
        let selection = PcodeRegionSelection {
            block_index: 0,
            first_op: 0,
            op_count: 1,
            output: location_of(&out),
        };
        let foundation = PcodeFoundation::new(0x401000, function).unwrap();
        match PcodeNativeReconstructor::new(selection, [1, 2])
            .reconstruct(&foundation)
            .expect("region reconstructs")
            .into_iter()
            .next()
            .unwrap()
            .semantics
        {
            CandidateSemantics::PcodeNativeRegion(region) => region,
            other => panic!("unexpected candidate semantics: {other:?}"),
        }
    }

    let pop = region(
        PcodeOpcode::PopCount,
        vec![varnode(2, 0, 1)],
        varnode(2, 16, 1),
    );
    for a in 0u64..=0xff {
        assert_eq!(
            evaluate_expression(&pop.expression, &[a]),
            u64::from(a.count_ones()),
            "popcount {a}"
        );
    }

    // A shift amount narrower than the value it shifts is widened, which
    // is the only reason these need the conversion node at all.
    let shl = region(
        PcodeOpcode::IntLeft,
        vec![varnode(2, 0, 4), varnode(2, 8, 1)],
        varnode(2, 16, 4),
    );
    let shr = region(
        PcodeOpcode::IntRight,
        vec![varnode(2, 0, 4), varnode(2, 8, 1)],
        varnode(2, 16, 4),
    );
    for a in [0u64, 1, 0x8000_0000, 0xdead_beef] {
        for k in 0u64..34 {
            let want_l = if k >= 32 { 0 } else { (a << k) & 0xffff_ffff };
            let want_r = if k >= 32 { 0 } else { (a & 0xffff_ffff) >> k };
            assert_eq!(
                evaluate_expression(&shl.expression, &[a, k]),
                want_l,
                "shl {a:#x}<<{k}"
            );
            assert_eq!(
                evaluate_expression(&shr.expression, &[a, k]),
                want_r,
                "shr {a:#x}>>{k}"
            );
        }
    }
}

#[test]
fn width_conversions_match_their_pcode_definitions() {
    fn build(opcode: PcodeOpcode, in_size: u32, out_size: u32, offset: i64) -> PcodeNativeRegion {
        let a_in = varnode(2, 0, in_size);
        let out = varnode(2, 16, out_size);
        let mut inputs = vec![a_in];
        if opcode == PcodeOpcode::SubPiece {
            inputs.push(Varnode::constant(offset, 4));
        }
        let function = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x401000,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode,
                    address: 0x401000,
                    output: Some(out.clone()),
                    inputs,
                    asm_mnemonic: None,
                }],
            }],
        };
        let selection = PcodeRegionSelection {
            block_index: 0,
            first_op: 0,
            op_count: 1,
            output: location_of(&out),
        };
        let foundation = PcodeFoundation::new(0x401000, function).unwrap();
        let candidates = PcodeNativeReconstructor::new(selection, [1, 2])
            .reconstruct(&foundation)
            .expect("conversion region reconstructs");
        match candidates.into_iter().next().unwrap().semantics {
            CandidateSemantics::PcodeNativeRegion(region) => region,
            other => panic!("unexpected candidate semantics: {other:?}"),
        }
    }

    let zext = build(PcodeOpcode::IntZExt, 1, 2, 0);
    let sext = build(PcodeOpcode::IntSExt, 1, 2, 0);
    for a in 0u64..=0xff {
        assert_eq!(evaluate_expression(&zext.expression, &[a]), a, "zext {a}");
        let want = (((a << 56) as i64) >> 56) as u64 & 0xffff;
        assert_eq!(
            evaluate_expression(&sext.expression, &[a]),
            want,
            "sext {a}"
        );
    }

    // SUBPIECE takes `out_size` bytes starting `offset` bytes up.
    for offset in 0..3i64 {
        let region = build(PcodeOpcode::SubPiece, 4, 1, offset);
        for a in [0u64, 1, 0x1234_5678, 0xdead_beef, u32::MAX as u64] {
            let want = (a >> (offset as u32 * 8)) & 0xff;
            assert_eq!(
                evaluate_expression(&region.expression, &[a]),
                want,
                "subpiece offset {offset} of {a:#x}"
            );
        }
    }
}

#[test]
fn reconstructs_and_proves_a_pcode_native_region() {
    let (foundation, selection) = arithmetic_foundation();
    let artifacts = DirPipeline::new(
        PcodeNativeReconstructor::new(selection, [1, 2]),
        PcodeObservationVerifier::default(),
    )
    .run(
        &foundation,
        &ObservationScope::location_only(selection.output),
        ValidationBudget::default(),
    )
    .unwrap();

    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].candidate.source, CandidateSource::PcodeNative);
    assert!(artifacts[0].candidate.pseudocode.contains("^"));
    assert_eq!(
        artifacts[0].assurance.band(),
        AssuranceBand::ConditionallyProven
    );
    assert!(artifacts[0].assurance.evidence().executed_traces > 0);
}

#[test]
fn emulator_or_solver_rejects_a_tampered_candidate() {
    let (foundation, selection) = arithmetic_foundation();
    let mut candidate = PcodeNativeReconstructor::new(selection, [1, 2])
        .reconstruct(&foundation)
        .unwrap()
        .remove(0);
    {
        let CandidateSemantics::PcodeNativeRegion(region) = &mut candidate.semantics else {
            panic!("expected native region");
        };
        let PcodeNativeExpr::Binary { op, .. } = &mut region.expression else {
            panic!("expected binary expression");
        };
        *op = PcodeNativeBinaryOp::BitOr;
        candidate.pseudocode = render_region_pseudocode(region);
    }

    // The one concrete sample is all-zero and cannot distinguish XOR from
    // OR here; the symbolic query must find and replay the difference.
    let (verdict, evidence) = PcodeObservationVerifier::new(1).verify(
        &foundation,
        &candidate,
        &ObservationScope::location_only(selection.output),
        ValidationBudget::default(),
    );
    assert_eq!(verdict, ValidationVerdict::Counterexample);
    assert!(evidence.counterexample.is_some());
    assert!(evidence.detail.contains("solver counterexample"));
}

/// A load becomes a free input, and says so.
///
/// The region contains no store -- stores are still rejected -- so nothing
/// it does can change the memory it reads, which is what makes treating a
/// load as an unconstrained input sound rather than an approximation. The
/// part that is *not* free is aliasing between distinct address
/// expressions, and that has to appear in the assumptions rather than be
/// taken silently.
#[test]
fn a_load_becomes_a_free_input_with_its_assumption_reported() {
    let output = varnode(1, 0, 4);
    let function = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Load,
                address: 0x1000,
                output: Some(output.clone()),
                inputs: vec![Varnode::constant(3, 8), varnode(2, 0, 8)],
                asm_mnemonic: None,
            }],
        }],
    };
    let foundation = PcodeFoundation::new(0x1000, function).unwrap();
    let candidates = PcodeNativeReconstructor::new(
        PcodeRegionSelection {
            block_index: 0,
            first_op: 0,
            op_count: 1,
            output: location_of(&output),
        },
        [1, 2],
    )
    .reconstruct(&foundation)
    .expect("a load region reconstructs");

    let CandidateSemantics::PcodeNativeRegion(region) = &candidates[0].semantics else {
        panic!("expected a native region");
    };
    let memory_inputs: Vec<_> = region
        .inputs
        .iter()
        .filter(|input| matches!(input.origin, PcodeNativeInputOrigin::Memory { .. }))
        .collect();
    assert_eq!(memory_inputs.len(), 1, "{:?}", region.inputs);
    // The address is the register the load reads through, not a constant.
    let PcodeNativeInputOrigin::Memory { address, .. } = &memory_inputs[0].origin else {
        unreachable!()
    };
    assert!(matches!(**address, PcodeNativeExpr::Input { .. }));

    let assumptions = region_assumptions(region);
    assert!(
        assumptions
            .iter()
            .any(|a| a.kind == AssumptionKind::Memory && a.description.contains("no store")),
        "the no-store premise must be stated: {assumptions:?}"
    );
}

#[test]
fn rejects_an_observation_scope_with_hidden_effects() {
    let (foundation, selection) = arithmetic_foundation();
    let candidate = PcodeNativeReconstructor::new(selection, [1, 2])
        .reconstruct(&foundation)
        .unwrap()
        .remove(0);
    let (verdict, evidence) = PcodeObservationVerifier::default().verify(
        &foundation,
        &candidate,
        &ObservationScope::default(),
        ValidationBudget::default(),
    );

    assert_eq!(verdict, ValidationVerdict::Unsupported);
    assert_eq!(evidence.strength, EvidenceStrength::None);
}

#[test]
fn refuses_to_assure_text_detached_from_candidate_semantics() {
    let (foundation, selection) = arithmetic_foundation();
    let mut candidate = PcodeNativeReconstructor::new(selection, [1, 2])
        .reconstruct(&foundation)
        .unwrap()
        .remove(0);
    candidate.pseudocode = "s2[0x10:4] = 0;".to_string();

    let (verdict, evidence) = PcodeObservationVerifier::default().verify(
        &foundation,
        &candidate,
        &ObservationScope::location_only(selection.output),
        ValidationBudget::default(),
    );
    assert_eq!(verdict, ValidationVerdict::Unsupported);
    assert!(evidence.detail.contains("pseudocode"));
}

/// A sub-register view is resolved, and the resolution is checked against
/// the emulator rather than against itself.
///
/// `EAX` and `RAX` share an offset, so a narrow read after a wide write is
/// a prefix of that value, not a second location. Letting the
/// reconstructor see through it is the whole change; the risk it carries
/// is proving a *wrong* value, so the assertion here is the verifier's own
/// verdict -- concrete execution of the original p-code through
/// `fission-emulator`, compared against the reconstructed expression.
#[test]
fn a_sub_register_view_resolves_and_the_emulator_agrees() {
    let wide = varnode(2, 0, 8);
    let narrow = varnode(2, 0, 4);
    let source = varnode(2, 64, 8);
    let output = varnode(2, 128, 4);
    let function = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(wide),
                    inputs: vec![source],
                    asm_mnemonic: None,
                },
                // Reads the low half of what op 0 wrote.
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1004,
                    output: Some(output.clone()),
                    inputs: vec![narrow],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let selection = PcodeRegionSelection {
        block_index: 0,
        first_op: 0,
        op_count: 2,
        output: location_of(&output),
    };
    let foundation = PcodeFoundation::new(0x1000, function).unwrap();

    let artifacts = DirPipeline::new(
        PcodeNativeReconstructor::new(selection, [1, 2]),
        PcodeObservationVerifier::default(),
    )
    .run(
        &foundation,
        &ObservationScope::location_only(selection.output),
        ValidationBudget::default(),
    )
    .expect("the sub-register region runs");

    assert_eq!(artifacts.len(), 1);
    assert!(artifacts[0].assurance.is_proven());
    assert!(!artifacts[0].assurance.is_trace_only());
    assert_eq!(
        artifacts[0].assurance.classification(),
        AssuranceClassification::ConditionallyProven
    );
    assert_eq!(
        artifacts[0].assurance.verdict(),
        ValidationVerdict::Equivalent,
        "reconstruction disagrees with the emulator: {:?}",
        artifacts[0].assurance
    );

    // And the value really is the truncation, not the whole register.
    let CandidateSemantics::PcodeNativeRegion(region) = &artifacts[0].candidate.semantics else {
        panic!("expected a native region");
    };
    for value in [0u64, 1, 0xffff_ffff, 0x1_0000_0000, u64::MAX] {
        assert_eq!(
            evaluate_expression(&region.expression, &[value]),
            value & 0xffff_ffff,
            "narrow view of {value:#x}"
        );
    }
}

#[test]
fn rejects_spaces_not_explicitly_admitted_as_non_memory() {
    let output = varnode(1, 0x100, 4);
    let function = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::IntAdd,
                address: 0x1000,
                output: Some(output.clone()),
                inputs: vec![varnode(3, 0x2000, 4), Varnode::constant(1, 4)],
                asm_mnemonic: None,
            }],
        }],
    };
    let foundation = PcodeFoundation::new(0x1000, function).unwrap();
    let error = PcodeNativeReconstructor::new(
        PcodeRegionSelection {
            block_index: 0,
            first_op: 0,
            op_count: 1,
            output: location_of(&output),
        },
        [1, 2],
    )
    .reconstruct(&foundation)
    .unwrap_err();

    assert_eq!(
        error,
        PcodeNativeReconstructError::UnadmittedAddressSpace {
            op_index: 0,
            space_id: 3,
        }
    );
}

#[test]
fn comparison_output_is_zero_extended_to_its_storage_width() {
    let input_a = varnode(2, 0, 4);
    let input_b = varnode(2, 8, 4);
    let output = varnode(1, 0x100, 1);
    let function = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::IntLessEqual,
                address: 0x1000,
                output: Some(output.clone()),
                inputs: vec![input_a, input_b],
                asm_mnemonic: None,
            }],
        }],
    };
    let foundation = PcodeFoundation::new(0x1000, function).unwrap();
    let selection = PcodeRegionSelection {
        block_index: 0,
        first_op: 0,
        op_count: 1,
        output: location_of(&output),
    };
    let artifacts = DirPipeline::new(
        PcodeNativeReconstructor::new(selection, [1, 2]),
        PcodeObservationVerifier::default(),
    )
    .run(
        &foundation,
        &ObservationScope::location_only(selection.output),
        ValidationBudget::default(),
    )
    .unwrap();

    assert_eq!(
        artifacts[0].assurance.band(),
        AssuranceBand::ConditionallyProven
    );
}

#[test]
fn shift_with_wider_amount_is_truncated_and_validated() {
    // Shift an 8-bit value (1 byte) by a 32-bit amount (4 bytes)
    let input_val = varnode(2, 0, 1);
    let input_amount = varnode(2, 4, 4);
    let output = varnode(1, 0x100, 1);
    let function = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::IntLeft,
                address: 0x1000,
                output: Some(output.clone()),
                inputs: vec![input_val, input_amount],
                asm_mnemonic: None,
            }],
        }],
    };
    let foundation = PcodeFoundation::new(0x1000, function).unwrap();
    let selection = PcodeRegionSelection {
        block_index: 0,
        first_op: 0,
        op_count: 1,
        output: location_of(&output),
    };
    let artifacts = DirPipeline::new(
        PcodeNativeReconstructor::new(selection, [1, 2]),
        PcodeObservationVerifier::default(),
    )
    .run(
        &foundation,
        &ObservationScope::location_only(selection.output),
        ValidationBudget::default(),
    )
    .unwrap();

    assert_eq!(
        artifacts[0].assurance.band(),
        AssuranceBand::ConditionallyProven
    );
    let CandidateSemantics::PcodeNativeRegion(region) = &artifacts[0].candidate.semantics else {
        panic!("expected native region");
    };
    // `1_u8 << 256_u32` must evaluate to 0 rather than truncating 256 to 0.
    assert_eq!(evaluate_expression(&region.expression, &[1, 256]), 0);
    assert_eq!(evaluate_expression(&region.expression, &[1, 2]), 4);

    // Negative control: truncating the wider shift count must be caught as a Counterexample
    // by `prove_symbolically` (not self-cancelled).
    let mut buggy_region = region.clone();
    buggy_region.expression = PcodeNativeExpr::Binary {
        op: PcodeNativeBinaryOp::ShiftLeft,
        left: Box::new(PcodeNativeExpr::Input { index: 0, bits: 8 }),
        right: Box::new(PcodeNativeExpr::Convert {
            op: PcodeNativeConvertOp::Truncate { lsb_bits: 0 },
            value: Box::new(PcodeNativeExpr::Input { index: 1, bits: 32 }),
            bits: 8,
        }),
        bits: 8,
    };
    assert!(matches!(
        prove_symbolically(&foundation, &buggy_region).expect("solver runs"),
        SymbolicOutcome::Counterexample(_)
    ));
}

#[test]
fn bool_and_or_normalize_nonzero_inputs_even_across_widths() {
    for (opcode, a_val, b_val, want) in [
        (PcodeOpcode::BoolAnd, 2_u64, 4_u64, 1_u64),
        (PcodeOpcode::BoolAnd, 0_u64, 4_u64, 0_u64),
        (PcodeOpcode::BoolOr, 0xaa_u64, 0xaa_u64, 1_u64),
        (PcodeOpcode::BoolOr, 0_u64, 0_u64, 0_u64),
    ] {
        let input_a = varnode(2, 0, 4);
        let input_b = varnode(2, 8, 4);
        let output = varnode(1, 0x100, 1);
        let function = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode,
                    address: 0x1000,
                    output: Some(output.clone()),
                    inputs: vec![input_a, input_b],
                    asm_mnemonic: None,
                }],
            }],
        };
        let foundation = PcodeFoundation::new(0x1000, function).unwrap();
        let selection = PcodeRegionSelection {
            block_index: 0,
            first_op: 0,
            op_count: 1,
            output: location_of(&output),
        };
        let artifacts = DirPipeline::new(
            PcodeNativeReconstructor::new(selection, [1, 2]),
            PcodeObservationVerifier::default(),
        )
        .run(
            &foundation,
            &ObservationScope::location_only(selection.output),
            ValidationBudget::default(),
        )
        .expect("bool region reconstructs and verifies");
        assert_eq!(
            artifacts[0].assurance.band(),
            AssuranceBand::ConditionallyProven,
            "{opcode:?}: {:?}",
            artifacts[0].assurance
        );
        let CandidateSemantics::PcodeNativeRegion(region) = &artifacts[0].candidate.semantics
        else {
            panic!("expected native region");
        };
        assert_eq!(
            evaluate_expression(&region.expression, &[a_val, b_val]),
            want
        );
    }
}

#[test]
fn distinct_loads_do_not_trigger_aliasing_overwrite_counterexample() {
    let p0 = varnode(2, 0, 8);
    let p1 = varnode(2, 8, 8);
    let t0 = varnode(1, 0x10, 4);
    let t1 = varnode(1, 0x20, 4);
    let output = varnode(1, 0x30, 4);
    let function = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Load,
                    address: 0x1000,
                    output: Some(t0.clone()),
                    inputs: vec![Varnode::constant(3, 8), p0],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Load,
                    address: 0x1004,
                    output: Some(t1.clone()),
                    inputs: vec![Varnode::constant(3, 8), p1],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x1008,
                    output: Some(output.clone()),
                    inputs: vec![t0, t1],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let foundation = PcodeFoundation::new(0x1000, function).unwrap();
    let selection = PcodeRegionSelection {
        block_index: 0,
        first_op: 0,
        op_count: 3,
        output: location_of(&output),
    };
    let artifacts = DirPipeline::new(
        PcodeNativeReconstructor::new(selection, [1, 2]),
        PcodeObservationVerifier::default(),
    )
    .run(
        &foundation,
        &ObservationScope::location_only(selection.output),
        ValidationBudget::default(),
    )
    .expect("multi-load region verifies");

    assert_eq!(
        artifacts[0].assurance.verdict(),
        ValidationVerdict::Equivalent,
        "{:?}",
        artifacts[0].assurance
    );
    // `Load` is validated via concrete emulator traces until symbolic memory
    // lowering is added; consumers must see trace-only agreement, not proof.
    assert_eq!(artifacts[0].assurance.band(), AssuranceBand::TraceValidated);
    assert_eq!(
        artifacts[0].assurance.classification(),
        AssuranceClassification::TraceSampledOnly
    );
    assert!(artifacts[0].assurance.is_trace_only());
    assert!(!artifacts[0].assurance.is_proven());
    assert!(artifacts[0].assurance.evidence().executed_traces > 0);
    assert_eq!(artifacts[0].assurance.evidence().explored_paths, 0);
    assert!(
        !artifacts[0]
            .assurance
            .evidence()
            .unresolved_effects
            .is_empty()
    );

    let CandidateSemantics::PcodeNativeRegion(region) = &artifacts[0].candidate.semantics else {
        panic!("expected native region");
    };
    assert!(matches!(
        execute_foundation_region(&foundation, region, &[0x2000, 1, 0x2000, 2]),
        Err(RegionExecError::AliasedMemorySample(_))
    ));
}

#[test]
fn narrow_write_before_live_in_wide_read_is_refused_and_wide_overwrite_evicts_narrow_symbolically()
{
    // 1. Writing AL (1 byte) then reading live-in RAX (8 bytes) must be refused as PartialOverwrite.
    let (al, rax, out8) = (varnode(2, 0, 1), varnode(2, 0, 8), varnode(2, 0x40, 8));
    let (foundation, selection) =
        copy_chain(&[(al, Varnode::constant(5, 1)), (out8.clone(), rax)], out8);
    let result = PcodeNativeReconstructor::new(selection, [2]).reconstruct(&foundation);
    assert!(
        matches!(
            result,
            Err(PcodeNativeReconstructError::PartialOverwrite { .. })
        ),
        "expected PartialOverwrite when reading RAX after writing AL, got {result:?}"
    );

    // 2. EAX = a; RAX = b; out = EAX; must evict stale EAX symbolically and prove universally.
    let (eax, rax2, a, b, out4) = (
        varnode(2, 0, 4),
        varnode(2, 0, 8),
        varnode(2, 0x20, 4),
        varnode(2, 0x28, 8),
        varnode(2, 0x40, 4),
    );
    let (foundation2, selection2) =
        copy_chain(&[(eax.clone(), a), (rax2, b), (out4.clone(), eax)], out4);
    let artifacts = DirPipeline::new(
        PcodeNativeReconstructor::new(selection2, [2]),
        PcodeObservationVerifier::default(),
    )
    .run(
        &foundation2,
        &ObservationScope::location_only(selection2.output),
        ValidationBudget::default(),
    )
    .expect("reconstructs and verifies");
    assert_eq!(
        artifacts[0].assurance.band(),
        AssuranceBand::ConditionallyProven,
        "{:?}",
        artifacts[0].assurance
    );
    assert_eq!(
        artifacts[0].assurance.evidence().strength,
        EvidenceStrength::Universal
    );
}

#[test]
fn symbolic_unknown_and_backend_error_yield_trace_only_not_universal_proof() {
    let (foundation, selection) = arithmetic_foundation();
    let scope = ObservationScope::location_only(selection.output);
    let candidate = PcodeNativeReconstructor::new(selection, [1, 2])
        .reconstruct(&foundation)
        .expect("arithmetic region reconstructs")
        .remove(0);

    let build_report = |verdict, evidence| {
        AssuranceReport::new(foundation.identity(), scope.clone(), verdict, evidence)
            .expect("valid assurance contract")
    };

    // 1. Genuine UNSAT proof -> universally (conditionally) proven.
    let (v_unsat, e_unsat) = PcodeObservationVerifier::default().verify_with_symbolic(
        &foundation,
        &candidate,
        &scope,
        ValidationBudget::default(),
        prove_symbolically,
    );
    let r_unsat = build_report(v_unsat, e_unsat);
    assert!(r_unsat.is_proven());
    assert!(!r_unsat.is_sampled_only());
    assert!(!r_unsat.is_trace_only());
    assert_eq!(r_unsat.band(), AssuranceBand::ConditionallyProven);
    assert_eq!(
        r_unsat.classification(),
        AssuranceClassification::ConditionallyProven
    );
    assert_eq!(r_unsat.evidence().explored_paths, 1);
    assert!(r_unsat.evidence().executed_traces > 0);
    assert!(r_unsat.evidence().unresolved_effects.is_empty());

    // 2. Injected SymbolicOutcome::Unknown after agreeing emulator traces:
    //    preserves traces, assumptions, and unresolved effects without upgrading to proof.
    let (v_unk, e_unk) = PcodeObservationVerifier::default().verify_with_symbolic(
        &foundation,
        &candidate,
        &scope,
        ValidationBudget::default(),
        |_, _| Ok(SymbolicOutcome::Unknown),
    );
    let r_unk = build_report(v_unk, e_unk);
    assert_eq!(r_unk.verdict(), ValidationVerdict::Equivalent);
    assert!(!r_unk.is_proven());
    assert!(r_unk.is_sampled_only());
    assert!(r_unk.is_trace_only());
    assert_eq!(r_unk.band(), AssuranceBand::TraceValidated);
    assert_eq!(
        r_unk.classification(),
        AssuranceClassification::TraceSampledOnly
    );
    assert_eq!(r_unk.evidence().strength, EvidenceStrength::Traces);
    assert_eq!(r_unk.evidence().explored_paths, 0);
    assert!(r_unk.evidence().executed_traces > 0);
    assert!(!r_unk.evidence().assumptions.is_empty());
    assert!(
        r_unk
            .evidence()
            .unresolved_effects
            .iter()
            .any(|u| u.description.contains("unknown"))
    );

    // 3. Injected solver backend error after agreeing emulator traces.
    let (v_err, e_err) = PcodeObservationVerifier::default().verify_with_symbolic(
        &foundation,
        &candidate,
        &scope,
        ValidationBudget::default(),
        |_, _| Err("injected backend failure".to_string()),
    );
    let r_err = build_report(v_err, e_err);
    assert_eq!(r_err.verdict(), ValidationVerdict::Equivalent);
    assert!(!r_err.is_proven());
    assert!(r_err.is_sampled_only());
    assert!(r_err.is_trace_only());
    assert_eq!(r_err.band(), AssuranceBand::TraceValidated);
    assert_eq!(
        r_err.classification(),
        AssuranceClassification::TraceSampledOnly
    );
    assert_eq!(r_err.evidence().explored_paths, 0);
    assert!(r_err.evidence().executed_traces > 0);
    assert!(!r_err.evidence().assumptions.is_empty());
    assert!(
        r_err
            .evidence()
            .unresolved_effects
            .iter()
            .any(|u| u.description.contains("injected backend failure"))
    );

    // 4. Non-replaying symbolic counterexample model -> Inconclusive, never TraceValidated/Proven.
    let (v_spurious, e_spurious) = PcodeObservationVerifier::new(1).verify_with_symbolic(
        &foundation,
        &candidate,
        &scope,
        ValidationBudget::default(),
        |_, _| Ok(SymbolicOutcome::Counterexample(vec![1, 2])),
    );
    let r_spurious = build_report(v_spurious, e_spurious);
    assert_eq!(r_spurious.verdict(), ValidationVerdict::Inconclusive);
    assert_eq!(
        r_spurious.classification(),
        AssuranceClassification::Inconclusive
    );
    assert!(!r_spurious.is_proven());
    assert!(!r_spurious.is_sampled_only());
    assert!(!r_spurious.has_counterexample());

    // 5. Replayed divergence (tampered candidate) -> Refuted with counterexample witness.
    let mut tampered = candidate;
    if let CandidateSemantics::PcodeNativeRegion(region) = &mut tampered.semantics
        && let PcodeNativeExpr::Binary { op, .. } = &mut region.expression
    {
        *op = PcodeNativeBinaryOp::BitOr;
        tampered.pseudocode = render_region_pseudocode(region);
    }
    let (v_ce, e_ce) = PcodeObservationVerifier::new(1).verify_with_symbolic(
        &foundation,
        &tampered,
        &scope,
        ValidationBudget::default(),
        prove_symbolically,
    );
    let r_ce = build_report(v_ce, e_ce);
    assert_eq!(r_ce.verdict(), ValidationVerdict::Counterexample);
    assert_eq!(r_ce.classification(), AssuranceClassification::Refuted);
    assert!(r_ce.has_counterexample());
    assert!(!r_ce.is_proven());
    assert!(!r_ce.is_sampled_only());
}
