//! Unit tests for the cross-block merge analysis.

use super::super::test_support::*;
use super::*;
use std::collections::BTreeSet;

/// `best_prior_definition_for_missing_pred` as it was before the
/// per-varnode redefinition index: every op of every block, per call.
fn reference_best_prior_definition(
    builder: &PreviewBuilder,
    pred_idx: usize,
    output: &Varnode,
) -> Option<(usize, u64, usize, u32, bool, usize, String)> {
    let mut best: Option<(usize, u64, usize, u32, bool, usize, String)> = None;
    let distances = builder.forward_distances_to(pred_idx);
    for (candidate_idx, candidate_block) in builder.pcode.blocks.iter().enumerate() {
        if candidate_idx == pred_idx {
            continue;
        }
        let Some((candidate_op_idx, candidate_op)) =
            PreviewBuilder::first_output_redefinition_in_block_from(candidate_block, 0, output)
        else {
            continue;
        };
        let distance = distances.get(candidate_idx).copied().unwrap_or(usize::MAX);
        if distance == usize::MAX {
            continue;
        }
        let candidate = (
            candidate_idx,
            candidate_block.start_address,
            candidate_op_idx,
            candidate_op.seq_num,
            builder.dom_tree.dominates(candidate_idx, pred_idx),
            distance,
            PreviewBuilder::format_incoming_value(candidate_op),
        );
        let replace = match &best {
            None => true,
            Some(current) => {
                (candidate.4 && !current.4)
                    || (candidate.4 == current.4 && candidate.5 < current.5)
                    || (candidate.4 == current.4
                        && candidate.5 == current.5
                        && candidate.1 < current.1)
            }
        };
        if replace {
            best = Some(candidate);
        }
    }
    best
}

fn register(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

/// The index answers exactly what the per-block scan answered, for every
/// predecessor and every varnode, on random CFGs whose blocks write
/// overlapping register widths (which kill each other) and same-register
/// zero extensions (which do not). Asked twice and from a fork, so cached
/// and shared entries are checked too.
#[test]
fn best_prior_definition_index_matches_the_full_scan_on_random_cfgs() {
    let queries = [
        register(0x0, 8),
        register(0x0, 4),
        register(0x4, 4),
        register(0x8, 8),
        varnode(0x10),
    ];
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut found = 0usize;
    for _ in 0..200 {
        let count = 2 + (next() % 10) as usize;
        let mut seq = 0u32;
        let mut blocks = Vec::new();
        for index in 0..count {
            let mut ops = Vec::new();
            for _ in 0..(next() % 4) {
                let target = queries[(next() % queries.len() as u64) as usize].clone();
                let op_kind = next() % 3;
                ops.push(match op_kind {
                    0 => op(
                        seq,
                        PcodeOpcode::IntZExt,
                        Some(target.clone()),
                        vec![target],
                    ),
                    1 => op(
                        seq,
                        PcodeOpcode::Copy,
                        Some(target),
                        vec![constant(seq.into())],
                    ),
                    _ => op(
                        seq,
                        PcodeOpcode::IntAdd,
                        Some(target),
                        vec![register(0x8, 8), constant(1)],
                    ),
                });
                seq += 1;
            }
            let mut block = block_at(0x1000 + 0x10 * index as u64, index as u32, ops);
            for _ in 0..(1 + next() % 2) {
                let succ = (next() % count as u64) as u32;
                if succ != index as u32 && !block.successors.contains(&succ) {
                    block.successors.push(succ);
                }
            }
            blocks.push(block);
        }
        let pcode = pcode_function(blocks);
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let fork = builder.clone();
        for pass in 0..2 {
            let asker = if pass == 0 { &builder } else { &fork };
            for pred_idx in 0..count {
                for output in &queries {
                    let got = asker.best_prior_definition_for_missing_pred(pred_idx, output);
                    assert_eq!(
                        got,
                        reference_best_prior_definition(&builder, pred_idx, output),
                        "pred {pred_idx} output {output:?}"
                    );
                    found += usize::from(got.is_some() && pass == 0);
                }
            }
        }
    }
    assert!(found > 1_000, "only {found} prior definitions found");
}

#[test]
fn malformed_def_use_window_relation_marks_terminator_missing() {
    let relation =
        PreviewBuilder::classify_malformed_def_use_window_relation(0, None, None, None, true, true);

    assert_eq!(relation, MalformedDefUseWindowRelation::TerminatorMissing);
}

#[test]
fn malformed_def_use_window_relation_marks_cross_block_consumer() {
    let relation = PreviewBuilder::classify_malformed_def_use_window_relation(
        0,
        Some(3),
        None,
        Some((0x2000, 1, 7)),
        true,
        true,
    );

    assert_eq!(
        relation,
        MalformedDefUseWindowRelation::ConsumerInDifferentBlock
    );
}

#[test]
fn malformed_def_use_window_relation_marks_redefinition_before_consumer() {
    let relation = PreviewBuilder::classify_malformed_def_use_window_relation(
        0,
        Some(3),
        None,
        None,
        true,
        true,
    );

    assert_eq!(
        relation,
        MalformedDefUseWindowRelation::RedefinitionBeforeConsumer
    );
}

#[test]
fn cross_block_consumer_provenance_prefers_merge_phi_consumer() {
    let output = varnode(0x10);
    let rhs = PreHirExpr::Const(1, int(32));
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![op(
                0,
                PcodeOpcode::Copy,
                Some(output.clone()),
                vec![constant(1)],
            )],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                1,
                PcodeOpcode::Copy,
                Some(varnode(0x20)),
                vec![constant(2)],
            )],
        ),
        block_at(
            0x1020,
            2,
            vec![op(
                2,
                PcodeOpcode::MultiEqual,
                Some(varnode(0x30)),
                vec![output.clone(), varnode(0x20)],
            )],
        ),
    ];
    blocks[0].successors = vec![2];
    blocks[1].successors = vec![2];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    let provenance = builder
        .describe_cross_block_consumer_provenance(&blocks[0], 0, &output)
        .expect("cross-block provenance");

    assert_eq!(
        provenance.2.relation,
        CrossBlockConsumerRelation::MergePhiConsumer
    );
    assert!(provenance.2.consumer_is_multiequal);
    let proof = builder
        .describe_cross_block_replacement_proof(&blocks[0], 0, &output, &rhs)
        .expect("cross-block proof");
    assert!(!proof.narrow_candidate);
    assert!(proof.merge_phi);
}

#[test]
fn cross_block_consumer_provenance_marks_single_successor_data_consumer() {
    let output = varnode(0x10);
    let rhs = PreHirExpr::Const(1, int(32));
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![op(
                0,
                PcodeOpcode::Copy,
                Some(output.clone()),
                vec![constant(1)],
            )],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                1,
                PcodeOpcode::Copy,
                Some(varnode(0x20)),
                vec![output.clone()],
            )],
        ),
    ];
    blocks[0].successors = vec![1];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    let provenance = builder
        .describe_cross_block_consumer_provenance(&blocks[0], 0, &output)
        .expect("cross-block provenance");

    assert_eq!(
        provenance.2.relation,
        CrossBlockConsumerRelation::SuccessorBlock
    );
    assert!(!provenance.2.consumer_is_multiequal);
    assert!(provenance.2.immediate_successor);
    assert!(!provenance.2.consumer_is_join);
    let proof = builder
        .describe_cross_block_replacement_proof(&blocks[0], 0, &output, &rhs)
        .expect("cross-block proof");
    assert!(proof.narrow_candidate);
    assert!(proof.dominates_consumer);
    assert!(proof.rhs_low_cost);
    assert!(proof.no_redefinition_before_consumer);
}

#[test]
fn cross_block_redefinition_marks_def_block_after_def() {
    let output = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                ),
                op(
                    1,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(2)],
                ),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                2,
                PcodeOpcode::Copy,
                Some(varnode(0x20)),
                vec![output.clone()],
            )],
        ),
    ];
    blocks[0].successors = vec![1];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    let redef = builder
        .describe_cross_block_redefinition_detail(&blocks[0], 0, &output, Some(0x1010))
        .expect("cross-block redefinition");

    assert_eq!(
        redef.relation,
        CrossBlockRedefinitionRelation::RedefinedInDefBlockAfterDef
    );
    assert_eq!(redef.redef_block_addr, 0x1000);
    assert_eq!(redef.redef_op_seq, 1);
}

#[test]
fn cross_block_redefinition_marks_consumer_block_before_use() {
    let output = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![op(
                0,
                PcodeOpcode::Copy,
                Some(output.clone()),
                vec![constant(1)],
            )],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    1,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(2)],
                ),
                op(
                    2,
                    PcodeOpcode::Copy,
                    Some(varnode(0x20)),
                    vec![output.clone()],
                ),
            ],
        ),
    ];
    blocks[0].successors = vec![1];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    let redef = builder
        .describe_cross_block_redefinition_detail(&blocks[0], 0, &output, Some(0x1010))
        .expect("cross-block redefinition");

    assert_eq!(
        redef.relation,
        CrossBlockRedefinitionRelation::RedefinedInConsumerBlockBeforeUse
    );
    assert_eq!(redef.redef_block_addr, 0x1010);
    assert_eq!(redef.redef_op_seq, 1);
}

#[test]
fn copy_overwrite_restart_proof_marks_same_value_and_no_pre_redef_use() {
    let output = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                ),
                op(
                    1,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                ),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                3,
                PcodeOpcode::Copy,
                Some(varnode(0x20)),
                vec![output.clone()],
            )],
        ),
    ];
    blocks[0].successors = vec![1];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    let redef = builder
        .describe_cross_block_redefinition_detail(&blocks[0], 0, &output, Some(0x1010))
        .expect("cross-block redefinition");
    assert_eq!(
        redef.overwrite_shape,
        SameBlockOverwriteShapeKind::OverwriteAtCopy
    );

    let proof = builder
        .describe_copy_overwrite_restart_proof(&blocks[0], 0, &output, &redef)
        .expect("copy overwrite proof");

    assert!(proof.same_value);
    assert!(proof.redef_dominates_consumer);
    assert!(!proof.old_def_has_pre_redef_use);
    assert_eq!(proof.consumer_block_addr, 0x1010);
    assert_eq!(proof.consumer_op_seq, 3);
    assert_eq!(proof.redef_rhs, "[const(0x1:s8)]");
}

#[test]
fn def_window_restart_proves_copy_overwrite_successor_consumer() {
    let output = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                ),
                op(
                    1,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                ),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                3,
                PcodeOpcode::Copy,
                Some(varnode(0x20)),
                vec![output.clone()],
            )],
        ),
    ];
    blocks[0].successors = vec![1];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    let proof = builder
        .can_restart_def_window_at_copy_overwrite(&blocks[0], 0, Some(2), &output)
        .expect("restart proof");

    assert_eq!(
        proof.consumer_relation,
        CrossBlockConsumerRelation::SuccessorBlock
    );
    assert!(proof.same_value);
    assert!(proof.redef_dominates_consumer);
    assert!(!proof.old_def_has_pre_redef_use);
}

#[test]
fn def_window_restart_applies_for_copy_overwrite_postdominator_consumer() {
    let output = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                ),
                op(
                    1,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                ),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1008)]),
            ],
        ),
        block_at(
            0x1008,
            1,
            vec![op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)])],
        ),
        block_at(
            0x1010,
            2,
            vec![op(
                4,
                PcodeOpcode::Copy,
                Some(varnode(0x20)),
                vec![output.clone()],
            )],
        ),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![2];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    let proof = builder
        .can_restart_def_window_at_copy_overwrite(&blocks[0], 0, Some(2), &output)
        .expect("restart proof");

    assert_eq!(
        proof.consumer_relation,
        CrossBlockConsumerRelation::PostDominatorBlock
    );
    assert!(proof.same_value);
    assert!(proof.redef_dominates_consumer);
    assert!(!proof.old_def_has_pre_redef_use);
}

#[test]
fn def_window_restart_rejects_pre_redef_use() {
    let output = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                ),
                op(
                    1,
                    PcodeOpcode::Copy,
                    Some(varnode(0x20)),
                    vec![output.clone()],
                ),
                op(
                    2,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                ),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                4,
                PcodeOpcode::Copy,
                Some(varnode(0x30)),
                vec![output.clone()],
            )],
        ),
    ];
    blocks[0].successors = vec![1];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(
        builder
            .can_restart_def_window_at_copy_overwrite(&blocks[0], 0, Some(3), &output)
            .is_none()
    );
}

#[test]
fn def_window_restart_rejects_impure_copy_overwrite_rhs() {
    let output = varnode(0x10);
    let ptr = varnode(0x11);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                ),
                op(
                    1,
                    PcodeOpcode::Load,
                    Some(output.clone()),
                    vec![constant(0), ptr.clone()],
                ),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                3,
                PcodeOpcode::Copy,
                Some(varnode(0x20)),
                vec![output.clone()],
            )],
        ),
    ];
    blocks[0].successors = vec![1];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(
        builder
            .can_restart_def_window_at_copy_overwrite(&blocks[0], 0, Some(2), &output)
            .is_none()
    );
}

#[test]
fn def_window_restart_rejects_alias_hazard_after_redef() {
    let output = varnode(0x10);
    let ptr = varnode(0x11);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                ),
                op(
                    1,
                    PcodeOpcode::Copy,
                    Some(output.clone()),
                    vec![constant(1)],
                ),
                op(
                    2,
                    PcodeOpcode::Load,
                    Some(varnode(0x20)),
                    vec![constant(0), ptr.clone()],
                ),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                4,
                PcodeOpcode::Copy,
                Some(varnode(0x30)),
                vec![output.clone()],
            )],
        ),
    ];
    blocks[0].successors = vec![1];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(
        builder
            .can_restart_def_window_at_copy_overwrite(&blocks[0], 0, Some(3), &output)
            .is_none()
    );
}

#[test]
fn predicate_overwrite_refresh_proof_marks_same_guard_family_for_bool_negate_consumer() {
    let output = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntEqual,
                    Some(output.clone()),
                    vec![varnode(0x11), constant(0)],
                ),
                op(
                    1,
                    PcodeOpcode::IntEqual,
                    Some(output.clone()),
                    vec![varnode(0x12), constant(0)],
                ),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                3,
                PcodeOpcode::BoolNegate,
                Some(varnode(0x20)),
                vec![output.clone()],
            )],
        ),
    ];
    blocks[0].successors = vec![1];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let redef = builder
        .describe_cross_block_redefinition_detail(&blocks[0], 0, &output, Some(0x1010))
        .expect("redef");

    let proof = builder
        .describe_predicate_overwrite_refresh_proof(
            &blocks[0],
            0,
            &output,
            &redef,
            CrossBlockConsumerRelation::PostDominatorBlock,
        )
        .expect("predicate proof");

    assert!(proof.same_guard_family);
    assert!(proof.redef_dominates_predicate);
    assert!(!proof.old_def_has_pre_redef_use);
}

#[test]
fn predicate_overwrite_refresh_proof_marks_non_guard_family_for_plain_copy_consumer() {
    let output = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntEqual,
                    Some(output.clone()),
                    vec![varnode(0x11), constant(0)],
                ),
                op(
                    1,
                    PcodeOpcode::IntEqual,
                    Some(output.clone()),
                    vec![varnode(0x12), constant(0)],
                ),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                3,
                PcodeOpcode::Copy,
                Some(varnode(0x20)),
                vec![output.clone()],
            )],
        ),
    ];
    blocks[0].successors = vec![1];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let redef = builder
        .describe_cross_block_redefinition_detail(&blocks[0], 0, &output, Some(0x1010))
        .expect("redef");

    let proof = builder
        .describe_predicate_overwrite_refresh_proof(
            &blocks[0],
            0,
            &output,
            &redef,
            CrossBlockConsumerRelation::SuccessorBlock,
        )
        .expect("predicate proof");

    assert!(!proof.same_guard_family);
    assert!(proof.redef_dominates_predicate);
}

#[test]
fn predicate_refresh_restart_proves_same_guard_postdom_boolnegate() {
    let output = varnode(0x10);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntEqual,
                    Some(output.clone()),
                    vec![varnode(0x11), constant(0)],
                ),
                op(
                    1,
                    PcodeOpcode::IntEqual,
                    Some(output.clone()),
                    vec![varnode(0x12), constant(0)],
                ),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1008)]),
            ],
        ),
        block_at(
            0x1008,
            1,
            vec![op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)])],
        ),
        block_at(
            0x1010,
            2,
            vec![op(
                4,
                PcodeOpcode::BoolNegate,
                Some(varnode(0x20)),
                vec![output.clone()],
            )],
        ),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![2];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    let proof = builder
        .can_restart_def_window_at_predicate_refresh(&blocks[0], 0, Some(2), &output)
        .expect("predicate refresh restart proof");

    assert_eq!(
        proof.consumer_relation,
        CrossBlockConsumerRelation::PostDominatorBlock
    );
    assert!(proof.same_guard_family);
    assert!(!proof.old_def_has_pre_redef_use);
    assert!(proof.redef_dominates_predicate);
}

#[test]
fn predicate_refresh_restart_rejects_successor_int_notequal_composition() {
    let output = varnode(0x10);
    let other = varnode(0x12);
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(
                    0,
                    PcodeOpcode::IntEqual,
                    Some(output.clone()),
                    vec![varnode(0x11), constant(0)],
                ),
                op(
                    1,
                    PcodeOpcode::IntSLess,
                    Some(output.clone()),
                    vec![varnode(0x13), constant(0)],
                ),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                3,
                PcodeOpcode::IntNotEqual,
                Some(varnode(0x20)),
                vec![output.clone(), other],
            )],
        ),
    ];
    blocks[0].successors = vec![1];
    let pcode = pcode_function(blocks.clone());
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(
        builder
            .can_restart_def_window_at_predicate_refresh(&blocks[0], 0, Some(2), &output)
            .is_none()
    );
}

#[test]
fn forward_join_not_selected_classifier_marks_current_selection_policy_rejection() {
    let pcode = pcode_function(vec![]);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert_eq!(
        builder.classify_forward_join_not_selected_rejected_reason(
            0,
            1,
            true,
            Some(true),
            2,
            false,
        ),
        ForwardJoinNotSelectedRejectedReason::JoinRejectedByCurrentSelectionPolicy
    );
}

#[test]
fn forward_join_not_selected_classifier_marks_non_postdominating_join() {
    let pcode = pcode_function(vec![]);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert_eq!(
        builder.classify_forward_join_not_selected_rejected_reason(
            0,
            1,
            true,
            Some(false),
            2,
            false,
        ),
        ForwardJoinNotSelectedRejectedReason::JoinDoesNotPostdominate
    );
}

#[test]
fn ambiguous_join_pred_reason_prefers_all_incoming_same() {
    let reason = PreviewBuilder::classify_ambiguous_join_pred_reason(
        true,
        false,
        false,
        true,
        3,
        DisallowedSingleConsumerConsumerKind::StoreValue,
    );
    assert_eq!(reason, AmbiguousJoinPredReason::AllIncomingSame);
}

#[test]
fn ambiguous_join_pred_reason_prefers_missing_incoming() {
    let reason = PreviewBuilder::classify_ambiguous_join_pred_reason(
        false,
        true,
        false,
        true,
        1,
        DisallowedSingleConsumerConsumerKind::StoreValue,
    );
    assert_eq!(reason, AmbiguousJoinPredReason::MissingIncomingForSomePred);
}

#[test]
fn ambiguous_join_pred_reason_prefers_conflicting_incoming() {
    let reason = PreviewBuilder::classify_ambiguous_join_pred_reason(
        false,
        false,
        true,
        true,
        3,
        DisallowedSingleConsumerConsumerKind::OtherData,
    );
    assert_eq!(reason, AmbiguousJoinPredReason::ConflictingIncomingValues);
}

#[test]
fn join_merge_missing_reason_prefers_all_incoming_same() {
    let reason = PreviewBuilder::classify_join_merge_missing_reason(
        true,
        false,
        false,
        2,
        DisallowedSingleConsumerConsumerKind::OtherData,
    );
    assert_eq!(reason, JoinMergeMissingReason::AllIncomingSame);
}

#[test]
fn join_merge_missing_reason_prefers_missing_incoming() {
    let reason = PreviewBuilder::classify_join_merge_missing_reason(
        false,
        true,
        true,
        1,
        DisallowedSingleConsumerConsumerKind::OtherData,
    );
    assert_eq!(reason, JoinMergeMissingReason::MissingIncomingForSomePred);
}

#[test]
fn join_merge_missing_reason_prefers_conflicting_incoming() {
    let reason = PreviewBuilder::classify_join_merge_missing_reason(
        false,
        false,
        true,
        2,
        DisallowedSingleConsumerConsumerKind::StoreValue,
    );
    assert_eq!(reason, JoinMergeMissingReason::ConflictingIncomingValues);
}

#[test]
fn merge_binding_candidate_result_prefers_missing_incoming_semantics() {
    let kinds = BTreeSet::from([MergeBindingCandidateIncomingKind::VarOrConst]);
    let result = PreviewBuilder::classify_merge_binding_candidate_result(
        1,
        1,
        &kinds,
        DisallowedSingleConsumerConsumerKind::OtherData,
    );
    assert_eq!(
        result,
        MergeBindingCandidateResult::MissingIncomingSemanticsRequired
    );
}

#[test]
fn merge_binding_candidate_result_marks_phi_like_candidate_for_safe_conflicts() {
    let kinds = BTreeSet::from([
        MergeBindingCandidateIncomingKind::VarOrConst,
        MergeBindingCandidateIncomingKind::Arithmetic,
    ]);
    let result = PreviewBuilder::classify_merge_binding_candidate_result(
        0,
        1,
        &kinds,
        DisallowedSingleConsumerConsumerKind::OtherData,
    );
    assert_eq!(result, MergeBindingCandidateResult::PhiLikeBindingCandidate);
}

#[test]
fn merge_binding_candidate_result_accepts_predicate_consumers() {
    let kinds = BTreeSet::from([MergeBindingCandidateIncomingKind::VarOrConst]);
    let result = PreviewBuilder::classify_merge_binding_candidate_result(
        0,
        1,
        &kinds,
        DisallowedSingleConsumerConsumerKind::Predicate,
    );
    assert_eq!(result, MergeBindingCandidateResult::PhiLikeBindingCandidate);
}

#[test]
fn missing_incoming_pred_kind_prefers_entry_default() {
    let kind = PreviewBuilder::classify_missing_incoming_pred_kind(true, true, false, false, false);
    assert_eq!(kind, MissingIncomingPredKind::MissingBecauseEntryDefault);
}

#[test]
fn missing_incoming_pred_kind_prefers_prior_def_dominates() {
    let kind = PreviewBuilder::classify_missing_incoming_pred_kind(false, true, false, true, true);
    assert_eq!(
        kind,
        MissingIncomingPredKind::MissingBecausePriorDefDominates
    );
}

#[test]
fn missing_incoming_pred_kind_prefers_path_sensitive_prior_def() {
    let kind = PreviewBuilder::classify_missing_incoming_pred_kind(false, true, false, true, false);
    assert_eq!(kind, MissingIncomingPredKind::MissingBecausePathSensitive);
}

#[test]
fn dominating_prior_def_proof_result_prefers_stable_to_merge() {
    let result =
        PreviewBuilder::classify_dominating_prior_def_proof_result(true, false, false, false);
    assert_eq!(result, DominatingPriorDefProofResult::PriorDefStableToMerge);
}

#[test]
fn dominating_prior_def_proof_result_marks_redefinition_before_merge() {
    let result =
        PreviewBuilder::classify_dominating_prior_def_proof_result(true, true, false, false);
    assert_eq!(
        result,
        DominatingPriorDefProofResult::PriorDefRedefinedBeforeMerge
    );
}

#[test]
fn dominating_prior_def_proof_result_marks_non_dominating_merge() {
    let result =
        PreviewBuilder::classify_dominating_prior_def_proof_result(false, false, false, false);
    assert_eq!(
        result,
        DominatingPriorDefProofResult::PriorDefDoesNotDominateMerge
    );
}

#[test]
fn missing_no_prior_def_reason_marks_entry_default() {
    let (reason, default_candidate) = PreviewBuilder::classify_missing_no_prior_def_reason(
        true,
        false,
        &Varnode {
            space_id: UNIQUE_SPACE_ID,
            offset: 0x10,
            size: 4,
            is_constant: false,
            constant_val: 0,
        },
    );
    assert_eq!(reason, MissingNoPriorDefReason::EntryDefaultCandidate);
    assert_eq!(default_candidate, "entry-default");
}

#[test]
fn missing_no_prior_def_reason_marks_register_default() {
    let (reason, default_candidate) = PreviewBuilder::classify_missing_no_prior_def_reason(
        false,
        false,
        &Varnode {
            space_id: REGISTER_SPACE_ID,
            offset: 0x20,
            size: 8,
            is_constant: false,
            constant_val: 0,
        },
    );
    assert_eq!(reason, MissingNoPriorDefReason::RegisterDefault);
    assert_eq!(default_candidate, "register-default");
}

#[test]
fn missing_no_prior_def_reason_marks_temp_only() {
    let (reason, default_candidate) = PreviewBuilder::classify_missing_no_prior_def_reason(
        false,
        false,
        &Varnode {
            space_id: UNIQUE_SPACE_ID,
            offset: 0x44,
            size: 4,
            is_constant: false,
            constant_val: 0,
        },
    );
    assert_eq!(reason, MissingNoPriorDefReason::TempOnlyNoDef);
    assert_eq!(default_candidate, "temp-only");
}

#[test]
fn temp_only_representative_reason_marks_root_attributed() {
    let reason = PreviewBuilder::classify_temp_only_representative_reason(
        true,
        false,
        DisallowedSingleConsumerConsumerKind::OtherData,
        "SyntheticRootBlock",
    );
    assert_eq!(reason, TempOnlyRepresentativeReason::RootAttributedTemp);
}

#[test]
fn temp_only_representative_reason_marks_dead_pred() {
    let reason = PreviewBuilder::classify_temp_only_representative_reason(
        false,
        true,
        DisallowedSingleConsumerConsumerKind::StoreValue,
        "DeadPredNoDef",
    );
    assert_eq!(reason, TempOnlyRepresentativeReason::DeadTempRepresentative);
}

#[test]
fn temp_only_representative_reason_marks_temp_residue() {
    let reason = PreviewBuilder::classify_temp_only_representative_reason(
        false,
        false,
        DisallowedSingleConsumerConsumerKind::OtherData,
        "TempOnlyNoDef",
    );
    assert_eq!(
        reason,
        TempOnlyRepresentativeReason::TempRepresentativeResidue
    );
}

#[test]
fn missing_incoming_semantics_result_dead_only_missing() {
    let result = PreviewBuilder::classify_missing_incoming_semantics_result(
        true, false, false, false, false,
    );
    assert_eq!(result, MissingIncomingSemanticsResult::DeadOnlyMissing);
}

#[test]
fn missing_incoming_semantics_result_entry_default_required() {
    let result = PreviewBuilder::classify_missing_incoming_semantics_result(
        false, true, false, false, false,
    );
    assert_eq!(result, MissingIncomingSemanticsResult::EntryDefaultRequired);
}

#[test]
fn missing_incoming_semantics_result_unsafe_prior_def_reuse() {
    let result =
        PreviewBuilder::classify_missing_incoming_semantics_result(false, false, true, true, true);
    assert_eq!(result, MissingIncomingSemanticsResult::UnsafePriorDefReuse);
}

#[test]
fn missing_incoming_semantics_result_temp_only_leakage() {
    let result =
        PreviewBuilder::classify_missing_incoming_semantics_result(false, false, false, true, true);
    assert_eq!(result, MissingIncomingSemanticsResult::TempOnlyLeakage);
}

#[test]
fn missing_incoming_semantics_result_path_sensitive_missing() {
    let result = PreviewBuilder::classify_missing_incoming_semantics_result(
        false, false, false, false, true,
    );
    assert_eq!(result, MissingIncomingSemanticsResult::PathSensitiveMissing);
}

#[test]
fn missing_incoming_semantics_result_no_safe_semantics_fallback() {
    let result = PreviewBuilder::classify_missing_incoming_semantics_result(
        false, false, false, false, false,
    );
    assert_eq!(result, MissingIncomingSemanticsResult::NoSafeSemantics);
}

#[test]
fn path_slice_queries_check_only_intermediate_blocks_on_slice() {
    let target = register(0x0, 8);
    let mut b0 = block_at(
        0x1000,
        0,
        vec![op(
            0,
            PcodeOpcode::CBranch,
            None,
            vec![constant(0x1030), register(0x8, 1)],
        )],
    );
    b0.successors = vec![1, 3];
    let mut b1 = block_at(
        0x1010,
        1,
        vec![op(
            1,
            PcodeOpcode::Copy,
            Some(target.clone()),
            vec![constant(7)],
        )],
    );
    b1.successors = vec![2];
    let b2 = block_at(0x1020, 2, vec![op(3, PcodeOpcode::Return, None, vec![])]);
    let mut b3 = block_at(
        0x1030,
        3,
        vec![op(2, PcodeOpcode::Call, None, vec![constant(0x2000)])],
    );
    b3.successors = vec![4];
    let b4 = block_at(0x1040, 4, vec![op(4, PcodeOpcode::Return, None, vec![])]);
    let pcode = pcode_function(vec![b0, b1, b2, b3, b4]);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(builder.path_slice_has_output_redefinition(0, None, 2, &target));
    assert!(!builder.path_slice_has_output_redefinition(0, None, 4, &target));
    assert!(!builder.path_slice_crosses_call_or_store(0, None, 2));
    assert!(builder.path_slice_crosses_call_or_store(0, None, 4));
}

#[test]
fn merge_select_reuses_materialized_self_update_binding_instead_of_reapplying() {
    // Models:
    //   block_0: if (cond) goto block_2
    //   block_1: r0 = arg + 10; r0 = r0 - 1; goto block_2   (materialized in place as `v`)
    //   block_2: r0 = 0; goto block_3
    //   block_3: return r0
    // When block_1 already materialized `r0 = r0 - 1` into `v`, synthesizing
    // the merge select in block_3 must reference `v`, not `v - 1`.
    let r0 = register(0x0, 8);
    let r1 = register(0x8, 8);
    let cond = register(0x20, 1);

    let mut b0 = block_at(
        0x1000,
        0,
        vec![op(
            0,
            PcodeOpcode::CBranch,
            None,
            vec![constant(0x1020), cond],
        )],
    );
    b0.successors = vec![1, 2];

    let mut b1 = block_at(
        0x1010,
        1,
        vec![
            op(
                1,
                PcodeOpcode::IntAdd,
                Some(r0.clone()),
                vec![r1, constant(10)],
            ),
            op(
                2,
                PcodeOpcode::IntAdd,
                Some(r0.clone()),
                vec![r0.clone(), Varnode::constant(-1, 8)],
            ),
            op(3, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
        ],
    );
    b1.successors = vec![3];

    let mut b2 = block_at(
        0x1020,
        2,
        vec![op(
            4,
            PcodeOpcode::Copy,
            Some(r0.clone()),
            vec![constant(0)],
        )],
    );
    b2.successors = vec![3];

    let b3 = block_at(
        0x1030,
        3,
        vec![
            op(
                5,
                PcodeOpcode::IntAdd,
                Some(register(0x10, 8)),
                vec![r0.clone(), constant(5)],
            ),
            op(6, PcodeOpcode::Return, None, vec![register(0x10, 8)]),
        ],
    );

    let pcode = pcode_function(vec![b0, b1, b2, b3]);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let _b1_stmts = builder.lower_block_stmts(&pcode.blocks[1]).expect("b1");
    let b3_stmts = builder
        .synthesize_explicit_merge_bindings_for_block(&pcode.blocks[3])
        .expect("b3");
    let rendered = format!("{b3_stmts:?}");
    assert!(
        !rendered.contains("Const(-1"),
        "merge select must not reapply already-materialized self-update `-1`: {rendered}"
    );
}
