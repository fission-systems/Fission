//! Unit tests for the cross-block merge analysis.

use super::super::test_support::*;
use super::*;
use std::collections::BTreeSet;

/// `best_prior_definition_for_missing_pred` as it was before the
/// per-varnode redefinition index and the kept distances: every op of every
/// block and a forward walk from every candidate, per call.
fn reference_best_prior_definition(
    builder: &PreviewBuilder,
    pred_idx: usize,
    output: &Varnode,
) -> Option<(usize, u64, usize, u32, bool, usize, String)> {
    let mut best: Option<(usize, u64, usize, u32, bool, usize, String)> = None;
    for (candidate_idx, candidate_block) in builder.pcode.blocks.iter().enumerate() {
        if candidate_idx == pred_idx {
            continue;
        }
        let Some((candidate_op_idx, candidate_op)) =
            PreviewBuilder::first_output_redefinition_in_block_from(candidate_block, 0, output)
        else {
            continue;
        };
        let Some(distance) = builder.shortest_forward_distance(candidate_idx, pred_idx) else {
            continue;
        };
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

/// The shortest forward distance to `target` from each block, by a walk from
/// that block along the successor lists.
fn distances_by_forward_walks(
    successors: &[Vec<usize>],
    block_count: usize,
    target: usize,
) -> Vec<u32> {
    (0..block_count)
        .map(|start| {
            if start == target {
                return 0;
            }
            let mut seen = vec![false; block_count];
            seen[start] = true;
            let mut queue = std::collections::VecDeque::from([(start, 0u32)]);
            while let Some((block, distance)) = queue.pop_front() {
                for &next in successors.get(block).into_iter().flatten() {
                    if next == target {
                        return distance + 1;
                    }
                    if next < block_count && !seen[next] {
                        seen[next] = true;
                        queue.push_back((next, distance + 1));
                    }
                }
            }
            paths::UNREACHED
        })
        .collect()
}

/// One search per target, whatever the lists look like: fewer lists than
/// blocks, edges to a block twice, to the block itself, and to a block that
/// does not exist.
#[test]
fn distances_to_a_block_are_the_shortest_forward_walks() {
    let mut rng = Rng(0x243f_6a88_85a3_08d3);
    let (mut unreached, mut far, mut dropped_edges, mut short_lists) = (0, 0, 0, 0);
    for case in 0..300 {
        let block_count = 1 + case % 40;
        let lists = block_count - rng.below(block_count.min(3));
        short_lists += usize::from(lists < block_count);
        let successors: Vec<Vec<usize>> = (0..lists)
            .map(|_| {
                (0..rng.below(4))
                    .map(|_| {
                        // One edge in ten leaves the function.
                        if rng.below(10) == 0 {
                            dropped_edges += 1;
                            block_count + rng.below(3)
                        } else {
                            rng.below(block_count)
                        }
                    })
                    .collect()
            })
            .collect();
        let kept = ForwardDistances::default();
        for round in 0..2 {
            for target in 0..block_count {
                let found = kept.to(&successors, block_count, target);
                let walked = distances_by_forward_walks(&successors, block_count, target);
                assert_eq!(&*found, walked.as_slice(), "case {case} target {target}");
                if round == 0 {
                    unreached += walked
                        .iter()
                        .filter(|distance| **distance == paths::UNREACHED)
                        .count();
                    far += walked
                        .iter()
                        .filter(|distance| (3..paths::UNREACHED).contains(*distance))
                        .count();
                }
            }
        }
        // The second round is read back.
        assert_eq!(kept.searches.get(), block_count, "case {case}");
        assert_eq!(kept.held(), (block_count, block_count), "case {case}");
    }
    assert!(
        unreached > 50_000 && far > 10_000 && dropped_edges > 400 && short_lists > 90,
        "the generated lists must hold every case: {unreached} unreached, {far} three or more \
         edges away, {dropped_edges} edges out of the function, {short_lists} short lists"
    );
}

/// A function too wide to keep every target keeps the latest ones: a ring of
/// 4096 blocks has room for 256 targets.
#[test]
fn distances_of_a_wide_function_are_kept_for_its_latest_targets() {
    let block_count = 4096;
    let room = paths::KEPT_DISTANCES / block_count;
    assert_eq!(room, 256);
    let successors: Vec<Vec<usize>> = (0..block_count)
        .map(|block| vec![(block + 1) % block_count])
        .collect();
    let kept = ForwardDistances::default();
    let ask = |target: usize| {
        let before = kept.searches.get();
        let found = kept.to(&successors, block_count, target);
        for start in [0, 1, target, (target + 1) % block_count, block_count - 1] {
            assert_eq!(
                found[start] as usize,
                (target + block_count - start) % block_count,
                "from {start} to {target} around the ring"
            );
        }
        kept.searches.get() - before
    };
    for target in 0..300 {
        assert_eq!(ask(target), 1);
        assert_eq!(kept.held().0, (target + 1).min(room));
        assert_eq!(kept.held().0, kept.held().1);
    }
    // Targets 44 to 299 are held; 43 was the last one dropped.
    assert_eq!(ask(299), 0);
    assert_eq!(ask(44), 0);
    assert_eq!(ask(43), 1);
    // Taking 43 back dropped the oldest, 44.
    assert_eq!(ask(45), 0);
    assert_eq!(ask(44), 1);
    assert_eq!(kept.held(), (room, room));
}

/// Every pair of blocks of `builder`, against a forward walk over its
/// current successor lists. Returns how many distances are a number.
fn check_every_distance(builder: &PreviewBuilder, label: &str) -> usize {
    let block_count = builder.pcode.blocks.len().max(builder.successors.len());
    let mut reached = 0;
    for target in 0..block_count {
        let found = builder.forward_distances_to(target);
        for start in 0..block_count {
            let walked = builder.shortest_forward_distance(start, target);
            assert_eq!(
                Some(found[start]).filter(|distance| *distance != paths::UNREACHED),
                walked.map(|distance| distance as u32),
                "{label}: from {start} to {target}"
            );
            reached += usize::from(walked.is_some());
        }
    }
    reached
}

/// The builder answers from its current successor lists: a fork reads what
/// its origin found, and a builder whose lists were edited searches again
/// while its fork keeps what holds for the lists it still has.
#[test]
fn the_builder_keeps_distances_for_one_version_of_its_successor_lists() {
    use fission_midend_structuring::StructuringHost;
    let options = test_options();
    let mut rng = Rng(0x1319_8a2e_0370_7344);
    let (mut reached, mut moved_by_an_edit) = (0, 0);
    for case in 0..120 {
        let block_count = 2 + case % 50;
        let pcode = generated_function(&mut rng, block_count);
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        reached += check_every_distance(&builder, "as built");
        let searches = builder.forward_distances.searches.get();
        assert_eq!(searches, block_count);

        // A fork shares what was found, and adds nothing by asking again.
        let fork = builder.clone();
        assert!(std::rc::Rc::ptr_eq(
            &builder.forward_distances,
            &fork.forward_distances
        ));
        check_every_distance(&fork, "a fork");
        assert_eq!(fork.forward_distances.searches.get(), searches);

        // An edge taken out of the builder moves its distances and leaves
        // the fork's.
        let before: Vec<_> = (0..block_count)
            .map(|target| builder.forward_distances_to(target))
            .collect();
        let from = (0..block_count)
            .map(|offset| (case + offset) % block_count)
            .find(|from| !builder.successors[*from].is_empty());
        let Some(from) = from else {
            continue;
        };
        let at = rng.below(builder.successors[from].len());
        StructuringHost::successors_mut(&mut builder)[from].remove(at);
        assert!(!std::rc::Rc::ptr_eq(
            &builder.forward_distances,
            &fork.forward_distances
        ));
        check_every_distance(&builder, "after an edit");
        check_every_distance(&fork, "a fork made before the edit");
        moved_by_an_edit += (0..block_count)
            .filter(|target| before[*target] != builder.forward_distances_to(*target))
            .count();
    }
    assert!(
        reached > 10_000 && moved_by_an_edit > 250,
        "the generated functions must hold every case: {reached} distances, \
         {moved_by_an_edit} targets whose distances an edit moved"
    );
}

/// Node splitting gives a copy of a block a successor list past the last
/// p-code block. Distances are counted through the copy and to it, and an
/// edge to a block with no list at all leads nowhere.
#[test]
fn distances_are_counted_through_a_copy_made_by_node_splitting() {
    use fission_midend_structuring::StructuringHost;
    let options = test_options();
    let mut rng = Rng(0x082e_fa98_ec4e_6c89);
    let mut through_the_copy = 0;
    for case in 0..60 {
        let block_count = 3 + case % 20;
        let pcode = generated_function(&mut rng, block_count);
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        check_every_distance(&builder, "as built");

        // Block `block_count` is a copy that the first block now enters and
        // that goes where a block of the function went, and to nowhere.
        let copied = rng.below(block_count);
        let mut of_the_copy = builder.successors[copied].clone();
        of_the_copy.push(block_count + 7);
        let lists = StructuringHost::successors_mut(&mut builder);
        lists.push(of_the_copy);
        lists[0].push(block_count);
        assert_eq!(builder.successors.len(), block_count + 1);

        check_every_distance(&builder, "with a copy");
        through_the_copy += builder
            .forward_distances_to(block_count)
            .iter()
            .filter(|distance| **distance != paths::UNREACHED)
            .count();
        assert!(builder.forward_distances_to(block_count + 1).is_empty());
        assert!(builder.forward_distances_to(block_count + 7).is_empty());
    }
    assert!(
        through_the_copy > 200,
        "only {through_the_copy} blocks reach a copy"
    );
}

/// The prior definition found for a predecessor follows the successor lists
/// the builder has now, on functions that branch, join and loop.
#[test]
fn best_prior_definitions_follow_the_current_successor_lists() {
    use fission_midend_structuring::StructuringHost;
    let options = test_options();
    let queries = storage_pool();
    let mut rng = Rng(0xa409_3822_299f_31d0);
    let (mut found, mut several_edges_away, mut moved_by_an_edit) = (0, 0, 0);
    for case in 0..150 {
        let block_count = 2 + case % 40;
        let pcode = generated_function(&mut rng, block_count);
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        let ask_all = |builder: &PreviewBuilder, label: &str| {
            let mut answers = Vec::new();
            for pred_idx in 0..block_count {
                for output in &queries {
                    let got = builder.best_prior_definition_for_missing_pred(pred_idx, output);
                    assert_eq!(
                        got,
                        reference_best_prior_definition(builder, pred_idx, output),
                        "case {case} {label}: pred {pred_idx} output {output:?}"
                    );
                    answers.push(got);
                }
            }
            answers
        };
        let as_built = ask_all(&builder, "as built");
        found += as_built.iter().flatten().count();
        several_edges_away += as_built.iter().flatten().filter(|best| best.5 > 1).count();
        let fork = builder.clone();
        assert_eq!(ask_all(&fork, "a fork"), as_built);

        for _ in 0..2 {
            let from = rng.below(block_count);
            if !builder.successors[from].is_empty() {
                let at = rng.below(builder.successors[from].len());
                StructuringHost::successors_mut(&mut builder)[from].remove(at);
            }
        }
        let edited = ask_all(&builder, "after an edit");
        moved_by_an_edit += edited
            .iter()
            .zip(&as_built)
            .filter(|(now, then)| now != then)
            .count();
        assert_eq!(ask_all(&fork, "a fork made before the edit"), as_built);
    }
    assert!(
        found > 8_000 && several_edges_away > 4_500 && moved_by_an_edit > 1_000,
        "the generated functions must hold every case: {found} prior definitions, \
         {several_edges_away} more than one edge away, {moved_by_an_edit} moved by an edit"
    );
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

/// Two arms that write `r0` and a join that reads it with `reads`, after an
/// entry block that reads the low half of it, which cuts it in two for SSA.
fn join_of_two_writes(arms: [PcodeOp; 2], reads: Vec<Varnode>) -> PcodeFunction {
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntZExt,
                Some(register(0x18, 8)),
                vec![register(0x0, 4)],
            ),
            op(
                1,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1020), register(0x20, 1)],
            ),
        ],
    );
    entry.successors = vec![1, 2];
    let [first, second] = arms;
    let mut taken = block_at(
        0x1010,
        1,
        vec![
            first,
            op(3, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
        ],
    );
    taken.successors = vec![3];
    let mut other = block_at(0x1020, 2, vec![second]);
    other.successors = vec![3];
    let mut ops = Vec::new();
    for (index, read) in (5..).zip(reads) {
        let output = register(0x100 + 8 * u64::from(index), 8);
        ops.push(op(index, PcodeOpcode::IntZExt, Some(output), vec![read]));
    }
    ops.push(op(9, PcodeOpcode::Return, None, vec![register(0x128, 8)]));
    let join = block_at(0x1030, 3, ops);
    pcode_function(vec![entry, taken, other, join])
}

/// The width of the variable that each phi of `r0` at the join gets, low half
/// first.
fn merged_widths(pcode: &PcodeFunction) -> Vec<Option<u32>> {
    let options = test_options();
    let builder = PreviewBuilder::new(pcode, &options, None);
    let mut phis = builder.scalar_ssa.phis.get(&3).cloned().unwrap_or_default();
    phis.retain(|phi| phi.storage.offset < 8);
    phis.sort_by_key(|phi| phi.storage.offset);
    phis.iter()
        .map(|phi| {
            builder
                .varnode_merged_for_reads_in_block(3, phi)
                .filter(|merged| {
                    let mut arms = phi.operands.iter();
                    arms.all(|arm| builder.definition_ends_low_with(arm.value, merged))
                })
                .map(|merged| merged.size)
        })
        .collect()
}

fn write(seq: u32, output: Varnode, value: i64) -> PcodeOp {
    let value = Varnode::constant(value, output.size);
    op(seq, PcodeOpcode::Copy, Some(output), vec![value])
}

#[test]
fn a_merge_holds_all_that_the_join_reads_of_a_register() {
    let whole = register(0x0, 8);
    let low = register(0x0, 4);
    let whole_writes = || [write(2, whole.clone(), -9), write(4, whole.clone(), 7)];

    let wide = join_of_two_writes(whole_writes(), vec![whole.clone()]);
    assert_eq!(merged_widths(&wide), [Some(8), Some(8)]);
    let both = join_of_two_writes(whole_writes(), vec![low.clone(), whole.clone()]);
    assert_eq!(merged_widths(&both), [Some(8), Some(8)]);
    // The high half reaches the join and nothing in it reads that.
    let narrow = join_of_two_writes(whole_writes(), vec![low.clone()]);
    assert_eq!(merged_widths(&narrow), [Some(4), None]);
    // One arm leaves the high half as it was, so no select of the two writes
    // is the register, and neither is the low half zero-extended.
    let partial = [write(2, whole.clone(), -9), write(4, low, 7)];
    let mixed = join_of_two_writes(partial, vec![whole]);
    assert_eq!(merged_widths(&mixed), [None, None]);
}

/// `if (c) r0 = r1 + 1; else r0 = <second>;`, the two arms being blocks 1 and 2.
fn diamond_writing_r0(second: Varnode) -> PcodeFunction {
    let r0 = register(0x0, 8);
    let mut b0 = block_at(
        0x1000,
        0,
        vec![op(
            0,
            PcodeOpcode::CBranch,
            None,
            vec![constant(0x1020), register(0x20, 1)],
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
                vec![register(0x8, 8), constant(1)],
            ),
            op(2, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
        ],
    );
    b1.successors = vec![3];
    let mut b2 = block_at(
        0x1020,
        2,
        vec![op(3, PcodeOpcode::Copy, Some(r0.clone()), vec![second])],
    );
    b2.successors = vec![3];
    let b3 = block_at(0x1030, 3, vec![op(4, PcodeOpcode::Return, None, vec![r0])]);
    pcode_function(vec![b0, b1, b2, b3])
}

/// Arms share a variable once their last writes of the merged register are
/// known to go to one, and share none once one of them is lowered without.
#[test]
fn arms_share_the_variable_both_of_them_assign() {
    let r0 = register(0x0, 8);
    let arms = [1, 2];
    let options = test_options();
    let pcode = diamond_writing_r0(register(0x10, 8));
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let write = |arm: usize| MaterializedVarnodeKey::new(&r0, &pcode.blocks[arm].ops[0]);
    assert_eq!(
        builder.arms_share_a_variable(&r0, arms),
        None,
        "an arm that is not lowered yet takes the name of the merge"
    );
    builder
        .materialized_vns
        .insert(write(1), "first".to_string());
    assert_eq!(builder.arms_share_a_variable(&r0, arms), None);
    builder
        .materialized_vns
        .insert(write(2), "first".to_string());
    assert_eq!(builder.arms_share_a_variable(&r0, arms), Some(true));
    builder
        .materialized_vns
        .insert(write(2), "second".to_string());
    assert_eq!(builder.arms_share_a_variable(&r0, arms), Some(false));
    builder.materialized_vns.remove(&write(2));
    builder
        .lowered_block_stmts_cache
        .insert(2, std::rc::Rc::new(Vec::new()));
    assert_eq!(builder.arms_share_a_variable(&r0, arms), Some(false));
}

/// A read of the merge makes a zero of one arm the initial value of the
/// variable the other arm assigns.
#[test]
fn an_arm_that_leaves_a_zero_needs_no_variable_of_its_own() {
    let r0 = register(0x0, 8);
    let options = test_options();
    let pcode = diamond_writing_r0(constant(0));
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&r0, &pcode.blocks[1].ops[0]),
        "first".to_string(),
    );
    builder
        .lowered_block_stmts_cache
        .insert(2, std::rc::Rc::new(Vec::new()));
    assert_eq!(builder.arms_share_a_variable(&r0, [1, 2]), None);
}

/// What a merge leaves in a register is observed where it reaches the caller,
/// not where another register only takes a copy nothing reads.
#[test]
fn a_merged_value_that_is_only_copied_on_is_not_observed() {
    let r0 = register(0x0, 8);
    let options = test_options();
    let mut pcode = diamond_writing_r0(register(0x10, 8));
    let flag = register(0x62, 1);
    let copy = op(
        5,
        PcodeOpcode::Copy,
        Some(register(0x68, 1)),
        vec![flag.clone()],
    );
    pcode.blocks[3].ops.insert(0, copy);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(builder.is_observed_from_block_head(3, &r0));
    assert!(!builder.is_observed_from_block_head(3, &flag));
}

#[test]
fn non_loop_register_copy_to_predicate_merge_keeps_hw_name() {
    // Entry (b0) writes r8 (0x80) = 0 and jumps conditionally to b1 or b2.
    // b1 writes r8 = rbx (0x18) unconditionally and jumps to b2.
    // b2 tests r14b and branches to b3 (which reads r8) or b4.
    let r8 = register(0x80, 8);
    let rbx = register(0x18, 8);
    let r14b = register(0xb0, 1);
    let ret_val = register(0x00, 8);

    let mut b0 = block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(r8.clone()), vec![constant(0)]),
            op(
                1,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1020), r14b.clone()],
            ),
        ],
    );
    b0.successors = vec![1, 2];

    let mut b1 = block_at(
        0x1010,
        1,
        vec![
            op(2, PcodeOpcode::Copy, Some(r8.clone()), vec![rbx.clone()]),
            op(3, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
        ],
    );
    b1.successors = vec![2];

    let mut b2 = block_at(
        0x1020,
        2,
        vec![
            op(
                4,
                PcodeOpcode::IntEqual,
                Some(register(0x206, 1)),
                vec![r8.clone(), constant(10)],
            ),
            op(
                5,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1030), register(0x206, 1)],
            ),
        ],
    );
    b2.successors = vec![3, 4];

    let b3 = block_at(
        0x1030,
        3,
        vec![op(6, PcodeOpcode::Return, None, vec![ret_val])],
    );

    let b4 = block_at(
        0x1040,
        4,
        vec![op(7, PcodeOpcode::Return, None, vec![r8.clone()])],
    );

    let pcode = pcode_function(vec![b0, b1, b2, b3, b4]);
    let mut options = test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.pointer_size = 8;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.run_incremental_heritage().expect("heritage");
    let b1 = &pcode.blocks[1];
    let b1_op = &b1.ops[0];
    let plan = ReplacementValuePlan::incomplete(
        ReplacementReadClass::Merge,
        MaterializationRejectionReason::MissingMergeBinding,
    );
    let rhs = PreHirExpr::Var("rbx".to_string());
    let resolved =
        builder.live_register_lhs_name_for_safe_missing_merge(b1, 0, b1_op, &r8, &rhs, plan);
    assert_eq!(
        resolved,
        Some(("r8".to_string(), 8)),
        "expected unconditional non-loop register copy to keep r8, proof={:?}",
        builder.describe_missing_merge_binding_proof(b1, 0, &r8, &rhs)
    );
}
