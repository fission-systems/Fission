use super::super::test_support::*;
use super::*;
use crate::midend::pass::NirFunc;
use fission_midend_structuring::StructuringHost;

fn reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// Storage the generated functions read and write: a return register and its
/// low half, a register with two narrower views, a register wide enough to
/// lie in two index buckets with its halves, and temporaries.
fn storage_pool() -> Vec<Varnode> {
    vec![
        reg(0x0, 8),
        reg(0x0, 4),
        reg(0x8, 8),
        reg(0x8, 4),
        reg(0x8, 1),
        reg(0x10, 8),
        reg(0x1200, 16),
        reg(0x1200, 8),
        reg(0x1208, 8),
        varnode(0x100),
        varnode(0x108),
    ]
}

/// Blocks of up to four random ops over the pool, each ended one of five ways
/// so that the successor lists branch, join, loop and stop: falling through,
/// returning, branching, branching conditionally, or branching through a
/// table of up to three targets.
fn generated_function(rng: &mut Rng, block_count: usize) -> crate::pcode::PcodeFunction {
    let pool = storage_pool();
    let start_of = |index: usize| 0x1000 + 0x10 * index as u64;
    let mut seq = 0u32;
    let mut blocks = Vec::new();
    for index in 0..block_count {
        let mut ops = Vec::new();
        for _ in 0..rng.below(5) {
            let target = pool[rng.below(pool.len())].clone();
            let source = pool[rng.below(pool.len())].clone();
            let next = match rng.below(7) {
                0 | 1 => op(seq, PcodeOpcode::Copy, Some(target), vec![constant(1)]),
                2 => op(seq, PcodeOpcode::Copy, Some(target), vec![source]),
                3 => op(
                    seq,
                    PcodeOpcode::IntAdd,
                    Some(target.clone()),
                    vec![target, constant(1)],
                ),
                4 => op(seq, PcodeOpcode::IntZExt, Some(target), vec![source]),
                5 => op(seq, PcodeOpcode::Call, None, vec![constant(0x9000)]),
                _ => op(
                    seq,
                    PcodeOpcode::IntAdd,
                    Some(varnode(0x200)),
                    vec![source, constant(2)],
                ),
            };
            ops.push(next);
            seq += 1;
        }
        let read = pool[rng.below(pool.len())].clone();
        let elsewhere = constant(start_of(rng.below(block_count)) as i64);
        let mut table = Vec::new();
        match rng.below(8) {
            0 | 1 => {}
            2 => ops.push(op(seq, PcodeOpcode::Return, None, vec![read])),
            3 | 4 => ops.push(op(seq, PcodeOpcode::Branch, None, vec![elsewhere])),
            5 | 6 => ops.push(op(seq, PcodeOpcode::CBranch, None, vec![elsewhere, read])),
            _ => {
                ops.push(op(seq, PcodeOpcode::BranchInd, None, vec![read]));
                table = (0..1 + rng.below(3))
                    .map(|_| rng.below(block_count) as u32)
                    .collect();
            }
        }
        seq += 1;
        let mut block = block_at(start_of(index), index as u32, ops);
        block.successors = table;
        blocks.push(block);
    }
    pcode_function(blocks)
}

/// What the generated functions put to the index, so that a generator that
/// stops producing a shape fails the test instead of passing it on less.
#[derive(Debug, Default)]
struct Coverage {
    /// Definitions of a return register.
    left_to_the_walk: usize,
    /// Definitions whose block overwrites them, or has no successor.
    decided_without_a_walk: usize,
    reads_found: usize,
    nothing_live: usize,
    /// Reads found in a block that is not a successor of the definition's.
    crossed_a_block: usize,
    /// Definitions with two or more live successors, where the order the
    /// walk takes blocks in decides which read is first.
    several_live_successors: usize,
    /// Definitions in a function of more than 64 blocks.
    in_a_wide_function: usize,
    branching_blocks: usize,
    /// Edges to the same or an earlier block.
    retreating_edges: usize,
}

/// Every definition of `pcode` asked both ways, against the walk.
fn check_every_definition(builder: &PreviewBuilder, coverage: &mut Coverage) {
    for (block_idx, successors) in builder.successors.iter().enumerate() {
        coverage.branching_blocks += usize::from(successors.len() > 1);
        coverage.retreating_edges += successors.iter().filter(|&&to| to <= block_idx).count();
    }
    let wide = builder.pcode.blocks.len() > 64;
    for (block_idx, block) in builder.pcode.blocks.iter().enumerate() {
        for (op_idx, op) in block.ops.iter().enumerate() {
            let Some(output) = op.output.as_ref() else {
                continue;
            };
            let walked = builder.first_reaching_output_use_by_walk(block_idx, op_idx, output);
            assert_eq!(
                builder.first_reaching_output_use_after_block_exit(block_idx, op_idx, output),
                walked,
                "first read after block {block_idx} op {op_idx}"
            );
            assert_eq!(
                builder.output_use_reaches_after_block_exit(block_idx, op_idx, output),
                walked.is_some(),
                "whether a read follows block {block_idx} op {op_idx}"
            );
            match builder.reaching_use_facts(block_idx, op_idx, output) {
                None => coverage.left_to_the_walk += 1,
                Some(None) => coverage.decided_without_a_walk += 1,
                Some(Some((reach, successors))) => {
                    coverage.in_a_wide_function += usize::from(wide);
                    let live = successors
                        .iter()
                        .filter(|&&block| reach.live.contains(block))
                        .count();
                    coverage.several_live_successors += usize::from(live > 1);
                    match walked {
                        Some((read_block, ..)) => {
                            coverage.reads_found += 1;
                            if !successors.contains(&read_block) {
                                coverage.crossed_a_block += 1;
                            }
                        }
                        None => coverage.nothing_live += 1,
                    }
                }
            }
        }
    }
}

#[test]
fn the_index_answers_as_the_walk_does_on_generated_functions() {
    let options = test_options();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut coverage = Coverage::default();
    let mut after_an_edit = Coverage::default();
    for case in 0..400 {
        let block_count = 2 + case % 90;
        let pcode = generated_function(&mut rng, block_count);
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        check_every_definition(&builder, &mut coverage);

        // The same questions after edges are taken out through the host, as
        // a virtual goto takes them out.
        for _ in 0..3 {
            let from = rng.below(block_count);
            if !builder.successors[from].is_empty() {
                let at = rng.below(builder.successors[from].len());
                StructuringHost::successors_mut(&mut builder)[from].remove(at);
            }
            check_every_definition(&builder, &mut after_an_edit);
        }
    }
    // About half of what the generator gives as built.
    for (name, seen) in [("as built", &coverage), ("after an edit", &after_an_edit)] {
        assert!(
            seen.left_to_the_walk > 3000
                && seen.decided_without_a_walk > 3000
                && seen.reads_found > 4000
                && seen.nothing_live > 4000
                && seen.crossed_a_block > 2000
                && seen.several_live_successors > 700
                && seen.in_a_wide_function > 4000
                && seen.branching_blocks > 2500
                && seen.retreating_edges > 3000,
            "{name}: the generated functions no longer cover {seen:?}"
        );
    }
}

/// `count` blocks in a row, each writing a temporary of its own that nothing
/// reads.
fn chain_of_unread_temporaries(count: usize) -> crate::pcode::PcodeFunction {
    let mut blocks = Vec::new();
    for index in 0..count {
        let mut block = block_at(
            0x1000 + 0x10 * index as u64,
            index as u32,
            vec![op(
                index as u32,
                PcodeOpcode::Copy,
                Some(varnode(0x1000 + 0x10 * index as u64)),
                vec![constant(1)],
            )],
        );
        if index + 1 < count {
            block.successors = vec![index as u32 + 1];
        }
        blocks.push(block);
    }
    pcode_function(blocks)
}

#[test]
fn a_value_nothing_reads_is_decided_without_entering_a_block() {
    let count = 300;
    let pcode = chain_of_unread_temporaries(count);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let before = builder.reaching_use_index.steps.get();
    for block_idx in 0..count {
        let output = pcode.blocks[block_idx].ops[0].output.as_ref().unwrap();
        assert_eq!(
            builder.first_reaching_output_use_after_block_exit(block_idx, 0, output),
            None
        );
        assert!(!builder.output_use_reaches_after_block_exit(block_idx, 0, output));
    }
    // The walk over every block enters each later block of the chain for
    // each of the 300 definitions.
    assert_eq!(
        builder.reaching_use_index.steps.get() - before,
        0,
        "no block is live for a key nothing reads"
    );
}

/// Block 0 writes `value` and branches through a table to `dead` blocks that
/// return without touching it, and to a block that does the same again: to
/// `dead` more that return, and to the reader.
fn fans_of_dead_ends_before_a_reader(dead: usize, value: &Varnode) -> crate::pcode::PcodeFunction {
    let start_of = |index: usize| 0x1000 + 0x10 * index as u64;
    let (pass, reader) = (dead + 1, 2 * dead + 2);
    let through_a_table = |seq: u32| op(seq, PcodeOpcode::BranchInd, None, vec![varnode(0x300)]);
    let mut blocks = Vec::new();
    for index in 0..=reader {
        let seq = 2 * index as u32;
        let ops = if index == 0 {
            vec![
                op(
                    seq,
                    PcodeOpcode::Copy,
                    Some(value.clone()),
                    vec![constant(1)],
                ),
                through_a_table(seq + 1),
            ]
        } else if index == pass {
            vec![through_a_table(seq)]
        } else if index == reader {
            vec![op(
                seq,
                PcodeOpcode::Copy,
                Some(varnode(0x100)),
                vec![value.clone()],
            )]
        } else {
            vec![op(seq, PcodeOpcode::Return, None, Vec::new())]
        };
        blocks.push(block_at(start_of(index), index as u32, ops));
    }
    blocks[0].successors = (1..=pass as u32).collect();
    blocks[pass].successors = (pass as u32 + 1..=reader as u32).collect();
    pcode_function(blocks)
}

#[test]
fn the_first_read_is_found_by_entering_live_blocks_only() {
    let dead = 150;
    let (pass, reader) = (dead + 1, 2 * dead + 2);
    let value = reg(0x8, 8);
    let pcode = fans_of_dead_ends_before_a_reader(dead, &value);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    assert_eq!(builder.successors[0].len(), dead + 1);
    assert_eq!(builder.successors[pass].len(), dead + 1);
    let before = builder.reaching_use_index.steps.get();

    let found = builder.first_reaching_output_use_after_block_exit(0, 0, &value);
    let steps = builder.reaching_use_index.steps.get() - before;
    // Two blocks are live. Finding them leaves the reader and the block
    // before it; the walk enters the same two. The walk over every block
    // enters the 300 that return as well.
    assert_eq!(steps, 4, "blocks entered of {}", pcode.blocks.len());
    assert_eq!(
        found,
        Some((reader, 0x1000 + 0x10 * reader as u64, 0, 2 * reader as u32))
    );
    assert!(builder.output_use_reaches_after_block_exit(0, 0, &value));
}

/// Block 0 writes `value`, block 1 passes it on, block 2 reads it.
fn write_pass_read(value: &Varnode) -> crate::pcode::PcodeFunction {
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![op(
                0,
                PcodeOpcode::Copy,
                Some(value.clone()),
                vec![constant(1)],
            )],
        ),
        block_at(0x1010, 1, Vec::new()),
        block_at(
            0x1020,
            2,
            vec![op(
                1,
                PcodeOpcode::Copy,
                Some(varnode(0x100)),
                vec![value.clone()],
            )],
        ),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![2];
    pcode_function(blocks)
}

const READ_IN_BLOCK_2: Option<(usize, u64, usize, u32)> = Some((2, 0x1020, 0, 1));

#[test]
fn an_edge_removed_through_the_host_is_gone_from_the_answer() {
    let value = reg(0x8, 8);
    let pcode = write_pass_read(&value);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    assert_eq!(
        builder.first_reaching_output_use_after_block_exit(0, 0, &value),
        READ_IN_BLOCK_2
    );

    StructuringHost::successors_mut(&mut builder)[1].clear();

    assert_eq!(
        builder.first_reaching_output_use_after_block_exit(0, 0, &value),
        None
    );
    assert!(!builder.output_use_reaches_after_block_exit(0, 0, &value));
}

#[test]
fn an_edge_removed_through_the_pass_view_is_gone_from_the_answer() {
    let value = reg(0x8, 8);
    let pcode = write_pass_read(&value);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(builder.output_use_reaches_after_block_exit(0, 0, &value));

    NirFunc::new(&mut builder).successors_mut()[1].clear();

    assert!(!builder.output_use_reaches_after_block_exit(0, 0, &value));
    assert_eq!(
        builder.first_reaching_output_use_after_block_exit(0, 0, &value),
        None
    );
}

#[test]
fn replaced_successor_lists_are_answered_once_the_cfg_facts_are_refreshed() {
    let value = reg(0x8, 8);
    let pcode = write_pass_read(&value);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    assert_eq!(
        builder.first_reaching_output_use_after_block_exit(0, 0, &value),
        READ_IN_BLOCK_2
    );

    // What node splitting does: new lists, then a refresh.
    builder.successors = vec![vec![1], Vec::new(), Vec::new()];
    builder.predecessors = vec![Vec::new(), vec![0], Vec::new()];
    builder.refresh_cfg_fact_cache();

    assert_eq!(
        builder.first_reaching_output_use_after_block_exit(0, 0, &value),
        None
    );
    assert!(!builder.output_use_reaches_after_block_exit(0, 0, &value));
}

#[test]
fn a_virtual_goto_edge_is_gone_from_the_answer() {
    let value = reg(0x8, 8);
    let pcode = write_pass_read(&value);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(builder.output_use_reaches_after_block_exit(0, 0, &value));

    assert!(builder.apply_virtual_goto_edge(1, 2));

    assert!(!builder.output_use_reaches_after_block_exit(0, 0, &value));
}

#[test]
fn a_fork_that_edits_its_successors_leaves_the_parent_its_index() {
    let value = reg(0x8, 8);
    let pcode = write_pass_read(&value);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    assert_eq!(
        builder.first_reaching_output_use_after_block_exit(0, 0, &value),
        READ_IN_BLOCK_2
    );

    let mut fork = builder.clone();
    assert!(
        Rc::ptr_eq(&fork.reaching_use_index, &builder.reaching_use_index),
        "a fork starts on its parent's index"
    );
    StructuringHost::successors_mut(&mut fork)[1].clear();

    assert_eq!(
        fork.first_reaching_output_use_after_block_exit(0, 0, &value),
        None
    );
    assert!(!Rc::ptr_eq(
        &fork.reaching_use_index,
        &builder.reaching_use_index
    ));
    let before = builder.reaching_use_index.steps.get();
    assert_eq!(
        builder.first_reaching_output_use_after_block_exit(0, 0, &value),
        READ_IN_BLOCK_2
    );
    // Entering the pass-through block and the reader, with nothing rebuilt.
    assert_eq!(builder.reaching_use_index.steps.get() - before, 2);
}

#[test]
fn a_copy_made_by_node_splitting_leaves_every_question_to_the_walk() {
    let value = reg(0x8, 8);
    let pcode = write_pass_read(&value);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(builder.reaching_use_facts(0, 0, &value).is_some());

    // Block 3 is a copy of block 2 that block 1 now enters instead.
    builder.successors = vec![vec![1], vec![3], Vec::new(), Vec::new()];
    builder.predecessors = vec![Vec::new(), vec![0], Vec::new(), vec![1]];
    builder.virtual_block_map = vec![2];
    builder.refresh_cfg_fact_cache();

    assert!(builder.reaching_use_facts(0, 0, &value).is_none());
    assert_eq!(
        builder.first_reaching_output_use_after_block_exit(0, 0, &value),
        builder.first_reaching_output_use_by_walk(0, 0, &value)
    );
}

#[test]
fn a_successor_that_is_not_a_pcode_block_leaves_every_question_to_the_walk() {
    let value = reg(0x8, 8);
    let pcode = write_pass_read(&value);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    // Block 0 enters a block the p-code does not hold before the reader. The
    // walk stops there; the reader alone would be a live successor.
    *StructuringHost::successors_mut(&mut builder) = vec![vec![3, 2], Vec::new(), Vec::new()];

    assert!(builder.reaching_use_facts(0, 0, &value).is_none());
    assert_eq!(
        builder.first_reaching_output_use_by_walk(0, 0, &value),
        None
    );
    assert_eq!(
        builder.first_reaching_output_use_after_block_exit(0, 0, &value),
        None
    );
    assert!(!builder.output_use_reaches_after_block_exit(0, 0, &value));
}

#[test]
fn a_successor_list_of_no_pcode_block_leaves_every_question_to_the_walk() {
    let value = reg(0x8, 8);
    let pcode = write_pass_read(&value);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    // A copy nothing enters any more still has its list, past the last
    // p-code block.
    StructuringHost::successors_mut(&mut builder).push(vec![2]);

    assert!(builder.reaching_use_facts(0, 0, &value).is_none());
    assert_eq!(
        builder.first_reaching_output_use_after_block_exit(0, 0, &value),
        READ_IN_BLOCK_2
    );
    assert!(builder.output_use_reaches_after_block_exit(0, 0, &value));
}

#[test]
fn a_return_register_is_left_to_the_walk() {
    let rax = reg(0x0, 8);
    let rcx = reg(0x8, 8);
    // Block 1 calls before block 2 reads: the call overwrites the return
    // register without naming it, and no other.
    let mut blocks = vec![
        block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(1)]),
                op(1, PcodeOpcode::Copy, Some(rcx.clone()), vec![constant(2)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(2, PcodeOpcode::Call, None, vec![constant(0x9000)])],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(
                    3,
                    PcodeOpcode::Copy,
                    Some(varnode(0x100)),
                    vec![rax.clone()],
                ),
                op(
                    4,
                    PcodeOpcode::Copy,
                    Some(varnode(0x108)),
                    vec![rcx.clone()],
                ),
            ],
        ),
    ];
    blocks[0].successors = vec![1];
    blocks[1].successors = vec![2];
    let pcode = pcode_function(blocks);
    let options = test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(builder.reaching_use_facts(0, 0, &rax).is_none());
    assert!(!builder.output_use_reaches_after_block_exit(0, 0, &rax));
    assert!(builder.reaching_use_facts(0, 1, &rcx).is_some());
    assert_eq!(
        builder.first_reaching_output_use_after_block_exit(0, 1, &rcx),
        Some((2, 0x1020, 1, 4))
    );
}
