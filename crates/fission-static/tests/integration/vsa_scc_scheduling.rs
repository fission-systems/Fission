//! Equivalence, scaling, work-accounting, and real-corpus tests for
//! SCC-condensation scheduled VSA (#1246).

use fission_loader::loader::LoadedBinary;
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::{DecodeContract, DecodeMemoryContext, RuntimeSleighFrontend};
use fission_static::analysis::{
    AbstractValue, ValueSetAnalyzer, ValueState, VsaAnalysisStatus, VsaIncompleteReason,
    VsaWorkBudget,
};
use rustc_hash::FxHashSet;

#[derive(Debug, Clone, Copy, Default)]
struct LegacyRunStats {
    converged: bool,
    block_visits: u64,
    edge_relaxations: u64,
}

/// Exact reproduction of the legacy `FxHashSet::iter().next()` scheduler with
/// a configurable visit cap (previously hardcoded to 10,000) so scheduling
/// behavior can be compared independently against [`ValueSetAnalyzer::analyze_with_budget`].
fn legacy_unordered_analyze(
    function: &PcodeFunction,
    max_visits: usize,
) -> (ValueSetAnalyzer, LegacyRunStats) {
    let mut analyzer = ValueSetAnalyzer::new();
    let mut stats = LegacyRunStats::default();
    if function.blocks.is_empty() {
        return (analyzer, stats);
    }

    let mut worklist: FxHashSet<usize> = FxHashSet::default();
    worklist.insert(0);
    analyzer.block_states.insert(0, ValueState::default());

    while let Some(&block_idx) = worklist.iter().next() {
        worklist.remove(&block_idx);
        stats.block_visits += 1;
        if stats.block_visits > max_visits as u64 {
            return (analyzer, stats);
        }

        let Some(block) = function.blocks.get(block_idx) else {
            continue;
        };
        let mut state = analyzer
            .block_states
            .get(&block_idx)
            .cloned()
            .unwrap_or_default();
        for op in &block.ops {
            analyzer.evaluate_op(&mut state, op);
        }
        for &succ_idx in &block.successors {
            let succ_idx = succ_idx as usize;
            if succ_idx < function.blocks.len() {
                stats.edge_relaxations += 1;
                if let Some(next_state) = analyzer.block_states.get_mut(&succ_idx) {
                    if next_state.merge(&state) {
                        worklist.insert(succ_idx);
                    }
                } else {
                    analyzer.block_states.insert(succ_idx, state.clone());
                    worklist.insert(succ_idx);
                }
            }
        }
    }

    stats.converged = true;
    // Match ValueSetAnalyzer's post-convergence fact invariant: clear any
    // speculative pre-widening facts emitted during iteration and evaluate each
    // converged reachable block once in canonical block-index order.
    analyzer.clear_facts();
    let mut block_ids: Vec<usize> = analyzer.block_states.keys().copied().collect();
    block_ids.sort_unstable();
    for block_idx in block_ids {
        let Some(block) = function.blocks.get(block_idx) else {
            continue;
        };
        let Some(mut state) = analyzer.block_states.get(&block_idx).cloned() else {
            continue;
        };
        for op in &block.ops {
            analyzer.evaluate_op(&mut state, op);
        }
    }
    (analyzer, stats)
}

fn reg(offset: u64) -> Varnode {
    Varnode {
        space_id: 1,
        offset,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

fn op(
    seq: u32,
    opcode: PcodeOpcode,
    addr: u64,
    out: Option<Varnode>,
    inputs: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode,
        address: addr,
        output: out,
        inputs,
        asm_mnemonic: None,
    }
}

fn assert_equivalent_states(scc: &ValueSetAnalyzer, legacy: &ValueSetAnalyzer, context: &str) {
    assert_eq!(
        scc.block_states.len(),
        legacy.block_states.len(),
        "{context}: block_states count mismatch"
    );
    for (block_idx, state) in &legacy.block_states {
        let scc_state = scc
            .block_states
            .get(block_idx)
            .unwrap_or_else(|| panic!("{context}: missing block {block_idx} state"));
        assert_eq!(
            scc_state, state,
            "{context}: abstract state mismatch at block {block_idx}"
        );
    }
}

fn sorted_xref_keys(analyzer: &ValueSetAnalyzer) -> Vec<(u64, u64, u8)> {
    let mut keys: Vec<(u64, u64, u8)> = analyzer
        .into_xrefs()
        .into_iter()
        .map(|x| (x.from_addr, x.to_addr, x.xref_type as u8))
        .collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}

fn build_acyclic_chain(len: usize) -> PcodeFunction {
    let r = reg(0x10);
    let mut blocks = Vec::with_capacity(len);
    for i in 0..len {
        let addr = 0x10000 + (i as u64) * 0x10;
        let ops = if i == 0 {
            vec![op(
                0,
                PcodeOpcode::Copy,
                addr,
                Some(r.clone()),
                vec![Varnode::constant(1, 8)],
            )]
        } else {
            vec![op(
                i as u32,
                PcodeOpcode::IntAdd,
                addr,
                Some(r.clone()),
                vec![r.clone(), Varnode::constant(1, 8)],
            )]
        };
        let successors = if i + 1 < len {
            vec![(i + 1) as u32]
        } else {
            vec![]
        };
        blocks.push(PcodeBasicBlock {
            index: i as u32,
            start_address: addr,
            successors,
            ops,
        });
    }
    PcodeFunction { blocks }
}

fn build_diamond_chain(diamonds: usize) -> PcodeFunction {
    // Each diamond i has split (3*i), left (3*i+1), right (3*i+2), joining at 3*(i+1).
    let r_const = reg(0x10);
    let r_branch = reg(0x20);
    let r_load = reg(0x30);
    let mut blocks = Vec::with_capacity(diamonds * 3 + 1);
    let total = diamonds * 3 + 1;

    for d in 0..diamonds {
        let base = d * 3;
        let addr = 0x20000 + (base as u64) * 0x10;
        let split_ops = if d == 0 {
            vec![op(
                0,
                PcodeOpcode::Copy,
                addr,
                Some(r_const.clone()),
                vec![Varnode::constant(0x4000, 8)],
            )]
        } else {
            vec![op(
                0,
                PcodeOpcode::IntAdd,
                addr,
                Some(r_const.clone()),
                vec![r_const.clone(), Varnode::constant(0x10, 8)],
            )]
        };
        blocks.push(PcodeBasicBlock {
            index: base as u32,
            start_address: addr,
            successors: vec![(base + 1) as u32, (base + 2) as u32],
            ops: split_ops,
        });
        blocks.push(PcodeBasicBlock {
            index: (base + 1) as u32,
            start_address: addr + 0x10,
            successors: vec![(base + 3) as u32],
            ops: vec![op(
                1,
                PcodeOpcode::Copy,
                addr + 0x10,
                Some(r_branch.clone()),
                vec![Varnode::constant(1, 8)],
            )],
        });
        blocks.push(PcodeBasicBlock {
            index: (base + 2) as u32,
            start_address: addr + 0x20,
            successors: vec![(base + 3) as u32],
            ops: vec![op(
                2,
                PcodeOpcode::Copy,
                addr + 0x20,
                Some(r_branch.clone()),
                vec![Varnode::constant(2, 8)],
            )],
        });
    }

    let exit_idx = total - 1;
    let exit_addr = 0x20000 + (exit_idx as u64) * 0x10;
    blocks.push(PcodeBasicBlock {
        index: exit_idx as u32,
        start_address: exit_addr,
        successors: vec![],
        ops: vec![op(
            0,
            PcodeOpcode::Load,
            exit_addr,
            Some(r_load),
            vec![Varnode::constant(0, 4), r_const],
        )],
    });

    PcodeFunction { blocks }
}

#[test]
fn acyclic_chain_above_10k_blocks_converges_and_distinguishes_incomplete_budget() {
    for &len in &[12_000usize, 20_000usize] {
        let func = build_acyclic_chain(len);

        // Legacy 10,000-visit failsafe aborts on chains > 10k blocks.
        let (_, legacy_10k) = legacy_unordered_analyze(&func, 10_000);
        assert!(
            !legacy_10k.converged,
            "legacy 10k failsafe expected to fail at {len}"
        );

        let mut analyzer = ValueSetAnalyzer::new();
        let status = analyzer.analyze_with_budget(&func, VsaWorkBudget::default());
        assert_eq!(status, VsaAnalysisStatus::Converged);

        let stats = analyzer.work_stats();
        assert_eq!(stats.total_blocks, len);
        assert_eq!(stats.reachable_blocks, len);
        assert_eq!(stats.reachable_edges, len - 1);
        assert_eq!(stats.scc_count, len);
        assert_eq!(stats.cyclic_scc_count, 0);
        assert_eq!(stats.first_visits, len as u64);
        assert_eq!(stats.repeat_transfers, 0);
        assert_eq!(stats.edge_relaxations, (len - 1) as u64);

        let tail_state = analyzer
            .block_states
            .get(&(len - 1))
            .expect("tail block must be populated");
        // Block 0 adds/copies 1, blocks 1..=len-2 each add 1 before reaching block len-1 entry state.
        assert_eq!(
            tail_state.get_value(&reg(0x10)),
            AbstractValue::Constant((len - 1) as u64)
        );

        eprintln!(
            "[#1246 synthetic acyclic len={len}] first_visits={}, repeat={}, edges={}, mem_bytes={}",
            stats.first_visits,
            stats.repeat_transfers,
            stats.edge_relaxations,
            stats.estimated_memory_bytes
        );
    }

    // Tight block budget returns explicit Incomplete instead of claiming convergence.
    let func_12k = build_acyclic_chain(12_000);
    let mut analyzer = ValueSetAnalyzer::new();
    let incomplete = analyzer.analyze_with_budget(
        &func_12k,
        VsaWorkBudget {
            max_block_transfers: 5_000,
            max_repeat_transfers: 10_000,
            max_edge_relaxations: 250_000,
        },
    );
    assert_eq!(
        incomplete,
        VsaAnalysisStatus::Incomplete(VsaIncompleteReason::BlockTransferBudgetExhausted)
    );
    assert_eq!(analyzer.last_status(), Some(incomplete));
}

#[test]
fn diamond_chains_eliminate_repeat_transfers_and_match_legacy_solver() {
    let func_small = build_diamond_chain(40);
    let (legacy, legacy_stats) = legacy_unordered_analyze(&func_small, 100_000);
    assert!(legacy_stats.converged);

    let mut scc = ValueSetAnalyzer::new();
    assert_eq!(
        scc.analyze_with_budget(&func_small, VsaWorkBudget::default()),
        VsaAnalysisStatus::Converged
    );
    assert_equivalent_states(&scc, &legacy, "40-diamond chain");
    assert_eq!(scc.into_xrefs(), legacy.into_xrefs());

    let stats_small = scc.work_stats();
    assert_eq!(stats_small.first_visits, 121);
    assert_eq!(stats_small.repeat_transfers, 0);
    assert!(
        stats_small.total_transfers() <= legacy_stats.block_visits,
        "SCC transfers ({}) should be <= legacy ({})",
        stats_small.total_transfers(),
        legacy_stats.block_visits
    );

    // 1,000-diamond chain (3,001 blocks): topological order requires strictly 1 visit per block.
    let func_1k = build_diamond_chain(1_000);
    let mut scc_1k = ValueSetAnalyzer::new();
    assert_eq!(
        scc_1k.analyze_with_budget(&func_1k, VsaWorkBudget::default()),
        VsaAnalysisStatus::Converged
    );
    let stats_1k = scc_1k.work_stats();
    assert_eq!(stats_1k.first_visits, 3_001);
    assert_eq!(stats_1k.repeat_transfers, 0);
    eprintln!(
        "[#1246 diamond comparison] 40-diamond scc_visits={} vs legacy_visits={}; 1k-diamond visits={}, edges={}, mem_bytes={}",
        stats_small.total_transfers(),
        legacy_stats.block_visits,
        stats_1k.total_transfers(),
        stats_1k.edge_relaxations,
        stats_1k.estimated_memory_bytes
    );
}

#[test]
fn nested_loops_and_irreducible_sccs_match_legacy_solver_and_avoid_tail_rework() {
    let r_outer = reg(0x10);
    let r_inner = reg(0x20);
    let r_tail = reg(0x30);

    // 0: init r_outer=1 -> [1]
    // 1: outer loop header (r_inner=10) -> [2, 3]
    // 2: inner loop body (r_inner += 1, self-edge or back-edge to 2 and 1) -> [2, 1]
    // 3: post-loop tail reading [r_outer] -> []
    let nested = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x3000,
                successors: vec![1],
                ops: vec![op(
                    0,
                    PcodeOpcode::Copy,
                    0x3000,
                    Some(r_outer.clone()),
                    vec![Varnode::constant(1, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x3010,
                successors: vec![2, 3],
                ops: vec![op(
                    1,
                    PcodeOpcode::Copy,
                    0x3010,
                    Some(r_inner.clone()),
                    vec![Varnode::constant(10, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x3020,
                successors: vec![2, 1],
                ops: vec![
                    op(
                        2,
                        PcodeOpcode::IntAdd,
                        0x3020,
                        Some(r_inner.clone()),
                        vec![r_inner.clone(), Varnode::constant(1, 8)],
                    ),
                    op(
                        3,
                        PcodeOpcode::IntAdd,
                        0x3024,
                        Some(r_outer.clone()),
                        vec![r_outer.clone(), Varnode::constant(8, 8)],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x3030,
                successors: vec![],
                ops: vec![op(
                    4,
                    PcodeOpcode::Load,
                    0x3030,
                    Some(r_tail.clone()),
                    vec![Varnode::constant(0, 4), r_outer.clone()],
                )],
            },
        ],
    };

    let (legacy_nested, legacy_nested_stats) = legacy_unordered_analyze(&nested, 100_000);
    assert!(legacy_nested_stats.converged);

    let mut scc_nested = ValueSetAnalyzer::new();
    assert_eq!(
        scc_nested.analyze_with_budget(&nested, VsaWorkBudget::default()),
        VsaAnalysisStatus::Converged
    );
    assert_equivalent_states(&scc_nested, &legacy_nested, "nested loop");
    // Downstream block 3 sees the converged fixed-point state (r_outer = Top), so SCC-scheduled
    // VSA evaluates it once and does NOT emit speculative pre-widening DataRead facts.
    assert!(scc_nested.into_xrefs().is_empty());
    assert_eq!(scc_nested.work_stats().cyclic_scc_count, 1);

    // Bounded-set nested loop whose fixed-point state at tail block 3 stays constant `0x2000`
    // (verifies identical non-empty facts & tail-visit avoidance).
    let r_tag = reg(0x18);
    let nested_convergent = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x3100,
                successors: vec![1],
                ops: vec![op(
                    0,
                    PcodeOpcode::Copy,
                    0x3100,
                    Some(r_outer.clone()),
                    vec![Varnode::constant(0x2000, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x3110,
                successors: vec![2, 3],
                ops: vec![op(
                    1,
                    PcodeOpcode::Copy,
                    0x3110,
                    Some(r_tag.clone()),
                    vec![Varnode::constant(1, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x3120,
                successors: vec![2, 1],
                ops: vec![op(
                    2,
                    PcodeOpcode::Copy,
                    0x3120,
                    Some(r_tag),
                    vec![Varnode::constant(2, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x3130,
                successors: vec![],
                ops: vec![op(
                    3,
                    PcodeOpcode::Load,
                    0x3130,
                    Some(r_tail.clone()),
                    vec![Varnode::constant(0, 4), r_outer],
                )],
            },
        ],
    };
    let (legacy_nc, legacy_nc_stats) = legacy_unordered_analyze(&nested_convergent, 100_000);
    assert!(legacy_nc_stats.converged);
    let mut scc_nc = ValueSetAnalyzer::new();
    assert_eq!(
        scc_nc.analyze_with_budget(&nested_convergent, VsaWorkBudget::default()),
        VsaAnalysisStatus::Converged
    );
    assert_equivalent_states(&scc_nc, &legacy_nc, "convergent nested loop");
    assert_eq!(sorted_xref_keys(&scc_nc), sorted_xref_keys(&legacy_nc));
    assert!(!scc_nc.into_xrefs().is_empty());

    // 2-entry irreducible SCC: 0 -> {1, 2}, 1 <-> 2, {1, 2} -> 3, 3 -> {4, 5}, 4 <-> 5 -> 6 -> 7
    let r0 = reg(0x40);
    let r1 = reg(0x50);
    let irreducible = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4000,
                successors: vec![1, 2],
                ops: vec![op(
                    0,
                    PcodeOpcode::Copy,
                    0x4000,
                    Some(r0.clone()),
                    vec![Varnode::constant(0x100, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4010,
                successors: vec![2, 3],
                ops: vec![op(
                    1,
                    PcodeOpcode::IntAdd,
                    0x4010,
                    Some(r0.clone()),
                    vec![r0.clone(), Varnode::constant(4, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x4020,
                successors: vec![1, 3],
                ops: vec![op(
                    2,
                    PcodeOpcode::IntXor,
                    0x4020,
                    Some(r1.clone()),
                    vec![r0.clone(), Varnode::constant(0xff, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x4030,
                successors: vec![4],
                ops: vec![op(
                    3,
                    PcodeOpcode::Load,
                    0x4030,
                    Some(r_tail.clone()),
                    vec![Varnode::constant(0, 4), r0],
                )],
            },
            PcodeBasicBlock {
                index: 4,
                start_address: 0x4040,
                successors: vec![],
                ops: vec![op(
                    4,
                    PcodeOpcode::Store,
                    0x4040,
                    None,
                    vec![Varnode::constant(0, 4), r1.clone(), r1],
                )],
            },
        ],
    };

    let (legacy_irr, legacy_irr_stats) = legacy_unordered_analyze(&irreducible, 100_000);
    assert!(legacy_irr_stats.converged);

    let mut scc_irr = ValueSetAnalyzer::new();
    assert_eq!(
        scc_irr.analyze_with_budget(&irreducible, VsaWorkBudget::default()),
        VsaAnalysisStatus::Converged
    );
    assert_equivalent_states(&scc_irr, &legacy_irr, "irreducible SCC");
    assert!(scc_irr.into_xrefs().is_empty());
    assert_eq!(scc_irr.work_stats().cyclic_scc_count, 1);

    // Bounded-set irreducible SCC where tail block 3 converges to `{0x100, 0x200}`:
    // both block_states and sorted xrefs match legacy cleanly.
    let r_irr = reg(0x60);
    let irr_convergent = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4100,
                successors: vec![1, 2],
                ops: vec![op(
                    0,
                    PcodeOpcode::Copy,
                    0x4100,
                    Some(r_irr.clone()),
                    vec![Varnode::constant(0x100, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4110,
                successors: vec![2, 3],
                ops: vec![],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x4120,
                successors: vec![1, 3],
                ops: vec![op(
                    1,
                    PcodeOpcode::Copy,
                    0x4120,
                    Some(r_irr.clone()),
                    vec![Varnode::constant(0x200, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x4130,
                successors: vec![],
                ops: vec![op(
                    2,
                    PcodeOpcode::Load,
                    0x4130,
                    Some(r_tail),
                    vec![Varnode::constant(0, 4), r_irr],
                )],
            },
        ],
    };
    let (legacy_ic, legacy_ic_stats) = legacy_unordered_analyze(&irr_convergent, 100_000);
    assert!(legacy_ic_stats.converged);
    let mut scc_ic = ValueSetAnalyzer::new();
    assert_eq!(
        scc_ic.analyze_with_budget(&irr_convergent, VsaWorkBudget::default()),
        VsaAnalysisStatus::Converged
    );
    assert_equivalent_states(&scc_ic, &legacy_ic, "convergent irreducible SCC");
    assert_eq!(sorted_xref_keys(&scc_ic), sorted_xref_keys(&legacy_ic));
    assert!(!scc_ic.into_xrefs().is_empty());

    eprintln!(
        "[#1246 cyclic comparison] nested scc={} (first={}, repeat={}) vs legacy={}; irreducible scc={} (first={}, repeat={}) vs legacy={}",
        scc_nested.work_stats().total_transfers(),
        scc_nested.work_stats().first_visits,
        scc_nested.work_stats().repeat_transfers,
        legacy_nested_stats.block_visits,
        scc_irr.work_stats().total_transfers(),
        scc_irr.work_stats().first_visits,
        scc_irr.work_stats().repeat_transfers,
        legacy_irr_stats.block_visits,
    );
}

#[test]
fn budgets_unreachable_blocks_duplicates_and_determinism_hold() {
    // Empty function -> Incomplete(EmptyFunction)
    let mut analyzer = ValueSetAnalyzer::new();
    assert_eq!(
        analyzer.analyze_with_budget(&PcodeFunction { blocks: vec![] }, VsaWorkBudget::default()),
        VsaAnalysisStatus::Incomplete(VsaIncompleteReason::EmptyFunction)
    );

    // Self-loop with unreachable cycle (blocks 2, 3) and duplicate/oob successors.
    let r = reg(0x10);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x5000,
                successors: vec![1, 1, 999],
                ops: vec![op(
                    0,
                    PcodeOpcode::Copy,
                    0x5000,
                    Some(r.clone()),
                    vec![Varnode::constant(0, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x5010,
                successors: vec![1, 1],
                ops: vec![op(
                    1,
                    PcodeOpcode::IntAdd,
                    0x5010,
                    Some(r.clone()),
                    vec![r, Varnode::constant(4, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x5020,
                successors: vec![3],
                ops: vec![],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x5030,
                successors: vec![2],
                ops: vec![],
            },
        ],
    };

    // Zero repeat transfers allowed -> RepeatTransferBudgetExhausted.
    assert_eq!(
        analyzer.analyze_with_budget(
            &func,
            VsaWorkBudget {
                max_block_transfers: 100,
                max_repeat_transfers: 0,
                max_edge_relaxations: 100,
            }
        ),
        VsaAnalysisStatus::Incomplete(VsaIncompleteReason::RepeatTransferBudgetExhausted)
    );

    // Zero edge relaxations allowed -> EdgeRelaxationBudgetExhausted.
    assert_eq!(
        analyzer.analyze_with_budget(
            &func,
            VsaWorkBudget {
                max_block_transfers: 100,
                max_repeat_transfers: 100,
                max_edge_relaxations: 0,
            }
        ),
        VsaAnalysisStatus::Incomplete(VsaIncompleteReason::EdgeRelaxationBudgetExhausted)
    );

    // Determinism & unreachable exclusion under full budget.
    let mut a1 = ValueSetAnalyzer::new();
    let mut a2 = ValueSetAnalyzer::new();
    assert_eq!(
        a1.analyze_with_budget(&func, VsaWorkBudget::default()),
        VsaAnalysisStatus::Converged
    );
    assert_eq!(
        a2.analyze_with_budget(&func, VsaWorkBudget::default()),
        VsaAnalysisStatus::Converged
    );
    assert_eq!(a1.work_stats(), a2.work_stats());
    assert_eq!(a1.block_states, a2.block_states);
    assert_eq!(a1.facts(), a2.facts());
    assert_eq!(a1.work_stats().total_blocks, 4);
    assert_eq!(a1.work_stats().reachable_blocks, 2);
    assert!(!a1.block_states.contains_key(&2));
    assert!(!a1.block_states.contains_key(&3));
}

#[test]
fn real_binary_corpus_vsa_matches_legacy_solver_and_reports_metrics() {
    let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-loader/fixtures/go_hello_linux_amd64.elf");
    let binary = LoadedBinary::from_file(&fixture_path).expect("load fixture binary");
    let load_spec = binary.load_spec().expect("current binary has load spec");
    let frontend =
        RuntimeSleighFrontend::new_for_load_spec(load_spec).expect("runtime sleigh frontend");
    let memory_context = DecodeMemoryContext::default();
    let contract = DecodeContract::strict_function(1024);

    let mut lifted = 0usize;
    let mut both_converged = 0usize;
    let mut total_blocks = 0usize;
    let mut total_scc = 0usize;
    let mut total_cyclic_scc = 0usize;
    let mut scc_first_visits = 0u64;
    let mut scc_repeat_transfers = 0u64;
    let mut scc_edge_relaxations = 0u64;
    let mut scc_mem_bytes = 0usize;
    let mut legacy_visits = 0u64;
    let mut legacy_edge_relaxations = 0u64;

    for func_info in binary.functions.iter().filter(|f| !f.is_import).take(100) {
        let max_bytes = usize::try_from(func_info.size)
            .ok()
            .filter(|&s| s > 0)
            .unwrap_or(512)
            .min(4096);
        let Some(code) = binary.view_executable_bytes(func_info.address, max_bytes) else {
            continue;
        };
        let Ok(decoded) = frontend.lift_raw_pcode_function_with_context_and_memory_context(
            code,
            func_info.address,
            contract,
            &memory_context,
            None,
        ) else {
            continue;
        };
        if decoded.function.blocks.is_empty() {
            continue;
        }
        lifted += 1;

        let mut scc = ValueSetAnalyzer::new();
        let status = scc.analyze_with_budget(&decoded.function, VsaWorkBudget::default());
        let (legacy, legacy_stats) = legacy_unordered_analyze(&decoded.function, 100_000);

        let stats = scc.work_stats();
        total_blocks += stats.reachable_blocks;
        total_scc += stats.scc_count;
        total_cyclic_scc += stats.cyclic_scc_count;
        scc_first_visits += stats.first_visits;
        scc_repeat_transfers += stats.repeat_transfers;
        scc_edge_relaxations += stats.edge_relaxations;
        scc_mem_bytes += stats.estimated_memory_bytes;
        legacy_visits += legacy_stats.block_visits;
        legacy_edge_relaxations += legacy_stats.edge_relaxations;

        if status.is_converged() && legacy_stats.converged {
            both_converged += 1;
            assert_equivalent_states(
                &scc,
                &legacy,
                &format!("real binary fn @ {:#x}", func_info.address),
            );
            assert_eq!(
                sorted_xref_keys(&scc),
                sorted_xref_keys(&legacy),
                "real binary fn @ {:#x}: converged xrefs must match regardless of worklist order",
                func_info.address,
            );
        }
    }

    assert!(
        lifted > 0,
        "expected to lift real functions from fixture binary"
    );
    assert!(both_converged > 0, "expected converged real functions");

    eprintln!(
        "[#1246 real corpus] lifted={lifted}, both_converged={both_converged}, reachable_blocks={total_blocks}, sccs={total_scc}, cyclic_sccs={total_cyclic_scc}, scc_first_visits={scc_first_visits}, scc_repeat={scc_repeat_transfers}, scc_total={}, legacy_visits={legacy_visits}, scc_edges={scc_edge_relaxations}, legacy_edges={legacy_edge_relaxations}, scc_mem_bytes_sum={scc_mem_bytes}",
        scc_first_visits + scc_repeat_transfers,
    );
}
