//! What the existing analyses recover from each way of storing the stack.
//!
//! Every program is a held-out [`Dialect::Jvm`] function (seeds never used
//! while the code was written), lowered five ways:
//!
//! * `typed`: [`StackStorage::Typed`];
//! * `memory`: [`StackStorage::Memory`], same locals and control flow, the
//!   stack in RAM;
//! * `memory+sp`: the same p-code, with the stack pointer declared to the
//!   scalar SSA (`cspec_stack_pointer_offset`), so its existing exact
//!   stack-memory promotion can apply;
//! * `jvm`: the program compiled to JVM bytecode and lifted by the existing
//!   `JVM.slaspec` (locals in memory as well);
//! * `jvm+sp`: the same, with `SP` declared.
//!
//! Each is run through the production p-code optimizer (and the optimized
//! function re-checked against the reference), the scalar SSA, and the
//! analyses of this branch that read it.

use super::jvm::{JVM_SP, jvm_interface, jvm_pcode};
use super::*;
use crate::midend::builder::scalar_ssa::build_scalar_ssa_with_dominators;
use crate::midend::builder::ssa_recurrences::{
    RecurrenceConfig, TripFact, compute_loop_recurrences,
};
use crate::midend::builder::ssa_value_facts::{ValueFactsConfig, compute_ssa_value_facts};
use fission_midend_core::ir::{
    MlilPreviewOptions, NirScalarSsa, SsaOpSite, SsaUseSite, SsaValueDefinition, SsaValueId,
};
use fission_pcode_ir::block_cfg::{
    build_address_to_index_map, build_layout_fallthrough_map, build_predecessor_index_map,
    build_successor_index_map,
};
use fission_pcode_ir::pcode::optimizer::passes::{
    ByteOrder, ConditionalConstConfig, ConditionalConstantAnalysis,
};
use fission_pcode_ir::{PcodeOptimizer, PcodeOptimizerConfig};
use std::time::{Duration, Instant};

const HELD_OUT: std::ops::Range<u64> = 1_000_000..1_000_400;
const RUNS: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Variant {
    Typed,
    Memory,
    MemoryDeclared,
    Jvm,
    JvmDeclared,
}

const VARIANTS: [Variant; 5] = [
    Variant::Typed,
    Variant::Memory,
    Variant::MemoryDeclared,
    Variant::Jvm,
    Variant::JvmDeclared,
];

impl Variant {
    fn name(self) -> &'static str {
        match self {
            Variant::Typed => "typed",
            Variant::Memory => "memory",
            Variant::MemoryDeclared => "memory+sp",
            Variant::Jvm => "jvm",
            Variant::JvmDeclared => "jvm+sp",
        }
    }

    fn is_jvm(self) -> bool {
        matches!(self, Variant::Jvm | Variant::JvmDeclared)
    }
}

struct Lowered {
    pcode: PcodeFunction,
    interface: Interface,
    options: MlilPreviewOptions,
    big: bool,
}

fn lower(function: &StackFunction, variant: Variant) -> Lowered {
    let mut options = MlilPreviewOptions::default();
    match variant {
        Variant::Typed | Variant::Memory | Variant::MemoryDeclared => {
            let storage = if variant == Variant::Typed {
                StackStorage::Typed
            } else {
                StackStorage::Memory
            };
            let e = elaborate(function, storage).expect("valid");
            if variant == Variant::MemoryDeclared {
                options.cspec_stack_pointer_offset = Some(STACK_POINTER);
            }
            Lowered {
                interface: interface_of(&e, function.params.len()),
                pcode: e.function,
                options,
                big: false,
            }
        }
        Variant::Jvm | Variant::JvmDeclared => {
            options.is_big_endian = true;
            options.pointer_size = 4;
            options.is_64bit = false;
            if variant == Variant::JvmDeclared {
                options.cspec_stack_pointer_offset = Some(JVM_SP);
            }
            Lowered {
                pcode: jvm_pcode(function),
                interface: jvm_interface(function),
                options,
                big: true,
            }
        }
    }
}

#[derive(Default)]
struct Tally {
    functions: u64,
    ops: usize,
    loads: usize,
    stores: usize,
    blocks: usize,
    optimized_ops: usize,
    /// Runs where the optimized function no longer computes what the
    /// reference does: as production runs the optimizer, and with the
    /// results declared live at `RETURN`.
    optimized_wrong: u64,
    optimized_wrong_with_live_results: u64,
    optimized_ops_with_live_results: usize,
    optimized_runs: u64,
    ssa_values: usize,
    phis: usize,
    memory_values: usize,
    memory_phis: usize,
    /// Operands of computing operations, and those whose value the SSA only
    /// knows as "whatever a load returned".
    operands: usize,
    opaque_operands: usize,
    proven_branches: usize,
    branches: usize,
    constant_values: usize,
    informative_values: usize,
    loops: usize,
    exact_trips: usize,
    analysis_time: Duration,
    /// The existing renderer on the optimized function (results live).
    rendered: u64,
    render_failed: u64,
    lines: usize,
    gotos: usize,
    dereferences: usize,
    render_time: Duration,
}

fn computing(opcode: PcodeOpcode) -> bool {
    !matches!(
        opcode,
        PcodeOpcode::Copy
            | PcodeOpcode::Load
            | PcodeOpcode::Store
            | PcodeOpcode::Branch
            | PcodeOpcode::CBranch
            | PcodeOpcode::Return
            | PcodeOpcode::CallOther
    )
}

/// Operands of computing operations, and those defined by a `LOAD` the SSA
/// did not resolve to promoted memory.
fn opaque_operands(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    stack_pointer: &Varnode,
) -> (usize, usize) {
    let defined_by_load = |value: SsaValueId| match ssa.values[value.0 as usize].definition {
        SsaValueDefinition::Operation(site) => {
            let op = &pcode.blocks[site.block as usize].ops[site.op as usize];
            op.opcode == PcodeOpcode::Load && !ssa.memory_operation_inputs.contains_key(&site)
        }
        _ => false,
    };
    let (mut operands, mut opaque) = (0, 0);
    for (b, block) in pcode.blocks.iter().enumerate() {
        for (k, op) in block.ops.iter().enumerate() {
            if !computing(op.opcode) || op.output.as_ref() == Some(stack_pointer) {
                continue;
            }
            for input in 0..op.inputs.len() {
                if op.inputs[input].is_constant {
                    continue;
                }
                let site = SsaUseSite {
                    block: b as u32,
                    op: k as u32,
                    input: input as u32,
                };
                let Some(pieces) = ssa.operation_inputs.get(&site) else {
                    continue;
                };
                operands += 1;
                if pieces.iter().any(|piece| defined_by_load(piece.value)) {
                    opaque += 1;
                }
            }
        }
    }
    (operands, opaque)
}

/// `pcode` with `results` read by every `RETURN`.
pub(super) fn with_live_results(pcode: &PcodeFunction, results: &[Varnode]) -> PcodeFunction {
    let mut out = pcode.clone();
    for op in out.blocks.iter_mut().flat_map(|b| &mut b.ops) {
        if op.opcode == PcodeOpcode::Return {
            if op.inputs.is_empty() {
                op.inputs.push(Varnode::constant(0, 8));
            }
            op.inputs.extend(results.iter().cloned());
        }
    }
    out
}

fn measure_one(function: &StackFunction, variant: Variant, tally: &mut Tally) {
    let lowered = lower(function, variant);
    let pcode = &lowered.pcode;
    tally.functions += 1;
    tally.blocks += pcode.blocks.len();
    for op in pcode.blocks.iter().flat_map(|b| &b.ops) {
        tally.ops += 1;
        tally.loads += usize::from(op.opcode == PcodeOpcode::Load);
        tally.stores += usize::from(op.opcode == PcodeOpcode::Store);
        tally.branches += usize::from(op.opcode == PcodeOpcode::CBranch);
    }

    // The production optimizer, and whether its output still computes the
    // same thing: once as it runs in production, once with the results
    // named as inputs of every `RETURN` (what a known calling convention
    // supplies), since its dead-code elimination drops any write nothing in
    // the function reads.
    let mut optimized = pcode.clone();
    PcodeOptimizer::new(PcodeOptimizerConfig::default()).optimize(&mut optimized);
    tally.optimized_ops += optimized.blocks.iter().map(|b| b.ops.len()).sum::<usize>();
    let mut declared = with_live_results(pcode, &lowered.interface.results);
    PcodeOptimizer::new(PcodeOptimizerConfig::default()).optimize(&mut declared);
    tally.optimized_ops_with_live_results +=
        declared.blocks.iter().map(|b| b.ops.len()).sum::<usize>();
    for run in 0..RUNS {
        let args = arguments(function, run, Dialect::Jvm);
        let expected = interpret(function, &args, FUEL).expect("terminates");
        if variant.is_jvm() && expected == Outcome::Trapped {
            continue;
        }
        tally.optimized_runs += 1;
        for (f, wrong) in [
            (&optimized, &mut tally.optimized_wrong),
            (&declared, &mut tally.optimized_wrong_with_live_results),
        ] {
            let got = execute_with_memory(f, &lowered.interface, &args, lowered.big, run, STEPS);
            if got != Ok(expected.clone()) {
                *wrong += 1;
            }
        }
    }

    let started = Instant::now();
    let address_to_index = build_address_to_index_map(pcode);
    let layout = build_layout_fallthrough_map(pcode);
    let successors = build_successor_index_map(pcode, &address_to_index, &layout);
    let predecessors = build_predecessor_index_map(&successors);
    let (ssa, idom) =
        build_scalar_ssa_with_dominators(pcode, &successors, &predecessors, &lowered.options, None);
    tally.ssa_values += ssa.values.len();
    tally.phis += ssa.phis.values().map(Vec::len).sum::<usize>();
    tally.memory_values += ssa.memory_values.len();
    tally.memory_phis += ssa.memory_phis.values().map(Vec::len).sum::<usize>();
    let stack_pointer = lowered
        .interface
        .stack_pointer
        .clone()
        .unwrap_or_else(stack_pointer);
    let (operands, opaque) = opaque_operands(pcode, &ssa, &stack_pointer);
    tally.operands += operands;
    tally.opaque_operands += opaque;

    let byte_order = if lowered.big {
        ByteOrder::Big
    } else {
        ByteOrder::Little
    };
    let constants = ConditionalConstantAnalysis::new(ConditionalConstConfig {
        byte_order,
        ..ConditionalConstConfig::default()
    })
    .analyze(pcode);
    tally.proven_branches += constants.proven_branch_count();

    let facts = compute_ssa_value_facts(
        pcode,
        &ssa,
        &successors,
        &predecessors,
        &ValueFactsConfig::default(),
    );
    for id in 0..ssa.values.len() {
        if let Some(fact) = facts.facts_of(SsaValueId(id as u32)) {
            tally.constant_values += usize::from(fact.as_constant().is_some());
            tally.informative_values += usize::from(!fact.is_top());
        }
    }
    let recurrences = compute_loop_recurrences(
        pcode,
        &ssa,
        &successors,
        &predecessors,
        &idom,
        &facts,
        &RecurrenceConfig::default(),
    );
    for found in recurrences.loops() {
        tally.loops += 1;
        tally.exact_trips += usize::from(matches!(found.trip, TripFact::Exact(_)));
    }
    tally.analysis_time += started.elapsed();

    let started = Instant::now();
    match crate::render_mlil_preview(&declared, "f", CODE_ADDRESS, &lowered.options) {
        Ok(code) => {
            tally.rendered += 1;
            tally.lines += code.lines().filter(|l| !l.trim().is_empty()).count();
            tally.gotos += code.matches("goto ").count();
            tally.dereferences += code.matches("*(").count();
        }
        Err(_) => tally.render_failed += 1,
    }
    tally.render_time += started.elapsed();
}

const CODE_ADDRESS: u64 = 0x1000;

#[test]
fn what_the_existing_analyses_recover_from_each_storage() {
    let functions: Vec<StackFunction> = HELD_OUT
        .map(|seed| random_function(seed, Dialect::Jvm))
        .collect();
    let mut tallies: Vec<Tally> = VARIANTS.iter().map(|_| Tally::default()).collect();
    for function in &functions {
        for (variant, tally) in VARIANTS.iter().zip(&mut tallies) {
            measure_one(function, *variant, tally);
        }
    }
    eprintln!(
        "held-out functions: {} (seeds {}..{})",
        functions.len(),
        HELD_OUT.start,
        HELD_OUT.end
    );
    eprintln!("| variant | rendered (failed) | lines | gotos | `*(` | render time |");
    for (variant, t) in VARIANTS.iter().zip(&tallies) {
        eprintln!(
            "| {} | {} ({}) | {} | {} | {} | {:.1?} |",
            variant.name(),
            t.rendered,
            t.render_failed,
            t.lines,
            t.gotos,
            t.dereferences,
            t.render_time
        );
    }
    eprintln!(
        "| variant | ops | loads | stores | blocks | ops after optimizer | optimized runs wrong | ... with results live: ops, runs wrong | SSA values | phis | memory values | memory phis | operands opaque | branches proven | constant values | informative values | loops | exact trips | analysis time |"
    );
    for (variant, t) in VARIANTS.iter().zip(&tallies) {
        eprintln!(
            "| {} | {} | {} | {} | {} | {} | {} of {} | {}, {} | {} | {} | {} | {} | {} of {} | {} of {} | {} | {} | {} | {} | {:.1?} |",
            variant.name(),
            t.ops,
            t.loads,
            t.stores,
            t.blocks,
            t.optimized_ops,
            t.optimized_wrong,
            t.optimized_runs,
            t.optimized_ops_with_live_results,
            t.optimized_wrong_with_live_results,
            t.ssa_values,
            t.phis,
            t.memory_values,
            t.memory_phis,
            t.opaque_operands,
            t.operands,
            t.proven_branches,
            t.branches,
            t.constant_values,
            t.informative_values,
            t.loops,
            t.exact_trips,
            t.analysis_time,
        );
    }

    let [typed, memory, memory_sp, jvm, jvm_sp] = &tallies[..] else {
        unreachable!("five variants")
    };
    // Every variant computes the same functions (checked elsewhere); these
    // are the differences the storage makes, pinned so a change shows.
    assert_eq!(typed.loads + typed.stores, 0);
    assert_eq!(
        typed.opaque_operands, 0,
        "a typed stack leaves no operand behind a load"
    );
    assert!(memory.opaque_operands > memory_sp.opaque_operands);
    assert!(
        memory_sp.opaque_operands > 0,
        "promotion does not recover every stack value"
    );
    assert!(jvm.opaque_operands > jvm_sp.opaque_operands);
    assert!(typed.proven_branches > 0);
    assert_eq!(memory_sp.proven_branches + jvm_sp.proven_branches, 0);
    assert!(typed.exact_trips > 0);
    assert_eq!(memory.exact_trips + jvm.exact_trips, 0);
    // The optimizer's dead-code elimination drops result writes in every
    // variant alike; declaring the results live removes that effect.
    assert_eq!(typed.optimized_wrong, memory.optimized_wrong);
    assert_eq!(memory.optimized_wrong, jvm.optimized_wrong);
}
