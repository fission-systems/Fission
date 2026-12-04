//! Interval and known-bits facts for scalar SSA values (research prototype,
//! #1226).
//!
//! # What this is
//!
//! An abstract interpretation of the lifted p-code over the reduced product
//! [`ValueFacts`] (wrapping interval and known bits, each sharpening the
//! other). For every [`SsaValueId`] it computes a set that contains every
//! value the definition ever produces. It **publishes facts and rewrites
//! nothing**: no pass calls it. See "Status".
//!
//! # What a fact means
//!
//! `facts_of(v)` over-approximates the *number* stored by the definition of
//! `v`: the result of the defining operation, or for a phi the contents of
//! its storage on entry to the block. It says nothing about what the storage
//! holds later; a reader that wants "the value in this register here" must
//! also ask [`SsaAvailability`] whether `v` is still held.
//!
//! # How operands are read
//!
//! The scalar SSA does not define a register at a call that clobbers it, so
//! an operand contributes its fact only where [`SsaAvailability`] says the
//! storage still holds that value: at the use for an operation, at the
//! predecessor's exit for a phi. Otherwise the operand is unknown. Likewise
//! unknown: function inputs, anything written in a block with an
//! instruction-local branch, accesses that span several SSA pieces, values
//! wider than 8 bytes, `LOAD`, floating point and every opcode not listed in
//! [`transfer`].
//!
//! Branch conditions are **not** used to narrow anything. The issue asks for
//! executable-edge evidence before branch-dependent facts, and none is wired
//! in here.
//!
//! # Fixed point
//!
//! Values start at bottom ("not produced yet") and only grow: each pass
//! recomputes every definition from its operands and joins the result into
//! the stored fact, widening a phi once it has changed `widen_after` times.
//! The run ends when a whole pass changes nothing. At that point every
//! stored fact contains the transfer of its operands' facts, which is all
//! soundness needs; it does not depend on the transfers being monotone. If
//! the pass budget runs out, no facts are published.
//!
//! # Status
//!
//! Analysis-only with no consumer, and **no decompiler-quality claim**:
//! nothing here was measured on a corpus row. The domain is checked
//! exhaustively at small widths next to its definition
//! (`fission-midend-prehir`, `vsa/value_facts/tests.rs`); this driver is
//! checked against the concrete interpreter in `ssa_test_support`.

use fission_midend_core::ir::{
    NirScalarSsa, SSA_ENTRY_PREDECESSOR, SsaOpSite, SsaUseSite, SsaValueId,
};
use fission_midend_prehir::vsa::value_facts::{Domains, ValueFacts};
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

use super::ssa_value_numbering::{NumberingOutcome, SsaAvailability};

#[cfg(test)]
mod tests;

/// Knobs for [`compute_ssa_value_facts`].
#[derive(Debug, Clone)]
pub(in crate::midend) struct ValueFactsConfig {
    /// Which components to track; the single-domain modes exist for comparison.
    pub domains: Domains,
    /// Maximum block evaluations for the availability analysis.
    pub max_block_visits: usize,
    /// Maximum passes over the function before giving up.
    pub max_passes: usize,
    /// A phi is widened once it has changed this many times.
    pub widen_after: u32,
}

impl Default for ValueFactsConfig {
    fn default() -> Self {
        Self {
            domains: Domains::Product,
            max_block_visits: 50_000,
            max_passes: 64,
            widen_after: 3,
        }
    }
}

/// Work accounting, reported by the differential tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::midend) struct ValueFactsStats {
    /// Passes over the function until nothing changed.
    pub passes: usize,
    /// Phi updates that went through widening.
    pub widenings: usize,
}

/// Published result of one run.
#[derive(Debug, Clone)]
pub(in crate::midend) struct SsaValueFacts {
    /// Reuses the value-numbering outcome type: converged, out of budget, or
    /// unsupported input.
    pub outcome: NumberingOutcome,
    pub stats: ValueFactsStats,
    /// Dense by `SsaValueId`; `None` for a value whose width has no fact.
    facts: Vec<Option<ValueFacts>>,
}

impl SsaValueFacts {
    fn without_facts(outcome: NumberingOutcome) -> Self {
        Self {
            outcome,
            stats: ValueFactsStats::default(),
            facts: Vec::new(),
        }
    }

    /// What is known about every number the definition of `value` produces.
    /// `None` when there are no facts or the value is wider than 8 bytes;
    /// bottom when the analysis found the definition never produces a value.
    pub(in crate::midend) fn facts_of(&self, value: SsaValueId) -> Option<ValueFacts> {
        if self.outcome != NumberingOutcome::Converged {
            return None;
        }
        self.facts.get(value.0 as usize).copied().flatten()
    }
}

fn width_bits(size: u32) -> Option<u32> {
    (1..=8).contains(&size).then_some(size * 8)
}

/// Compute facts for the values of `ssa`, the scalar SSA of `pcode`, over the
/// CFG the SSA was built on.
pub(in crate::midend) fn compute_ssa_value_facts(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    config: &ValueFactsConfig,
) -> SsaValueFacts {
    let availability = match SsaAvailability::compute(
        pcode,
        ssa,
        successors,
        predecessors,
        config.max_block_visits,
    ) {
        Ok(availability) => availability,
        Err(outcome) => return SsaValueFacts::without_facts(outcome),
    };
    let finish = |facts: ValueFacts| facts.reduce().restrict(config.domains);

    // Inputs are unknown; every other value starts as "not produced yet".
    let mut facts: Vec<Option<ValueFacts>> = ssa
        .values
        .iter()
        .map(|value| width_bits(value.storage.size).map(ValueFacts::bottom))
        .collect();
    for &value in ssa.inputs.values() {
        if let Some(slot) = &mut facts[value.0 as usize] {
            *slot = ValueFacts::top(slot.bits());
        }
    }
    let mut phi_changes = vec![0u32; ssa.values.len()];
    let mut stats = ValueFactsStats::default();

    loop {
        stats.passes += 1;
        if stats.passes > config.max_passes {
            return SsaValueFacts::without_facts(NumberingOutcome::BudgetExhausted);
        }
        let mut changed = false;

        for &block in availability.reverse_postorder() {
            let Some(mut held) = availability.block_entry(block) else {
                continue;
            };

            for phi in ssa.phis.get(&(block as u32)).into_iter().flatten() {
                let Some(old) = facts[phi.output.0 as usize] else {
                    continue;
                };
                let bits = old.bits();
                // The caller edge into entry block 0 carries whatever the
                // caller left in the storage (`ValueFacts::top`), whether
                // represented explicitly as `SSA_ENTRY_PREDECESSOR` or
                // entered directly into block 0.
                let mut incoming = if block == 0 {
                    ValueFacts::top(bits)
                } else {
                    ValueFacts::bottom(bits)
                };
                for operand in &phi.operands {
                    let arriving = if operand.predecessor == SSA_ENTRY_PREDECESSOR {
                        ValueFacts::top(bits)
                    } else if availability.held_at_exit(operand.predecessor as usize, operand.value)
                    {
                        facts[operand.value.0 as usize].unwrap_or_else(|| ValueFacts::top(bits))
                    } else {
                        ValueFacts::top(bits)
                    };
                    incoming = incoming.join(&arriving);
                }
                let mut next = old.join(&incoming);
                let count = &mut phi_changes[phi.output.0 as usize];
                if *count >= config.widen_after {
                    next = next.widen(&old);
                }
                let next = finish(next);
                if next != old {
                    if *count >= config.widen_after {
                        stats.widenings += 1;
                    }
                    *count += 1;
                    facts[phi.output.0 as usize] = Some(next);
                    changed = true;
                }
            }
            availability.enter_block(&mut held, block, pcode, ssa);

            for (op_index, op) in pcode.blocks[block].ops.iter().enumerate() {
                let site = SsaOpSite {
                    block: block as u32,
                    op: op_index as u32,
                };
                if let (Some(output), Some(pieces)) = (&op.output, ssa.operation_outputs.get(&site))
                {
                    let whole = pieces.len() == 1
                        && pieces[0].byte_offset == 0
                        && ssa.values[pieces[0].value.0 as usize].storage.size == output.size;
                    let computed = if whole && !availability.is_opaque(block) {
                        operation_facts(&facts, &availability, &held, ssa, site, op)
                    } else {
                        None
                    };
                    for piece in pieces {
                        let Some(old) = facts[piece.value.0 as usize] else {
                            continue;
                        };
                        let produced = computed.unwrap_or_else(|| ValueFacts::top(old.bits()));
                        let next = finish(old.join(&produced));
                        if next != old {
                            facts[piece.value.0 as usize] = Some(next);
                            changed = true;
                        }
                    }
                }
                availability.step(&mut held, site, op, ssa);
            }
        }

        if !changed {
            break;
        }
    }

    SsaValueFacts {
        outcome: NumberingOutcome::Converged,
        stats,
        facts,
    }
}

/// The fact for the whole output of `op`, or `None` when it has no supported
/// width (the caller then treats every output piece as unknown).
fn operation_facts(
    facts: &[Option<ValueFacts>],
    availability: &SsaAvailability,
    held: &[u32],
    ssa: &NirScalarSsa,
    site: SsaOpSite,
    op: &PcodeOp,
) -> Option<ValueFacts> {
    let out_bits = width_bits(op.output.as_ref()?.size)?;
    let mut inputs = Vec::with_capacity(op.inputs.len());
    for (input_index, input) in op.inputs.iter().enumerate() {
        let Some(bits) = width_bits(input.size) else {
            return Some(ValueFacts::top(out_bits));
        };
        inputs.push(operand_facts(
            facts,
            availability,
            held,
            ssa,
            site,
            input_index,
            input,
            bits,
        ));
    }
    Some(transfer(op.opcode, &inputs, out_bits))
}

/// What an operand read at `site` may be.
#[allow(clippy::too_many_arguments)]
fn operand_facts(
    facts: &[Option<ValueFacts>],
    availability: &SsaAvailability,
    held: &[u32],
    ssa: &NirScalarSsa,
    site: SsaOpSite,
    input_index: usize,
    input: &Varnode,
    bits: u32,
) -> ValueFacts {
    if input.is_constant {
        return ValueFacts::constant(input.constant_val as u64, bits);
    }
    let pieces = ssa.operation_inputs.get(&SsaUseSite {
        block: site.block,
        op: site.op,
        input: input_index as u32,
    });
    match pieces.map(Vec::as_slice) {
        // One SSA value covering the whole operand, still in its storage.
        Some([piece])
            if piece.byte_offset == 0
                && ssa.values[piece.value.0 as usize].storage.size == input.size
                && availability.is_held(held, piece.value) =>
        {
            facts[piece.value.0 as usize].unwrap_or_else(|| ValueFacts::top(bits))
        }
        _ => ValueFacts::top(bits),
    }
}

/// Abstract semantics of the supported p-code operations. Anything else, and
/// any operand-width combination the opcode does not define, is unknown.
fn transfer(opcode: PcodeOpcode, ins: &[ValueFacts], out_bits: u32) -> ValueFacts {
    use PcodeOpcode::*;
    let top = ValueFacts::top(out_bits);
    let same_width = |n: usize| ins.len() == n && ins.iter().all(|v| v.bits() == out_bits);
    let comparison = ins.len() == 2 && ins[0].bits() == ins[1].bits();

    match opcode {
        Copy if same_width(1) => ins[0],
        IntZExt if ins.len() == 1 && ins[0].bits() < out_bits => ins[0].zext(out_bits),
        IntSExt if ins.len() == 1 && ins[0].bits() < out_bits => ins[0].sext(out_bits),
        IntAdd if same_width(2) => ins[0].add(&ins[1]),
        IntSub if same_width(2) => ins[0].sub(&ins[1]),
        IntMult if same_width(2) => ins[0].mul(&ins[1]),
        IntAnd | BoolAnd if same_width(2) => ins[0].and(&ins[1]),
        IntOr | BoolOr if same_width(2) => ins[0].or(&ins[1]),
        IntXor | BoolXor if same_width(2) => ins[0].xor(&ins[1]),
        // The boolean negation of p-code is `x ^ 1` on the whole byte.
        BoolNegate if same_width(1) => ins[0].xor(&ValueFacts::constant(1, out_bits)),
        IntNegate if same_width(1) => ins[0].not(),
        Int2Comp if same_width(1) => ins[0].neg(),
        // The count may have any width; only its value matters.
        IntLeft if ins.len() == 2 && ins[0].bits() == out_bits => ins[0].shl(&ins[1]),
        IntRight if ins.len() == 2 && ins[0].bits() == out_bits => ins[0].lshr(&ins[1]),
        IntSRight if ins.len() == 2 && ins[0].bits() == out_bits => ins[0].ashr(&ins[1]),
        IntEqual if comparison => ins[0].eq(&ins[1], out_bits),
        IntNotEqual if comparison => ins[0].ne(&ins[1], out_bits),
        IntLess if comparison => ins[0].ult(&ins[1], out_bits),
        IntLessEqual if comparison => ins[0].ule(&ins[1], out_bits),
        // Signed comparisons and the flag predicates are not modelled beyond
        // "a p-code boolean is 0 or 1".
        IntSLess | IntSLessEqual | IntCarry | IntSCarry | IntSBorrow if comparison => {
            if ins[0].is_bottom() || ins[1].is_bottom() {
                ValueFacts::bottom(out_bits)
            } else {
                ValueFacts::boolean(out_bits)
            }
        }
        PopCount if ins.len() == 1 => ins[0].popcount(out_bits),
        // SUBPIECE(x, k) drops the k least significant bytes, then truncates.
        SubPiece if ins.len() == 2 => match ins[1].as_constant() {
            Some(dropped)
                if dropped < u64::from(ins[0].bits() / 8)
                    && out_bits <= ins[0].bits() - 8 * dropped as u32 =>
            {
                let shifted = ins[0].lshr(&ValueFacts::constant(8 * dropped, ins[0].bits()));
                if out_bits == ins[0].bits() {
                    shifted
                } else {
                    shifted.reduce().trunc(out_bits)
                }
            }
            _ => top,
        },
        // PIECE(hi, lo) is `(hi << bits(lo)) | lo` in the wider width.
        Piece if ins.len() == 2 && ins[0].bits() + ins[1].bits() == out_bits => {
            let high = ins[0]
                .zext(out_bits)
                .reduce()
                .shl(&ValueFacts::constant(u64::from(ins[1].bits()), out_bits));
            high.reduce().or(&ins[1].zext(out_bits).reduce())
        }
        _ => top,
    }
}
