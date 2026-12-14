//! Affine recurrences and back-edge counts for natural loops over the scalar
//! SSA (research prototype, #1228).
//!
//! # What this is
//!
//! For each supported loop it reports which header phis step by a constant
//! per iteration, and, where a single compare against a constant controls
//! the only way out, how many times the back edge is taken. It **publishes
//! facts and rewrites nothing**: no pass calls it. See "Status".
//!
//! Loops come from the existing `LoopBody::identify_loops`; this is not a
//! second loop finder.
//!
//! # The two facts
//!
//! * [`Recurrence`]: on the `k`-th arrival at the header through the back
//!   edge since the loop was last entered from outside, the phi's storage
//!   holds `entry + k * step (mod 2^bits)`, where `entry` is what it held on
//!   that entry. `start` is `entry` when it is a known constant. Arithmetic is
//!   the machine's: it wraps, and `step` may be a "negative" two's-complement
//!   value. Nothing is assumed about signed overflow.
//! * [`TripFact`]: how often the back edge is taken per entry from outside.
//!   `Exact(n)` and `Endless` are only stated when one block is the loop's
//!   only exit and its test runs once per iteration; with other exits the
//!   count is `AtMost(n)`. A run that stops inside the loop (a fault, a call
//!   that does not return) is not a counterexample: the facts speak about
//!   runs that leave the loop or keep going round it.
//!
//! # Supported loops
//!
//! One latch, a header other than the entry block, no entry into the body
//! except through the header, no irreducible edge touching the body. Anything
//! else gets no facts.
//!
//! # How a step is recognised
//!
//! The latch operand of the header phi must be the phi plus a constant, built
//! from `COPY`, `INT_ADD` with a constant and `INT_SUB` of a constant, where
//! every link reads its operand while [`SsaAvailability`] says the storage
//! still holds it, and the last link is still held where the latch ends. A
//! call between the increment and the back edge therefore ends the chain, as
//! does any definition in a block with an instruction-local branch (such a
//! definition is never held).
//!
//! # How a count is derived
//!
//! The exit test must be `x CMP c` or `c CMP x` with `x` on the chain and `c`
//! a constant, feeding the `CBRANCH` of the only exiting block, which must
//! dominate the latch (so it runs on every trip). With a constant start the
//! count is the first `k` at which the test says "leave", found by the closed
//! forms in [`solve_backedge_count`] or, failing those, by stepping the
//! recurrence within a budget. A test that can never say "leave" makes the
//! loop [`TripFact::Endless`].
//!
//! # Status
//!
//! Analysis-only with no consumer, and **no decompiler-quality claim**:
//! nothing here was measured on a corpus row. The solver is checked against
//! brute force for every input at small widths, the loop facts against the
//! concrete interpreter in `ssa_test_support`.

use crate::midend::HashMap;
use std::collections::BTreeSet;

use fission_midend_core::ir::{
    NirScalarSsa, SsaOpSite, SsaUseSite, SsaValueDefinition, SsaValueId,
};
use fission_pcode_ir::block_cfg::{
    block_terminator_op, build_address_to_index_map, build_layout_fallthrough_map,
    resolve_branch_target_index,
};
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

use super::ssa_value_facts::SsaValueFacts;
use super::ssa_value_numbering::{NumberingOutcome, SsaAvailability};
use crate::midend::structuring::loop_analysis::LoopBody;
use crate::midend::structuring::{CfgAnalysis, DomTree};

#[cfg(test)]
mod tests;

/// A header phi that steps by a constant on every trip round the loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::midend) struct Recurrence {
    /// The header phi.
    pub value: SsaValueId,
    pub bits: u32,
    /// Added per back-edge traversal, modulo `2^bits`.
    pub step: u64,
    /// The value on entry from outside the loop, when it is a known constant.
    pub start: Option<u64>,
}

/// How often the back edge is taken each time the loop is entered from outside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::midend) enum TripFact {
    /// Nothing is claimed.
    Unknown,
    /// Exactly this many times, then control leaves the loop.
    Exact(u64),
    /// At most this many times; the loop has other ways out.
    AtMost(u64),
    /// Control never leaves the loop.
    Endless,
}

/// Facts about one supported loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::midend) struct LoopFacts {
    pub header: u32,
    pub latch: u32,
    /// Blocks of the loop, ascending, header included.
    pub body: Vec<u32>,
    pub recurrences: Vec<Recurrence>,
    pub trip: TripFact,
}

/// Knobs for [`compute_loop_recurrences`].
#[derive(Debug, Clone)]
pub(in crate::midend) struct RecurrenceConfig {
    /// Maximum block evaluations for the availability analysis.
    pub max_block_visits: usize,
    /// Maximum recurrence steps simulated when no closed form applies.
    pub simulation_budget: u64,
}

impl Default for RecurrenceConfig {
    fn default() -> Self {
        Self {
            max_block_visits: 50_000,
            simulation_budget: 4096,
        }
    }
}

/// Published result of one run.
#[derive(Debug, Clone)]
pub(in crate::midend) struct LoopRecurrences {
    /// Converged, out of budget, or unsupported input.
    pub outcome: NumberingOutcome,
    loops: Vec<LoopFacts>,
}

impl LoopRecurrences {
    /// Facts for the supported loops, ordered by header. Empty when the
    /// analysis did not converge.
    pub(in crate::midend) fn loops(&self) -> &[LoopFacts] {
        if self.outcome != NumberingOutcome::Converged {
            return &[];
        }
        &self.loops
    }
}

// ---------------------------------------------------------------- solver

/// The comparisons an exit test may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::midend) enum Compare {
    Ult,
    Ule,
    Slt,
    Sle,
    Eq,
    Ne,
}

/// `x CMP bound` (or `bound CMP x`), where `x` is the recurrence plus `offset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::midend) struct ExitTest {
    pub compare: Compare,
    /// `true` for `x CMP bound`, `false` for `bound CMP x`.
    pub recurrence_on_left: bool,
    pub bound: u64,
    /// Added to the recurrence before the compare, modulo `2^bits`.
    pub offset: u64,
    /// `true` when the loop continues while the compare holds.
    pub stay_when_true: bool,
}

/// What the solver can say about a recurrence under an exit test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::midend) enum Solved {
    /// The test first says "leave" on arrival `k` (0 is the entry itself).
    Leaves(u64),
    /// The test never says "leave".
    Never,
    Unknown,
}

fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

impl ExitTest {
    /// Does the loop continue when the recurrence (before `offset`) is `value`?
    pub(in crate::midend) fn stays(&self, value: u64, bits: u32) -> bool {
        let m = mask(bits);
        let x = value.wrapping_add(self.offset) & m;
        let bound = self.bound & m;
        let (a, b) = if self.recurrence_on_left {
            (x, bound)
        } else {
            (bound, x)
        };
        let signed = |v: u64| ((v << (64 - bits)) as i64) >> (64 - bits);
        let holds = match self.compare {
            Compare::Ult => a < b,
            Compare::Ule => a <= b,
            Compare::Slt => signed(a) < signed(b),
            Compare::Sle => signed(a) <= signed(b),
            Compare::Eq => a == b,
            Compare::Ne => a != b,
        };
        holds == self.stay_when_true
    }
}

/// The first arrival `k >= 0` at which `test` says "leave" for the sequence
/// `start + k * step (mod 2^bits)`.
///
/// Closed forms are tried first; each is exact under the stated no-wrap
/// condition and declines otherwise. Then the sequence is stepped for at most
/// `budget` arrivals; it repeats after `2^bits / gcd(step, 2^bits)` arrivals,
/// so reaching that without leaving proves it never does.
pub(in crate::midend) fn solve_backedge_count(
    start: u64,
    step: u64,
    test: &ExitTest,
    bits: u32,
    budget: u64,
) -> Solved {
    if !(1..=64).contains(&bits) {
        return Solved::Unknown;
    }
    let m = mask(bits);
    let (start, step) = (start & m, step & m);
    if let Some(solved) = closed_form(start, step, test, bits) {
        return solved;
    }
    // Period of the sequence: 2^bits / gcd(step, 2^bits); 1 when it stands still.
    let period: u128 = if step == 0 {
        1
    } else {
        (1u128 << bits) >> step.trailing_zeros()
    };
    let mut value = start;
    let mut k = 0u64;
    loop {
        if !test.stays(value, bits) {
            return Solved::Leaves(k);
        }
        k += 1;
        if u128::from(k) >= period {
            return Solved::Never;
        }
        if k > budget {
            return Solved::Unknown;
        }
        value = value.wrapping_add(step) & m;
    }
}

/// Exact answers that do not depend on stepping. `None` means "no closed form
/// applies", never "unknown result".
fn closed_form(start: u64, step: u64, test: &ExitTest, bits: u32) -> Option<Solved> {
    let m = mask(bits);
    let sign = 1u64 << (bits - 1);
    let x0 = start.wrapping_add(test.offset) & m;
    let bound = test.bound & m;

    match test.compare {
        // Leaving on equality, or staying while different: solve
        // `x0 + k * step == bound (mod 2^bits)` for the least k.
        Compare::Ne | Compare::Eq => {
            let stay_while_different = (test.compare == Compare::Ne) == test.stay_when_true;
            if !stay_while_different {
                // Stays only while equal: leaves at once unless it starts
                // equal, and then leaves after one step unless it stands still.
                return Some(if x0 != bound {
                    Solved::Leaves(0)
                } else if step == 0 {
                    Solved::Never
                } else {
                    Solved::Leaves(1)
                });
            }
            let distance = bound.wrapping_sub(x0) & m;
            if distance == 0 {
                return Some(Solved::Leaves(0));
            }
            if step == 0 {
                return Some(Solved::Never);
            }
            // step = 2^t * odd. Solvable iff 2^t divides the distance; then
            // k = (distance / 2^t) * odd^-1 modulo 2^(bits - t).
            let t = step.trailing_zeros();
            if distance.trailing_zeros() < t {
                return Some(Solved::Never);
            }
            let reduced_bits = bits - t;
            let reduced_mask = mask(reduced_bits);
            let odd = (step >> t) & reduced_mask;
            let k = (distance >> t).wrapping_mul(inverse_odd(odd)) & reduced_mask;
            Some(Solved::Leaves(k))
        }
        Compare::Ult | Compare::Ule | Compare::Slt | Compare::Sle => {
            // Signed compares become unsigned by flipping the sign bit of
            // both sides, which is adding 2^(bits-1) to the whole sequence.
            let signed = matches!(test.compare, Compare::Slt | Compare::Sle);
            let (x0, bound) = if signed {
                (x0 ^ sign, bound ^ sign)
            } else {
                (x0, bound)
            };
            let inclusive = matches!(test.compare, Compare::Ule | Compare::Sle);
            if !test.stay_when_true {
                return None;
            }
            if test.recurrence_on_left {
                // Stay while x < limit, counting up without wrapping first.
                let limit = if inclusive {
                    if bound == m {
                        return None;
                    }
                    bound + 1
                } else {
                    bound
                };
                if x0 >= limit {
                    return Some(Solved::Leaves(0));
                }
                if step == 0 || step >= sign {
                    return None;
                }
                // The last staying value is below `limit`; one more step must
                // not pass the top of the width.
                if u128::from(limit - 1) + u128::from(step) > u128::from(m) {
                    return None;
                }
                Some(Solved::Leaves((limit - x0).div_ceil(step)))
            } else {
                // Stay while limit < x, counting down without wrapping first.
                let limit = if inclusive {
                    if bound == 0 {
                        return None;
                    }
                    bound - 1
                } else {
                    bound
                };
                if x0 <= limit {
                    return Some(Solved::Leaves(0));
                }
                let down = step.wrapping_neg() & m;
                if step == 0 || down >= sign {
                    return None;
                }
                // The last staying value is above `limit`; one more step down
                // must not pass zero.
                if u128::from(limit) + 1 < u128::from(down) {
                    return None;
                }
                Some(Solved::Leaves((x0 - limit).div_ceil(down)))
            }
        }
    }
}

/// Multiplicative inverse of an odd number modulo 2^64 (Newton iteration;
/// each round doubles the number of correct low bits).
fn inverse_odd(odd: u64) -> u64 {
    let mut inverse = odd;
    for _ in 0..6 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(odd.wrapping_mul(inverse)));
    }
    inverse
}

// ---------------------------------------------------------------- driver

/// A compare inside the loop between a chain value and a constant.
#[derive(Clone, Copy)]
struct RecordedTest {
    phi: SsaValueId,
    compare: Compare,
    recurrence_on_left: bool,
    bound: u64,
    offset: u64,
    bits: u32,
}

/// A value known to be `phi + offset` this iteration.
#[derive(Clone, Copy)]
struct Affine {
    phi: SsaValueId,
    offset: u64,
}

fn width_bits(size: u32) -> Option<u32> {
    (1..=8).contains(&size).then_some(size * 8)
}

struct Walker<'a> {
    pcode: &'a PcodeFunction,
    ssa: &'a NirScalarSsa,
    availability: &'a SsaAvailability,
    facts: &'a SsaValueFacts,
}

impl Walker<'_> {
    /// The single SSA value an operand reads, if it covers the whole operand
    /// and its storage still holds it.
    fn whole_held(&self, held: &[u32], site: SsaOpSite, index: usize) -> Option<SsaValueId> {
        let input = &self.pcode.blocks[site.block as usize].ops[site.op as usize].inputs[index];
        let pieces = self.ssa.operation_inputs.get(&SsaUseSite {
            block: site.block,
            op: site.op,
            input: index as u32,
        })?;
        let [piece] = pieces.as_slice() else {
            return None;
        };
        (piece.byte_offset == 0
            && self.ssa.values[piece.value.0 as usize].storage.size == input.size
            && self.availability.is_held(held, piece.value))
        .then_some(piece.value)
    }

    /// The constant an operand is known to be.
    fn constant(&self, held: &[u32], site: SsaOpSite, index: usize) -> Option<u64> {
        let input = &self.pcode.blocks[site.block as usize].ops[site.op as usize].inputs[index];
        let bits = width_bits(input.size)?;
        if input.is_constant {
            return Some(input.constant_val as u64 & mask(bits));
        }
        let value = self.whole_held(held, site, index)?;
        self.facts.facts_of(value)?.as_constant()
    }

    /// The single SSA value an operation writes, if it is the whole output.
    fn whole_output(&self, site: SsaOpSite, output: &Varnode) -> Option<SsaValueId> {
        let [piece] = self.ssa.operation_outputs.get(&site)?.as_slice() else {
            return None;
        };
        (piece.byte_offset == 0
            && self.ssa.values[piece.value.0 as usize].storage.size == output.size)
            .then_some(piece.value)
    }
}

fn dominates(idom: &[Option<usize>], dominator: usize, mut block: usize) -> bool {
    loop {
        if block == dominator {
            return true;
        }
        match idom.get(block).copied().flatten() {
            Some(parent) if parent != block => block = parent,
            _ => return false,
        }
    }
}

/// Compute recurrence and trip facts for the loops of `pcode`.
///
/// `ssa`, `successors`, `predecessors` and `idom` must belong together (the
/// SSA builder returns the last three's inputs and outputs); `facts` must be
/// the value facts of the same SSA.
pub(in crate::midend) fn compute_loop_recurrences(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    idom: &[Option<usize>],
    facts: &SsaValueFacts,
    config: &RecurrenceConfig,
) -> LoopRecurrences {
    let without = |outcome| LoopRecurrences {
        outcome,
        loops: Vec::new(),
    };
    if idom.len() != pcode.blocks.len() {
        return without(NumberingOutcome::Unsupported(
            "CFG does not match the function",
        ));
    }
    if facts.outcome != NumberingOutcome::Converged {
        return without(facts.outcome);
    }
    let availability = match SsaAvailability::compute(
        pcode,
        ssa,
        successors,
        predecessors,
        config.max_block_visits,
    ) {
        Ok(availability) => availability,
        Err(outcome) => return without(outcome),
    };
    let walker = Walker {
        pcode,
        ssa,
        availability: &availability,
        facts,
    };

    let dom_tree = DomTree::analyze(successors, predecessors);
    let cfg_analysis = CfgAnalysis::analyze(successors, predecessors);
    let irreducible = cfg_analysis.irreducible_edges(&dom_tree);
    let bodies = LoopBody::identify_loops(successors, predecessors, &cfg_analysis, &irreducible);
    let address_to_index = build_address_to_index_map(pcode);
    let layout = build_layout_fallthrough_map(pcode);

    let mut loops = Vec::new();
    for candidate in &bodies {
        let [latch] = candidate.tails[..] else {
            continue;
        };
        let header = candidate.head;
        let body: BTreeSet<usize> = candidate.body.iter().copied().collect();
        // The entry block is also entered by the caller, which is not a CFG
        // edge; a block the entry cannot reach has no SSA.
        if header == 0 || availability.block_entry(header).is_none() {
            continue;
        }
        if !body.contains(&header) || !body.contains(&latch) {
            continue;
        }
        let side_entry = body.iter().any(|&block| {
            block != header && predecessors[block].iter().any(|pred| !body.contains(pred))
        });
        let touches_irreducible = irreducible
            .iter()
            .any(|(from, to)| body.contains(from) || body.contains(to));
        if side_entry || touches_irreducible {
            continue;
        }

        // ---- chain: values that are `phi + constant` this iteration ----------
        let mut affine: HashMap<SsaValueId, Affine> = HashMap::default();
        for phi in ssa.phis.get(&(header as u32)).into_iter().flatten() {
            if width_bits(phi.storage.size).is_some() {
                affine.insert(
                    phi.output,
                    Affine {
                        phi: phi.output,
                        offset: 0,
                    },
                );
            }
        }
        // Compare results whose operands are a chain value and a constant.
        let mut tests: HashMap<SsaValueId, RecordedTest> = HashMap::default();
        for &block in availability.reverse_postorder() {
            if !body.contains(&block) {
                continue;
            }
            let Some(mut held) = availability.block_entry(block) else {
                continue;
            };
            availability.enter_block(&mut held, block, pcode, ssa);
            for (op_index, op) in pcode.blocks[block].ops.iter().enumerate() {
                let site = SsaOpSite {
                    block: block as u32,
                    op: op_index as u32,
                };
                // No special case for blocks with instruction-local branches:
                // nothing they write is ever held, so nothing they write can
                // be read by a later link, the latch, or the exit branch.
                record_link(&walker, &held, site, op, &mut affine, &mut tests);
                availability.step(&mut held, site, op, ssa);
            }
        }

        // ---- recurrences: the latch brings back `phi + step` ---------------
        let mut recurrences = Vec::new();
        for phi in ssa.phis.get(&(header as u32)).into_iter().flatten() {
            let Some(bits) = width_bits(phi.storage.size) else {
                continue;
            };
            let Some(back) = phi
                .operands
                .iter()
                .find(|operand| operand.predecessor as usize == latch)
            else {
                continue;
            };
            let Some(link) = affine.get(&back.value) else {
                continue;
            };
            if link.phi != phi.output || !availability.held_at_exit(latch, back.value) {
                continue;
            }
            // The entry value: every edge from outside brings the same constant.
            let mut start: Option<Option<u64>> = None;
            for operand in &phi.operands {
                if operand.predecessor as usize == latch {
                    continue;
                }
                let arriving = availability
                    .held_at_exit(operand.predecessor as usize, operand.value)
                    .then(|| facts.facts_of(operand.value))
                    .flatten()
                    .and_then(|fact| fact.as_constant());
                start = Some(match start {
                    None => arriving,
                    Some(previous) if previous == arriving => arriving,
                    Some(_) => None,
                });
            }
            recurrences.push(Recurrence {
                value: phi.output,
                bits,
                step: link.offset & mask(bits),
                start: start.flatten(),
            });
        }
        recurrences.sort_by_key(|recurrence| recurrence.value);

        // ---- trip count: one test, at the only way out ----------------------
        let trip = trip_fact(
            &walker,
            &TripInput {
                successors,
                idom,
                body: &body,
                latch,
                address_to_index: &address_to_index,
                layout: &layout,
                recurrences: &recurrences,
                tests: &tests,
                budget: config.simulation_budget,
            },
        );

        loops.push(LoopFacts {
            header: header as u32,
            latch: latch as u32,
            body: body.iter().map(|&block| block as u32).collect(),
            recurrences,
            trip,
        });
    }
    loops.sort_by_key(|facts| facts.header);

    LoopRecurrences {
        outcome: NumberingOutcome::Converged,
        loops,
    }
}

/// Extend the chain, or record a compare, for one operation in the loop.
fn record_link(
    walker: &Walker<'_>,
    held: &[u32],
    site: SsaOpSite,
    op: &PcodeOp,
    affine: &mut HashMap<SsaValueId, Affine>,
    tests: &mut HashMap<SsaValueId, RecordedTest>,
) {
    let Some(output) = &op.output else { return };
    let Some(out_value) = walker.whole_output(site, output) else {
        return;
    };
    let on_chain = |index: usize| {
        walker
            .whole_held(held, site, index)
            .and_then(|value| affine.get(&value).copied())
    };

    let compare = match op.opcode {
        PcodeOpcode::IntLess => Some(Compare::Ult),
        PcodeOpcode::IntLessEqual => Some(Compare::Ule),
        PcodeOpcode::IntSLess => Some(Compare::Slt),
        PcodeOpcode::IntSLessEqual => Some(Compare::Sle),
        PcodeOpcode::IntEqual => Some(Compare::Eq),
        PcodeOpcode::IntNotEqual => Some(Compare::Ne),
        _ => None,
    };
    if let Some(compare) = compare {
        if op.inputs.len() != 2 || op.inputs[0].size != op.inputs[1].size {
            return;
        }
        let Some(bits) = width_bits(op.inputs[0].size) else {
            return;
        };
        let shape = match (on_chain(0), walker.constant(held, site, 1)) {
            (Some(link), Some(bound)) => Some((link, true, bound)),
            _ => match (walker.constant(held, site, 0), on_chain(1)) {
                (Some(bound), Some(link)) => Some((link, false, bound)),
                _ => None,
            },
        };
        if let Some((link, on_left, bound)) = shape {
            tests.insert(
                out_value,
                RecordedTest {
                    phi: link.phi,
                    compare,
                    recurrence_on_left: on_left,
                    bound,
                    offset: link.offset,
                    bits,
                },
            );
        }
        return;
    }

    let Some(bits) = width_bits(output.size) else {
        return;
    };
    let same_width = op.inputs.iter().all(|input| input.size == output.size);
    let link = match op.opcode {
        PcodeOpcode::Copy if op.inputs.len() == 1 && same_width => on_chain(0),
        PcodeOpcode::IntAdd if op.inputs.len() == 2 && same_width => {
            match (on_chain(0), walker.constant(held, site, 1)) {
                (Some(link), Some(c)) => Some(Affine {
                    phi: link.phi,
                    offset: link.offset.wrapping_add(c),
                }),
                _ => match (walker.constant(held, site, 0), on_chain(1)) {
                    (Some(c), Some(link)) => Some(Affine {
                        phi: link.phi,
                        offset: link.offset.wrapping_add(c),
                    }),
                    _ => None,
                },
            }
        }
        PcodeOpcode::IntSub if op.inputs.len() == 2 && same_width => {
            match (on_chain(0), walker.constant(held, site, 1)) {
                (Some(link), Some(c)) => Some(Affine {
                    phi: link.phi,
                    offset: link.offset.wrapping_sub(c),
                }),
                _ => None,
            }
        }
        _ => None,
    };
    if let Some(link) = link {
        affine.insert(
            out_value,
            Affine {
                phi: link.phi,
                offset: link.offset & mask(bits),
            },
        );
    }
}

struct TripInput<'a> {
    successors: &'a [Vec<usize>],
    idom: &'a [Option<usize>],
    body: &'a BTreeSet<usize>,
    latch: usize,
    address_to_index: &'a rustc_hash::FxHashMap<u64, usize>,
    layout: &'a [Option<usize>],
    recurrences: &'a [Recurrence],
    tests: &'a HashMap<SsaValueId, RecordedTest>,
    budget: u64,
}

fn trip_fact(walker: &Walker<'_>, input: &TripInput<'_>) -> TripFact {
    let body = input.body;
    // Blocks that can leave the loop: an edge to outside, or no way on at all
    // (a return, an indirect branch, the end of the function).
    let exiting: Vec<usize> = body
        .iter()
        .copied()
        .filter(|&block| {
            let succs = &input.successors[block];
            succs.is_empty() || succs.iter().any(|succ| !body.contains(succ))
        })
        .collect();
    let solved: Vec<Solved> = exiting
        .iter()
        .filter_map(|&block| solve_block_test(walker, input, block))
        .collect();

    if let ([_], [only]) = (exiting.as_slice(), solved.as_slice()) {
        // The test is the only way out and runs once per iteration.
        return match only {
            Solved::Leaves(count) => TripFact::Exact(*count),
            Solved::Never => TripFact::Endless,
            Solved::Unknown => TripFact::Unknown,
        };
    }
    // Other exits exist. Each solved test still stops the loop by its own
    // count, whatever the others do, so the smallest one bounds the trips.
    solved
        .iter()
        .filter_map(|solved| match solved {
            Solved::Leaves(count) => Some(*count),
            _ => None,
        })
        .min()
        .map_or(TripFact::Unknown, TripFact::AtMost)
}

/// The count implied by the exit test of `block`, if it has a supported one
/// that runs exactly once per iteration.
fn solve_block_test(walker: &Walker<'_>, input: &TripInput<'_>, block: usize) -> Option<Solved> {
    let pcode = walker.pcode;
    let body = input.body;
    let ops = &pcode.blocks[block].ops;
    let terminator = block_terminator_op(&pcode.blocks[block])?;
    let last = ops.last()?;
    if !std::ptr::eq(terminator, last)
        || terminator.opcode != PcodeOpcode::CBranch
        || terminator.inputs.len() != 2
        || walker.availability.is_opaque(block)
    {
        return None;
    }
    // At least once per iteration: on every path round the loop. It may run
    // more than once if it sits in an inner loop, but a chain value does not
    // change there (it would pass through the inner loop's own phi and leave
    // the chain), so every run in one iteration decides the same way.
    if !dominates(input.idom, block, input.latch) {
        return None;
    }
    let taken = resolve_branch_target_index(
        pcode,
        input.address_to_index,
        block,
        terminator,
        &terminator.inputs[0],
    )?;
    let fall = input.layout[block]?;
    let stay_when_taken = match (body.contains(&taken), body.contains(&fall)) {
        (true, false) => true,
        (false, true) => false,
        _ => return None,
    };

    // The condition must be a recorded compare, still held at the branch.
    let site = SsaOpSite {
        block: block as u32,
        op: (ops.len() - 1) as u32,
    };
    let mut held = walker.availability.block_entry(block)?;
    walker
        .availability
        .enter_block(&mut held, block, pcode, walker.ssa);
    for (op_index, op) in ops.iter().enumerate().take(ops.len() - 1) {
        let at = SsaOpSite {
            block: block as u32,
            op: op_index as u32,
        };
        walker.availability.step(&mut held, at, op, walker.ssa);
    }
    let condition = walker.whole_held(&held, site, 1)?;
    let recorded = input.tests.get(&condition)?;
    // The compare itself must be evaluated inside the loop, this iteration.
    match walker.ssa.values[condition.0 as usize].definition {
        SsaValueDefinition::Operation(def) if body.contains(&(def.block as usize)) => {}
        _ => return None,
    }
    let recurrence = input
        .recurrences
        .iter()
        .find(|recurrence| recurrence.value == recorded.phi)?;
    if recurrence.bits != recorded.bits {
        return None;
    }
    let start = recurrence.start?;
    let test = ExitTest {
        compare: recorded.compare,
        recurrence_on_left: recorded.recurrence_on_left,
        bound: recorded.bound,
        offset: recorded.offset,
        // A p-code CBRANCH is taken when the condition is non-zero.
        stay_when_true: stay_when_taken,
    };
    Some(solve_backedge_count(
        start,
        recurrence.step,
        &test,
        recorded.bits,
        input.budget,
    ))
}
