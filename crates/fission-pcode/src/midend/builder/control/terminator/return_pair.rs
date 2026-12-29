//! Whether two return-register definitions that reach a `ret` are the halves
//! of one wide result, or leftovers the compiler computed for something else.
use super::*;

/// A return-register definition: its op index in the block and its output.
pub(super) type ReturnHalf = (usize, Varnode);

/// Whether either definition is something other than half of the result.
///
/// A half is left alone until the `ret`. The one read a wide result needs is
/// the carry or borrow of its low half, on an ISA without carry flags. A
/// register that received a memory address from the instruction that used it
/// is an advanced pointer, not a result.
pub(super) fn either_half_is_scratch(
    ops: &[PcodeOp],
    term_idx: usize,
    low: &ReturnHalf,
    high: &ReturnHalf,
) -> bool {
    if [low, high]
        .iter()
        .any(|half| is_pointer_write_back(ops, half.0))
    {
        return true;
    }
    let low_is_read = (low.0 + 1..term_idx)
        .any(|idx| reads(&ops[idx], &low.1) && !is_carry_into(ops, low, idx, high.0));
    low_is_read
        || ops[high.0 + 1..term_idx]
            .iter()
            .any(|op| reads(op, &high.1))
}

fn overlaps(a: &Varnode, b: &Varnode) -> bool {
    !a.is_constant
        && !b.is_constant
        && a.space_id == b.space_id
        && PreviewBuilder::varnode_ranges_overlap(a.offset, a.size, b.offset, b.size)
}

fn reads(op: &PcodeOp, vn: &Varnode) -> bool {
    op.inputs.iter().any(|input| overlaps(input, vn))
}

fn same_value(a: &Varnode, b: &Varnode) -> bool {
    if a.is_constant || b.is_constant {
        return a.is_constant && b.is_constant && a.constant_val == b.constant_val;
    }
    (a.space_id, a.offset, a.size) == (b.space_id, b.offset, b.size)
}

/// Whether the compare at `cmp_idx` is the carry out of the addition (or the
/// borrow out of the subtraction) that made `low`, and that bit is then added
/// to or subtracted from what becomes the high half.
fn is_carry_into(ops: &[PcodeOp], low: &ReturnHalf, cmp_idx: usize, high_idx: usize) -> bool {
    let cmp = &ops[cmp_idx];
    let (PcodeOpcode::IntLess, [lhs, rhs]) = (cmp.opcode, cmp.inputs.as_slice()) else {
        return false;
    };
    let def = &ops[low.0];
    let carry_or_borrow = match def.opcode {
        // `sum < addend`
        PcodeOpcode::IntAdd => {
            same_value(lhs, &low.1) && def.inputs.iter().any(|addend| same_value(addend, rhs))
        }
        // `minuend < difference`
        PcodeOpcode::IntSub => {
            same_value(rhs, &low.1) && def.inputs.first().is_some_and(|x| same_value(x, lhs))
        }
        _ => false,
    };
    carry_or_borrow && reaches_through_arithmetic(ops, cmp_idx, high_idx)
}

/// Whether the value made at `from` is an operand of an addition or
/// subtraction on the way to the definition at `to`.
fn reaches_through_arithmetic(ops: &[PcodeOp], from: usize, to: usize) -> bool {
    let Some(start) = ops[from].output.clone() else {
        return false;
    };
    if to <= from {
        return false;
    }
    // Each value that depends on `start`, and whether arithmetic used it.
    let mut dependents = vec![(start, false)];
    for op in &ops[from + 1..=to] {
        propagate(&mut dependents, op);
    }
    ops[to].output.as_ref().is_some_and(|high| {
        dependents
            .iter()
            .any(|(vn, summed)| *summed && same_value(vn, high))
    })
}

/// Carry the dependents across `op`: its output replaces what it overwrites,
/// and depends on the compare where one of its inputs does.
fn propagate(dependents: &mut Vec<(Varnode, bool)>, op: &PcodeOp) {
    let Some(output) = op.output.as_ref() else {
        return;
    };
    let used = dependents
        .iter()
        .filter(|(vn, _)| reads(op, vn))
        .map(|&(_, summed)| summed)
        .max();
    dependents.retain(|(vn, _)| !overlaps(vn, output));
    if let Some(summed) = used {
        let arithmetic = matches!(op.opcode, PcodeOpcode::IntAdd | PcodeOpcode::IntSub);
        dependents.push((output.clone(), summed || arithmetic));
    }
}

/// Whether the register defined at `def_idx` holds the address its own
/// instruction loaded from or stored to (PowerPC `lwzu`, `stwu`).
fn is_pointer_write_back(ops: &[PcodeOp], def_idx: usize) -> bool {
    let def = &ops[def_idx];
    if def.opcode == PcodeOpcode::Load {
        return false;
    }
    let copied = def
        .inputs
        .first()
        .filter(|_| def.opcode == PcodeOpcode::Copy);
    ops.iter()
        .filter(|op| {
            op.address == def.address && matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::Store)
        })
        .filter_map(|op| op.inputs.get(1))
        .any(|address| {
            def.output
                .as_ref()
                .is_some_and(|out| same_value(address, out))
                || copied.is_some_and(|source| same_value(address, source))
        })
}
