//! Whether the second return register carries half of the result, on an ABI
//! where it is a scratch register too.
//!
//! Such a register is written at most returns: `idiv` leaves its remainder
//! there, `pop` releases a stack slot into it, a flag is computed through it.
//! What sets half of a result apart is that its instruction has no other use.
//! Moving the stack pointer is one, even where `leave` then sets it anew.
use super::*;
use predicate_matching::varnodes_overlap;

/// Whether the instruction that last writes `second` before the `ret` at
/// `term_idx` is there for the caller: this function uses neither the register
/// nor anything else the instruction makes -- another register, a flag, the
/// stack pointer, `first_def`'s half -- and the body has no effect left to
/// make after it.
pub(super) fn is_written_for_the_caller(
    ops: &[PcodeOp],
    term_idx: usize,
    first_def: usize,
    second: &Varnode,
    is_stack_pointer: impl Fn(&Varnode) -> bool,
) -> bool {
    let Some(last) = last_write(&ops[..term_idx], second) else {
        return false;
    };
    let elsewhere = |op: &PcodeOp| op.address != ops[last].address;
    let start = ops[..last]
        .iter()
        .rposition(elsewhere)
        .map_or(0, |idx| idx + 1);
    let end = (last..term_idx)
        .find(|&idx| elsewhere(&ops[idx]))
        .unwrap_or(term_idx);
    let rest = &ops[end..=term_idx];
    let mut products = ops[start..end]
        .iter()
        .filter_map(|op| op.output.as_ref())
        .filter(|output| is_register_space_id(output.space_id));
    !(start..end).contains(&first_def)
        && !ops[start..=term_idx].iter().any(has_an_effect)
        && products
            .all(|product| !is_stack_pointer(product) && !is_read_before_overwritten(rest, product))
}

/// What `ops` leave in `register`, when moves and extensions alone put it
/// there: the register or constant it comes from, unwritten in `ops`, and the
/// extensions it goes through, each as the size it widens to and whether by
/// the sign.
pub(super) fn moved_from(
    ops: &[PcodeOp],
    register: &Varnode,
) -> Option<(Varnode, Vec<(u32, bool)>)> {
    let mut value = register.clone();
    let mut extensions = Vec::new();
    let mut end = ops.len();
    while !value.is_constant {
        let Some(at) = last_write(&ops[..end], &value) else {
            if !is_register_space_id(value.space_id) {
                return None;
            }
            break;
        };
        let op = &ops[at];
        if op.output.as_ref() != Some(&value) {
            return None;
        }
        match (op.opcode, op.inputs.as_slice()) {
            (PcodeOpcode::Copy, [_]) => {}
            (PcodeOpcode::IntZExt, [_]) => extensions.push((value.size, false)),
            (PcodeOpcode::IntSExt, [_]) => extensions.push((value.size, true)),
            (PcodeOpcode::IntXor | PcodeOpcode::IntSub, [lhs, rhs]) if lhs == rhs => {
                value = Varnode::constant(0, value.size);
                break;
            }
            _ => return None,
        }
        value = op.inputs[0].clone();
        end = at;
    }
    extensions.reverse();
    Some((value, extensions))
}

/// Whether `register` holds zero at the end of `ops`. A cleared scratch
/// register (`-fzero-call-used-regs`) and a zero half look the same.
pub(super) fn is_zeroed(ops: &[PcodeOp], register: &Varnode) -> bool {
    let Some(mut idx) = last_write(ops, register) else {
        return false;
    };
    let mut written = register;
    // `xor edx, edx` extends its zero to the full register.
    if let (PcodeOpcode::IntZExt, [narrow]) = (ops[idx].opcode, ops[idx].inputs.as_slice())
        && ops[idx].output.as_ref() == Some(register)
        && let Some(narrow_idx) = last_write(&ops[..idx], narrow)
    {
        (idx, written) = (narrow_idx, narrow);
    }
    ops[idx].output.as_ref() == Some(written)
        && match (ops[idx].opcode, ops[idx].inputs.as_slice()) {
            (PcodeOpcode::Copy, [value]) => value.is_constant && value.constant_val == 0,
            (PcodeOpcode::IntXor | PcodeOpcode::IntSub, [lhs, rhs]) => lhs == rhs,
            _ => false,
        }
}

pub(super) fn last_write(ops: &[PcodeOp], register: &Varnode) -> Option<usize> {
    ops.iter().rposition(|op| {
        op.output
            .as_ref()
            .is_some_and(|output| varnodes_overlap(output, register))
    })
}

fn has_an_effect(op: &PcodeOp) -> bool {
    matches!(
        op.opcode,
        PcodeOpcode::Store | PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
    )
}

fn is_read_before_overwritten(ops: &[PcodeOp], register: &Varnode) -> bool {
    let overwrites = |output: &Varnode| {
        varnodes_overlap(output, register)
            && output.offset <= register.offset
            && register.offset + u64::from(register.size) <= output.offset + u64::from(output.size)
    };
    for op in ops {
        if op
            .inputs
            .iter()
            .any(|input| varnodes_overlap(input, register))
        {
            return true;
        }
        if op.output.as_ref().is_some_and(overwrites) {
            return false;
        }
    }
    false
}
