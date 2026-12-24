//! What a SLEIGH user operation (`CALLOTHER`) may do beyond computing the
//! output its p-code declares.
//!
//! A user operation of neither class is taken for a call: it may clobber
//! registers, read argument registers and transfer control. Which name of
//! which processor family is in which class is per-ISA data, owned by
//! `fission-sleigh` (ADR 0009).

use super::{PcodeOp, PcodeOpcode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A class of user operation that is not a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UseropClass {
    /// The operation computes its output and does nothing else: no memory,
    /// no other register or flag, no control transfer (floating-point status
    /// flags aside, as for plain float p-code).
    ///
    /// Its p-code inputs do not always determine the value. The AArch64 SVE
    /// operations take neither the element size nor `/z` against `/m`
    /// predication as an input, so two instructions with the same name and
    /// inputs may compute different values. A `ValueUserOp` must never be
    /// value-numbered, shared or merged by its name and inputs.
    Value,
    /// Writes only its declared output and reads only its inputs: no other
    /// register, flag or stack pointer, and control always continues. It may
    /// read or write memory, or order memory accesses.
    Ordered,
}

/// The userop index a `CALLOTHER` or `ValueUserOp` names.
pub fn userop_index(op: &PcodeOp) -> Option<u32> {
    if !matches!(op.opcode, PcodeOpcode::CallOther | PcodeOpcode::ValueUserOp) {
        return None;
    }
    let index = op.inputs.first().filter(|input| input.is_constant)?;
    let index = if index.offset != 0 {
        index.offset
    } else {
        u64::try_from(index.constant_val).ok()?
    };
    u32::try_from(index).ok()
}

/// The class of the user operation `op`, by the language's `classes`.
pub fn userop_class(op: &PcodeOp, classes: &HashMap<u32, UseropClass>) -> Option<UseropClass> {
    classes.get(&userop_index(op)?).copied()
}

/// Whether `op` is an [`UseropClass::Ordered`] user operation: it keeps every
/// register but its output, and may still touch memory.
pub fn is_ordered_userop(op: &PcodeOp, classes: &HashMap<u32, UseropClass>) -> bool {
    userop_class(op, classes) == Some(UseropClass::Ordered)
}

/// Whether `op` may overwrite the registers a call may overwrite, and so ends
/// a scan for the values a call takes or returns: every call, and every user
/// operation of neither class.
pub fn clobbers_call_registers(op: &PcodeOp, classes: &HashMap<u32, UseropClass>) -> bool {
    op.opcode.is_call() && userop_class(op, classes).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Varnode;

    fn call(opcode: PcodeOpcode, index: i64) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode,
            address: 0x1000,
            output: None,
            inputs: vec![Varnode::constant(index, 4)],
            asm_mnemonic: None,
        }
    }

    #[test]
    fn only_a_classed_user_operation_keeps_the_call_registers() {
        let classes = HashMap::from([(3, UseropClass::Ordered), (4, UseropClass::Value)]);
        for (op, clobbers) in [
            (call(PcodeOpcode::CallOther, 3), false),
            (call(PcodeOpcode::CallOther, 4), false),
            (call(PcodeOpcode::CallOther, 5), true),
            (call(PcodeOpcode::Call, 3), true),
            (call(PcodeOpcode::CallInd, 3), true),
            (call(PcodeOpcode::Copy, 3), false),
        ] {
            assert_eq!(clobbers_call_registers(&op, &classes), clobbers, "{op:?}");
        }
        assert!(is_ordered_userop(
            &call(PcodeOpcode::CallOther, 3),
            &classes
        ));
        assert!(!is_ordered_userop(
            &call(PcodeOpcode::CallOther, 4),
            &classes
        ));
        assert!(!is_ordered_userop(&call(PcodeOpcode::Call, 3), &classes));
    }
}
