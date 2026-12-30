//! The state a compiled block works on.

/// Eight-byte slots of guest register space a block may address: offsets
/// `0..1024`, which on x86 holds the general registers and the flags.
pub const MAX_JIT_REGS: usize = 128;

/// Eight-byte slots for the temporaries of one instruction.
pub const MAX_JIT_TEMPS: usize = 64;

/// Why a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JitExitReason {
    /// Control reached a guest PC with no compiled block behind it.
    Branch,
    /// The next block needs more instructions than the budget has left.
    BudgetExhausted,
}

/// Where a run ended: the guest PC to continue at, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JitExit {
    pub pc: u64,
    pub reason: JitExitReason,
}

/// Guest registers and the instruction budget, shared with compiled code.
///
/// Integers only: any value of any field is safe to run with.
#[derive(Clone, Debug)]
#[repr(C)]
pub struct JitContext {
    /// The first [`MAX_JIT_REGS`] eight-byte slots of guest register space,
    /// little-endian: slot `n` holds the bytes at offsets `8 * n ..`.
    pub regs: [u64; MAX_JIT_REGS],
    temps: [u64; MAX_JIT_TEMPS],
    remaining: i64,
    exit_pc: u64,
    exit_reason: u32,
}

pub(crate) mod offset {
    use super::JitContext;
    use core::mem::offset_of;

    pub(crate) const REGS: u16 = offset_of!(JitContext, regs) as u16;
    pub(crate) const TEMPS: u16 = offset_of!(JitContext, temps) as u16;
    pub(crate) const REMAINING: u16 = offset_of!(JitContext, remaining) as u16;
    pub(crate) const EXIT_PC: u16 = offset_of!(JitContext, exit_pc) as u16;
    pub(crate) const EXIT_REASON: u16 = offset_of!(JitContext, exit_reason) as u16;

    // AArch64 encodes a byte access's offset in twelve bits.
    const _: () = assert!(size_of::<JitContext>() <= 4096);
}

impl JitExitReason {
    pub(crate) const fn code(self) -> u32 {
        match self {
            Self::Branch => 0,
            Self::BudgetExhausted => 1,
        }
    }
}

impl JitContext {
    /// Zeroed registers and a budget of `instructions`.
    pub fn new(instructions: u64) -> Self {
        let mut context = Self {
            regs: [0; MAX_JIT_REGS],
            temps: [0; MAX_JIT_TEMPS],
            remaining: 0,
            exit_pc: 0,
            exit_reason: JitExitReason::Branch.code(),
        };
        context.set_budget(instructions);
        context
    }

    /// Let the next run retire at most `instructions` guest instructions.
    pub fn set_budget(&mut self, instructions: u64) {
        self.remaining = i64::try_from(instructions).unwrap_or(i64::MAX);
    }

    /// Instructions of the budget not spent.
    pub fn remaining(&self) -> u64 {
        u64::try_from(self.remaining).unwrap_or(0)
    }

    pub(crate) fn exit(&self) -> JitExit {
        JitExit {
            pc: self.exit_pc,
            reason: if self.exit_reason == JitExitReason::BudgetExhausted.code() {
                JitExitReason::BudgetExhausted
            } else {
                JitExitReason::Branch
            },
        }
    }
}
