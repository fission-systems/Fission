//! `#[repr(C)]` runtime context shared between Rust and JIT-compiled blocks.
//!
//! Host register `R15` holds `*mut JitContext` across every compiled block.

/// Maximum number of 8-byte guest register slots directly addressed inside [`JitContext`]
/// (`128 × 8 = 1024 B`, covering x86-64 GPRs, segment bases, `CF`/`OF`/`ZF`/`SF`/`PF` at `0x200..`,
/// and `RIP` at `0x288`).
pub const MAX_JIT_REGS: usize = 128;
/// Maximum number of 8-byte p-code unique/temp slots directly addressed inside [`JitContext`].
pub const MAX_JIT_UNIQUES: usize = 128;

/// Reason a compiled translation block returned control to the Rust dispatcher.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JitExitReason {
    /// Normal direct exit / unchained target (`exit_pc` = next guest PC).
    Branch = 0,
    /// Indirect branch or return (`exit_pc` = dynamic target PC).
    Indirect = 1,
    /// Cycle budget exhausted (`remaining_cycles <= 0`); check timers/IRQs.
    BudgetExhausted = 2,
    /// Encountered an opcode the JIT does not lower yet; run on interpreter.
    Fallback = 3,
}

impl JitExitReason {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Branch,
            1 => Self::Indirect,
            2 => Self::BudgetExhausted,
            _ => Self::Fallback,
        }
    }
}

pub type SlowLoadFn = extern "C" fn(ctx: *mut JitContext, addr: u64, size: u32) -> u64;
pub type SlowStoreFn = extern "C" fn(ctx: *mut JitContext, addr: u64, value: u64, size: u32);

extern "C" fn default_slow_load(_ctx: *mut JitContext, _addr: u64, _size: u32) -> u64 {
    0
}

extern "C" fn default_slow_store(_ctx: *mut JitContext, _addr: u64, _value: u64, _size: u32) {}

use crate::ibtc::IbtcEntry;
use crate::tlb::TlbEntry;

/// Pinned execution state referenced via `[R15 + disp32]` in generated x86-64 code.
#[repr(C)]
pub struct JitContext {
    pub regs: [u64; MAX_JIT_REGS],
    pub uniques: [u64; MAX_JIT_UNIQUES],
    pub remaining_cycles: i64,
    pub exit_pc: u64,
    pub exit_reason: u32,
    pub exit_op_index: u32,
    pub tlb_hits: u64,
    pub tlb_misses: u64,
    pub slow_load: SlowLoadFn,
    pub slow_store: SlowStoreFn,
    pub mem_base: *mut u8,
    pub mem_size: u64,
    /// Optional pointer to a live [`crate::ibtc::IbtcTable`] backing buffer.
    /// Null disables the inline indirect-branch fast path cleanly.
    pub ibtc_ptr: *mut IbtcEntry,
    /// Optional pointer to the active [`crate::tlb::SoftTlb`] backing slice.
    /// Scoped to a single `JitEngine::run_block*` call and cleared on return.
    pub tlb_ptr: *mut TlbEntry,
    /// Optional opaque pointer to a scoped MMIO bus handler (`JitEngine::run_block_with_ram_and_io`).
    /// Always null outside an active call.
    pub io_ptr: *mut core::ffi::c_void,
    pub io_read: Option<extern "C" fn(io: *mut core::ffi::c_void, addr: u64, size: u32) -> u64>,
    pub io_write:
        Option<extern "C" fn(io: *mut core::ffi::c_void, addr: u64, value: u64, size: u32)>,
}

// Compile-time layout offsets used by the x86-64 emitter.
pub mod offset {
    use super::{JitContext, MAX_JIT_REGS, MAX_JIT_UNIQUES};
    use core::mem::offset_of;

    pub const REGS: i32 = offset_of!(JitContext, regs) as i32;
    pub const UNIQUES: i32 = offset_of!(JitContext, uniques) as i32;
    pub const REMAINING_CYCLES: i32 = offset_of!(JitContext, remaining_cycles) as i32;
    pub const EXIT_PC: i32 = offset_of!(JitContext, exit_pc) as i32;
    pub const EXIT_REASON: i32 = offset_of!(JitContext, exit_reason) as i32;
    pub const EXIT_OP_INDEX: i32 = offset_of!(JitContext, exit_op_index) as i32;
    pub const SLOW_LOAD: i32 = offset_of!(JitContext, slow_load) as i32;
    pub const SLOW_STORE: i32 = offset_of!(JitContext, slow_store) as i32;
    pub const IBTC_PTR: i32 = offset_of!(JitContext, ibtc_ptr) as i32;

    const _: () = assert!(REGS == 0);
    const _: () = assert!(UNIQUES == (MAX_JIT_REGS * 8) as i32);
    const _: () = assert!(REMAINING_CYCLES == ((MAX_JIT_REGS + MAX_JIT_UNIQUES) * 8) as i32);
}

impl Default for JitContext {
    fn default() -> Self {
        Self::new()
    }
}

impl JitContext {
    pub fn new() -> Self {
        Self {
            regs: [0; MAX_JIT_REGS],
            uniques: [0; MAX_JIT_UNIQUES],
            remaining_cycles: 0,
            exit_pc: 0,
            exit_reason: JitExitReason::Branch as u32,
            exit_op_index: 0,
            tlb_hits: 0,
            tlb_misses: 0,
            slow_load: default_slow_load,
            slow_store: default_slow_store,
            mem_base: core::ptr::null_mut(),
            mem_size: 0,
            ibtc_ptr: core::ptr::null_mut(),
            tlb_ptr: core::ptr::null_mut(),
            io_ptr: core::ptr::null_mut(),
            io_read: None,
            io_write: None,
        }
    }

    pub fn last_exit_reason(&self) -> JitExitReason {
        JitExitReason::from_u32(self.exit_reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_offsets_match_emitter_constants() {
        assert_eq!(offset::REGS, 0);
        assert_eq!(offset::UNIQUES, (MAX_JIT_REGS * 8) as i32);
        assert_eq!(
            offset::REMAINING_CYCLES,
            ((MAX_JIT_REGS + MAX_JIT_UNIQUES) * 8) as i32
        );
        assert_eq!(offset::EXIT_PC, offset::REMAINING_CYCLES + 8);
        assert_eq!(offset::EXIT_REASON, offset::REMAINING_CYCLES + 16);
        assert_eq!(offset::EXIT_OP_INDEX, offset::REMAINING_CYCLES + 20);
    }
}
