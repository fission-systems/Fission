//! `NtGetContextThread` / `GetThreadContext` for the running thread, for the
//! parts of a `CONTEXT` the emulator can answer exactly.
//!
//! Debugger-detection code asks for `CONTEXT_DEBUG_REGISTERS` and reads
//! `Dr0`..`Dr3` and `Dr7`: a hardware breakpoint set by a debugger shows up
//! there. A guest the emulator runs has none, so those registers are zero.
//!
//! The other parts of a `CONTEXT` (control, integer, segment, floating-point)
//! are not filled here. A request that includes one is a counted HLE miss with
//! `STATUS_NOT_IMPLEMENTED`; the buffer is left as the guest had it rather than
//! returned half-filled with a success status.

use anyhow::Result;

use crate::core::Emulator;

pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_NOT_IMPLEMENTED: u32 = 0xC000_0002;
pub const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
pub const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;

/// The architecture word in `ContextFlags`: `CONTEXT_AMD64` / `CONTEXT_i386`.
const CONTEXT_AMD64: u32 = 0x0010_0000;
const CONTEXT_I386: u32 = 0x0001_0000;
/// The debug-registers part bit, in the same position for both architectures.
const PART_DEBUG_REGISTERS: u32 = 0x10;

/// What a `CONTEXT_*` request asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    /// Only the debug registers: `(offset, size)` of the block of `Dr0`..`Dr7`.
    DebugRegistersOnly { offset: u64, len: usize },
    /// A part the emulator does not fill, or flags it cannot place: the other
    /// architecture's, or no part at all. Windows' answer to those is not
    /// modelled either.
    Unmodelled,
}

pub fn classify(flags: u32, is_64bit: bool) -> Request {
    let arch = if is_64bit {
        CONTEXT_AMD64
    } else {
        CONTEXT_I386
    };
    let parts = flags & !arch;
    if flags & arch != arch || parts != PART_DEBUG_REGISTERS {
        return Request::Unmodelled;
    }
    // x64: P1Home..P6Home precede ContextFlags (0x30), then MxCsr, the
    // segment registers, EFlags (0x44), then Dr0 at 0x48 through Dr7 at 0x70
    // (Dr4 and Dr5 do not exist; the slots are Dr0-3, Dr6, Dr7).
    // x86: ContextFlags at 0, then Dr0 at 4 through Dr7 at 0x18.
    Request::DebugRegistersOnly {
        offset: if is_64bit { 0x48 } else { 0x04 },
        len: if is_64bit { 6 * 8 } else { 6 * 4 },
    }
}

/// Whether `handle` is `GetCurrentThread()`'s pseudo-handle, `(HANDLE)-2`,
/// for a guest whose pointers are `pointer_size` bytes wide. A 32-bit guest's
/// handle is `0xFFFF_FFFE`, and an argument read from it may arrive
/// zero-extended, so only the guest's pointer width is compared.
pub fn is_current_thread_pseudo_handle(handle: u64, pointer_size: u8) -> bool {
    let mask = match pointer_size {
        8 => u64::MAX,
        n => (1u64 << (u32::from(n) * 8)) - 1,
    };
    handle & mask == !1u64 & mask
}

/// The address `offset` bytes into the guest structure at `base`, if the
/// `len` bytes there fit below the end of the address space.
fn guest_range(base: u64, offset: u64, len: usize) -> Option<u64> {
    let start = base.checked_add(offset)?;
    start.checked_add(len as u64)?;
    Some(start)
}

/// The `GetLastError` code `GetThreadContext` leaves for a failed status:
/// `ERROR_NOACCESS` for a fault on the `CONTEXT`, `ERROR_CALL_NOT_IMPLEMENTED`
/// for a request the emulator does not answer.
pub fn last_error_for(status: u32) -> u32 {
    match status {
        STATUS_ACCESS_VIOLATION => 998,
        _ => 120,
    }
}

/// Read `ContextFlags` from the guest's `CONTEXT` and answer. `context` is the
/// guest address of the structure.
pub fn get_context(emu: &mut Emulator, context: u64) -> Result<u32> {
    let is_64bit = emu.arch.pointer_size == 8;
    let ram = emu.state.ram_space();
    let flags_at = if is_64bit { 0x30 } else { 0 };
    // `context` comes from the guest: a range that runs past the end of the
    // address space is a fault, not an addition that panics or wraps.
    let Some(flags_addr) = guest_range(context, flags_at, 4) else {
        return Ok(STATUS_ACCESS_VIOLATION);
    };
    let Ok(raw) = emu.state.read_space(ram, flags_addr, 4) else {
        return Ok(STATUS_ACCESS_VIOLATION);
    };
    let flags = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    match classify(flags, is_64bit) {
        Request::Unmodelled => {
            tracing::warn!(
                "GetThreadContext with ContextFlags {flags:#x}: only debug registers are modelled"
            );
            emu.metrics.note_hle_miss("NtGetContextThread");
            Ok(STATUS_NOT_IMPLEMENTED)
        }
        Request::DebugRegistersOnly { offset, len } => {
            let Some(registers) = guest_range(context, offset, len) else {
                return Ok(STATUS_ACCESS_VIOLATION);
            };
            match emu.state.write_space(ram, registers, &vec![0u8; len]) {
                Ok(()) => Ok(STATUS_SUCCESS),
                Err(_) => Ok(STATUS_ACCESS_VIOLATION),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_debug_register_request_is_the_only_one_answered() {
        assert_eq!(
            classify(0x0010_0010, true),
            Request::DebugRegistersOnly {
                offset: 0x48,
                len: 48
            }
        );
        assert_eq!(
            classify(0x0001_0010, false),
            Request::DebugRegistersOnly { offset: 4, len: 24 }
        );
        // CONTEXT_FULL on x64 includes control and integer.
        assert_eq!(classify(0x0010_000B, true), Request::Unmodelled);
        // CONTEXT_ALL adds the debug registers to the rest.
        assert_eq!(classify(0x0010_001F, true), Request::Unmodelled);
    }

    #[test]
    fn the_current_thread_pseudo_handle_is_minus_two_at_the_guest_width() {
        assert!(is_current_thread_pseudo_handle(!1u64, 8));
        assert!(is_current_thread_pseudo_handle(0xFFFF_FFFE, 4));
        assert!(is_current_thread_pseudo_handle(!1u64, 4));
        assert!(!is_current_thread_pseudo_handle(0xFFFF_FFFE, 8));
        assert!(!is_current_thread_pseudo_handle(0xFFFF_FFFF, 4));
        assert!(!is_current_thread_pseudo_handle(0x7777, 4));
    }

    #[test]
    fn flags_for_the_wrong_architecture_or_no_part_are_not_modelled() {
        assert_eq!(classify(0x0001_0010, true), Request::Unmodelled);
        assert_eq!(classify(0x0010_0010, false), Request::Unmodelled);
        assert_eq!(classify(0x0010_0000, true), Request::Unmodelled);
        assert_eq!(classify(0, true), Request::Unmodelled);
    }
}
