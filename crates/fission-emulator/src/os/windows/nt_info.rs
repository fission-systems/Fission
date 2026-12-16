//! `NtQueryInformationProcess`, as it answers for a process with no debugger.
//!
//! Anti-debugging code asks `ntdll` directly: `ProcessDebugPort` is non-zero
//! under a debugger, `ProcessDebugObjectHandle` succeeds under one, and
//! `ProcessDebugFlags` is zero under one. A guest the emulator runs has none,
//! so the answers are the ones a clean process gets: port 0, no debug object
//! (`STATUS_PORT_NOT_SET`) and flags 1.
//!
//! Classes not listed are not modelled. The caller reports them as a missed
//! HLE call instead of inventing an answer.

use anyhow::Result;

use crate::core::Emulator;
use crate::os::windows::peb_teb::{PEB_ADDR_32, PEB_ADDR_64};

pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_NOT_IMPLEMENTED: u32 = 0xC000_0002;
pub const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
pub const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
pub const STATUS_PORT_NOT_SET: u32 = 0xC000_0353;
/// `STATUS_PENDING`: the `ExitStatus` of a process that has not exited.
const STATUS_STILL_ACTIVE: u32 = 0x103;

const PROCESS_BASIC_INFORMATION: u32 = 0;
const PROCESS_DEBUG_PORT: u32 = 7;
const PROCESS_DEBUG_OBJECT_HANDLE: u32 = 30;
const PROCESS_DEBUG_FLAGS: u32 = 31;

/// What the system call answers: the status, and the bytes it writes (which
/// are `len` long even when the status is an error, as for a missing debug
/// object whose handle slot is zeroed).
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u32,
    pub data: Vec<u8>,
}

/// The reply for `class`, or `None` if it is not modelled.
pub fn reply(class: u32, is_64bit: bool, process_id: u64) -> Option<Reply> {
    let ptr = if is_64bit { 8 } else { 4 };
    let word = |v: u64| v.to_le_bytes()[..ptr].to_vec();
    match class {
        PROCESS_BASIC_INFORMATION => {
            // ExitStatus, PebBaseAddress, AffinityMask, BasePriority,
            // UniqueProcessId, InheritedFromUniqueProcessId; the first is a
            // padded NTSTATUS on a 64-bit process.
            let peb = if is_64bit { PEB_ADDR_64 } else { PEB_ADDR_32 };
            let mut data = word(u64::from(STATUS_STILL_ACTIVE));
            data.extend(word(peb));
            data.extend(word(1)); // AffinityMask: one processor
            data.extend(word(8)); // BasePriority: normal
            data.extend(word(process_id));
            data.extend(word(0)); // no parent the guest can see
            Some(Reply {
                status: STATUS_SUCCESS,
                data,
            })
        }
        PROCESS_DEBUG_PORT => Some(Reply {
            status: STATUS_SUCCESS,
            data: word(0),
        }),
        PROCESS_DEBUG_OBJECT_HANDLE => Some(Reply {
            status: STATUS_PORT_NOT_SET,
            data: word(0),
        }),
        PROCESS_DEBUG_FLAGS => Some(Reply {
            status: STATUS_SUCCESS,
            data: 1u32.to_le_bytes().to_vec(),
        }),
        _ => None,
    }
}

/// `NtQueryInformationProcess(process, class, buffer, length, return_length)`.
pub fn handle_query_information_process(emu: &mut Emulator, process_id: u64) -> Result<()> {
    let _process = emu.read_arg(0)?;
    let class = emu.read_arg(1)? as u32;
    let buffer = emu.read_arg(2)?;
    let length = emu.read_arg(3)? as u32;
    let return_length = emu.read_arg(4)?;
    let is_64bit = emu.arch.pointer_size == 8;

    let Some(Reply { status, data }) = reply(class, is_64bit, process_id) else {
        tracing::warn!("NtQueryInformationProcess class {class} is not modelled");
        emu.metrics.note_hle_miss("NtQueryInformationProcess");
        return emu.write_return_val(u64::from(STATUS_NOT_IMPLEMENTED));
    };
    let ram = emu.state.ram_space();
    let status = if (length as usize) < data.len() {
        STATUS_INFO_LENGTH_MISMATCH
    } else if buffer == 0 {
        STATUS_ACCESS_VIOLATION
    } else {
        emu.state.write_space(ram, buffer, &data)?;
        status
    };
    if return_length != 0 {
        // `PULONG`: four bytes on both widths.
        emu.state
            .write_space(ram, return_length, &(data.len() as u32).to_le_bytes())?;
    }
    emu.write_return_val(u64::from(status))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_with_no_debugger_answers_the_clean_values() {
        for is_64bit in [true, false] {
            let ptr = if is_64bit { 8 } else { 4 };
            let port = reply(7, is_64bit, 1000).unwrap();
            assert_eq!((port.status, port.data), (STATUS_SUCCESS, vec![0; ptr]));
            let object = reply(30, is_64bit, 1000).unwrap();
            assert_eq!(
                (object.status, object.data),
                (STATUS_PORT_NOT_SET, vec![0; ptr])
            );
            let flags = reply(31, is_64bit, 1000).unwrap();
            assert_eq!(
                (flags.status, flags.data),
                (STATUS_SUCCESS, vec![1, 0, 0, 0])
            );
        }
    }

    #[test]
    fn basic_information_has_the_documented_layout() {
        let wide = reply(0, true, 1000).unwrap();
        assert_eq!(wide.data.len(), 48);
        assert_eq!(&wide.data[8..16], &PEB_ADDR_64.to_le_bytes());
        assert_eq!(&wide.data[32..40], &1000u64.to_le_bytes());
        let narrow = reply(0, false, 1000).unwrap();
        assert_eq!(narrow.data.len(), 24);
        assert_eq!(&narrow.data[4..8], &(PEB_ADDR_32 as u32).to_le_bytes());
        assert_eq!(&narrow.data[16..20], &1000u32.to_le_bytes());
    }

    #[test]
    fn a_class_that_is_not_modelled_has_no_reply() {
        assert_eq!(reply(27, true, 1000), None); // ProcessImageFileName
        assert_eq!(reply(0x7fff, true, 1000), None);
    }
}
