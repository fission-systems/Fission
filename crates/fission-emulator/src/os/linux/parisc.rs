//! The PA-RISC Linux gateway page.
//!
//! A PA-RISC process enters the kernel by branching to fixed addresses in the
//! gateway page (`arch/parisc/kernel/syscall.S`), not by a trap instruction:
//! `ble 0x100(%sr2,%r0)` for a system call, 0xe0 to set the thread pointer and
//! 0xb0 for the light-weight atomic services glibc and musl use. All three
//! return to `r31` with its privilege bits cleared.

use crate::core::Emulator;
use crate::os::env::HleResult;
use anyhow::Result;

const LWS_ENTRY: u64 = 0xb0;
const SET_THREAD_POINTER_ENTRY: u64 = 0xe0;
const SYSCALL_ENTRY: u64 = 0x100;

/// Whether the guest's program counter stands on a gateway entry.
pub(crate) fn is_gateway_entry(emu: &Emulator) -> bool {
    matches!(emu.pc, LWS_ENTRY | SET_THREAD_POINTER_ENTRY | SYSCALL_ENTRY)
        && emu.image_info.is_some()
        && emu.arch.name.starts_with("pa-risc")
}

/// Serve the gateway entry at the program counter. The result is never
/// [`HleResult::Continue`]: the return address is not the convention's `rp`.
pub(crate) fn enter_gateway(emu: &mut Emulator) -> Result<HleResult> {
    let entry = emu.pc;
    let resume = emu.read_register_u64("r31")? & !3;
    match entry {
        SYSCALL_ENTRY => {
            // Set first: a call that switches tasks saves this as the return.
            emu.pc = resume;
            let os = std::sync::Arc::clone(&emu.os);
            Ok(match os.dispatch_hle(emu, "syscall")? {
                HleResult::Continue => HleResult::JumpTo(emu.pc),
                other => other,
            })
        }
        SET_THREAD_POINTER_ENTRY => {
            let pointer = emu.read_register_u64("r26")?;
            emu.write_register_u64("cr27", pointer)?;
            Ok(HleResult::JumpTo(resume))
        }
        _ => {
            let service = emu.read_register_u64("r20")?;
            let address = emu.read_register_u64("r26")?;
            // Service 0 is the 32-bit compare-and-swap: `r28` returns the old
            // value and `r21` zero.
            if service != 0 || address & 3 != 0 {
                return Ok(HleResult::Unimplemented(format!(
                    "PA-RISC light-weight syscall {service} at 0x{address:X}"
                )));
            }
            let expected = emu.read_register_u64("r25")? as u32;
            let new = emu.read_register_u64("r24")? as u32;
            let mut bytes = [0u8; 4];
            let ram = emu.state.ram_space();
            bytes.copy_from_slice(&emu.state.read_space(ram, address, 4)?);
            let old = u32::from_be_bytes(bytes);
            if old == expected {
                emu.state.write_space(ram, address, &new.to_be_bytes())?;
            }
            emu.write_register_u64("r28", u64::from(old))?;
            emu.write_register_u64("r21", 0)?;
            Ok(HleResult::JumpTo(resume))
        }
    }
}
