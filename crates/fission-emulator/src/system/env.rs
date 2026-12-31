//! `SystemEnv`: the [`OsEnvironment`] of a full-system guest, which has none.
//!
//! There is no OS above the guest to answer for it, and the processor's own
//! privileged instructions never get this far: [`crate::system::SystemRunner`]
//! executes them. What is left are the userops of ordinary instructions. A
//! privileged userop that does arrive (a guest run without the runner, an
//! encoding the runner does not know) is reported as unanswered, which stops
//! the run.

use std::sync::{Arc, Mutex};

use anyhow::Result;
use fission_loader::loader::LoadedBinary;

use crate::core::Emulator;
use crate::os::env::{HleResult, OsEnvironment};
use crate::pcode::state::MachineState;
use crate::system::machine::PcMachine;
use crate::system::x86::{cr0, rflags};

/// The registers SLEIGH keeps one flag in each, their bit in `RFLAGS`, and
/// their width. `RF` and `VM` are left out: neither is ever set here.
const LIVE_FLAGS: [(&str, u32, u64); 15] = [
    ("CF", 0, 1),
    ("PF", 2, 1),
    ("AF", 4, 1),
    ("ZF", 6, 1),
    ("SF", 7, 1),
    ("TF", 8, 1),
    ("IF", 9, 1),
    ("DF", 10, 1),
    ("OF", 11, 1),
    ("IOPL", 12, 3),
    ("NT", 14, 1),
    ("AC", 18, 1),
    ("VIF", 19, 1),
    ("VIP", 20, 1),
    ("ID", 21, 1),
];

/// `RFLAGS`, gathered from the flag registers. The packed `rflags` register is
/// only a copy that lifted code does not keep up to date.
pub(crate) fn pack_live_rflags(emu: &mut Emulator) -> u64 {
    LIVE_FLAGS
        .iter()
        .fold(rflags::RESERVED1, |packed, &(name, bit, mask)| {
            let live = emu.read_register_u64(name).unwrap_or(0);
            packed | ((live & mask) << bit)
        })
}

/// Load `value` into the flag registers and the packed `rflags`.
pub(crate) fn unpack_live_rflags(emu: &mut Emulator, value: u64) {
    let _ = emu.write_register_u64("rflags", value | rflags::RESERVED1);
    for (name, bit, mask) in LIVE_FLAGS {
        let _ = emu.write_register_u64(name, (value >> bit) & mask);
    }
}

/// Full-system execution environment implementing [`OsEnvironment`].
pub struct SystemEnv {
    machine: Arc<Mutex<PcMachine>>,
}

impl SystemEnv {
    pub fn new(machine: PcMachine) -> Self {
        Self {
            machine: Arc::new(Mutex::new(machine)),
        }
    }

    pub fn from_shared(machine: Arc<Mutex<PcMachine>>) -> Self {
        Self { machine }
    }

    pub fn machine(&self) -> Arc<Mutex<PcMachine>> {
        Arc::clone(&self.machine)
    }

    pub fn serial_output(&self) -> Vec<u8> {
        self.machine
            .lock()
            .expect("PcMachine lock poisoned")
            .serial_output()
            .to_vec()
    }
}

impl SystemEnv {
    /// Answer with the linear address of a real-mode segment and offset. In
    /// protected mode the selector would have to be looked up.
    fn real_mode_address(&self, emu: &mut Emulator, input_vals: &[u64]) -> bool {
        let machine = self.machine.lock().expect("PcMachine lock poisoned");
        let real_mode = (machine.cpu.cr0 & cr0::PE) == 0;
        let &[selector, offset, ..] = input_vals else {
            return false;
        };
        if real_mode {
            emu.callother_result = (selector << 4).wrapping_add(offset);
        }
        real_mode
    }
}

impl OsEnvironment for SystemEnv {
    fn patch_imports(&self, _state: &mut MachineState, _binary: &LoadedBinary) -> Result<()> {
        Ok(())
    }

    fn resolve_stub(&self, _binary: &LoadedBinary, _magic_addr: u64) -> Option<String> {
        None
    }

    fn dispatch_hle(&self, emu: &mut Emulator, func_name: &str) -> Result<HleResult> {
        emu.metrics.note_hle_miss(func_name);
        emu.note_unanswered_userop(func_name);
        Ok(HleResult::Continue)
    }

    fn dispatch_userop(
        &self,
        emu: &mut Emulator,
        userop_name: &str,
        input_vals: &[u64],
        _output_size: u32,
    ) -> Result<HleResult> {
        let answered = match userop_name {
            // No cache is modelled; loading the operand checked the address.
            "clflush" => true,
            // How a 16-bit language addresses memory: selector and offset.
            "segment" => self.real_mode_address(emu, input_vals),
            // The answers of user mode describe another processor.
            name if name.starts_with("cpuid") || name.starts_with("rdtsc") => false,
            name => crate::os::env::answer_processor_userop(emu, name, input_vals),
        };
        if !answered {
            emu.note_unanswered_userop(userop_name);
        }
        Ok(HleResult::Continue)
    }
}
