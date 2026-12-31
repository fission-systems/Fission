//! Full-system execution loop coupling `Emulator`, `PcMachine`, device ticks,
//! IRQ routing (PIT/UART/PS2/ATA/HPET -> PIC/IOAPIC -> LAPIC), and `HLT` wakeup.

use std::sync::{Arc, Mutex};

use anyhow::Result;

use crate::core::Emulator;
use crate::system::boot::{UefiFirmware, UefiServiceId, dispatch_uefi_call};
use crate::system::devices::{AcpiPmDevice, Ps2Controller};
#[cfg(feature = "jit")]
use crate::system::jit::JitSession;
use crate::system::machine::PcMachine;
use crate::system::step::{Stepper, UnsupportedGuest, mirror_registers};
use crate::system::x86::Event;
use crate::system::x86::insn::CodeWidth;

/// Outcome and telemetry returned by [`SystemRunner::run`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemRunStats {
    pub instructions: u64,
    pub interrupts_delivered: u64,
    pub uefi_calls: u64,
    /// How often compiled code was entered. It runs any number of blocks
    /// linked to each other; their instructions are in `instructions`.
    pub jit_blocks_run: u64,
    pub triple_faulted: bool,
    pub powered_off: bool,
    pub reset_requested: bool,
    pub serial_output: Vec<u8>,
}

/// System-mode driver stepping an [`Emulator`] with synchronized [`PcMachine`]
/// timers, IRQ delivery, optional UEFI Win64 trap dispatch, optional JIT
/// acceleration (`--features jit`), and power/reset handling.
pub struct SystemRunner {
    pub machine: Arc<Mutex<PcMachine>>,
    /// Machine time that passes with one instruction, in nanoseconds (1000 by
    /// default). It decides how many instructions the guest gets between two
    /// timer interrupts: a 1 kHz tick leaves 1,000 at the default. Linux spends
    /// all of those on the interrupt itself and needs a smaller value, such as
    /// 50.
    pub cycles_per_instruction: u64,
    pub uefi: Option<Arc<Mutex<UefiFirmware>>>,
    #[cfg(feature = "jit")]
    pub jit: Option<Arc<Mutex<JitSession>>>,
}

impl SystemRunner {
    pub fn new(machine: Arc<Mutex<PcMachine>>) -> Self {
        Self {
            machine,
            cycles_per_instruction: 1000,
            uefi: None,
            #[cfg(feature = "jit")]
            jit: None,
        }
    }

    pub fn with_uefi(mut self, fw: Arc<Mutex<UefiFirmware>>) -> Self {
        self.uefi = Some(fw);
        self
    }

    #[cfg(feature = "jit")]
    pub fn with_jit(mut self, session: Arc<Mutex<JitSession>>) -> Self {
        self.jit = Some(session);
        self
    }

    /// Run up to `limit` instructions from the PC as compiled code, device
    /// time included. Returns how many: 0 without a JIT, or if the interpreter
    /// is to run the next one.
    fn run_compiled(&self, emu: &mut Emulator, width: CodeWidth, limit: u64) -> Result<u64> {
        // Firmware services are called by jumping to their addresses, which
        // compiled code would run through.
        #[cfg(feature = "jit")]
        if let (Some(jit), None, CodeWidth::Bits64) = (&self.jit, &self.uefi, width) {
            return jit.lock().expect("JitSession lock poisoned").run_burst(
                emu,
                &self.machine,
                self.cycles_per_instruction,
                limit,
            );
        }
        #[cfg(not(feature = "jit"))]
        let _ = (emu, width, limit);
        Ok(0)
    }

    /// Run the guest until it powers off, resets or shuts down (a triple
    /// fault), or for `max_steps` steps: an instruction, compiled or not, a
    /// firmware call, or one instruction's time spent halted.
    ///
    /// Fails, with the program counter at the instruction, when the guest does
    /// something the machine does not model ([`UnsupportedGuest`]) or when an
    /// instruction cannot be decoded or is not implemented.
    pub fn run(&self, emu: &mut Emulator, max_steps: u64) -> Result<SystemRunStats> {
        let mut stats = SystemRunStats::default();
        self.run_into(emu, max_steps, &mut stats)?;
        Ok(stats)
    }

    /// [`Self::run`], with what the guest did before an error in `stats` too.
    pub(super) fn run_into(
        &self,
        emu: &mut Emulator,
        max_steps: u64,
        stats: &mut SystemRunStats,
    ) -> Result<()> {
        let result = self.run_steps(emu, max_steps, stats);
        stats.serial_output = self
            .machine
            .lock()
            .expect("PcMachine lock poisoned")
            .serial_output()
            .to_vec();
        result
    }

    fn run_steps(
        &self,
        emu: &mut Emulator,
        max_steps: u64,
        stats: &mut SystemRunStats,
    ) -> Result<()> {
        let mut stepper = Stepper::new(emu);
        mirror_registers(
            emu,
            &mut self.machine.lock().expect("PcMachine lock poisoned"),
        );

        let mut steps_left = max_steps;
        while steps_left > 0 {
            steps_left -= 1;
            // 1. Check poweroff / reset / triple-fault flags before stepping.
            let (powered_off, reset_req, triple_fault, refused) = {
                let m = self.machine.lock().expect("PcMachine lock poisoned");
                let po = m
                    .bus
                    .device::<AcpiPmDevice>(m.acpi_pm)
                    .is_some_and(AcpiPmDevice::poweroff_requested);
                let rr = m
                    .bus
                    .device::<AcpiPmDevice>(m.acpi_pm)
                    .is_some_and(AcpiPmDevice::reset_requested)
                    || m.bus
                        .device::<Ps2Controller>(m.ps2)
                        .is_some_and(Ps2Controller::reset_requested);
                (po, rr, m.cpu.triple_faulted, m.refused_request())
            };
            if powered_off || reset_req || triple_fault {
                stats.powered_off = powered_off;
                stats.reset_requested = reset_req;
                stats.triple_faulted = triple_fault;
                break;
            }
            // A run that goes on after one that was refused stops where it was.
            if let Some(what) = refused {
                return Err(UnsupportedGuest { pc: emu.pc, what }.into());
            }

            // 2. Deliver any pending external interrupt if live IF=1 (or wake from HLT).
            // SLEIGH's `CLI`/`STI` update the standalone `IF` register without touching
            // packed `rflags.IF`, so never OR stale `rflags.IF` here.
            let if_set = emu.read_register_u64("IF").is_ok_and(|v| v != 0);
            let pending = {
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                // The shadow of `STI` or a load of `SS` covers one instruction.
                let shadow = std::mem::take(&mut m.cpu.interrupt_shadow);
                if if_set && !shadow {
                    m.poll_next_interrupt()
                } else {
                    None
                }
            };
            if let Some(vector) = pending
                && !self.deliver(emu, Event::external(vector), stats)?
            {
                break;
            }

            // 3. Intercept UEFI BootServices/RuntimeServices/ConOut Win64 trap addresses.
            let service = self.uefi.as_ref().and_then(|_| {
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                UefiServiceId::called_at(&mut m, emu.pc)
            });
            if let (Some(fw_arc), Some(service)) = (&self.uefi, service) {
                let rsp = emu.read_register_u64("RSP")?;
                let args = [
                    emu.read_register_u64("RCX")?,
                    emu.read_register_u64("RDX")?,
                    emu.read_register_u64("R8")?,
                    emu.read_register_u64("R9")?,
                ];
                let (status, ret_addr, reset_req) = {
                    let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                    let mut fw = fw_arc.lock().expect("UefiFirmware lock poisoned");
                    let mut ret = [0u8; 8];
                    m.read_virt_bytes(rsp, &mut ret, 0).map_err(|fault| {
                        anyhow::anyhow!("no return address for {service:?}: {fault:?}")
                    })?;
                    let status = dispatch_uefi_call(&mut fw, &mut m, service, args, rsp)?;
                    (status, u64::from_le_bytes(ret), fw.reset_request.take())
                };
                emu.write_register_u64("RAX", status)?;
                emu.write_register_u64("RSP", rsp.wrapping_add(8))?;
                emu.pc = ret_addr;
                stats.uefi_calls = stats.uefi_calls.saturating_add(1);
                if let Some(kind) = reset_req {
                    if kind == 2 {
                        // EfiResetShutdown
                        stats.powered_off = true;
                    } else {
                        // EfiResetCold / EfiResetWarm / EfiResetPlatformSpecific
                        stats.reset_requested = true;
                    }
                    break;
                }
                continue;
            }

            // 4. Execute one guest instruction (unless halted waiting for IRQ).
            let halted = self
                .machine
                .lock()
                .expect("PcMachine lock poisoned")
                .cpu
                .halted;
            let pc = emu.pc;
            if !halted {
                let width = self.code_width(emu)?;
                let compiled = self.run_compiled(emu, width, steps_left + 1)?;
                if compiled > 0 {
                    steps_left -= compiled - 1;
                    stats.instructions = stats.instructions.saturating_add(compiled);
                    stats.jit_blocks_run = stats.jit_blocks_run.saturating_add(1);
                    continue;
                }
                if !self.step_instruction(emu, width, &mut stepper, stats)? {
                    break;
                }
            }

            // 5. Give the devices the time of one instruction, run or halted, and route
            // IRQs into PIC/IOAPIC/LAPIC.
            let mut m = self.machine.lock().expect("PcMachine lock poisoned");
            if let Some(what) = m.refused_request() {
                emu.pc = pc;
                return Err(UnsupportedGuest { pc, what }.into());
            }
            m.tick_and_route(self.cycles_per_instruction);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::ArchInfo;
    use crate::pcode::state::MachineState;
    use crate::system::env::SystemEnv;
    use crate::system::x86::cr0;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    const CODE_BASE: u64 = 0x10_0000;
    const STACK_BASE: u64 = 0x20_0000;

    #[test]
    fn a_hand_written_uefi_program_calls_five_services_and_powers_off() {
        use crate::system::boot::{EFI_GOP_GUID, GopMode, install_uefi_dispatch_env};

        // `RCX` = ImageHandle, `RDX` = SystemTable:
        //   mov r15, rdx                 ; save EFI_SYSTEM_TABLE
        //   sub rsp, 0x38                ; Win64 shadow space + 5th arg + 16B alignment
        //   ; 1) ConOut->OutputString(ConOut, L"EFI OK\n")
        //   mov rcx, [r15 + 0x40]
        //   mov rdx, 0x120000
        //   call [rcx + 0x08]
        //   ; 2) BootServices->LocateProtocol(&EFI_GOP_GUID, NULL, &gop_out)
        //   mov r12, [r15 + 0x60]        ; save EFI_BOOT_SERVICES
        //   mov rcx, 0x121000
        //   xor rdx, rdx
        //   mov r8, 0x121020
        //   call [r12 + 0x140]
        //   ; 3) BootServices->AllocatePages(AnyPages=0, LoaderData=2, 4, &page_out)
        //   xor rcx, rcx
        //   mov rdx, 2
        //   mov r8, 4
        //   mov r9, 0x122000
        //   call [r12 + 0x28]
        //   ; 4) BootServices->GetMemoryMap(&sz, map, &key, &desc_sz, &desc_ver)
        //   mov rcx, 0x123000
        //   mov rdx, 0x124000
        //   mov r8, 0x123010
        //   mov r9, 0x123018
        //   mov rax, 0x123028
        //   mov [rsp + 0x28], rax
        //   call [r12 + 0x38]
        //   ; 5) BootServices->ExitBootServices(ImageHandle=1, map_key)
        //   mov rcx, 1
        //   mov rdx, [0x123010]
        //   call [r12 + 0xE8]
        //   ; Power off via ACPI PM1a (port 0x604 <- 0x2000)
        //   mov dx, 0x604
        //   mov ax, 0x2000
        //   out dx, ax
        //   hlt
        #[rustfmt::skip]
        let code: &[u8] = &[
            0x49, 0x89, 0xD7,                                     // mov r15, rdx
            0x48, 0x83, 0xEC, 0x38,                               // sub rsp, 0x38
            0x49, 0x8B, 0x4F, 0x40,                               // mov rcx, [r15+0x40]
            0xBA, 0x00, 0x00, 0x12, 0x00,                         // mov edx, 0x120000
            0xFF, 0x51, 0x08,                                     // call [rcx+0x08]
            0x4D, 0x8B, 0x67, 0x60,                               // mov r12, [r15+0x60]
            0xB9, 0x00, 0x10, 0x12, 0x00,                         // mov ecx, 0x121000
            0x31, 0xD2,                                           // xor edx, edx
            0x41, 0xB8, 0x20, 0x10, 0x12, 0x00,                   // mov r8d, 0x121020
            0x41, 0xFF, 0x94, 0x24, 0x40, 0x01, 0x00, 0x00,       // call [r12+0x140]
            0x31, 0xC9,                                           // xor ecx, ecx
            0xBA, 0x02, 0x00, 0x00, 0x00,                         // mov edx, 2
            0x41, 0xB8, 0x04, 0x00, 0x00, 0x00,                   // mov r8d, 4
            0x41, 0xB9, 0x00, 0x20, 0x12, 0x00,                   // mov r9d, 0x122000
            0x41, 0xFF, 0x54, 0x24, 0x28,                         // call [r12+0x28]
            0xB9, 0x00, 0x30, 0x12, 0x00,                         // mov ecx, 0x123000
            0xBA, 0x00, 0x40, 0x12, 0x00,                         // mov edx, 0x124000
            0x41, 0xB8, 0x10, 0x30, 0x12, 0x00,                   // mov r8d, 0x123010
            0x41, 0xB9, 0x18, 0x30, 0x12, 0x00,                   // mov r9d, 0x123018
            0xB8, 0x28, 0x30, 0x12, 0x00,                         // mov eax, 0x123028
            0x48, 0x89, 0x44, 0x24, 0x28,                         // mov [rsp+0x28], rax
            0x41, 0xFF, 0x54, 0x24, 0x38,                         // call [r12+0x38]
            0xB9, 0x01, 0x00, 0x00, 0x00,                         // mov ecx, 1
            0xBA, 0x10, 0x30, 0x12, 0x00,                         // mov edx, 0x123010
            0x48, 0x8B, 0x12,                                     // mov rdx, [rdx]
            0x41, 0xFF, 0x94, 0x24, 0xE8, 0x00, 0x00, 0x00,       // call [r12+0xE8]
            0x66, 0xBA, 0x04, 0x06,                               // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,                               // mov ax, 0x2000
            0x66, 0xEF,                                           // out dx, ax
            0xF4,                                                 // hlt
        ];

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        machine.bus.load_phys_bytes(CODE_BASE, code).unwrap();
        let rsdp = machine.acpi_layout.unwrap().rsdp;
        let gop = GopMode::default_1024x768(0xE000_0000);
        let (env, fw) =
            install_uefi_dispatch_env(&mut machine.bus, 0xE1000, rsdp, 0x20_0000, 0x10_0000, gop)
                .unwrap();
        machine.bus.load_phys_bytes(CODE_BASE, code).unwrap();
        let msg: Vec<u8> = "EFI OK\n\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        machine.bus.write_phys_bytes(0x12_0000, &msg).unwrap();
        machine
            .bus
            .write_phys_bytes(0x12_1000, &EFI_GOP_GUID)
            .unwrap();
        machine
            .bus
            .write_phys_bytes(0x12_3000, &4096u64.to_le_bytes())
            .unwrap();

        let shared = Arc::new(Mutex::new(machine));
        let fw_shared = Arc::new(Mutex::new(fw));
        let env_hle = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("efi.bin".into(), DataBuffer::Heap(code.to_vec()))
            .format("raw")
            .is_64bit(true)
            .image_base(CODE_BASE)
            .entry_point(CODE_BASE)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: CODE_BASE,
                virtual_size: code.len() as u64,
                file_offset: 0,
                file_size: code.len() as u64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec("x86:LE:64:default")
            .build()
            .unwrap();
        let load_spec = binary.load_spec().unwrap().clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let arch = ArchInfo::from_language_id("x86:LE:64:default", Some(&binary)).unwrap();
        let mut state = MachineState::new();
        state.system_ram = Some(Arc::new(crate::system::SystemBusRamAdapter::new(
            Arc::clone(&shared),
        )));
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env_hle)).unwrap();
        emu.write_register_u64("RSP", STACK_BASE + 0x3000).unwrap();
        emu.write_register_u64("RCX", 1).unwrap(); // ImageHandle
        emu.write_register_u64("RDX", env.system_table).unwrap();

        let runner = SystemRunner::new(Arc::clone(&shared)).with_uefi(Arc::clone(&fw_shared));
        let stats = runner.run(&mut emu, 128).unwrap();

        assert!(stats.powered_off, "EFI stub must finish and power off");
        assert_eq!(stats.uefi_calls, 5);
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 0x2000);
        assert_eq!(fw_shared.lock().unwrap().console_output(), "EFI OK\n");
        assert!(!fw_shared.lock().unwrap().boot_services_active);
        let mut m = shared.lock().unwrap();
        assert_eq!(m.bus.read_phys_u64(0x12_1020), env.gop_protocol);
        assert_eq!(m.bus.read_phys_u64(0x12_2000), 0x20_0000);
    }

    #[test]
    fn uefi_reset_system_shutdown_stops_runner_before_trailing_code() {
        use crate::system::boot::{GopMode, install_uefi_dispatch_env};

        // mov rax, [rdx + 0x58] (RuntimeServices)
        // mov ecx, 2            (EfiResetShutdown)
        // call [rax + 0x68]     (ResetSystem)
        // mov ebx, 0xDEAD       (must never execute!)
        // hlt
        #[rustfmt::skip]
        let code: &[u8] = &[
            0x48, 0x8B, 0x42, 0x58,       // mov rax, [rdx+0x58]
            0xB9, 0x02, 0x00, 0x00, 0x00, // mov ecx, 2
            0xFF, 0x50, 0x68,             // call [rax+0x68]
            0xBB, 0xAD, 0xDE, 0x00, 0x00, // mov ebx, 0xDEAD
            0xF4,                         // hlt
        ];

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        machine.bus.load_phys_bytes(CODE_BASE, code).unwrap();
        let rsdp = machine.acpi_layout.unwrap().rsdp;
        let (env, fw) = install_uefi_dispatch_env(
            &mut machine.bus,
            0xE1000,
            rsdp,
            0x20_0000,
            0x10_0000,
            GopMode::default_1024x768(0xE000_0000),
        )
        .unwrap();
        let shared = Arc::new(Mutex::new(machine));
        let fw_shared = Arc::new(Mutex::new(fw));
        let env_hle = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("reset.efi".into(), DataBuffer::Heap(code.to_vec()))
            .format("raw")
            .is_64bit(true)
            .image_base(CODE_BASE)
            .entry_point(CODE_BASE)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: CODE_BASE,
                virtual_size: code.len() as u64,
                file_offset: 0,
                file_size: code.len() as u64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec("x86:LE:64:default")
            .build()
            .unwrap();
        let load_spec = binary.load_spec().unwrap().clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let arch = ArchInfo::from_language_id("x86:LE:64:default", Some(&binary)).unwrap();
        let mut state = MachineState::new();
        state.system_ram = Some(Arc::new(crate::system::SystemBusRamAdapter::new(
            Arc::clone(&shared),
        )));
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env_hle)).unwrap();
        emu.write_register_u64("RSP", STACK_BASE + 0x3000).unwrap();
        emu.write_register_u64("RDX", env.system_table).unwrap();

        let stats = SystemRunner::new(Arc::clone(&shared))
            .with_uefi(Arc::clone(&fw_shared))
            .run(&mut emu, 32)
            .unwrap();

        let pc = emu.pc;
        let rax = emu.read_register_u64("RAX").unwrap_or(0);
        let rbx = emu.read_register_u64("RBX").unwrap_or(0);
        let rcx = emu.read_register_u64("RCX").unwrap_or(0);
        assert!(
            stats.powered_off,
            "stats={stats:?} pc=0x{pc:X} rax=0x{rax:X} rbx=0x{rbx:X} rcx=0x{rcx:X}"
        );
        assert!(!stats.reset_requested);
        assert_eq!(stats.uefi_calls, 1);
        assert_ne!(rbx, 0xDEAD);
    }
}
