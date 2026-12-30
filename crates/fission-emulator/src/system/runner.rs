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
#[cfg(feature = "jit")]
use crate::system::step::is_system_instruction;
use crate::system::step::{Stepper, mirror_registers};
use crate::system::x86::Event;

/// Outcome and telemetry returned by [`SystemRunner::run`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemRunStats {
    pub instructions: u64,
    pub interrupts_delivered: u64,
    pub uefi_calls: u64,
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

    /// Run the guest until it powers off, resets or shuts down (a triple
    /// fault), or for `max_steps` rounds of this loop, a halted processor
    /// taking one round per timer tick.
    ///
    /// Fails, with the program counter at the instruction, when the guest does
    /// something the machine does not model
    /// ([`UnsupportedGuest`](crate::system::UnsupportedGuest)) or when an
    /// instruction cannot be decoded.
    pub fn run(&self, emu: &mut Emulator, max_steps: u64) -> Result<SystemRunStats> {
        let mut stats = SystemRunStats::default();
        let mut stepper = Stepper::new(emu);
        mirror_registers(
            emu,
            &mut self.machine.lock().expect("PcMachine lock poisoned"),
        );

        for _ in 0..max_steps {
            // 1. Check poweroff / reset / triple-fault flags before stepping.
            let (powered_off, reset_req, triple_fault) = {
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
                (po, rr, m.cpu.triple_faulted)
            };
            if powered_off || reset_req || triple_fault {
                stats.powered_off = powered_off;
                stats.reset_requested = reset_req;
                stats.triple_faulted = triple_fault;
                break;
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
                && !self.deliver(emu, Event::external(vector), &mut stats)?
            {
                break;
            }

            // 3. Intercept UEFI BootServices/RuntimeServices/ConOut Win64 trap addresses.
            if let Some(fw_arc) = &self.uefi
                && let Some(service) = UefiServiceId::from_trap_addr(emu.pc)
            {
                let rcx = emu.read_register_u64("RCX").unwrap_or(0);
                let rdx = emu.read_register_u64("RDX").unwrap_or(0);
                let r8 = emu.read_register_u64("R8").unwrap_or(0);
                let r9 = emu.read_register_u64("R9").unwrap_or(0);
                let rsp = emu.read_register_u64("RSP").unwrap_or(0);
                let (status, ret_addr, reset_req) = {
                    let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                    let mut fw = fw_arc.lock().expect("UefiFirmware lock poisoned");
                    let st =
                        dispatch_uefi_call(&mut fw, &mut m.bus, service, rcx, rdx, r8, r9, rsp);
                    let rr = fw.reset_request.take();
                    let mut ret_bytes = [0u8; 8];
                    let ret = if m.read_virt_bytes(rsp, &mut ret_bytes, 0).is_ok() {
                        u64::from_le_bytes(ret_bytes)
                    } else {
                        m.bus.read_phys_u64(rsp)
                    };
                    (st, ret, rr)
                };
                let _ = emu.write_register_u64("RAX", status);
                let _ = emu.write_register_u64("RSP", rsp.wrapping_add(8));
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
            if !halted {
                let width = self.code_width(emu)?;
                let ticked_insns = {
                    #[cfg(feature = "jit")]
                    let jit_stepped: Option<u64> = if let Some(jit_arc) = &self.jit
                        && JitSession::can_accelerate(
                            emu.shadow_mode == crate::observe::ShadowMode::Off,
                            emu.observers.is_empty(),
                        )
                        && emu.state.system_ram.is_none()
                    {
                        const JIT_CYCLE_BUDGET: i64 = 4096;
                        let ram = emu.state.ram_space();
                        let mut session = jit_arc.lock().expect("JitSession lock poisoned");
                        let start_pc = emu.pc;
                        // Fast path: execute already-compiled TB (including direct self-loops
                        // and chained successor TBs) with zero SLEIGH re-lifting.
                        if let Ok(Some((next_pc, insns_run))) =
                            session.try_run_cached_tb(&mut emu.state, start_pc, JIT_CYCLE_BUDGET)
                        {
                            emu.pc = next_pc;
                            stats.instructions = stats.instructions.saturating_add(insns_run);
                            stats.jit_blocks_run = stats.jit_blocks_run.saturating_add(1);
                            Some(insns_run)
                        } else if session.record_hit(start_pc) {
                            // Lift a multi-instruction basic block (up to 32 insns),
                            // allowing a trailing direct Branch/CBranch so hot loops
                            // self-chain natively inside the executable slab.
                            const MAX_TB_INSNS: u64 = 32;
                            let mut tb_ops = Vec::new();
                            let mut cur_pc = start_pc;
                            let mut insn_count = 0u64;
                            while insn_count < MAX_TB_INSNS {
                                let Ok(bytes) = emu.state.read_space_readonly(ram, cur_pc, 15)
                                else {
                                    break;
                                };
                                if is_system_instruction(&bytes, width) {
                                    break;
                                }
                                let Ok((ops, len, _)) = emu
                                    .sleigh
                                    .decode_and_lift_with_context_override(&bytes, cur_pc, None)
                                else {
                                    break;
                                };
                                if len == 0 {
                                    break;
                                }
                                let unsafe_for_tb = ops.iter().any(|op| {
                                    matches!(
                                        op.opcode,
                                        fission_pcode_ir::ir::PcodeOpcode::BranchInd
                                            | fission_pcode_ir::ir::PcodeOpcode::Return
                                            | fission_pcode_ir::ir::PcodeOpcode::Call
                                            | fission_pcode_ir::ir::PcodeOpcode::CallInd
                                            | fission_pcode_ir::ir::PcodeOpcode::CallOther
                                            | fission_pcode_ir::ir::PcodeOpcode::Load
                                            | fission_pcode_ir::ir::PcodeOpcode::Store
                                    )
                                });
                                if unsafe_for_tb {
                                    break;
                                }
                                let has_branch = ops.iter().any(|op| {
                                    matches!(
                                        op.opcode,
                                        fission_pcode_ir::ir::PcodeOpcode::Branch
                                            | fission_pcode_ir::ir::PcodeOpcode::CBranch
                                    )
                                });
                                let branch_ok = ops.iter().all(|op| {
                                    if matches!(
                                        op.opcode,
                                        fission_pcode_ir::ir::PcodeOpcode::Branch
                                            | fission_pcode_ir::ir::PcodeOpcode::CBranch
                                    ) {
                                        op.inputs.first().is_some_and(|t| !t.is_constant)
                                    } else {
                                        true
                                    }
                                });
                                if has_branch && !branch_ok {
                                    break;
                                }
                                tb_ops.extend(ops);
                                cur_pc = cur_pc.wrapping_add(len);
                                insn_count += 1;
                                if has_branch {
                                    break;
                                }
                            }
                            if insn_count > 0 {
                                let prev_fb = session.fallback_exits;
                                if let Ok((next_pc, insns_run, _reason)) = session
                                    .execute_block_hybrid_with_cost(
                                        &mut emu.state,
                                        start_pc,
                                        &tb_ops,
                                        cur_pc,
                                        insn_count as i32,
                                        JIT_CYCLE_BUDGET,
                                    )
                                {
                                    if session.engine.has_block(start_pc)
                                        && session.fallback_exits == prev_fb
                                    {
                                        session.record_tb_meta(start_pc, cur_pc, insn_count);
                                    }
                                    emu.pc = next_pc;
                                    stats.instructions =
                                        stats.instructions.saturating_add(insns_run);
                                    stats.jit_blocks_run = stats.jit_blocks_run.saturating_add(1);
                                    Some(insns_run)
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    #[cfg(not(feature = "jit"))]
                    let jit_stepped: Option<u64> = None;

                    match jit_stepped {
                        Some(insns) => insns.max(1),
                        None => {
                            if !self.step_instruction(emu, width, &mut stepper, &mut stats)? {
                                break;
                            }
                            1
                        }
                    }
                };
                // Advance platform timers proportionally to the executed burst.
                self.machine
                    .lock()
                    .expect("PcMachine lock poisoned")
                    .tick_and_route(self.cycles_per_instruction.saturating_mul(ticked_insns));
                continue;
            }

            // 5. Halted: advance platform timers and route IRQs into PIC/IOAPIC/LAPIC.
            self.machine
                .lock()
                .expect("PcMachine lock poisoned")
                .tick_and_route(self.cycles_per_instruction);
        }

        stats.serial_output = self
            .machine
            .lock()
            .expect("PcMachine lock poisoned")
            .serial_output()
            .to_vec();
        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::ArchInfo;
    #[cfg(feature = "jit")]
    use crate::pcode::page_map::prot;
    use crate::pcode::state::MachineState;
    use crate::system::env::SystemEnv;
    use crate::system::x86::cr0;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    const CODE_BASE: u64 = 0x10_0000;
    const STACK_BASE: u64 = 0x20_0000;

    /// A guest whose memory is the emulator's own, as the JIT needs it.
    #[cfg(feature = "jit")]
    fn make_emu(code: &[u8]) -> (Emulator, Arc<Mutex<PcMachine>>) {
        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));

        let binary = LoadedBinaryBuilder::new("sys.bin".into(), DataBuffer::Heap(code.to_vec()))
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
        let mut emu =
            Emulator::new(MachineState::new(), binary, sleigh, arch, Box::new(env)).unwrap();
        let ram = emu.state.ram_space();
        emu.state
            .page_map
            .map_region(CODE_BASE, 0x2000, prot::RWX, true);
        emu.state
            .page_map
            .map_region(STACK_BASE, 0x4000, prot::RW, true);
        emu.state.write_space(ram, CODE_BASE, code).unwrap();
        emu.write_register_u64("RSP", STACK_BASE + 0x3000).unwrap();
        (emu, shared)
    }

    #[test]
    fn real_x64_efi_stub_invokes_conout_gop_alloc_memmap_and_exit_boot_services() {
        use crate::system::boot::{EFI_GOP_GUID, GopMode, install_uefi_dispatch_env};

        // Real x86-64 machine-code EFI entry (`RCX=ImageHandle`, `RDX=SystemTable`):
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
            .write_phys_bytes(0x12_3000, &256u64.to_le_bytes())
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
    #[cfg(feature = "jit")]
    fn system_runner_with_jit_matches_interpreter_on_x64_loop() {
        if !fission_jit::JitEngine::is_supported_host() {
            return;
        }
        // Real x86-64 loop computing sum of arithmetic updates then ACPI S5 poweroff:
        //   mov eax, 10
        //   mov ebx, 7
        //   mov ecx, 5
        // loop:
        //   add rax, rbx
        //   xor rax, 3
        //   dec rcx
        //   jnz loop
        //   mov dx, 0x604; mov ax, 0x2000; out dx, ax; hlt
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB8, 0x0A, 0x00, 0x00, 0x00, // mov eax, 10
            0xBB, 0x07, 0x00, 0x00, 0x00, // mov ebx, 7
            0xB9, 0x05, 0x00, 0x00, 0x00, // mov ecx, 5
            // loop @ +15:
            0x48, 0x01, 0xD8,             // add rax, rbx
            0x48, 0x83, 0xF0, 0x03,       // xor rax, 3
            0x48, 0xFF, 0xC9,             // dec rcx
            0x75, 0xF4,                   // jnz -12 (back to +15)
            0x66, 0xBA, 0x04, 0x06,       // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,       // mov ax, 0x2000
            0x66, 0xEF,                   // out dx, ax
            0xF4,                         // hlt
        ];

        // 1) Pure interpreter baseline.
        let (mut emu_interp, sh_interp) = make_emu(code);
        let stats_interp = SystemRunner::new(Arc::clone(&sh_interp))
            .run(&mut emu_interp, 128)
            .unwrap();
        assert!(stats_interp.powered_off);
        assert_eq!(stats_interp.jit_blocks_run, 0);

        // 2) JIT-accelerated run (hot_threshold = 2 promotes loop body on iteration 2).
        let (mut emu_jit, sh_jit) = make_emu(code);
        let session = Arc::new(Mutex::new(
            JitSession::from_machine_state(&emu_jit.state, 128 * 1024, 2).unwrap(),
        ));
        let stats_jit = SystemRunner::new(Arc::clone(&sh_jit))
            .with_jit(Arc::clone(&session))
            .run(&mut emu_jit, 128)
            .unwrap();
        assert!(stats_jit.powered_off);
        assert!(
            stats_jit.jit_blocks_run > 0,
            "expected SystemRunner to execute hot x86-64 instructions via JIT"
        );
        assert_eq!(
            emu_jit.read_register_u64("RAX").unwrap(),
            emu_interp.read_register_u64("RAX").unwrap()
        );
        assert_eq!(
            emu_jit.read_register_u64("RCX").unwrap(),
            emu_interp.read_register_u64("RCX").unwrap()
        );
        // Multi-instruction TB fuses `add rax, rbx; xor rax, 3; dec rcx; jnz loop`
        // and self-chains the back-edge natively in executable memory so all
        // remaining iterations finish in a SINGLE native JIT call!
        assert_eq!(stats_jit.instructions, stats_interp.instructions);
        assert_eq!(
            stats_jit.jit_blocks_run, 1,
            "expected self-chained loop TB to finish in 1 native call (got {} calls)",
            stats_jit.jit_blocks_run
        );
        let s = session.lock().unwrap();
        assert_eq!(
            s.fallback_exits, 0,
            "expected 100% native JIT coverage on x64 arithmetic loop"
        );
        assert_eq!(s.hybrid_ops_fallback, 0);
        assert!(
            s.engine.links_patched() >= 1,
            "expected self-chained native back-edge link (got {})",
            s.engine.links_patched()
        );
    }

    #[test]
    #[cfg(feature = "jit")]
    fn system_runner_jit_self_chained_100k_loop_and_cr3_flush() {
        if !fission_jit::JitEngine::is_supported_host() {
            return;
        }
        // Real x86-64 100,000-iteration arithmetic loop followed by ACPI S5 poweroff.
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB8, 0x01, 0x00, 0x00, 0x00,             // mov eax, 1
            0xBB, 0x07, 0x00, 0x00, 0x00,             // mov ebx, 7
            0xB9, 0xA0, 0x86, 0x01, 0x00,             // mov ecx, 100_000
            // loop @ +15:
            0x48, 0x01, 0xD8,                         // add rax, rbx
            0x48, 0x83, 0xF0, 0x03,                   // xor rax, 3
            0x48, 0xFF, 0xC9,                         // dec rcx
            0x75, 0xF4,                               // jnz -12 (back to +15)
            0x66, 0xBA, 0x04, 0x06,                   // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,                   // mov ax, 0x2000
            0x66, 0xEF,                               // out dx, ax
            0xF4,                                     // hlt
        ];

        let (mut emu_jit, sh_jit) = make_emu(code);
        let session = Arc::new(Mutex::new(
            JitSession::from_machine_state(&emu_jit.state, 128 * 1024, 2).unwrap(),
        ));
        let runner = SystemRunner::new(Arc::clone(&sh_jit)).with_jit(Arc::clone(&session));
        let stats = runner.run(&mut emu_jit, 2000).unwrap();
        assert!(stats.powered_off);

        // Independent pure-Rust oracle for the 100,000-iteration loop.
        let mut expected_rax = 1u64;
        for _ in 0..100_000 {
            expected_rax = expected_rax.wrapping_add(7) ^ 3;
        }
        assert_eq!(emu_jit.read_register_u64("RCX").unwrap(), 0);
        // RAX was overwritten by `mov ax, 0x2000` for ACPI S5; verify exact count and low/high bytes.
        assert_eq!(
            emu_jit.read_register_u64("RAX").unwrap(),
            (expected_rax & !0xFFFF) | 0x2000
        );
        // 3 setup + 100_000 * 4 loop + 3 poweroff = 400_006 guest instructions!
        assert_eq!(stats.instructions, 400_006);
        assert!(
            session.lock().unwrap().engine.links_patched() >= 1,
            "expected self-chained loop back-edge"
        );
        assert!(
            stats.jit_blocks_run <= 120,
            "expected ~98 budget-preempted native bursts for 400k insns (got {})",
            stats.jit_blocks_run
        );
        assert!(session.lock().unwrap().budget_exits > 0);
        assert!(session.lock().unwrap().relifts_skipped > 0);
        assert!(session.lock().unwrap().engine.block_count() > 0);
    }

    /// Compiled blocks are found by linear address, so whatever may give one a
    /// new meaning drops them. A guest flushes its TLB by loading the CR3 it
    /// already has, which is what this one does.
    #[test]
    #[cfg(feature = "jit")]
    fn loading_cr3_drops_every_compiled_block() {
        if !fission_jit::JitEngine::is_supported_host() {
            return;
        }
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB9, 0x40, 0x00, 0x00, 0x00,             // mov ecx, 64
            // loop @ +5:
            0x48, 0xFF, 0xC9,                         // dec rcx
            0x75, 0xFB,                               // jnz -5
            0x0F, 0x20, 0xDA,                         // mov rdx, cr3
            0x0F, 0x22, 0xDA,                         // mov cr3, rdx
            0xF4,                                     // hlt
        ];
        for (steps_after_loop, blocks_left) in [(1, true), (2, false)] {
            let (mut emu, machine) = make_emu(code);
            let session = Arc::new(Mutex::new(
                JitSession::from_machine_state(&emu.state, 128 * 1024, 2).unwrap(),
            ));
            let runner = SystemRunner::new(machine).with_jit(Arc::clone(&session));
            while emu.pc != CODE_BASE + 10 {
                runner.run(&mut emu, 1).unwrap();
            }
            runner.run(&mut emu, steps_after_loop).unwrap();
            assert_eq!(
                session.lock().unwrap().engine.block_count() > 0,
                blocks_left,
                "{steps_after_loop} instructions after the loop"
            );
        }
    }

    /// The p-code of a system instruction has no exceptions and no privilege
    /// checks, so a block that contained one would run on past them.
    #[test]
    #[cfg(feature = "jit")]
    fn a_system_instruction_is_never_compiled() {
        if !fission_jit::JitEngine::is_supported_host() {
            return;
        }
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB9, 0x14, 0x00, 0x00, 0x00,             // mov ecx, 20
            0xBE, 0x08, 0x00, 0x00, 0x00,             // mov esi, 8
            // loop @ +10:
            0xB8, 0x07, 0x00, 0x00, 0x00,             // mov eax, 7
            0x48, 0x31, 0xD2,                         // xor rdx, rdx
            0x48, 0xF7, 0xF6,                         // div rsi
            0x48, 0xFF, 0xCE,                         // dec rsi
            0x48, 0xFF, 0xC9,                         // dec rcx
            0x75, 0xED,                               // jnz -19 (back to +10)
            0xF4,                                     // hlt
        ];
        let (mut emu, machine) = make_emu(code);
        let session = Arc::new(Mutex::new(
            JitSession::from_machine_state(&emu.state, 128 * 1024, 2).unwrap(),
        ));
        // The ninth round divides by zero, and a guest in this configuration
        // has no way to be told.
        let error = SystemRunner::new(machine)
            .with_jit(Arc::clone(&session))
            .run(&mut emu, 256)
            .unwrap_err();
        let error = error.downcast::<crate::system::UnsupportedGuest>().unwrap();
        assert_eq!((error.pc, emu.pc), (CODE_BASE + 18, CODE_BASE + 18));
        assert_eq!(emu.read_register_u64("RCX").unwrap(), 12);
        assert!(session.lock().unwrap().engine.block_count() > 0);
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
