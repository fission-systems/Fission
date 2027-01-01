//! Full-system execution loop coupling `Emulator`, `PcMachine`, device ticks,
//! IRQ routing (PIT/UART/PS2/ATA/HPET -> PIC/IOAPIC -> LAPIC), and `HLT` wakeup.

use std::sync::{Arc, Mutex};

use anyhow::Result;

use crate::core::Emulator;
use crate::system::boot::{UefiFirmware, UefiServiceId, dispatch_uefi_call};
use crate::system::devices::{AcpiPmDevice, Ps2Controller};
use crate::system::env::{pack_live_rflags, unpack_live_rflags};
#[cfg(feature = "jit")]
use crate::system::jit::JitSession;
use crate::system::machine::PcMachine;
use crate::system::mode_switch::{DecodeWidth, ModeSwitcher};
use crate::system::smp::VcpuActivity;
use crate::system::x86::{
    InterruptError, InterruptRegs, IretOutcome, X86Mode, deliver_interrupt, iret_32, iret_64,
    iret_real, rflags, vector,
};

fn build_ap_emulator(
    machine: &Arc<Mutex<PcMachine>>,
    start_pc: u64,
    mode: X86Mode,
) -> Result<(Emulator, ModeSwitcher)> {
    use crate::arch::ArchInfo;
    use crate::pcode::state::MachineState;
    use crate::system::env::SystemEnv;
    use crate::system::machine::SystemBusRamAdapter;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    let width = DecodeWidth::from_mode(mode);
    let lang = width.language_id();
    let binary = LoadedBinaryBuilder::new("ap.bin".into(), DataBuffer::Heap(vec![0x90]))
        .format("raw")
        .is_64bit(width.is_64bit())
        .image_base(start_pc)
        .entry_point(start_pc)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: start_pc,
            virtual_size: 1,
            file_offset: 0,
            file_size: 1,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .arch_spec(lang)
        .build()?;
    let load_spec = binary
        .load_spec()
        .ok_or_else(|| anyhow::anyhow!("missing load spec for {lang}"))?
        .clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no SLEIGH frontend available for {lang}"))?;
    let arch = ArchInfo::from_language_id(lang, Some(&binary))?;
    let mut state = MachineState::new();
    state.system_ram = Some(Arc::new(SystemBusRamAdapter::new(Arc::clone(machine))));
    let env = SystemEnv::from_shared(Arc::clone(machine));
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env))?;
    emu.pc = start_pc;
    Ok((emu, ModeSwitcher::new(width)))
}

fn sync_cr8_and_lapic_tpr(m: &mut PcMachine, g_cr8: Option<u64>) -> Option<u64> {
    let lapic_id = m.lapic;
    let tpr = m
        .bus
        .device::<crate::system::devices::LocalApic>(lapic_id)
        .map(crate::system::devices::LocalApic::tpr)?;
    let tpr_class = u64::from((tpr >> 4) & 0x0F);
    if let Some(v) = g_cr8 {
        let masked = v & 0x0F;
        if masked != m.cpu.cr8 {
            m.cpu.cr8 = masked;
            if let Some(apic) = m
                .bus
                .device_mut::<crate::system::devices::LocalApic>(lapic_id)
            {
                // Per Intel SDM Vol. 3A 10.8.3.1, MOV to CR8 sets TPR[3:0] to 0.
                apic.set_tpr((masked as u32) << 4);
            }
            return None;
        }
    }
    if tpr_class != m.cpu.cr8 {
        m.cpu.cr8 = tpr_class;
        return Some(tpr_class);
    }
    None
}

fn sync_machine_control_regs(
    machine: &Arc<Mutex<PcMachine>>,
    emu: &mut Emulator,
) -> (X86Mode, bool) {
    let g_cr0 = emu.read_register_u64("CR0").ok();
    let g_cr3 = emu.read_register_u64("CR3").ok();
    let g_cr4 = emu.read_register_u64("CR4").ok();
    let g_cr8 = emu.read_register_u64("CR8").ok();
    let mut flush_jit = false;
    let (mode, cr8_writeback) = {
        let mut m = machine.lock().expect("PcMachine lock poisoned");
        if let Some(v) = g_cr4.filter(|&v| v != 0 && v != m.cpu.cr4) {
            let flush_global = ((v ^ m.cpu.cr4) & crate::system::x86::cr4::PGE) != 0;
            m.cpu.cr4 = v;
            m.mmu.flush_tlb(flush_global);
            flush_jit |= flush_global;
        }
        if let Some(v) = g_cr0.filter(|&v| v != 0 && v != m.cpu.cr0) {
            let mode_changed = ((v ^ m.cpu.cr0)
                & (crate::system::x86::cr0::PG | crate::system::x86::cr0::PE))
                != 0;
            m.cpu.write_cr0(v);
            flush_jit |= mode_changed;
        }
        if let Some(v) = g_cr3.filter(|&v| v != 0 && v != m.cpu.cr3) {
            m.cpu.cr3 = v;
            m.mmu.flush_tlb(false);
            flush_jit = true;
        }
        if let Ok(v) = emu.read_register_u64("XCR0")
            && (v & 1) != 0
            && v != m.cpu.xcr0
        {
            m.cpu.xcr0 = v;
        }
        let cr8_wb = sync_cr8_and_lapic_tpr(&mut m, g_cr8);
        (m.cpu.mode(), cr8_wb)
    };
    if let Some(val) = cr8_writeback {
        let _ = emu.write_register_u64("CR8", val);
    }
    (mode, flush_jit)
}

fn deliver_ap_vector(
    machine: &Arc<Mutex<PcMachine>>,
    emu: &mut Emulator,
    mode: X86Mode,
    vec: u8,
    ret_pc: u64,
    error_code: Option<u64>,
    is_exception: bool,
    stats: &mut SystemRunStats,
) -> bool {
    let live_rf = pack_live_rflags(emu);
    let sp = read_stack_ptr(emu, mode);
    let outcome = {
        let mut m = machine.lock().expect("PcMachine lock poisoned");
        let cs_base = if mode == X86Mode::Real {
            m.cpu.cs.base
        } else {
            0
        };
        let regs = InterruptRegs {
            rip: ret_pc.wrapping_sub(cs_base),
            rsp: sp,
            rflags: live_rf,
        };
        let m_ref = &mut *m;
        match deliver_interrupt(
            &mut m_ref.cpu,
            &mut m_ref.mmu,
            &mut m_ref.bus,
            regs,
            vec,
            error_code,
            is_exception,
        ) {
            Ok(out) => {
                let new_base = if mode == X86Mode::Real {
                    m_ref.cpu.cs.base
                } else {
                    0
                };
                Some((out, new_base))
            }
            Err(_) => {
                stats.triple_faulted = m_ref.cpu.triple_faulted;
                None
            }
        }
    };
    let Some((out, new_base)) = outcome else {
        return false;
    };
    emu.pc = new_base.wrapping_add(out.new_rip);
    write_stack_ptr(emu, mode, out.new_rsp);
    unpack_live_rflags(emu, out.new_rflags);
    stats.interrupts_delivered = stats.interrupts_delivered.saturating_add(1);
    true
}

fn deliver_ap_lapic_irq(
    machine: &Arc<Mutex<PcMachine>>,
    emu: &mut Emulator,
    mode: X86Mode,
    stats: &mut SystemRunStats,
) -> bool {
    let nmi_pending = machine
        .lock()
        .expect("PcMachine lock poisoned")
        .poll_pending_nmi();
    if nmi_pending {
        return deliver_ap_vector(machine, emu, mode, vector::NMI, emu.pc, None, false, stats);
    }
    let if_set = emu.read_register_u64("IF").is_ok_and(|v| v != 0);
    if !if_set {
        machine
            .lock()
            .expect("PcMachine lock poisoned")
            .cpu
            .interrupt_shadow = false;
        return false;
    }
    let vec = {
        let mut m = machine.lock().expect("PcMachine lock poisoned");
        if m.cpu.interrupt_shadow {
            m.cpu.interrupt_shadow = false;
            return false;
        }
        let lapic_id = m.lapic;
        m.bus
            .device_mut::<crate::system::devices::LocalApic>(lapic_id)
            .and_then(crate::system::devices::LocalApic::ack_next_vector)
    };
    let Some(vec) = vec else {
        return false;
    };
    deliver_ap_vector(machine, emu, mode, vec, emu.pc, None, false, stats)
}

fn exec_ap_instruction(
    machine: &Arc<Mutex<PcMachine>>,
    emu: &mut Emulator,
    ms: &mut ModeSwitcher,
    mode: X86Mode,
    is_sti: bool,
    stats: &mut SystemRunStats,
) -> Result<()> {
    let fault_pc = emu.pc;
    let rf = pack_live_rflags(emu);
    {
        let mut m = machine.lock().expect("PcMachine lock poisoned");
        m.last_page_fault = None;
        m.current_rflags = rf;
    }
    if let Err(err) = emu.step_single_instruction() {
        let fault = machine
            .lock()
            .expect("PcMachine lock poisoned")
            .last_page_fault
            .take();
        let Some(fault) = fault else {
            return Err(err);
        };
        machine.lock().expect("PcMachine lock poisoned").cpu.cr2 = fault.linear_addr;
        let _ = emu.write_register_u64("CR2", fault.linear_addr);
        let _ = deliver_ap_vector(
            machine,
            emu,
            mode,
            vector::PAGE_FAULT,
            fault_pc,
            Some(fault.error_code),
            true,
            stats,
        );
        return Ok(());
    }
    if is_sti {
        machine
            .lock()
            .expect("PcMachine lock poisoned")
            .cpu
            .interrupt_shadow = true;
    }
    let (new_mode, _) = sync_machine_control_regs(machine, emu);
    let _ = ms.ensure_mode(emu, new_mode)?;
    stats.instructions = stats.instructions.saturating_add(1);
    Ok(())
}

fn step_swapped_ap(
    machine: &Arc<Mutex<PcMachine>>,
    ap_idx: usize,
    emu: &mut Emulator,
    ms: &mut ModeSwitcher,
    stats: &mut SystemRunStats,
) -> Result<()> {
    let mode = machine.lock().expect("PcMachine lock poisoned").cpu.mode();
    let _ = ms.ensure_mode(emu, mode)?;
    if deliver_ap_lapic_irq(machine, emu, mode, stats) {
        return Ok(());
    }
    let ram = emu.state.ram_space();
    let peek = emu
        .state
        .read_space_readonly(ram, emu.pc, 2)
        .unwrap_or_default();
    let first = peek.first().copied();
    let is_hlt = first == Some(0xF4);
    let is_sti = first == Some(0xFB);
    let is_iretq =
        mode == X86Mode::Long64 && peek.len() == 2 && (peek[0] & 0xF8) == 0x48 && peek[1] == 0xCF;
    let is_iret_short = matches!(
        mode,
        X86Mode::Real | X86Mode::Protected32 | X86Mode::Compatibility
    ) && first == Some(0xCF);
    let sw_int: Option<(u8, u64)> = match first {
        Some(0xF1) => Some((vector::DEBUG, 1)),
        Some(0xCC) => Some((vector::BREAKPOINT, 1)),
        Some(0xCD) if peek.len() == 2 => Some((peek[1], 2)),
        _ => None,
    };
    if is_hlt {
        emu.pc = emu.pc.wrapping_add(1);
        let mut m = machine.lock().expect("PcMachine lock poisoned");
        m.cpu.halted = true;
        m.smp.vcpus[ap_idx].activity = VcpuActivity::Halted;
        stats.instructions = stats.instructions.saturating_add(1);
        return Ok(());
    }
    if let Some((vec, insn_len)) = sw_int {
        let ret_pc = emu.pc.wrapping_add(insn_len);
        let _ = deliver_ap_vector(machine, emu, mode, vec, ret_pc, None, false, stats);
        stats.instructions = stats.instructions.saturating_add(1);
        return Ok(());
    }
    if is_iretq || is_iret_short {
        let sp = read_stack_ptr(emu, mode);
        let live_rf = pack_live_rflags(emu);
        let (out, new_base) = {
            let mut m = machine.lock().expect("PcMachine lock poisoned");
            let out = unwind_iret(&mut m, mode, sp, live_rf)?;
            let base = if mode == X86Mode::Real {
                m.cpu.cs.base
            } else {
                0
            };
            (out, base)
        };
        emu.pc = new_base.wrapping_add(out.rip);
        write_stack_ptr(emu, mode, out.rsp);
        unpack_live_rflags(emu, out.rflags);
        stats.instructions = stats.instructions.saturating_add(1);
        return Ok(());
    }
    exec_ap_instruction(machine, emu, ms, mode, is_sti, stats)
}

fn read_stack_ptr(emu: &mut Emulator, mode: X86Mode) -> u64 {
    let names: &[&str] = match mode {
        X86Mode::Long64 => &["RSP"],
        X86Mode::Protected32 | X86Mode::Compatibility => &["ESP", "RSP"],
        X86Mode::Real | X86Mode::Protected16 => &["SP", "ESP", "RSP"],
    };
    names
        .iter()
        .find_map(|name| emu.read_register_u64(name).ok())
        .unwrap_or(0)
}

fn write_stack_ptr(emu: &mut Emulator, mode: X86Mode, val: u64) {
    let names: &[&str] = match mode {
        X86Mode::Long64 => &["RSP"],
        X86Mode::Protected32 | X86Mode::Compatibility => &["ESP", "RSP"],
        X86Mode::Real | X86Mode::Protected16 => &["SP", "ESP", "RSP"],
    };
    for name in names {
        if emu.write_register_u64(name, val).is_ok() {
            return;
        }
    }
}

fn unwind_iret(
    m: &mut PcMachine,
    mode: X86Mode,
    sp: u64,
    live_rf: u64,
) -> Result<IretOutcome, InterruptError> {
    match mode {
        X86Mode::Long64 => iret_64(&mut m.cpu, &mut m.mmu, &mut m.bus, sp, live_rf),
        X86Mode::Protected32 | X86Mode::Compatibility => {
            iret_32(&mut m.cpu, &mut m.mmu, &mut m.bus, sp as u32, live_rf)
        }
        X86Mode::Real | X86Mode::Protected16 => Ok(iret_real(&mut m.cpu, &mut m.bus, sp as u16)),
    }
}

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
    pub mode_switcher: Option<Arc<Mutex<ModeSwitcher>>>,
    #[cfg(feature = "jit")]
    pub jit: Option<Arc<Mutex<JitSession>>>,
}

impl SystemRunner {
    pub fn new(machine: Arc<Mutex<PcMachine>>) -> Self {
        Self {
            machine,
            cycles_per_instruction: 1000,
            uefi: None,
            mode_switcher: None,
            #[cfg(feature = "jit")]
            jit: None,
        }
    }

    pub fn with_uefi(mut self, fw: Arc<Mutex<UefiFirmware>>) -> Self {
        self.uefi = Some(fw);
        self
    }

    pub fn with_mode_switcher(mut self, switcher: Arc<Mutex<ModeSwitcher>>) -> Self {
        self.mode_switcher = Some(switcher);
        self
    }

    #[cfg(feature = "jit")]
    pub fn with_jit(mut self, session: Arc<Mutex<JitSession>>) -> Self {
        self.jit = Some(session);
        self
    }

    /// Synchronize guest `CR0`/`CR3`/`CR4` register values into `PcMachine`
    /// and flush the software TLB (plus optional JIT cache) whenever paging
    /// configuration or `CR3` changes.
    fn sync_control_regs(&self, emu: &mut Emulator) {
        let (mode, mut flush_jit) = sync_machine_control_regs(&self.machine, emu);
        if let Some(ms_arc) = &self.mode_switcher {
            let mode_changed = ms_arc
                .lock()
                .expect("ModeSwitcher lock poisoned")
                .ensure_mode(emu, mode)
                .unwrap_or(false);
            if mode_changed {
                flush_jit = true;
            }
        }
        #[cfg(feature = "jit")]
        if flush_jit && let Some(jit_arc) = &self.jit {
            let _ = jit_arc
                .lock()
                .expect("JitSession lock poisoned")
                .flush_all();
        }
        #[cfg(not(feature = "jit"))]
        let _ = flush_jit;
    }

    fn step_active_aps(
        &self,
        ap_emus: &mut Vec<Option<(Emulator, ModeSwitcher)>>,
        stats: &mut SystemRunStats,
    ) -> Result<()> {
        let active_aps: Vec<(usize, u64, X86Mode)> = {
            let m = self.machine.lock().expect("PcMachine lock poisoned");
            m.smp
                .vcpus
                .iter()
                .enumerate()
                .skip(1)
                .filter_map(|(idx, v)| match v.activity {
                    VcpuActivity::Active => {
                        Some((idx, v.cpu.cs.base.wrapping_add(v.rip), v.cpu.mode()))
                    }
                    _ => None,
                })
                .collect()
        };
        if active_aps.is_empty() {
            return Ok(());
        }
        let cpu_count = self
            .machine
            .lock()
            .expect("PcMachine lock poisoned")
            .smp
            .cpu_count();
        if ap_emus.len() < cpu_count {
            ap_emus.resize_with(cpu_count, || None);
        }
        for (ap_idx, start_pc, mode) in active_aps {
            let slot = &mut ap_emus[ap_idx];
            if slot.is_none() {
                *slot = Some(build_ap_emulator(&self.machine, start_pc, mode)?);
            }
            let Some((emu, ms)) = slot.as_mut() else {
                continue;
            };
            self.machine
                .lock()
                .expect("PcMachine lock poisoned")
                .swap_active_vcpu(ap_idx);
            let res = step_swapped_ap(&self.machine, ap_idx, emu, ms, stats);
            let mut m = self.machine.lock().expect("PcMachine lock poisoned");
            m.swap_active_vcpu(ap_idx);
            let _ = m.route_pending_ipis();
            drop(m);
            res?;
        }
        Ok(())
    }

    pub fn run(&self, emu: &mut Emulator, max_steps: u64) -> Result<SystemRunStats> {
        let mut stats = SystemRunStats::default();
        let mut ap_emus: Vec<Option<(Emulator, ModeSwitcher)>> = Vec::new();
        #[cfg(feature = "jit")]
        let mut replay_interp_countdown: u32 = 0;
        #[cfg(feature = "jit")]
        let ctrl_reg_locs: Vec<(u64, u64)> = ["CR0", "CR2", "CR3", "CR4", "CR8", "XCR0"]
            .into_iter()
            .filter_map(|name| {
                emu.register_location(name)
                    .ok()
                    .map(|(sp, off, _)| (sp, off))
            })
            .collect();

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

            // 2. Deliver pending NMI (bypasses IF/TPR/SVR), or maskable IRQ if live IF=1.
            // SLEIGH's `CLI`/`STI` update the standalone `IF` register without touching
            // packed `rflags.IF`, so never OR stale `rflags.IF` here.
            let nmi_pending = self
                .machine
                .lock()
                .expect("PcMachine lock poisoned")
                .poll_pending_nmi();
            let if_set = emu.read_register_u64("IF").is_ok_and(|v| v != 0);
            if nmi_pending || if_set {
                let live_rflags = pack_live_rflags(emu);
                let irq_mode = self
                    .machine
                    .lock()
                    .expect("PcMachine lock poisoned")
                    .cpu
                    .mode();
                let irq_rsp = read_stack_ptr(emu, irq_mode);
                let (delivered, new_base) = {
                    let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                    let next_vec = if nmi_pending {
                        Some(vector::NMI)
                    } else if m.cpu.interrupt_shadow {
                        m.cpu.interrupt_shadow = false;
                        None
                    } else {
                        m.poll_next_interrupt()
                    };
                    if let Some(vec) = next_vec {
                        let cs_base = if irq_mode == X86Mode::Real {
                            m.cpu.cs.base
                        } else {
                            0
                        };
                        let regs = InterruptRegs {
                            rip: emu.pc.wrapping_sub(cs_base),
                            rsp: irq_rsp,
                            rflags: if nmi_pending {
                                live_rflags
                            } else {
                                live_rflags | rflags::IF
                            },
                        };
                        let m_ref = &mut *m;
                        match deliver_interrupt(
                            &mut m_ref.cpu,
                            &mut m_ref.mmu,
                            &mut m_ref.bus,
                            regs,
                            vec,
                            None,
                            false,
                        ) {
                            Ok(outcome) => {
                                let base = if irq_mode == X86Mode::Real {
                                    m_ref.cpu.cs.base
                                } else {
                                    0
                                };
                                (Some(outcome), base)
                            }
                            Err(_) => {
                                stats.triple_faulted = m_ref.cpu.triple_faulted;
                                (None, 0)
                            }
                        }
                    } else {
                        (None, 0)
                    }
                };
                if let Some(outcome) = delivered {
                    let mode = self
                        .machine
                        .lock()
                        .expect("PcMachine lock poisoned")
                        .cpu
                        .mode();
                    emu.pc = new_base.wrapping_add(outcome.new_rip);
                    write_stack_ptr(emu, mode, outcome.new_rsp);
                    unpack_live_rflags(emu, outcome.new_rflags);
                    stats.interrupts_delivered = stats.interrupts_delivered.saturating_add(1);
                }
            } else {
                // Consume any STI shadow even if IF was subsequently cleared.
                self.machine
                    .lock()
                    .expect("PcMachine lock poisoned")
                    .cpu
                    .interrupt_shadow = false;
            }

            if stats.triple_faulted {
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
                let (status, ret_addr, reset_req, exit_req) = {
                    let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                    let mut fw = fw_arc.lock().expect("UefiFirmware lock poisoned");
                    let st =
                        dispatch_uefi_call(&mut fw, &mut m.bus, service, rcx, rdx, r8, r9, rsp);
                    let rr = fw.reset_request.take();
                    let er = fw.exit_request.take();
                    let mut ret_bytes = [0u8; 8];
                    let ret = if m.read_virt_bytes(rsp, &mut ret_bytes, 0).is_ok() {
                        u64::from_le_bytes(ret_bytes)
                    } else {
                        m.bus.read_phys_u64(rsp)
                    };
                    (st, ret, rr, er)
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
                if exit_req.is_some() {
                    break;
                }
                continue;
            }

            // 4. Execute one guest instruction (unless halted waiting for IRQ).
            let (halted, mode) = {
                let m = self.machine.lock().expect("PcMachine lock poisoned");
                (m.cpu.halted, m.cpu.mode())
            };
            if !halted {
                // Peek up to 2 bytes for privileged control instructions whose SLEIGH
                // lifting omits architectural side effects:
                // - HLT (0xF4): sleep CPU until IRQ instead of looping on `goto inst_start`
                // - STI (0xFB): record 1-instruction interrupt shadow (`sti; hlt`)
                // - IRETQ (REX.W + 0xCF) / Real-mode IRET (0xCF): unwind full frame and unpack IF
                let ram = emu.state.ram_space();
                let peek = emu
                    .state
                    .read_space_readonly(ram, emu.pc, 2)
                    .unwrap_or_default();
                let first = peek.first().copied();
                let is_hlt = first == Some(0xF4);
                let is_sti = first == Some(0xFB);
                let is_iretq = mode == X86Mode::Long64
                    && peek.len() == 2
                    && (peek[0] & 0xF8) == 0x48
                    && peek[1] == 0xCF;
                let is_iret_short = matches!(
                    mode,
                    X86Mode::Real | X86Mode::Protected32 | X86Mode::Compatibility
                ) && first == Some(0xCF);
                let sw_int: Option<(u8, u64)> = match first {
                    Some(0xF1) => Some((vector::DEBUG, 1)),
                    Some(0xCC) => Some((vector::BREAKPOINT, 1)),
                    Some(0xCD) if peek.len() == 2 => Some((peek[1], 2)),
                    _ => None,
                };
                if is_hlt {
                    emu.pc = emu.pc.wrapping_add(1);
                    self.machine
                        .lock()
                        .expect("PcMachine lock poisoned")
                        .cpu
                        .halted = true;
                    stats.instructions = stats.instructions.saturating_add(1);
                } else if let Some((vec, insn_len)) = sw_int {
                    let ret_rip = emu.pc.wrapping_add(insn_len);
                    let rsp = read_stack_ptr(emu, mode);
                    let live_rf = pack_live_rflags(emu);
                    let delivered = {
                        let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                        let cs_base = if mode == X86Mode::Real {
                            m.cpu.cs.base
                        } else {
                            0
                        };
                        let regs = InterruptRegs {
                            rip: ret_rip.wrapping_sub(cs_base),
                            rsp,
                            rflags: live_rf,
                        };
                        let m_ref = &mut *m;
                        match deliver_interrupt(
                            &mut m_ref.cpu,
                            &mut m_ref.mmu,
                            &mut m_ref.bus,
                            regs,
                            vec,
                            None,
                            false,
                        ) {
                            Ok(outcome) => {
                                let new_base = if mode == X86Mode::Real {
                                    m_ref.cpu.cs.base
                                } else {
                                    0
                                };
                                Ok((outcome, new_base))
                            }
                            Err(_) => {
                                stats.triple_faulted = m_ref.cpu.triple_faulted;
                                Err(())
                            }
                        }
                    };
                    match delivered {
                        Ok((outcome, new_base)) => {
                            #[cfg(feature = "jit")]
                            {
                                replay_interp_countdown = 0;
                            }
                            emu.pc = new_base.wrapping_add(outcome.new_rip);
                            write_stack_ptr(emu, mode, outcome.new_rsp);
                            unpack_live_rflags(emu, outcome.new_rflags);
                            stats.instructions = stats.instructions.saturating_add(1);
                            stats.interrupts_delivered =
                                stats.interrupts_delivered.saturating_add(1);
                        }
                        Err(()) => break,
                    }
                    self.machine
                        .lock()
                        .expect("PcMachine lock poisoned")
                        .tick_and_route(self.cycles_per_instruction);
                    continue;
                } else if is_iretq || is_iret_short {
                    let rsp = read_stack_ptr(emu, mode);
                    let live_rf = pack_live_rflags(emu);
                    let outcome = {
                        let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                        unwind_iret(&mut m, mode, rsp, live_rf).map(|ret| {
                            let new_base = if mode == X86Mode::Real {
                                m.cpu.cs.base
                            } else {
                                0
                            };
                            (ret, new_base)
                        })
                    };
                    match outcome {
                        Ok((ret, new_base)) => {
                            emu.pc = new_base.wrapping_add(ret.rip);
                            write_stack_ptr(emu, mode, ret.rsp);
                            unpack_live_rflags(emu, ret.rflags);
                            stats.instructions = stats.instructions.saturating_add(1);
                        }
                        Err(_) => {
                            stats.triple_faulted = self
                                .machine
                                .lock()
                                .expect("PcMachine lock poisoned")
                                .cpu
                                .triple_faulted;
                            break;
                        }
                    }
                    self.machine
                        .lock()
                        .expect("PcMachine lock poisoned")
                        .tick_and_route(self.cycles_per_instruction);
                    continue;
                } else {
                    #[cfg(feature = "jit")]
                    let mut jit_pf_after_mmio: Option<
                        crate::system::x86::PageWalkFault,
                    > = None;
                    #[cfg(feature = "jit")]
                    let jit_stepped: Option<u64> = if !is_sti
                        && replay_interp_countdown == 0
                        && let Some(jit_arc) = &self.jit
                        && JitSession::can_accelerate(
                            emu.shadow_mode == crate::observe::ShadowMode::Off,
                            emu.observers.is_empty(),
                        ) {
                        const JIT_CYCLE_BUDGET: i64 = 4096;
                        let has_sys_ram = emu.state.system_ram.is_some();
                        let paging_on = (self
                            .machine
                            .lock()
                            .expect("PcMachine lock poisoned")
                            .cpu
                            .cr0
                            & crate::system::x86::cr0::PG)
                            != 0;
                        let allow_bus_mem = has_sys_ram;
                        let cur_rflags = if paging_on { pack_live_rflags(emu) } else { 0 };
                        let mut session = jit_arc.lock().expect("JitSession lock poisoned");
                        let start_pc = emu.pc;
                        // Fast path: execute already-compiled TB (including direct self-loops
                        // and chained successor TBs) with zero SLEIGH re-lifting.
                        enum CachedDispatch {
                            Hit(u64, u64),
                            FaultRollback,
                            FaultAfterMmio(crate::system::x86::PageWalkFault),
                            Miss,
                        }
                        let cached_res = if allow_bus_mem && paging_on {
                            let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                            let m_ref = &mut *m;
                            match session.try_run_cached_tb_paged(
                                &mut emu.state,
                                &mut m_ref.cpu,
                                &mut m_ref.mmu,
                                &mut m_ref.bus,
                                cur_rflags,
                                start_pc,
                                JIT_CYCLE_BUDGET,
                            ) {
                                Ok(crate::system::jit::PagedJitOutcome::Completed {
                                    next_pc,
                                    cycles,
                                }) => CachedDispatch::Hit(next_pc, cycles),
                                Ok(crate::system::jit::PagedJitOutcome::PageFaultRollback {
                                    ..
                                }) => CachedDispatch::FaultRollback,
                                Ok(crate::system::jit::PagedJitOutcome::PageFaultAfterMmio {
                                    fault,
                                }) => CachedDispatch::FaultAfterMmio(fault),
                                _ => CachedDispatch::Miss,
                            }
                        } else if allow_bus_mem {
                            let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                            match session.try_run_cached_tb_with_bus(
                                &mut emu.state,
                                &mut m.bus,
                                start_pc,
                                JIT_CYCLE_BUDGET,
                            ) {
                                Ok(Some((next_pc, cycles))) => CachedDispatch::Hit(next_pc, cycles),
                                _ => CachedDispatch::Miss,
                            }
                        } else {
                            match session.try_run_cached_tb(
                                &mut emu.state,
                                start_pc,
                                JIT_CYCLE_BUDGET,
                            ) {
                                Ok(Some((next_pc, cycles))) => CachedDispatch::Hit(next_pc, cycles),
                                _ => CachedDispatch::Miss,
                            }
                        };
                        match cached_res {
                            CachedDispatch::Hit(next_pc, insns_run) => {
                                emu.pc = next_pc;
                                emu.inst_count = emu.inst_count.saturating_add(insns_run);
                                stats.instructions = stats.instructions.saturating_add(insns_run);
                                stats.jit_blocks_run = stats.jit_blocks_run.saturating_add(1);
                                self.sync_control_regs(emu);
                                Some(insns_run)
                            }
                            CachedDispatch::FaultRollback => {
                                replay_interp_countdown = 128;
                                None
                            }
                            CachedDispatch::FaultAfterMmio(fault) => {
                                jit_pf_after_mmio = Some(fault);
                                None
                            }
                            CachedDispatch::Miss if session.record_hit(start_pc) => {
                                // Lift a multi-instruction basic block (up to 32 insns),
                                // allowing a trailing direct Branch/CBranch so hot loops
                                // self-chain natively inside the executable slab.
                                // Speculative peeking stays within the current 4 KiB page and
                                // clears `last_page_fault` so it never triggers a spurious #PF.
                                const MAX_TB_INSNS: u64 = 32;
                                let mut tb_ops = Vec::new();
                                let mut cur_pc = start_pc;
                                let mut insn_count = 0u64;
                                while insn_count < MAX_TB_INSNS {
                                    let avail = (4096 - (cur_pc & 0x0FFF)).min(15) as usize;
                                    let read = emu.state.read_space_readonly(ram, cur_pc, avail);
                                    self.machine
                                        .lock()
                                        .expect("PcMachine lock poisoned")
                                        .last_page_fault = None;
                                    let Ok(bytes) = read else {
                                        break;
                                    };
                                    if matches!(
                                        bytes.first(),
                                        Some(0xF4 | 0xFA | 0xFB | 0xCF | 0xCC | 0xCD | 0xF1)
                                    ) || (bytes.len() >= 2
                                        && (bytes[0] & 0xF8) == 0x48
                                        && bytes[1] == 0xCF)
                                    {
                                        break;
                                    }
                                    let Ok((ops, len, _)) =
                                        emu.sleigh.decode_and_lift_with_context_override(
                                            &bytes, cur_pc, None,
                                        )
                                    else {
                                        break;
                                    };
                                    if len == 0 {
                                        break;
                                    }
                                    let unsafe_for_tb = ops.iter().any(|op| {
                                        matches!(
                                            op.opcode,
                                            fission_pcode_ir::ir::PcodeOpcode::CallOther
                                        ) || (!allow_bus_mem
                                            && matches!(
                                                op.opcode,
                                                fission_pcode_ir::ir::PcodeOpcode::Load
                                                    | fission_pcode_ir::ir::PcodeOpcode::Store
                                                    | fission_pcode_ir::ir::PcodeOpcode::BranchInd
                                                    | fission_pcode_ir::ir::PcodeOpcode::Return
                                                    | fission_pcode_ir::ir::PcodeOpcode::Call
                                                    | fission_pcode_ir::ir::PcodeOpcode::CallInd
                                            ))
                                            || op.output.as_ref().is_some_and(|out| {
                                                ctrl_reg_locs.contains(&(out.space_id, out.offset))
                                            })
                                    });
                                    if unsafe_for_tb {
                                        break;
                                    }
                                    let has_branch = ops.iter().any(|op| {
                                        matches!(
                                            op.opcode,
                                            fission_pcode_ir::ir::PcodeOpcode::Branch
                                                | fission_pcode_ir::ir::PcodeOpcode::CBranch
                                                | fission_pcode_ir::ir::PcodeOpcode::BranchInd
                                                | fission_pcode_ir::ir::PcodeOpcode::Call
                                                | fission_pcode_ir::ir::PcodeOpcode::CallInd
                                                | fission_pcode_ir::ir::PcodeOpcode::Return
                                        )
                                    });
                                    let branch_ok = ops.iter().all(|op| {
                                        if matches!(
                                            op.opcode,
                                            fission_pcode_ir::ir::PcodeOpcode::Branch
                                                | fission_pcode_ir::ir::PcodeOpcode::CBranch
                                                | fission_pcode_ir::ir::PcodeOpcode::Call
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
                                    if allow_bus_mem && paging_on {
                                        let mut m =
                                            self.machine.lock().expect("PcMachine lock poisoned");
                                        let m_ref = &mut *m;
                                        let phys_range = {
                                            let pa_start = m_ref
                                                .mmu
                                                .translate(
                                                    &m_ref.cpu,
                                                    &mut m_ref.bus,
                                                    start_pc,
                                                    crate::system::x86::AccessType::Execute,
                                                    cur_rflags,
                                                )
                                                .ok()
                                                .map(|tr| tr.phys_addr);
                                            let pa_end = m_ref
                                                .mmu
                                                .translate(
                                                    &m_ref.cpu,
                                                    &mut m_ref.bus,
                                                    cur_pc.saturating_sub(1),
                                                    crate::system::x86::AccessType::Execute,
                                                    cur_rflags,
                                                )
                                                .ok()
                                                .map(|tr| tr.phys_addr.saturating_add(1));
                                            match (pa_start, pa_end) {
                                                (Some(s), Some(e)) => Some((s.min(e), s.max(e))),
                                                (Some(s), None) => Some((
                                                    s,
                                                    s.saturating_add(
                                                        cur_pc.saturating_sub(start_pc),
                                                    ),
                                                )),
                                                _ => None,
                                            }
                                        };
                                        match session.execute_block_paged_with_cost(
                                            &mut emu.state,
                                            &mut m_ref.cpu,
                                            &mut m_ref.mmu,
                                            &mut m_ref.bus,
                                            cur_rflags,
                                            start_pc,
                                            &tb_ops,
                                            cur_pc,
                                            phys_range,
                                            insn_count as i32,
                                            JIT_CYCLE_BUDGET,
                                        ) {
                                            Ok(
                                                crate::system::jit::PagedJitOutcome::Completed {
                                                    next_pc,
                                                    cycles,
                                                },
                                            ) => {
                                                if session.engine.has_block(start_pc)
                                                    && session.fallback_exits == prev_fb
                                                {
                                                    session.record_tb_meta(
                                                        start_pc, cur_pc, insn_count,
                                                    );
                                                    if let Some((plo, phi)) = phys_range {
                                                        session.record_phys_code_range(plo, phi);
                                                    }
                                                }
                                                emu.pc = next_pc;
                                                emu.inst_count =
                                                    emu.inst_count.saturating_add(cycles);
                                                stats.instructions =
                                                    stats.instructions.saturating_add(cycles);
                                                stats.jit_blocks_run =
                                                    stats.jit_blocks_run.saturating_add(1);
                                                drop(m);
                                                self.sync_control_regs(emu);
                                                Some(cycles)
                                            }
                                            Ok(
                                                crate::system::jit::PagedJitOutcome::PageFaultRollback {
                                                    ..
                                                },
                                            ) => {
                                                replay_interp_countdown = 128;
                                                None
                                            }
                                            Ok(
                                                crate::system::jit::PagedJitOutcome::PageFaultAfterMmio {
                                                    fault,
                                                },
                                            ) => {
                                                jit_pf_after_mmio = Some(fault);
                                                None
                                            }
                                            _ => None,
                                        }
                                    } else {
                                        let run_res = if allow_bus_mem {
                                            let mut m = self
                                                .machine
                                                .lock()
                                                .expect("PcMachine lock poisoned");
                                            session
                                                .execute_block_with_bus_and_cost(
                                                    &mut emu.state,
                                                    &mut m.bus,
                                                    start_pc,
                                                    &tb_ops,
                                                    cur_pc,
                                                    insn_count as i32,
                                                    JIT_CYCLE_BUDGET,
                                                )
                                                .map(|(reason, next_pc, _op_idx, consumed)| {
                                                    (next_pc, consumed, reason)
                                                })
                                        } else {
                                            session.execute_block_hybrid_with_cost(
                                                &mut emu.state,
                                                start_pc,
                                                &tb_ops,
                                                cur_pc,
                                                insn_count as i32,
                                                JIT_CYCLE_BUDGET,
                                            )
                                        };
                                        if let Ok((next_pc, insns_run, reason)) = run_res
                                            && (reason != fission_jit::JitExitReason::Fallback
                                                || !allow_bus_mem)
                                        {
                                            if session.engine.has_block(start_pc)
                                                && session.fallback_exits == prev_fb
                                            {
                                                session
                                                    .record_tb_meta(start_pc, cur_pc, insn_count);
                                            }
                                            emu.pc = next_pc;
                                            emu.inst_count =
                                                emu.inst_count.saturating_add(insns_run);
                                            stats.instructions =
                                                stats.instructions.saturating_add(insns_run);
                                            stats.jit_blocks_run =
                                                stats.jit_blocks_run.saturating_add(1);
                                            self.sync_control_regs(emu);
                                            Some(insns_run)
                                        } else {
                                            None
                                        }
                                    }
                                } else {
                                    None
                                }
                            }
                            CachedDispatch::Miss => None,
                        }
                    } else {
                        replay_interp_countdown = replay_interp_countdown.saturating_sub(1);
                        None
                    };
                    #[cfg(not(feature = "jit"))]
                    let jit_stepped: Option<u64> = None;

                    let ticked_insns = jit_stepped.unwrap_or(1).max(1);
                    #[cfg(feature = "jit")]
                    if let Some(fault) = jit_pf_after_mmio {
                        replay_interp_countdown = 0;
                        let fault_rip = emu.pc;
                        let fault_rsp = read_stack_ptr(emu, mode);
                        let fault_rflags = pack_live_rflags(emu);
                        let delivered = {
                            let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                            m.cpu.cr2 = fault.linear_addr;
                            let regs = InterruptRegs {
                                rip: fault_rip,
                                rsp: fault_rsp,
                                rflags: fault_rflags,
                            };
                            let m_ref = &mut *m;
                            match deliver_interrupt(
                                &mut m_ref.cpu,
                                &mut m_ref.mmu,
                                &mut m_ref.bus,
                                regs,
                                vector::PAGE_FAULT,
                                Some(fault.error_code),
                                true,
                            ) {
                                Ok(outcome) => Ok(outcome),
                                Err(_) => {
                                    stats.triple_faulted = m_ref.cpu.triple_faulted;
                                    Err(())
                                }
                            }
                        };
                        match delivered {
                            Ok(outcome) => {
                                let _ = emu.write_register_u64("CR2", fault.linear_addr);
                                emu.pc = outcome.new_rip;
                                write_stack_ptr(emu, mode, outcome.new_rsp);
                                unpack_live_rflags(emu, outcome.new_rflags);
                                stats.interrupts_delivered =
                                    stats.interrupts_delivered.saturating_add(1);
                            }
                            Err(()) => break,
                        }
                        self.machine
                            .lock()
                            .expect("PcMachine lock poisoned")
                            .tick_and_route(self.cycles_per_instruction);
                        continue;
                    }
                    if jit_stepped.is_none() {
                        let fault_rip = emu.pc;
                        let fault_rsp = read_stack_ptr(emu, mode);
                        let fault_rflags = pack_live_rflags(emu);
                        {
                            let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                            m.last_page_fault = None;
                            m.current_rflags = fault_rflags;
                        }
                        match emu.step_single_instruction() {
                            Ok(keep_going) => {
                                stats.instructions = stats.instructions.saturating_add(1);
                                if is_sti {
                                    self.machine
                                        .lock()
                                        .expect("PcMachine lock poisoned")
                                        .cpu
                                        .interrupt_shadow = true;
                                }
                                self.sync_control_regs(emu);
                                if !keep_going {
                                    break;
                                }
                            }
                            Err(err) => {
                                let delivered = {
                                    let mut m =
                                        self.machine.lock().expect("PcMachine lock poisoned");
                                    if let Some(fault) = m.last_page_fault.take() {
                                        m.cpu.cr2 = fault.linear_addr;
                                        let regs = InterruptRegs {
                                            rip: fault_rip,
                                            rsp: fault_rsp,
                                            rflags: fault_rflags,
                                        };
                                        let m_ref = &mut *m;
                                        match deliver_interrupt(
                                            &mut m_ref.cpu,
                                            &mut m_ref.mmu,
                                            &mut m_ref.bus,
                                            regs,
                                            vector::PAGE_FAULT,
                                            Some(fault.error_code),
                                            true,
                                        ) {
                                            Ok(outcome) => Some(Ok((outcome, fault.linear_addr))),
                                            Err(_) => {
                                                stats.triple_faulted = m_ref.cpu.triple_faulted;
                                                Some(Err(()))
                                            }
                                        }
                                    } else {
                                        None
                                    }
                                };
                                match delivered {
                                    Some(Ok((outcome, cr2))) => {
                                        #[cfg(feature = "jit")]
                                        {
                                            replay_interp_countdown = 0;
                                        }
                                        let _ = emu.write_register_u64("CR2", cr2);
                                        emu.pc = outcome.new_rip;
                                        write_stack_ptr(emu, mode, outcome.new_rsp);
                                        unpack_live_rflags(emu, outcome.new_rflags);
                                        stats.interrupts_delivered =
                                            stats.interrupts_delivered.saturating_add(1);
                                    }
                                    Some(Err(())) => break,
                                    None => return Err(err),
                                }
                            }
                        }
                    }
                    // Advance platform timers proportionally to the executed burst.
                    self.machine
                        .lock()
                        .expect("PcMachine lock poisoned")
                        .tick_and_route(self.cycles_per_instruction.saturating_mul(ticked_insns));
                    self.step_active_aps(&mut ap_emus, &mut stats)?;
                    continue;
                }
            }

            // 4. Advance platform timers and route IRQs into PIC/IOAPIC/LAPIC.
            self.machine
                .lock()
                .expect("PcMachine lock poisoned")
                .tick_and_route(self.cycles_per_instruction);
            self.step_active_aps(&mut ap_emus, &mut stats)?;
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
    use crate::pcode::page_map::prot;
    use crate::pcode::state::MachineState;
    use crate::system::devices::pic8259::{PIC1_CMD, PIC1_DATA, PIC2_CMD, PIC2_DATA};
    use crate::system::env::SystemEnv;
    use crate::system::x86::cr0;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    const CODE_BASE: u64 = 0x10_0000;
    const STACK_BASE: u64 = 0x20_0000;

    fn make_emu(code: &[u8]) -> (Emulator, Arc<Mutex<PcMachine>>) {
        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        // Use identity map so IDT handler writes go directly to RAM.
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
    fn pit_irq0_routes_through_pic_idt_prints_serial_and_triggers_poweroff() {
        // Entry at CODE_BASE:
        //   sti
        //   nop
        //   nop
        // Handler at CODE_BASE + 0x100:
        //   mov dx, 0x3F8; mov al, '!'; out dx, al
        //   mov dx, 0x20;  mov al, 0x20; out dx, al   (PIC EOI)
        //   mov dx, 0x604; mov ax, 0x2000; out dx, ax (ACPI S5 poweroff)
        let mut code = vec![0x90u8; 0x200];
        code[0] = 0xFB; // sti
        code[1] = 0xF4; // hlt — CPU sleeps until PIT IRQ0 wakes it!
        #[rustfmt::skip]
        let handler: &[u8] = &[
            0x66, 0xBA, 0xF8, 0x03,       // mov dx, 0x3F8
            0xB0, b'!',                   // mov al, '!'
            0xEE,                         // out dx, al
            0x66, 0xBA, 0x20, 0x00,       // mov dx, 0x20
            0xB0, 0x20,                   // mov al, 0x20 (EOI)
            0xEE,                         // out dx, al
            0x66, 0xBA, 0x04, 0x06,       // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,       // mov ax, 0x2000 (SLP_EN)
            0x66, 0xEF,                   // out dx, ax
            0x90,
        ];
        code[0x100..0x100 + handler.len()].copy_from_slice(handler);

        let (mut emu, shared) = make_emu(&code);
        {
            let mut m = shared.lock().unwrap();
            // Remap dual 8259A PIC to vectors 0x20 / 0x28, unmask IRQ0.
            m.bus.write_pio(PIC1_CMD, 1, 0x11);
            m.bus.write_pio(PIC2_CMD, 1, 0x11);
            m.bus.write_pio(PIC1_DATA, 1, 0x20);
            m.bus.write_pio(PIC2_DATA, 1, 0x28);
            m.bus.write_pio(PIC1_DATA, 1, 0x04);
            m.bus.write_pio(PIC2_DATA, 1, 0x02);
            m.bus.write_pio(PIC1_DATA, 1, 0x01);
            m.bus.write_pio(PIC2_DATA, 1, 0x01);
            m.bus.write_pio(PIC1_DATA, 1, 0xFE);
            m.bus.write_pio(PIC2_DATA, 1, 0xFF);

            // Install 64-bit IDT gate for vector 0x20 -> CODE_BASE + 0x100.
            let idt = 0x5000u64;
            let handler_addr = CODE_BASE + 0x100;
            let lo = (handler_addr & 0xFFFF)
                | (0x10u64 << 16)
                | (0x8Eu64 << 40)
                | ((handler_addr & 0xFFFF_0000) << 32);
            let hi = handler_addr >> 32;
            m.bus.write_phys_u64(idt + 0x20 * 16, lo);
            m.bus.write_phys_u64(idt + 0x20 * 16 + 8, hi);
            m.cpu.idtr.base = idt;
            m.cpu.idtr.limit = 0x0FFF;

            // Fire PIT IRQ0 quickly (after 2 ticks).
            let pit_id = m.pit;
            if let Some(pit) = m.bus.device_mut::<crate::system::devices::Pit8254>(pit_id) {
                pit.set_cycles_per_tick(1);
            }
            m.bus.write_pio(0x43, 1, 0x34);
            m.bus.write_pio(0x40, 1, 2);
            m.bus.write_pio(0x40, 1, 0);
        }

        let runner = SystemRunner {
            machine: Arc::clone(&shared),
            cycles_per_instruction: 1,
            uefi: None,
            mode_switcher: None,
            #[cfg(feature = "jit")]
            jit: None,
        };
        let stats = runner.run(&mut emu, 64).unwrap();
        assert!(
            stats.powered_off,
            "guest IRQ handler must power off via ACPI PM1a"
        );
        assert_eq!(stats.interrupts_delivered, 1);
        assert_eq!(stats.serial_output, b"!");
        assert!(!stats.triple_faulted);
    }

    #[test]
    fn syscall_sysret_and_virt_memory_cr2_fault() {
        // Entry at CODE_BASE:
        //   syscall -> handler at CODE_BASE + 0x100
        // Handler:
        //   mov r12, rcx; sysret
        let mut code = vec![0xF4u8; 0x200];
        code[0] = 0x0F;
        code[1] = 0x05; // syscall
        code[2] = 0xB8;
        code[3..7].copy_from_slice(&0x4242u32.to_le_bytes()); // mov eax, 0x4242
        code[7] = 0x66;
        code[8] = 0xBA;
        code[9..11].copy_from_slice(&0x604u16.to_le_bytes()); // mov dx, 0x604
        code[11] = 0x66;
        code[12] = 0xB8;
        code[13..15].copy_from_slice(&0x2000u16.to_le_bytes()); // mov ax, 0x2000
        code[15] = 0x66;
        code[16] = 0xEF; // out dx, ax (poweroff)
        #[rustfmt::skip]
        let handler: &[u8] = &[
            0x49, 0x89, 0xCC,       // mov r12, rcx
            0x48, 0x0F, 0x07,       // sysretq
        ];
        code[0x100..0x100 + handler.len()].copy_from_slice(handler);

        let (mut emu, shared) = make_emu(&code);
        {
            let mut m = shared.lock().unwrap();
            m.cpu.msrs.lstar = CODE_BASE + 0x100;
            m.cpu.msrs.star = (0x0018u64 << 48) | (0x0008u64 << 32);
            m.cpu.msrs.sfmask = crate::system::x86::rflags::IF;
            // Verify read_virt_bytes sets CR2 on #PF when paging is enabled.
            let mut saved_cr0 = m.cpu.cr0;
            m.cpu.cr0 |= cr0::PG;
            m.cpu.cr3 = 0x8000;
            let mut buf = [0u8; 4];
            let err = m.read_virt_bytes(0xDEAD_1000, &mut buf, 0).unwrap_err();
            assert_eq!(err.linear_addr, 0xDEAD_1000);
            assert_eq!(m.cpu.cr2, 0xDEAD_1000);
            saved_cr0 &= !cr0::PG;
            m.cpu.cr0 = saved_cr0;
        }
        let runner = SystemRunner::new(Arc::clone(&shared));
        let stats = runner.run(&mut emu, 32).unwrap();
        assert!(stats.powered_off);
        assert_eq!(emu.read_register_u64("R12").unwrap(), CODE_BASE + 2);
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 0x2000);
    }

    #[test]
    fn real_mode_boot_sector_matches_qemu_serial_output() {
        // Exact 16-bit Real Mode boot sector verified on qemu-system-x86_64:
        //   COM1 ("FISS\n") + ACPI PM1a S5 poweroff (port 0x604 <- 0x2000) + cli; hlt
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xBA, 0xF8, 0x03,       // mov dx, 0x3F8
            0xB0, b'F', 0xEE,       // out dx, 'F'
            0xB0, b'I', 0xEE,       // out dx, 'I'
            0xB0, b'S', 0xEE,       // out dx, 'S'
            0xB0, b'S', 0xEE,       // out dx, 'S'
            0xB0, b'\n', 0xEE,      // out dx, '\n'
            0xBA, 0x04, 0x06,       // mov dx, 0x604
            0xB8, 0x00, 0x20,       // mov ax, 0x2000
            0xEF,                   // out dx, ax
            0xFA,                   // cli
            0xF4,                   // hlt
        ];
        const BOOT_ADDR: u64 = 0x7C00;
        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.cpu = crate::system::x86::X86SystemState::reset_real_mode();
        machine.cpu.cs = crate::system::x86::SegmentCache::real_mode_cs(0);
        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));

        let binary = LoadedBinaryBuilder::new("mbr.bin".into(), DataBuffer::Heap(code.to_vec()))
            .format("raw")
            .is_64bit(false)
            .image_base(BOOT_ADDR)
            .entry_point(BOOT_ADDR)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: BOOT_ADDR,
                virtual_size: code.len() as u64,
                file_offset: 0,
                file_size: code.len() as u64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec("x86:LE:16:Real Mode")
            .build()
            .unwrap();
        let load_spec = binary.load_spec().unwrap().clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let arch = ArchInfo::from_language_id("x86:LE:16:Real Mode", Some(&binary)).unwrap();
        let mut emu =
            Emulator::new(MachineState::new(), binary, sleigh, arch, Box::new(env)).unwrap();
        let ram = emu.state.ram_space();
        emu.state
            .page_map
            .map_region(0x7000, 0x1000, prot::RWX, true);
        emu.state.write_space(ram, BOOT_ADDR, code).unwrap();

        let runner = SystemRunner::new(Arc::clone(&shared));
        let stats = runner.run(&mut emu, 32).unwrap();
        assert!(
            stats.powered_off,
            "real-mode boot sector must trigger S5 poweroff"
        );
        assert_eq!(stats.serial_output, b"FISS\n");
        assert_eq!(emu.metrics.unhandled_userops.len(), 0);
    }

    #[test]
    fn inline_mmio_reads_lapic_writes_vga_and_translates_paged_memory() {
        // Real x86-64 code running with SystemBusRamAdapter attached to MachineState:
        //   1. Read LAPIC version register at 0xFEE0_0030 -> EAX (0x0005_0014)
        //   2. Write "HI" (with white-on-black attr 0x0F) directly to VGA 0xB8000
        //   3. Write 0xCAFEBABE to virtual 0x0020_0000 (mapped to physical 0x0030_0000 via 4-level PML4)
        //   4. Power off via ACPI PM1a (0x604 <- 0x2000)
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB9, 0x30, 0x00, 0xE0, 0xFE,                   // mov ecx, 0xFEE00030
            0x44, 0x8B, 0x01,                               // mov r8d, [rcx]
            0xB9, 0x00, 0x80, 0x0B, 0x00,                   // mov ecx, 0x000B8000
            0x66, 0xC7, 0x01, b'H', 0x0F,                   // mov word [rcx], 0x0F48
            0x66, 0xC7, 0x41, 0x02, b'I', 0x0F,             // mov word [rcx+2], 0x0F49
            0xB9, 0x00, 0x00, 0x20, 0x00,                   // mov ecx, 0x00200000
            0xC7, 0x01, 0xBE, 0xBA, 0xFE, 0xCA,             // mov dword [rcx], 0xCAFEBABE
            0x66, 0xBA, 0x04, 0x06,                         // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,                         // mov ax, 0x2000
            0x66, 0xEF,                                     // out dx, ax
            0xF4,                                           // hlt
        ];
        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        // Set up 4-level PML4 identity mapping first 1 GiB + remapping VA 0x20_0000 -> PA 0x30_0000.
        let pml4 = 0x1000u64;
        let pdpt = 0x2000u64;
        let pd = 0x3000u64;
        let pt_remap = 0x4000u64;
        // Identity-map PDPT[0] -> PD, and PD[0] = 0..2MB, PD[1] -> PT (maps VA 0x20_0000 -> PA 0x30_0000).
        machine.bus.write_phys_u64(pml4, pdpt | 0x03);
        machine.bus.write_phys_u64(pdpt, pd | 0x03);
        // Identity-map PDPT[3] (0xC000_0000..0xFFFF_FFFF, covers LAPIC 0xFEE0_0000) as 1 GiB huge page.
        machine.bus.write_phys_u64(pdpt + 3 * 8, 0xC000_0000 | 0x83);
        machine.bus.write_phys_u64(pd, 0x0000_0000 | 0x83); // 0..2MB identity (code at 0x10_0000, VGA at 0xB8000)
        machine.bus.write_phys_u64(pd + 8, pt_remap | 0x03);
        machine.bus.write_phys_u64(pt_remap, 0x0030_0000 | 0x03); // VA 0x20_0000 -> PA 0x30_0000
        machine.bus.load_phys_bytes(CODE_BASE, code).unwrap();
        machine.cpu = crate::system::x86::X86SystemState::long_mode_flat(pml4);

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("mmio.bin".into(), DataBuffer::Heap(code.to_vec()))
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();

        let runner = SystemRunner::new(Arc::clone(&shared));
        let stats = runner.run(&mut emu, 32).unwrap();
        assert!(stats.powered_off);
        assert_eq!(emu.read_register_u64("R8").unwrap(), 0x0005_0014);
        let mut m = shared.lock().unwrap();
        assert_eq!(m.vga_lines()[0], "HI");
        assert_eq!(m.bus.read_phys_u32(0x0030_0000), 0xCAFE_BABE);
        assert_eq!(m.bus.read_phys_u32(0x0020_0000), 0);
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

        // Negative/invariant control: CR3 switch MUST flush compiled blocks and SoftTLB.
        assert!(session.lock().unwrap().engine.block_count() > 0);
        emu_jit.write_register_u64("CR3", 0x20_0000).unwrap();
        runner.sync_control_regs(&mut emu_jit);
        assert_eq!(session.lock().unwrap().engine.block_count(), 0);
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

    #[test]
    fn gs_fs_msr_swapgs_syncs_segment_offsets_and_cli_masks_stale_rflags_if() {
        // Real x86-64 code verifying:
        //   1. wrmsr IA32_GS_BASE=0x300000 -> mov r8, gs:[0x18]
        //   2. wrmsr IA32_KERNEL_GS_BASE=0x310000 -> swapgs -> mov r9, gs:[0x18]
        //   3. wrmsr IA32_FS_BASE=0x320000 -> mov r10, fs:[0x20]
        //   4. cli masks pending LAPIC vector even when stale rflags.IF=1
        #[rustfmt::skip]
        let code: &[u8] = &[
            // IA32_GS_BASE = 0x300000
            0xB9, 0x01, 0x01, 0x00, 0xC0,       // mov ecx, 0xC0000101
            0xB8, 0x00, 0x00, 0x30, 0x00,       // mov eax, 0x300000
            0x31, 0xD2,                         // xor edx, edx
            0x0F, 0x30,                         // wrmsr
            0x65, 0x4C, 0x8B, 0x04, 0x25, 0x18, 0x00, 0x00, 0x00, // mov r8, gs:[0x18]
            // IA32_KERNEL_GS_BASE = 0x310000; swapgs
            0xB9, 0x02, 0x01, 0x00, 0xC0,       // mov ecx, 0xC0000102
            0xB8, 0x00, 0x00, 0x31, 0x00,       // mov eax, 0x310000
            0x31, 0xD2,                         // xor edx, edx
            0x0F, 0x30,                         // wrmsr
            0x0F, 0x01, 0xF8,                   // swapgs
            0x65, 0x4C, 0x8B, 0x0C, 0x25, 0x18, 0x00, 0x00, 0x00, // mov r9, gs:[0x18]
            // IA32_FS_BASE = 0x320000
            0xB9, 0x00, 0x01, 0x00, 0xC0,       // mov ecx, 0xC0000100
            0xB8, 0x00, 0x00, 0x32, 0x00,       // mov eax, 0x320000
            0x31, 0xD2,                         // xor edx, edx
            0x0F, 0x30,                         // wrmsr
            0x64, 0x4C, 0x8B, 0x14, 0x25, 0x20, 0x00, 0x00, 0x00, // mov r10, fs:[0x20]
            // cli with stale rflags.IF=1 must NOT deliver pending IRQ before S5 poweroff
            0xFA,                               // cli
            0x90, 0x90,                         // nop; nop
            0x66, 0xBA, 0x04, 0x06,             // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,             // mov ax, 0x2000
            0x66, 0xEF,                         // out dx, ax
            0xF4,                               // hlt
        ];

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        machine.bus.load_phys_bytes(CODE_BASE, code).unwrap();
        machine.bus.write_phys_u64(0x30_0018, 0x1111_2222_3333_4444);
        machine.bus.write_phys_u64(0x31_0018, 0xAAAA_BBBB_CCCC_DDDD);
        machine.bus.write_phys_u64(0x32_0020, 0x5555_6666_7777_8888);
        // Queue a pending LAPIC vector (software-enabled SVR=0x1FF) that would fire if IF leaked.
        machine.bus.write_phys_u32(0xFEE0_00F0, 0x1FF);
        assert!(machine.deliver_msi(0xFEE0_0000, 0x45));

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("gs.bin".into(), DataBuffer::Heap(code.to_vec()))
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        // Deliberately seed stale rflags.IF=1 with standalone IF=0 to prove CLI/IF is authoritative.
        emu.write_register_u64("rflags", rflags::IF | rflags::RESERVED1)
            .unwrap();
        emu.write_register_u64("IF", 0).unwrap();

        let stats = SystemRunner::new(Arc::clone(&shared))
            .run(&mut emu, 64)
            .unwrap();
        assert!(stats.powered_off);
        assert_eq!(stats.interrupts_delivered, 0);
        assert_eq!(emu.read_register_u64("R8").unwrap(), 0x1111_2222_3333_4444);
        assert_eq!(emu.read_register_u64("R9").unwrap(), 0xAAAA_BBBB_CCCC_DDDD);
        assert_eq!(emu.read_register_u64("R10").unwrap(), 0x5555_6666_7777_8888);
        assert_eq!(emu.read_register_u64("GS_OFFSET").unwrap(), 0x31_0000);
        assert_eq!(emu.read_register_u64("FS_OFFSET").unwrap(), 0x32_0000);
    }

    #[test]
    fn sti_hlt_shadow_and_iretq_roundtrip_over_system_ram() {
        // Real x86-64 test with `system_ram` attached (proving read_space_readonly
        // sees HLT/STI/IRETQ directly from physical RAM):
        //   - Pending LAPIC vector 0x45 is ALREADY asserted before `sti; hlt`.
        //   - Without STI shadow, IRQ fires before HLT, iretq returns into HLT, and hangs.
        //   - With STI shadow, HLT sleeps, IRQ wakes to handler, handler prints 'Q' and runs iretq.
        //   - Guest resumes right after HLT with exact original RSP and IF=1, prints '!', powers off.
        let mut code = vec![0x90u8; 0x180];
        #[rustfmt::skip]
        let main: &[u8] = &[
            0x49, 0x89, 0xE6,                   // mov r14, rsp (save exact RSP)
            0xFB,                               // sti (must hold shadow over hlt!)
            0xF4,                               // hlt (wakes to handler; iretq returns here)
            0x66, 0xBA, 0xF8, 0x03,             // mov dx, 0x3F8
            0xB0, b'!',                         // mov al, '!'
            0xEE,                               // out dx, al
            0x66, 0xBA, 0x04, 0x06,             // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,             // mov ax, 0x2000
            0x66, 0xEF,                         // out dx, ax (S5 poweroff)
            0xF4,                               // hlt
        ];
        #[rustfmt::skip]
        let handler: &[u8] = &[
            0x66, 0xBA, 0xF8, 0x03,             // mov dx, 0x3F8
            0xB0, b'Q',                         // mov al, 'Q'
            0xEE,                               // out dx, al
            0x48, 0xCF,                         // iretq (full 5-qword pop + IF restore)
        ];
        code[..main.len()].copy_from_slice(main);
        code[0x100..0x100 + handler.len()].copy_from_slice(handler);

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        machine.bus.load_phys_bytes(CODE_BASE, &code).unwrap();
        // Install 64-bit IDT gate for vector 0x45 -> CODE_BASE + 0x100.
        let idt = 0x5000u64;
        let haddr = CODE_BASE + 0x100;
        let lo =
            (haddr & 0xFFFF) | (0x10u64 << 16) | (0x8Eu64 << 40) | ((haddr & 0xFFFF_0000) << 32);
        machine.bus.write_phys_u64(idt + 0x45 * 16, lo);
        machine.bus.write_phys_u64(idt + 0x45 * 16 + 8, haddr >> 32);
        machine.cpu.idtr.base = idt;
        machine.cpu.idtr.limit = 0x0FFF;
        // Enable LAPIC and assert vector 0x45 BEFORE `sti; hlt` executes.
        machine.bus.write_phys_u32(0xFEE0_00F0, 0x1FF);
        assert!(machine.deliver_msi(0xFEE0_0000, 0x45));

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("iretq.bin".into(), DataBuffer::Heap(code.to_vec()))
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        emu.write_register_u64("RSP", STACK_BASE + 0x3000).unwrap();
        emu.write_register_u64("IF", 0).unwrap();

        let stats = SystemRunner::new(Arc::clone(&shared))
            .run(&mut emu, 64)
            .unwrap();
        assert!(stats.powered_off, "stats={stats:?} pc=0x{:X}", emu.pc);
        assert_eq!(stats.interrupts_delivered, 1);
        assert_eq!(stats.serial_output, b"Q!");
        // Exact 5-qword IRETQ unwind restores original RSP and IF=1.
        assert_eq!(
            emu.read_register_u64("RSP").unwrap(),
            emu.read_register_u64("R14").unwrap()
        );
        assert_eq!(emu.read_register_u64("IF").unwrap(), 1);
        assert_ne!(emu.read_register_u64("rflags").unwrap() & rflags::IF, 0);
    }

    #[test]
    fn syscall_sysret_preserves_live_if_and_arithmetic_flags() {
        let mut code = vec![0xF4u8; 0x180];
        #[rustfmt::skip]
        let main: &[u8] = &[
            0xFB,                               // sti (IF=1, rflags.IF still 0 before syscall!)
            0x31, 0xC0,                         // xor eax, eax (ZF=1, CF=0)
            0x0F, 0x05,                         // syscall -> handler sees R11 with IF=1 & ZF=1
            0x66, 0xBA, 0x04, 0x06,             // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,             // mov ax, 0x2000
            0x66, 0xEF,                         // out dx, ax
            0xF4,                               // hlt
        ];
        #[rustfmt::skip]
        let handler: &[u8] = &[
            0x4D, 0x89, 0xDD,                   // mov r13, r11 (capture saved RFLAGS)
            0x48, 0x0F, 0x07,                   // sysretq (restores IF=1 & ZF=1)
        ];
        code[..main.len()].copy_from_slice(main);
        code[0x100..0x100 + handler.len()].copy_from_slice(handler);

        let (mut emu, shared) = make_emu(&code);
        {
            let mut m = shared.lock().unwrap();
            m.cpu.msrs.lstar = CODE_BASE + 0x100;
            m.cpu.msrs.star = (0x0018u64 << 48) | (0x0008u64 << 32);
            m.cpu.msrs.sfmask = rflags::IF;
        }
        emu.write_register_u64("rflags", rflags::RESERVED1).unwrap();
        let stats = SystemRunner::new(Arc::clone(&shared))
            .run(&mut emu, 32)
            .unwrap();
        assert!(stats.powered_off);
        let saved_r11 = emu.read_register_u64("R13").unwrap();
        assert_ne!(saved_r11 & rflags::IF, 0, "R11 must capture live IF=1");
        assert_ne!(saved_r11 & (1 << 6), 0, "R11 must capture live ZF=1");
        assert_eq!(emu.read_register_u64("IF").unwrap(), 1);
        assert_eq!(emu.read_register_u64("ZF").unwrap(), 1);
    }

    #[test]
    fn demand_paging_page_fault_delivers_to_idt_maps_page_and_resumes() {
        // Real x86-64 demand-paging flow under 4-level PML4 paging (CR0.PG=1):
        //   - VA 0x0000_0000..0x0020_0000 is identity-mapped (2 MiB page).
        //   - VA 0x0020_0000..0x0020_1000 uses PT at PA 0x4000 (initially NOT PRESENT).
        //   - Guest executes `mov eax, [0x200000]` -> #PF vector 14!
        //   - Handler records error code (R15), maps PT[0] = 0x300000 | 0x03, pops error code,
        //     and executes `iretq`.
        //   - Faulting `mov eax, [0x200000]` retries, reads 0xCAFEBABE from PA 0x300000 -> R8,
        //     and powers off via ACPI PM1a S5.
        let mut code = vec![0x90u8; 0x180];
        #[rustfmt::skip]
        let main: &[u8] = &[
            0xB9, 0x00, 0x00, 0x20, 0x00,                   // mov ecx, 0x200000
            0x44, 0x8B, 0x01,                               // mov r8d, [rcx] (faults first time!)
            0x66, 0xBA, 0x04, 0x06,                         // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,                         // mov ax, 0x2000
            0x66, 0xEF,                                     // out dx, ax
            0xF4,                                           // hlt
        ];
        #[rustfmt::skip]
        let pf_handler: &[u8] = &[
            0x41, 0x5F,                                     // pop r15 (error code)
            0x41, 0x0F, 0x20, 0xD6,                         // mov r14, cr2
            0x51,                                           // push rcx (preserve caller RCX!)
            0xB9, 0x00, 0x40, 0x00, 0x00,                   // mov ecx, 0x4000 (PT[0])
            0x48, 0xC7, 0x01, 0x03, 0x00, 0x30, 0x00,       // mov qword [rcx], 0x300003
            0x59,                                           // pop rcx
            0x48, 0xCF,                                     // iretq (retries faulting load!)
        ];
        code[..main.len()].copy_from_slice(main);
        code[0x100..0x100 + pf_handler.len()].copy_from_slice(pf_handler);

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        let pml4 = 0x1000u64;
        let pdpt = 0x2000u64;
        let pd = 0x3000u64;
        let pt = 0x4000u64;
        let idt = 0x5000u64;
        machine.bus.write_phys_u64(pml4, pdpt | 0x03);
        machine.bus.write_phys_u64(pdpt, pd | 0x03);
        machine.bus.write_phys_u64(pd, 0x0000_0000 | 0x83); // 0..2 MiB identity
        machine.bus.write_phys_u64(pd + 8, pt | 0x03); // 2..4 MiB -> PT (initially empty!)
        machine.bus.write_phys_u32(0x0030_0000, 0xCAFE_BABE);
        machine.bus.load_phys_bytes(CODE_BASE, &code).unwrap();

        let haddr = CODE_BASE + 0x100;
        let lo =
            (haddr & 0xFFFF) | (0x10u64 << 16) | (0x8Eu64 << 40) | ((haddr & 0xFFFF_0000) << 32);
        machine.bus.write_phys_u64(idt + 14 * 16, lo);
        machine.bus.write_phys_u64(idt + 14 * 16 + 8, haddr >> 32);
        machine.cpu = crate::system::x86::X86SystemState::long_mode_flat(pml4);
        machine.cpu.idtr.base = idt;
        machine.cpu.idtr.limit = 0x0FFF;

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("pf.bin".into(), DataBuffer::Heap(code.to_vec()))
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        // Keep stack inside identity-mapped 0..2 MiB window.
        emu.write_register_u64("RSP", 0x0018_0000).unwrap();

        let stats = SystemRunner::new(Arc::clone(&shared))
            .run(&mut emu, 64)
            .unwrap();
        assert!(stats.powered_off, "stats={stats:?} pc=0x{:X}", emu.pc);
        assert_eq!(stats.interrupts_delivered, 1);
        assert_eq!(emu.read_register_u64("R15").unwrap(), 0); // #PF not-present read error code
        assert_eq!(emu.read_register_u64("R14").unwrap(), 0x0020_0000); // guest `mov r14, cr2`
        assert_eq!(emu.read_register_u64("R8").unwrap(), 0xCAFE_BABE);
        assert_eq!(shared.lock().unwrap().cpu.cr2, 0x0020_0000);
    }

    #[test]
    #[cfg(feature = "jit")]
    fn system_runner_jit_accelerates_paged_system_ram_guest() {
        if !fission_jit::JitEngine::is_supported_host() {
            return;
        }
        // Real 100k-iteration x86-64 loop running over `SystemBusRamAdapter` with
        // active 4-level PML4 2 MiB huge-page paging (`CR0.PG=1`).
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB8, 0x01, 0x00, 0x00, 0x00,             // mov eax, 1
            0xBB, 0x07, 0x00, 0x00, 0x00,             // mov ebx, 7
            0xB9, 0xA0, 0x86, 0x01, 0x00,             // mov ecx, 100_000
            // loop @ +15:
            0x48, 0x01, 0xD8,                         // add rax, rbx
            0x48, 0x83, 0xF0, 0x03,                   // xor rax, 3
            0x48, 0xFF, 0xC9,                         // dec rcx
            0x75, 0xF4,                               // jnz -12
            0x66, 0xBA, 0x04, 0x06,                   // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,                   // mov ax, 0x2000
            0x66, 0xEF,                               // out dx, ax
            0xF4,                                     // hlt
        ];

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        let pml4 = 0x1000u64;
        let pdpt = 0x2000u64;
        let pd = 0x3000u64;
        machine.bus.write_phys_u64(pml4, pdpt | 0x03);
        machine.bus.write_phys_u64(pdpt, pd | 0x03);
        machine.bus.write_phys_u64(pd, 0x0000_0000 | 0x83);
        machine.bus.load_phys_bytes(CODE_BASE, code).unwrap();
        machine.cpu = crate::system::x86::X86SystemState::long_mode_flat(pml4);

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("sysjit.bin".into(), DataBuffer::Heap(code.to_vec()))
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        let session = Arc::new(Mutex::new(
            JitSession::from_machine_state(&emu.state, 128 * 1024, 2).unwrap(),
        ));
        let stats = SystemRunner::new(Arc::clone(&shared))
            .with_jit(Arc::clone(&session))
            .run(&mut emu, 2000)
            .unwrap();

        assert!(stats.powered_off);
        let mut expected_rax = 1u64;
        for _ in 0..100_000 {
            expected_rax = expected_rax.wrapping_add(7) ^ 3;
        }
        assert_eq!(emu.read_register_u64("RCX").unwrap(), 0);
        assert_eq!(
            emu.read_register_u64("RAX").unwrap(),
            (expected_rax & !0xFFFF) | 0x2000
        );
        assert_eq!(stats.instructions, 400_006);
        assert!(stats.jit_blocks_run > 0 && stats.jit_blocks_run <= 120);
        assert!(session.lock().unwrap().engine.links_patched() >= 1);
    }

    #[test]
    #[cfg(feature = "jit")]
    fn system_runner_jit_accelerates_identity_mapped_ram_copy_checksum_loop() {
        if !fission_jit::JitEngine::is_supported_host() {
            return;
        }
        // Real x86-64 RAM copy + checksum loop (like UEFI CopyMem/CRC32) running
        // over `SystemBus` with `CR0.PG = 0` so Load/Store stay INSIDE the JIT TB:
        //   mov esi, 0x300000
        //   mov edi, 0x320000
        //   mov ecx, 2000
        //   xor r10d, r10d
        // loop:
        //   mov r8, [rsi]
        //   add r10, r8
        //   mov [rdi], r8
        //   add rsi, 8
        //   add rdi, 8
        //   dec rcx
        //   jnz loop
        //   mov dx, 0x604; mov ax, 0x2000; out dx, ax; hlt
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xBE, 0x00, 0x00, 0x30, 0x00,             // mov esi, 0x300000
            0xBF, 0x00, 0x00, 0x32, 0x00,             // mov edi, 0x320000
            0xB9, 0xD0, 0x07, 0x00, 0x00,             // mov ecx, 2000
            0x45, 0x31, 0xD2,                         // xor r10d, r10d
            // loop @ +18:
            0x4C, 0x8B, 0x06,                         // mov r8, [rsi]
            0x4D, 0x01, 0xC2,                         // add r10, r8
            0x4C, 0x89, 0x07,                         // mov [rdi], r8
            0x48, 0x83, 0xC6, 0x08,                   // add rsi, 8
            0x48, 0x83, 0xC7, 0x08,                   // add rdi, 8
            0x48, 0xFF, 0xC9,                         // dec rcx
            0x75, 0xEA,                               // jnz -22
            0x66, 0xBA, 0x04, 0x06,                   // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,                   // mov ax, 0x2000
            0x66, 0xEF,                               // out dx, ax
            0xF4,                                     // hlt
        ];

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        machine.bus.load_phys_bytes(CODE_BASE, code).unwrap();
        let mut expected_sum = 0u64;
        for i in 0..2000u64 {
            let v = (i.wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ 0x55AA_33CC;
            machine.bus.write_phys_u64(0x30_0000 + i * 8, v);
            expected_sum = expected_sum.wrapping_add(v);
        }

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("memjit.bin".into(), DataBuffer::Heap(code.to_vec()))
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        let session = Arc::new(Mutex::new(
            JitSession::from_machine_state(&emu.state, 128 * 1024, 2).unwrap(),
        ));
        let stats = SystemRunner::new(Arc::clone(&shared))
            .with_jit(Arc::clone(&session))
            .run(&mut emu, 2000)
            .unwrap();

        assert!(stats.powered_off, "stats={stats:?} pc=0x{:X}", emu.pc);
        assert_eq!(emu.read_register_u64("RCX").unwrap(), 0);
        assert_eq!(emu.read_register_u64("R10").unwrap(), expected_sum);
        assert!(
            stats.jit_blocks_run > 0 && stats.jit_blocks_run <= 20,
            "expected native self-chained memory loop in <=20 bursts (got {})",
            stats.jit_blocks_run
        );
        let mut m = shared.lock().unwrap();
        for i in [0u64, 1, 777, 1999] {
            let want = (i.wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ 0x55AA_33CC;
            assert_eq!(m.bus.read_phys_u64(0x32_0000 + i * 8), want);
        }
        assert_eq!(session.lock().unwrap().smc_flushes, 0);
    }

    #[test]
    #[cfg(feature = "jit")]
    fn system_runner_jit_smc_write_flushes_and_reexecutes_modified_code() {
        if !fission_jit::JitEngine::is_supported_host() {
            return;
        }
        // Self-modifying x86-64 loop (hot_threshold=1 so the TB compiles on iteration 1):
        //   mov ebx, CODE_BASE + 12 (address of immediate inside `mov r8d, 0x11`)
        //   mov ecx, 2
        // loop @ +7:
        //   mov r8d, 0x11           (patched to 0x22 by `mov byte [rbx], 0x22` on iter 1!)
        //   mov byte [rbx], 0x22
        //   dec rcx
        //   jnz loop
        //   mov dx, 0x604; mov ax, 0x2000; out dx, ax; hlt
        let patch_addr = (CODE_BASE + 12) as u32;
        let mut code = vec![
            0xBB, 0x00, 0x00, 0x00, 0x00, // mov ebx, patch_addr
            0xB9, 0x02, 0x00, 0x00, 0x00, // mov ecx, 2
            // loop @ +10 (imm32 at +12):
            0x41, 0xB8, 0x11, 0x00, 0x00, 0x00, // mov r8d, 0x11
            0xC6, 0x03, 0x22, // mov byte [rbx], 0x22
            0x48, 0xFF, 0xC9, // dec rcx
            0x75, 0xF2, // jnz -14 (back to +10)
            0x66, 0xBA, 0x04, 0x06, // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20, // mov ax, 0x2000
            0x66, 0xEF, // out dx, ax
            0xF4, // hlt
        ];
        code[1..5].copy_from_slice(&patch_addr.to_le_bytes());

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        machine.bus.load_phys_bytes(CODE_BASE, &code).unwrap();
        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("smc.bin".into(), DataBuffer::Heap(code.clone()))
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        let session = Arc::new(Mutex::new(
            JitSession::from_machine_state(&emu.state, 128 * 1024, 1).unwrap(),
        ));
        let stats = SystemRunner::new(Arc::clone(&shared))
            .with_jit(Arc::clone(&session))
            .run(&mut emu, 64)
            .unwrap();

        assert!(stats.powered_off, "stats={stats:?} pc=0x{:X}", emu.pc);
        assert_eq!(emu.read_register_u64("RCX").unwrap(), 0);
        // After SMC patch on iteration 1, iteration 2 MUST observe 0x22, not stale 0x11.
        assert_eq!(emu.read_register_u64("R8").unwrap(), 0x22);
        assert!(
            session.lock().unwrap().smc_flushes >= 1,
            "expected O(1) SMC guard to flush compiled TB"
        );
    }

    #[test]
    #[cfg(feature = "jit")]
    fn system_runner_jit_accelerates_paged_higher_half_memory_loop() {
        if !fission_jit::JitEngine::is_supported_host() {
            return;
        }
        // Higher-half 64-bit kernel loop running under 4-level PML4 paging (CR0.PG=1):
        //   VA 0xFFFF_8000_0030_0000 -> PA 0x30_0000 (src)
        //   VA 0xFFFF_8000_0032_0000 -> PA 0x32_0000 (dst)
        // Copies 2,000 qwords and sums them directly through X86Mmu inside native chained TBs.
        const HH_SRC: u64 = 0xFFFF_8000_0030_0000;
        const HH_DST: u64 = 0xFFFF_8000_0032_0000;
        #[rustfmt::skip]
        let code: &[u8] = &[
            0x48, 0xBE, 0, 0, 0, 0, 0, 0, 0, 0, // mov rsi, HH_SRC
            0x48, 0xBF, 0, 0, 0, 0, 0, 0, 0, 0, // mov rdi, HH_DST
            0xB9, 0xD0, 0x07, 0x00, 0x00,       // mov ecx, 2000
            0x45, 0x31, 0xD2,                   // xor r10d, r10d
            // loop @ +28:
            0x4C, 0x8B, 0x06,                   // mov r8, [rsi]
            0x4D, 0x01, 0xC2,                   // add r10, r8
            0x4C, 0x89, 0x07,                   // mov [rdi], r8
            0x48, 0x83, 0xC6, 0x08,             // add rsi, 8
            0x48, 0x83, 0xC7, 0x08,             // add rdi, 8
            0x48, 0xFF, 0xC9,                   // dec rcx
            0x75, 0xEA,                         // jnz -22
            0x66, 0xBA, 0x04, 0x06,             // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,             // mov ax, 0x2000
            0x66, 0xEF,                         // out dx, ax
            0xF4,                               // hlt
        ];
        let mut code = code.to_vec();
        code[2..10].copy_from_slice(&HH_SRC.to_le_bytes());
        code[12..20].copy_from_slice(&HH_DST.to_le_bytes());

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        // 4-level PML4: identity 2 MiB pages at [0, 16 MiB) + higher-half alias at PML4[256] -> PDPT at 0x2000.
        let pml4 = 0x1000u64;
        let pdpt = 0x2000u64;
        let pd = 0x3000u64;
        machine.bus.write_phys_u64(pml4, pdpt | 0x03);
        machine.bus.write_phys_u64(pml4 + 256 * 8, pdpt | 0x03);
        machine.bus.write_phys_u64(pdpt, pd | 0x03);
        for i in 0..8u64 {
            machine
                .bus
                .write_phys_u64(pd + i * 8, (i * 0x20_0000) | 0x83);
        }
        machine.cpu.cr3 = pml4;
        machine.cpu.cr0 |= cr0::PG | cr0::PE;
        machine.cpu.msrs.efer |= crate::system::x86::efer::LME | crate::system::x86::efer::LMA;
        machine.bus.load_phys_bytes(CODE_BASE, &code).unwrap();

        let mut expected_sum = 0u64;
        for i in 0..2000u64 {
            let v = (i.wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ 0xA55A_1234;
            machine.bus.write_phys_u64(0x30_0000 + i * 8, v);
            expected_sum = expected_sum.wrapping_add(v);
        }

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary =
            LoadedBinaryBuilder::new("pagedjit.bin".into(), DataBuffer::Heap(code.clone()))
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        let session = Arc::new(Mutex::new(
            JitSession::from_machine_state(&emu.state, 128 * 1024, 2).unwrap(),
        ));
        let stats = SystemRunner::new(Arc::clone(&shared))
            .with_jit(Arc::clone(&session))
            .run(&mut emu, 2000)
            .unwrap();

        assert!(stats.powered_off, "stats={stats:?} pc=0x{:X}", emu.pc);
        assert_eq!(emu.read_register_u64("RCX").unwrap(), 0);
        assert_eq!(emu.read_register_u64("R10").unwrap(), expected_sum);
        assert!(
            stats.jit_blocks_run > 0 && stats.jit_blocks_run <= 20,
            "expected paged higher-half loop in <=20 native JIT bursts (got {})",
            stats.jit_blocks_run
        );
        let mut m = shared.lock().unwrap();
        for i in [0u64, 1, 999, 1999] {
            let want = (i.wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ 0xA55A_1234;
            assert_eq!(m.bus.read_phys_u64(0x32_0000 + i * 8), want);
        }
        assert_eq!(session.lock().unwrap().smc_flushes, 0);
        assert_eq!(session.lock().unwrap().paged_pf_rollbacks, 0);
    }

    #[test]
    #[cfg(feature = "jit")]
    fn system_runner_jit_paged_demand_pf_rolls_back_and_delivers_exact_pf() {
        if !fission_jit::JitEngine::is_supported_host() {
            return;
        }
        // TB (hot_threshold=1) increments a counter at mapped 0x30_0000 and then loads
        // unmapped 0x30_1000 inside the SAME TB. On #PF, the JIT MUST roll back the
        // increment so single-step replay executes it EXACTLY ONCE before delivering #PF.
        // The #PF handler maps VA 0x30_1000 -> PA 0x31_0000 (holding 0xCAFE_BABE) and IRETQs.
        const IDT_BASE: u64 = 0x5000;
        const PF_HANDLER: u64 = 0x10_1000;
        const MAPPED_VA: u64 = 0x30_0000;
        const FAULT_VA: u64 = 0x30_1000;
        const BACKING_PA: u64 = 0x31_0000;
        const PT_BASE: u64 = 0x4000;

        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB8, 0x00, 0x00, 0x30, 0x00,       // mov eax, 0x300000
            0xBB, 0x00, 0x10, 0x30, 0x00,       // mov ebx, 0x301000
            0x48, 0xFF, 0x00,                   // inc qword [rax] (mapped)
            0x4C, 0x8B, 0x03,                   // mov r8, [rbx]   (unmapped -> #PF!)
            0x66, 0xBA, 0x04, 0x06,             // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,             // mov ax, 0x2000
            0x66, 0xEF,                         // out dx, ax
            0xF4,                               // hlt
        ];
        // Clean handler: save rcx in r11, discard error code, map PT[0x101] (VA 0x30_1000), iretq.
        #[rustfmt::skip]
        let handler_bytes: &[u8] = &[
            0x49, 0x89, 0xCB,                               // mov r11, rcx
            0x48, 0x83, 0xC4, 0x08,                         // add rsp, 8 (pop error code)
            0xB9, 0x00, 0x40, 0x00, 0x00,                   // mov ecx, PT_BASE
            0x48, 0xC7, 0x81, 0x08, 0x08, 0x00, 0x00, 0x03, 0x00, 0x31, 0x00, // [rcx+0x808]=0x310003
            0x4C, 0x89, 0xD9,                               // mov rcx, r11
            0x48, 0xCF,                                     // iretq
        ];

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        let pml4 = 0x1000u64;
        let pdpt = 0x2000u64;
        let pd = 0x3000u64;
        machine.bus.write_phys_u64(pml4, pdpt | 0x03);
        machine.bus.write_phys_u64(pdpt, pd | 0x03);
        // Identity-map [0, 2 MiB) via 2 MiB page; map [2 MiB, 4 MiB) via 4 KiB PT at 0x4000.
        machine.bus.write_phys_u64(pd, 0x83);
        machine.bus.write_phys_u64(pd + 8, pd + 0x1000 | 0x03);
        // PD[1] = 0x20_0000..0x40_0000; 0x30_0000 is PT index 0x100!
        machine
            .bus
            .write_phys_u64(PT_BASE + 0x100 * 8, MAPPED_VA | 0x03);
        // Leave PT[0x101] (0x30_1000) unmapped so first load triggers #PF!
        // Install 64-bit IDT gate for vector 14 (#PF).
        let idt_entry = IDT_BASE + (14 * 16);
        let lo = (PF_HANDLER & 0xFFFF)
            | (0x08 << 16)
            | (0x8E00 << 32)
            | (((PF_HANDLER >> 16) & 0xFFFF) << 48);
        let hi = PF_HANDLER >> 32;
        machine.bus.write_phys_u64(idt_entry, lo);
        machine.bus.write_phys_u64(idt_entry + 8, hi);
        machine.cpu.idtr.base = IDT_BASE;
        machine.cpu.idtr.limit = 256 * 16 - 1;
        machine.cpu.cr3 = pml4;
        machine.cpu.cr0 |= cr0::PG | cr0::PE;
        machine.cpu.msrs.efer |= crate::system::x86::efer::LME | crate::system::x86::efer::LMA;
        machine.bus.load_phys_bytes(CODE_BASE, code).unwrap();
        machine
            .bus
            .load_phys_bytes(PF_HANDLER, handler_bytes)
            .unwrap();
        machine.bus.write_phys_u64(MAPPED_VA, 10);
        machine.bus.write_phys_u64(BACKING_PA, 0xCAFE_BABE);

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("pfjit.bin".into(), DataBuffer::Heap(code.to_vec()))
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        emu.write_register_u64("RSP", 0x1F_0000).unwrap();
        let session = Arc::new(Mutex::new(
            JitSession::from_machine_state(&emu.state, 128 * 1024, 1).unwrap(),
        ));
        let stats = SystemRunner::new(Arc::clone(&shared))
            .with_jit(Arc::clone(&session))
            .run(&mut emu, 200)
            .unwrap();

        assert!(stats.powered_off, "stats={stats:?} pc=0x{:X}", emu.pc);
        assert_eq!(stats.interrupts_delivered, 1);
        assert_eq!(emu.read_register_u64("R8").unwrap(), 0xCAFE_BABE);
        assert_eq!(shared.lock().unwrap().cpu.cr2, FAULT_VA);
        // Critical rollback invariant: `inc qword [0x300000]` MUST have committed ONCE (10 -> 11),
        // not twice (12)!
        assert_eq!(shared.lock().unwrap().bus.read_phys_u64(MAPPED_VA), 11);
        assert!(
            session.lock().unwrap().paged_pf_rollbacks >= 1,
            "expected JIT #PF rollback before single-step replay"
        );
    }

    #[test]
    #[cfg(feature = "jit")]
    fn system_runner_jit_paged_aliased_smc_flushes_and_reexecutes() {
        if !fission_jit::JitEngine::is_supported_host() {
            return;
        }
        // Write to `VA_ALIAS` (0xFFFF_8000_0010_0000 + 17) which aliases the same physical
        // code page as `CODE_BASE + 17` (imm32 of `mov r8d, 0x11`) under 4-level PML4 paging!
        let alias_patch_addr = 0xFFFF_8000_0000_0000u64 + CODE_BASE + 17;
        let mut code = vec![
            0x48, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, // mov rbx, alias_patch_addr
            0xB9, 0x02, 0x00, 0x00, 0x00, // mov ecx, 2
            // loop @ +15 (imm32 at +17):
            0x41, 0xB8, 0x11, 0x00, 0x00, 0x00, // mov r8d, 0x11
            0xC6, 0x03, 0x22, // mov byte [rbx], 0x22
            0x48, 0xFF, 0xC9, // dec rcx
            0x75, 0xF2, // jnz -14
            0x66, 0xBA, 0x04, 0x06, // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20, // mov ax, 0x2000
            0x66, 0xEF, // out dx, ax
            0xF4, // hlt
        ];
        code[2..10].copy_from_slice(&alias_patch_addr.to_le_bytes());

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        let pml4 = 0x1000u64;
        let pdpt = 0x2000u64;
        let pd = 0x3000u64;
        machine.bus.write_phys_u64(pml4, pdpt | 0x03);
        machine.bus.write_phys_u64(pml4 + 256 * 8, pdpt | 0x03);
        machine.bus.write_phys_u64(pdpt, pd | 0x03);
        for i in 0..8u64 {
            machine
                .bus
                .write_phys_u64(pd + i * 8, (i * 0x20_0000) | 0x83);
        }
        machine.cpu.cr3 = pml4;
        machine.cpu.cr0 |= cr0::PG | cr0::PE;
        machine.cpu.msrs.efer |= crate::system::x86::efer::LME | crate::system::x86::efer::LMA;
        machine.bus.load_phys_bytes(CODE_BASE, &code).unwrap();

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary =
            LoadedBinaryBuilder::new("aliassmc.bin".into(), DataBuffer::Heap(code.clone()))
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        let session = Arc::new(Mutex::new(
            JitSession::from_machine_state(&emu.state, 128 * 1024, 1).unwrap(),
        ));
        let stats = SystemRunner::new(Arc::clone(&shared))
            .with_jit(Arc::clone(&session))
            .run(&mut emu, 64)
            .unwrap();

        assert!(stats.powered_off, "stats={stats:?} pc=0x{:X}", emu.pc);
        assert_eq!(emu.read_register_u64("RCX").unwrap(), 0);
        assert_eq!(emu.read_register_u64("R8").unwrap(), 0x22);
        assert!(
            session.lock().unwrap().smc_flushes >= 1,
            "expected physical SMC guard to flush TB on higher-half aliased write"
        );
    }

    #[test]
    fn software_int_n_and_int3_deliver_to_idt_and_iretq_returns() {
        // Real 64-bit x86-64:
        //   mov r8d, 10
        //   int 0x2E       (Windows-style syscall trap vector -> adds 3, iretq)
        //   int3           (breakpoint vector 3 -> adds 7, iretq)
        //   poweroff via ACPI PM1a (0x604 = 0x2000); hlt
        const IDT_BASE: u64 = 0x5000;
        const H_2E: u64 = CODE_BASE + 0x100;
        const H_BP: u64 = CODE_BASE + 0x120;

        #[rustfmt::skip]
        let code: &[u8] = &[
            0x41, 0xB8, 10, 0, 0, 0,    // mov r8d, 10
            0xCD, 0x2E,                 // int 0x2E
            0xCC,                       // int3
            0x66, 0xBA, 0x04, 0x06,     // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,     // mov ax, 0x2000
            0x66, 0xEF,                 // out dx, ax
            0xF4,                       // hlt
        ];
        let h_2e: &[u8] = &[0x49, 0x83, 0xC0, 0x03, 0x48, 0xCF]; // add r8, 3; iretq
        let h_bp: &[u8] = &[0x49, 0x83, 0xC0, 0x07, 0x48, 0xCF]; // add r8, 7; iretq

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        machine.cpu.idtr.base = IDT_BASE;
        machine.cpu.idtr.limit = 256 * 16 - 1;
        for (vec, addr) in [(0x2Eu64, H_2E), (3u64, H_BP)] {
            let off = IDT_BASE + vec * 16;
            let lo =
                (addr & 0xFFFF) | (0x08 << 16) | (0x8E00 << 32) | (((addr >> 16) & 0xFFFF) << 48);
            machine.bus.write_phys_u64(off, lo);
            machine.bus.write_phys_u64(off + 8, addr >> 32);
        }
        machine.bus.load_phys_bytes(CODE_BASE, code).unwrap();
        machine.bus.load_phys_bytes(H_2E, h_2e).unwrap();
        machine.bus.load_phys_bytes(H_BP, h_bp).unwrap();

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("swi.bin".into(), DataBuffer::Heap(code.to_vec()))
            .format("raw")
            .is_64bit(true)
            .image_base(CODE_BASE)
            .entry_point(CODE_BASE)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: CODE_BASE,
                virtual_size: 0x200,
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        emu.write_register_u64("RSP", 0x1F_0000).unwrap();
        let stats = SystemRunner::new(Arc::clone(&shared))
            .run(&mut emu, 64)
            .unwrap();

        assert!(stats.powered_off, "stats={stats:?} pc=0x{:X}", emu.pc);
        assert_eq!(stats.interrupts_delivered, 2);
        assert_eq!(emu.read_register_u64("R8").unwrap(), 20);
        assert_eq!(emu.read_register_u64("RSP").unwrap(), 0x1F_0000);
    }

    #[test]
    #[cfg(feature = "jit")]
    fn system_runner_jit_chains_call_callind_and_ret_via_ibtc() {
        if !fission_jit::JitEngine::is_supported_host() {
            return;
        }
        // Real 64-bit x86-64 program under 4-level PML4 paging (CR0.PG=1):
        //   loop (1000 iterations):
        //     call rel32 fn_add3   (direct chain patch!)
        //     call r11             (indirect IBTC dispatch!)
        //     dec rcx; jnz loop
        //   poweroff via ACPI PM1a (0x604 = 0x2000); hlt
        const FN_ADD3: u64 = CODE_BASE + 0x100;
        const FN_ADD7: u64 = CODE_BASE + 0x120;

        let mut code = vec![
            0x49, 0xBB, 0, 0, 0, 0, 0, 0, 0, 0, // +0:  mov r11, FN_ADD7
            0xB9, 0xE8, 0x03, 0x00, 0x00, // +10: mov ecx, 1000
            0x45, 0x31, 0xC0, // +15: xor r8d, r8d
            // loop @ +18:
            0xE8, 0, 0, 0, 0, // +18: call FN_ADD3 (next RIP = CODE_BASE + 23)
            0x41, 0xFF, 0xD3, // +23: call r11 (indirect -> FN_ADD7)
            0x48, 0xFF, 0xC9, // +26: dec rcx
            0x75, 0xF3, // +29: jnz -13 (back to +18)
            0x66, 0xBA, 0x04, 0x06, // +31: mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20, // +35: mov ax, 0x2000
            0x66, 0xEF, // +39: out dx, ax
            0xF4, // +41: hlt
        ];
        code[2..10].copy_from_slice(&FN_ADD7.to_le_bytes());
        let rel = (FN_ADD3 as i64 - (CODE_BASE + 23) as i64) as i32;
        code[19..23].copy_from_slice(&rel.to_le_bytes());

        // fn_add3: add r8, 3; ret
        let fn_add3: &[u8] = &[0x49, 0x83, 0xC0, 0x03, 0xC3];
        // fn_add7: add r8, 7; ret
        let fn_add7: &[u8] = &[0x49, 0x83, 0xC0, 0x07, 0xC3];

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        let pml4 = 0x1000u64;
        let pdpt = 0x2000u64;
        let pd = 0x3000u64;
        machine.bus.write_phys_u64(pml4, pdpt | 0x03);
        machine.bus.write_phys_u64(pdpt, pd | 0x03);
        for i in 0..8u64 {
            machine
                .bus
                .write_phys_u64(pd + i * 8, (i * 0x20_0000) | 0x83);
        }
        machine.cpu.cr3 = pml4;
        machine.cpu.cr0 |= cr0::PG | cr0::PE;
        machine.cpu.msrs.efer |= crate::system::x86::efer::LME | crate::system::x86::efer::LMA;
        machine.bus.load_phys_bytes(CODE_BASE, &code).unwrap();
        machine.bus.load_phys_bytes(FN_ADD3, fn_add3).unwrap();
        machine.bus.load_phys_bytes(FN_ADD7, fn_add7).unwrap();

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("callret.bin".into(), DataBuffer::Heap(code.clone()))
            .format("raw")
            .is_64bit(true)
            .image_base(CODE_BASE)
            .entry_point(CODE_BASE)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: CODE_BASE,
                virtual_size: 0x200,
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        emu.write_register_u64("RSP", 0x1F_0000).unwrap();
        let session = Arc::new(Mutex::new(
            JitSession::from_machine_state(&emu.state, 128 * 1024, 2).unwrap(),
        ));
        let stats = SystemRunner::new(Arc::clone(&shared))
            .with_jit(Arc::clone(&session))
            .run(&mut emu, 2000)
            .unwrap();

        assert!(stats.powered_off, "stats={stats:?} pc=0x{:X}", emu.pc);
        assert_eq!(emu.read_register_u64("RCX").unwrap(), 0);
        assert_eq!(emu.read_register_u64("R8").unwrap(), 10_000);
        assert_eq!(emu.read_register_u64("RSP").unwrap(), 0x1F_0000);
        assert!(
            stats.jit_blocks_run > 0 && stats.jit_blocks_run <= 25,
            "expected native Call/CallInd/Return IBTC chaining in <=25 bursts (got {})",
            stats.jit_blocks_run
        );
    }

    #[cfg(feature = "jit")]
    #[test]
    fn sync_guest_control_regs_flushes_jit_on_cs_mode_switch() {
        use crate::system::jit::JitSession;
        use crate::system::mode_switch::{DecodeWidth, ModeSwitcher};
        use crate::system::x86::SegmentCache;

        let machine = PcMachine::new(0x0040_0000).unwrap();
        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("mode_jit.bin".into(), DataBuffer::Heap(vec![0xF4]))
            .format("raw")
            .is_64bit(true)
            .image_base(0x10_0000)
            .entry_point(0x10_0000)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x10_0000,
                virtual_size: 0x100,
                file_offset: 0,
                file_size: 1,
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();

        let session = Arc::new(Mutex::new(
            JitSession::from_machine_state(&emu.state, 64 * 1024, 1).unwrap(),
        ));
        let ms = Arc::new(Mutex::new(ModeSwitcher::new(DecodeWidth::Bits64)));
        let runner = SystemRunner::new(Arc::clone(&shared))
            .with_jit(Arc::clone(&session))
            .with_mode_switcher(Arc::clone(&ms));

        // Compile and cache a trivial block at 0x10_0000 so a flush is observable.
        let ops = vec![fission_pcode_ir::ir::PcodeOp {
            opcode: fission_pcode_ir::ir::PcodeOpcode::Copy,
            inputs: vec![fission_pcode_ir::ir::Varnode::constant(0, 8)],
            output: Some(fission_pcode_ir::ir::Varnode {
                space_id: emu.state.register_space(),
                offset: 0,
                size: 8,
                is_constant: false,
                constant_val: 0,
            }),
            address: 0x10_0000,
            seq_num: 0,
            asm_mnemonic: None,
        }];
        {
            let mut m = shared.lock().unwrap();
            let mut sess = session.lock().unwrap();
            sess.record_tb_meta(0x10_0000, 0x10_0001, 1);
            let _ = sess
                .execute_block_with_bus_and_cost(
                    &mut emu.state,
                    &mut m.bus,
                    0x10_0000,
                    &ops,
                    0x10_0001,
                    1,
                    10,
                )
                .unwrap();
            assert!(
                sess.try_run_cached_tb_with_bus(&mut emu.state, &mut m.bus, 0x10_0000, 10)
                    .unwrap()
                    .is_some(),
                "expected cached TB before CS mode switch"
            );
        }

        // Flip CS to 32-bit compatibility segment WITHOUT changing CR0/CR3/CR4.
        shared.lock().unwrap().cpu.cs = SegmentCache {
            selector: 0x23,
            base: 0,
            limit: 0xFFFF_FFFF,
            access: 0xC0FA,
        };
        runner.sync_control_regs(&mut emu);
        assert_eq!(ms.lock().unwrap().active_width(), DecodeWidth::Bits32);
        let mut m = shared.lock().unwrap();
        assert!(
            session
                .lock()
                .unwrap()
                .try_run_cached_tb_with_bus(&mut emu.state, &mut m.bus, 0x10_0000, 10)
                .unwrap()
                .is_none(),
            "stale 64-bit TB must be flushed on CS mode transition"
        );
    }

    #[test]
    fn prot32_sw_int_and_iretd_use_esp_not_rsp() {
        use crate::system::x86::{SegmentCache, cr0};

        let code_base = 0x10_0000u64;
        let idt_base = 0x02_0000u64;
        let handler_addr = code_base + 0x40;
        let esp_init = 0x08_0000u64;

        let mut code = vec![0x90u8; 0x80];
        // Main at 0x10_0000: int 0x30; mov dx, 0x3F8; mov al, '!'; out dx, al; mov dx, 0x604; mov ax, 0x2000; out dx, ax
        #[rustfmt::skip]
        let main_bytes: &[u8] = &[
            0xCD, 0x30,                   // int 0x30
            0x66, 0xBA, 0xF8, 0x03,       // mov dx, 0x3F8
            0xB0, b'!',                   // mov al, '!'
            0xEE,                         // out dx, al
            0x66, 0xBA, 0x04, 0x06,       // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,       // mov ax, 0x2000
            0x66, 0xEF,                   // out dx, ax
            0xF4,                         // hlt
        ];
        code[..main_bytes.len()].copy_from_slice(main_bytes);
        // Handler at 0x10_0040: mov dx, 0x3F8; mov al, 'K'; out dx, al; iretd
        #[rustfmt::skip]
        let handler_bytes: &[u8] = &[
            0x66, 0xBA, 0xF8, 0x03,       // mov dx, 0x3F8
            0xB0, b'K',                   // mov al, 'K'
            0xEE,                         // out dx, al
            0xCF,                         // iretd
        ];
        code[0x40..0x40 + handler_bytes.len()].copy_from_slice(handler_bytes);

        let mut m = PcMachine::new(0x40_0000).unwrap();
        m.cpu = crate::system::x86::X86SystemState::reset_real_mode();
        m.cpu.cr0 |= cr0::PE;
        m.cpu.cs = SegmentCache {
            selector: 0x08,
            base: 0,
            limit: 0xFFFF_FFFF,
            access: 0xC09A,
        };
        m.cpu.ss = SegmentCache {
            selector: 0x10,
            base: 0,
            limit: 0xFFFF_FFFF,
            access: 0xC092,
        };
        m.cpu.idtr.base = idt_base;
        m.cpu.idtr.limit = 0x07FF;
        // 32-bit interrupt gate for vector 0x30.
        let gate = (handler_addr & 0xFFFF)
            | (0x08u64 << 16)
            | (0x8Eu64 << 40)
            | ((handler_addr & 0xFFFF_0000) << 32);
        m.bus.write_phys_u64(idt_base + 0x30 * 8, gate);
        m.bus.write_phys_bytes(code_base, &code).unwrap();

        let shared = Arc::new(Mutex::new(m));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("p32.bin".into(), DataBuffer::Heap(code.clone()))
            .format("raw")
            .is_64bit(false)
            .image_base(code_base)
            .entry_point(code_base)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: code_base,
                virtual_size: 0x80,
                file_offset: 0,
                file_size: 0x80,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec("x86:LE:32:default")
            .build()
            .unwrap();
        let load_spec = binary.load_spec().unwrap().clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let arch = ArchInfo::from_language_id("x86:LE:32:default", Some(&binary)).unwrap();
        let mut emu =
            Emulator::new(MachineState::new(), binary, sleigh, arch, Box::new(env)).unwrap();
        let ram = emu.state.ram_space();
        emu.state
            .page_map
            .map_region(code_base, 0x1000, prot::RWX, true);
        emu.state.write_space(ram, code_base, &code).unwrap();
        emu.write_register_u64("ESP", esp_init).unwrap();

        let runner = SystemRunner::new(Arc::clone(&shared));
        let stats = runner.run(&mut emu, 64).unwrap();
        assert!(stats.powered_off);
        assert_eq!(stats.interrupts_delivered, 1);
        assert_eq!(stats.serial_output, b"K!");
        assert_eq!(emu.read_register_u64("ESP").unwrap(), esp_init);
        // Confirm the 32-bit interrupt frame was pushed at ESP (not address 0).
        assert_eq!(
            shared.lock().unwrap().bus.read_phys_u32(esp_init - 12),
            (code_base + 2) as u32
        );
    }

    #[test]
    fn bsp_boots_ap_via_init_sipi_and_ap_executes_trampoline() {
        use crate::system::devices::LAPIC_DEFAULT_BASE;
        use crate::system::machine::SystemBusRamAdapter;
        use crate::system::smp::VcpuActivity;

        let (mut m, _ids, _env, _fw) =
            PcMachine::standard_modern(16 * 1024 * 1024, 2, 128).unwrap();
        m.cpu.cr0 &= !cr0::PG; // Identity map for simple bring-up test.

        // 16-bit Real Mode AP trampoline at 0x8000 (SIPI vector 0x08):
        //   mov eax, 1; cpuid; shr ebx, 24; mov ds:[0x9001], bl
        //   mov dx, 0x3F8; mov al, 'A'; out dx, al
        //   mov byte ptr ds:[0x9000], 0x42
        //   hlt
        #[rustfmt::skip]
        let trampoline: &[u8] = &[
            0x66, 0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
            0x0F, 0xA2,                         // cpuid
            0x66, 0xC1, 0xEB, 0x18,             // shr ebx, 24
            0x88, 0x1E, 0x01, 0x90,             // mov byte ptr [0x9001], bl
            0xBA, 0xF8, 0x03,                   // mov dx, 0x3F8
            0xB0, b'A',                         // mov al, 'A'
            0xEE,                               // out dx, al
            0xC6, 0x06, 0x00, 0x90, 0x42,       // mov byte ptr [0x9000], 0x42
            0xF4,                               // hlt
        ];
        m.bus.write_phys_bytes(0x8000, trampoline).unwrap();

        // 64-bit BSP code at CODE_BASE:
        //   Enable LAPIC SVR (0xFEE0_00F0 = 0x1FF)
        //   INIT AP1 (ICR_HI = 1<<24, ICR_LO = 5<<8)
        //   SIPI AP1 vector 0x08 (ICR_LO = (6<<8) | 0x08)
        //   poll: mov al, [0x9000]; cmp al, 0x42; jne poll
        //   print 'B' to COM1 and ACPI S5 poweroff
        #[rustfmt::skip]
        let bsp_code: &[u8] = &[
            0xB8, 0xF0, 0x00, 0xE0, 0xFE,             // mov eax, 0xFEE0_00F0
            0xC7, 0x00, 0xFF, 0x01, 0x00, 0x00,       // mov dword [rax], 0x1FF
            0xB8, 0x10, 0x03, 0xE0, 0xFE,             // mov eax, 0xFEE0_0310 (ICR_HI)
            0xC7, 0x00, 0x00, 0x00, 0x00, 0x01,       // mov dword [rax], 1 << 24
            0xB8, 0x00, 0x03, 0xE0, 0xFE,             // mov eax, 0xFEE0_0300 (ICR_LO)
            0xC7, 0x00, 0x00, 0x05, 0x00, 0x00,       // mov dword [rax], 5 << 8 (INIT)
            0xC7, 0x00, 0x08, 0x06, 0x00, 0x00,       // mov dword [rax], (6 << 8) | 0x08 (SIPI)
            // poll: offset 39
            0xB9, 0x00, 0x90, 0x00, 0x00,             // mov ecx, 0x9000
            0x8A, 0x01,                               // mov al, [rcx]
            0x3C, 0x42,                               // cmp al, 0x42
            0x75, 0xF5,                               // jne poll (-11)
            0x66, 0xBA, 0xF8, 0x03,                   // mov dx, 0x3F8
            0xB0, b'B',                               // mov al, 'B'
            0xEE,                                     // out dx, al
            0x66, 0xBA, 0x04, 0x06,                   // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,                   // mov ax, 0x2000
            0x66, 0xEF,                               // out dx, ax
            0xF4,                                     // hlt
        ];
        let _ = LAPIC_DEFAULT_BASE;
        m.bus.write_phys_bytes(CODE_BASE, bsp_code).unwrap();

        let shared = Arc::new(Mutex::new(m));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary =
            LoadedBinaryBuilder::new("smp.bin".into(), DataBuffer::Heap(bsp_code.to_vec()))
                .format("raw")
                .is_64bit(true)
                .image_base(CODE_BASE)
                .entry_point(CODE_BASE)
                .add_section(SectionInfo {
                    name: ".text".into(),
                    virtual_address: CODE_BASE,
                    virtual_size: bsp_code.len() as u64,
                    file_offset: 0,
                    file_size: bsp_code.len() as u64,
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
        state.system_ram = Some(Arc::new(SystemBusRamAdapter::new(Arc::clone(&shared))));
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();

        let runner = SystemRunner::new(Arc::clone(&shared));
        let stats = runner.run(&mut emu, 200).unwrap();
        assert!(stats.powered_off);
        assert_eq!(stats.serial_output, b"AB");
        let mut m = shared.lock().unwrap();
        assert_eq!(m.bus.read_phys_u8(0x9000), 0x42);
        assert_eq!(m.bus.read_phys_u8(0x9001), 1);
        assert_eq!(m.smp.vcpus[1].activity, VcpuActivity::Halted);
        assert_eq!(m.cpuid.initial_apic_id, 0);
    }

    #[test]
    fn ap_wakes_from_hlt_on_fixed_ipi_and_returns_via_iret() {
        use crate::system::bus::IoDevice;
        use crate::system::machine::SystemBusRamAdapter;
        use crate::system::smp::VcpuActivity;

        let (mut m, _ids, _env, _fw) =
            PcMachine::standard_modern(16 * 1024 * 1024, 2, 128).unwrap();
        m.cpu.cr0 &= !cr0::PG;
        // Enable AP1 LAPIC SVR so Fixed IPIs latch.
        m.smp.vcpus[1].lapic.mmio_write(0x0F0, 4, 0x1FF);

        // Install Real Mode IVT vector 0x40 -> 0x0000:0x8200.
        m.bus.write_phys_u16(0x40 * 4, 0x8200);
        m.bus.write_phys_u16(0x40 * 4 + 2, 0x0000);
        // Handler at 0x8200: print 'I' to COM1; iret
        #[rustfmt::skip]
        let handler: &[u8] = &[
            0xBA, 0xF8, 0x03, // mov dx, 0x3F8
            0xB0, b'I',       // mov al, 'I'
            0xEE,             // out dx, al
            0xCF,             // iret
        ];
        m.bus.write_phys_bytes(0x8200, handler).unwrap();

        // AP trampoline at 0x8000 (SIPI vector 0x08 -> CS=0x0800, IP=0):
        //   mov sp, 0x7000; mov byte [0x9000], 1; sti; hlt;
        //   mov dx, 0x3F8; mov al, 'W'; out dx, al; mov byte [0x9000], 2; hlt
        #[rustfmt::skip]
        let trampoline: &[u8] = &[
            0xBC, 0x00, 0x70,             // mov sp, 0x7000
            0xC6, 0x06, 0x00, 0x90, 0x01, // mov byte [0x9000], 1
            0xFB,                         // sti
            0xF4,                         // hlt
            0xBA, 0xF8, 0x03,             // mov dx, 0x3F8
            0xB0, b'W',                   // mov al, 'W'
            0xEE,                         // out dx, al
            0xC6, 0x06, 0x00, 0x90, 0x02, // mov byte [0x9000], 2
            0xF4,                         // hlt
        ];
        m.bus.write_phys_bytes(0x8000, trampoline).unwrap();

        // 64-bit BSP code:
        //   enable LAPIC SVR, INIT + SIPI(0x08) AP1
        //   wait1: while [0x9000] != 1 {}
        //   send Fixed IPI vector 0x40 to AP1
        //   wait2: while [0x9000] != 2 {}
        //   print 'B', S5 poweroff
        #[rustfmt::skip]
        let bsp_code: &[u8] = &[
            0xB8, 0xF0, 0x00, 0xE0, 0xFE,       // mov eax, 0xFEE0_00F0
            0xC7, 0x00, 0xFF, 0x01, 0x00, 0x00, // mov dword [rax], 0x1FF
            0xB8, 0x10, 0x03, 0xE0, 0xFE,       // mov eax, 0xFEE0_0310
            0xC7, 0x00, 0x00, 0x00, 0x00, 0x01, // mov dword [rax], 1 << 24
            0xB8, 0x00, 0x03, 0xE0, 0xFE,       // mov eax, 0xFEE0_0300
            0xC7, 0x00, 0x00, 0x05, 0x00, 0x00, // INIT
            0xC7, 0x00, 0x08, 0x06, 0x00, 0x00, // SIPI vector 0x08
            // wait1:
            0xB9, 0x00, 0x90, 0x00, 0x00,       // mov ecx, 0x9000
            0x8A, 0x11,                         // mov dl, [rcx]
            0x80, 0xFA, 0x01,                   // cmp dl, 1
            0x75, 0xF4,                         // jne wait1 (-12)
            // send Fixed IPI 0x40 to AP1:
            0xC7, 0x00, 0x40, 0x00, 0x00, 0x00, // mov dword [rax], 0x40
            // wait2:
            0x8A, 0x11,                         // mov dl, [rcx]
            0x80, 0xFA, 0x02,                   // cmp dl, 2
            0x75, 0xF9,                         // jne wait2 (-7)
            0x66, 0xBA, 0xF8, 0x03,             // mov dx, 0x3F8
            0xB0, b'B',                         // mov al, 'B'
            0xEE,                               // out dx, al
            0x66, 0xBA, 0x04, 0x06,             // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,             // mov ax, 0x2000
            0x66, 0xEF,                         // out dx, ax
            0xF4,                               // hlt
        ];
        m.bus.write_phys_bytes(CODE_BASE, bsp_code).unwrap();

        let shared = Arc::new(Mutex::new(m));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary =
            LoadedBinaryBuilder::new("smp_ipi.bin".into(), DataBuffer::Heap(bsp_code.to_vec()))
                .format("raw")
                .is_64bit(true)
                .image_base(CODE_BASE)
                .entry_point(CODE_BASE)
                .add_section(SectionInfo {
                    name: ".text".into(),
                    virtual_address: CODE_BASE,
                    virtual_size: bsp_code.len() as u64,
                    file_offset: 0,
                    file_size: bsp_code.len() as u64,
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
        state.system_ram = Some(Arc::new(SystemBusRamAdapter::new(Arc::clone(&shared))));
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();

        let runner = SystemRunner::new(Arc::clone(&shared));
        let stats = runner.run(&mut emu, 250).unwrap();
        assert!(stats.powered_off);
        assert_eq!(stats.interrupts_delivered, 1);
        assert_eq!(stats.serial_output, b"IWB");
        let mut m = shared.lock().unwrap();
        assert_eq!(m.bus.read_phys_u8(0x9000), 2);
        assert_eq!(m.smp.vcpus[1].activity, VcpuActivity::Halted);
    }

    #[test]
    fn ap_handles_sw_int_and_cr0_pe_sync() {
        use crate::system::machine::SystemBusRamAdapter;
        use crate::system::smp::VcpuActivity;

        let (mut m, _ids, _env, _fw) =
            PcMachine::standard_modern(16 * 1024 * 1024, 2, 128).unwrap();
        m.cpu.cr0 &= !cr0::PG;

        // Real Mode IVT vector 0x31 -> 0x0000:0x8200 printing 'S' and returning via iret.
        m.bus.write_phys_u16(0x31 * 4, 0x8200);
        m.bus.write_phys_u16(0x31 * 4 + 2, 0x0000);
        #[rustfmt::skip]
        let handler: &[u8] = &[
            0xBA, 0xF8, 0x03, // mov dx, 0x3F8
            0xB0, b'S',       // mov al, 'S'
            0xEE,             // out dx, al
            0xCF,             // iret
        ];
        m.bus.write_phys_bytes(0x8200, handler).unwrap();

        // AP trampoline at 0x8000:
        //   mov sp, 0x7000; int 0x31;
        //   mov eax, cr0; or eax, 1; mov cr0, eax;
        //   mov dx, 0x3F8; mov al, 'P'; out dx, al;
        //   mov byte [0x9000], 3; hlt
        #[rustfmt::skip]
        let trampoline: &[u8] = &[
            0xBC, 0x00, 0x70,                   // mov sp, 0x7000
            0xCD, 0x31,                         // int 0x31
            0x0F, 0x20, 0xC0,                   // mov eax, cr0
            0x66, 0x83, 0xC8, 0x01,             // or eax, 1
            0x0F, 0x22, 0xC0,                   // mov cr0, eax
            0xBA, 0xF8, 0x03,                   // mov dx, 0x3F8
            0xB0, b'P',                         // mov al, 'P'
            0xEE,                               // out dx, al
            0xC6, 0x06, 0x00, 0x90, 0x03,       // mov byte [0x9000], 3
            0xF4,                               // hlt
        ];
        m.bus.write_phys_bytes(0x8000, trampoline).unwrap();

        #[rustfmt::skip]
        let bsp_code: &[u8] = &[
            0xB8, 0xF0, 0x00, 0xE0, 0xFE,       // mov eax, 0xFEE0_00F0
            0xC7, 0x00, 0xFF, 0x01, 0x00, 0x00, // SVR = 0x1FF
            0xB8, 0x10, 0x03, 0xE0, 0xFE,       // ICR_HI
            0xC7, 0x00, 0x00, 0x00, 0x00, 0x01, // dest = AP1
            0xB8, 0x00, 0x03, 0xE0, 0xFE,       // ICR_LO
            0xC7, 0x00, 0x00, 0x05, 0x00, 0x00, // INIT
            0xC7, 0x00, 0x08, 0x06, 0x00, 0x00, // SIPI 0x08
            // poll:
            0xB9, 0x00, 0x90, 0x00, 0x00,       // mov ecx, 0x9000
            0x8A, 0x11,                         // mov dl, [rcx]
            0x80, 0xFA, 0x03,                   // cmp dl, 3
            0x75, 0xF4,                         // jne poll
            0x66, 0xBA, 0xF8, 0x03,             // mov dx, 0x3F8
            0xB0, b'B',                         // mov al, 'B'
            0xEE,                               // out dx, al
            0x66, 0xBA, 0x04, 0x06,             // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,             // mov ax, 0x2000
            0x66, 0xEF,                         // out dx, ax
            0xF4,                               // hlt
        ];
        m.bus.write_phys_bytes(CODE_BASE, bsp_code).unwrap();

        let shared = Arc::new(Mutex::new(m));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary =
            LoadedBinaryBuilder::new("smp_cr0.bin".into(), DataBuffer::Heap(bsp_code.to_vec()))
                .format("raw")
                .is_64bit(true)
                .image_base(CODE_BASE)
                .entry_point(CODE_BASE)
                .add_section(SectionInfo {
                    name: ".text".into(),
                    virtual_address: CODE_BASE,
                    virtual_size: bsp_code.len() as u64,
                    file_offset: 0,
                    file_size: bsp_code.len() as u64,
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
        state.system_ram = Some(Arc::new(SystemBusRamAdapter::new(Arc::clone(&shared))));
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();

        let runner = SystemRunner::new(Arc::clone(&shared));
        let stats = runner.run(&mut emu, 250).unwrap();
        assert!(stats.powered_off);
        assert_eq!(stats.interrupts_delivered, 1);
        assert_eq!(stats.serial_output, b"SPB");
        let mut m = shared.lock().unwrap();
        assert_ne!(m.smp.vcpus[1].cpu.cr0 & cr0::PE, 0);
        assert_eq!(m.bus.read_phys_u8(0x9000), 3);
        assert_eq!(m.smp.vcpus[1].activity, VcpuActivity::Halted);
    }

    #[test]
    fn cr8_syncs_bidirectionally_with_lapic_tpr_and_gates_vectors() {
        use crate::system::bus::IoDevice;
        use crate::system::devices::LocalApic;
        use crate::system::machine::SystemBusRamAdapter;

        let mut m = PcMachine::new(16 * 1024 * 1024).unwrap();
        m.cpu.cr0 &= !cr0::PG;
        m.cpu.idtr.base = 0x2000;
        m.cpu.idtr.limit = 0x0FFF;

        // Enable LAPIC (SVR = 0x1FF) and pend vector 0x50 (class 5).
        let lapic_id = m.lapic;
        {
            let apic = m.bus.device_mut::<LocalApic>(lapic_id).unwrap();
            apic.mmio_write(0x0F0, 4, 0x1FF);
            apic.raise_vector(0x50);
        }

        // IDT gate 0x50 -> 0x4000 (prints '5', sends EOI, iretq).
        let gate = (0x4000u64 & 0xFFFF) | (0x10u64 << 16) | (0x8Eu64 << 40);
        m.bus.write_phys_u64(0x2000 + 0x50 * 16, gate);
        m.bus.write_phys_u64(0x2000 + 0x50 * 16 + 8, 0);
        #[rustfmt::skip]
        let isr: &[u8] = &[
            0x66, 0xBA, 0xF8, 0x03,             // mov dx, 0x3F8
            0xB0, b'5',                         // mov al, '5'
            0xEE,                               // out dx, al
            0xB8, 0xB0, 0x00, 0xE0, 0xFE,       // mov eax, 0xFEE0_00B0 (EOI)
            0xC7, 0x00, 0x00, 0x00, 0x00, 0x00, // mov dword [rax], 0
            0x48, 0xCF,                         // iretq
        ];
        m.bus.write_phys_bytes(0x4000, isr).unwrap();

        // Guest raises CR8=5 (masks vector 0x50), enables IF, prints 'H',
        // lowers CR8=0 (delivers 0x50 -> '5'), writes LAPIC.TPR=0x40 via x2APIC MSR 0x808,
        // reads CR8 back into R8, prints 'D', powers off.
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xBC, 0x00, 0x80, 0x00, 0x00,       // mov esp, 0x8000
            0xB8, 0x05, 0x00, 0x00, 0x00,       // mov eax, 5
            0x44, 0x0F, 0x22, 0xC0,             // mov cr8, rax
            0xFB,                               // sti
            0x66, 0xBA, 0xF8, 0x03,             // mov dx, 0x3F8
            0xB0, b'H',                         // mov al, 'H'
            0xEE,                               // out dx, al
            0x31, 0xC0,                         // xor eax, eax
            0x44, 0x0F, 0x22, 0xC0,             // mov cr8, rax
            0x90,                               // nop (allow delivery)
            0xB9, 0x08, 0x08, 0x00, 0x00,       // mov ecx, 0x808 (x2APIC TPR)
            0xB8, 0x40, 0x00, 0x00, 0x00,       // mov eax, 0x40
            0x31, 0xD2,                         // xor edx, edx
            0x0F, 0x30,                         // wrmsr
            0x44, 0x0F, 0x20, 0xC0,             // mov rax, cr8
            0x49, 0x89, 0xC0,                   // mov r8, rax
            0x66, 0xBA, 0xF8, 0x03,             // mov dx, 0x3F8
            0xB0, b'D',                         // mov al, 'D'
            0xEE,                               // out dx, al
            0x66, 0xBA, 0x04, 0x06,             // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,             // mov ax, 0x2000
            0x66, 0xEF,                         // out dx, ax
            0xF4,                               // hlt
        ];
        m.bus.write_phys_bytes(CODE_BASE, code).unwrap();

        let shared = Arc::new(Mutex::new(m));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("cr8.bin".into(), DataBuffer::Heap(code.to_vec()))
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
        state.system_ram = Some(Arc::new(SystemBusRamAdapter::new(Arc::clone(&shared))));
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();

        let runner = SystemRunner::new(Arc::clone(&shared));
        let stats = runner.run(&mut emu, 100).unwrap();
        assert!(stats.powered_off);
        assert_eq!(stats.interrupts_delivered, 1);
        assert_eq!(stats.serial_output, b"H5D");
        assert_eq!(emu.read_register_u64("R8").unwrap(), 4);
        assert_eq!(shared.lock().unwrap().cpu.cr8, 4);
    }

    #[test]
    fn real_mode_sw_int_and_iret_preserve_nonzero_cs_base() {
        use crate::system::x86::{SegmentCache, X86SystemState};
        use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
        use fission_sleigh::runtime::RuntimeSleighFrontend;

        let mut m = PcMachine::new(0x0040_0000).unwrap();
        m.cpu = X86SystemState::reset_real_mode();
        m.cpu.cs = SegmentCache::real_mode_cs(0x0800); // CS.base = 0x8000

        // Caller at 0800:0000 (linear 0x8000): INT 0x21; out 'R'; ACPI poweroff.
        #[rustfmt::skip]
        let caller: &[u8] = &[
            0xCD, 0x21,             // int 0x21
            0xBA, 0xF8, 0x03,       // mov dx, 0x3F8
            0xB0, b'R',             // mov al, 'R'
            0xEE,                   // out dx, al
            0xBA, 0x04, 0x06,       // mov dx, 0x604
            0xB8, 0x00, 0x20,       // mov ax, 0x2000
            0xEF,                   // out dx, ax
            0xF4,                   // hlt
        ];
        // IVT[0x21] -> 0900:0000 (linear 0x9000): out 'I'; IRET.
        #[rustfmt::skip]
        let handler: &[u8] = &[
            0xBA, 0xF8, 0x03,       // mov dx, 0x3F8
            0xB0, b'I',             // mov al, 'I'
            0xEE,                   // out dx, al
            0xCF,                   // iret
        ];
        m.bus.write_phys_bytes(0x8000, caller).unwrap();
        m.bus.write_phys_bytes(0x9000, handler).unwrap();
        m.bus.write_phys_u16(0x21 * 4, 0x0000); // IP
        m.bus.write_phys_u16(0x21 * 4 + 2, 0x0900); // CS

        let shared = Arc::new(Mutex::new(m));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("rm.bin".into(), DataBuffer::Heap(caller.to_vec()))
            .format("raw")
            .is_64bit(false)
            .image_base(0x8000)
            .entry_point(0x8000)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x8000,
                virtual_size: caller.len() as u64,
                file_offset: 0,
                file_size: caller.len() as u64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec("x86:LE:16:Real Mode")
            .build()
            .unwrap();
        let load_spec = binary.load_spec().unwrap().clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let arch =
            crate::arch::ArchInfo::from_language_id("x86:LE:16:Real Mode", Some(&binary)).unwrap();
        let mut state = crate::pcode::state::MachineState::new();
        state.system_ram = Some(Arc::new(crate::system::SystemBusRamAdapter::new(
            Arc::clone(&shared),
        )));
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();
        emu.write_register_u64("SP", 0x7000).unwrap();

        let stats = SystemRunner::new(Arc::clone(&shared))
            .run(&mut emu, 64)
            .unwrap();
        assert!(stats.powered_off, "stats={stats:?} pc=0x{:X}", emu.pc);
        assert_eq!(stats.interrupts_delivered, 1);
        assert_eq!(stats.serial_output, b"IR");
        assert_eq!(shared.lock().unwrap().cpu.cs.selector, 0x0800);
    }

    #[test]
    #[cfg(feature = "jit")]
    fn jit_breaks_tb_on_cr8_write_so_lapic_tpr_updates_immediately() {
        use crate::system::devices::{LAPIC_DEFAULT_BASE, LocalApic};
        use crate::system::jit::JitSession;
        use crate::system::x86::{X86SystemState, cr0};
        use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
        use fission_sleigh::runtime::RuntimeSleighFrontend;

        if !fission_jit::JitEngine::is_supported_host() {
            return;
        }
        const CODE_BASE: u64 = 0x10_0000;
        let mut m = PcMachine::new(0x0040_0000).unwrap();
        m.cpu = X86SystemState::long_mode_flat(0);
        m.cpu.cr0 &= !cr0::PG;
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x0F0, 0x1FF); // enable LAPIC

        // Loop 4 times raising CR8 to 6 (TPR=0x60) via `mov cr8, rax`, then power off.
        // Without `"CR8"` in `ctrl_reg_locs`, JIT swallows `mov cr8, rax` into the TB
        // and leaves `LAPIC.TPR == 0` until the entire burst finishes.
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB9, 0x04, 0x00, 0x00, 0x00, // mov ecx, 4
            0xB8, 0x06, 0x00, 0x00, 0x00, // mov eax, 6
            // loop_top (+10):
            0x44, 0x0F, 0x22, 0xC0,       // mov cr8, rax
            0xFF, 0xC9,                   // dec ecx
            0x75, 0xF8,                   // jnz loop_top
            0x66, 0xBA, 0x04, 0x06,       // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,       // mov ax, 0x2000
            0x66, 0xEF,                   // out dx, ax
            0xF4,                         // hlt
        ];
        m.bus.write_phys_bytes(CODE_BASE, code).unwrap();
        let shared = Arc::new(Mutex::new(m));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("cr8j.bin".into(), DataBuffer::Heap(code.to_vec()))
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
        let session = JitSession::from_machine_state(&state, 256 * 1024, 1).unwrap();
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();

        let jit_arc = Arc::new(Mutex::new(session));
        let runner = SystemRunner::new(Arc::clone(&shared)).with_jit(Arc::clone(&jit_arc));
        let stats = runner.run(&mut emu, 64).unwrap();
        assert!(stats.powered_off, "stats={stats:?}");
        // `mov cr8, rax` must NOT have been compiled into a cached TB.
        assert!(!jit_arc.lock().unwrap().engine.has_block(CODE_BASE + 10));
        let m = shared.lock().unwrap();
        assert_eq!(m.cpu.cr8, 6);
        assert_eq!(m.bus.device::<LocalApic>(m.lapic).unwrap().tpr(), 0x60);
    }

    #[test]
    fn system_runner_executes_higher_half_kernel_text() {
        // Real x86-64 kernels (e.g. Linux `-2 GiB` map `0xFFFF_FFFF_8000_0000..`)
        // execute above the user-mode HLE trampoline base `0xFFFF_FFF0_0000_0000`.
        const HIGH_VA: u64 = 0xFFFF_FFFF_8020_0000;
        const PML4: u64 = 0x1000;
        const PDPT: u64 = 0x2000;
        const PD: u64 = 0x3000;
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB8, 0x77, 0x11, 0x00, 0x00, // mov eax, 0x1177
            0x66, 0xBA, 0x04, 0x06,       // mov dx, 0x604
            0x66, 0xB8, 0x00, 0x20,       // mov ax, 0x2000
            0x66, 0xEF,                   // out dx, ax (ACPI S5 poweroff)
            0xF4,                         // hlt
        ];
        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.bus.write_phys_u64(PML4 + 511 * 8, PDPT | 0x03);
        machine.bus.write_phys_u64(PDPT + 510 * 8, PD | 0x03);
        machine.bus.write_phys_u64(PD + 8, 0x0020_0000 | 0x83); // 2 MiB huge page -> PA 0x200000
        machine.bus.load_phys_bytes(0x0020_0000, code).unwrap();
        machine.cpu = crate::system::x86::X86SystemState::long_mode_flat(PML4);

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("high.bin".into(), DataBuffer::Heap(vec![0x90]))
            .format("raw")
            .is_64bit(true)
            .image_base(HIGH_VA)
            .entry_point(HIGH_VA)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: HIGH_VA,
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).unwrap();

        let stats = SystemRunner::new(Arc::clone(&shared))
            .run(&mut emu, 32)
            .unwrap();
        assert!(stats.powered_off, "stats={stats:?} pc=0x{:X}", emu.pc);
    }
}
