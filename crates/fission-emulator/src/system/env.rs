//! `SystemEnv`: full-system `OsEnvironment` bridging `Emulator` to `PcMachine`.
//!
//! Answers x86 privileged/system p-code userops (`in`, `out`, `rdmsr`, `wrmsr`,
//! `invlpg`, `invpcid`, `cpuid*`, `rdtsc`, `rdtscp`, `swapgs`, `clts`, and
//! descriptor table registers) against [`PcMachine`] without changing any
//! user-mode OS HLE behavior.

use std::sync::{Arc, Mutex};

use anyhow::Result;
use fission_loader::loader::LoadedBinary;

use crate::core::Emulator;
use crate::os::env::{HleResult, OsEnvironment};
use crate::pcode::state::MachineState;
use crate::system::devices::LocalApic;
use crate::system::machine::PcMachine;
use crate::system::x86::{cr0, msr, query_cpuid, rflags};

const LIVE_FLAG_BITS: [(&str, u64); 9] = [
    ("CF", 0),
    ("PF", 2),
    ("AF", 4),
    ("ZF", 6),
    ("SF", 7),
    ("TF", 8),
    ("IF", 9),
    ("DF", 10),
    ("OF", 11),
];

/// Pack live per-flag SLEIGH registers (`CF`/`PF`/`AF`/`ZF`/`SF`/`TF`/`IF`/`DF`/`OF`)
/// into the architectural `RFLAGS` value.
pub(crate) fn pack_live_rflags(emu: &mut Emulator) -> u64 {
    let mut rf = emu.read_register_u64("rflags").unwrap_or(rflags::RESERVED1) | rflags::RESERVED1;
    for (name, bit) in LIVE_FLAG_BITS {
        if let Ok(val) = emu.read_register_u64(name) {
            let mask = 1u64 << bit;
            if val != 0 {
                rf |= mask;
            } else {
                rf &= !mask;
            }
        }
    }
    rf
}

/// Write `rf` to `rflags` and unpack live per-flag SLEIGH registers so
/// `CLI`/`STI`/`IRETQ`/`SYSCALL`/`SYSRET` stay coherent.
pub(crate) fn unpack_live_rflags(emu: &mut Emulator, rf: u64) {
    let normalized = rf | rflags::RESERVED1;
    let _ = emu.write_register_u64("rflags", normalized);
    for (name, bit) in LIVE_FLAG_BITS {
        let _ = emu.write_register_u64(name, (normalized >> bit) & 1);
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

fn write_cpuid_regs(emu: &mut Emulator, res: crate::system::x86::CpuidResult) {
    for (r64, r32, val) in [
        ("RAX", "EAX", u64::from(res.eax)),
        ("RBX", "EBX", u64::from(res.ebx)),
        ("RCX", "ECX", u64::from(res.ecx)),
        ("RDX", "EDX", u64::from(res.edx)),
    ] {
        if emu.write_register_u64(r64, val).is_err() {
            let _ = emu.write_register_u64(r32, val);
        }
    }
}

fn write_rdtscp_regs(emu: &mut Emulator, tsc: u64, tsc_aux: u64) {
    for (r64, r32, val) in [
        ("RAX", "EAX", tsc & 0xFFFF_FFFF),
        ("RDX", "EDX", tsc >> 32),
        ("RCX", "ECX", tsc_aux & 0xFFFF_FFFF),
    ] {
        if emu.write_register_u64(r64, val).is_err() {
            let _ = emu.write_register_u64(r32, val);
        }
    }
}

fn load_task_register(m: &mut PcMachine, sel: u16) {
    let is_64 = m.cpu.mode() == crate::system::x86::X86Mode::Long64;
    let desc_len = if is_64 { 16usize } else { 8usize };
    let idx = u64::from(sel & !7);
    let gdt_base = m.cpu.gdtr.base;
    let rf = m.current_rflags;
    if idx + (desc_len as u64 - 1) <= u64::from(m.cpu.gdtr.limit)
        && let Some(entry_addr) = gdt_base.checked_add(idx)
    {
        let prev_pf = m.last_page_fault;
        let mut raw = [0u8; 16];
        let ok = m
            .read_virt_bytes(entry_addr, &mut raw[..desc_len], rf)
            .is_ok();
        // Peeking the TSS descriptor must never clobber an unrelated `#PF`.
        m.last_page_fault = prev_pf;
        if ok {
            let lo = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let mut seg = crate::system::x86::SegmentDescriptor::parse_entry(lo).into_cache(sel);
            if is_64 {
                let hi = u64::from_le_bytes(raw[8..16].try_into().unwrap());
                seg.base |= hi << 32;
            }
            m.cpu.tr = seg;
            return;
        }
    }
    m.cpu.tr.selector = sel;
}

fn encode_descriptor_table(
    dt: crate::system::x86::DescriptorTableReg,
    is_64: bool,
    val_size: u32,
) -> ([u8; 10], usize) {
    let mut buf = [0u8; 10];
    buf[0..2].copy_from_slice(&dt.limit.to_le_bytes());
    if is_64 {
        buf[2..10].copy_from_slice(&dt.base.to_le_bytes());
        return (buf, 10);
    }
    let base32 = if val_size == 2 {
        (dt.base as u32) & 0x00FF_FFFF
    } else {
        dt.base as u32
    };
    buf[2..6].copy_from_slice(&base32.to_le_bytes());
    (buf, 6)
}

fn decode_mem_op_addr_and_len(
    emu: &mut Emulator,
    opcode: fission_pcode_ir::ir::PcodeOpcode,
) -> Option<(u64, u64, u32)> {
    let ram = emu.state.ram_space();
    let bytes = emu.state.read_space_readonly(ram, emu.pc, 15).ok()?;
    let (ops, insn_len, _) = emu
        .sleigh
        .decode_and_lift_with_context_override(&bytes, emu.pc, None)
        .ok()?;
    let mem_op = ops.iter().find(|op| op.opcode == opcode)?;
    let addr_vn = mem_op.inputs.get(1)?;
    let addr = if addr_vn.is_constant {
        addr_vn.offset
    } else {
        emu.state
            .read_space_u64(addr_vn.space_id, addr_vn.offset, addr_vn.size as usize)
            .ok()?
    };
    let val_size = if opcode == fission_pcode_ir::ir::PcodeOpcode::Store {
        mem_op.inputs.get(2).map_or(0, |vn| vn.size)
    } else {
        mem_op.output.as_ref().map_or(0, |vn| vn.size)
    };
    Some((addr, insn_len, val_size))
}

impl SystemEnv {
    fn resolve_segment_addr(&self, seg: u64, off: u64) -> u64 {
        let mut lin = ((seg & 0xFFFF) << 4).wrapping_add(off);
        let a20 = {
            let m = self.machine.lock().expect("PcMachine lock poisoned");
            m.bus
                .device::<crate::system::devices::Ps2Controller>(m.ps2)
                .is_none_or(|p| p.a20_enabled())
        };
        if !a20 {
            lin &= !(1u64 << 20);
        }
        lin
    }

    /// Recover the effective linear address of `LGDT m` / `LIDT m` (SLEIGH passes
    /// the loaded qword `*:N Mem` rather than the pointer), then read the full
    /// 6-byte (16/32-bit) or 10-byte (64-bit) pseudo-descriptor through `X86Mmu`
    /// without re-entering `self.machine`'s mutex via `SystemBusRamAdapter`.
    fn load_descriptor_table(&self, emu: &mut Emulator, arg0: u64, is_idt: bool) {
        let addr_opt = decode_mem_op_addr_and_len(emu, fission_pcode_ir::ir::PcodeOpcode::Load)
            .map(|(addr, _, _)| addr);

        let mut m = self.machine.lock().expect("PcMachine lock poisoned");
        let is_64 = m.cpu.mode() == crate::system::x86::X86Mode::Long64;
        let len = if is_64 { 10 } else { 6 };
        let rf = m.current_rflags;
        let prev_pf = m.last_page_fault;
        let mut desc = [0u8; 10];
        let parsed = addr_opt
            .filter(|&addr| m.read_virt_bytes(addr, &mut desc[..len], rf).is_ok())
            .map(|_| {
                let limit = u16::from_le_bytes([desc[0], desc[1]]);
                let base = if is_64 {
                    u64::from_le_bytes([
                        desc[2], desc[3], desc[4], desc[5], desc[6], desc[7], desc[8], desc[9],
                    ])
                } else {
                    u64::from(u32::from_le_bytes([desc[2], desc[3], desc[4], desc[5]]))
                };
                (limit, base)
            });
        // Peeking the pseudo-descriptor must never clobber an unrelated `#PF`.
        m.last_page_fault = prev_pf;
        let target = if is_idt {
            &mut m.cpu.idtr
        } else {
            &mut m.cpu.gdtr
        };
        if let Some((limit, base)) = parsed {
            target.limit = limit;
            target.base = base;
        } else {
            target.limit = arg0 as u16;
            target.base = arg0 >> 16;
        }
    }

    /// Execute `SGDT m` / `SIDT m` by writing the full architectural pseudo-descriptor
    /// (`[limit:2][base:8]` in 64-bit Long Mode, `[limit:2][base:4]` in 16/32-bit modes)
    /// directly to guest memory and jumping past the instruction so SLEIGH's trailing
    /// `mN = result` store does not overwrite the limit with the base.
    fn store_descriptor_table(&self, emu: &mut Emulator, is_idt: bool) -> HleResult {
        let Some((addr, insn_len, val_size)) =
            decode_mem_op_addr_and_len(emu, fission_pcode_ir::ir::PcodeOpcode::Store)
        else {
            let m = self.machine.lock().expect("PcMachine lock poisoned");
            emu.callother_result = if is_idt {
                m.cpu.idtr.base
            } else {
                m.cpu.gdtr.base
            };
            return HleResult::Continue;
        };

        let (desc, len, faulted) = {
            let mut m = self.machine.lock().expect("PcMachine lock poisoned");
            let is_64 = m.cpu.mode() == crate::system::x86::X86Mode::Long64;
            let dt = if is_idt { m.cpu.idtr } else { m.cpu.gdtr };
            let (buf, len) = encode_descriptor_table(dt, is_64, val_size);
            let rf = m.current_rflags;
            let faulted = emu.state.system_ram.is_some()
                && m.write_virt_bytes(addr, &buf[..len], rf).is_err();
            (buf, len, faulted)
        };

        if faulted {
            // Keep PC on SGDT/SIDT so the runner raises `#PF` at the faulting RIP.
            return HleResult::JumpTo(emu.pc);
        }
        if emu.state.system_ram.is_none() {
            let ram = emu.state.ram_space();
            let _ = emu.state.write_space(ram, addr, &desc[..len]);
        }
        HleResult::JumpTo(emu.pc.wrapping_add(insn_len))
    }

    fn deliver_invalid_opcode(&self, emu: &mut Emulator) -> HleResult {
        use crate::system::x86::{InterruptRegs, X86Mode, deliver_interrupt, vector};
        let live_rf = pack_live_rflags(emu);
        let mode = self
            .machine
            .lock()
            .expect("PcMachine lock poisoned")
            .cpu
            .mode();
        let sp_names: &[&str] = match mode {
            X86Mode::Long64 => &["RSP"],
            X86Mode::Protected32 | X86Mode::Compatibility => &["ESP", "RSP"],
            X86Mode::Real | X86Mode::Protected16 => &["SP", "ESP", "RSP"],
        };
        let sp = sp_names
            .iter()
            .find_map(|name| emu.read_register_u64(name).ok())
            .unwrap_or(0);
        let outcome = {
            let mut m = self.machine.lock().expect("PcMachine lock poisoned");
            let cs_base = if mode == X86Mode::Real {
                m.cpu.cs.base
            } else {
                0
            };
            let regs = InterruptRegs {
                rip: emu.current_instruction_pc().wrapping_sub(cs_base),
                rsp: sp,
                rflags: live_rf,
            };
            let m_ref = &mut *m;
            deliver_interrupt(
                &mut m_ref.cpu,
                &mut m_ref.mmu,
                &mut m_ref.bus,
                regs,
                vector::INVALID_OPCODE,
                None,
                true,
            )
            .ok()
            .map(|out| {
                let new_base = if mode == X86Mode::Real {
                    m_ref.cpu.cs.base
                } else {
                    0
                };
                (out, new_base)
            })
        };
        let Some((out, new_base)) = outcome else {
            return HleResult::Halt(1);
        };
        for name in sp_names {
            if emu.write_register_u64(name, out.new_rsp).is_ok() {
                break;
            }
        }
        unpack_live_rflags(emu, out.new_rflags);
        HleResult::JumpTo(new_base.wrapping_add(out.new_rip))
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
        if func_name == "syscall" {
            let live_rf = pack_live_rflags(emu);
            // SLEIGH's `SYSCALL` writes `R11 = rflags` without calling `packflags`.
            let _ = emu.write_register_u64("R11", live_rf);
            let (lstar, sfmask) = {
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                let lstar = m.cpu.msrs.lstar;
                if lstar == 0 {
                    emu.metrics.note_hle_miss("syscall (IA32_LSTAR=0)");
                    return Ok(HleResult::Continue);
                }
                let sfmask = m.cpu.msrs.sfmask;
                let star_cs = ((m.cpu.msrs.star >> 32) & 0xFFFF) as u16;
                m.cpu.cs = crate::system::x86::SegmentCache::flat_64_code(star_cs & !3, 0);
                m.cpu.ss =
                    crate::system::x86::SegmentCache::flat_64_data(star_cs.wrapping_add(8) & !3, 0);
                (lstar, sfmask)
            };
            let masked = (live_rf & !sfmask) | rflags::RESERVED1;
            unpack_live_rflags(emu, masked);
            return Ok(HleResult::JumpTo(lstar));
        }
        emu.metrics.note_hle_miss(func_name);
        emu.write_return_val(0)?;
        Ok(HleResult::Continue)
    }

    fn dispatch_userop_sized(
        &self,
        emu: &mut Emulator,
        userop_name: &str,
        input_vals: &[u64],
        input_sizes: &[u32],
        output_size: u32,
    ) -> Result<HleResult> {
        let arg = |i: usize| input_vals.get(i).copied().unwrap_or(0);
        let arg_size = |i: usize| input_sizes.get(i).copied().unwrap_or(1).clamp(1, 4) as u8;
        emu.callother_result = 0;

        match userop_name {
            "in" => {
                let port = arg(0) as u16;
                let size = output_size.clamp(1, 4) as u8;
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                emu.callother_result = m.bus.read_pio(port, size);
                Ok(HleResult::Continue)
            }
            "out" => {
                let port = arg(0) as u16;
                let value = arg(1);
                let size = arg_size(1);
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                m.bus.write_pio(port, size, value);
                // Keep CPU A20 gate synchronized with PS/2 controller.
                if let Some(ps2) = m.bus.device::<crate::system::devices::Ps2Controller>(m.ps2) {
                    m.cpu.a20_enabled = ps2.a20_enabled();
                }
                Ok(HleResult::Continue)
            }
            "rdmsr" => {
                let index = arg(0) as u32;
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                let tsc = m.tsc_cycles.max(emu.inst_count.saturating_mul(4));
                if (msr::IA32_X2APIC_BASE..=msr::IA32_X2APIC_END).contains(&index) {
                    let lapic_id = m.lapic;
                    if let Some(val) = m
                        .bus
                        .device_mut::<LocalApic>(lapic_id)
                        .and_then(|a| a.read_x2apic_msr(index))
                    {
                        emu.callother_result = val;
                        return Ok(HleResult::Continue);
                    }
                }
                match m.cpu.msrs.read(index, tsc) {
                    Ok(val) => emu.callother_result = val,
                    Err(_) => emu.note_unanswered_userop(userop_name),
                }
                Ok(HleResult::Continue)
            }
            "wrmsr" => {
                let index = arg(0) as u32;
                let value = arg(1);
                let mut sync_fs = false;
                let mut sync_gs = false;
                {
                    let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                    if (msr::IA32_X2APIC_BASE..=msr::IA32_X2APIC_END).contains(&index) {
                        let lapic_id = m.lapic;
                        if m.bus
                            .device_mut::<LocalApic>(lapic_id)
                            .is_some_and(|a| a.write_x2apic_msr(index, value))
                        {
                            return Ok(HleResult::Continue);
                        }
                    }
                    if index == msr::IA32_EFER {
                        m.cpu.write_efer(value);
                    } else if m.cpu.msrs.write(index, value).is_ok() {
                        if index == msr::IA32_FS_BASE {
                            m.cpu.fs.base = value;
                            sync_fs = true;
                        } else if index == msr::IA32_GS_BASE {
                            m.cpu.gs.base = value;
                            sync_gs = true;
                        }
                    } else {
                        emu.note_unanswered_userop(userop_name);
                    }
                }
                if sync_fs {
                    emu.set_fs_base(value);
                }
                if sync_gs {
                    emu.set_gs_base(value);
                }
                Ok(HleResult::Continue)
            }
            "invlpg" => {
                let addr = arg(0);
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                m.mmu.invlpg(addr);
                Ok(HleResult::Continue)
            }
            "invpcid" | "invlpga" => {
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                m.mmu.flush_tlb(true);
                Ok(HleResult::Continue)
            }
            "clflush" | "monitor" | "monitorx" | "umonitor" => Ok(HleResult::Continue),
            "mwait" | "mwaitx" | "umwait" | "tpause" => {
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                m.cpu.halted = true;
                Ok(HleResult::Continue)
            }
            "rdpmc" => {
                emu.callother_result = 0;
                Ok(HleResult::Continue)
            }
            "segment" => {
                // Real Mode segmented addressing: (seg << 4) + offset, respecting A20.
                emu.callother_result = self.resolve_segment_addr(arg(0), arg(1));
                Ok(HleResult::Continue)
            }
            "swapgs" => {
                let new_gs = {
                    let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                    m.cpu.swapgs();
                    m.cpu.msrs.gs_base
                };
                emu.set_gs_base(new_gs);
                Ok(HleResult::Continue)
            }
            "clts" => {
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                m.cpu.cr0 &= !cr0::TS;
                Ok(HleResult::Continue)
            }
            "xinuse" => {
                let reg_xcr0 = emu.read_register_u64("XCR0").unwrap_or(0);
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                if (reg_xcr0 & 1) != 0 {
                    m.cpu.xcr0 = reg_xcr0;
                }
                emu.callother_result = m.cpu.xcr0 | 1;
                Ok(HleResult::Continue)
            }
            "xsave" | "xsave64" | "xsavec" | "xsavec64" | "xsaveopt" | "xsaveopt64" | "xsaves"
            | "xsaves64" => {
                let addr = arg(0);
                let reg_xcr0 = emu.read_register_u64("XCR0").unwrap_or(0);
                let xcr0 = if (reg_xcr0 & 1) != 0 {
                    self.machine
                        .lock()
                        .expect("PcMachine lock poisoned")
                        .cpu
                        .xcr0 = reg_xcr0;
                    reg_xcr0
                } else {
                    self.machine
                        .lock()
                        .expect("PcMachine lock poisoned")
                        .cpu
                        .xcr0
                };
                // Write 512-byte FX area + 64-byte XSTATE header (`xstate_bv = xcr0`) + optional 256-byte AVX area.
                let area_len = if (xcr0 & 0x04) != 0 { 832 } else { 576 };
                let mut area = vec![0u8; area_len];
                area[24..28].copy_from_slice(&0x1F80u32.to_le_bytes()); // default MXCSR
                area[512..520].copy_from_slice(&xcr0.to_le_bytes());
                let ram = emu.state.ram_space();
                let _ = emu.state.write_space(ram, addr, &area);
                Ok(HleResult::Continue)
            }
            "xrstor" | "xrstor64" | "xrstors" | "xrstors64" => {
                // Per Intel SDM Vol. 1 §13.8, `XRSTOR` restores component state selected by
                // `xstate_bv` in the header (`[addr + 512]`); it must never overwrite `XCR0`,
                // which is controlled solely by `XSETBV`.
                let addr = arg(0);
                if let Some(hdr_addr) = addr.checked_add(512) {
                    let ram = emu.state.ram_space();
                    let _ = emu.state.read_space(ram, hdr_addr, 8);
                }
                Ok(HleResult::Continue)
            }
            "rdtsc" => {
                emu.tsc_reads = emu.tsc_reads.wrapping_add(1);
                let tsc_cycles = self
                    .machine
                    .lock()
                    .expect("PcMachine lock poisoned")
                    .tsc_cycles;
                emu.callother_result = tsc_cycles
                    .max(emu.inst_count.saturating_mul(4))
                    .saturating_add(emu.tsc_reads);
                Ok(HleResult::Continue)
            }
            "rdtscp" => {
                emu.tsc_reads = emu.tsc_reads.wrapping_add(1);
                let (tsc_cycles, tsc_aux) = {
                    let m = self.machine.lock().expect("PcMachine lock poisoned");
                    (m.tsc_cycles, m.cpu.msrs.tsc_aux)
                };
                let tsc = tsc_cycles
                    .max(emu.inst_count.saturating_mul(4))
                    .saturating_add(emu.tsc_reads);
                emu.callother_result = tsc;
                write_rdtscp_regs(emu, tsc, tsc_aux);
                Ok(HleResult::Continue)
            }
            name if name.starts_with("cpuid") => {
                let leaf = arg(0) as u32;
                let subleaf = emu.read_register_u64("ECX").unwrap_or(0) as u32;
                let mut profile = {
                    let m = self.machine.lock().expect("PcMachine lock poisoned");
                    let mut p = m.cpuid;
                    p.osxsave = (m.cpu.cr4 & crate::system::x86::cr4::OSXSAVE) != 0;
                    p.xcr0 = m.cpu.xcr0;
                    p
                };
                if let Ok(cr4_reg) = emu.read_register_u64("CR4")
                    && (cr4_reg & crate::system::x86::cr4::OSXSAVE) != 0
                {
                    profile.osxsave = true;
                }
                if let Ok(xcr0_reg) = emu.read_register_u64("XCR0")
                    && (xcr0_reg & 1) != 0
                {
                    profile.xcr0 = xcr0_reg;
                }
                let res = query_cpuid(&profile, leaf, subleaf);
                if emu.state.system_ram.is_some() {
                    // Bypass SLEIGH's anonymous `scratch_bytes` pointer when backed by
                    // `SystemBusRamAdapter`: write architectural registers directly
                    // and advance past the 2-byte `0F A2` opcode so full-system guests
                    // never read unmapped memory or depend on paging state.
                    write_cpuid_regs(emu, res);
                    return Ok(HleResult::JumpTo(emu.pc.wrapping_add(2)));
                }
                let Some(ptr) = emu.scratch_bytes(16) else {
                    return Ok(HleResult::Continue);
                };
                // x86 SLEIGH reads EAX, EBX, EDX, ECX from ptr+0/4/8/12.
                let mut bytes = [0u8; 16];
                bytes[0..4].copy_from_slice(&res.eax.to_le_bytes());
                bytes[4..8].copy_from_slice(&res.ebx.to_le_bytes());
                bytes[8..12].copy_from_slice(&res.edx.to_le_bytes());
                bytes[12..16].copy_from_slice(&res.ecx.to_le_bytes());
                emu.state.write_ram_unwatched(ptr, &bytes)?;
                emu.callother_result = ptr;
                Ok(HleResult::Continue)
            }
            "sysenter" => {
                let (esp, eip, is_lm) = {
                    let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                    let cs_sel = (m.cpu.msrs.sysenter_cs & 0xFFFF) as u16;
                    let eip = m.cpu.msrs.sysenter_eip;
                    let esp = m.cpu.msrs.sysenter_esp;
                    if (cs_sel & 0xFFFC) == 0 || eip == 0 {
                        emu.metrics
                            .note_hle_miss("sysenter (IA32_SYSENTER_CS/EIP=0)");
                        return Ok(HleResult::Continue);
                    }
                    let is_lm = (m.cpu.msrs.efer & crate::system::x86::efer::LMA) != 0;
                    if is_lm {
                        m.cpu.cs = crate::system::x86::SegmentCache::flat_64_code(cs_sel & !3, 0);
                        m.cpu.ss = crate::system::x86::SegmentCache::flat_64_data(
                            cs_sel.wrapping_add(8) & !3,
                            0,
                        );
                    } else {
                        m.cpu.cs = crate::system::x86::SegmentCache {
                            selector: cs_sel & !3,
                            base: 0,
                            limit: 0xFFFF_FFFF,
                            access: 0xC09A,
                        };
                        m.cpu.ss = crate::system::x86::SegmentCache {
                            selector: cs_sel.wrapping_add(8) & !3,
                            base: 0,
                            limit: 0xFFFF_FFFF,
                            access: 0xC092,
                        };
                    }
                    (esp, eip, is_lm)
                };
                // Clear IF (bit 9) and VM (bit 17) per Intel SDM Vol. 2B SYSENTER.
                let live_rf = pack_live_rflags(emu);
                unpack_live_rflags(
                    emu,
                    (live_rf & !(rflags::IF | (1 << 17))) | rflags::RESERVED1,
                );
                if is_lm {
                    let _ = emu.write_register_u64("RSP", esp);
                    return Ok(HleResult::JumpTo(eip));
                }
                let _ = emu.write_register_u64("ESP", u64::from(esp as u32));
                return Ok(HleResult::JumpTo(u64::from(eip as u32)));
            }
            "sysexit" => {
                // `ia.sinc` loads `RSP/ESP = RCX/ECX; RIP/EIP = RDX/EDX; return [RIP/EIP];`
                // immediately after calling `sysexit()`.
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                let cs_sel = (m.cpu.msrs.sysenter_cs & 0xFFFF) as u16;
                if (m.cpu.msrs.efer & crate::system::x86::efer::LMA) != 0 {
                    m.cpu.cs = crate::system::x86::SegmentCache::flat_64_code(
                        cs_sel.wrapping_add(32) | 3,
                        3,
                    );
                    m.cpu.ss = crate::system::x86::SegmentCache::flat_64_data(
                        cs_sel.wrapping_add(40) | 3,
                        3,
                    );
                } else {
                    m.cpu.cs = crate::system::x86::SegmentCache {
                        selector: cs_sel.wrapping_add(16) | 3,
                        base: 0,
                        limit: 0xFFFF_FFFF,
                        access: 0xC0FA,
                    };
                    m.cpu.ss = crate::system::x86::SegmentCache {
                        selector: cs_sel.wrapping_add(24) | 3,
                        base: 0,
                        limit: 0xFFFF_FFFF,
                        access: 0xC0F2,
                    };
                }
                Ok(HleResult::Continue)
            }
            "sysret" => {
                let r11 = emu.read_register_u64("R11").unwrap_or(rflags::RESERVED1);
                let restored = (r11 & 0x003C_7FD7) | rflags::RESERVED1;
                unpack_live_rflags(emu, restored);
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                let star_sysret = ((m.cpu.msrs.star >> 48) & 0xFFFF) as u16;
                m.cpu.cs = crate::system::x86::SegmentCache::flat_64_code(
                    star_sysret.wrapping_add(16) | 3,
                    3,
                );
                m.cpu.ss = crate::system::x86::SegmentCache::flat_64_data(
                    star_sysret.wrapping_add(8) | 3,
                    3,
                );
                Ok(HleResult::Continue)
            }
            "GlobalDescriptorTableRegister" => {
                if input_vals.is_empty() {
                    return Ok(self.store_descriptor_table(emu, false));
                }
                self.load_descriptor_table(emu, arg(0), false);
                Ok(HleResult::Continue)
            }
            "InterruptDescriptorTableRegister" => {
                if input_vals.is_empty() {
                    return Ok(self.store_descriptor_table(emu, true));
                }
                self.load_descriptor_table(emu, arg(0), true);
                Ok(HleResult::Continue)
            }
            "TaskRegister" => {
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                if input_vals.is_empty() {
                    emu.callother_result = u64::from(m.cpu.tr.selector);
                } else {
                    load_task_register(&mut m, arg(0) as u16);
                }
                Ok(HleResult::Continue)
            }
            "LocalDescriptorTableRegister" => {
                let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                if input_vals.is_empty() {
                    emu.callother_result = u64::from(m.cpu.ldtr.selector);
                } else {
                    let sel = arg(0) as u16;
                    m.cpu.ldtr.selector = sel;
                }
                Ok(HleResult::Continue)
            }
            "readfsbase" => {
                let m = self.machine.lock().expect("PcMachine lock poisoned");
                emu.callother_result = m.cpu.msrs.fs_base;
                Ok(HleResult::Continue)
            }
            "readgsbase" => {
                let m = self.machine.lock().expect("PcMachine lock poisoned");
                emu.callother_result = m.cpu.msrs.gs_base;
                Ok(HleResult::Continue)
            }
            "writefsbase" => {
                let val = arg(0);
                {
                    let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                    m.cpu.msrs.fs_base = val;
                    m.cpu.fs.base = val;
                }
                emu.set_fs_base(val);
                Ok(HleResult::Continue)
            }
            "writegsbase" => {
                let val = arg(0);
                {
                    let mut m = self.machine.lock().expect("PcMachine lock poisoned");
                    m.cpu.msrs.gs_base = val;
                    m.cpu.gs.base = val;
                }
                emu.set_gs_base(val);
                Ok(HleResult::Continue)
            }
            "invalidInstructionException" => Ok(self.deliver_invalid_opcode(emu)),
            "LOCK" | "UNLOCK" | "XACQUIRE" | "XRELEASE" | "serialize" => Ok(HleResult::Continue),
            _ => {
                if crate::os::env::answer_processor_userop(emu, userop_name, input_vals) {
                    return Ok(HleResult::Continue);
                }
                emu.note_unanswered_userop(userop_name);
                Ok(HleResult::Continue)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::ArchInfo;
    use crate::pcode::page_map::prot;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    const CODE_BASE: u64 = 0x10_0000;

    fn run_x64_kernel_snippet(code: &[u8]) -> (Emulator, Arc<Mutex<PcMachine>>) {
        let machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));

        let binary = LoadedBinaryBuilder::new("kernel.bin".into(), DataBuffer::Heap(code.to_vec()))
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
            .map_region(CODE_BASE, 0x1000, prot::RWX, true);
        emu.state
            .page_map
            .map_region(0x30_0000, 0x1000, prot::RW, true);
        emu.state.write_space(ram, CODE_BASE, code).unwrap();
        let end = CODE_BASE + code.len() as u64;
        emu.state.write_space(ram, end, &[0xF4]).unwrap();
        emu.set_breakpoint(end);
        let _ = emu.run_until_pc(end).unwrap();
        (emu, shared)
    }

    #[test]
    fn x64_kernel_serial_pci_msr_swapgs_cpuid_and_invlpg() {
        // Real x86-64 machine code:
        //   mov dx, 0x3F8; mov al, 'O'; out dx, al; mov al, 'K'; out dx, al; mov al, '\n'; out dx, al
        //   mov dx, 0xCF8; mov eax, 0x80000000; out dx, eax; mov dx, 0xCFC; in eax, dx; mov r8d, eax
        //   mov ecx, 0xC0000102; mov eax, 0x1234; xor edx, edx; wrmsr; swapgs; rdmsr; mov r9d, eax
        //   mov eax, 0x80000001; cpuid; mov r10d, edx
        //   invlpg [0x200000]
        #[rustfmt::skip]
        let code: &[u8] = &[
            // COM1 "OK\n"
            0x66, 0xBA, 0xF8, 0x03,             // mov dx, 0x3F8
            0xB0, b'O',                         // mov al, 'O'
            0xEE,                               // out dx, al
            0xB0, b'K',                         // mov al, 'K'
            0xEE,                               // out dx, al
            0xB0, b'\n',                        // mov al, '\n'
            0xEE,                               // out dx, al
            // PCI host bridge vendor/device probe
            0x66, 0xBA, 0xF8, 0x0C,             // mov dx, 0xCF8
            0xB8, 0x00, 0x00, 0x00, 0x80,       // mov eax, 0x80000000
            0xEF,                               // out dx, eax
            0x66, 0xBA, 0xFC, 0x0C,             // mov dx, 0xCFC
            0xED,                               // in eax, dx
            0x41, 0x89, 0xC0,                   // mov r8d, eax
            // WRMSR IA32_KERNEL_GS_BASE, SWAPGS, RDMSR IA32_GS_BASE
            0xB9, 0x02, 0x01, 0x00, 0xC0,       // mov ecx, 0xC0000102
            0xB8, 0x34, 0x12, 0x00, 0x00,       // mov eax, 0x1234
            0x31, 0xD2,                         // xor edx, edx
            0x0F, 0x30,                         // wrmsr
            0x0F, 0x01, 0xF8,                   // swapgs
            0xB9, 0x01, 0x01, 0x00, 0xC0,       // mov ecx, 0xC0000101
            0x0F, 0x32,                         // rdmsr
            0x41, 0x89, 0xC1,                   // mov r9d, eax
            // CPUID ext leaf 0x80000001
            0xB8, 0x01, 0x00, 0x00, 0x80,       // mov eax, 0x80000001
            0x0F, 0xA2,                         // cpuid
            0x41, 0x89, 0xD2,                   // mov r10d, edx
        ];
        let (mut emu, shared) = run_x64_kernel_snippet(code);
        let m = shared.lock().unwrap();
        assert_eq!(m.serial_output(), b"OK\n");
        assert_eq!(emu.read_register_u64("R8").unwrap(), 0x1237_8086);
        assert_eq!(emu.read_register_u64("R9").unwrap(), 0x1234);
        let ext_edx = emu.read_register_u64("R10").unwrap();
        assert_ne!(ext_edx & (1 << 29), 0, "CPUID must advertise LM");
        assert_ne!(ext_edx & (1 << 20), 0, "CPUID must advertise NX");
        assert_eq!(emu.metrics.unhandled_userops.len(), 0);
    }

    #[test]
    fn x64_kernel_x2apic_msr_rdtsc_and_invlpg() {
        #[rustfmt::skip]
        let code: &[u8] = &[
            // Enable Local APIC via x2APIC MSR 0x80F (SVR = 0x1FF)
            0xB9, 0x0F, 0x08, 0x00, 0x00,       // mov ecx, 0x80F
            0xB8, 0xFF, 0x01, 0x00, 0x00,       // mov eax, 0x1FF
            0x31, 0xD2,                         // xor edx, edx
            0x0F, 0x30,                         // wrmsr
            // Read it back into r8d
            0x0F, 0x32,                         // rdmsr
            0x41, 0x89, 0xC0,                   // mov r8d, eax
            // Two consecutive RDTSC reads must strictly advance
            0x0F, 0x31,                         // rdtsc
            0x41, 0x89, 0xC1,                   // mov r9d, eax
            0x0F, 0x31,                         // rdtsc
            0x41, 0x89, 0xC2,                   // mov r10d, eax
            // CLTS clears CR0.TS
            0x0F, 0x06,                         // clts
            // INVLPG [0x200000]
            0x0F, 0x01, 0x3C, 0x25, 0x00, 0x00, 0x20, 0x00, // invlpg [0x200000]
        ];
        let (mut emu, shared) = run_x64_kernel_snippet(code);
        assert_eq!(emu.read_register_u64("R8").unwrap(), 0x1FF);
        let t1 = emu.read_register_u64("R9").unwrap();
        let t2 = emu.read_register_u64("R10").unwrap();
        assert!(t2 > t1, "TSC must advance: t1={t1}, t2={t2}");
        let m = shared.lock().unwrap();
        assert_eq!(m.cpu.cr0 & cr0::TS, 0);
        assert!(
            m.bus.device::<LocalApic>(m.lapic).unwrap().enabled(),
            "LAPIC must be enabled via x2APIC MSR"
        );
        assert_eq!(emu.metrics.unhandled_userops.len(), 0);
    }

    #[test]
    fn x64_kernel_xsetbv_xgetbv_xsave_and_xrstor() {
        // Set XCR0 = 0x3 (x87 + SSE) via XSETBV, read back via XGETBV, then XSAVE/XRSTOR at 0x300000.
        #[rustfmt::skip]
        let code: &[u8] = &[
            0x31, 0xC9,                                     // xor ecx, ecx
            0xB8, 0x03, 0x00, 0x00, 0x00,                   // mov eax, 3
            0x31, 0xD2,                                     // xor edx, edx
            0x0F, 0x01, 0xD1,                               // xsetbv
            0x0F, 0x01, 0xD0,                               // xgetbv
            0x41, 0x89, 0xC0,                               // mov r8d, eax
            0xBB, 0x00, 0x00, 0x30, 0x00,                   // mov ebx, 0x300000
            0x48, 0x0F, 0xAE, 0x23,                         // xsave64 [rbx]
            0x48, 0x0F, 0xAE, 0x2B,                         // xrstor64 [rbx]
        ];
        let (mut emu, _shared) = run_x64_kernel_snippet(code);
        assert_eq!(emu.read_register_u64("R8").unwrap(), 0x3);
        let ram = emu.state.ram_space();
        let hdr = emu.state.read_space(ram, 0x30_0000 + 512, 8).unwrap();
        let xstate_bv = u64::from_le_bytes(hdr.try_into().unwrap());
        assert_eq!(xstate_bv, 0x3);
        assert_eq!(emu.metrics.unhandled_userops.len(), 0);

        // XRSTOR64 from a zeroed buffer (`xstate_bv == 0`) must NOT clear XCR0.SSE/AVX.
        #[rustfmt::skip]
        let xrstor_zero_code: &[u8] = &[
            0x31, 0xC9,                                     // xor ecx, ecx
            0xB8, 0x07, 0x00, 0x00, 0x00,                   // mov eax, 7 (x87|SSE|AVX)
            0x31, 0xD2,                                     // xor edx, edx
            0x0F, 0x01, 0xD1,                               // xsetbv
            0xBB, 0x00, 0x10, 0x30, 0x00,                   // mov ebx, 0x301000 (zeroed XSAVE area)
            0x48, 0x0F, 0xAE, 0x2B,                         // xrstor64 [rbx]
            0x0F, 0x01, 0xD0,                               // xgetbv
        ];
        let (mut emu2, shared2) = run_x64_kernel_snippet(xrstor_zero_code);
        assert_eq!(shared2.lock().unwrap().cpu.xcr0, 0x7);
        assert_eq!(emu2.read_register_u64("RAX").unwrap(), 0x7);
        assert_eq!(emu2.metrics.unhandled_userops.len(), 0);
    }

    #[test]
    fn x64_lgdt_lidt_ltr_over_system_ram_does_not_deadlock() {
        // Real x86-64:
        //   mov eax, 0x300000
        //   lgdt [rax]
        //   mov ebx, 0x300010
        //   lidt [rbx]
        //   mov cx, 0x28
        //   ltr cx
        //   hlt
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB8, 0x00, 0x00, 0x30, 0x00, // mov eax, 0x300000
            0x0F, 0x01, 0x10,             // lgdt [rax]
            0xBB, 0x10, 0x00, 0x30, 0x00, // mov ebx, 0x300010
            0x0F, 0x01, 0x1B,             // lidt [rbx]
            0x66, 0xB9, 0x28, 0x00,       // mov cx, 0x28
            0x0F, 0x00, 0xD9,             // ltr cx
            0xF4,                         // hlt
        ];
        const GDTR_PTR: u64 = 0x30_0000;
        const IDTR_PTR: u64 = 0x30_0010;
        const GDT_BASE: u64 = 0x31_0000;
        const IDT_BASE: u64 = 0x32_0000;
        const TSS_BASE: u64 = 0x33_0000;

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        machine.bus.load_phys_bytes(CODE_BASE, code).unwrap();
        // 10-byte GDTR descriptor { limit=0x3F, base=GDT_BASE }.
        let mut gdtr = [0u8; 10];
        gdtr[0..2].copy_from_slice(&0x003Fu16.to_le_bytes());
        gdtr[2..10].copy_from_slice(&GDT_BASE.to_le_bytes());
        machine.bus.load_phys_bytes(GDTR_PTR, &gdtr).unwrap();
        // 10-byte IDTR descriptor { limit=0x0FFF, base=IDT_BASE }.
        let mut idtr = [0u8; 10];
        idtr[0..2].copy_from_slice(&0x0FFFu16.to_le_bytes());
        idtr[2..10].copy_from_slice(&IDT_BASE.to_le_bytes());
        machine.bus.load_phys_bytes(IDTR_PTR, &idtr).unwrap();
        // 16-byte 64-bit TSS descriptor at GDT[5] (selector 0x28).
        let tss_limit = 0x67u64;
        let tss_lo = (tss_limit & 0xFFFF)
            | ((TSS_BASE & 0xFFFF) << 16)
            | (((TSS_BASE >> 16) & 0xFF) << 32)
            | (0x89u64 << 40)
            | (((TSS_BASE >> 24) & 0xFF) << 56);
        let tss_hi = TSS_BASE >> 32;
        machine.bus.write_phys_u64(GDT_BASE + 0x28, tss_lo);
        machine.bus.write_phys_u64(GDT_BASE + 0x30, tss_hi);

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("dt.bin".into(), DataBuffer::Heap(code.to_vec()))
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
        let end = CODE_BASE + code.len() as u64 - 1;
        emu.set_breakpoint(end);
        let _ = emu.run_until_pc(end).unwrap();

        let m = shared.lock().unwrap();
        assert_eq!(m.cpu.gdtr.limit, 0x003F, "gdtr={:?}", m.cpu.gdtr);
        assert_eq!(m.cpu.gdtr.base, GDT_BASE, "gdtr={:?}", m.cpu.gdtr);
        assert_eq!(m.cpu.idtr.limit, 0x0FFF, "idtr={:?}", m.cpu.idtr);
        assert_eq!(m.cpu.idtr.base, IDT_BASE, "idtr={:?}", m.cpu.idtr);
        assert_eq!(m.cpu.tr.selector, 0x28);
        assert_eq!(m.cpu.tr.base, TSS_BASE);
    }

    #[test]
    fn x64_sgdt_sidt_write_full_ten_byte_descriptor() {
        // Real x86-64:
        //   mov eax, 0x300000
        //   sgdt [rax]
        //   sgdt [rax+0x10]
        //   sidt [rax+0x20]
        //   hlt
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB8, 0x00, 0x00, 0x30, 0x00, // mov eax, 0x300000
            0x0F, 0x01, 0x00,             // sgdt [rax]
            0x0F, 0x01, 0x40, 0x10,       // sgdt [rax+0x10]
            0x0F, 0x01, 0x48, 0x20,       // sidt [rax+0x20]
            0xF4,                         // hlt
        ];
        const OUT: u64 = 0x30_0000;
        const GDT_BASE: u64 = 0xFFFF_8000_0031_0000;
        const IDT_BASE: u64 = 0xFFFF_8000_0032_0000;

        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        machine.cpu.gdtr.limit = 0x0057;
        machine.cpu.gdtr.base = GDT_BASE;
        machine.cpu.idtr.limit = 0x0FFF;
        machine.cpu.idtr.base = IDT_BASE;
        machine.bus.load_phys_bytes(CODE_BASE, code).unwrap();
        // Sentinel bytes right after each 10-byte descriptor must stay untouched.
        machine.bus.load_phys_bytes(OUT, &[0xAA; 0x30]).unwrap();

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("sgdt.bin".into(), DataBuffer::Heap(code.to_vec()))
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
        let end = CODE_BASE + code.len() as u64 - 1;
        emu.set_breakpoint(end);
        let _ = emu.run_until_pc(end).unwrap();

        let m = shared.lock().unwrap();
        let check = |off: u64, exp_limit: u16, exp_base: u64, label: &str| {
            let mut buf = [0u8; 11];
            m.bus.read_phys_bytes(OUT + off, &mut buf).unwrap();
            assert_eq!(
                u16::from_le_bytes([buf[0], buf[1]]),
                exp_limit,
                "{label} limit"
            );
            assert_eq!(
                u64::from_le_bytes(buf[2..10].try_into().unwrap()),
                exp_base,
                "{label} base"
            );
            assert_eq!(buf[10], 0xAA, "{label} sentinel");
        };
        check(0x00, 0x0057, GDT_BASE, "sgdt [rax]");
        check(0x10, 0x0057, GDT_BASE, "sgdt [rax+0x10]");
        check(0x20, 0x0FFF, IDT_BASE, "sidt [rax+0x20]");

        // 16-bit and 32-bit pseudo-descriptors are 6 bytes; 16-bit masks base to 24 bits.
        let dt32 = crate::system::x86::DescriptorTableReg {
            limit: 0x001F,
            base: 0x1234_5678,
        };
        let (b16, n16) = encode_descriptor_table(dt32, false, 2);
        assert_eq!(n16, 6);
        assert_eq!(&b16[..6], &[0x1F, 0x00, 0x78, 0x56, 0x34, 0x00]);
        let (b32, n32) = encode_descriptor_table(dt32, false, 4);
        assert_eq!(n32, 6);
        assert_eq!(&b32[..6], &[0x1F, 0x00, 0x78, 0x56, 0x34, 0x12]);
    }

    #[test]
    fn x64_sysenter_and_sysexit_transition_rings_and_stack() {
        // Program IA32_SYSENTER_CS=0x08, ESP=0x60_2000, EIP=0x10_0100;
        // execute STI -> SYSENTER -> handler records RSP & IF=0 -> SYSEXIT back.
        let mut code = vec![0x90u8; 0x124];
        let entry: &[u8] = &[
            0xB9, 0x74, 0x01, 0x00, 0x00, // mov ecx, IA32_SYSENTER_CS (0x174)
            0xB8, 0x08, 0x00, 0x00, 0x00, // mov eax, 0x08
            0x31, 0xD2, // xor edx, edx
            0x0F, 0x30, // wrmsr
            0xB9, 0x75, 0x01, 0x00, 0x00, // mov ecx, IA32_SYSENTER_ESP (0x175)
            0xB8, 0x00, 0x20, 0x60, 0x00, // mov eax, 0x602000
            0x31, 0xD2, // xor edx, edx
            0x0F, 0x30, // wrmsr
            0xB9, 0x76, 0x01, 0x00, 0x00, // mov ecx, IA32_SYSENTER_EIP (0x176)
            0xB8, 0x00, 0x01, 0x10, 0x00, // mov eax, 0x100100
            0x31, 0xD2, // xor edx, edx
            0x0F, 0x30, // wrmsr
            0xFB, // sti
            0x0F, 0x34, // sysenter
        ];
        code[..entry.len()].copy_from_slice(entry);
        let handler: &[u8] = &[
            0x49, 0x89, 0xE0, // mov r8, rsp
            0xB9, 0x00, 0x30, 0x60, 0x00, // mov ecx, 0x603000 (user rsp)
            0xBA, 0x20, 0x01, 0x10, 0x00, // mov edx, 0x100120 (user rip)
            0x48, 0x0F, 0x35, // sysexitq
        ];
        code[0x100..0x100 + handler.len()].copy_from_slice(handler);
        // Landing at 0x100120: mov r9, rsp; nop (stops at 0x100124).
        code[0x120..0x124].copy_from_slice(&[0x49, 0x89, 0xE1, 0x90]);

        let mut machine = PcMachine::new(0x0080_0000).unwrap();
        machine.cpu.cr0 &= !crate::system::x86::cr0::PG;
        machine.bus.load_phys_bytes(CODE_BASE, &code).unwrap();
        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary =
            LoadedBinaryBuilder::new("sysenter.bin".into(), DataBuffer::Heap(code.clone()))
                .format("raw")
                .is_64bit(true)
                .image_base(CODE_BASE)
                .entry_point(CODE_BASE)
                .add_section(SectionInfo {
                    name: ".text".into(),
                    virtual_address: CODE_BASE,
                    virtual_size: 0x1000,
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
        let end = CODE_BASE + 0x123;
        emu.set_breakpoint(end);
        let _ = emu.run_until_pc(end).unwrap();

        assert_eq!(emu.read_register_u64("R8").unwrap(), 0x60_2000);
        assert_eq!(emu.read_register_u64("R9").unwrap(), 0x60_3000);
        assert_eq!(emu.read_register_u64("IF").unwrap_or(1), 0);
        let m = shared.lock().unwrap();
        assert_eq!(m.cpu.cs.selector, (0x08 + 32) | 3);
        assert_eq!(m.cpu.ss.selector, (0x08 + 40) | 3);
    }

    #[test]
    fn x64_syscall_sysret_wrap_selector_near_u16_max_without_panic() {
        let (mut emu, shared) = run_x64_kernel_snippet(&[0x90]);
        {
            let mut m = shared.lock().unwrap();
            m.cpu.msrs.lstar = 0x40_0000;
            m.cpu.msrs.star = 0xFFF8_FFF8_0000_0000;
            m.cpu.msrs.sysenter_cs = 0xFFF8;
            m.cpu.msrs.sysenter_eip = 0x40_0100;
            m.cpu.msrs.sysenter_esp = 0x50_0000;
        }
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        assert!(matches!(
            env.dispatch_hle(&mut emu, "syscall").unwrap(),
            HleResult::JumpTo(0x40_0000)
        ));
        assert_eq!(shared.lock().unwrap().cpu.ss.selector, 0);
        let _ = env
            .dispatch_userop_sized(&mut emu, "sysret", &[], &[], 0)
            .unwrap();
        assert_eq!(shared.lock().unwrap().cpu.cs.selector, 0x000B);
        assert_eq!(shared.lock().unwrap().cpu.ss.selector, 0x0003);
        let _ = env
            .dispatch_userop_sized(&mut emu, "sysenter", &[], &[], 0)
            .unwrap();
        assert_eq!(shared.lock().unwrap().cpu.ss.selector, 0);
        let _ = env
            .dispatch_userop_sized(&mut emu, "sysexit", &[], &[], 0)
            .unwrap();
        assert_eq!(shared.lock().unwrap().cpu.cs.selector, 0x001B);
        assert_eq!(shared.lock().unwrap().cpu.ss.selector, 0x0023);
    }

    #[test]
    fn x64_ud2_delivers_invalid_opcode_and_fsgsbase_roundtrips() {
        const IDT_BASE: u64 = 0x31_0000;
        const UD_HANDLER: u64 = 0x10_0100;
        let mut machine = PcMachine::new(16 * 1024 * 1024).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        machine.cpu.idtr.base = IDT_BASE;
        machine.cpu.idtr.limit = 0x0FFF;

        // IDT vector 6 (#UD) -> UD_HANDLER (interrupt gate, CS=0x10).
        let lo = (UD_HANDLER & 0xFFFF)
            | (0x10u64 << 16)
            | (0x8Eu64 << 40)
            | ((UD_HANDLER & 0xFFFF_0000) << 32);
        machine.bus.write_phys_u64(IDT_BASE + 6 * 16, lo);
        machine
            .bus
            .write_phys_u64(IDT_BASE + 6 * 16 + 8, UD_HANDLER >> 32);

        let mut code = vec![0x90u8; 0x120];
        #[rustfmt::skip]
        let entry: &[u8] = &[
            0xBC, 0x00, 0x80, 0x30, 0x00, // mov esp, 0x308000
            0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // mov rax, 0x1122334455667788
            0xF3, 0x48, 0x0F, 0xAE, 0xD0, // wrfsbase rax
            0xF3, 0x48, 0x0F, 0xAE, 0xC3, // rdfsbase rbx
            0x48, 0xB9, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // mov rcx, 0x8877665544332211
            0xF3, 0x48, 0x0F, 0xAE, 0xD9, // wrgsbase rcx
            0xF3, 0x48, 0x0F, 0xAE, 0xCA, // rdgsbase rdx
            0x0F, 0x01, 0xE8,             // serialize
            0x0F, 0x0B,                   // ud2 (faulting RIP = CODE_BASE + entry.len() - 2)
        ];
        code[..entry.len()].copy_from_slice(entry);
        let ud_rip = CODE_BASE + entry.len() as u64 - 2;
        // #UD handler saves faulting RIP from [rsp] into r8 and halts.
        code[0x100..0x105].copy_from_slice(&[0x4C, 0x8B, 0x04, 0x24, 0xF4]); // mov r8, [rsp]; hlt
        machine.bus.load_phys_bytes(CODE_BASE, &code).unwrap();

        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = LoadedBinaryBuilder::new("ud2.bin".into(), DataBuffer::Heap(code.clone()))
            .format("raw")
            .is_64bit(true)
            .image_base(CODE_BASE)
            .entry_point(CODE_BASE)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: CODE_BASE,
                virtual_size: 0x1000,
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
        let end = UD_HANDLER + 4;
        emu.set_breakpoint(end);
        let _ = emu.run_until_pc(end).unwrap();

        assert_eq!(emu.read_register_u64("RBX").unwrap(), 0x1122_3344_5566_7788);
        assert_eq!(emu.read_register_u64("RDX").unwrap(), 0x8877_6655_4433_2211);
        assert_eq!(emu.read_register_u64("R8").unwrap(), ud_rip);
        assert_eq!(emu.metrics.unhandled_userops.len(), 0);
        let m = shared.lock().unwrap();
        assert_eq!(m.cpu.fs.base, 0x1122_3344_5566_7788);
        assert_eq!(m.cpu.gs.base, 0x8877_6655_4433_2211);
    }

    #[test]
    fn x64_rdtscp_writes_zero_extended_rax_rdx_and_rcx() {
        // Program IA32_TSC_AUX = 0x1234, poison upper 32 bits of RAX/RDX/RCX,
        // and execute two RDTSCP instructions (0F 01 F9).
        #[rustfmt::skip]
        let code: &[u8] = &[
            0xB9, 0x03, 0x01, 0x00, 0xC0, // mov ecx, IA32_TSC_AUX (0xC000_0103)
            0xB8, 0x34, 0x12, 0x00, 0x00, // mov eax, 0x1234
            0x31, 0xD2,                   // xor edx, edx
            0x0F, 0x30,                   // wrmsr
            0x48, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // mov rax, -1
            0x48, 0xBA, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // mov rdx, -1
            0x48, 0xB9, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // mov rcx, -1
            0x0F, 0x01, 0xF9,             // rdtscp
            0x49, 0x89, 0xC0,             // mov r8, rax
            0x0F, 0x01, 0xF9,             // rdtscp
        ];
        let (mut emu, _shared) = run_x64_kernel_snippet(code);
        let t1 = emu.read_register_u64("R8").unwrap();
        let t2 = emu.read_register_u64("RAX").unwrap();
        let hi = emu.read_register_u64("RDX").unwrap();
        let aux = emu.read_register_u64("RCX").unwrap();
        assert_ne!(t1, u64::MAX, "RDTSCP must write EAX/RAX");
        assert!(t2 > t1, "RDTSCP must advance: t1={t1}, t2={t2}");
        assert_eq!(t1 >> 32, 0, "RDTSCP must zero RAX[63:32]");
        assert_eq!(t2 >> 32, 0, "RDTSCP must zero RAX[63:32]");
        assert_eq!(hi, 0, "RDTSCP must zero EDX/RDX");
        assert_eq!(aux, 0x1234, "RDTSCP must write zero-extended IA32_TSC_AUX");
    }

    #[test]
    fn x64_rdtsc_and_rdmsr_tsc_track_machine_tsc_cycles_across_jit_bursts() {
        #[rustfmt::skip]
        let code: &[u8] = &[
            0x0F, 0x31,                   // rdtsc -> eax:edx
            0x48, 0xC1, 0xE2, 0x20,       // shl rdx, 32
            0x48, 0x09, 0xD0,             // or rax, rdx
            0x49, 0x89, 0xC0,             // mov r8, rax
            0xB9, 0x10, 0x00, 0x00, 0x00, // mov ecx, IA32_TIME_STAMP_COUNTER (0x10)
            0x0F, 0x32,                   // rdmsr
            0x48, 0xC1, 0xE2, 0x20,       // shl rdx, 32
            0x48, 0x09, 0xD0,             // or rax, rdx
            0x49, 0x89, 0xC1,             // mov r9, rax
        ];
        let mut machine = PcMachine::new(0x0040_0000).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        // Simulate a 4,000,000-cycle JIT burst ticked into platform devices without
        // single-step increments to `emu.inst_count`.
        machine.tick_and_route(4_000_000);
        let shared = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&shared));
        let binary = fission_loader::loader::LoadedBinaryBuilder::new(
            "tsc.bin".into(),
            fission_loader::loader::DataBuffer::Heap(code.to_vec()),
        )
        .format("raw")
        .is_64bit(true)
        .image_base(0x10_0000)
        .entry_point(0x10_0000)
        .add_section(fission_loader::loader::SectionInfo {
            name: ".text".into(),
            virtual_address: 0x10_0000,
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
        let sleigh =
            fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
                &load_spec,
            )
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let arch =
            crate::arch::ArchInfo::from_language_id("x86:LE:64:default", Some(&binary)).unwrap();
        let mut emu =
            Emulator::new(MachineState::new(), binary, sleigh, arch, Box::new(env)).unwrap();
        let ram = emu.state.ram_space();
        emu.state
            .page_map
            .map_region(0x10_0000, 0x1000, crate::pcode::page_map::prot::RWX, true);
        emu.state.write_space(ram, 0x10_0000, code).unwrap();
        while emu.pc < 0x10_0000 + code.len() as u64 {
            assert!(emu.step_single_instruction().unwrap());
        }
        let rdtsc_val = emu.read_register_u64("R8").unwrap();
        let rdmsr_val = emu.read_register_u64("R9").unwrap();
        assert!(rdtsc_val >= 4_000_000, "rdtsc={rdtsc_val}");
        assert!(rdmsr_val >= 4_000_000, "rdmsr={rdmsr_val}");
    }

    #[test]
    fn prot32_ltr_loads_eight_byte_tss_without_reading_next_descriptor() {
        let mut m = PcMachine::new(0x0040_0000).unwrap();
        m.cpu.cr0 = cr0::PE | cr0::ET;
        m.cpu.msrs.efer = 0;
        m.cpu.cs = crate::system::x86::SegmentCache {
            selector: 0x08,
            base: 0,
            limit: 0xFFFF_FFFF,
            access: 0xC09A,
        };
        let gdt = 0x5000u64;
        let tss_base = 0x0012_3456u64;
        // 8-byte 32-bit available TSS descriptor (type 0x89, limit 0x67).
        let tss_lo = 0x0067u64
            | ((tss_base & 0x00FF_FFFF) << 16)
            | (0x89u64 << 40)
            | (((tss_base >> 24) & 0xFF) << 56);
        m.bus.write_phys_u64(gdt + 0x10, tss_lo);
        // Poison following GDT slot with non-zero bytes (must be ignored in 32-bit mode).
        m.bus.write_phys_u64(gdt + 0x18, 0x0000_0000_DEAD_BEEF);

        // Case 1: TSS is the last entry in GDT (limit = 0x17).
        m.cpu.gdtr = crate::system::x86::DescriptorTableReg {
            base: gdt,
            limit: 0x17,
        };
        load_task_register(&mut m, 0x10);
        assert_eq!(m.cpu.tr.selector, 0x10);
        assert_eq!(m.cpu.tr.base, tss_base);
        assert_eq!(m.cpu.tr.limit, 0x67);

        // Case 2: TSS has a following entry in GDT (limit = 0x1F) — base must stay 32-bit.
        m.cpu.gdtr.limit = 0x1F;
        m.cpu.tr.base = 0;
        load_task_register(&mut m, 0x10);
        assert_eq!(m.cpu.tr.base, tss_base);

        // Case 3: In 64-bit Long Mode, 16-byte TSS descriptor incorporates upper 32 bits.
        m.cpu = crate::system::x86::X86SystemState::long_mode_flat(0);
        m.cpu.cr0 &= !cr0::PG;
        m.cpu.gdtr = crate::system::x86::DescriptorTableReg {
            base: gdt,
            limit: 0x1F,
        };
        load_task_register(&mut m, 0x10);
        assert_eq!(m.cpu.tr.base, 0xDEAD_BEEF_0012_3456);
    }
}
