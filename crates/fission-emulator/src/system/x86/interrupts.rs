//! x86 / x86-64 interrupt, exception, double-fault, triple-fault, and IRET delivery.

use crate::system::bus::SystemBus;
use crate::system::x86::mmu::{AccessType, X86Mmu};
use crate::system::x86::regs::{SegmentCache, X86Mode, X86SystemState, rflags};

/// Standard x86 architectural exception vectors.
pub mod vector {
    pub const DIVIDE_ERROR: u8 = 0;
    pub const DEBUG: u8 = 1;
    pub const NMI: u8 = 2;
    pub const BREAKPOINT: u8 = 3;
    pub const OVERFLOW: u8 = 4;
    pub const BOUND_RANGE: u8 = 5;
    pub const INVALID_OPCODE: u8 = 6;
    pub const DEVICE_NOT_AVAILABLE: u8 = 7;
    pub const DOUBLE_FAULT: u8 = 8;
    pub const INVALID_TSS: u8 = 10;
    pub const SEGMENT_NOT_PRESENT: u8 = 11;
    pub const STACK_SEGMENT: u8 = 12;
    pub const GENERAL_PROTECTION: u8 = 13;
    pub const PAGE_FAULT: u8 = 14;
    pub const X87_FP: u8 = 16;
    pub const ALIGNMENT_CHECK: u8 = 17;
    pub const MACHINE_CHECK: u8 = 18;
    pub const SIMD_FP: u8 = 19;
}

/// Whether an exception vector pushes an error code onto the handler stack.
pub const fn exception_has_error_code(vec: u8) -> bool {
    matches!(vec, 8 | 10 | 11 | 12 | 13 | 14 | 17 | 21 | 29 | 30)
}

/// Register snapshot needed by interrupt delivery and `IRET`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterruptRegs {
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterruptOutcome {
    pub new_rip: u64,
    pub new_rsp: u64,
    pub new_rflags: u64,
    pub triple_fault: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IretOutcome {
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub cs: u16,
    pub ss: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InterruptError {
    #[error("IDT limit exceeded for vector {vec}")]
    IdtLimit { vec: u8 },
    #[error("IDT gate not present for vector {vec}")]
    GateNotPresent { vec: u8 },
    #[error("fault accessing interrupt table/stack at 0x{addr:X}")]
    MemoryFault { addr: u64 },
    #[error("triple fault")]
    TripleFault,
}

fn read_virt_u32(
    cpu: &X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    va: u64,
    rf: u64,
) -> Result<u32, InterruptError> {
    let mut bytes = [0u8; 4];
    for (i, b) in bytes.iter_mut().enumerate() {
        let addr = va.wrapping_add(i as u64);
        let t = mmu
            .translate(cpu, bus, addr, AccessType::Read, rf)
            .map_err(|_| InterruptError::MemoryFault { addr })?;
        *b = bus.read_phys_u8(t.phys_addr);
    }
    Ok(u32::from_le_bytes(bytes))
}

fn read_virt_u64(
    cpu: &X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    va: u64,
    rf: u64,
) -> Result<u64, InterruptError> {
    let mut bytes = [0u8; 8];
    for (i, b) in bytes.iter_mut().enumerate() {
        let t = mmu
            .translate(cpu, bus, va.wrapping_add(i as u64), AccessType::Read, rf)
            .map_err(|_| InterruptError::MemoryFault {
                addr: va.wrapping_add(i as u64),
            })?;
        *b = bus.read_phys_u8(t.phys_addr);
    }
    Ok(u64::from_le_bytes(bytes))
}

fn write_virt_u64(
    cpu: &X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    va: u64,
    val: u64,
    rf: u64,
) -> Result<(), InterruptError> {
    let bytes = val.to_le_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let t = mmu
            .translate(cpu, bus, va.wrapping_add(i as u64), AccessType::Write, rf)
            .map_err(|_| InterruptError::MemoryFault {
                addr: va.wrapping_add(i as u64),
            })?;
        bus.write_phys_u8(t.phys_addr, b);
    }
    Ok(())
}

/// Deliver an interrupt or exception vector via IVT (Real) or IDT (64-bit Long mode).
pub fn deliver_interrupt(
    cpu: &mut X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    regs: InterruptRegs,
    vec: u8,
    error_code: Option<u64>,
    is_exception: bool,
) -> Result<InterruptOutcome, InterruptError> {
    if is_exception {
        if cpu.exception_depth >= 2 {
            cpu.triple_faulted = true;
            return Err(InterruptError::TripleFault);
        }
        cpu.exception_depth += 1;
    }
    cpu.halted = false;

    let res = match cpu.mode() {
        X86Mode::Real => deliver_real(cpu, bus, regs, vec),
        X86Mode::Long64 => deliver_long64(cpu, mmu, bus, regs, vec, error_code, is_exception),
        X86Mode::Protected16 | X86Mode::Protected32 | X86Mode::Compatibility => {
            deliver_prot32(cpu, mmu, bus, regs, vec, error_code, is_exception)
        }
    };

    if is_exception {
        match res {
            Ok(outcome) => {
                cpu.exception_depth = 0;
                Ok(outcome)
            }
            Err(_) => {
                if vec == vector::DOUBLE_FAULT {
                    cpu.triple_faulted = true;
                    Err(InterruptError::TripleFault)
                } else {
                    deliver_interrupt(cpu, mmu, bus, regs, vector::DOUBLE_FAULT, Some(0), true)
                }
            }
        }
    } else {
        res
    }
}

fn deliver_real(
    cpu: &mut X86SystemState,
    bus: &mut SystemBus,
    regs: InterruptRegs,
    vec: u8,
) -> Result<InterruptOutcome, InterruptError> {
    let ivt_off = u64::from(vec) * 4;
    if ivt_off + 3 > u64::from(cpu.idtr.limit) {
        return Err(InterruptError::IdtLimit { vec });
    }
    let ip = u64::from(bus.read_phys_u16(cpu.idtr.base + ivt_off));
    let cs = bus.read_phys_u16(cpu.idtr.base + ivt_off + 2);
    let mut sp = (regs.rsp as u16).wrapping_sub(2);
    let ss_base = cpu.ss.base;
    bus.write_phys_u16(ss_base + u64::from(sp), regs.rflags as u16);
    sp = sp.wrapping_sub(2);
    bus.write_phys_u16(ss_base + u64::from(sp), cpu.cs.selector);
    sp = sp.wrapping_sub(2);
    bus.write_phys_u16(ss_base + u64::from(sp), regs.rip as u16);
    cpu.cs = SegmentCache::real_mode_cs(cs);
    Ok(InterruptOutcome {
        new_rip: ip,
        new_rsp: u64::from(sp),
        new_rflags: regs.rflags & !(rflags::IF | rflags::TF),
        triple_fault: false,
    })
}

fn read_sys_u32(
    cpu: &mut X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    va: u64,
    rf: u64,
) -> Result<u32, InterruptError> {
    let saved = cpu.cs.access;
    cpu.cs.access &= !0x60;
    let res = read_virt_u32(cpu, mmu, bus, va, rf);
    cpu.cs.access = saved;
    res
}

fn read_sys_u64(
    cpu: &mut X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    va: u64,
    rf: u64,
) -> Result<u64, InterruptError> {
    let saved = cpu.cs.access;
    cpu.cs.access &= !0x60;
    let res = read_virt_u64(cpu, mmu, bus, va, rf);
    cpu.cs.access = saved;
    res
}

fn push_prot32_word(
    sp: &mut u64,
    val: u32,
    cpu: &X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    rf: u64,
) -> Result<(), InterruptError> {
    *sp = sp.wrapping_sub(4) & 0xFFFF_FFFF;
    for (i, &b) in val.to_le_bytes().iter().enumerate() {
        let addr = sp.wrapping_add(i as u64);
        let t = mmu
            .translate(cpu, bus, addr, AccessType::Write, rf)
            .map_err(|_| InterruptError::MemoryFault { addr })?;
        bus.write_phys_u8(t.phys_addr, b);
    }
    Ok(())
}

fn set_selector_dpl(seg: &mut SegmentCache, selector: u16, dpl: u8) {
    seg.selector = selector;
    seg.access = (seg.access & !0x60) | (u16::from(dpl & 3) << 5);
}

fn deliver_prot32(
    cpu: &mut X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    regs: InterruptRegs,
    vec: u8,
    error_code: Option<u64>,
    is_exception: bool,
) -> Result<InterruptOutcome, InterruptError> {
    let desc_off = u64::from(vec) * 8;
    if desc_off + 7 > u64::from(cpu.idtr.limit) {
        return Err(InterruptError::IdtLimit { vec });
    }
    let gate = read_sys_u64(
        cpu,
        mmu,
        bus,
        cpu.idtr.base.wrapping_add(desc_off),
        regs.rflags,
    )?;
    let type_attr = ((gate >> 40) & 0xFF) as u8;
    if (type_attr & 0x80) == 0 {
        return Err(InterruptError::GateNotPresent { vec });
    }
    let target_cs = ((gate >> 16) & 0xFFFF) as u16;
    let target_dpl = (target_cs & 3) as u8;
    let target_eip = (gate & 0xFFFF) | ((gate >> 32) & 0xFFFF_0000);
    let is_interrupt_gate = (type_attr & 0x0F) == 0x0E;
    let old_cpl = cpu.cpl();
    let old_cs = cpu.cs.selector;
    let old_ss = cpu.ss.selector;
    let old_esp = regs.rsp as u32;
    let rf = regs.rflags;

    let stack_switch = if old_cpl > target_dpl && cpu.tr.base != 0 {
        let esp0 = read_sys_u32(cpu, mmu, bus, cpu.tr.base.wrapping_add(4), rf)?;
        let ss0 = read_sys_u32(cpu, mmu, bus, cpu.tr.base.wrapping_add(8), rf)? as u16;
        Some((esp0, ss0))
    } else {
        None
    };

    let mut sp = stack_switch.map_or(u64::from(old_esp), |(esp0, _)| u64::from(esp0));
    set_selector_dpl(&mut cpu.cs, target_cs, target_dpl);
    if let Some((_, ss0)) = stack_switch {
        set_selector_dpl(&mut cpu.ss, ss0, target_dpl);
        push_prot32_word(&mut sp, u32::from(old_ss), cpu, mmu, bus, rf)?;
        push_prot32_word(&mut sp, old_esp, cpu, mmu, bus, rf)?;
    }
    push_prot32_word(&mut sp, rf as u32, cpu, mmu, bus, rf)?;
    push_prot32_word(&mut sp, u32::from(old_cs), cpu, mmu, bus, rf)?;
    push_prot32_word(&mut sp, regs.rip as u32, cpu, mmu, bus, rf)?;
    if is_exception && exception_has_error_code(vec) {
        push_prot32_word(&mut sp, error_code.unwrap_or(0) as u32, cpu, mmu, bus, rf)?;
    }
    let mut new_rflags = rf & !(rflags::TF | rflags::NT | rflags::RF);
    if is_interrupt_gate {
        new_rflags &= !rflags::IF;
    }
    Ok(InterruptOutcome {
        new_rip: target_eip,
        new_rsp: sp,
        new_rflags,
        triple_fault: false,
    })
}

fn deliver_long64(
    cpu: &mut X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    regs: InterruptRegs,
    vec: u8,
    error_code: Option<u64>,
    is_exception: bool,
) -> Result<InterruptOutcome, InterruptError> {
    let desc_off = u64::from(vec) * 16;
    if desc_off + 15 > u64::from(cpu.idtr.limit) {
        return Err(InterruptError::IdtLimit { vec });
    }
    let gate_addr = cpu.idtr.base.wrapping_add(desc_off);
    let lo = read_sys_u64(cpu, mmu, bus, gate_addr, regs.rflags)?;
    let hi = read_sys_u64(cpu, mmu, bus, gate_addr.wrapping_add(8), regs.rflags)?;
    let type_attr = ((lo >> 40) & 0xFF) as u8;
    if (type_attr & 0x80) == 0 {
        return Err(InterruptError::GateNotPresent { vec });
    }
    let ist = ((lo >> 32) & 0x07) as u8;
    let target_cs = ((lo >> 16) & 0xFFFF) as u16;
    let target_rip = (lo & 0xFFFF) | ((lo >> 32) & 0xFFFF_0000) | (hi << 32);
    let is_interrupt_gate = (type_attr & 0x0F) == 0x0E;
    let old_ss = cpu.ss.selector;
    let old_cs = cpu.cs.selector;
    let old_cpl = cpu.cpl();

    let mut sp = if ist >= 1 && cpu.tr.base != 0 {
        // 64-bit TSS IST1..IST7 live at offset 0x24 + (ist - 1) * 8.
        let ist_addr = cpu.tr.base.wrapping_add(0x24 + u64::from(ist - 1) * 8);
        read_sys_u64(cpu, mmu, bus, ist_addr, regs.rflags)?
    } else if old_cpl != 0 && cpu.tr.base != 0 {
        // Privilege switch to ring 0: RSP0 lives at TSS offset 0x04.
        read_sys_u64(cpu, mmu, bus, cpu.tr.base.wrapping_add(0x04), regs.rflags)?
    } else {
        regs.rsp
    };

    // Align target stack to 16 bytes before pushing the 5-qword (or 6-qword) frame.
    sp &= !0x0F;
    // Update CPL/CS before stack writes so supervisor permissions apply.
    cpu.cs = SegmentCache::flat_64_code(target_cs, 0);
    if old_cpl != 0 || ist >= 1 {
        cpu.ss = SegmentCache::flat_64_data(0, 0);
    }

    sp = sp.wrapping_sub(8);
    write_virt_u64(cpu, mmu, bus, sp, u64::from(old_ss), regs.rflags)?;
    sp = sp.wrapping_sub(8);
    write_virt_u64(cpu, mmu, bus, sp, regs.rsp, regs.rflags)?;
    sp = sp.wrapping_sub(8);
    write_virt_u64(cpu, mmu, bus, sp, regs.rflags, regs.rflags)?;
    sp = sp.wrapping_sub(8);
    write_virt_u64(cpu, mmu, bus, sp, u64::from(old_cs), regs.rflags)?;
    sp = sp.wrapping_sub(8);
    write_virt_u64(cpu, mmu, bus, sp, regs.rip, regs.rflags)?;
    if is_exception && exception_has_error_code(vec) {
        sp = sp.wrapping_sub(8);
        write_virt_u64(cpu, mmu, bus, sp, error_code.unwrap_or(0), regs.rflags)?;
    }

    let mut new_rflags = regs.rflags & !(rflags::TF | rflags::NT | rflags::RF);
    if is_interrupt_gate {
        new_rflags &= !rflags::IF;
    }
    Ok(InterruptOutcome {
        new_rip: target_rip,
        new_rsp: sp,
        new_rflags,
        triple_fault: false,
    })
}

/// Unwind a 64-bit `IRETQ` frame (`RIP, CS, RFLAGS, RSP, SS`).
pub fn iret_64(
    cpu: &mut X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    rsp: u64,
    current_rflags: u64,
) -> Result<IretOutcome, InterruptError> {
    let rip = read_virt_u64(cpu, mmu, bus, rsp, current_rflags)?;
    let cs = read_virt_u64(cpu, mmu, bus, rsp.wrapping_add(8), current_rflags)? as u16;
    let rf =
        read_virt_u64(cpu, mmu, bus, rsp.wrapping_add(16), current_rflags)? | rflags::RESERVED1;
    let new_rsp = read_virt_u64(cpu, mmu, bus, rsp.wrapping_add(24), current_rflags)?;
    let ss = read_virt_u64(cpu, mmu, bus, rsp.wrapping_add(32), current_rflags)? as u16;
    cpu.cs = SegmentCache::flat_64_code(cs, (cs & 3) as u8);
    cpu.ss = SegmentCache::flat_64_data(ss, (ss & 3) as u8);
    Ok(IretOutcome {
        rip,
        rsp: new_rsp,
        rflags: rf,
        cs,
        ss: Some(ss),
    })
}

/// Unwind a 32-bit Protected Mode `IRETD` frame (`EIP, CS, EFLAGS`, plus
/// `ESP, SS` when returning to a less-privileged ring).
pub fn iret_32(
    cpu: &mut X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    esp: u32,
    current_rflags: u64,
) -> Result<IretOutcome, InterruptError> {
    let old_cpl = cpu.cpl();
    let sp = u64::from(esp);
    let eip = u64::from(read_virt_u32(cpu, mmu, bus, sp, current_rflags)?);
    let cs = read_virt_u32(cpu, mmu, bus, sp.wrapping_add(4), current_rflags)? as u16;
    let ef = u64::from(read_virt_u32(
        cpu,
        mmu,
        bus,
        sp.wrapping_add(8),
        current_rflags,
    )?) | rflags::RESERVED1;
    let target_rpl = (cs & 3) as u8;
    let (new_rsp, new_ss) = if target_rpl > old_cpl {
        let ret_esp = u64::from(read_virt_u32(
            cpu,
            mmu,
            bus,
            sp.wrapping_add(12),
            current_rflags,
        )?);
        let ret_ss = read_virt_u32(cpu, mmu, bus, sp.wrapping_add(16), current_rflags)? as u16;
        cpu.ss.selector = ret_ss;
        cpu.ss.access = (cpu.ss.access & !0x60) | (u16::from(ret_ss & 3) << 5);
        (ret_esp, Some(ret_ss))
    } else {
        (u64::from(esp.wrapping_add(12)), None)
    };
    cpu.cs.selector = cs;
    cpu.cs.access = (cpu.cs.access & !0x60) | (u16::from(target_rpl) << 5);
    Ok(IretOutcome {
        rip: eip,
        rsp: new_rsp,
        rflags: ef,
        cs,
        ss: new_ss,
    })
}

/// Unwind a 16-bit Real Mode `IRET` frame (`IP, CS, FLAGS`).
pub fn iret_real(cpu: &mut X86SystemState, bus: &mut SystemBus, sp: u16) -> IretOutcome {
    let base = cpu.ss.base;
    let ip = u64::from(bus.read_phys_u16(base + u64::from(sp)));
    let cs = bus.read_phys_u16(base + u64::from(sp.wrapping_add(2)));
    let flags = u64::from(bus.read_phys_u16(base + u64::from(sp.wrapping_add(4))));
    cpu.cs = SegmentCache::real_mode_cs(cs);
    IretOutcome {
        rip: ip,
        rsp: u64::from(sp.wrapping_add(6)),
        rflags: flags | rflags::RESERVED1,
        cs,
        ss: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::x86::regs::cr0;

    fn write_idt64_gate(
        bus: &mut SystemBus,
        idt: u64,
        vec: u8,
        sel: u16,
        handler: u64,
        ist: u8,
        attr: u8,
    ) {
        let lo = (handler & 0xFFFF)
            | (u64::from(sel) << 16)
            | (u64::from(ist & 7) << 32)
            | (u64::from(attr) << 40)
            | ((handler & 0xFFFF_0000) << 32);
        let hi = handler >> 32;
        bus.write_phys_u64(idt + u64::from(vec) * 16, lo);
        bus.write_phys_u64(idt + u64::from(vec) * 16 + 8, hi);
    }

    #[test]
    fn long64_interrupt_ist_iretq_and_triple_fault() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut cpu = X86SystemState::long_mode_flat(0);
        cpu.cr0 &= !cr0::PG; // Identity map for frame verification.
        cpu.idtr.base = 0x2000;
        cpu.idtr.limit = 0x0FFF;
        cpu.tr.base = 0x3000;
        // IST1 = 0x9000.
        bus.write_phys_u64(0x3024, 0x9000);
        write_idt64_gate(
            &mut bus,
            0x2000,
            vector::PAGE_FAULT,
            0x10,
            0xFFFF_8000_0000_1234,
            1,
            0x8E,
        );

        let mut mmu = X86Mmu::new();
        let out = deliver_interrupt(
            &mut cpu,
            &mut mmu,
            &mut bus,
            InterruptRegs {
                rip: 0x4000,
                rsp: 0x7008,
                rflags: rflags::IF | rflags::RESERVED1,
            },
            vector::PAGE_FAULT,
            Some(0x02),
            true,
        )
        .unwrap();
        assert_eq!(out.new_rip, 0xFFFF_8000_0000_1234);
        assert_eq!(out.new_rflags & rflags::IF, 0);
        // Error code sits at top of IST stack; IRETQ frame begins at new_rsp + 8.
        assert_eq!(bus.read_phys_u64(out.new_rsp), 0x02);
        let ret = iret_64(
            &mut cpu,
            &mut mmu,
            &mut bus,
            out.new_rsp + 8,
            out.new_rflags,
        )
        .unwrap();
        assert_eq!(ret.rip, 0x4000);
        assert_eq!(ret.rsp, 0x7008);
        assert_ne!(ret.rflags & rflags::IF, 0);

        // Missing double-fault gate escalates to triple fault.
        let err = deliver_interrupt(
            &mut cpu,
            &mut mmu,
            &mut bus,
            InterruptRegs {
                rip: 0x4000,
                rsp: 0x7000,
                rflags: rflags::RESERVED1,
            },
            vector::GENERAL_PROTECTION,
            Some(0),
            true,
        )
        .unwrap_err();
        assert_eq!(err, InterruptError::TripleFault);
        assert!(cpu.triple_faulted);
    }

    #[test]
    fn real_mode_ivt_and_iret_roundtrip() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut cpu = X86SystemState::reset_real_mode();
        bus.write_phys_u16(0x21 * 4, 0x1234);
        bus.write_phys_u16(0x21 * 4 + 2, 0x0200);
        let mut mmu = X86Mmu::new();
        let out = deliver_interrupt(
            &mut cpu,
            &mut mmu,
            &mut bus,
            InterruptRegs {
                rip: 0x0500,
                rsp: 0x8000,
                rflags: rflags::IF | rflags::RESERVED1,
            },
            0x21,
            None,
            false,
        )
        .unwrap();
        assert_eq!(out.new_rip, 0x1234);
        assert_eq!(cpu.cs.selector, 0x0200);
        let ret = iret_real(&mut cpu, &mut bus, out.new_rsp as u16);
        assert_eq!(ret.rip, 0x0500);
        assert_eq!(ret.rsp, 0x8000);
    }

    #[test]
    fn prot32_interrupt_and_iret32_roundtrip_intra_and_inter_privilege() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut cpu = X86SystemState::reset_real_mode();
        cpu.cr0 |= cr0::PE;
        cpu.cs = SegmentCache {
            selector: 0x08,
            base: 0,
            limit: 0xFFFF_FFFF,
            access: 0xC09A,
        };
        cpu.ss = SegmentCache {
            selector: 0x10,
            base: 0,
            limit: 0xFFFF_FFFF,
            access: 0xC092,
        };
        cpu.idtr.base = 0x2000;
        cpu.idtr.limit = 0x07FF;

        // 32-bit interrupt gate for vector 0x30 -> CS 0x08, handler 0x0000_5000.
        let handler = 0x0000_5000u64;
        let gate = (handler & 0xFFFF)
            | (0x08u64 << 16)
            | (0x8Eu64 << 40)
            | ((handler & 0xFFFF_0000) << 32);
        bus.write_phys_u64(0x2000 + 0x30 * 8, gate);

        let mut mmu = X86Mmu::new();
        let out = deliver_interrupt(
            &mut cpu,
            &mut mmu,
            &mut bus,
            InterruptRegs {
                rip: 0x1234,
                rsp: 0x9000,
                rflags: rflags::IF | rflags::RESERVED1,
            },
            0x30,
            None,
            false,
        )
        .unwrap();
        assert_eq!(out.new_rip, 0x5000);
        assert_eq!(out.new_rsp, 0x8FF4);
        assert_eq!(out.new_rflags & rflags::IF, 0);

        let ret = iret_32(&mut cpu, &mut mmu, &mut bus, out.new_rsp as u32, 0).unwrap();
        assert_eq!(ret.rip, 0x1234);
        assert_eq!(ret.cs, 0x08);
        assert_eq!(ret.rsp, 0x9000);
        assert_eq!(ret.ss, None);
        assert_ne!(ret.rflags & rflags::IF, 0);

        // Inter-privilege return from ring 0 to ring 3 pops ESP and SS as well.
        bus.write_phys_u32(0x7000, 0x0000_2222); // EIP
        bus.write_phys_u32(0x7004, 0x0000_001B); // CS (RPL=3)
        bus.write_phys_u32(0x7008, (rflags::IF | rflags::RESERVED1) as u32);
        bus.write_phys_u32(0x700C, 0x0000_A000); // ESP
        bus.write_phys_u32(0x7010, 0x0000_0023); // SS (RPL=3)
        let ret_r3 = iret_32(&mut cpu, &mut mmu, &mut bus, 0x7000, 0).unwrap();
        assert_eq!(ret_r3.rip, 0x2222);
        assert_eq!(ret_r3.cs, 0x1B);
        assert_eq!(ret_r3.rsp, 0xA000);
        assert_eq!(ret_r3.ss, Some(0x23));
        assert_eq!(cpu.cpl(), 3);
    }

    #[test]
    fn long64_ring3_interrupt_reads_supervisor_idt_and_tss_with_paging() {
        // Identity-map 0..2 MiB as supervisor-only (U/S=0, R/W=1, P=1).
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let pml4 = 0x1000u64;
        let pdpt = 0x2000u64;
        let pd = 0x3000u64;
        bus.write_phys_u64(pml4, pdpt | 0x03);
        bus.write_phys_u64(pdpt, pd | 0x03);
        bus.write_phys_u64(pd, 0x83); // 2 MiB supervisor-only RW page

        let mut cpu = X86SystemState::long_mode_flat(pml4);
        cpu.cs = SegmentCache::flat_64_code(0x23, 3);
        cpu.ss = SegmentCache::flat_64_data(0x1B, 3);
        cpu.idtr.base = 0x4000;
        cpu.idtr.limit = 0x0FFF;
        cpu.tr.base = 0x5000;
        // TSS.RSP0 at offset 0x04.
        bus.write_phys_u64(0x5004, 0x9000);
        write_idt64_gate(&mut bus, 0x4000, 0x80, 0x10, 0x8000, 0, 0xEE);

        let mut mmu = X86Mmu::new();
        let out = deliver_interrupt(
            &mut cpu,
            &mut mmu,
            &mut bus,
            InterruptRegs {
                rip: 0x1_2345,
                rsp: 0x2_0000,
                rflags: rflags::IF | rflags::RESERVED1,
            },
            0x80,
            None,
            false,
        )
        .unwrap();
        assert_eq!(out.new_rip, 0x8000);
        assert_eq!(out.new_rsp, 0x9000 - 40);
        assert_eq!(cpu.cpl(), 0);

        let ret = iret_64(&mut cpu, &mut mmu, &mut bus, out.new_rsp, out.new_rflags).unwrap();
        assert_eq!(ret.rip, 0x1_2345);
        assert_eq!(ret.rsp, 0x2_0000);
        assert_eq!(ret.cs, 0x23);
        assert_eq!(ret.ss, Some(0x1B));
        assert_eq!(cpu.cpl(), 3);
    }

    #[test]
    fn prot32_ring3_interrupt_switches_to_tss_esp0_and_iretd_returns() {
        // 32-bit paging: identity-map 0..4 MiB via 4 KiB supervisor-only pages.
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let pd = 0x1000u64;
        let pt = 0x2000u64;
        bus.write_phys_u32(pd, (pt as u32) | 0x03);
        for i in 0..32u64 {
            bus.write_phys_u32(pt + i * 4, ((i * 0x1000) as u32) | 0x03);
        }

        let mut cpu = X86SystemState::reset_real_mode();
        cpu.cr0 |= cr0::PE | cr0::PG;
        cpu.cr3 = pd;
        cpu.cs = SegmentCache {
            selector: 0x1B,
            base: 0,
            limit: 0xFFFF_FFFF,
            access: 0xC0FA, // Ring 3 code
        };
        cpu.ss = SegmentCache {
            selector: 0x23,
            base: 0,
            limit: 0xFFFF_FFFF,
            access: 0xC0F2, // Ring 3 data
        };
        cpu.idtr.base = 0x4000;
        cpu.idtr.limit = 0x07FF;
        cpu.tr.base = 0x5000;
        bus.write_phys_u32(0x5004, 0xA000); // TSS.ESP0
        bus.write_phys_u16(0x5008, 0x10); // TSS.SS0

        let handler = 0x0000_6000u64;
        let gate = (handler & 0xFFFF)
            | (0x08u64 << 16)
            | (0xEEu64 << 40)
            | ((handler & 0xFFFF_0000) << 32);
        bus.write_phys_u64(0x4000 + 0x2E * 8, gate);

        let mut mmu = X86Mmu::new();
        let out = deliver_interrupt(
            &mut cpu,
            &mut mmu,
            &mut bus,
            InterruptRegs {
                rip: 0x1_1111,
                rsp: 0x1_8000,
                rflags: rflags::IF | rflags::RESERVED1,
            },
            0x2E,
            None,
            false,
        )
        .unwrap();
        assert_eq!(out.new_rip, 0x6000);
        assert_eq!(out.new_rsp, 0xA000 - 20);
        assert_eq!(cpu.cpl(), 0);
        assert_eq!(cpu.cs.selector, 0x08);
        assert_eq!(cpu.ss.selector, 0x10);

        let ret = iret_32(&mut cpu, &mut mmu, &mut bus, out.new_rsp as u32, 0).unwrap();
        assert_eq!(ret.rip, 0x1_1111);
        assert_eq!(ret.cs, 0x1B);
        assert_eq!(ret.rsp, 0x1_8000);
        assert_eq!(ret.ss, Some(0x23));
        assert_eq!(cpu.cpl(), 3);
    }
}
