//! Delivery of interrupts and exceptions, and `IRET`, in 64-bit mode and in
//! 32-bit protected mode with flat segments and no paging (Intel SDM Vol. 3A
//! chapter 6, Vol. 2A "INT n" and "IRET").
//!
//! Delivery reads the `IDT`, the `GDT` and the `TSS` through paging as the
//! processor's own accesses, switches to `RSPn` or an `IST` stack, and changes
//! nothing until the whole frame is known to be writable. A fault on the way is
//! delivered in its place, or becomes `#DF` and then a triple fault, by the
//! rules of SDM table 6-5.
//!
//! Not modelled, and refused with [`Abort::Unsupported`]: delivery in real,
//! 16-bit protected and compatibility mode; in 32-bit protected mode also
//! 16-bit gates, task gates, returns from a nested task or to virtual-8086
//! mode, and any change of the privilege level, which would take the new stack
//! from a 32-bit `TSS`. Never raised at all: `#DB`, `#AC`, `#NM`, `#MC`, `#XM`
//! and NMIs; the machine stops where a guest switches on what would raise the
//! first three.

use crate::system::bus::SystemBus;
use crate::system::x86::linear::LinearMemory;
use crate::system::x86::mmu::{AccessType, Privilege, X86Mmu, is_canonical};
use crate::system::x86::regs::{SegmentCache, X86Mode, X86SystemState, cr0, rflags};
use crate::system::x86::segments::{
    Abort, CodeEntry, DATA_SEGMENTS, Exception, after_return_to, vector,
};

/// Where an event comes from, which decides the gate's privilege check and the
/// EXT bit of the error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventSource {
    /// An interrupt controller.
    External,
    /// `INT n` or `INT3`: the gate's DPL must admit the caller.
    Software,
    /// A processor-detected exception, or `INT1`.
    Exception,
}

/// An interrupt or exception to deliver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub exception: Exception,
    pub source: EventSource,
    /// Length of the instruction that raised it when the handler returns behind
    /// that instruction, as after `INT n`; otherwise 0. A fault met during the
    /// delivery returns to the instruction itself.
    pub skipped: u8,
}

impl Event {
    pub fn external(vector: u8) -> Self {
        Self {
            exception: Exception::without_code(vector),
            source: EventSource::External,
            skipped: 0,
        }
    }

    /// `INT n` or `INT3`, an instruction of `len` bytes.
    pub fn software(vector: u8, len: u8) -> Self {
        Self {
            exception: Exception::without_code(vector),
            source: EventSource::Software,
            skipped: len,
        }
    }

    /// `INT1`: the gate's DPL does not matter.
    pub fn int1(len: u8) -> Self {
        Self {
            skipped: len,
            ..Self::exception(Exception::without_code(vector::DEBUG))
        }
    }

    pub fn exception(exception: Exception) -> Self {
        Self {
            exception,
            source: EventSource::Exception,
            skipped: 0,
        }
    }
}

/// Register snapshot needed by interrupt delivery and `IRET`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterruptRegs {
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
}

/// Why no handler was entered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryError {
    /// The processor shut down: `X86SystemState::triple_faulted` is set.
    TripleFault,
    Unsupported(&'static str),
}

/// Deliver `event` to the guest's handler and return the registers it starts
/// with. `CS`, `SS` and `CR2` are updated in `cpu`; on an error nothing but
/// `CR2` and the triple-fault flag has changed.
pub fn deliver_event(
    cpu: &mut X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    regs: InterruptRegs,
    event: Event,
) -> Result<InterruptRegs, DeliveryError> {
    let enter = match cpu.mode() {
        X86Mode::Long64 => enter_handler,
        X86Mode::Protected32 if (cpu.cr0 & cr0::PG) == 0 => enter_handler_32,
        _ => {
            return Err(DeliveryError::Unsupported(
                "an interrupt or exception outside 64-bit mode and flat 32-bit mode",
            ));
        }
    };
    let mut event = event;
    // Each pass delivers a fault met by the one before; two of them make a
    // double fault and a third ends the loop.
    loop {
        if let Some(cr2) = event.exception.cr2 {
            cpu.cr2 = cr2;
        }
        let nested = match enter(cpu, mmu, bus, regs, event) {
            Ok(entered) => {
                cpu.halted = false;
                return Ok(entered);
            }
            Err(Abort::Unsupported(what)) => return Err(DeliveryError::Unsupported(what)),
            Err(Abort::Exception(nested)) => nested,
        };
        let first = Severity::of(event);
        let second = Severity::of(Event::exception(nested));
        if first == Severity::DoubleFault {
            cpu.triple_faulted = true;
            return Err(DeliveryError::TripleFault);
        }
        event = if first.escalates_with(second) {
            if let Some(cr2) = nested.cr2 {
                cpu.cr2 = cr2;
            }
            Event::exception(Exception::double_fault())
        } else {
            Event::exception(nested)
        };
    }
}

/// The classes of SDM table 6-4.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Severity {
    Benign,
    Contributory,
    PageFault,
    DoubleFault,
}

impl Severity {
    fn of(event: Event) -> Self {
        if event.source != EventSource::Exception {
            return Self::Benign;
        }
        match event.exception.vector {
            vector::DIVIDE_ERROR
            | vector::INVALID_TSS
            | vector::SEGMENT_NOT_PRESENT
            | vector::STACK_SEGMENT
            | vector::GENERAL_PROTECTION => Self::Contributory,
            vector::PAGE_FAULT => Self::PageFault,
            vector::DOUBLE_FAULT => Self::DoubleFault,
            _ => Self::Benign,
        }
    }

    /// Whether a fault of class `second`, met while delivering `self`, makes a
    /// double fault (SDM table 6-5).
    fn escalates_with(self, second: Self) -> bool {
        match self {
            Self::Benign => false,
            Self::Contributory => second == Self::Contributory,
            Self::PageFault => second == Self::Contributory || second == Self::PageFault,
            Self::DoubleFault => true,
        }
    }
}

/// Whether the saved `RIP` is that of the instruction itself, so that the saved
/// flags have `RF` set (SDM Vol. 3B 17.3.1.1).
fn is_fault(vector: u8) -> bool {
    !matches!(
        vector,
        vector::DEBUG
            | vector::BREAKPOINT
            | vector::OVERFLOW
            | vector::DOUBLE_FAULT
            | vector::MACHINE_CHECK
    )
}

/// The flags a handler finds in its frame.
fn saved_flags(regs: InterruptRegs, event: Event) -> u64 {
    if event.source == EventSource::Exception && is_fault(event.exception.vector) {
        regs.rflags | rflags::RF
    } else {
        regs.rflags & !rflags::RF
    }
}

/// The flags a handler starts with.
fn handler_flags(old: u64, interrupt_gate: bool) -> u64 {
    let kept = old & !(rflags::TF | rflags::NT | rflags::RF | rflags::VM);
    if interrupt_gate {
        kept & !rflags::IF
    } else {
        kept
    }
}

fn enter_handler(
    cpu: &mut X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    regs: InterruptRegs,
    event: Event,
) -> Result<InterruptRegs, Abort> {
    let vector = event.exception.vector;
    let ext = u32::from(event.source != EventSource::Software);
    let gate_error = (u32::from(vector) << 3) | 2;
    let cpl = cpu.cpl();
    let mut memory = LinearMemory {
        cpu,
        mmu,
        bus,
        privilege: Privilege::Implicit,
        rflags: regs.rflags,
    };

    let offset = u64::from(vector) * 16;
    if offset + 15 > u64::from(memory.cpu.idtr.limit) {
        return Err(Exception::general_protection(gate_error | ext).into());
    }
    let gate_addr = memory.cpu.idtr.base.wrapping_add(offset);
    let mut read_table = |linear: u64| {
        memory
            .read_u64(linear)
            .map_err(|fault| Abort::from_access(fault, false, ext))
    };
    let low = read_table(gate_addr)?;
    let high = read_table(gate_addr.wrapping_add(8))?;
    let interrupt_gate = match (low >> 40) & 0x1F {
        0x0E => true,
        0x0F => false,
        _ => return Err(Exception::general_protection(gate_error | ext).into()),
    };
    if event.source == EventSource::Software && ((low >> 45) & 3) < u64::from(cpl) {
        return Err(Exception::general_protection(gate_error).into());
    }
    if (low >> 47) & 1 == 0 {
        return Err(Exception::not_present(gate_error | ext).into());
    }
    let ist = (low >> 32) & 7;
    let target = (low & 0xFFFF) | ((low >> 32) & 0xFFFF_0000) | (high << 32);

    let new_cs = memory.code_segment((low >> 16) as u16, CodeEntry::Gate, ext)?;
    let new_cpl = (new_cs.selector & 3) as u8;
    let switches_stack = new_cpl != cpl || ist != 0;
    let stack_top = if switches_stack {
        // `RSPn` for the new level, or one of the seven `IST` entries.
        let slot = if ist == 0 {
            4 + u64::from(new_cpl) * 8
        } else {
            28 + ist * 8
        };
        let tr = memory.cpu.tr;
        if slot + 7 > u64::from(tr.limit) {
            return Err(Exception::invalid_tss(u32::from(tr.selector & !3) | ext).into());
        }
        memory
            .read_u64(tr.base.wrapping_add(slot))
            .map_err(|fault| Abort::from_access(fault, false, ext))?
    } else {
        regs.rsp
    };
    if !is_canonical(target) {
        return Err(Exception::general_protection(ext).into());
    }

    let mut frame = Vec::with_capacity(48);
    for word in event
        .exception
        .error_code
        .map(u64::from)
        .into_iter()
        .chain([
            regs.rip.wrapping_add(u64::from(event.skipped)),
            u64::from(memory.cpu.cs.selector),
            saved_flags(regs, event),
            regs.rsp,
            u64::from(memory.cpu.ss.selector),
        ])
    {
        frame.extend_from_slice(&word.to_le_bytes());
    }
    let new_rsp = (stack_top & !0xF).wrapping_sub(frame.len() as u64);
    // The pushes are the handler's: unlike the tables, `RFLAGS.AC` opens SMAP
    // to them.
    memory.privilege = Privilege::of_level(new_cpl);
    if let Err(fault) = memory.write(new_rsp, &frame, None) {
        // The processor pushes from the top down, so that the first word that
        // cannot be written is the highest.
        let first = (0..frame.len() as u64 / 8)
            .rev()
            .map(|word| new_rsp.wrapping_add(word * 8))
            .find_map(|at| memory.probe(at, 8, AccessType::Write).err());
        return Err(Abort::from_access(first.unwrap_or(fault), true, ext));
    }

    cpu.cs = new_cs;
    if switches_stack {
        cpu.ss = SegmentCache::null(u16::from(new_cpl));
    }
    Ok(InterruptRegs {
        rip: target,
        rsp: new_rsp,
        rflags: handler_flags(regs.rflags, interrupt_gate),
    })
}

/// [`enter_handler`] through an 8-byte gate of 32-bit protected mode. Without
/// paging no access here can fault.
fn enter_handler_32(
    cpu: &mut X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    regs: InterruptRegs,
    event: Event,
) -> Result<InterruptRegs, Abort> {
    let vector = event.exception.vector;
    let ext = u32::from(event.source != EventSource::Software);
    let gate_error = (u32::from(vector) << 3) | 2;
    let cpl = cpu.cpl();
    let mut memory = LinearMemory {
        cpu,
        mmu,
        bus,
        privilege: Privilege::Implicit,
        rflags: regs.rflags,
    };

    let offset = u64::from(vector) * 8;
    if offset + 7 > u64::from(memory.cpu.idtr.limit) {
        return Err(Exception::general_protection(gate_error | ext).into());
    }
    let gate = memory
        .read_u64(memory.cpu.idtr.base.wrapping_add(offset))
        .map_err(|fault| Abort::from_access(fault, false, ext))?;
    let kind = (gate >> 40) & 0x1F;
    if !matches!(kind, 0x05..=0x07 | 0x0E | 0x0F) {
        return Err(Exception::general_protection(gate_error | ext).into());
    }
    if event.source == EventSource::Software && ((gate >> 45) & 3) < u64::from(cpl) {
        return Err(Exception::general_protection(gate_error).into());
    }
    if (gate >> 47) & 1 == 0 {
        return Err(Exception::not_present(gate_error | ext).into());
    }
    let interrupt_gate = match kind {
        0x0E => true,
        0x0F => false,
        0x05 => return Err(Abort::Unsupported("an interrupt through a task gate")),
        _ => return Err(Abort::Unsupported("an interrupt through a 16-bit gate")),
    };
    let target = (gate & 0xFFFF) | ((gate >> 32) & 0xFFFF_0000);

    let new_cs = memory.code_segment((gate >> 16) as u16, CodeEntry::Gate, ext)?;
    if (new_cs.selector & 3) as u8 != cpl {
        return Err(Abort::Unsupported(
            "an interrupt that enters an inner level in 32-bit protected mode",
        ));
    }

    let mut frame = Vec::with_capacity(16);
    for word in event.exception.error_code.into_iter().chain([
        regs.rip.wrapping_add(u64::from(event.skipped)) as u32,
        u32::from(memory.cpu.cs.selector),
        saved_flags(regs, event) as u32,
    ]) {
        frame.extend_from_slice(&word.to_le_bytes());
    }
    let new_esp = regs.rsp.wrapping_sub(frame.len() as u64) & 0xFFFF_FFFF;
    if new_esp + frame.len() as u64 > STACK_END_32 {
        return Err(Abort::Unsupported(STACK_WRAPS));
    }
    memory
        .write(new_esp, &frame, None)
        .map_err(|fault| Abort::from_access(fault, true, ext))?;

    cpu.cs = new_cs;
    Ok(InterruptRegs {
        rip: target,
        rsp: new_esp,
        rflags: handler_flags(regs.rflags, interrupt_gate),
    })
}

const STACK_END_32: u64 = 1 << 32;
const STACK_WRAPS: &str = "an interrupt frame that wraps at 4 GiB";

/// The flags `POPF` or `IRET` leaves when it loads `value` over `old` at `cpl`.
/// `width` is the operand size in bytes.
pub(crate) fn loaded_flags(old: u64, value: u64, cpl: u8, width: u8) -> u64 {
    let mut mask = rflags::ALWAYS_LOADED;
    if cpl == 0 {
        mask |= rflags::IOPL_MASK;
    }
    if u64::from(cpl) <= (old & rflags::IOPL_MASK) >> 12 {
        mask |= rflags::IF;
    }
    if width == 2 {
        mask &= 0xFFFF;
    }
    (old & !mask & !rflags::RF) | (value & mask) | rflags::RESERVED1
}

/// Flags that change what later instructions do in a way nothing here models.
pub(crate) fn unsupported_flags(cpu: &X86SystemState, flags: u64) -> Option<&'static str> {
    if (flags & rflags::TF) != 0 {
        Some("RFLAGS.TF (single-step #DB is not raised)")
    } else if (flags & rflags::AC) != 0 && (cpu.cr0 & cr0::AM) != 0 && cpu.cpl() == 3 {
        Some("alignment checking in ring 3 (#AC is not raised)")
    } else {
        None
    }
}

/// The `N` values of `width` bytes that `IRET` finds at `rsp`.
fn read_frame<const N: usize>(
    memory: &mut LinearMemory<'_>,
    rsp: u64,
    width: u8,
) -> Result<[u64; N], Abort> {
    let size = usize::from(width);
    let mut raw = [0u8; 40];
    memory
        .read(rsp, &mut raw[..size * N], AccessType::Read)
        .map_err(|fault| Abort::from_access(fault, true, 0))?;
    let mut words = [0u64; N];
    for (word, bytes) in words.iter_mut().zip(raw.chunks(size)) {
        let mut wide = [0u8; 8];
        wide[..size].copy_from_slice(bytes);
        *word = u64::from_le_bytes(wide);
    }
    Ok(words)
}

/// `IRET` in 64-bit mode, or in 32-bit protected mode without paging, with
/// operands of `width` bytes. Changes nothing when it faults.
pub fn iret(
    cpu: &mut X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    regs: InterruptRegs,
    width: u8,
) -> Result<InterruptRegs, Abort> {
    if cpu.mode() == X86Mode::Protected32 {
        return iret_32(cpu, mmu, bus, regs, width);
    }
    if (regs.rflags & rflags::NT) != 0 {
        return Err(Exception::general_protection(0).into());
    }
    let cpl = cpu.cpl();
    let mut memory = LinearMemory {
        cpu,
        mmu,
        bus,
        privilege: Privilege::of_level(cpl),
        rflags: regs.rflags,
    };
    let [rip, cs, flags, rsp, ss] = read_frame(&mut memory, regs.rsp, width)?;

    memory.privilege = Privilege::Implicit;
    let new_cs = memory.code_segment(cs as u16, CodeEntry::Return, 0)?;
    let new_cpl = (new_cs.selector & 3) as u8;
    let new_ss = memory.stack_segment(ss as u16, new_cpl)?;
    if !is_canonical(rip) {
        return Err(Exception::general_protection(0).into());
    }

    enter_level(cpu, new_cs, new_ss);
    Ok(InterruptRegs {
        rip,
        rsp,
        rflags: loaded_flags(regs.rflags, flags, cpl, width),
    })
}

/// [`iret`] in 32-bit protected mode. `SS` stays: a return to the same level
/// pops neither it nor `ESP`.
fn iret_32(
    cpu: &mut X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    regs: InterruptRegs,
    width: u8,
) -> Result<InterruptRegs, Abort> {
    if (regs.rflags & rflags::NT) != 0 {
        return Err(Abort::Unsupported("a return from a nested task"));
    }
    let cpl = cpu.cpl();
    let end = regs.rsp + 3 * u64::from(width);
    if end > STACK_END_32 {
        return Err(Abort::Unsupported(STACK_WRAPS));
    }
    let mut memory = LinearMemory {
        cpu,
        mmu,
        bus,
        privilege: Privilege::Implicit,
        rflags: regs.rflags,
    };
    let [eip, cs, flags] = read_frame(&mut memory, regs.rsp, width)?;
    if cpl == 0 && (flags & rflags::VM) != 0 {
        return Err(Abort::Unsupported("virtual-8086 mode"));
    }
    let new_cs = memory.code_segment(cs as u16, CodeEntry::Return, 0)?;
    if (new_cs.selector & 3) as u8 != cpl {
        return Err(Abort::Unsupported(
            "a return to an outer level in 32-bit protected mode",
        ));
    }
    cpu.cs = new_cs;
    Ok(InterruptRegs {
        rip: eip,
        rsp: end & 0xFFFF_FFFF,
        rflags: loaded_flags(regs.rflags, flags, cpl, width),
    })
}

/// Load `CS` and `SS` for a return, and drop the data segments an outer level
/// may not use.
pub(crate) fn enter_level(cpu: &mut X86SystemState, cs: SegmentCache, ss: SegmentCache) {
    let old_cpl = cpu.cpl();
    cpu.cs = cs;
    cpu.ss = ss;
    let new_cpl = cpu.cpl();
    if new_cpl > old_cpl {
        for register in DATA_SEGMENTS {
            let segment = cpu.segment_mut(register);
            *segment = after_return_to(*segment, new_cpl);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No guest of this machine gets to ring 3 in 32-bit mode by itself, so
    /// the state is made here.
    #[test]
    fn a_32_bit_gate_admits_software_interrupts_of_its_level() {
        const GDT: u64 = 0x1000;
        const IDT: u64 = 0x2000;
        const USER_CODE: u16 = 0x0B;
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x1_0000).unwrap();
        bus.write_phys_u64(GDT + 8, 0x00CF_FA00_0000_FFFF);
        // Both gates enter ring 3 code, so that no level changes.
        let gate = |target: u64, dpl: u64| target | 0x08 << 16 | (0x8E | dpl << 5) << 40;
        bus.write_phys_u64(IDT + 0x30 * 8, gate(0x3000, 0));
        bus.write_phys_u64(IDT + 0x31 * 8, gate(0x3100, 3));
        let general_protection = u64::from(vector::GENERAL_PROTECTION);
        bus.write_phys_u64(IDT + general_protection * 8, gate(0x4000, 0));

        let mut cpu = X86SystemState::reset_real_mode();
        cpu.cr0 |= cr0::PE;
        cpu.cs = SegmentCache {
            access: 0xC0FA,
            ..SegmentCache::flat_32_code(USER_CODE)
        };
        cpu.ss = SegmentCache::flat_64_data(0x13, 3);
        (cpu.gdtr.base, cpu.gdtr.limit) = (GDT, 0x0F);
        (cpu.idtr.base, cpu.idtr.limit) = (IDT, 0x7FF);
        let regs = InterruptRegs {
            rip: 0x5000,
            rsp: 0x8000,
            rflags: rflags::RESERVED1,
        };
        let mut mmu = X86Mmu::new();
        let mut enter = |vector| {
            let event = Event::software(vector, 2);
            let entered = deliver_event(&mut cpu.clone(), &mut mmu, &mut bus, regs, event);
            entered.map(|to| (to.rip, bus.read_phys_u32(to.rsp)))
        };
        // The return address, or the error code of the gate that refused.
        assert_eq!(enter(0x31), Ok((0x3100, 0x5002)));
        assert_eq!(enter(0x30), Ok((0x4000, 0x30 << 3 | 2)));
    }

    #[test]
    fn popf_and_iret_load_only_what_the_level_may_change() {
        let all = 0xFFFF_FFFF;
        let old = rflags::RESERVED1;
        // Ring 3, IOPL 0: neither IF nor IOPL.
        let ring3 = loaded_flags(old, all, 3, 8);
        assert_eq!(ring3 & (rflags::IF | rflags::IOPL_MASK), 0);
        assert_ne!(ring3 & rflags::AC, 0);
        // Ring 0: both, but never RF, VM or the virtual interrupt flags.
        let ring0 = loaded_flags(old, all, 0, 8);
        assert_eq!(ring0 & rflags::IOPL_MASK, rflags::IOPL_MASK);
        assert_ne!(ring0 & rflags::IF, 0);
        assert_eq!(
            ring0 & (rflags::RF | rflags::VM | rflags::VIF | rflags::VIP),
            0
        );
        // A 16-bit load leaves the upper flags alone.
        assert_eq!(loaded_flags(old, all, 0, 2) & rflags::AC, 0);
    }
}
