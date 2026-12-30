//! Delivery of interrupts and exceptions, and `IRET`, in 64-bit mode
//! (Intel SDM Vol. 3A chapter 6, Vol. 2A "INT n" and "IRET").
//!
//! Delivery reads the `IDT`, the `GDT` and the `TSS` through paging as the
//! processor's own accesses, switches to `RSPn` or an `IST` stack, and changes
//! nothing until the whole frame is known to be writable. A fault on the way is
//! delivered in its place, or becomes `#DF` and then a triple fault, by the
//! rules of SDM table 6-5.
//!
//! Not modelled, and refused with [`Abort::Unsupported`]: delivery in real,
//! 16-bit and 32-bit protected and compatibility mode. Never raised at all:
//! `#DB`, `#AC`, `#NM`, `#MC`, `#XM` and NMIs; the machine stops where a guest
//! switches on what would raise the first three.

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
    if cpu.mode() != X86Mode::Long64 {
        return Err(DeliveryError::Unsupported(
            "an interrupt or exception outside 64-bit mode",
        ));
    }
    let mut event = event;
    // Each pass delivers a fault met by the one before; two of them make a
    // double fault and a third ends the loop.
    loop {
        if let Some(cr2) = event.exception.cr2 {
            cpu.cr2 = cr2;
        }
        let nested = match enter_handler(cpu, mmu, bus, regs, event) {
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

    let mut saved_flags = regs.rflags & !rflags::RF;
    if event.source == EventSource::Exception && is_fault(vector) {
        saved_flags |= rflags::RF;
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
            saved_flags,
            regs.rsp,
            u64::from(memory.cpu.ss.selector),
        ])
    {
        frame.extend_from_slice(&word.to_le_bytes());
    }
    let new_rsp = (stack_top & !0xF).wrapping_sub(frame.len() as u64);
    if new_cpl == 3 {
        memory.privilege = Privilege::User;
    }
    memory
        .write(new_rsp, &frame, None)
        .map_err(|fault| Abort::from_access(fault, true, ext))?;

    cpu.cs = new_cs;
    if switches_stack {
        cpu.ss = SegmentCache::null(u16::from(new_cpl));
    }
    let mut new_flags = regs.rflags & !(rflags::TF | rflags::NT | rflags::RF | rflags::VM);
    if interrupt_gate {
        new_flags &= !rflags::IF;
    }
    Ok(InterruptRegs {
        rip: target,
        rsp: new_rsp,
        rflags: new_flags,
    })
}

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

/// `IRET` in 64-bit mode with operands of `width` bytes. Changes nothing when
/// it faults.
pub fn iret(
    cpu: &mut X86SystemState,
    mmu: &mut X86Mmu,
    bus: &mut SystemBus,
    regs: InterruptRegs,
    width: u8,
) -> Result<InterruptRegs, Abort> {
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
    let size = usize::from(width);
    let mut raw = [0u8; 40];
    memory
        .read(regs.rsp, &mut raw[..size * 5], AccessType::Read)
        .map_err(|fault| Abort::from_access(fault, true, 0))?;
    let mut words = [0u64; 5];
    for (word, bytes) in words.iter_mut().zip(raw.chunks(size)) {
        let mut wide = [0u8; 8];
        wide[..size].copy_from_slice(bytes);
        *word = u64::from_le_bytes(wide);
    }
    let [rip, cs, flags, rsp, ss] = words;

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
