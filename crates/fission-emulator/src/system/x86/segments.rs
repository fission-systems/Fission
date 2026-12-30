//! Loading segments from the descriptor tables in 64-bit mode and 32-bit
//! protected mode, with the checks and error codes of the Intel SDM (Vol. 3A
//! chapters 3, 5 and 7).
//!
//! Descriptor tables are read through paging, as the processor's own accesses.
//! Call gates, task gates and code segments of another width are
//! [`Abort::Unsupported`]: neither compatibility mode nor 16-bit protected
//! mode is modelled. The limit and base of a 32-bit segment are loaded, and
//! the runner stops at one that is not flat.

use crate::system::x86::linear::LinearMemory;
use crate::system::x86::mmu::{MemFault, is_canonical};
use crate::system::x86::regs::{SegmentCache, SegmentDescriptor, SegmentReg, StateFault, X86Mode};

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

/// An exception as the processor raises it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exception {
    pub vector: u8,
    /// Pushed on the handler's stack by the vectors that have one.
    pub error_code: Option<u32>,
    /// The faulting address, for `#PF`.
    pub cr2: Option<u64>,
}

impl Exception {
    fn with_code(vector: u8, error_code: u32) -> Self {
        Self {
            vector,
            error_code: Some(error_code),
            cr2: None,
        }
    }

    pub fn without_code(vector: u8) -> Self {
        Self {
            vector,
            error_code: None,
            cr2: None,
        }
    }

    pub fn invalid_opcode() -> Self {
        Self::without_code(vector::INVALID_OPCODE)
    }

    pub fn general_protection(error_code: u32) -> Self {
        Self::with_code(vector::GENERAL_PROTECTION, error_code)
    }

    pub fn stack_fault(error_code: u32) -> Self {
        Self::with_code(vector::STACK_SEGMENT, error_code)
    }

    pub fn not_present(error_code: u32) -> Self {
        Self::with_code(vector::SEGMENT_NOT_PRESENT, error_code)
    }

    pub fn invalid_tss(error_code: u32) -> Self {
        Self::with_code(vector::INVALID_TSS, error_code)
    }

    pub fn double_fault() -> Self {
        Self::with_code(vector::DOUBLE_FAULT, 0)
    }
}

/// Why an instruction or the delivery of an event did not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Abort {
    /// The guest gets an exception.
    Exception(Exception),
    /// This machine does not model what the guest asked for; the run stops.
    Unsupported(&'static str),
}

impl From<Exception> for Abort {
    fn from(exception: Exception) -> Self {
        Self::Exception(exception)
    }
}

impl From<StateFault> for Abort {
    fn from(fault: StateFault) -> Self {
        match fault {
            StateFault::GeneralProtection => Exception::general_protection(0).into(),
            StateFault::Unsupported(what) => Self::Unsupported(what),
        }
    }
}

impl Abort {
    /// The exception a failed memory access raises. `ext` is the EXT bit of an
    /// error code that is not a page fault's.
    pub fn from_access(fault: MemFault, stack: bool, ext: u32) -> Self {
        match fault {
            MemFault::Page(fault) => Self::Exception(Exception {
                vector: vector::PAGE_FAULT,
                error_code: Some(fault.error_code as u32),
                cr2: Some(fault.linear_addr),
            }),
            MemFault::NonCanonical { .. } if stack => Exception::stack_fault(ext).into(),
            MemFault::NonCanonical { .. } => Exception::general_protection(ext).into(),
            MemFault::Unsupported(what) => Self::Unsupported(what),
        }
    }
}

/// How control reaches a code segment, which decides the privilege checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CodeEntry {
    /// Through an interrupt or trap gate.
    Gate,
    /// `JMP` or `CALL` far.
    Direct,
    /// `RET` far or `IRET`.
    Return,
}

/// A descriptor that passed its checks but has not been loaded.
struct Found {
    cache: SegmentCache,
    addr: u64,
}

pub(crate) const TSS_AVAILABLE: u8 = 9;
pub(crate) const LDT: u8 = 2;

impl LinearMemory<'_> {
    /// The descriptor `selector` names, or `#GP(selector)` past the table's end.
    fn descriptor(&mut self, selector: u16, len: u64, ext: u32) -> Result<Found, Abort> {
        let (base, limit) = if (selector & 4) != 0 {
            (self.cpu.ldtr.base, u64::from(self.cpu.ldtr.limit))
        } else {
            (self.cpu.gdtr.base, u64::from(self.cpu.gdtr.limit))
        };
        let index = u64::from(selector & !7);
        if index + len - 1 > limit {
            return Err(Exception::general_protection(selector_error(selector, ext)).into());
        }
        let addr = base.wrapping_add(index);
        let raw = self
            .read_u64(addr)
            .map_err(|fault| Abort::from_access(fault, false, ext))?;
        Ok(Found {
            cache: SegmentDescriptor::parse_entry(raw).into_cache(selector),
            addr,
        })
    }

    /// Set bits in the access byte of a descriptor in memory (accessed, busy).
    fn mark(&mut self, found: &Found, bits: u8, ext: u32) -> Result<(), Abort> {
        let old = found.cache.access as u8;
        if (old & bits) == bits {
            return Ok(());
        }
        self.write(found.addr.wrapping_add(5), &[old | bits], None)
            .map_err(|fault| Abort::from_access(fault, false, ext))
    }

    /// The code segment control enters; its selector carries the new CPL.
    pub(crate) fn code_segment(
        &mut self,
        selector: u16,
        entry: CodeEntry,
        ext: u32,
    ) -> Result<SegmentCache, Abort> {
        if (selector & !3) == 0 {
            return Err(Exception::general_protection(ext).into());
        }
        let refused = Abort::from(Exception::general_protection(selector_error(selector, ext)));
        let mut found = self.descriptor(selector, 8, ext)?;
        let segment = found.cache;
        let cpl = self.cpu.cpl();
        let rpl = (selector & 3) as u8;
        if segment.is_system() && segment.present() && entry == CodeEntry::Direct {
            return Err(Abort::Unsupported("far transfer through a gate"));
        }
        if !segment.is_code() {
            return Err(refused);
        }
        let allowed = match entry {
            CodeEntry::Gate => segment.dpl() <= cpl,
            CodeEntry::Direct if segment.conforming() => segment.dpl() <= cpl,
            CodeEntry::Direct => rpl <= cpl && segment.dpl() == cpl,
            CodeEntry::Return if segment.conforming() => rpl >= cpl && segment.dpl() <= rpl,
            CodeEntry::Return => rpl >= cpl && segment.dpl() == rpl,
        };
        // Bit L means nothing to a processor that is not in long mode.
        let long = self.cpu.mode() == X86Mode::Long64;
        if !allowed || (long && segment.long_mode() && segment.default_big()) {
            return Err(refused);
        }
        if !long && !segment.default_big() {
            return Err(Abort::Unsupported("16-bit protected mode"));
        }
        if long && !segment.long_mode() {
            return Err(if entry == CodeEntry::Gate {
                refused
            } else {
                Abort::Unsupported("compatibility mode")
            });
        }
        if !segment.present() {
            return Err(Exception::not_present(selector_error(selector, ext)).into());
        }
        self.mark(&found, 1, ext)?;
        let new_cpl = match entry {
            CodeEntry::Gate if !segment.conforming() => segment.dpl(),
            CodeEntry::Gate | CodeEntry::Direct => cpl,
            CodeEntry::Return => rpl,
        };
        found.cache.access |= 1;
        found.cache.selector = (selector & !3) | u16::from(new_cpl);
        Ok(found.cache)
    }

    /// `SS` for code running at `cpl`. Only 64-bit mode runs without one.
    pub(crate) fn stack_segment(&mut self, selector: u16, cpl: u8) -> Result<SegmentCache, Abort> {
        let rpl = (selector & 3) as u8;
        if (selector & !3) == 0 {
            return if cpl < 3 && rpl == cpl && self.cpu.mode() == X86Mode::Long64 {
                Ok(SegmentCache::null(selector))
            } else {
                Err(Exception::general_protection(0).into())
            };
        }
        let mut found = self.descriptor(selector, 8, 0)?;
        let segment = found.cache;
        if rpl != cpl || !segment.writable_data() || segment.dpl() != cpl {
            return Err(Exception::general_protection(selector_error(selector, 0)).into());
        }
        if !segment.present() {
            return Err(Exception::stack_fault(selector_error(selector, 0)).into());
        }
        self.mark(&found, 1, 0)?;
        found.cache.access |= 1;
        Ok(found.cache)
    }

    /// `DS`, `ES`, `FS` or `GS`.
    pub(crate) fn data_segment(&mut self, selector: u16) -> Result<SegmentCache, Abort> {
        if (selector & !3) == 0 {
            return Ok(SegmentCache::null(selector));
        }
        let mut found = self.descriptor(selector, 8, 0)?;
        let segment = found.cache;
        let level = self.cpu.cpl().max((selector & 3) as u8);
        if !segment.readable() || (!segment.conforming() && segment.dpl() < level) {
            return Err(Exception::general_protection(selector_error(selector, 0)).into());
        }
        if !segment.present() {
            return Err(Exception::not_present(selector_error(selector, 0)).into());
        }
        self.mark(&found, 1, 0)?;
        found.cache.access |= 1;
        Ok(found.cache)
    }

    /// `LTR` ([`TSS_AVAILABLE`]) or `LLDT` ([`LDT`]): a 16-byte descriptor.
    pub(crate) fn system_segment(
        &mut self,
        selector: u16,
        kind: u8,
    ) -> Result<SegmentCache, Abort> {
        if (selector & !3) == 0 {
            return if kind == LDT {
                Ok(SegmentCache::null(selector))
            } else {
                Err(Exception::general_protection(0).into())
            };
        }
        let refused = Abort::from(Exception::general_protection(selector_error(selector, 0)));
        if (selector & 4) != 0 {
            return Err(refused);
        }
        let mut found = self.descriptor(selector, 16, 0)?;
        let high = self
            .read_u64(found.addr.wrapping_add(8))
            .map_err(|fault| Abort::from_access(fault, false, 0))?;
        let base = found.cache.base | (high << 32);
        if !found.cache.is_system()
            || found.cache.segment_type() != kind
            || ((high >> 40) & 0x1F) != 0
            || !is_canonical(base)
        {
            return Err(refused);
        }
        if !found.cache.present() {
            return Err(Exception::not_present(selector_error(selector, 0)).into());
        }
        if kind == TSS_AVAILABLE {
            self.mark(&found, 2, 0)?;
            found.cache.access |= 2;
        }
        found.cache.base = base;
        Ok(found.cache)
    }
}

/// An error code that names a segment.
pub(crate) fn selector_error(selector: u16, ext: u32) -> u32 {
    u32::from(selector & !3) | ext
}

/// What a return to an outer level leaves in a data segment register: nothing,
/// when the outer level may not use the segment (Intel SDM Vol. 2A "IRET").
pub(crate) fn after_return_to(segment: SegmentCache, cpl: u8) -> SegmentCache {
    let private = !segment.is_code() || !segment.conforming();
    if (segment.selector & !3) != 0 && private && segment.dpl() < cpl {
        SegmentCache {
            base: segment.base,
            ..SegmentCache::null(0)
        }
    } else {
        segment
    }
}

/// The registers a return to an outer level checks.
pub(crate) const DATA_SEGMENTS: [SegmentReg; 4] = [
    SegmentReg::Es,
    SegmentReg::Ds,
    SegmentReg::Fs,
    SegmentReg::Gs,
];
