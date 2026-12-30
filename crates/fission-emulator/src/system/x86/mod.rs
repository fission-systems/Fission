//! x86-64 system-mode architecture state (cleanroom, pure Rust).
//!
//! What runs is 64-bit long mode under 4-level paging, on one processor. Real
//! mode and 32-bit protected mode run with flat segments, without paging or a
//! way into another mode: enough for a boot sector, which gets no interrupts,
//! and for a Multiboot kernel that stays in ring 0 with descriptor tables of
//! its own. Each module says what it leaves out; a guest that
//! reaches for something left out stops the run with a
//! [`crate::system::UnsupportedGuest`] error.

pub mod cpuid;
pub(crate) mod insn;
pub mod interrupts;
pub(crate) mod linear;
pub mod mmu;
pub mod regs;
pub mod segments;

pub use cpuid::{CpuidProfile, CpuidResult, query_cpuid};
pub use interrupts::{DeliveryError, Event, EventSource, InterruptRegs, deliver_event, iret};
pub use mmu::{AccessType, MemFault, PageWalkFault, Privilege, Translation, X86Mmu};
pub use regs::{
    DescriptorTableReg, MsrState, SegmentCache, SegmentDescriptor, SegmentReg, StateFault, X86Mode,
    X86SystemState, cr0, cr4, efer, msr, rflags,
};
pub use segments::{Abort, Exception, vector};
