//! x86 / x86-64 system-mode architecture state (cleanroom, pure Rust).

pub mod cpuid;
pub mod interrupts;
pub mod mmu;
pub mod regs;

pub use cpuid::{CpuidProfile, CpuidResult, query_cpuid};
pub use interrupts::{
    InterruptError, InterruptOutcome, InterruptRegs, IretOutcome, deliver_interrupt,
    exception_has_error_code, iret_32, iret_64, iret_real, vector,
};
pub use mmu::{AccessType, PageWalkFault, Translation, X86Mmu};
pub use regs::{
    DescriptorTableReg, MsrFault, MsrState, SegmentCache, SegmentDescriptor, SegmentReg, X86Mode,
    X86SystemState, cr0, cr4, efer, msr, rflags,
};
