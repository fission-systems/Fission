//! Cleanroom, pure-Rust full-system emulation components (ADR 0043).
//!
//! Kept strictly separate from user-mode OS HLE (`crate::os::linux`,
//! `crate::os::windows`) so full-system support never changes user-mode
//! analysis semantics.

pub mod boot;
pub mod bus;
pub mod devices;
pub mod env;
#[cfg(feature = "jit")]
pub mod jit;
pub mod machine;
pub mod runner;
mod step;
pub mod x86;

pub use bus::{BusError, BusStats, DeviceId, IoDevice, SystemBus};
pub use env::SystemEnv;
pub use machine::{PcMachine, SystemBusRamAdapter};
pub use runner::{SystemRunStats, SystemRunner};
pub use step::UnsupportedGuest;

use crate::arch::{
    ArchInfo, Cdecl32Cc, DefaultNan, Endianness, FloatArithmetic, NanPolicy, TruncOverflow,
};

/// The processor description for `x86:LE:16:Real Mode`, for an emulator that
/// [`SystemRunner`] runs from a boot sector.
///
/// It is not in [`ArchInfo::from_language_id`]: a user-mode program is never
/// 16-bit code, and the language's segmented addresses are only right here,
/// where the runner keeps every segment at zero.
pub fn real_mode_arch() -> ArchInfo {
    ArchInfo {
        name: "x86:LE:16:Real Mode",
        pointer_size: 2,
        endian: Endianness::Little,
        nan_policy: NanPolicy::FirstOperand,
        default_nan: DefaultNan::Negative,
        trunc_overflow: TruncOverflow::Indefinite,
        float_arithmetic: FloatArithmetic::Ieee754,
        pc_reg: "IP",
        sp_reg: "SP",
        gp_regs: &["AX", "BX", "CX", "DX", "SI", "DI", "BP"],
        cc: Box::new(Cdecl32Cc),
    }
}
