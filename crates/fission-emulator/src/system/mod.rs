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
pub mod mode_switch;
pub mod runner;
pub mod smp;
pub mod x86;

pub use boot::{
    SystemBootConfig, SystemBootKind, SystemBootReport, boot_system_bytes, boot_system_file,
    detect_boot_kind,
};
pub use bus::{BusError, BusStats, DeviceId, IoDevice, SystemBus};
pub use env::SystemEnv;
pub use machine::{PcMachine, SystemBusRamAdapter};
pub use mode_switch::{DecodeWidth, ModeSwitcher};
pub use runner::{SystemRunStats, SystemRunner};
pub use smp::{SmpCluster, VcpuActivity, VcpuState};
