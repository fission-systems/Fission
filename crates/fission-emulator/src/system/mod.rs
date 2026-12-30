//! Cleanroom, pure-Rust full-system emulation components (ADR 0043).
//!
//! Kept strictly separate from user-mode OS HLE (`crate::os::linux`,
//! `crate::os::windows`) so full-system support never changes user-mode
//! analysis semantics.

pub mod boot;
pub mod bus;
pub mod devices;
pub mod env;
pub mod machine;
pub mod runner;
pub mod x86;

pub use bus::{BusError, BusStats, DeviceId, IoDevice, SystemBus};
pub use env::SystemEnv;
pub use machine::{PcMachine, SystemBusRamAdapter};
pub use runner::{SystemRunStats, SystemRunner};
