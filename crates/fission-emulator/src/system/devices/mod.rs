//! Core PC platform devices (cleanroom, pure Rust, zero unsafe).

pub mod cmos_rtc;
pub mod pci;
pub mod pic8259;
pub mod pit8254;
pub mod ps2;
pub mod uart16550;

pub use cmos_rtc::CmosRtc;
pub use pci::{PciBus, PciDeviceConfig};
pub use pic8259::DualPic8259;
pub use pit8254::Pit8254;
pub use ps2::Ps2Controller;
pub use uart16550::Uart16550;
