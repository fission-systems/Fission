//! Core PC platform devices (cleanroom, pure Rust, zero unsafe).

pub mod acpi;
pub mod cmos_rtc;
pub mod hpet;
pub mod ioapic;
pub mod lapic;
pub mod pci;
pub mod pic8259;
pub mod pit8254;
pub mod ps2;
pub mod uart16550;

pub use acpi::{AcpiLayout, AcpiPmDevice, install_acpi_tables};
pub use cmos_rtc::CmosRtc;
pub use hpet::Hpet;
pub use ioapic::{IOAPIC_DEFAULT_BASE, IOAPIC_MMIO_SIZE, IoApic, IoApicDelivery};
pub use lapic::{IpiCommand, LAPIC_DEFAULT_BASE, LAPIC_MMIO_SIZE, LocalApic};
pub use pci::{PciBus, PciDeviceConfig};
pub use pic8259::DualPic8259;
pub use pit8254::Pit8254;
pub use ps2::Ps2Controller;
pub use uart16550::Uart16550;
