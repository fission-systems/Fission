//! Core PC platform devices (cleanroom, pure Rust, zero unsafe).
//!
//! Every register value, ring entry and address comes from the guest, so a
//! device checks it before use and reports the error the way its driver looks
//! for it (a status bit, a completion code, a fault interrupt). Bus masters do
//! their work in `IoDevice::service_dma`, a bounded amount per bus tick.
//!
//! The clocks share one time base, because an operating system measures one
//! with another: a cycle given to `IoDevice::tick` is one nanosecond of
//! machine time.

pub mod acpi;
pub mod ahci;
pub mod ata;
pub mod cmos_rtc;
mod dma;
pub mod fw_cfg;
pub mod hpet;
pub mod ioapic;
pub mod lapic;
pub mod nvme;
pub mod pci;
pub mod pic8259;
pub mod pit8254;
pub mod ps2;
pub mod uart16550;
pub mod vga;
pub mod virtio_blk;
pub mod virtio_mmio;
pub mod virtio_net;
pub mod xhci;

pub use acpi::{
    ACPI_PM_TIMER_PORT, ACPI_PM1A_CNT_PORT, ACPI_RESET_PORT, AcpiLayout, AcpiPmDevice,
    install_acpi_tables,
};
pub use ahci::{AHCI_DEFAULT_BASE, AHCI_MMIO_SIZE, AhciController};
pub use ata::{
    ATA_PRIMARY_BASE, ATA_PRIMARY_CTRL, ATA_PRIMARY_IRQ, AtaController, BlockBackend, MemoryDisk,
};
pub use cmos_rtc::CmosRtc;
pub use fw_cfg::{FW_CFG_DATA, FW_CFG_SELECTOR, FwCfgDevice};
pub use hpet::Hpet;
pub use ioapic::{IOAPIC_DEFAULT_BASE, IOAPIC_MMIO_SIZE, IoApic, IoApicDelivery};
pub use lapic::{LAPIC_DEFAULT_BASE, LAPIC_MMIO_SIZE, LocalApic};
pub use nvme::{NVME_DEFAULT_BASE, NVME_MMIO_SIZE, NvmeController};
pub use pci::{MsiTarget, PCIE_ECAM_BASE, PCIE_ECAM_SIZE, PciBus, PciDeviceConfig};
pub use pic8259::DualPic8259;
pub use pit8254::Pit8254;
pub use ps2::Ps2Controller;
pub use uart16550::Uart16550;
pub use vga::{VGA_TEXT_BASE, VGA_TEXT_SIZE, VgaDevice};
pub use virtio_blk::VirtioBlk;
pub use virtio_net::VirtioNet;
pub use xhci::{XHCI_DEFAULT_BASE, XHCI_MMIO_SIZE, XhciController};
