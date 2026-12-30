//! PCI configuration mechanism #1 (`0xCF8`/`0xCFC..=0xCFF`) and PCIe ECAM
//! MMCONFIG (`0xB000_0000`, 4 KiB per function, matching ACPI `MCFG`).
//!
//! The functions are descriptors of devices wired at fixed addresses:
//! - A BAR answers the write-all-ones sizing probe and nothing else. Any other
//!   value reads back as the original address, so a driver that tries to move
//!   the window sees that it did not move.
//! - No capabilities are listed. In particular there is no MSI: the devices
//!   signal through their interrupt line only.
//! - Command is storage. Its bits do not gate the device's decoding, bus
//!   mastering or interrupts, so INTx Disable reads as 0 (not implemented).
//! - Everything else but Cache Line Size, Latency Timer and Interrupt Line is
//!   read-only, extended space included.

use std::any::Any;
use std::collections::BTreeMap;

use crate::system::bus::IoDevice;

pub const PCI_CONFIG_ADDR: u16 = 0xCF8;
pub const PCI_CONFIG_DATA: u16 = 0xCFC;
pub const PCIE_ECAM_BASE: u64 = 0xB000_0000;
/// 256 MiB covers buses `0..=255`, 32 devices × 8 functions × 4 KiB.
pub const PCIE_ECAM_SIZE: u64 = 0x1000_0000;

const CFG_COMMAND: usize = 0x04;
const CFG_BAR0: usize = 0x10;
/// I/O, memory, bus master, parity error response and SERR# enables.
const COMMAND_WRITABLE: u16 = 0x0147;

/// An x86 MSI message aimed at one local APIC (Intel SDM Vol. 3A §11.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiTarget {
    pub dest_apic_id: u8,
    pub vector: u8,
    pub level_triggered: bool,
}

impl MsiTarget {
    /// Decode a message written to `0xFEE0_0000..0xFEF0_0000`. Gives `None`
    /// for a logical destination (address bit 2) and for delivery modes other
    /// than Fixed and Lowest Priority, which carry no vector.
    pub const fn decode(addr: u64, data: u32) -> Option<Self> {
        if addr >> 20 != 0xFEE || addr & 4 != 0 || (data >> 8) & 7 > 1 {
            return None;
        }
        Some(Self {
            dest_apic_id: ((addr >> 12) & 0xFF) as u8,
            vector: (data & 0xFF) as u8,
            level_triggered: (data & (1 << 15)) != 0,
        })
    }
}

/// Configuration space state (4096 bytes, PCIe extended) for one `(bus, dev, func)` function.
#[derive(Clone, Debug)]
pub struct PciDeviceConfig {
    space: Box<[u8; 4096]>,
    /// Fixed value and size mask (e.g. `0xFFFF_F000` for 4 KiB) of each BAR.
    /// An unimplemented BAR has mask 0 and reads as 0.
    bars: [(u32, u32); 6],
}

impl PciDeviceConfig {
    pub fn new(vendor_id: u16, device_id: u16, class_code: u32, header_type: u8) -> Self {
        let mut space = Box::new([0u8; 4096]);
        space[0x00..0x02].copy_from_slice(&vendor_id.to_le_bytes());
        space[0x02..0x04].copy_from_slice(&device_id.to_le_bytes());
        space[0x09..0x0C].copy_from_slice(&class_code.to_le_bytes()[0..3]);
        space[0x0E] = header_type;
        Self {
            space,
            bars: [(0, 0); 6],
        }
    }

    /// Standard Intel i440FX-style host bridge descriptor (`00:00.0`).
    pub fn host_bridge() -> Self {
        Self::new(0x8086, 0x1237, 0x0600_00, 0x00)
    }

    /// Implement a BAR at the fixed address `value`, with the size mask that
    /// answers a sizing probe.
    pub fn set_bar(&mut self, index: usize, value: u32, size_mask: u32) {
        if let Some(bar) = self.bars.get_mut(index) {
            *bar = (value, size_mask);
            self.store_bar(index, value);
        }
    }

    pub fn set_subsystem(&mut self, vendor_id: u16, device_id: u16) {
        self.space[0x2C..0x2E].copy_from_slice(&vendor_id.to_le_bytes());
        self.space[0x2E..0x30].copy_from_slice(&device_id.to_le_bytes());
    }

    pub fn set_irq(&mut self, line: u8, pin: u8) {
        self.space[0x3C] = line;
        self.space[0x3D] = pin;
    }

    fn store_bar(&mut self, index: usize, value: u32) {
        let at = CFG_BAR0 + index * 4;
        self.space[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Power-on values, except the Interrupt Line: that is firmware's record of
    /// the board routing, and there is no firmware here to write it again.
    fn reset(&mut self) {
        for index in 0..self.bars.len() {
            self.store_bar(index, self.bars[index].0);
        }
        self.space[CFG_COMMAND..CFG_COMMAND + 2].fill(0);
        self.space[0x0C..0x0E].fill(0);
    }

    pub fn read_bytes_ext(&self, offset: usize, size: u8) -> u32 {
        let mut out = 0u32;
        for i in 0..usize::from(size.min(4)) {
            if let Some(&byte) = self.space.get(offset + i) {
                out |= u32::from(byte) << (i * 8);
            }
        }
        out
    }

    pub fn write_bytes_ext(&mut self, offset: usize, size: u8, value: u32) {
        if (CFG_BAR0..CFG_BAR0 + 24).contains(&offset) {
            if size == 4 && offset.is_multiple_of(4) {
                let index = (offset - CFG_BAR0) / 4;
                let (address, mask) = self.bars[index];
                let sizing = mask != 0 && value & mask == mask;
                self.store_bar(
                    index,
                    if sizing {
                        mask | (address & !mask)
                    } else {
                        address
                    },
                );
            }
            return;
        }
        for i in 0..usize::from(size.min(4)) {
            let byte = (value >> (i * 8)) as u8;
            let writable = match offset + i {
                CFG_COMMAND => COMMAND_WRITABLE as u8,
                0x05 => (COMMAND_WRITABLE >> 8) as u8,
                // Cache Line Size, Latency Timer, Interrupt Line.
                0x0C | 0x0D | 0x3C => 0xFF,
                _ => continue,
            };
            self.space[offset + i] = byte & writable;
        }
    }

    pub fn read_bytes(&self, offset: u8, size: u8) -> u32 {
        self.read_bytes_ext(offset as usize, size)
    }

    pub fn write_bytes(&mut self, offset: u8, size: u8, value: u32) {
        self.write_bytes_ext(offset as usize, size, value);
    }
}

/// PCI configuration bus routed at ports `0xCF8`/`0xCFC`.
pub struct PciBus {
    config_addr: u32,
    devices: BTreeMap<(u8, u8, u8), PciDeviceConfig>,
}

impl Default for PciBus {
    fn default() -> Self {
        Self::new()
    }
}

impl PciBus {
    pub fn new() -> Self {
        let mut bus = Self {
            config_addr: 0,
            devices: BTreeMap::new(),
        };
        bus.register(0, 0, 0, PciDeviceConfig::host_bridge());
        bus
    }

    pub fn register(&mut self, bus: u8, dev: u8, func: u8, cfg: PciDeviceConfig) {
        self.devices.insert((bus, dev, func), cfg);
    }

    pub fn config(&self, bus: u8, dev: u8, func: u8) -> Option<&PciDeviceConfig> {
        self.devices.get(&(bus, dev, func))
    }

    fn decode_addr(&self, port_offset: u16) -> Option<((u8, u8, u8), u8)> {
        if (self.config_addr & 0x8000_0000) == 0 {
            return None;
        }
        let bus = ((self.config_addr >> 16) & 0xFF) as u8;
        let dev = ((self.config_addr >> 11) & 0x1F) as u8;
        let func = ((self.config_addr >> 8) & 0x07) as u8;
        let reg = ((self.config_addr & 0xFC) as u8).saturating_add(port_offset as u8);
        Some(((bus, dev, func), reg))
    }
    fn decode_ecam(offset: u64) -> ((u8, u8, u8), usize) {
        let bus = ((offset >> 20) & 0xFF) as u8;
        let dev = ((offset >> 15) & 0x1F) as u8;
        let func = ((offset >> 12) & 0x07) as u8;
        let reg = (offset & 0x0FFF) as usize;
        ((bus, dev, func), reg)
    }
}

impl IoDevice for PciBus {
    fn name(&self) -> &str {
        "pci_bus"
    }

    fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
        let (bdf, reg) = Self::decode_ecam(offset);
        let Some(dev) = self.devices.get(&bdf) else {
            return u64::MAX;
        };
        let low = u64::from(dev.read_bytes_ext(reg, size));
        if size == 8 {
            low | (u64::from(dev.read_bytes_ext(reg + 4, 4)) << 32)
        } else {
            low
        }
    }

    fn mmio_write(&mut self, offset: u64, size: u8, value: u64) {
        let (bdf, reg) = Self::decode_ecam(offset);
        if let Some(dev) = self.devices.get_mut(&bdf) {
            dev.write_bytes_ext(reg, size.min(4), value as u32);
            if size == 8 {
                dev.write_bytes_ext(reg + 4, 4, (value >> 32) as u32);
            }
        }
    }

    fn pio_read(&mut self, port: u16, size: u8) -> u64 {
        if port == PCI_CONFIG_ADDR {
            return u64::from(self.config_addr);
        }
        if (PCI_CONFIG_DATA..=PCI_CONFIG_DATA + 3).contains(&port) {
            let Some((bdf, reg)) = self.decode_addr(port - PCI_CONFIG_DATA) else {
                return u64::from(u32::MAX);
            };
            return match self.devices.get(&bdf) {
                Some(dev) => u64::from(dev.read_bytes(reg, size)),
                None => u64::from(u32::MAX),
            };
        }
        0xFFFF_FFFF
    }

    fn pio_write(&mut self, port: u16, size: u8, value: u64) {
        if port == PCI_CONFIG_ADDR && size == 4 {
            self.config_addr = value as u32;
            return;
        }
        if (PCI_CONFIG_DATA..=PCI_CONFIG_DATA + 3).contains(&port)
            && let Some((bdf, reg)) = self.decode_addr(port - PCI_CONFIG_DATA)
            && let Some(dev) = self.devices.get_mut(&bdf)
        {
            dev.write_bytes(reg, size, value as u32);
        }
    }

    fn reset(&mut self) {
        self.config_addr = 0;
        self.devices.values_mut().for_each(PciDeviceConfig::reset);
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pci_probe_host_bridge_and_bar_sizing() {
        let mut pci = PciBus::new();
        let mut blk = PciDeviceConfig::new(0x1AF4, 0x1001, 0x0100_00, 0x00);
        blk.set_bar(0, 0xC001, 0xFFFF_FFC0);
        pci.register(0, 3, 0, blk);

        // Read host bridge vendor/device ID.
        pci.pio_write(PCI_CONFIG_ADDR, 4, 0x8000_0000);
        assert_eq!(pci.pio_read(PCI_CONFIG_DATA, 4), 0x1237_8086);

        // Absent slot returns all-1s.
        pci.pio_write(PCI_CONFIG_ADDR, 4, 0x8000_0800);
        assert_eq!(pci.pio_read(PCI_CONFIG_DATA, 4), 0xFFFF_FFFF);

        // Probe BAR0 size mask on 00:03.0.
        pci.pio_write(PCI_CONFIG_ADDR, 4, 0x8000_1810);
        pci.pio_write(PCI_CONFIG_DATA, 4, 0xFFFF_FFFF);
        assert_eq!(pci.pio_read(PCI_CONFIG_DATA, 4), 0xFFFF_FFC1);
        // The window cannot move, and the register says so.
        pci.pio_write(PCI_CONFIG_DATA, 4, 0xD000);
        assert_eq!(pci.pio_read(PCI_CONFIG_DATA, 4), 0xC001);
    }

    #[test]
    fn unimplemented_config_space_is_read_only() {
        let mut pci = PciBus::new();
        let mut nvme = PciDeviceConfig::new(0x1B36, 0x0010, 0x0108_02, 0x00);
        nvme.set_bar(0, 0xFEB1_0000, 0xFFFF_C000);
        nvme.set_irq(11, 1);
        pci.register(0, 4, 0, nvme);

        // ECAM address for 00:04.0 = 4 << 15 = 0x20000.
        let base = 4u64 << 15;
        for reg in (0..0x1000).step_by(4) {
            pci.mmio_write(base + reg, 4, 0xFFFF_FFFF);
        }
        // BAR1..5, the expansion ROM BAR, the capability pointer and extended
        // space do not claim to exist.
        for reg in (0x14..0x3C).step_by(4).chain((0x40..0x1000).step_by(4)) {
            assert_eq!(pci.mmio_read(base + reg, 4), 0, "register {reg:#x}");
        }
        assert_eq!(pci.mmio_read(base, 4), 0x0010_1B36);
        assert_eq!(pci.mmio_read(base + 4, 4), u64::from(COMMAND_WRITABLE));
        assert_eq!(pci.mmio_read(base + 8, 8), 0x0000_FFFF_0108_0200);
        assert_eq!(pci.mmio_read(base + 0x10, 8), 0xFFFF_C000);
        assert_eq!(pci.mmio_read(base + 0x3C, 4), 0x01FF);
        // Narrow writes change neither the flags of a BAR nor one that is not there.
        pci.mmio_write(base + 0x10, 1, 0x0F);
        pci.mmio_write(base + 0x14, 2, 0xFFFF);
        assert_eq!(pci.mmio_read(base + 0x10, 8), 0xFFFF_C000);
        // An 8-byte access covers both registers.
        pci.mmio_write(base + 0x10, 8, 0xFEB1_0000);
        assert_eq!(pci.mmio_read(base + 0x10, 4), 0xFEB1_0000);
        assert_eq!(pci.mmio_read(1 << 20, 8), u64::MAX);

        pci.reset();
        assert_eq!(pci.mmio_read(base + 4, 4), 0);
        assert_eq!(pci.mmio_read(base + 0x3C, 4), 0x01FF);
    }

    #[test]
    fn msi_message_decode_checks_the_whole_address_and_delivery_mode() {
        assert_eq!(
            MsiTarget::decode(0xFEE0_2000, 0x8141),
            Some(MsiTarget {
                dest_apic_id: 2,
                vector: 0x41,
                level_triggered: true,
            })
        );
        assert_eq!(MsiTarget::decode(0x1_FEE0_2000, 0x41), None);
        assert_eq!(MsiTarget::decode(0xFEF0_0000, 0x41), None);
        assert_eq!(MsiTarget::decode(0xFEE0_200C, 0x41), None);
        // NMI delivery.
        assert_eq!(MsiTarget::decode(0xFEE0_0000, 0x441), None);
    }
}
