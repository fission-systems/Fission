//! PCI configuration mechanism #1 (`0xCF8` address, `0xCFC..=0xCFF` data).

use std::any::Any;
use std::collections::BTreeMap;

use crate::system::bus::IoDevice;

pub const PCI_CONFIG_ADDR: u16 = 0xCF8;
pub const PCI_CONFIG_DATA: u16 = 0xCFC;

/// Configuration space state (256 bytes, legacy PCI) for one `(bus, dev, func)` function.
#[derive(Clone, Debug)]
pub struct PciDeviceConfig {
    space: [u8; 256],
    /// Writable size mask for each of the 6 BARs (e.g. `0xFFFF_F000` for a 4 KiB MMIO BAR).
    bar_masks: [u32; 6],
}

impl PciDeviceConfig {
    pub fn new(vendor_id: u16, device_id: u16, class_code: u32, header_type: u8) -> Self {
        let mut space = [0u8; 256];
        space[0x00..0x02].copy_from_slice(&vendor_id.to_le_bytes());
        space[0x02..0x04].copy_from_slice(&device_id.to_le_bytes());
        space[0x09..0x0C].copy_from_slice(&class_code.to_le_bytes()[0..3]);
        space[0x0E] = header_type;
        Self {
            space,
            bar_masks: [0; 6],
        }
    }

    /// Standard Intel i440FX-style host bridge descriptor (`00:00.0`).
    pub fn host_bridge() -> Self {
        Self::new(0x8086, 0x1237, 0x0600_00, 0x00)
    }

    /// Configure a BAR's initial value and size mask (standard PCI write-all-1s sizing).
    pub fn set_bar(&mut self, index: usize, initial: u32, writable_mask: u32) {
        if index >= 6 {
            return;
        }
        let off = 0x10 + index * 4;
        self.space[off..off + 4].copy_from_slice(&initial.to_le_bytes());
        self.bar_masks[index] = writable_mask;
    }

    pub fn set_subsystem(&mut self, vendor_id: u16, device_id: u16) {
        self.space[0x2C..0x2E].copy_from_slice(&vendor_id.to_le_bytes());
        self.space[0x2E..0x30].copy_from_slice(&device_id.to_le_bytes());
    }

    pub fn set_irq(&mut self, line: u8, pin: u8) {
        self.space[0x3C] = line;
        self.space[0x3D] = pin;
    }

    pub fn read_bytes(&self, offset: u8, size: u8) -> u32 {
        let off = offset as usize;
        let mut out = 0u32;
        for i in 0..usize::from(size) {
            if off + i < 256 {
                out |= u32::from(self.space[off + i]) << (i * 8);
            }
        }
        out
    }

    pub fn write_bytes(&mut self, offset: u8, size: u8, value: u32) {
        let off = offset as usize;
        if (0x10..0x28).contains(&off) && size == 4 && off.is_multiple_of(4) {
            let idx = (off - 0x10) / 4;
            let mask = self.bar_masks[idx];
            if mask != 0 {
                let flags = self.read_bytes(offset, 4) & !mask;
                let updated = (value & mask) | flags;
                self.space[off..off + 4].copy_from_slice(&updated.to_le_bytes());
                return;
            }
        }
        for i in 0..usize::from(size) {
            let pos = off + i;
            // Vendor ID, device ID, class code, and header type are read-only.
            if pos >= 0x04
                && pos != 0x08
                && !(0x09..=0x0B).contains(&pos)
                && pos != 0x0E
                && pos < 256
            {
                self.space[pos] = ((value >> (i * 8)) & 0xFF) as u8;
            }
        }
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
}

impl IoDevice for PciBus {
    fn name(&self) -> &str {
        "pci_bus"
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
        pci.pio_write(PCI_CONFIG_DATA, 4, 0xD000);
        assert_eq!(pci.pio_read(PCI_CONFIG_DATA, 4), 0xD001);
    }
}
