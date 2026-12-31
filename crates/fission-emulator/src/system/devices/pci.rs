//! PCI configuration mechanism #1 (`0xCF8`/`0xCFC..=0xCFF`) and PCIe ECAM
//! MMCONFIG (`0xB000_0000`, 4 KiB per function, matching ACPI `MCFG`).

use std::any::Any;
use std::collections::BTreeMap;

use crate::system::bus::IoDevice;

pub const PCI_CONFIG_ADDR: u16 = 0xCF8;
pub const PCI_CONFIG_DATA: u16 = 0xCFC;
pub const PCIE_ECAM_BASE: u64 = 0xB000_0000;
/// 256 MiB covers buses `0..=255`, 32 devices × 8 functions × 4 KiB.
pub const PCIE_ECAM_SIZE: u64 = 0x1000_0000;
pub const PCI_CAP_ID_MSI: u8 = 0x05;

/// Decoded x86 MSI interrupt target derived from Intel SDM Vol. 3A §10.11.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiTarget {
    pub dest_apic_id: u8,
    pub vector: u8,
    pub level_triggered: bool,
}

impl MsiTarget {
    /// Decode an x86 APIC MSI write (`addr` in `0xFEE0_0000..0xFEF0_0000`).
    pub const fn decode(addr: u64, data: u32) -> Option<Self> {
        if (addr & 0xFFF0_0000) != 0xFEE0_0000 {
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
    /// Writable size mask for each of the 6 BARs (e.g. `0xFFFF_F000` for a 4 KiB MMIO BAR).
    bar_masks: [u32; 6],
    msi_cap_offset: Option<u8>,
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
            bar_masks: [0; 6],
            msi_cap_offset: None,
        }
    }

    /// Standard Intel i440FX-style host bridge descriptor (`00:00.0`).
    pub fn host_bridge() -> Self {
        Self::new(0x8086, 0x1237, 0x0600_00, 0x00)
    }

    /// Attach a 64-bit-capable MSI capability at `offset` (e.g. `0x40`).
    pub fn add_msi_cap(&mut self, offset: u8) {
        let off = offset as usize;
        if off + 16 > 256 || !off.is_multiple_of(4) {
            return;
        }
        // Status register Capabilities List bit (offset 0x06 bit 4).
        let status = u16::from_le_bytes([self.space[0x06], self.space[0x07]]) | (1 << 4);
        self.space[0x06..0x08].copy_from_slice(&status.to_le_bytes());
        self.space[0x34] = offset; // Capabilities Pointer
        self.space[off] = PCI_CAP_ID_MSI;
        self.space[off + 1] = 0x00; // Next Pointer = end
        // Message Control: 64-bit address capable (bit 7).
        self.space[off + 2..off + 4].copy_from_slice(&(1u16 << 7).to_le_bytes());
        self.msi_cap_offset = Some(offset);
    }

    /// Decode the currently configured MSI target if MSI is enabled (bit 0 of Message Control).
    pub fn msi_target(&self) -> Option<MsiTarget> {
        let off = self.msi_cap_offset? as usize;
        let ctrl = u16::from_le_bytes([self.space[off + 2], self.space[off + 3]]);
        if (ctrl & 1) == 0 {
            return None;
        }
        let addr_lo = u32::from_le_bytes(self.space[off + 4..off + 8].try_into().ok()?);
        let addr_hi = u32::from_le_bytes(self.space[off + 8..off + 12].try_into().ok()?);
        let data = u16::from_le_bytes(self.space[off + 12..off + 14].try_into().ok()?);
        MsiTarget::decode(
            u64::from(addr_lo) | (u64::from(addr_hi) << 32),
            u32::from(data),
        )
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

    pub fn read_bytes_ext(&self, offset: usize, size: u8) -> u32 {
        let mut out = 0u32;
        for i in 0..usize::from(size) {
            if offset + i < 4096 {
                out |= u32::from(self.space[offset + i]) << (i * 8);
            }
        }
        out
    }

    pub fn write_bytes_ext(&mut self, offset: usize, size: u8, value: u32) {
        for i in 0..usize::from(size) {
            let pos = offset + i;
            if pos >= 4096 {
                break;
            }
            // Vendor ID, device ID, class code, and header type are read-only.
            if pos < 0x04 || pos == 0x08 || (0x09..=0x0B).contains(&pos) || pos == 0x0E {
                continue;
            }
            let byte = ((value >> (i * 8)) & 0xFF) as u8;
            // BAR0..=BAR5: enforce per-byte writable mask so unimplemented BARs
            // (`mask == 0`) remain hardwired to 0 and flag bits stay immutable.
            if (0x10..0x28).contains(&pos) {
                let idx = (pos - 0x10) / 4;
                let byte_shift = ((pos - 0x10) % 4) * 8;
                let bmask = ((self.bar_masks[idx] >> byte_shift) & 0xFF) as u8;
                if bmask != 0 {
                    self.space[pos] = (self.space[pos] & !bmask) | (byte & bmask);
                }
                continue;
            }
            self.space[pos] = byte;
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
        match self.devices.get(&bdf) {
            Some(dev) => u64::from(dev.read_bytes_ext(reg, size.min(4))),
            None => crate::system::bus::width_mask(size.min(4)),
        }
    }

    fn mmio_write(&mut self, offset: u64, size: u8, value: u64) {
        let (bdf, reg) = Self::decode_ecam(offset);
        if let Some(dev) = self.devices.get_mut(&bdf) {
            dev.write_bytes_ext(reg, size.min(4), value as u32);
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

        // Unimplemented BAR1 must stay hardwired to 0 on write-all-1s probes
        // (both legacy PIO and sub-dword writes), and BAR0 flags stay immutable.
        pci.pio_write(PCI_CONFIG_ADDR, 4, 0x8000_1814);
        pci.pio_write(PCI_CONFIG_DATA, 4, 0xFFFF_FFFF);
        assert_eq!(pci.pio_read(PCI_CONFIG_DATA, 4), 0);
        pci.mmio_write((3u64 << 15) + 0x10, 1, 0x00);
        assert_eq!(pci.mmio_read((3u64 << 15) + 0x10, 4), 0xD001);
        pci.mmio_write((3u64 << 15) + 0x14, 2, 0xFFFF);
        assert_eq!(pci.mmio_read((3u64 << 15) + 0x14, 4), 0);
    }

    #[test]
    fn pcie_ecam_extended_space_and_msi_capability_decode() {
        let mut pci = PciBus::new();
        let mut nvme = PciDeviceConfig::new(0x1B36, 0x0010, 0x0108_02, 0x00);
        nvme.add_msi_cap(0x40);
        pci.register(0, 4, 0, nvme);

        // ECAM address for 00:04.0 = 4 << 15 = 0x20000.
        let bdf_off = 4u64 << 15;
        assert_eq!(pci.mmio_read(bdf_off, 4), 0x0010_1B36);
        assert_eq!(pci.mmio_read(5u64 << 15, 1), 0xFF);
        assert_eq!(pci.mmio_read(5u64 << 15, 2), 0xFFFF);

        // Extended PCIe register at offset 0x100 is shared and writable.
        pci.mmio_write(bdf_off + 0x100, 4, 0xABCD_1234);
        assert_eq!(pci.mmio_read(bdf_off + 0x100, 4), 0xABCD_1234);

        // Configure and enable 64-bit MSI via ECAM at cap offset 0x40.
        pci.mmio_write(bdf_off + 0x44, 4, 0xFEE0_2000); // dest APIC ID = 2
        pci.mmio_write(bdf_off + 0x48, 4, 0);
        pci.mmio_write(bdf_off + 0x4C, 2, 0x0041); // vector 0x41
        let ctrl = pci.mmio_read(bdf_off + 0x42, 2);
        pci.mmio_write(bdf_off + 0x42, 2, ctrl | 1); // enable MSI

        let target = pci.config(0, 4, 0).unwrap().msi_target().unwrap();
        assert_eq!(target.dest_apic_id, 2);
        assert_eq!(target.vector, 0x41);
        assert!(!target.level_triggered);
    }
}
