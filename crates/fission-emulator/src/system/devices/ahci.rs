//! Cleanroom AHCI / SATA HBA controller (port 0 DMA over `SystemBus`).
//!
//! Reference: Serial ATA AHCI 1.3.1 specification (generic host control
//! registers `0x00..=0x28`, port 0 registers `0x100..=0x17F`).

use std::any::Any;

use crate::system::bus::{IoDevice, IrqEvent, SystemBus};
use crate::system::devices::ata::{BlockBackend, SECTOR_SIZE};

pub const AHCI_DEFAULT_BASE: u64 = 0xFEB0_0000;
pub const AHCI_MMIO_SIZE: u64 = 0x1100;

const REG_CAP: u64 = 0x00;
const REG_GHC: u64 = 0x04;
const REG_IS: u64 = 0x08;
const REG_PI: u64 = 0x0C;
const REG_VS: u64 = 0x10;

const P0_CLB: u64 = 0x100;
const P0_CLBU: u64 = 0x104;
const P0_FB: u64 = 0x108;
const P0_FBU: u64 = 0x10C;
const P0_IS: u64 = 0x110;
const P0_IE: u64 = 0x114;
const P0_CMD: u64 = 0x118;
const P0_TFD: u64 = 0x120;
const P0_SIG: u64 = 0x124;
const P0_SSTS: u64 = 0x128;
const P0_SERR: u64 = 0x130;
const P0_CI: u64 = 0x138;

const ATA_CMD_IDENTIFY: u8 = 0xEC;
const ATA_CMD_READ_DMA_EXT: u8 = 0x25;
const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;
const ATA_CMD_FLUSH_CACHE_EXT: u8 = 0xEA;

const SATA_SIG_ATA: u32 = 0x0000_0101;

fn prdt_range_in_bounds(sector_count: u64, cur_lba: u64, len: usize) -> bool {
    if len == 0 || !len.is_multiple_of(SECTOR_SIZE) {
        return false;
    }
    let sectors = (len / SECTOR_SIZE) as u64;
    cur_lba
        .checked_add(sectors)
        .is_some_and(|end| end <= sector_count)
}

/// Single-port cleanroom AHCI controller backed by [`BlockBackend`].
pub struct AhciController {
    disk: Box<dyn BlockBackend>,
    irq_line: u8,
    ghc: u32,
    is: u32,
    clb: u64,
    fb: u64,
    p_is: u32,
    p_ie: u32,
    p_cmd: u32,
    p_tfd: u32,
    p_serr: u32,
    p_ci: u32,
    pending_irqs: Vec<IrqEvent>,
}

impl AhciController {
    pub fn new(disk: Box<dyn BlockBackend>, irq_line: u8) -> Self {
        Self {
            disk,
            irq_line,
            ghc: 0x8000_0000, // AE (AHCI Enable)
            is: 0,
            clb: 0,
            fb: 0,
            p_is: 0,
            p_ie: 0,
            p_cmd: 0,
            p_tfd: 0x0000_0050, // DRDY | DSC
            p_serr: 0,
            p_ci: 0,
            pending_irqs: Vec::new(),
        }
    }

    /// Execute any issued command slots in `PxCI` via DMA over `bus`.
    pub fn process_commands(&mut self, bus: &mut SystemBus) -> usize {
        let mut completed = 0usize;
        for slot in 0..32u32 {
            let bit = 1u32 << slot;
            if (self.p_ci & bit) == 0 {
                continue;
            }
            let hdr_addr = self.clb + u64::from(slot) * 32;
            let flags = bus.read_phys_u16(hdr_addr);
            let prdtl = bus.read_phys_u16(hdr_addr + 2);
            let ctba = bus.read_phys_u64(hdr_addr + 8);
            let is_write = (flags & (1 << 6)) != 0;

            let cfis_cmd = bus.read_phys_u8(ctba + 2);
            let lba0 = u64::from(bus.read_phys_u8(ctba + 4));
            let lba1 = u64::from(bus.read_phys_u8(ctba + 5));
            let lba2 = u64::from(bus.read_phys_u8(ctba + 6));
            let lba3 = u64::from(bus.read_phys_u8(ctba + 8));
            let lba4 = u64::from(bus.read_phys_u8(ctba + 9));
            let lba5 = u64::from(bus.read_phys_u8(ctba + 10));
            let lba =
                lba0 | (lba1 << 8) | (lba2 << 16) | (lba3 << 24) | (lba4 << 32) | (lba5 << 40);

            let mut prdbc = 0u32;
            match cfis_cmd {
                ATA_CMD_IDENTIFY if prdtl >= 1 => {
                    let dba = bus.read_phys_u64(ctba + 0x80);
                    let mut id = [0u8; SECTOR_SIZE];
                    let sectors = self.disk.sector_count();
                    id[0..2].copy_from_slice(&0x0040u16.to_le_bytes());
                    id[166..168].copy_from_slice(&(1u16 << 10).to_le_bytes()); // LBA48
                    id[200..208].copy_from_slice(&sectors.to_le_bytes());
                    if bus.write_phys_bytes(dba, &id).is_ok() {
                        prdbc = SECTOR_SIZE as u32;
                    }
                    self.p_tfd = 0x0050;
                }
                ATA_CMD_READ_DMA_EXT => {
                    let mut cur_lba = lba;
                    let mut ok = true;
                    for i in 0..u64::from(prdtl) {
                        let entry = ctba + 0x80 + i * 16;
                        let dba = bus.read_phys_u64(entry);
                        let dbc = (bus.read_phys_u32(entry + 12) & 0x003F_FFFF) + 1;
                        let len = dbc as usize;
                        if !prdt_range_in_bounds(self.disk.sector_count(), cur_lba, len) {
                            self.p_tfd = 0x0051; // ERR
                            ok = false;
                            break;
                        }
                        let mut buf = vec![0u8; len];
                        if self.disk.read_sectors(cur_lba, &mut buf).is_ok()
                            && bus.write_phys_bytes(dba, &buf).is_ok()
                        {
                            prdbc = prdbc.saturating_add(dbc);
                            cur_lba = cur_lba.saturating_add((len / SECTOR_SIZE) as u64);
                        } else {
                            self.p_tfd = 0x0051; // ERR
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        self.p_tfd = 0x0050; // DRDY | DSC (clear stale ERR)
                    }
                }
                ATA_CMD_WRITE_DMA_EXT if is_write => {
                    let mut cur_lba = lba;
                    let mut ok = true;
                    for i in 0..u64::from(prdtl) {
                        let entry = ctba + 0x80 + i * 16;
                        let dba = bus.read_phys_u64(entry);
                        let dbc = (bus.read_phys_u32(entry + 12) & 0x003F_FFFF) + 1;
                        let len = dbc as usize;
                        if !prdt_range_in_bounds(self.disk.sector_count(), cur_lba, len) {
                            self.p_tfd = 0x0051;
                            ok = false;
                            break;
                        }
                        let mut buf = vec![0u8; len];
                        if bus.read_phys_bytes(dba, &mut buf).is_ok()
                            && self.disk.write_sectors(cur_lba, &buf).is_ok()
                        {
                            prdbc = prdbc.saturating_add(dbc);
                            cur_lba = cur_lba.saturating_add((len / SECTOR_SIZE) as u64);
                        } else {
                            self.p_tfd = 0x0051;
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        self.p_tfd = 0x0050;
                    }
                }
                ATA_CMD_FLUSH_CACHE_EXT => {
                    self.p_tfd = if self.disk.flush().is_ok() {
                        0x0050
                    } else {
                        0x0051
                    };
                }
                _ => {
                    self.p_tfd = 0x0451; // ABRT | ERR
                }
            }

            bus.write_phys_u32(hdr_addr + 4, prdbc);
            self.p_ci &= !bit;
            self.p_is |= 1; // DHRS
            self.is |= 1;
            completed += 1;
        }
        if completed > 0 && (self.ghc & 0x02) != 0 && (self.p_ie & 1) != 0 {
            self.pending_irqs.push(IrqEvent {
                line: self.irq_line,
                asserted: true,
            });
        }
        completed
    }
}

impl IoDevice for AhciController {
    fn name(&self) -> &str {
        "ahci"
    }

    fn mmio_read(&mut self, offset: u64, _size: u8) -> u64 {
        u64::from(match offset {
            // 1 port (NP=0), 32 command slots (NCS=31), S64A (bit 31), ISS=Gen3 (3<<20).
            REG_CAP => (1u32 << 31) | (3 << 20) | (31 << 8),
            REG_GHC => self.ghc,
            REG_IS => self.is,
            REG_PI => 1, // Port 0 implemented.
            REG_VS => 0x0001_0301,
            P0_CLB => self.clb as u32,
            P0_CLBU => (self.clb >> 32) as u32,
            P0_FB => self.fb as u32,
            P0_FBU => (self.fb >> 32) as u32,
            P0_IS => self.p_is,
            P0_IE => self.p_ie,
            P0_CMD => self.p_cmd,
            P0_TFD => self.p_tfd,
            P0_SIG => SATA_SIG_ATA,
            // DET=3 (device present + PHY), SPD=3 (Gen3), IPM=1 (active).
            P0_SSTS => 0x0000_0133,
            P0_SERR => self.p_serr,
            P0_CI => self.p_ci,
            _ => 0,
        })
    }

    fn mmio_write(&mut self, offset: u64, _size: u8, value: u64) {
        let v = value as u32;
        match offset {
            REG_GHC => {
                if (v & 1) != 0 {
                    // HBA reset clears active commands, status, and error state.
                    self.p_ci = 0;
                    self.is = 0;
                    self.p_is = 0;
                    self.p_cmd = 0;
                    self.p_serr = 0;
                    self.p_tfd = 0x0050;
                    self.ghc = 0x8000_0000;
                } else {
                    self.ghc = (v & 0x02) | 0x8000_0000;
                }
            }
            REG_IS => {
                self.is &= !v;
                if self.is == 0 {
                    self.pending_irqs.push(IrqEvent {
                        line: self.irq_line,
                        asserted: false,
                    });
                }
            }
            P0_CLB => self.clb = (self.clb & 0xFFFF_FFFF_0000_0000) | u64::from(v & !0x3FF),
            P0_CLBU => self.clb = (self.clb & 0x0000_0000_FFFF_FFFF) | (u64::from(v) << 32),
            P0_FB => self.fb = (self.fb & 0xFFFF_FFFF_0000_0000) | u64::from(v & !0xFF),
            P0_FBU => self.fb = (self.fb & 0x0000_0000_FFFF_FFFF) | (u64::from(v) << 32),
            P0_IS => self.p_is &= !v,
            P0_IE => self.p_ie = v,
            P0_CMD => self.p_cmd = v,
            P0_SERR => self.p_serr &= !v,
            P0_CI => self.p_ci |= v,
            _ => {}
        }
    }

    fn poll_irqs(&mut self) -> Vec<IrqEvent> {
        std::mem::take(&mut self.pending_irqs)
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
    use crate::system::devices::ata::MemoryDisk;

    #[test]
    fn ahci_identify_write_and_read_dma_ext() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut ahci = AhciController::new(Box::new(MemoryDisk::new(32)), 10);
        assert_eq!(ahci.mmio_read(REG_VS, 4), 0x0001_0301);
        assert_eq!(ahci.mmio_read(P0_SIG, 4), u64::from(SATA_SIG_ATA));

        let clb = 0x1000u64;
        let ctba = 0x2000u64;
        let dma = 0x3000u64;
        ahci.mmio_write(REG_GHC, 4, 0x8000_0002);
        ahci.mmio_write(P0_IE, 4, 1);
        ahci.mmio_write(P0_CLB, 4, clb);

        // Issue IDENTIFY DEVICE.
        bus.write_phys_u16(clb + 2, 1); // PRDTL=1
        bus.write_phys_u64(clb + 8, ctba);
        bus.write_phys_u8(ctba + 2, ATA_CMD_IDENTIFY);
        bus.write_phys_u64(ctba + 0x80, dma);
        bus.write_phys_u32(ctba + 0x8C, (SECTOR_SIZE - 1) as u32);
        ahci.mmio_write(P0_CI, 4, 1);
        assert_eq!(ahci.process_commands(&mut bus), 1);
        assert_eq!(bus.read_phys_u64(dma + 200), 32);

        // Write sector 5 with 0xCD pattern.
        let pattern = vec![0xCDu8; SECTOR_SIZE];
        bus.write_phys_bytes(dma, &pattern).unwrap();
        bus.write_phys_u16(clb, 1 << 6); // write bit
        bus.write_phys_u8(ctba + 2, ATA_CMD_WRITE_DMA_EXT);
        bus.write_phys_u8(ctba + 4, 5);
        ahci.mmio_write(P0_CI, 4, 1);
        assert_eq!(ahci.process_commands(&mut bus), 1);

        // Clear buffer and read sector 5 back.
        bus.write_phys_bytes(dma, &vec![0u8; SECTOR_SIZE]).unwrap();
        bus.write_phys_u16(clb, 0);
        bus.write_phys_u8(ctba + 2, ATA_CMD_READ_DMA_EXT);
        ahci.mmio_write(P0_CI, 4, 1);
        assert_eq!(ahci.process_commands(&mut bus), 1);
        let mut out = vec![0u8; SECTOR_SIZE];
        bus.read_phys_bytes(dma, &mut out).unwrap();
        assert_eq!(out, pattern);
        assert_eq!(ahci.mmio_read(P0_TFD, 4), 0x0050);

        // Unknown opcode sets ERR; subsequent FLUSH CACHE EXT clears stale ERR back to 0x0050.
        bus.write_phys_u8(ctba + 2, 0xFE);
        ahci.mmio_write(P0_CI, 4, 1);
        assert_eq!(ahci.process_commands(&mut bus), 1);
        assert_ne!(ahci.mmio_read(P0_TFD, 4) & 1, 0);

        bus.write_phys_u8(ctba + 2, ATA_CMD_FLUSH_CACHE_EXT);
        ahci.mmio_write(P0_CI, 4, 1);
        assert_eq!(ahci.process_commands(&mut bus), 1);
        assert_eq!(ahci.mmio_read(P0_TFD, 4), 0x0050);

        // HBA reset clears stale error state and command enable bits.
        bus.write_phys_u8(ctba + 2, 0xFE);
        ahci.mmio_write(P0_CI, 4, 1);
        assert_eq!(ahci.process_commands(&mut bus), 1);
        assert_ne!(ahci.mmio_read(P0_TFD, 4) & 1, 0);
        ahci.mmio_write(REG_GHC, 4, 1);
        assert_eq!(ahci.mmio_read(P0_TFD, 4), 0x0050);
        assert_eq!(ahci.mmio_read(P0_CMD, 4), 0);
        assert_eq!(ahci.mmio_read(P0_SERR, 4), 0);
    }

    #[test]
    fn ahci_rejects_out_of_range_prdt_without_allocating() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut ahci = AhciController::new(Box::new(MemoryDisk::new(16)), 10);
        let clb = 0x1000u64;
        let ctba = 0x2000u64;
        let dma = 0x3000u64;
        ahci.mmio_write(P0_CLB, 4, clb);

        // Request a 4 MiB DMA read starting at LBA 10 on a 16-sector (8 KiB) disk.
        bus.write_phys_u16(clb + 2, 1);
        bus.write_phys_u64(clb + 8, ctba);
        bus.write_phys_u8(ctba + 2, ATA_CMD_READ_DMA_EXT);
        bus.write_phys_u8(ctba + 4, 10);
        bus.write_phys_u64(ctba + 0x80, dma);
        bus.write_phys_u32(ctba + 0x8C, 0x003F_FFFF); // 4 MiB
        ahci.mmio_write(P0_CI, 4, 1);
        assert_eq!(ahci.process_commands(&mut bus), 1);
        assert_eq!(ahci.mmio_read(P0_TFD, 4), 0x0051);
        assert_eq!(bus.read_phys_u32(clb + 4), 0);

        // Same for WRITE_DMA_EXT overflowing u64 LBA.
        bus.write_phys_u16(clb, 1 << 6);
        bus.write_phys_u8(ctba + 2, ATA_CMD_WRITE_DMA_EXT);
        bus.write_phys_u8(ctba + 4, 0xFF);
        bus.write_phys_u8(ctba + 5, 0xFF);
        bus.write_phys_u8(ctba + 6, 0xFF);
        bus.write_phys_u8(ctba + 8, 0xFF);
        bus.write_phys_u8(ctba + 9, 0xFF);
        bus.write_phys_u8(ctba + 10, 0xFF);
        bus.write_phys_u32(ctba + 0x8C, (SECTOR_SIZE - 1) as u32);
        ahci.mmio_write(P0_CI, 4, 1);
        assert_eq!(ahci.process_commands(&mut bus), 1);
        assert_eq!(ahci.mmio_read(P0_TFD, 4), 0x0051);
        assert_eq!(bus.read_phys_u32(clb + 4), 0);
    }
}
