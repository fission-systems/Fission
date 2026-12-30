//! IDE / ATA PIO storage controller (primary `0x1F0..=0x1F7`, ctrl `0x3F6`, IRQ14).

use std::any::Any;
use std::collections::VecDeque;

use crate::system::bus::{IoDevice, IrqEvent};

pub const ATA_PRIMARY_BASE: u16 = 0x1F0;
pub const ATA_PRIMARY_CTRL: u16 = 0x3F6;
pub const ATA_PRIMARY_IRQ: u8 = 14;
pub const SECTOR_SIZE: usize = 512;

const SR_ERR: u8 = 1 << 0;
const SR_DRQ: u8 = 1 << 3;
const SR_DSC: u8 = 1 << 4;
const SR_DRDY: u8 = 1 << 6;

/// Abstract 512-byte sector block device backend shared by ATA and VirtIO-blk.
pub trait BlockBackend: Send {
    fn sector_count(&self) -> u64;
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), &'static str>;
    fn write_sectors(&mut self, lba: u64, data: &[u8]) -> Result<(), &'static str>;
    fn flush(&mut self) -> Result<(), &'static str> {
        Ok(())
    }
}

/// Simple in-memory block disk image (suitable for tests and RAM disks).
#[derive(Clone, Debug)]
pub struct MemoryDisk {
    bytes: Vec<u8>,
}

impl MemoryDisk {
    pub fn new(sectors: u64) -> Self {
        Self {
            bytes: vec![0u8; sectors as usize * SECTOR_SIZE],
        }
    }

    pub fn from_bytes(mut bytes: Vec<u8>) -> Self {
        let rem = bytes.len() % SECTOR_SIZE;
        if rem != 0 {
            bytes.resize(bytes.len() + (SECTOR_SIZE - rem), 0);
        }
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl BlockBackend for MemoryDisk {
    fn sector_count(&self) -> u64 {
        (self.bytes.len() / SECTOR_SIZE) as u64
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        let start = (lba as usize)
            .checked_mul(SECTOR_SIZE)
            .ok_or("LBA overflow")?;
        let end = start.checked_add(buf.len()).ok_or("read overflow")?;
        if end > self.bytes.len() {
            return Err("read past end of disk");
        }
        buf.copy_from_slice(&self.bytes[start..end]);
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, data: &[u8]) -> Result<(), &'static str> {
        let start = (lba as usize)
            .checked_mul(SECTOR_SIZE)
            .ok_or("LBA overflow")?;
        let end = start.checked_add(data.len()).ok_or("write overflow")?;
        if end > self.bytes.len() {
            return Err("write past end of disk");
        }
        self.bytes[start..end].copy_from_slice(data);
        Ok(())
    }
}

/// Cleanroom single-drive ATA PIO controller (LBA28 + LBA48 + IDENTIFY).
pub struct AtaController {
    base_port: u16,
    ctrl_port: u16,
    irq_line: u8,
    disk: Box<dyn BlockBackend>,
    error: u8,
    status: u8,
    sector_count: u16,
    sector_count_prev: u8,
    lba_low: u8,
    lba_mid: u8,
    lba_high: u8,
    lba_low_prev: u8,
    lba_mid_prev: u8,
    lba_high_prev: u8,
    drive_head: u8,
    control: u8,
    read_fifo: VecDeque<u16>,
    write_buf: Vec<u16>,
    write_target_lba: u64,
    write_target_words: usize,
    pending_irqs: Vec<IrqEvent>,
}

impl AtaController {
    pub fn primary(disk: Box<dyn BlockBackend>) -> Self {
        Self {
            base_port: ATA_PRIMARY_BASE,
            ctrl_port: ATA_PRIMARY_CTRL,
            irq_line: ATA_PRIMARY_IRQ,
            disk,
            error: 0,
            status: SR_DRDY | SR_DSC,
            sector_count: 0,
            sector_count_prev: 0,
            lba_low: 0,
            lba_mid: 0,
            lba_high: 0,
            lba_low_prev: 0,
            lba_mid_prev: 0,
            lba_high_prev: 0,
            drive_head: 0xE0,
            control: 0,
            read_fifo: VecDeque::new(),
            write_buf: Vec::new(),
            write_target_lba: 0,
            write_target_words: 0,
            pending_irqs: Vec::new(),
        }
    }

    fn raise_irq(&mut self) {
        if (self.control & 0x02) == 0 {
            self.pending_irqs.push(IrqEvent {
                line: self.irq_line,
                asserted: true,
            });
        }
    }

    fn lba28(&self) -> u64 {
        u64::from(self.lba_low)
            | (u64::from(self.lba_mid) << 8)
            | (u64::from(self.lba_high) << 16)
            | (u64::from(self.drive_head & 0x0F) << 24)
    }

    fn lba48(&self) -> u64 {
        u64::from(self.lba_low)
            | (u64::from(self.lba_mid) << 8)
            | (u64::from(self.lba_high) << 16)
            | (u64::from(self.lba_low_prev) << 24)
            | (u64::from(self.lba_mid_prev) << 32)
            | (u64::from(self.lba_high_prev) << 40)
    }

    fn count28(&self) -> u64 {
        let c = self.sector_count & 0xFF;
        if c == 0 { 256 } else { u64::from(c) }
    }

    fn count48(&self) -> u64 {
        let c = u64::from(self.sector_count & 0xFF) | (u64::from(self.sector_count_prev) << 8);
        if c == 0 { 65536 } else { c }
    }

    fn exec_identify(&mut self) {
        let mut words = [0u16; 256];
        words[0] = 0x0040; // Fixed disk.
        let sectors = self.disk.sector_count();
        let lba28_cap = sectors.min(0x0FFF_FFFF) as u32;
        words[49] = 1 << 9; // LBA supported.
        words[60] = lba28_cap as u16;
        words[61] = (lba28_cap >> 16) as u16;
        words[83] = 1 << 10; // LBA48 supported.
        words[100] = sectors as u16;
        words[101] = (sectors >> 16) as u16;
        words[102] = (sectors >> 32) as u16;
        words[103] = (sectors >> 48) as u16;
        self.read_fifo.clear();
        self.read_fifo.extend(words);
        self.status = SR_DRDY | SR_DSC | SR_DRQ;
        self.error = 0;
        self.raise_irq();
    }

    fn range_in_bounds(&self, lba: u64, count: u64) -> bool {
        count > 0
            && lba
                .checked_add(count)
                .is_some_and(|end| end <= self.disk.sector_count())
    }

    fn exec_read(&mut self, lba: u64, count: u64) {
        if !self.range_in_bounds(lba, count) {
            self.status = SR_DRDY | SR_ERR;
            self.error = 0x10; // IDNF
            self.raise_irq();
            return;
        }
        let mut buf = vec![0u8; count as usize * SECTOR_SIZE];
        if self.disk.read_sectors(lba, &mut buf).is_err() {
            self.status = SR_DRDY | SR_ERR;
            self.error = 0x10; // IDNF
            self.raise_irq();
            return;
        }
        self.read_fifo.clear();
        for pair in buf.chunks_exact(2) {
            self.read_fifo
                .push_back(u16::from_le_bytes([pair[0], pair[1]]));
        }
        self.status = SR_DRDY | SR_DSC | SR_DRQ;
        self.error = 0;
        self.raise_irq();
    }

    fn exec_write_start(&mut self, lba: u64, count: u64) {
        if !self.range_in_bounds(lba, count) {
            self.status = SR_DRDY | SR_ERR;
            self.error = 0x10; // IDNF
            self.raise_irq();
            return;
        }
        self.write_buf.clear();
        self.write_target_lba = lba;
        self.write_target_words = count as usize * (SECTOR_SIZE / 2);
        self.status = SR_DRDY | SR_DSC | SR_DRQ;
        self.error = 0;
    }

    fn exec_command(&mut self, cmd: u8) {
        match cmd {
            0xEC => self.exec_identify(),
            0x20 => {
                let (lba, cnt) = (self.lba28(), self.count28());
                self.exec_read(lba, cnt);
            }
            0x24 => {
                let (lba, cnt) = (self.lba48(), self.count48());
                self.exec_read(lba, cnt);
            }
            0x30 => {
                let (lba, cnt) = (self.lba28(), self.count28());
                self.exec_write_start(lba, cnt);
            }
            0x34 => {
                let (lba, cnt) = (self.lba48(), self.count48());
                self.exec_write_start(lba, cnt);
            }
            0xE7 | 0xEA => {
                let _ = self.disk.flush();
                self.status = SR_DRDY | SR_DSC;
                self.error = 0;
                self.raise_irq();
            }
            _ => {
                self.status = SR_DRDY | SR_ERR;
                self.error = 0x04; // ABRT
            }
        }
    }
}

impl IoDevice for AtaController {
    fn name(&self) -> &str {
        "ata_pio"
    }

    fn pio_read(&mut self, port: u16, _size: u8) -> u64 {
        if port == self.ctrl_port {
            return u64::from(self.status);
        }
        let Some(off) = port.checked_sub(self.base_port) else {
            return 0xFFFF;
        };
        match off {
            0 => {
                let word = self.read_fifo.pop_front().unwrap_or(0);
                if self.read_fifo.is_empty() && self.write_target_words == 0 {
                    self.status &= !SR_DRQ;
                }
                u64::from(word)
            }
            1 => u64::from(self.error),
            2 => u64::from(self.sector_count & 0xFF),
            3 => u64::from(self.lba_low),
            4 => u64::from(self.lba_mid),
            5 => u64::from(self.lba_high),
            6 => u64::from(self.drive_head),
            7 => {
                // Reading Status clears pending IRQ.
                self.pending_irqs.push(IrqEvent {
                    line: self.irq_line,
                    asserted: false,
                });
                u64::from(self.status)
            }
            _ => 0xFF,
        }
    }

    fn pio_write(&mut self, port: u16, _size: u8, value: u64) {
        if port == self.ctrl_port {
            self.control = (value & 0xFF) as u8;
            return;
        }
        let Some(off) = port.checked_sub(self.base_port) else {
            return;
        };
        let b = (value & 0xFF) as u8;
        match off {
            0 => {
                if self.write_target_words > 0 {
                    self.write_buf.push(value as u16);
                    if self.write_buf.len() >= self.write_target_words {
                        let mut bytes = Vec::with_capacity(self.write_buf.len() * 2);
                        for &w in &self.write_buf {
                            bytes.extend_from_slice(&w.to_le_bytes());
                        }
                        if self
                            .disk
                            .write_sectors(self.write_target_lba, &bytes)
                            .is_err()
                        {
                            self.status = SR_DRDY | SR_ERR;
                            self.error = 0x10;
                        } else {
                            self.status = SR_DRDY | SR_DSC;
                            self.error = 0;
                        }
                        self.write_buf.clear();
                        self.write_target_words = 0;
                        self.raise_irq();
                    }
                }
            }
            1 => {}
            2 => {
                self.sector_count_prev = (self.sector_count & 0xFF) as u8;
                self.sector_count = u16::from(b);
            }
            3 => {
                self.lba_low_prev = self.lba_low;
                self.lba_low = b;
            }
            4 => {
                self.lba_mid_prev = self.lba_mid;
                self.lba_mid = b;
            }
            5 => {
                self.lba_high_prev = self.lba_high;
                self.lba_high = b;
            }
            6 => self.drive_head = b,
            7 => self.exec_command(b),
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

    #[test]
    fn ata_identify_write_and_read_sector() {
        let mut ata = AtaController::primary(Box::new(MemoryDisk::new(16)));
        ata.pio_write(ATA_PRIMARY_BASE + 7, 1, 0xEC);
        assert_ne!(ata.pio_read(ATA_PRIMARY_BASE + 7, 1) & u64::from(SR_DRQ), 0);
        let mut id = [0u16; 256];
        for slot in &mut id {
            *slot = ata.pio_read(ATA_PRIMARY_BASE, 2) as u16;
        }
        assert_eq!(id[60], 16);

        // Write 1 sector at LBA 3.
        ata.pio_write(ATA_PRIMARY_BASE + 6, 1, 0xE0);
        ata.pio_write(ATA_PRIMARY_BASE + 2, 1, 1);
        ata.pio_write(ATA_PRIMARY_BASE + 3, 1, 3);
        ata.pio_write(ATA_PRIMARY_BASE + 4, 1, 0);
        ata.pio_write(ATA_PRIMARY_BASE + 5, 1, 0);
        ata.pio_write(ATA_PRIMARY_BASE + 7, 1, 0x30);
        for i in 0..256u64 {
            ata.pio_write(ATA_PRIMARY_BASE, 2, 0xA000 + i);
        }
        assert_eq!(
            ata.poll_irqs().last(),
            Some(&IrqEvent {
                line: ATA_PRIMARY_IRQ,
                asserted: true
            })
        );

        // Read it back.
        ata.pio_write(ATA_PRIMARY_BASE + 2, 1, 1);
        ata.pio_write(ATA_PRIMARY_BASE + 3, 1, 3);
        ata.pio_write(ATA_PRIMARY_BASE + 7, 1, 0x20);
        assert_eq!(ata.pio_read(ATA_PRIMARY_BASE, 2), 0xA000);
        assert_eq!(ata.pio_read(ATA_PRIMARY_BASE, 2), 0xA001);
    }

    #[test]
    fn ata_rejects_out_of_range_lba48_without_allocating() {
        let mut ata = AtaController::primary(Box::new(MemoryDisk::new(16)));
        // LBA48 READ EXT with count=0 (65536 sectors = 32 MiB) on a 16-sector disk.
        ata.pio_write(ATA_PRIMARY_BASE + 2, 1, 0);
        ata.pio_write(ATA_PRIMARY_BASE + 2, 1, 0);
        ata.pio_write(ATA_PRIMARY_BASE + 7, 1, 0x24);
        assert_ne!(ata.pio_read(ATA_PRIMARY_BASE + 7, 1) & u64::from(SR_ERR), 0);
        assert_eq!(ata.pio_read(ATA_PRIMARY_BASE + 1, 1), 0x10); // IDNF

        // LBA48 WRITE EXT with count=0 also fails immediately without entering DRQ.
        ata.pio_write(ATA_PRIMARY_BASE + 7, 1, 0x34);
        let status = ata.pio_read(ATA_PRIMARY_BASE + 7, 1);
        assert_ne!(status & u64::from(SR_ERR), 0);
        assert_eq!(status & u64::from(SR_DRQ), 0);
        assert_eq!(ata.pio_read(ATA_PRIMARY_BASE + 1, 1), 0x10); // IDNF
    }
}
