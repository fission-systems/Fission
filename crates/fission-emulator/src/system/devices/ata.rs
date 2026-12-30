//! IDE / ATA PIO storage controller (primary `0x1F0..=0x1F7`, ctrl `0x3F6`, IRQ14).
//!
//! Device 0 is a disk; device 1 is absent. Supported commands are IDENTIFY
//! DEVICE, READ/WRITE SECTOR(S) in their LBA28 and LBA48 forms, and FLUSH
//! CACHE (EXT). Everything else, and CHS addressing, aborts with ERR + ABRT.
//! INTRQ follows the PIO protocols: once per sector offered to or taken from
//! the host, and once for every command that ends without data.

use std::any::Any;

use crate::system::bus::{IoDevice, IrqEvent};
use crate::system::devices::dma::{IrqPin, on_disk};

pub const ATA_PRIMARY_BASE: u16 = 0x1F0;
pub const ATA_PRIMARY_CTRL: u16 = 0x3F6;
pub const ATA_PRIMARY_IRQ: u8 = 14;
pub const SECTOR_SIZE: usize = 512;

const SR_ERR: u8 = 1 << 0;
const SR_DRQ: u8 = 1 << 3;
const SR_DSC: u8 = 1 << 4;
const SR_DRDY: u8 = 1 << 6;
const SR_BSY: u8 = 1 << 7;

const ER_ABRT: u8 = 1 << 2;
const ER_IDNF: u8 = 1 << 4;
const ER_UNC: u8 = 1 << 6;

const CTL_NIEN: u8 = 1 << 1;
const CTL_SRST: u8 = 1 << 2;
const CTL_HOB: u8 = 1 << 7;

/// Device register bits: 28-bit LBA addressing, and device 1 selected.
const DEV_LBA: u8 = 1 << 6;
const DEV_ONE: u8 = 1 << 4;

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
        let start = usize::try_from(lba)
            .ok()
            .and_then(|lba| lba.checked_mul(SECTOR_SIZE))
            .ok_or("LBA overflow")?;
        let end = start.checked_add(buf.len()).ok_or("read overflow")?;
        if end > self.bytes.len() {
            return Err("read past end of disk");
        }
        buf.copy_from_slice(&self.bytes[start..end]);
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, data: &[u8]) -> Result<(), &'static str> {
        let start = usize::try_from(lba)
            .ok()
            .and_then(|lba| lba.checked_mul(SECTOR_SIZE))
            .ok_or("LBA overflow")?;
        let end = start.checked_add(data.len()).ok_or("write overflow")?;
        if end > self.bytes.len() {
            return Err("write past end of disk");
        }
        self.bytes[start..end].copy_from_slice(data);
        Ok(())
    }
}

/// IDENTIFY DEVICE data (ATA8-ACS) for a 512-byte-sector disk. `dma` adds the
/// DMA modes, which only the AHCI port can use.
pub(super) fn identify_data(sectors: u64, dma: bool) -> [u8; SECTOR_SIZE] {
    let mut words = [0u16; SECTOR_SIZE / 2];
    let mut text = |first: usize, len: usize, value: &str| {
        // Space-padded ASCII, first character in the high byte of each word.
        let mut chars = value.bytes().chain(std::iter::repeat(b' '));
        for word in &mut words[first..first + len] {
            *word = u16::from_be_bytes([chars.next().unwrap_or(0), chars.next().unwrap_or(0)]);
        }
    };
    text(10, 10, "FISSION-0001");
    text(23, 4, "1.0");
    text(27, 20, "FISSION VIRTUAL DISK");

    let lba28 = sectors.min(0x0FFF_FFFF) as u32;
    words[0] = 0x0040; // Fixed disk.
    words[47] = 0x8000; // READ/WRITE MULTIPLE not supported.
    words[49] = (1 << 9) | (u16::from(dma) << 8); // LBA, DMA.
    words[50] = 1 << 14;
    words[53] = (1 << 1) | (u16::from(dma) << 2); // Words 64..=70 and 88 are valid.
    words[60] = lba28 as u16;
    words[61] = (lba28 >> 16) as u16;
    words[64] = 0b11; // PIO modes 3 and 4.
    words[65..=68].fill(120); // Cycle times in ns.
    if dma {
        words[63] = 0b111; // Multiword DMA modes 0..=2.
        words[88] = 0x3F | (1 << 13); // Ultra DMA modes 0..=5, mode 5 selected.
    }
    words[80] = 0x01F0; // ATA/ATAPI-4 through ATA8-ACS.
    // LBA48, FLUSH CACHE and FLUSH CACHE EXT, supported and enabled.
    words[83] = (1 << 14) | (1 << 13) | (1 << 12) | (1 << 10);
    words[84] = 1 << 14;
    words[86] = (1 << 13) | (1 << 12) | (1 << 10);
    words[87] = 1 << 14;
    for (i, word) in words[100..104].iter_mut().enumerate() {
        *word = (sectors >> (16 * i)) as u16;
    }

    let mut data = [0u8; SECTOR_SIZE];
    for (bytes, word) in data.chunks_exact_mut(2).zip(words) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    data
}

/// A register with the previous value the 48-bit commands also use.
#[derive(Clone, Copy, Debug, Default)]
struct HobReg {
    current: u8,
    previous: u8,
}

impl HobReg {
    fn write(&mut self, value: u8) {
        self.previous = self.current;
        self.current = value;
    }
}

/// Sectors still to move through the data port after the one in the buffer.
#[derive(Clone, Copy, Debug)]
enum Transfer {
    /// The buffer holds IDENTIFY data or the last sector of a read.
    Read { lba: u64, left: u32 },
    /// The buffer is being filled for `lba`.
    Write { lba: u64, left: u32 },
}

/// Volatile state, all of which a reset clears.
#[derive(Debug)]
struct AtaState {
    error: u8,
    status: u8,
    count: HobReg,
    lba: [HobReg; 3],
    device: u8,
    control: u8,
    /// The device's interrupt condition; the pin also needs nIEN clear.
    intrq: bool,
    transfer: Option<Transfer>,
    buffer: [u8; SECTOR_SIZE],
    /// Bytes of `buffer` moved through the data port.
    pos: usize,
}

impl AtaState {
    /// Register values after a power-on or software reset (the ATA signature).
    fn reset() -> Self {
        let one = HobReg {
            current: 1,
            previous: 0,
        };
        Self {
            error: 1, // Diagnostic passed.
            status: SR_DRDY | SR_DSC,
            count: one,
            lba: [one, HobReg::default(), HobReg::default()],
            device: 0,
            control: 0,
            intrq: false,
            transfer: None,
            buffer: [0; SECTOR_SIZE],
            pos: 0,
        }
    }
}

/// Cleanroom single-drive ATA PIO controller (LBA28 + LBA48 + IDENTIFY).
pub struct AtaController {
    base_port: u16,
    ctrl_port: u16,
    irq: IrqPin,
    disk: Box<dyn BlockBackend>,
    state: AtaState,
}

impl AtaController {
    pub fn primary(disk: Box<dyn BlockBackend>) -> Self {
        Self {
            base_port: ATA_PRIMARY_BASE,
            ctrl_port: ATA_PRIMARY_CTRL,
            irq: IrqPin::new(ATA_PRIMARY_IRQ),
            disk,
            state: AtaState::reset(),
        }
    }

    fn device_one(&self) -> bool {
        (self.state.device & DEV_ONE) != 0
    }

    fn update_irq(&mut self) {
        let enabled = (self.state.control & CTL_NIEN) == 0 && !self.device_one();
        self.irq.set(self.state.intrq && enabled);
    }

    fn read_status(&self) -> u8 {
        if self.device_one() {
            // Device 0 answers for the absent device 1.
            0
        } else if (self.state.control & CTL_SRST) != 0 {
            SR_BSY
        } else {
            self.state.status
        }
    }

    /// End the command: no data to move, interrupt.
    fn end(&mut self, error: u8) {
        self.state.transfer = None;
        self.state.error = error;
        self.state.status = SR_DRDY | SR_DSC | if error == 0 { 0 } else { SR_ERR };
        self.state.intrq = true;
    }

    /// Offer the sector in the buffer to the host.
    fn offer_buffer(&mut self, transfer: Transfer) {
        self.state.transfer = Some(transfer);
        self.state.pos = 0;
        self.state.error = 0;
        self.state.status = SR_DRDY | SR_DSC | SR_DRQ;
    }

    fn read_next(&mut self, lba: u64, left: u32) {
        if self.disk.read_sectors(lba, &mut self.state.buffer).is_err() {
            self.end(ER_UNC);
            return;
        }
        self.offer_buffer(Transfer::Read { lba, left });
        self.state.intrq = true;
    }

    fn exec_command(&mut self, command: u8) {
        self.state.intrq = false;
        let extended = matches!(command, 0x24 | 0x34);
        let byte = |reg: HobReg| u64::from(reg.current);
        let hob = |reg: HobReg| u64::from(reg.previous);
        let [low, mid, high] = self.state.lba;
        let mut lba = byte(low) | (byte(mid) << 8) | (byte(high) << 16);
        let mut count = u32::from(self.state.count.current);
        if extended {
            lba |= (hob(low) << 24) | (hob(mid) << 32) | (hob(high) << 40);
            count |= u32::from(self.state.count.previous) << 8;
        } else {
            lba |= u64::from(self.state.device & 0x0F) << 24;
        }
        if count == 0 {
            count = if extended { 0x1_0000 } else { 0x100 };
        }
        match command {
            0xEC => {
                self.state.buffer = identify_data(self.disk.sector_count(), false);
                self.offer_buffer(Transfer::Read { lba: 0, left: 0 });
                self.state.intrq = true;
            }
            0x20 | 0x24 | 0x30 | 0x34 if (self.state.device & DEV_LBA) == 0 => self.end(ER_ABRT),
            0x20 | 0x24 | 0x30 | 0x34 if !on_disk(self.disk.as_ref(), lba, u64::from(count)) => {
                self.end(ER_IDNF);
            }
            0x20 | 0x24 => self.read_next(lba, count - 1),
            // The first sector of a write is requested without an interrupt.
            0x30 | 0x34 => self.offer_buffer(Transfer::Write {
                lba,
                left: count - 1,
            }),
            0xE7 | 0xEA => {
                let error = if self.disk.flush().is_ok() {
                    0
                } else {
                    ER_ABRT
                };
                self.end(error);
            }
            _ => self.end(ER_ABRT),
        }
    }

    /// The host has moved the whole buffer.
    fn buffer_done(&mut self) {
        match self.state.transfer {
            Some(Transfer::Read { left: 0, .. }) => {
                // The last sector was announced when it was offered.
                self.state.transfer = None;
                self.state.status = SR_DRDY | SR_DSC;
            }
            Some(Transfer::Read { lba, left }) => self.read_next(lba + 1, left - 1),
            Some(Transfer::Write { lba, left }) => {
                if self.disk.write_sectors(lba, &self.state.buffer).is_err() {
                    self.end(ER_ABRT);
                } else if left == 0 {
                    self.end(0);
                } else {
                    self.offer_buffer(Transfer::Write {
                        lba: lba + 1,
                        left: left - 1,
                    });
                    self.state.intrq = true;
                }
            }
            None => {}
        }
    }

    /// Move one 16-bit word through the data port.
    fn data_word(&mut self, write: Option<[u8; 2]>) -> [u8; 2] {
        let pos = self.state.pos;
        let word = match (self.state.transfer, write) {
            (Some(Transfer::Read { .. }), None) => {
                [self.state.buffer[pos], self.state.buffer[pos + 1]]
            }
            (Some(Transfer::Write { .. }), Some(word)) => {
                self.state.buffer[pos..pos + 2].copy_from_slice(&word);
                word
            }
            _ => return [0, 0],
        };
        self.state.pos += 2;
        if self.state.pos == SECTOR_SIZE {
            self.buffer_done();
        }
        word
    }
}

impl IoDevice for AtaController {
    fn name(&self) -> &str {
        "ata_pio"
    }

    fn pio_read(&mut self, port: u16, size: u8) -> u64 {
        if port == self.ctrl_port {
            // Alternate Status leaves INTRQ alone.
            return u64::from(self.read_status());
        }
        let hob = (self.state.control & CTL_HOB) != 0;
        let task_file = |reg: HobReg| if hob { reg.previous } else { reg.current };
        let value = match port.wrapping_sub(self.base_port) {
            0 => {
                // A 32-bit access is two cycles on the 16-bit data register.
                let mut value = 0u64;
                for i in 0..u32::from(size.div_ceil(2)) {
                    value |= u64::from(u16::from_le_bytes(self.data_word(None))) << (16 * i);
                }
                self.update_irq();
                return value;
            }
            1 => self.state.error,
            2 => task_file(self.state.count),
            reg @ 3..=5 => task_file(self.state.lba[usize::from(reg - 3)]),
            6 => self.state.device | 0xA0,
            7 => {
                let status = self.read_status();
                self.state.intrq = false;
                self.update_irq();
                status
            }
            _ => 0xFF,
        };
        u64::from(value)
    }

    fn pio_write(&mut self, port: u16, size: u8, value: u64) {
        let byte = value as u8;
        if port == self.ctrl_port {
            if (byte & CTL_SRST) != 0 {
                self.state = AtaState::reset();
            }
            self.state.control = byte;
            self.update_irq();
            return;
        }
        if (self.state.control & CTL_SRST) != 0 {
            return;
        }
        // Any command block write returns register reads to the current values.
        self.state.control &= !CTL_HOB;
        match port.wrapping_sub(self.base_port) {
            0 => {
                for word in
                    value.to_le_bytes()[..usize::from(size.next_multiple_of(2))].chunks_exact(2)
                {
                    self.data_word(Some([word[0], word[1]]));
                }
            }
            2 => self.state.count.write(byte),
            reg @ 3..=5 => self.state.lba[usize::from(reg - 3)].write(byte),
            6 => self.state.device = byte,
            7 if !self.device_one() => self.exec_command(byte),
            _ => {}
        }
        self.update_irq();
    }

    fn reset(&mut self) {
        self.state = AtaState::reset();
        self.update_irq();
    }

    fn poll_irqs(&mut self) -> Vec<IrqEvent> {
        self.irq.take_events()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}
