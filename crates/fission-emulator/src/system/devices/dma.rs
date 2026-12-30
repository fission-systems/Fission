//! Plumbing shared by the bus-master devices: the interrupt pin, 32-bit
//! register access, scatter-gather lists and resumable disk transfers.
//!
//! Nothing here allocates in proportion to a guest-supplied length. Data moves
//! through a page-sized buffer, and a transfer larger than one service call's
//! budget continues on the next call.

use crate::system::bus::{BusError, IrqEvent, PhysMemory};
use crate::system::devices::ata::{BlockBackend, SECTOR_SIZE};

/// Bytes a device moves in one [`crate::system::bus::IoDevice::service_dma`].
pub(super) const SERVICE_BYTES: u32 = 1 << 20;

/// Budget charged for a command on top of its data, which bounds how many
/// commands one service call completes.
pub(super) const COMMAND_COST: u32 = 1 << 14;

const COPY_SECTORS: usize = 8;

/// Interrupt output of a device. Reports level changes to the bus.
#[derive(Debug)]
pub(super) struct IrqPin {
    line: u8,
    level: bool,
    events: Vec<IrqEvent>,
}

impl IrqPin {
    pub(super) fn new(line: u8) -> Self {
        Self {
            line,
            level: false,
            events: Vec::new(),
        }
    }

    pub(super) fn set(&mut self, level: bool) {
        if level != self.level {
            self.level = level;
            self.events.push(IrqEvent {
                line: self.line,
                asserted: level,
            });
        }
    }

    pub(super) fn take_events(&mut self) -> Vec<IrqEvent> {
        std::mem::take(&mut self.events)
    }
}

/// Read a block of 32-bit registers with any access size.
pub(super) fn read_dwords(offset: u64, size: u8, read: impl Fn(u64) -> u32) -> u64 {
    let aligned = offset & !3;
    let shift = (offset & 3) * 8;
    let mut value = u64::from(read(aligned)) >> shift;
    if (offset & 3) + u64::from(size) > 4 {
        value |= u64::from(read(aligned + 4)) << (32 - shift);
    }
    value
}

/// Write a block of 32-bit registers. Narrower or misaligned writes are not
/// defined for these register files and are ignored.
pub(super) fn write_dwords(offset: u64, size: u8, value: u64, mut write: impl FnMut(u64, u32)) {
    if !offset.is_multiple_of(4) {
        return;
    }
    if size >= 4 {
        write(offset, value as u32);
    }
    if size == 8 {
        write(offset + 4, (value >> 32) as u32);
    }
}

/// Replace the low half of a 64-bit address register.
pub(super) fn set_low(reg: &mut u64, value: u32) {
    *reg = (*reg & !u64::from(u32::MAX)) | u64::from(value);
}

/// Replace the high half of a 64-bit address register.
pub(super) fn set_high(reg: &mut u64, value: u32) {
    *reg = (*reg & u64::from(u32::MAX)) | (u64::from(value) << 32);
}

/// Address of `offset` bytes into a guest structure at `base`.
pub(super) fn guest_addr(base: u64, offset: u64) -> Result<u64, BusError> {
    base.checked_add(offset).ok_or(BusError::InvalidRange {
        start: base,
        len: offset,
    })
}

/// Guest memory segments of one transfer, consumed front to back.
#[derive(Debug, Default)]
pub(super) struct SgList {
    segments: Vec<(u64, u32)>,
    index: usize,
    /// Bytes of `segments[index]` already consumed.
    offset: u32,
}

impl SgList {
    pub(super) fn new(segments: Vec<(u64, u32)>) -> Self {
        Self {
            segments,
            index: 0,
            offset: 0,
        }
    }

    /// Bytes left in the list.
    pub(super) fn remaining(&self) -> u64 {
        let total: u64 = self.segments[self.index..]
            .iter()
            .map(|&(_, len)| u64::from(len))
            .sum();
        total - u64::from(self.offset)
    }

    /// Remove the last byte of the list and return its address.
    pub(super) fn take_last_byte(&mut self) -> Option<Result<u64, BusError>> {
        while let Some((_, 0)) = self.segments.last() {
            self.segments.pop();
        }
        let (addr, len) = self.segments.last_mut()?;
        *len -= 1;
        Some(guest_addr(*addr, u64::from(*len)))
    }

    /// Next contiguous piece of at most `max` bytes, `max` being non-zero.
    fn next_piece(&mut self, max: usize) -> Result<(u64, usize), BusError> {
        while let Some(&(addr, len)) = self.segments.get(self.index) {
            let left = len - self.offset;
            if left == 0 {
                self.index += 1;
                self.offset = 0;
                continue;
            }
            let piece = left.min(u32::try_from(max).unwrap_or(u32::MAX));
            let at = guest_addr(addr, u64::from(self.offset))?;
            self.offset += piece;
            return Ok((at, piece as usize));
        }
        Err(BusError::UnmappedRange { addr: 0, size: max })
    }

    /// Fill `buf` from guest memory.
    pub(super) fn read(&mut self, mem: &PhysMemory, buf: &mut [u8]) -> Result<(), BusError> {
        let mut done = 0;
        while done < buf.len() {
            let (addr, len) = self.next_piece(buf.len() - done)?;
            mem.read_bytes(addr, &mut buf[done..done + len])?;
            done += len;
        }
        Ok(())
    }

    /// Store `data` to guest memory.
    pub(super) fn write(&mut self, mem: &mut PhysMemory, data: &[u8]) -> Result<(), BusError> {
        let mut done = 0;
        while done < data.len() {
            let (addr, len) = self.next_piece(data.len() - done)?;
            mem.write_bytes(addr, &data[done..done + len])?;
            done += len;
        }
        Ok(())
    }
}

/// Why a [`DiskTransfer`] stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TransferError {
    /// The guest's segments are not DMA-able memory.
    Memory,
    /// The backing disk failed.
    Disk,
}

/// Sectors on their way between a disk and guest memory.
#[derive(Debug)]
pub(super) struct DiskTransfer {
    sg: SgList,
    lba: u64,
    sectors: u32,
    to_disk: bool,
}

impl DiskTransfer {
    /// The caller has checked the sectors against the disk size and the length
    /// of `sg`.
    pub(super) fn new(sg: SgList, lba: u64, sectors: u32, to_disk: bool) -> Self {
        Self {
            sg,
            lba,
            sectors,
            to_disk,
        }
    }

    /// Move sectors until the transfer or `budget` (in bytes) runs out.
    /// Returns whether the transfer is complete.
    pub(super) fn run(
        &mut self,
        disk: &mut dyn BlockBackend,
        mem: &mut PhysMemory,
        budget: &mut u32,
    ) -> Result<bool, TransferError> {
        let mut page = [0u8; COPY_SECTORS * SECTOR_SIZE];
        while self.sectors > 0 && *budget > 0 {
            let count = self.sectors.min(COPY_SECTORS as u32);
            let buf = &mut page[..count as usize * SECTOR_SIZE];
            if self.to_disk {
                self.sg.read(mem, buf).map_err(|_| TransferError::Memory)?;
                disk.write_sectors(self.lba, buf)
                    .map_err(|_| TransferError::Disk)?;
            } else {
                disk.read_sectors(self.lba, buf)
                    .map_err(|_| TransferError::Disk)?;
                self.sg.write(mem, buf).map_err(|_| TransferError::Memory)?;
            }
            self.lba += u64::from(count);
            self.sectors -= count;
            *budget = budget.saturating_sub(buf.len() as u32);
        }
        Ok(self.sectors == 0)
    }
}

/// Whether `[lba, lba + sectors)` lies on `disk`.
pub(super) fn on_disk(disk: &dyn BlockBackend, lba: u64, sectors: u64) -> bool {
    lba.checked_add(sectors)
        .is_some_and(|end| end <= disk.sector_count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sg_list_crosses_segments_and_reports_a_short_list() {
        let mut mem = PhysMemory::with_ram(0x1000);
        mem.write_bytes(0x100, b"abcdef").unwrap();
        mem.write_bytes(0x200, b"ghi").unwrap();
        let mut sg = SgList::new(vec![(0x100, 6), (0x300, 0), (0x200, 3), (0x400, 0)]);
        assert_eq!(sg.remaining(), 9);
        assert_eq!(sg.take_last_byte(), Some(Ok(0x202)));
        let mut buf = [0u8; 5];
        sg.read(&mem, &mut buf).unwrap();
        assert_eq!(&buf, b"abcde");
        assert_eq!(sg.remaining(), 3);
        sg.write(&mut mem, b"XYZ").unwrap();
        assert_eq!(mem.read_u16(0x105).unwrap() as u8, b'X');
        assert_eq!(&mem.read_u32(0x200).unwrap().to_le_bytes()[..3], b"YZi");
        assert!(sg.read(&mem, &mut buf[..1]).is_err());

        assert_eq!(SgList::default().take_last_byte(), None);
        let mut wrapping = SgList::new(vec![(u64::MAX, 4)]);
        assert!(matches!(wrapping.take_last_byte(), Some(Err(_))));
        assert!(wrapping.write(&mut mem, &[0; 2]).is_err());
    }

    #[test]
    fn register_access_splits_and_shifts() {
        let regs = |offset: u64| 0x1111_1111u32.wrapping_mul(offset as u32 / 4 + 1);
        assert_eq!(read_dwords(4, 4, regs), 0x2222_2222);
        assert_eq!(read_dwords(0, 8, regs), 0x2222_2222_1111_1111);
        assert_eq!(read_dwords(2, 2, regs) & 0xFFFF, 0x1111);
        assert_eq!(read_dwords(2, 4, regs) & 0xFFFF_FFFF, 0x2222_1111);
        let mut writes = Vec::new();
        write_dwords(8, 8, 0x2_0000_0001, |off, v| writes.push((off, v)));
        write_dwords(8, 2, 7, |off, v| writes.push((off, v)));
        write_dwords(9, 4, 7, |off, v| writes.push((off, v)));
        assert_eq!(writes, [(8, 1), (12, 2)]);
    }
}
