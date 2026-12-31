//! Cleanroom NVMe 1.4 MMIO controller (Admin queue pair + 1 I/O queue pair).
//!
//! Reference: NVM Express Base Specification 1.4 (controller registers
//! `0x00..=0x37`, SQ/CQ doorbells starting at `0x1000`).
//!
//! The controller has one 512-byte-sector namespace, uses 4 KiB pages, PRPs
//! only, and the interrupt pin only. Admin commands: Identify, Create and
//! Delete I/O queue, and the Number of Queues feature. NVM commands: Flush,
//! Read, Write. Anything else completes with an error status. Asynchronous
//! events are not implemented, so an invalid doorbell value is ignored.
//!
//! Enabling the controller with an unsupported configuration sets `CSTS.CFS`
//! instead of `CSTS.RDY`; an admin queue outside RAM sets it on first use.

use std::any::Any;

use crate::system::bus::{BusError, IoDevice, IrqEvent, PhysMemory};
use crate::system::devices::ata::{BlockBackend, SECTOR_SIZE};
use crate::system::devices::dma::{
    COMMAND_COST, DiskTransfer, IrqPin, SERVICE_BYTES, SgList, TransferError, guest_addr, on_disk,
    read_dwords, set_high, set_low, write_dwords,
};

pub const NVME_DEFAULT_BASE: u64 = 0xFEB1_0000;
pub const NVME_MMIO_SIZE: u64 = 0x2000;

const REG_CAP_LO: u64 = 0x00;
const REG_CAP_HI: u64 = 0x04;
const REG_VS: u64 = 0x08;
const REG_INTMS: u64 = 0x0C;
const REG_INTMC: u64 = 0x10;
const REG_CC: u64 = 0x14;
const REG_CSTS: u64 = 0x1C;
const REG_AQA: u64 = 0x24;
const REG_ASQ_LO: u64 = 0x28;
const REG_ASQ_HI: u64 = 0x2C;
const REG_ACQ_LO: u64 = 0x30;
const REG_ACQ_HI: u64 = 0x34;

const DB_SQ0_TAIL: u64 = 0x1000;
const DB_CQ0_HEAD: u64 = 0x1004;
const DB_SQ1_TAIL: u64 = 0x1008;
const DB_CQ1_HEAD: u64 = 0x100C;

const CC_EN: u32 = 1 << 0;
/// Command set selected and memory page size: only 0 (NVM, 4 KiB) works.
const CC_CSS_MPS: u32 = (0x7 << 4) | (0xF << 7);
const CC_SHN: u32 = 0x3 << 14;

const CSTS_RDY: u32 = 1 << 0;
const CSTS_CFS: u32 = 1 << 1;
const CSTS_SHST_COMPLETE: u32 = 2 << 2;

/// Largest I/O queue, in entries (`CAP.MQES` + 1).
const MAX_IO_QUEUE: u32 = 64;
/// Maximum data transfer size exponent: 2^5 pages.
const MDTS: u8 = 5;
const PAGE_SIZE: usize = 4096;
const MAX_TRANSFER: u32 = (PAGE_SIZE as u32) << MDTS;

/// EUI-64 of namespace 1, locally administered.
const NAMESPACE_EUI64: [u8; 8] = [0x02, 0x46, 0x49, 0x53, 0x53, 0x00, 0x00, 0x01];

// Status codes: status code type in bits 10:8, status code in bits 7:0.
const INVALID_OPCODE: u16 = 0x001;
const INVALID_FIELD: u16 = 0x002;
const DATA_TRANSFER_ERROR: u16 = 0x004;
const INTERNAL_ERROR: u16 = 0x006;
const INVALID_NAMESPACE: u16 = 0x00B;
const INVALID_PRP_OFFSET: u16 = 0x013;
const LBA_OUT_OF_RANGE: u16 = 0x080;
const INVALID_COMPLETION_QUEUE: u16 = 0x100;
const INVALID_QUEUE_ID: u16 = 0x101;
const INVALID_QUEUE_SIZE: u16 = 0x102;
const INVALID_INTERRUPT_VECTOR: u16 = 0x108;
const INVALID_QUEUE_DELETION: u16 = 0x10C;
const WRITE_FAULT: u16 = 0x280;
const UNRECOVERED_READ: u16 = 0x281;

#[derive(Clone, Copy, Debug, Default)]
struct SubmissionQueue {
    base: u64,
    /// Entries; 0 when the queue does not exist.
    size: u32,
    head: u32,
    tail: u32,
}

impl SubmissionQueue {
    fn ring(&mut self, value: u32) {
        if value < self.size {
            self.tail = value;
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct CompletionQueue {
    base: u64,
    /// Entries; 0 when the queue does not exist.
    size: u32,
    head: u32,
    tail: u32,
    phase: bool,
    interrupt: bool,
}

impl CompletionQueue {
    fn new(base: u64, size: u32, interrupt: bool) -> Self {
        Self {
            base,
            size,
            head: 0,
            tail: 0,
            phase: true,
            interrupt,
        }
    }

    /// Entries posted that the host has not consumed yet.
    fn pending(&self) -> u32 {
        if self.tail >= self.head {
            self.tail - self.head
        } else {
            self.size - self.head + self.tail
        }
    }

    fn has_room(&self) -> bool {
        self.pending() + 1 < self.size
    }

    fn ring(&mut self, value: u32) {
        if value >= self.size {
            return;
        }
        // The head cannot pass the tail.
        let consumed = if value >= self.head {
            value - self.head
        } else {
            self.size - self.head + value
        };
        if consumed <= self.pending() {
            self.head = value;
        }
    }
}

/// Submission queue entry fields the controller uses.
#[derive(Clone, Copy, Debug)]
struct Sqe {
    cdw0: u32,
    nsid: u32,
    prp1: u64,
    prp2: u64,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
}

impl Sqe {
    fn fetch(mem: &PhysMemory, addr: u64) -> Result<Self, BusError> {
        let mut raw = [0u8; 64];
        mem.read_bytes(addr, &mut raw)?;
        let dword = |i: usize| {
            u32::from_le_bytes([raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]])
        };
        let qword = |i: usize| u64::from(dword(i)) | (u64::from(dword(i + 1)) << 32);
        Ok(Self {
            cdw0: dword(0),
            nsid: dword(1),
            prp1: qword(6),
            prp2: qword(8),
            cdw10: dword(10),
            cdw11: dword(11),
            cdw12: dword(12),
        })
    }

    fn opcode(&self) -> u8 {
        self.cdw0 as u8
    }

    fn cid(&self) -> u16 {
        (self.cdw0 >> 16) as u16
    }

    /// Fused operations and scatter-gather lists are not supported.
    fn is_plain(&self) -> bool {
        self.cdw0 & 0xC300 == 0
    }
}

/// An I/O command whose data is still moving.
#[derive(Debug)]
struct ActiveIo {
    cid: u16,
    transfer: DiskTransfer,
    to_disk: bool,
}

/// State a controller reset (`CC.EN` 1 to 0) clears.
#[derive(Debug, Default)]
struct Enabled {
    int_mask: u32,
    csts: u32,
    asq: SubmissionQueue,
    acq: CompletionQueue,
    io_sq: SubmissionQueue,
    io_cq: CompletionQueue,
    active: Option<ActiveIo>,
}

/// Cleanroom NVMe 1.4 controller supporting Admin + I/O queue 1 over [`BlockBackend`].
pub struct NvmeController {
    disk: Box<dyn BlockBackend>,
    irq: IrqPin,
    cc: u32,
    aqa: u32,
    asq_base: u64,
    acq_base: u64,
    state: Enabled,
}

impl NvmeController {
    pub fn new(disk: Box<dyn BlockBackend>, irq_line: u8) -> Self {
        Self {
            disk,
            irq: IrqPin::new(irq_line),
            cc: 0,
            aqa: 0,
            asq_base: 0,
            acq_base: 0,
            state: Enabled::default(),
        }
    }

    fn ready(&self) -> bool {
        self.state.csts & (CSTS_RDY | CSTS_CFS) == CSTS_RDY
    }

    /// The pin is high while an interrupting queue has unconsumed entries.
    fn update_irq(&mut self) {
        let wanted = [&self.state.acq, &self.state.io_cq]
            .iter()
            .any(|cq| cq.interrupt && cq.pending() != 0);
        self.irq.set(wanted && self.state.int_mask & 1 == 0);
    }

    fn write_cc(&mut self, value: u32) {
        let was_enabled = self.cc & CC_EN != 0;
        self.cc = value;
        if value & CC_EN == 0 {
            if was_enabled {
                self.state = Enabled::default();
            }
        } else if !was_enabled {
            self.state = Enabled::default();
            let sq_size = (self.aqa & 0xFFF) + 1;
            let cq_size = ((self.aqa >> 16) & 0xFFF) + 1;
            self.state.asq.base = self.asq_base;
            self.state.asq.size = sq_size;
            self.state.acq = CompletionQueue::new(self.acq_base, cq_size, true);
            self.state.csts = if value & CC_CSS_MPS == 0 {
                CSTS_RDY
            } else {
                CSTS_CFS
            };
        }
        // Commands complete in order, so a shutdown is done as soon as the disk
        // has written what it holds back.
        self.state.csts &= !CSTS_SHST_COMPLETE;
        if value & CC_SHN != 0 {
            if self.disk.flush().is_err() {
                self.fatal();
            }
            self.state.csts |= CSTS_SHST_COMPLETE;
        }
    }

    fn fatal(&mut self) {
        self.state.csts |= CSTS_CFS;
        self.state.active = None;
    }

    /// Post a completion entry. The caller checked that the queue has room.
    fn post_cqe(&mut self, mem: &mut PhysMemory, admin: bool, cid: u16, result: Result<u32, u16>) {
        let (cq, sq, sq_id) = if admin {
            (&mut self.state.acq, &self.state.asq, 0u16)
        } else {
            (&mut self.state.io_cq, &self.state.io_sq, 1)
        };
        let (dw0, status) = match result {
            Ok(dw0) => (dw0, 0),
            Err(status) => (0, status),
        };
        let mut entry = [0u8; 16];
        entry[0..4].copy_from_slice(&dw0.to_le_bytes());
        entry[8..10].copy_from_slice(&(sq.head as u16).to_le_bytes());
        entry[10..12].copy_from_slice(&sq_id.to_le_bytes());
        entry[12..14].copy_from_slice(&cid.to_le_bytes());
        entry[14..16].copy_from_slice(&((status << 1) | u16::from(cq.phase)).to_le_bytes());
        let stored = guest_addr(cq.base, u64::from(cq.tail) * 16)
            .and_then(|addr| mem.write_bytes(addr, &entry));
        if stored.is_err() {
            self.fatal();
            return;
        }
        cq.tail += 1;
        if cq.tail == cq.size {
            cq.tail = 0;
            cq.phase = !cq.phase;
        }
    }

    /// Fetch the next entry of a submission queue whose completion has room.
    fn next_command(&mut self, mem: &PhysMemory, admin: bool) -> Option<Sqe> {
        let (sq, cq) = if admin {
            (&mut self.state.asq, &self.state.acq)
        } else {
            (&mut self.state.io_sq, &self.state.io_cq)
        };
        if sq.head == sq.tail || !cq.has_room() {
            return None;
        }
        let fetched =
            guest_addr(sq.base, u64::from(sq.head) * 64).and_then(|addr| Sqe::fetch(mem, addr));
        sq.head = (sq.head + 1) % sq.size;
        match fetched {
            Ok(sqe) => Some(sqe),
            Err(_) => {
                self.fatal();
                None
            }
        }
    }

    fn admin_command(&mut self, mem: &mut PhysMemory, sqe: &Sqe) -> Result<u32, u16> {
        if !sqe.is_plain() {
            return Err(INVALID_FIELD);
        }
        let qid = sqe.cdw10 & 0xFFFF;
        match sqe.opcode() {
            // Delete I/O Submission Queue.
            0x00 => {
                if qid != 1 || self.state.io_sq.size == 0 {
                    return Err(INVALID_QUEUE_ID);
                }
                self.state.io_sq = SubmissionQueue::default();
                Ok(0)
            }
            // Create I/O Submission Queue.
            0x01 => {
                if sqe.cdw11 >> 16 != 1 || self.state.io_cq.size == 0 {
                    return Err(INVALID_COMPLETION_QUEUE);
                }
                let size = self.check_queue(mem, sqe, self.state.io_sq.size, 64)?;
                self.state.io_sq = SubmissionQueue {
                    base: sqe.prp1,
                    size,
                    head: 0,
                    tail: 0,
                };
                Ok(0)
            }
            // Delete I/O Completion Queue.
            0x04 => {
                if qid != 1 || self.state.io_cq.size == 0 {
                    return Err(INVALID_QUEUE_ID);
                }
                if self.state.io_sq.size != 0 {
                    return Err(INVALID_QUEUE_DELETION);
                }
                self.state.io_cq = CompletionQueue::default();
                Ok(0)
            }
            // Create I/O Completion Queue.
            0x05 => {
                if sqe.cdw11 >> 16 != 0 {
                    return Err(INVALID_INTERRUPT_VECTOR);
                }
                let size = self.check_queue(mem, sqe, self.state.io_cq.size, 16)?;
                self.state.io_cq = CompletionQueue::new(sqe.prp1, size, sqe.cdw11 & 2 != 0);
                Ok(0)
            }
            0x06 => self.identify(mem, sqe),
            // Set/Get Features, Number of Queues: one of each (0's based).
            0x09 | 0x0A if sqe.cdw10 & 0xFF == 0x07 => Ok(0),
            0x09 | 0x0A => Err(INVALID_FIELD),
            _ => Err(INVALID_OPCODE),
        }
    }

    /// Validate a Create I/O Queue command and return the queue size.
    fn check_queue(
        &self,
        mem: &PhysMemory,
        sqe: &Sqe,
        existing: u32,
        entry_bytes: u32,
    ) -> Result<u32, u16> {
        let size = (sqe.cdw10 >> 16) + 1;
        if sqe.cdw10 & 0xFFFF != 1 || existing != 0 {
            return Err(INVALID_QUEUE_ID);
        }
        if !(2..=MAX_IO_QUEUE).contains(&size) {
            return Err(INVALID_QUEUE_SIZE);
        }
        // CAP.CQR: queues must be physically contiguous.
        if sqe.cdw11 & 1 == 0 {
            return Err(INVALID_FIELD);
        }
        if !sqe.prp1.is_multiple_of(PAGE_SIZE as u64) {
            return Err(INVALID_PRP_OFFSET);
        }
        if !mem.is_ram(sqe.prp1, u64::from(size * entry_bytes)) {
            return Err(DATA_TRANSFER_ERROR);
        }
        Ok(size)
    }

    fn identify(&self, mem: &mut PhysMemory, sqe: &Sqe) -> Result<u32, u16> {
        let mut data = [0u8; PAGE_SIZE];
        match sqe.cdw10 & 0xFF {
            // Namespace.
            0x00 => {
                if sqe.nsid != 1 {
                    return Err(INVALID_NAMESPACE);
                }
                let sectors = self.disk.sector_count().to_le_bytes();
                data[0..8].copy_from_slice(&sectors); // NSZE
                data[8..16].copy_from_slice(&sectors); // NCAP
                data[16..24].copy_from_slice(&sectors); // NUSE
                data[120..128].copy_from_slice(&NAMESPACE_EUI64);
                data[130] = 9; // LBAF 0: LBADS = 9 (512 bytes).
            }
            // Controller.
            0x01 => {
                data[0..2].copy_from_slice(&0x1B36u16.to_le_bytes()); // PCI VID
                data[4..24].copy_from_slice(b"FISSIONNVME000000001");
                data[24..64].copy_from_slice(b"Fission Cleanroom NVMe 1.4              ");
                data[64..72].copy_from_slice(b"00000100");
                data[77] = MDTS;
                data[80..84].copy_from_slice(&0x0001_0400u32.to_le_bytes()); // VER 1.4
                data[512] = 0x66; // SQES min=64B max=64B
                data[513] = 0x44; // CQES min=16B max=16B
                data[516..520].copy_from_slice(&1u32.to_le_bytes()); // NN = 1
            }
            // Active namespace IDs greater than NSID.
            0x02 => {
                if sqe.nsid >= 0xFFFF_FFFE {
                    return Err(INVALID_NAMESPACE);
                }
                data[0] = u8::from(sqe.nsid == 0);
            }
            // Namespace identification descriptors: one EUI-64.
            0x03 => {
                if sqe.nsid != 1 {
                    return Err(INVALID_NAMESPACE);
                }
                data[0] = 1;
                data[1] = 8;
                data[4..12].copy_from_slice(&NAMESPACE_EUI64);
            }
            _ => return Err(INVALID_FIELD),
        }
        prp_list(mem, sqe, PAGE_SIZE as u32)?
            .write(mem, &data)
            .map_err(|_| DATA_TRANSFER_ERROR)?;
        Ok(0)
    }

    /// Start an NVM command. `Ok(None)` means it is already done.
    fn io_command(&mut self, mem: &PhysMemory, sqe: &Sqe) -> Result<Option<ActiveIo>, u16> {
        if !sqe.is_plain() {
            return Err(INVALID_FIELD);
        }
        let to_disk = match sqe.opcode() {
            0x00 if matches!(sqe.nsid, 1 | u32::MAX) => {
                return match self.disk.flush() {
                    Ok(()) => Ok(None),
                    Err(_) => Err(INTERNAL_ERROR),
                };
            }
            0x01 => true,
            0x00 | 0x02 => false,
            _ => return Err(INVALID_OPCODE),
        };
        if sqe.nsid != 1 {
            return Err(INVALID_NAMESPACE);
        }
        let lba = u64::from(sqe.cdw10) | (u64::from(sqe.cdw11) << 32);
        let sectors = (sqe.cdw12 & 0xFFFF) + 1;
        let bytes = sectors * SECTOR_SIZE as u32;
        if bytes > MAX_TRANSFER {
            return Err(INVALID_FIELD);
        }
        if !on_disk(self.disk.as_ref(), lba, u64::from(sectors)) {
            return Err(LBA_OUT_OF_RANGE);
        }
        Ok(Some(ActiveIo {
            cid: sqe.cid(),
            transfer: DiskTransfer::new(prp_list(mem, sqe, bytes)?, lba, sectors, to_disk),
            to_disk,
        }))
    }

    /// Run one command, or continue the active one. Returns whether there may
    /// be more to do.
    fn step(&mut self, mem: &mut PhysMemory, budget: &mut u32) -> bool {
        if let Some(io) = &mut self.state.active {
            let result = match io.transfer.run(self.disk.as_mut(), mem, budget) {
                Ok(false) => return false,
                Ok(true) => Ok(0),
                Err(TransferError::Memory) => Err(DATA_TRANSFER_ERROR),
                Err(TransferError::Disk) if io.to_disk => Err(WRITE_FAULT),
                Err(TransferError::Disk) => Err(UNRECOVERED_READ),
            };
            let cid = io.cid;
            self.state.active = None;
            self.post_cqe(mem, false, cid, result);
            return true;
        }
        *budget = budget.saturating_sub(COMMAND_COST);
        if let Some(sqe) = self.next_command(mem, true) {
            let result = self.admin_command(mem, &sqe);
            self.post_cqe(mem, true, sqe.cid(), result);
            return true;
        }
        let Some(sqe) = self.next_command(mem, false) else {
            return false;
        };
        match self.io_command(mem, &sqe) {
            Ok(Some(io)) => self.state.active = Some(io),
            Ok(None) => self.post_cqe(mem, false, sqe.cid(), Ok(0)),
            Err(status) => self.post_cqe(mem, false, sqe.cid(), Err(status)),
        }
        true
    }

    fn read_reg32(&self, offset: u64) -> u32 {
        match offset {
            // MQES=63 (64 entries), CQR=1, TO=10 (5 s).
            REG_CAP_LO => (MAX_IO_QUEUE - 1) | (1 << 16) | (10 << 24),
            // CSS=NVM (bit 37), doorbell stride 0, 4 KiB pages only.
            REG_CAP_HI => 1 << 5,
            REG_VS => 0x0001_0400, // NVMe 1.4
            REG_INTMS | REG_INTMC => self.state.int_mask,
            REG_CC => self.cc,
            REG_CSTS => self.state.csts,
            REG_AQA => self.aqa,
            REG_ASQ_LO => self.asq_base as u32,
            REG_ASQ_HI => (self.asq_base >> 32) as u32,
            REG_ACQ_LO => self.acq_base as u32,
            REG_ACQ_HI => (self.acq_base >> 32) as u32,
            _ => 0,
        }
    }

    fn write_reg32(&mut self, offset: u64, value: u32) {
        match offset {
            REG_INTMS => self.state.int_mask |= value,
            REG_INTMC => self.state.int_mask &= !value,
            REG_CC => self.write_cc(value),
            REG_AQA => self.aqa = value & 0x0FFF_0FFF,
            REG_ASQ_LO => set_low(&mut self.asq_base, value & !0xFFF),
            REG_ASQ_HI => set_high(&mut self.asq_base, value),
            REG_ACQ_LO => set_low(&mut self.acq_base, value & !0xFFF),
            REG_ACQ_HI => set_high(&mut self.acq_base, value),
            // Doorbells of a queue that does not exist (size 0) do nothing.
            DB_SQ0_TAIL => self.state.asq.ring(value & 0xFFFF),
            DB_CQ0_HEAD => self.state.acq.ring(value & 0xFFFF),
            DB_SQ1_TAIL => self.state.io_sq.ring(value & 0xFFFF),
            DB_CQ1_HEAD => self.state.io_cq.ring(value & 0xFFFF),
            _ => {}
        }
        self.update_irq();
    }
}

/// Guest memory described by a command's PRP entries.
fn prp_list(mem: &PhysMemory, sqe: &Sqe, bytes: u32) -> Result<SgList, u16> {
    const PAGE: u32 = PAGE_SIZE as u32;
    let page_offset = |addr: u64| (addr & u64::from(PAGE - 1)) as u32;
    let offset = page_offset(sqe.prp1);
    if !offset.is_multiple_of(4) {
        return Err(INVALID_PRP_OFFSET);
    }
    let first = bytes.min(PAGE - offset);
    let mut segments = vec![(sqe.prp1, first)];
    let mut left = bytes - first;
    if left > PAGE {
        // PRP2 points to a list, whose last entry in a page chains to the next
        // page while more than one data page is left.
        let mut entry = sqe.prp2;
        if !entry.is_multiple_of(8) {
            return Err(INVALID_PRP_OFFSET);
        }
        while left > 0 {
            let value = mem.read_u64(entry).map_err(|_| DATA_TRANSFER_ERROR)?;
            if page_offset(value) != 0 {
                return Err(INVALID_PRP_OFFSET);
            }
            if page_offset(entry) == PAGE - 8 && left > PAGE {
                entry = value;
                continue;
            }
            let len = left.min(PAGE);
            segments.push((value, len));
            left -= len;
            entry = entry.wrapping_add(8);
        }
    } else if left > 0 {
        if page_offset(sqe.prp2) != 0 {
            return Err(INVALID_PRP_OFFSET);
        }
        segments.push((sqe.prp2, left));
    }
    Ok(SgList::new(segments))
}

impl IoDevice for NvmeController {
    fn name(&self) -> &str {
        "nvme"
    }

    fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
        read_dwords(offset, size, |reg| self.read_reg32(reg))
    }

    fn mmio_write(&mut self, offset: u64, size: u8, value: u64) {
        write_dwords(offset, size, value, |reg, v| self.write_reg32(reg, v));
    }

    fn service_dma(&mut self, mem: &mut PhysMemory) {
        let mut budget = SERVICE_BYTES;
        while budget > 0 && self.ready() && self.step(mem, &mut budget) {}
        self.update_irq();
    }

    fn reset(&mut self) {
        self.cc = 0;
        self.aqa = 0;
        self.asq_base = 0;
        self.acq_base = 0;
        self.state = Enabled::default();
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
