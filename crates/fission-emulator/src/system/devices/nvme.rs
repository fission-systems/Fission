//! Cleanroom NVMe 1.4 MMIO controller (Admin + 1 I/O queue pair over `SystemBus`).
//!
//! Reference: NVM Express Base Specification 1.4 (controller registers
//! `0x00..=0x37`, SQ/CQ doorbells starting at `0x1000`).

use std::any::Any;

use crate::system::bus::{IoDevice, IrqEvent, SystemBus};
use crate::system::devices::ata::{BlockBackend, SECTOR_SIZE};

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

const ADMIN_CREATE_IO_SQ: u8 = 0x01;
const ADMIN_CREATE_IO_CQ: u8 = 0x05;
const ADMIN_IDENTIFY: u8 = 0x06;
const ADMIN_SET_FEATURES: u8 = 0x09;
const ADMIN_GET_FEATURES: u8 = 0x0A;

const NVM_FLUSH: u8 = 0x00;
const NVM_WRITE: u8 = 0x01;
const NVM_READ: u8 = 0x02;

const PAGE_SIZE: usize = 4096;
/// Maximum Data Transfer Size matching Identify Controller `MDTS = 5` (`2^5 * 4 KiB`).
const MAX_MDTS_BYTES: usize = 32 * PAGE_SIZE;

#[derive(Clone, Copy, Debug, Default)]
struct QueueState {
    base: u64,
    size: u16,
    head: u16,
    tail: u16,
    phase: bool,
    enabled: bool,
}

impl QueueState {
    fn advance_head(&mut self) {
        if self.size > 0 {
            self.head = (self.head + 1) % self.size;
        }
    }

    fn advance_tail(&mut self) {
        if self.size > 0 {
            self.tail += 1;
            if self.tail >= self.size {
                self.tail = 0;
                self.phase = !self.phase;
            }
        }
    }
}

/// Cleanroom NVMe 1.4 controller supporting Admin + I/O queue 1 over [`BlockBackend`].
pub struct NvmeController {
    disk: Box<dyn BlockBackend>,
    irq_line: u8,
    int_mask: u32,
    cc: u32,
    csts: u32,
    aqa: u32,
    asq: QueueState,
    acq: QueueState,
    io_sq: QueueState,
    io_cq: QueueState,
    irq_asserted: bool,
    pending_irqs: Vec<IrqEvent>,
}

impl NvmeController {
    pub fn new(disk: Box<dyn BlockBackend>, irq_line: u8) -> Self {
        Self {
            disk,
            irq_line,
            int_mask: 0,
            cc: 0,
            csts: 0,
            aqa: 0,
            asq: QueueState::default(),
            acq: QueueState::default(),
            io_sq: QueueState::default(),
            io_cq: QueueState::default(),
            irq_asserted: false,
            pending_irqs: Vec::new(),
        }
    }

    fn reset_queues(&mut self) {
        self.asq.head = 0;
        self.asq.tail = 0;
        self.acq.head = 0;
        self.acq.tail = 0;
        self.acq.phase = true;
        self.io_sq = QueueState::default();
        self.io_cq = QueueState {
            phase: true,
            ..QueueState::default()
        };
        if self.irq_asserted {
            self.irq_asserted = false;
            self.pending_irqs.push(IrqEvent {
                line: self.irq_line,
                asserted: false,
            });
        }
    }

    fn post_cqe(
        &mut self,
        bus: &mut SystemBus,
        is_admin: bool,
        sq_id: u16,
        sq_head: u16,
        cid: u16,
        dw0: u32,
        status: u16,
    ) {
        let cq = if is_admin {
            &mut self.acq
        } else {
            &mut self.io_cq
        };
        if cq.base == 0 || cq.size == 0 {
            return;
        }
        let addr = cq.base + u64::from(cq.tail) * 16;
        let p = u16::from(cq.phase);
        let status_field = (status << 1) | p;
        let _ = bus.write_phys_bytes(addr, &dw0.to_le_bytes());
        let _ = bus.write_phys_bytes(addr + 4, &0u32.to_le_bytes());
        let _ = bus.write_phys_bytes(addr + 8, &sq_head.to_le_bytes());
        let _ = bus.write_phys_bytes(addr + 10, &sq_id.to_le_bytes());
        let _ = bus.write_phys_bytes(addr + 12, &cid.to_le_bytes());
        let _ = bus.write_phys_bytes(addr + 14, &status_field.to_le_bytes());
        cq.advance_tail();
        if (self.int_mask & 1) == 0 && !self.irq_asserted {
            self.irq_asserted = true;
            self.pending_irqs.push(IrqEvent {
                line: self.irq_line,
                asserted: true,
            });
        }
    }

    fn prp_transfer(
        disk: &mut dyn BlockBackend,
        bus: &mut SystemBus,
        prp1: u64,
        prp2: u64,
        lba: u64,
        total_bytes: usize,
        is_write: bool,
    ) -> Result<(), u16> {
        if total_bytes == 0
            || total_bytes > MAX_MDTS_BYTES
            || !total_bytes.is_multiple_of(SECTOR_SIZE)
        {
            return Err(0x0002); // Invalid Field
        }
        let mut remaining = total_bytes;
        let mut cur_lba = lba;
        let mut page_idx = 0usize;

        while remaining > 0 {
            let gpa = if page_idx == 0 {
                prp1
            } else if page_idx == 1 && remaining <= PAGE_SIZE {
                prp2
            } else {
                let list_addr = prp2 + ((page_idx - 1) as u64) * 8;
                bus.read_phys_u64(list_addr)
            };
            let page_off = (gpa as usize) & (PAGE_SIZE - 1);
            let max_in_page = PAGE_SIZE - page_off;
            let chunk = remaining.min(max_in_page);
            if !chunk.is_multiple_of(SECTOR_SIZE) {
                return Err(0x0002);
            }
            let mut buf = vec![0u8; chunk];
            if is_write {
                bus.read_phys_bytes(gpa, &mut buf).map_err(|_| 0x0004u16)?;
                disk.write_sectors(cur_lba, &buf).map_err(|_| 0x0006u16)?;
            } else {
                disk.read_sectors(cur_lba, &mut buf)
                    .map_err(|_| 0x0006u16)?;
                bus.write_phys_bytes(gpa, &buf).map_err(|_| 0x0004u16)?;
            }
            remaining -= chunk;
            cur_lba = cur_lba.saturating_add((chunk / SECTOR_SIZE) as u64);
            page_idx += 1;
        }
        Ok(())
    }

    /// Process pending Admin and I/O submission queue entries via DMA over `bus`.
    pub fn process_queues(&mut self, bus: &mut SystemBus) -> usize {
        if (self.cc & 1) == 0 {
            return 0;
        }
        let mut processed = 0usize;

        // Admin queue (QID 0).
        while self.asq.size > 0 && self.asq.head != self.asq.tail {
            let sqe = self.asq.base + u64::from(self.asq.head) * 64;
            let opcode = bus.read_phys_u8(sqe);
            let cid = bus.read_phys_u16(sqe + 2);
            let nsid = bus.read_phys_u32(sqe + 4);
            let prp1 = bus.read_phys_u64(sqe + 24);
            let cdw10 = bus.read_phys_u32(sqe + 40);
            let cdw11 = bus.read_phys_u32(sqe + 44);
            self.asq.advance_head();
            let sq_head = self.asq.head;

            let (dw0, status) = match opcode {
                ADMIN_IDENTIFY => {
                    let cns = cdw10 & 0xFF;
                    let mut buf = [0u8; PAGE_SIZE];
                    match cns {
                        0x01 => {
                            // Identify Controller
                            buf[0..2].copy_from_slice(&0x1B36u16.to_le_bytes()); // PCI VID
                            buf[4..24].copy_from_slice(b"FISSIONNVME000000001");
                            buf[24..64]
                                .copy_from_slice(b"Fission Cleanroom NVMe 1.4              ");
                            buf[64..72].copy_from_slice(b"00000100");
                            buf[77] = 5; // MDTS = 2^5 * 4KiB = 128 KiB
                            buf[80..84].copy_from_slice(&0x0001_0400u32.to_le_bytes()); // VER 1.4
                            buf[512] = 0x66; // SQES min=64B max=64B
                            buf[513] = 0x44; // CQES min=16B max=16B
                            buf[516..520].copy_from_slice(&1u32.to_le_bytes()); // NN = 1
                            if bus.write_phys_bytes(prp1, &buf).is_ok() {
                                (0, 0)
                            } else {
                                (0, 0x0004)
                            }
                        }
                        0x00 => {
                            if nsid != 1 {
                                (0, 0x000B) // Invalid Namespace or Format
                            } else {
                                // Identify Namespace 1 (512B sectors, LBAF 0)
                                let sectors = self.disk.sector_count();
                                buf[0..8].copy_from_slice(&sectors.to_le_bytes()); // NSZE
                                buf[8..16].copy_from_slice(&sectors.to_le_bytes()); // NCAP
                                buf[16..24].copy_from_slice(&sectors.to_le_bytes()); // NUSE
                                buf[26] = 0; // FLBAS = LBAF 0
                                // LBAF 0: LBADS = 9 (2^9 = 512B)
                                buf[128 + 2] = 9;
                                if bus.write_phys_bytes(prp1, &buf).is_ok() {
                                    (0, 0)
                                } else {
                                    (0, 0x0004)
                                }
                            }
                        }
                        0x02 => {
                            // Active Namespace ID List (NVMe 1.4 §5.15.2): [1, 0, ...]
                            buf[0..4].copy_from_slice(&1u32.to_le_bytes());
                            if bus.write_phys_bytes(prp1, &buf).is_ok() {
                                (0, 0)
                            } else {
                                (0, 0x0004)
                            }
                        }
                        _ => (0, 0x0002),
                    }
                }
                ADMIN_CREATE_IO_CQ => {
                    let qid = cdw10 & 0xFFFF;
                    let qsize = ((cdw10 >> 16) as u16).saturating_add(1);
                    if qid == 1 && (cdw11 & 1) != 0 {
                        self.io_cq = QueueState {
                            base: prp1,
                            size: qsize,
                            head: 0,
                            tail: 0,
                            phase: true,
                            enabled: true,
                        };
                        (0, 0)
                    } else {
                        (0, 0x0101) // Invalid Queue Identifier
                    }
                }
                ADMIN_CREATE_IO_SQ => {
                    let qid = cdw10 & 0xFFFF;
                    let qsize = ((cdw10 >> 16) as u16).saturating_add(1);
                    if qid == 1 && (cdw11 & 1) != 0 {
                        self.io_sq = QueueState {
                            base: prp1,
                            size: qsize,
                            head: 0,
                            tail: 0,
                            phase: false,
                            enabled: true,
                        };
                        (0, 0)
                    } else {
                        (0, 0x0101)
                    }
                }
                ADMIN_SET_FEATURES | ADMIN_GET_FEATURES => {
                    let fid = cdw10 & 0xFF;
                    if fid == 0x07 {
                        // Number of Queues: 1 SQ / 1 CQ (0-based encoded as 0).
                        (0, 0)
                    } else {
                        (0, 0)
                    }
                }
                _ => (0, 0x0001), // Invalid Command Opcode
            };
            self.post_cqe(bus, true, 0, sq_head, cid, dw0, status);
            processed += 1;
        }

        // I/O queue (QID 1).
        while self.io_sq.enabled && self.io_sq.size > 0 && self.io_sq.head != self.io_sq.tail {
            let sqe = self.io_sq.base + u64::from(self.io_sq.head) * 64;
            let opcode = bus.read_phys_u8(sqe);
            let cid = bus.read_phys_u16(sqe + 2);
            let nsid = bus.read_phys_u32(sqe + 4);
            let prp1 = bus.read_phys_u64(sqe + 24);
            let prp2 = bus.read_phys_u64(sqe + 32);
            let slba = bus.read_phys_u64(sqe + 40);
            let nlb = (bus.read_phys_u32(sqe + 48) & 0xFFFF) as usize + 1;
            let bytes = nlb * SECTOR_SIZE;
            self.io_sq.advance_head();
            let sq_head = self.io_sq.head;

            let status = if nsid != 1 {
                0x000B // Invalid Namespace or Format
            } else {
                match opcode {
                    NVM_FLUSH => {
                        if self.disk.flush().is_ok() {
                            0
                        } else {
                            0x0006
                        }
                    }
                    NVM_READ => match Self::prp_transfer(
                        self.disk.as_mut(),
                        bus,
                        prp1,
                        prp2,
                        slba,
                        bytes,
                        false,
                    ) {
                        Ok(()) => 0,
                        Err(st) => st,
                    },
                    NVM_WRITE => match Self::prp_transfer(
                        self.disk.as_mut(),
                        bus,
                        prp1,
                        prp2,
                        slba,
                        bytes,
                        true,
                    ) {
                        Ok(()) => 0,
                        Err(st) => st,
                    },
                    _ => 0x0001,
                }
            };
            self.post_cqe(bus, false, 1, sq_head, cid, 0, status);
            processed += 1;
        }

        processed
    }

    fn read_reg32(&self, offset: u64) -> u32 {
        match offset {
            // CAP: MQES=63 (64 entries), CQR=1, TO=10, MPSMIN=0 (4KiB), CSS=NVM (bit 37 -> HI bit 5)
            REG_CAP_LO => 0x0001_003F | (10 << 24),
            REG_CAP_HI => 1 << 5,
            REG_VS => 0x0001_0400, // NVMe 1.4
            REG_INTMS | REG_INTMC => self.int_mask,
            REG_CC => self.cc,
            REG_CSTS => self.csts,
            REG_AQA => self.aqa,
            REG_ASQ_LO => self.asq.base as u32,
            REG_ASQ_HI => (self.asq.base >> 32) as u32,
            REG_ACQ_LO => self.acq.base as u32,
            REG_ACQ_HI => (self.acq.base >> 32) as u32,
            _ => 0,
        }
    }

    fn apply_cc(&mut self, value: u32) {
        let was_enabled = (self.cc & 1) != 0;
        self.cc = value;
        let now_enabled = (value & 1) != 0;
        if now_enabled && !was_enabled {
            self.csts = 1; // RDY (clears prior SHST)
            self.asq.size = ((self.aqa & 0x0FFF) as u16).saturating_add(1);
            self.acq.size = (((self.aqa >> 16) & 0x0FFF) as u16).saturating_add(1);
            self.acq.phase = true;
        } else if !now_enabled && was_enabled {
            self.csts = 0;
            self.reset_queues();
        }
        // NVMe 1.4 §3.1.5 / §7.6.2: SHN (bits 15:14) != 0 triggers shutdown
        // processing and completes immediately with CSTS.SHST (bits 3:2) = 2.
        let shn = (value >> 14) & 0x03;
        if shn == 1 || shn == 2 {
            let _ = self.disk.flush();
            self.csts = (self.csts & !(0x03 << 2)) | (0x02 << 2);
        }
    }

    fn write_reg32(&mut self, offset: u64, value: u32) {
        match offset {
            REG_INTMS => self.int_mask |= value,
            REG_INTMC => self.int_mask &= !value,
            REG_CC => self.apply_cc(value),
            REG_AQA => self.aqa = value,
            REG_ASQ_LO => self.asq.base = (self.asq.base & !0xFFFF_FFFF) | u64::from(value),
            REG_ASQ_HI => self.asq.base = (self.asq.base & 0xFFFF_FFFF) | (u64::from(value) << 32),
            REG_ACQ_LO => self.acq.base = (self.acq.base & !0xFFFF_FFFF) | u64::from(value),
            REG_ACQ_HI => self.acq.base = (self.acq.base & 0xFFFF_FFFF) | (u64::from(value) << 32),
            DB_SQ0_TAIL => {
                if self.asq.size > 0 {
                    self.asq.tail = (value as u16) % self.asq.size;
                }
            }
            DB_CQ0_HEAD => {
                if self.acq.size > 0 {
                    self.acq.head = (value as u16) % self.acq.size;
                }
                if self.irq_asserted {
                    self.irq_asserted = false;
                    self.pending_irqs.push(IrqEvent {
                        line: self.irq_line,
                        asserted: false,
                    });
                }
            }
            DB_SQ1_TAIL => {
                if self.io_sq.size > 0 {
                    self.io_sq.tail = (value as u16) % self.io_sq.size;
                }
            }
            DB_CQ1_HEAD => {
                if self.io_cq.size > 0 {
                    self.io_cq.head = (value as u16) % self.io_cq.size;
                }
                if self.irq_asserted {
                    self.irq_asserted = false;
                    self.pending_irqs.push(IrqEvent {
                        line: self.irq_line,
                        asserted: false,
                    });
                }
            }
            _ => {}
        }
    }
}

impl IoDevice for NvmeController {
    fn name(&self) -> &str {
        "nvme"
    }

    fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
        if size == 8 && offset.is_multiple_of(8) {
            let lo = u64::from(self.read_reg32(offset));
            let hi = u64::from(self.read_reg32(offset + 4));
            lo | (hi << 32)
        } else {
            let aligned = offset & !3;
            let shift = (offset & 3) * 8;
            u64::from(self.read_reg32(aligned) >> shift) & crate::system::bus::width_mask(size)
        }
    }

    fn mmio_write(&mut self, offset: u64, size: u8, value: u64) {
        if size == 8 && offset.is_multiple_of(8) {
            self.write_reg32(offset, value as u32);
            self.write_reg32(offset + 4, (value >> 32) as u32);
        } else {
            self.write_reg32(offset & !3, value as u32);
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
    use crate::system::devices::{AHCI_DEFAULT_BASE, FwCfgDevice, MemoryDisk};
    use crate::system::machine::PcMachine;

    fn write_sqe(
        bus: &mut SystemBus,
        sq_base: u64,
        slot: u64,
        opcode: u8,
        cid: u16,
        prp1: u64,
        prp2: u64,
        cdw10: u32,
        cdw11: u32,
        cdw12: u32,
    ) {
        let mut sqe = [0u8; 64];
        sqe[0] = opcode;
        sqe[2..4].copy_from_slice(&cid.to_le_bytes());
        sqe[24..32].copy_from_slice(&prp1.to_le_bytes());
        sqe[32..40].copy_from_slice(&prp2.to_le_bytes());
        sqe[40..44].copy_from_slice(&cdw10.to_le_bytes());
        sqe[44..48].copy_from_slice(&cdw11.to_le_bytes());
        sqe[48..52].copy_from_slice(&cdw12.to_le_bytes());
        bus.write_phys_bytes(sq_base + slot * 64, &sqe).unwrap();
    }

    #[test]
    fn nvme_identify_queues_and_multi_page_prp_rw() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x20_0000).unwrap();
        let mut nvme = NvmeController::new(Box::new(MemoryDisk::new(64)), 11);

        assert_eq!(nvme.mmio_read(REG_VS, 4), 0x0001_0400);
        assert_eq!(nvme.mmio_read(REG_VS, 2), 0x0400);
        assert_eq!(nvme.mmio_read(REG_VS + 1, 1), 0x04);

        let asq = 0x10_0000u64;
        let acq = 0x10_1000u64;
        let id_ctrl = 0x10_2000u64;
        let id_ns = 0x10_3000u64;
        let io_sq = 0x10_4000u64;
        let io_cq = 0x10_5000u64;
        let wr_p0 = 0x10_6000u64;
        let wr_p1 = 0x10_7000u64;
        let wr_p2 = 0x10_8000u64;
        let rd_p0 = 0x10_9000u64;
        let rd_p1 = 0x10_A000u64;
        let rd_p2 = 0x10_B000u64;
        let prp_list = 0x10_C000u64;

        // Enable controller with 8-entry ASQ/ACQ.
        nvme.mmio_write(REG_AQA, 4, 0x0007_0007);
        nvme.mmio_write(REG_ASQ_LO, 8, asq);
        nvme.mmio_write(REG_ACQ_LO, 8, acq);
        nvme.mmio_write(REG_CC, 4, 1);
        assert_eq!(nvme.mmio_read(REG_CSTS, 4) & 1, 1);

        // Identify Ctrl, Identify NS1 (nsid=1), Create IO CQ1, Create IO SQ1, Get Features(7).
        write_sqe(&mut bus, asq, 0, ADMIN_IDENTIFY, 1, id_ctrl, 0, 1, 0, 0);
        write_sqe(&mut bus, asq, 1, ADMIN_IDENTIFY, 2, id_ns, 0, 0, 0, 0);
        bus.write_phys_u32(asq + 64 + 4, 1); // NSID = 1
        write_sqe(
            &mut bus,
            asq,
            2,
            ADMIN_CREATE_IO_CQ,
            3,
            io_cq,
            0,
            0x0007_0001,
            1,
            0,
        );
        write_sqe(
            &mut bus,
            asq,
            3,
            ADMIN_CREATE_IO_SQ,
            4,
            io_sq,
            0,
            0x0007_0001,
            1,
            0,
        );
        write_sqe(&mut bus, asq, 4, ADMIN_GET_FEATURES, 5, 0, 0, 7, 0, 0);
        nvme.mmio_write(DB_SQ0_TAIL, 4, 5);
        assert_eq!(nvme.process_queues(&mut bus), 5);
        assert_eq!(bus.read_phys_u16(id_ctrl), 0x1B36);
        assert_eq!(bus.read_phys_u64(id_ns), 64); // 64 sectors
        // CQE[0] status=0, phase=1, cid=1
        assert_eq!(bus.read_phys_u16(acq + 12), 1);
        assert_eq!(bus.read_phys_u16(acq + 14), 1);
        let irqs = nvme.poll_irqs();
        assert_eq!(irqs.len(), 1);
        assert!(irqs[0].asserted);
        nvme.mmio_write(DB_CQ0_HEAD, 4, 5);
        let irqs = nvme.poll_irqs();
        assert_eq!(irqs.len(), 1);
        assert!(!irqs[0].asserted);

        // Write 3 pages (24 sectors = 12 KiB) via PRP1 + PRP list starting at LBA 4.
        let p0 = vec![0xA1u8; PAGE_SIZE];
        let p1 = vec![0xB2u8; PAGE_SIZE];
        let p2 = vec![0xC3u8; PAGE_SIZE];
        bus.write_phys_bytes(wr_p0, &p0).unwrap();
        bus.write_phys_bytes(wr_p1, &p1).unwrap();
        bus.write_phys_bytes(wr_p2, &p2).unwrap();
        bus.write_phys_u64(prp_list, wr_p1);
        bus.write_phys_u64(prp_list + 8, wr_p2);
        write_sqe(&mut bus, io_sq, 0, NVM_WRITE, 10, wr_p0, prp_list, 4, 0, 23);
        bus.write_phys_u32(io_sq + 4, 1); // NSID = 1

        // Read back the first 2 pages (16 sectors) using direct PRP1 + PRP2.
        write_sqe(&mut bus, io_sq, 1, NVM_READ, 11, rd_p0, rd_p1, 4, 0, 15);
        bus.write_phys_u32(io_sq + 64 + 4, 1); // NSID = 1
        // Read back the 3rd page (8 sectors) at LBA 20.
        write_sqe(&mut bus, io_sq, 2, NVM_READ, 12, rd_p2, 0, 20, 0, 7);
        bus.write_phys_u32(io_sq + 128 + 4, 1); // NSID = 1
        nvme.mmio_write(DB_SQ1_TAIL, 4, 3);
        assert_eq!(nvme.process_queues(&mut bus), 3);

        let mut got0 = vec![0u8; PAGE_SIZE];
        let mut got1 = vec![0u8; PAGE_SIZE];
        let mut got2 = vec![0u8; PAGE_SIZE];
        bus.read_phys_bytes(rd_p0, &mut got0).unwrap();
        bus.read_phys_bytes(rd_p1, &mut got1).unwrap();
        bus.read_phys_bytes(rd_p2, &mut got2).unwrap();
        assert_eq!(got0, p0);
        assert_eq!(got1, p1);
        assert_eq!(got2, p2);
        assert_eq!(bus.read_phys_u16(io_cq + 12), 10);
        assert_eq!(bus.read_phys_u16(io_cq + 14), 1); // status=0, phase=1

        // Verify Identify Active Namespace ID List (CNS=0x02) and invalid NSID=2 rejection.
        let ns_list = 0x10_D000u64;
        write_sqe(&mut bus, asq, 5, ADMIN_IDENTIFY, 6, ns_list, 0, 2, 0, 0);
        write_sqe(&mut bus, asq, 6, ADMIN_IDENTIFY, 7, id_ns, 0, 0, 0, 0);
        bus.write_phys_u32(asq + 6 * 64 + 4, 2);
        nvme.mmio_write(0x1000, 4, 7);
        assert_eq!(nvme.process_queues(&mut bus), 2);
        assert_eq!(bus.read_phys_u32(ns_list), 1);
        assert_eq!(bus.read_phys_u32(ns_list + 4), 0);
        assert_eq!(bus.read_phys_u16(acq + 5 * 16 + 14) >> 1, 0);
        assert_eq!(bus.read_phys_u16(acq + 6 * 16 + 14) >> 1, 0x000B);

        // Verify I/O queue rejects invalid NSID=2 (0x000B), enforces MDTS (0x0002), and handles NVM_FLUSH (0).
        write_sqe(&mut bus, io_sq, 3, NVM_READ, 13, rd_p0, 0, 0, 0, 0);
        bus.write_phys_u32(io_sq + 3 * 64 + 4, 2); // invalid NSID
        write_sqe(&mut bus, io_sq, 4, NVM_READ, 14, rd_p0, 0, 0, 0, 511); // 256 KiB > 128 KiB MDTS
        bus.write_phys_u32(io_sq + 4 * 64 + 4, 1);
        write_sqe(&mut bus, io_sq, 5, NVM_FLUSH, 15, 0, 0, 0, 0, 0);
        bus.write_phys_u32(io_sq + 5 * 64 + 4, 1);
        nvme.mmio_write(DB_SQ1_TAIL, 4, 6);
        assert_eq!(nvme.process_queues(&mut bus), 3);
        assert_eq!(bus.read_phys_u16(io_cq + 3 * 16 + 14) >> 1, 0x000B);
        assert_eq!(bus.read_phys_u16(io_cq + 4 * 16 + 14) >> 1, 0x0002);
        assert_eq!(bus.read_phys_u16(io_cq + 5 * 16 + 14) >> 1, 0);
    }

    #[test]
    fn pc_machine_attaches_modern_firmware_storage_and_net_devices() {
        let mut m = PcMachine::new(0x40_0000).unwrap();
        assert!(m.attach_fw_cfg(FwCfgDevice::new(0x40_0000, 1)).is_ok());
        assert!(m.attach_ahci(Box::new(MemoryDisk::new(64)), 10).is_ok());
        assert!(m.attach_nvme(Box::new(MemoryDisk::new(64)), 11).is_ok());
        assert!(
            m.attach_virtio_blk(0xFEB2_0000, Box::new(MemoryDisk::new(64)), 12)
                .is_ok()
        );
        assert!(
            m.attach_virtio_net(0xFEB3_0000, [0x52, 0x54, 0, 0, 0, 1], 13)
                .is_ok()
        );
        assert_eq!(m.bus.read_phys_u32(NVME_DEFAULT_BASE + REG_VS), 0x0001_0400);
        assert_eq!(m.bus.read_phys_u32(AHCI_DEFAULT_BASE + 0x10), 0x0001_0301);
    }

    #[test]
    fn nvme_cc_shn_flushes_and_sets_csts_shst_complete() {
        let mut nvme = NvmeController::new(Box::new(MemoryDisk::new(32)), 11);
        nvme.mmio_write(REG_AQA, 4, 0x0007_0007);
        nvme.mmio_write(REG_CC, 4, 1); // EN=1
        assert_eq!(nvme.mmio_read(REG_CSTS, 4), 1);

        // Normal shutdown notification (SHN = 0b01 << 14).
        nvme.mmio_write(REG_CC, 4, 1 | (1 << 14));
        assert_eq!((nvme.mmio_read(REG_CSTS, 4) >> 2) & 0x03, 0x02);

        // Disabling then re-enabling clears SHST back to 0.
        nvme.mmio_write(REG_CC, 4, 0);
        assert_eq!(nvme.mmio_read(REG_CSTS, 4), 0);
        nvme.mmio_write(REG_CC, 4, 1);
        assert_eq!(nvme.mmio_read(REG_CSTS, 4), 1);

        // Abrupt shutdown notification (SHN = 0b10 << 14) also completes.
        nvme.mmio_write(REG_CC, 4, 1 | (2 << 14));
        assert_eq!((nvme.mmio_read(REG_CSTS, 4) >> 2) & 0x03, 0x02);
    }
}
