//! Cleanroom VirtIO-MMIO v2 block device (`virtio-blk`).

use std::any::Any;

use crate::system::bus::{IoDevice, IrqEvent, SystemBus};
use crate::system::devices::ata::{BlockBackend, SECTOR_SIZE};

pub const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976; // "virt"
pub const VIRTIO_MMIO_VERSION: u32 = 2;
pub const VIRTIO_DEV_BLK: u32 = 2;
pub const VIRTIO_VENDOR_ID: u32 = 0x4649_5353; // "FISS"

const REG_MAGIC: u64 = 0x000;
const REG_VERSION: u64 = 0x004;
const REG_DEVICE_ID: u64 = 0x008;
const REG_VENDOR_ID: u64 = 0x00C;
const REG_DEVICE_FEATURES: u64 = 0x010;
const REG_DEVICE_FEATURES_SEL: u64 = 0x014;
const REG_DRIVER_FEATURES: u64 = 0x020;
const REG_DRIVER_FEATURES_SEL: u64 = 0x024;
const REG_QUEUE_SEL: u64 = 0x030;
const REG_QUEUE_NUM_MAX: u64 = 0x034;
const REG_QUEUE_NUM: u64 = 0x038;
const REG_QUEUE_READY: u64 = 0x044;
const REG_QUEUE_NOTIFY: u64 = 0x050;
const REG_INTERRUPT_STATUS: u64 = 0x060;
const REG_INTERRUPT_ACK: u64 = 0x064;
const REG_STATUS: u64 = 0x070;
const REG_QUEUE_DESC_LO: u64 = 0x080;
const REG_QUEUE_DESC_HI: u64 = 0x084;
const REG_QUEUE_DRIVER_LO: u64 = 0x090;
const REG_QUEUE_DRIVER_HI: u64 = 0x094;
const REG_QUEUE_DEVICE_LO: u64 = 0x0A0;
const REG_QUEUE_DEVICE_HI: u64 = 0x0A4;
const REG_CONFIG_BASE: u64 = 0x100;

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;

const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_IOERR: u8 = 1;
const VIRTIO_BLK_S_UNSUPP: u8 = 2;

/// Upper bound on a single VirtIO block descriptor transfer (16 MiB) to prevent
/// untrusted/corrupt guest descriptors from OOM-crashing the host.
const MAX_DMA_DESC_BYTES: usize = 16 * 1024 * 1024;

fn blk_range_in_bounds(sector_count: u64, cur_sector: u64, len: usize) -> bool {
    if len == 0 || len > MAX_DMA_DESC_BYTES || !len.is_multiple_of(SECTOR_SIZE) {
        return false;
    }
    let sectors = (len / SECTOR_SIZE) as u64;
    cur_sector
        .checked_add(sectors)
        .is_some_and(|end| end <= sector_count)
}

/// Cleanroom VirtIO-MMIO v2 block device.
pub struct VirtioBlk {
    disk: Box<dyn BlockBackend>,
    irq_line: u8,
    device_features_sel: u32,
    driver_features: [u32; 2],
    driver_features_sel: u32,
    queue_sel: u32,
    queue_num: u32,
    queue_ready: u32,
    queue_desc: u64,
    queue_driver: u64,
    queue_device: u64,
    last_avail_idx: u16,
    interrupt_status: u32,
    status: u32,
    notify_pending: bool,
    pending_irqs: Vec<IrqEvent>,
}

impl VirtioBlk {
    pub fn new(disk: Box<dyn BlockBackend>, irq_line: u8) -> Self {
        Self {
            disk,
            irq_line,
            device_features_sel: 0,
            driver_features: [0; 2],
            driver_features_sel: 0,
            queue_sel: 0,
            queue_num: 0,
            queue_ready: 0,
            queue_desc: 0,
            queue_driver: 0,
            queue_device: 0,
            last_avail_idx: 0,
            interrupt_status: 0,
            status: 0,
            notify_pending: false,
            pending_irqs: Vec::new(),
        }
    }

    pub fn notify_pending(&self) -> bool {
        self.notify_pending
    }

    /// Execute any newly posted descriptors in the virtqueue using DMA over `bus`.
    pub fn process_queue(&mut self, bus: &mut SystemBus) -> usize {
        if self.queue_ready == 0 || self.queue_num == 0 {
            self.notify_pending = false;
            return 0;
        }
        let avail_idx = bus.read_phys_u16(self.queue_driver + 2);
        let qsz = self.queue_num as u16;
        let mut processed = 0usize;

        while self.last_avail_idx != avail_idx {
            let ring_slot = (self.last_avail_idx % qsz) as u64;
            let head = bus.read_phys_u16(self.queue_driver + 4 + ring_slot * 2);
            let written = self.exec_chain(bus, head);

            let used_idx = bus.read_phys_u16(self.queue_device + 2);
            let used_slot = (used_idx % qsz) as u64;
            let elem_addr = self.queue_device + 4 + used_slot * 8;
            bus.write_phys_u32(elem_addr, u32::from(head));
            bus.write_phys_u32(elem_addr + 4, written);
            bus.write_phys_u16(self.queue_device + 2, used_idx.wrapping_add(1));

            self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
            processed += 1;
        }

        if processed > 0 {
            self.interrupt_status |= 1;
            self.pending_irqs.push(IrqEvent {
                line: self.irq_line,
                asserted: true,
            });
        }
        self.notify_pending = false;
        processed
    }

    fn exec_chain(&mut self, bus: &mut SystemBus, head: u16) -> u32 {
        let qsz = self.queue_num as u16;
        let mut chain = Vec::with_capacity(4);
        let mut idx = head;
        for _ in 0..32 {
            if idx >= qsz {
                return 0;
            }
            let d_addr = self.queue_desc + u64::from(idx) * 16;
            let addr = bus.read_phys_u64(d_addr);
            let len = bus.read_phys_u32(d_addr + 8);
            let flags = bus.read_phys_u16(d_addr + 12);
            let next = bus.read_phys_u16(d_addr + 14);
            chain.push((addr, len));
            if (flags & VIRTQ_DESC_F_NEXT) == 0 {
                break;
            }
            idx = next;
        }
        if chain.len() < 2 {
            return 0;
        }
        let (req_addr, _req_len) = chain[0];
        let req_type = bus.read_phys_u32(req_addr);
        let sector = bus.read_phys_u64(req_addr + 8);
        let (status_addr, _) = *chain.last().unwrap();

        let (result, bytes_written) = match req_type {
            VIRTIO_BLK_T_IN if chain.len() >= 3 => {
                let mut cur_sector = sector;
                let mut total = 0u32;
                let mut ok = true;
                for &(data_addr, data_len) in &chain[1..chain.len() - 1] {
                    let len = data_len as usize;
                    if !blk_range_in_bounds(self.disk.sector_count(), cur_sector, len) {
                        ok = false;
                        break;
                    }
                    let mut buf = vec![0u8; len];
                    if self.disk.read_sectors(cur_sector, &mut buf).is_ok()
                        && bus.write_phys_bytes(data_addr, &buf).is_ok()
                    {
                        cur_sector = cur_sector.saturating_add((len / SECTOR_SIZE) as u64);
                        total = total.saturating_add(data_len);
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    (VIRTIO_BLK_S_OK, total + 1)
                } else {
                    (VIRTIO_BLK_S_IOERR, 1)
                }
            }
            VIRTIO_BLK_T_OUT if chain.len() >= 3 => {
                let mut cur_sector = sector;
                let mut ok = true;
                for &(data_addr, data_len) in &chain[1..chain.len() - 1] {
                    let len = data_len as usize;
                    if !blk_range_in_bounds(self.disk.sector_count(), cur_sector, len) {
                        ok = false;
                        break;
                    }
                    let mut buf = vec![0u8; len];
                    if bus.read_phys_bytes(data_addr, &mut buf).is_ok()
                        && self.disk.write_sectors(cur_sector, &buf).is_ok()
                    {
                        cur_sector = cur_sector.saturating_add((len / SECTOR_SIZE) as u64);
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    (VIRTIO_BLK_S_OK, 1)
                } else {
                    (VIRTIO_BLK_S_IOERR, 1)
                }
            }
            VIRTIO_BLK_T_FLUSH => {
                if self.disk.flush().is_ok() {
                    (VIRTIO_BLK_S_OK, 1)
                } else {
                    (VIRTIO_BLK_S_IOERR, 1)
                }
            }
            _ => (VIRTIO_BLK_S_UNSUPP, 1),
        };
        bus.write_phys_u8(status_addr, result);
        bytes_written
    }
}

impl IoDevice for VirtioBlk {
    fn name(&self) -> &str {
        "virtio_blk"
    }

    fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
        if offset >= REG_CONFIG_BASE {
            let cap = self.disk.sector_count().to_le_bytes();
            let rel = (offset - REG_CONFIG_BASE) as usize;
            let mut out = 0u64;
            for i in 0..usize::from(size) {
                if rel + i < 8 {
                    out |= u64::from(cap[rel + i]) << (i * 8);
                }
            }
            return out;
        }
        match offset {
            REG_MAGIC => u64::from(VIRTIO_MMIO_MAGIC),
            REG_VERSION => u64::from(VIRTIO_MMIO_VERSION),
            REG_DEVICE_ID => u64::from(VIRTIO_DEV_BLK),
            REG_VENDOR_ID => u64::from(VIRTIO_VENDOR_ID),
            REG_DEVICE_FEATURES => {
                // Feature bit 32 = VIRTIO_F_VERSION_1 (word 1 bit 0); bit 9 = FLUSH (word 0).
                if self.device_features_sel == 0 {
                    1 << 9
                } else if self.device_features_sel == 1 {
                    1 << 0
                } else {
                    0
                }
            }
            REG_QUEUE_NUM_MAX => 128,
            REG_QUEUE_READY => u64::from(self.queue_ready),
            REG_INTERRUPT_STATUS => u64::from(self.interrupt_status),
            REG_STATUS => u64::from(self.status),
            _ => 0,
        }
    }

    fn mmio_write(&mut self, offset: u64, _size: u8, value: u64) {
        let v = value as u32;
        match offset {
            REG_DEVICE_FEATURES_SEL => self.device_features_sel = v,
            REG_DRIVER_FEATURES => {
                if (self.driver_features_sel as usize) < 2 {
                    self.driver_features[self.driver_features_sel as usize] = v;
                }
            }
            REG_DRIVER_FEATURES_SEL => self.driver_features_sel = v,
            REG_QUEUE_SEL => self.queue_sel = v,
            REG_QUEUE_NUM => self.queue_num = v.min(128),
            REG_QUEUE_READY => self.queue_ready = v & 1,
            REG_QUEUE_NOTIFY => self.notify_pending = true,
            REG_INTERRUPT_ACK => {
                self.interrupt_status &= !v;
                if self.interrupt_status == 0 {
                    self.pending_irqs.push(IrqEvent {
                        line: self.irq_line,
                        asserted: false,
                    });
                }
            }
            REG_STATUS => {
                self.status = v;
                if v == 0 {
                    self.queue_ready = 0;
                    self.last_avail_idx = 0;
                    if self.interrupt_status != 0 {
                        self.interrupt_status = 0;
                        self.pending_irqs.push(IrqEvent {
                            line: self.irq_line,
                            asserted: false,
                        });
                    }
                }
            }
            REG_QUEUE_DESC_LO => {
                self.queue_desc = (self.queue_desc & 0xFFFF_FFFF_0000_0000) | u64::from(v);
            }
            REG_QUEUE_DESC_HI => {
                self.queue_desc = (self.queue_desc & 0x0000_0000_FFFF_FFFF) | (u64::from(v) << 32);
            }
            REG_QUEUE_DRIVER_LO => {
                self.queue_driver = (self.queue_driver & 0xFFFF_FFFF_0000_0000) | u64::from(v);
            }
            REG_QUEUE_DRIVER_HI => {
                self.queue_driver =
                    (self.queue_driver & 0x0000_0000_FFFF_FFFF) | (u64::from(v) << 32);
            }
            REG_QUEUE_DEVICE_LO => {
                self.queue_device = (self.queue_device & 0xFFFF_FFFF_0000_0000) | u64::from(v);
            }
            REG_QUEUE_DEVICE_HI => {
                self.queue_device =
                    (self.queue_device & 0x0000_0000_FFFF_FFFF) | (u64::from(v) << 32);
            }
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
    fn virtio_blk_dma_write_and_read_roundtrip() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut dev = VirtioBlk::new(Box::new(MemoryDisk::new(8)), 11);

        assert_eq!(dev.mmio_read(REG_MAGIC, 4), u64::from(VIRTIO_MMIO_MAGIC));
        assert_eq!(dev.mmio_read(REG_CONFIG_BASE, 8), 8);

        let desc = 0x1000u64;
        let avail = 0x2000u64;
        let used = 0x3000u64;
        let req = 0x4000u64;
        let data = 0x5000u64;
        let status = 0x6000u64;

        dev.mmio_write(REG_QUEUE_NUM, 4, 16);
        dev.mmio_write(REG_QUEUE_DESC_LO, 4, desc);
        dev.mmio_write(REG_QUEUE_DRIVER_LO, 4, avail);
        dev.mmio_write(REG_QUEUE_DEVICE_LO, 4, used);
        dev.mmio_write(REG_QUEUE_READY, 4, 1);

        // Write sector 2 with pattern.
        bus.write_phys_u32(req, VIRTIO_BLK_T_OUT);
        bus.write_phys_u64(req + 8, 2);
        let payload = vec![0x5Au8; SECTOR_SIZE];
        bus.write_phys_bytes(data, &payload).unwrap();

        let write_desc =
            |bus: &mut SystemBus, idx: u64, addr: u64, len: u32, flags: u16, next: u16| {
                let p = desc + idx * 16;
                bus.write_phys_u64(p, addr);
                bus.write_phys_u32(p + 8, len);
                bus.write_phys_u16(p + 12, flags);
                bus.write_phys_u16(p + 14, next);
            };
        write_desc(&mut bus, 0, req, 16, VIRTQ_DESC_F_NEXT, 1);
        write_desc(&mut bus, 1, data, SECTOR_SIZE as u32, VIRTQ_DESC_F_NEXT, 2);
        write_desc(&mut bus, 2, status, 1, 0, 0);
        bus.write_phys_u16(avail + 4, 0);
        bus.write_phys_u16(avail + 2, 1);

        assert_eq!(dev.process_queue(&mut bus), 1);
        assert_eq!(bus.read_phys_u8(status), VIRTIO_BLK_S_OK);
        assert_eq!(bus.read_phys_u16(used + 2), 1);

        // Zero buffer and read sector 2 back.
        bus.write_phys_bytes(data, &vec![0u8; SECTOR_SIZE]).unwrap();
        bus.write_phys_u32(req, VIRTIO_BLK_T_IN);
        bus.write_phys_u16(avail + 6, 0);
        bus.write_phys_u16(avail + 2, 2);
        assert_eq!(dev.process_queue(&mut bus), 1);
        assert_eq!(bus.read_phys_u8(status), VIRTIO_BLK_S_OK);
        let mut out = vec![0u8; SECTOR_SIZE];
        bus.read_phys_bytes(data, &mut out).unwrap();
        assert_eq!(out, payload);

        // Multi-descriptor scatter-gather write & read across sectors 4..6.
        let data2 = 0x5200u64;
        let seg_a = vec![0x11u8; SECTOR_SIZE];
        let seg_b = vec![0x22u8; SECTOR_SIZE];
        bus.write_phys_bytes(data, &seg_a).unwrap();
        bus.write_phys_bytes(data2, &seg_b).unwrap();
        bus.write_phys_u32(req, VIRTIO_BLK_T_OUT);
        bus.write_phys_u64(req + 8, 4);
        write_desc(&mut bus, 0, req, 16, VIRTQ_DESC_F_NEXT, 1);
        write_desc(&mut bus, 1, data, SECTOR_SIZE as u32, VIRTQ_DESC_F_NEXT, 2);
        write_desc(&mut bus, 2, data2, SECTOR_SIZE as u32, VIRTQ_DESC_F_NEXT, 3);
        write_desc(&mut bus, 3, status, 1, 0, 0);
        bus.write_phys_u16(avail + 8, 0);
        bus.write_phys_u16(avail + 2, 3);
        assert_eq!(dev.process_queue(&mut bus), 1);
        assert_eq!(bus.read_phys_u8(status), VIRTIO_BLK_S_OK);

        bus.write_phys_bytes(data, &vec![0u8; SECTOR_SIZE]).unwrap();
        bus.write_phys_bytes(data2, &vec![0u8; SECTOR_SIZE])
            .unwrap();
        bus.write_phys_u32(req, VIRTIO_BLK_T_IN);
        bus.write_phys_u16(avail + 10, 0);
        bus.write_phys_u16(avail + 2, 4);
        assert_eq!(dev.process_queue(&mut bus), 1);
        assert_eq!(bus.read_phys_u8(status), VIRTIO_BLK_S_OK);
        let mut out_a = vec![0u8; SECTOR_SIZE];
        let mut out_b = vec![0u8; SECTOR_SIZE];
        bus.read_phys_bytes(data, &mut out_a).unwrap();
        bus.read_phys_bytes(data2, &mut out_b).unwrap();
        assert_eq!(out_a, seg_a);
        assert_eq!(out_b, seg_b);

        // Oversized descriptor length must return IOERR without host OOM allocation,
        // and out-of-range descriptor index must abort cleanly.
        bus.write_phys_u32(req, VIRTIO_BLK_T_IN);
        write_desc(&mut bus, 1, data, u32::MAX, VIRTQ_DESC_F_NEXT, 2);
        write_desc(&mut bus, 2, status, 1, 0, 0);
        bus.write_phys_u16(avail + 12, 0);
        bus.write_phys_u16(avail + 2, 5);
        assert_eq!(dev.process_queue(&mut bus), 1);
        assert_eq!(bus.read_phys_u8(status), VIRTIO_BLK_S_IOERR);

        bus.write_phys_u16(avail + 14, 99);
        bus.write_phys_u16(avail + 2, 6);
        assert_eq!(dev.process_queue(&mut bus), 1);

        // Device reset deasserts pending IRQ.
        let _ = dev.poll_irqs();
        dev.mmio_write(REG_STATUS, 4, 0);
        let irqs = dev.poll_irqs();
        assert_eq!(irqs.len(), 1);
        assert!(!irqs[0].asserted);
    }

    #[test]
    fn virtio_blk_rejects_out_of_range_sector_without_allocating() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut dev = VirtioBlk::new(Box::new(MemoryDisk::new(8)), 10);
        let desc = 0x1000u64;
        let avail = 0x2000u64;
        let used = 0x3000u64;
        let req = 0x4000u64;
        let data = 0x5000u64;
        let status = 0x9000u64;
        let write_desc =
            |b: &mut SystemBus, idx: u64, addr: u64, len: u32, flags: u16, next: u16| {
                let off = desc + idx * 16;
                b.write_phys_u64(off, addr);
                b.write_phys_u32(off + 8, len);
                b.write_phys_u16(off + 12, flags);
                b.write_phys_u16(off + 14, next);
            };

        dev.mmio_write(REG_QUEUE_NUM, 4, 8);
        dev.mmio_write(REG_QUEUE_DESC_LO, 4, desc);
        dev.mmio_write(REG_QUEUE_DRIVER_LO, 4, avail);
        dev.mmio_write(REG_QUEUE_DEVICE_LO, 4, used);
        dev.mmio_write(REG_QUEUE_READY, 4, 1);

        // Request 16 MiB starting at sector 4 on an 8-sector (4 KiB) disk -> IOERR.
        bus.write_phys_u32(req, VIRTIO_BLK_T_IN);
        bus.write_phys_u64(req + 8, 4);
        write_desc(&mut bus, 0, req, 16, VIRTQ_DESC_F_NEXT, 1);
        write_desc(&mut bus, 1, data, 16 * 1024 * 1024, VIRTQ_DESC_F_NEXT, 2);
        write_desc(&mut bus, 2, status, 1, 0, 0);
        bus.write_phys_u16(avail + 4, 0);
        bus.write_phys_u16(avail + 2, 1);
        assert_eq!(dev.process_queue(&mut bus), 1);
        assert_eq!(bus.read_phys_u8(status), VIRTIO_BLK_S_IOERR);

        // u64-overflowing sector on WRITE -> IOERR.
        bus.write_phys_u32(req, VIRTIO_BLK_T_OUT);
        bus.write_phys_u64(req + 8, u64::MAX);
        write_desc(&mut bus, 1, data, SECTOR_SIZE as u32, VIRTQ_DESC_F_NEXT, 2);
        bus.write_phys_u16(avail + 6, 0);
        bus.write_phys_u16(avail + 2, 2);
        bus.write_phys_u8(status, 0xFF);
        assert_eq!(dev.process_queue(&mut bus), 1);
        assert_eq!(bus.read_phys_u8(status), VIRTIO_BLK_S_IOERR);
    }
}
