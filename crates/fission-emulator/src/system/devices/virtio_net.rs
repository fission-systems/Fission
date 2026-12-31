//! Cleanroom VirtIO-MMIO v2 network device (`virtio-net`, deterministic loopback).

use std::any::Any;
use std::collections::VecDeque;

use crate::system::bus::{IoDevice, IrqEvent, SystemBus};
use crate::system::devices::virtio_blk::{
    VIRTIO_MMIO_MAGIC, VIRTIO_MMIO_VERSION, VIRTIO_VENDOR_ID,
};

pub const VIRTIO_DEV_NET: u32 = 1;
const VIRTIO_NET_HDR_SIZE: usize = 12;
const VIRTIO_NET_F_MAC: u32 = 1 << 5;
const VIRTIO_NET_F_STATUS: u32 = 1 << 16;
const VIRTIO_NET_S_LINK_UP: u16 = 1;
const VIRTQ_DESC_F_NEXT: u16 = 1;

const REG_MAGIC: u64 = 0x000;
const REG_VERSION: u64 = 0x004;
const REG_DEVICE_ID: u64 = 0x008;
const REG_VENDOR_ID: u64 = 0x00C;
const REG_DEVICE_FEATURES: u64 = 0x010;
const REG_DEVICE_FEATURES_SEL: u64 = 0x014;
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

#[derive(Clone, Copy, Debug, Default)]
struct NetQueue {
    num: u32,
    ready: u32,
    desc: u64,
    driver: u64,
    device: u64,
    last_avail_idx: u16,
}

/// Deterministic pure-Rust `virtio-net` MMIO v2 device with loopback queue.
pub struct VirtioNet {
    mac: [u8; 6],
    irq_line: u8,
    device_features_sel: u32,
    queue_sel: usize,
    queues: [NetQueue; 2], // 0 = RX, 1 = TX
    interrupt_status: u32,
    status: u32,
    loopback: bool,
    tx_packets: VecDeque<Vec<u8>>,
    rx_packets: VecDeque<Vec<u8>>,
    pending_irqs: Vec<IrqEvent>,
}

impl VirtioNet {
    pub fn new(mac: [u8; 6], irq_line: u8) -> Self {
        Self {
            mac,
            irq_line,
            device_features_sel: 0,
            queue_sel: 0,
            queues: [NetQueue::default(); 2],
            interrupt_status: 0,
            status: 0,
            loopback: true,
            tx_packets: VecDeque::new(),
            rx_packets: VecDeque::new(),
            pending_irqs: Vec::new(),
        }
    }

    pub fn push_rx_frame(&mut self, frame: Vec<u8>) {
        self.rx_packets.push_back(frame);
    }

    pub fn pop_tx_frame(&mut self) -> Option<Vec<u8>> {
        self.tx_packets.pop_front()
    }

    /// Process TX queue (queue 1) and deliver queued RX frames into queue 0.
    pub fn process_queues(&mut self, bus: &mut SystemBus) -> usize {
        let mut processed = 0usize;

        // TX (queue 1).
        if self.queues[1].ready != 0 && self.queues[1].num > 0 {
            let qsz = self.queues[1].num as u16;
            let avail_idx = bus.read_phys_u16(self.queues[1].driver + 2);
            while self.queues[1].last_avail_idx != avail_idx {
                let slot = (self.queues[1].last_avail_idx % qsz) as u64;
                let head = bus.read_phys_u16(self.queues[1].driver + 4 + slot * 2);
                let mut idx = head;
                let mut buf = Vec::new();
                for _ in 0..32 {
                    if idx >= qsz {
                        break;
                    }
                    let d_addr = self.queues[1].desc + u64::from(idx) * 16;
                    let addr = bus.read_phys_u64(d_addr);
                    let len = bus.read_phys_u32(d_addr + 8) as usize;
                    let flags = bus.read_phys_u16(d_addr + 12);
                    let next = bus.read_phys_u16(d_addr + 14);
                    const MAX_TX_BYTES: usize = 65_536 + VIRTIO_NET_HDR_SIZE;
                    let remaining = MAX_TX_BYTES.saturating_sub(buf.len());
                    if len > remaining {
                        buf.clear();
                        break;
                    }
                    if len > 0 {
                        let mut seg = vec![0u8; len];
                        if bus.read_phys_bytes(addr, &mut seg).is_ok() {
                            buf.extend_from_slice(&seg);
                        }
                    }
                    if (flags & VIRTQ_DESC_F_NEXT) == 0 {
                        break;
                    }
                    idx = next;
                }
                if buf.len() >= VIRTIO_NET_HDR_SIZE {
                    let frame = buf[VIRTIO_NET_HDR_SIZE..].to_vec();
                    if self.loopback {
                        self.rx_packets.push_back(frame.clone());
                    }
                    self.tx_packets.push_back(frame);
                }
                let used_idx = bus.read_phys_u16(self.queues[1].device + 2);
                let used_slot = (used_idx % qsz) as u64;
                let elem = self.queues[1].device + 4 + used_slot * 8;
                bus.write_phys_u32(elem, u32::from(head));
                bus.write_phys_u32(elem + 4, 0);
                bus.write_phys_u16(self.queues[1].device + 2, used_idx.wrapping_add(1));
                self.queues[1].last_avail_idx = self.queues[1].last_avail_idx.wrapping_add(1);
                processed += 1;
            }
        }

        // RX (queue 0).
        if self.queues[0].ready != 0 && self.queues[0].num > 0 {
            let qsz = self.queues[0].num as u16;
            let avail_idx = bus.read_phys_u16(self.queues[0].driver + 2);
            while self.queues[0].last_avail_idx != avail_idx {
                let Some(frame) = self.rx_packets.pop_front() else {
                    break;
                };
                let slot = (self.queues[0].last_avail_idx % qsz) as u64;
                let head = bus.read_phys_u16(self.queues[0].driver + 4 + slot * 2);
                let mut pkt = vec![0u8; VIRTIO_NET_HDR_SIZE];
                pkt.extend_from_slice(&frame);
                let mut written = 0usize;
                let mut idx = head;
                for _ in 0..32 {
                    if idx >= qsz || written >= pkt.len() {
                        break;
                    }
                    let d_addr = self.queues[0].desc + u64::from(idx) * 16;
                    let addr = bus.read_phys_u64(d_addr);
                    let cap = bus.read_phys_u32(d_addr + 8) as usize;
                    let flags = bus.read_phys_u16(d_addr + 12);
                    let next = bus.read_phys_u16(d_addr + 14);
                    let chunk = cap.min(pkt.len() - written);
                    if chunk > 0 {
                        let _ = bus.write_phys_bytes(addr, &pkt[written..written + chunk]);
                        written += chunk;
                    }
                    if (flags & VIRTQ_DESC_F_NEXT) == 0 {
                        break;
                    }
                    idx = next;
                }
                let write_len = written;

                let used_idx = bus.read_phys_u16(self.queues[0].device + 2);
                let used_slot = (used_idx % qsz) as u64;
                let elem = self.queues[0].device + 4 + used_slot * 8;
                bus.write_phys_u32(elem, u32::from(head));
                bus.write_phys_u32(elem + 4, write_len as u32);
                bus.write_phys_u16(self.queues[0].device + 2, used_idx.wrapping_add(1));
                self.queues[0].last_avail_idx = self.queues[0].last_avail_idx.wrapping_add(1);
                processed += 1;
            }
        }

        if processed > 0 {
            self.interrupt_status |= 1;
            self.pending_irqs.push(IrqEvent {
                line: self.irq_line,
                asserted: true,
            });
        }
        processed
    }
}

impl IoDevice for VirtioNet {
    fn name(&self) -> &str {
        "virtio_net"
    }

    fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
        if offset >= REG_CONFIG_BASE {
            let mut cfg = [0u8; 8];
            cfg[0..6].copy_from_slice(&self.mac);
            cfg[6..8].copy_from_slice(&VIRTIO_NET_S_LINK_UP.to_le_bytes());
            let rel = (offset - REG_CONFIG_BASE) as usize;
            let mut out = 0u64;
            for i in 0..usize::from(size) {
                if rel + i < cfg.len() {
                    out |= u64::from(cfg[rel + i]) << (i * 8);
                }
            }
            return out;
        }
        match offset {
            REG_MAGIC => u64::from(VIRTIO_MMIO_MAGIC),
            REG_VERSION => u64::from(VIRTIO_MMIO_VERSION),
            REG_DEVICE_ID => u64::from(VIRTIO_DEV_NET),
            REG_VENDOR_ID => u64::from(VIRTIO_VENDOR_ID),
            REG_DEVICE_FEATURES => match self.device_features_sel {
                0 => u64::from(VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS),
                1 => 1, // VIRTIO_F_VERSION_1
                _ => 0,
            },
            REG_QUEUE_NUM_MAX => 128,
            REG_QUEUE_READY => u64::from(self.queues[self.queue_sel].ready),
            REG_INTERRUPT_STATUS => u64::from(self.interrupt_status),
            REG_STATUS => u64::from(self.status),
            _ => 0,
        }
    }

    fn mmio_write(&mut self, offset: u64, _size: u8, value: u64) {
        let v = value as u32;
        match offset {
            REG_DEVICE_FEATURES_SEL => self.device_features_sel = v,
            REG_QUEUE_SEL => self.queue_sel = (v as usize).min(1),
            REG_QUEUE_NUM => self.queues[self.queue_sel].num = v.min(128),
            REG_QUEUE_READY => self.queues[self.queue_sel].ready = v & 1,
            REG_QUEUE_NOTIFY => {}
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
                    self.queues = [NetQueue::default(); 2];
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
                let q = &mut self.queues[self.queue_sel];
                q.desc = (q.desc & 0xFFFF_FFFF_0000_0000) | u64::from(v);
            }
            REG_QUEUE_DESC_HI => {
                let q = &mut self.queues[self.queue_sel];
                q.desc = (q.desc & 0x0000_0000_FFFF_FFFF) | (u64::from(v) << 32);
            }
            REG_QUEUE_DRIVER_LO => {
                let q = &mut self.queues[self.queue_sel];
                q.driver = (q.driver & 0xFFFF_FFFF_0000_0000) | u64::from(v);
            }
            REG_QUEUE_DRIVER_HI => {
                let q = &mut self.queues[self.queue_sel];
                q.driver = (q.driver & 0x0000_0000_FFFF_FFFF) | (u64::from(v) << 32);
            }
            REG_QUEUE_DEVICE_LO => {
                let q = &mut self.queues[self.queue_sel];
                q.device = (q.device & 0xFFFF_FFFF_0000_0000) | u64::from(v);
            }
            REG_QUEUE_DEVICE_HI => {
                let q = &mut self.queues[self.queue_sel];
                q.device = (q.device & 0x0000_0000_FFFF_FFFF) | (u64::from(v) << 32);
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

    #[test]
    fn virtio_net_loopback_tx_and_rx() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut net = VirtioNet::new([0x52, 0x54, 0x00, 0x12, 0x34, 0x56], 11);
        assert_eq!(net.mmio_read(REG_DEVICE_ID, 4), u64::from(VIRTIO_DEV_NET));
        assert_eq!(
            net.mmio_read(REG_CONFIG_BASE + 6, 2),
            u64::from(VIRTIO_NET_S_LINK_UP)
        );

        // Configure RX (0) and TX (1) queues.
        for (q, base) in [(0u64, 0x1000u64), (1u64, 0x4000u64)] {
            net.mmio_write(REG_QUEUE_SEL, 4, q);
            net.mmio_write(REG_QUEUE_NUM, 4, 8);
            net.mmio_write(REG_QUEUE_DESC_LO, 4, base);
            net.mmio_write(REG_QUEUE_DRIVER_LO, 4, base + 0x1000);
            net.mmio_write(REG_QUEUE_DEVICE_LO, 4, base + 0x2000);
            net.mmio_write(REG_QUEUE_READY, 4, 1);
        }

        // Post an Ethernet frame on TX queue.
        let tx_buf = 0x7000u64;
        let rx_buf = 0x8000u64;
        let mut pkt = vec![0u8; VIRTIO_NET_HDR_SIZE];
        pkt.extend_from_slice(b"HELLO_ETH");
        bus.write_phys_bytes(tx_buf, &pkt).unwrap();
        bus.write_phys_u64(0x4000, tx_buf);
        bus.write_phys_u32(0x4008, pkt.len() as u32);
        bus.write_phys_u16(0x5004, 0);
        bus.write_phys_u16(0x5002, 1);

        // Post an RX descriptor ready to receive looped-back frame.
        bus.write_phys_u64(0x1000, rx_buf);
        bus.write_phys_u32(0x1008, 64);
        bus.write_phys_u16(0x2004, 0);
        bus.write_phys_u16(0x2002, 1);

        assert_eq!(net.process_queues(&mut bus), 2);
        let mut got = vec![0u8; pkt.len()];
        bus.read_phys_bytes(rx_buf, &mut got).unwrap();
        assert_eq!(&got[VIRTIO_NET_HDR_SIZE..], b"HELLO_ETH");

        // Multi-descriptor TX/RX (12B virtio_net_hdr in desc 0, payload in desc 1).
        let tx_hdr = 0x7100u64;
        let tx_pay = 0x7200u64;
        let rx_hdr = 0x8100u64;
        let rx_pay = 0x8200u64;
        bus.write_phys_bytes(tx_hdr, &[0u8; VIRTIO_NET_HDR_SIZE])
            .unwrap();
        bus.write_phys_bytes(tx_pay, b"SG_FRAME").unwrap();
        // TX desc 1 -> 2
        bus.write_phys_u64(0x4010, tx_hdr);
        bus.write_phys_u32(0x4018, VIRTIO_NET_HDR_SIZE as u32);
        bus.write_phys_u16(0x401C, VIRTQ_DESC_F_NEXT);
        bus.write_phys_u16(0x401E, 2);
        bus.write_phys_u64(0x4020, tx_pay);
        bus.write_phys_u32(0x4028, 8);
        bus.write_phys_u16(0x402C, 0);
        bus.write_phys_u16(0x5006, 1);
        bus.write_phys_u16(0x5002, 2);
        // RX desc 1 -> 2
        bus.write_phys_u64(0x1010, rx_hdr);
        bus.write_phys_u32(0x1018, VIRTIO_NET_HDR_SIZE as u32);
        bus.write_phys_u16(0x101C, VIRTQ_DESC_F_NEXT);
        bus.write_phys_u16(0x101E, 2);
        bus.write_phys_u64(0x1020, rx_pay);
        bus.write_phys_u32(0x1028, 32);
        bus.write_phys_u16(0x102C, 0);
        bus.write_phys_u16(0x2006, 1);
        bus.write_phys_u16(0x2002, 2);

        assert_eq!(net.process_queues(&mut bus), 2);
        let mut sg_got = [0u8; 8];
        bus.read_phys_bytes(rx_pay, &mut sg_got).unwrap();
        assert_eq!(&sg_got, b"SG_FRAME");

        // Oversized TX descriptor length must be rejected without host OOM allocation.
        let prev_tx = net.tx_packets.len();
        bus.write_phys_u64(0x4000, tx_hdr);
        bus.write_phys_u32(0x4008, u32::MAX);
        bus.write_phys_u16(0x400C, 0);
        bus.write_phys_u16(0x5004 + 2 * 2, 0);
        bus.write_phys_u16(0x5002, 3);
        let _ = net.process_queues(&mut bus);
        assert_eq!(net.tx_packets.len(), prev_tx);

        // Verify 64-bit queue address HI/LO preservation and IRQ deassert on device reset.
        let _ = net.poll_irqs();
        net.mmio_write(REG_QUEUE_SEL, 4, 0);
        net.mmio_write(REG_QUEUE_DESC_HI, 4, 0x0000_0002);
        net.mmio_write(REG_QUEUE_DESC_LO, 4, 0x1234_5000);
        net.mmio_write(REG_QUEUE_DRIVER_HI, 4, 0x0000_0003);
        net.mmio_write(REG_QUEUE_DRIVER_LO, 4, 0x2234_5000);
        net.mmio_write(REG_QUEUE_DEVICE_HI, 4, 0x0000_0004);
        net.mmio_write(REG_QUEUE_DEVICE_LO, 4, 0x3234_5000);
        assert_eq!(net.queues[0].desc, 0x0000_0002_1234_5000);
        assert_eq!(net.queues[0].driver, 0x0000_0003_2234_5000);
        assert_eq!(net.queues[0].device, 0x0000_0004_3234_5000);
        net.mmio_write(REG_STATUS, 4, 0);
        let irqs = net.poll_irqs();
        assert_eq!(irqs.len(), 1);
        assert!(!irqs[0].asserted);
    }

    #[test]
    fn virtio_net_rx_rejects_out_of_bounds_desc_index() {
        let mut bus = SystemBus::new();
        bus.map_ram(0, 0x10_0000).unwrap();
        let mut net = VirtioNet::new([0x52, 0x54, 0x00, 0x12, 0x34, 0x56], 11);

        // Configure RX queue 0 with queue_num = 4.
        net.mmio_write(REG_QUEUE_SEL, 4, 0);
        net.mmio_write(REG_QUEUE_NUM, 4, 4);
        net.mmio_write(REG_QUEUE_DESC_LO, 4, 0x1000);
        net.mmio_write(REG_QUEUE_DRIVER_LO, 4, 0x2000);
        net.mmio_write(REG_QUEUE_DEVICE_LO, 4, 0x3000);
        net.mmio_write(REG_QUEUE_READY, 4, 1);

        // Poison memory beyond descriptor table slot 4 (desc[10]) with a valid-looking buffer.
        let sentinel_buf = 0x8000u64;
        bus.write_phys_u64(0x1000 + 10 * 16, sentinel_buf);
        bus.write_phys_u32(0x1000 + 10 * 16 + 8, 64);
        bus.write_phys_u16(0x2004, 10); // head = 10 >= qsz (4)
        bus.write_phys_u16(0x2002, 1);

        net.push_rx_frame(b"OOB_TEST".to_vec());
        assert_eq!(net.process_queues(&mut bus), 1);
        // Must NOT have DMA-written into sentinel_buf via out-of-bounds descriptor 10.
        assert_eq!(bus.read_phys_u32(0x3008), 0); // used.len == 0
        let mut got = [0u8; 8];
        bus.read_phys_bytes(sentinel_buf, &mut got).unwrap();
        assert_eq!(got, [0u8; 8]);
    }
}
