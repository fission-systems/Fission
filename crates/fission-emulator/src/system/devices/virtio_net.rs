//! VirtIO network device (`virtio-net`) on the VirtIO-MMIO v2 transport.
//!
//! There is no host network. A transmitted frame is kept for the host
//! ([`VirtioNet::pop_tx_frame`]) and looped back to the guest's receive queue.
//! Both directions hold at most [`MAX_QUEUED_FRAMES`] frames of at most
//! [`MAX_FRAME`] bytes. A full receive backlog drops new frames, as a congested
//! link would; the host's copy of transmitted frames keeps the newest.

use std::any::Any;
use std::collections::VecDeque;

use crate::system::bus::{IoDevice, IrqEvent, PhysMemory};
use crate::system::devices::dma::{COMMAND_COST, SERVICE_BYTES, read_dwords, write_dwords};
use crate::system::devices::virtio_mmio::{Chain, REG_CONFIG_BASE, Transport, read_config};

pub const VIRTIO_DEV_NET: u32 = 1;
/// Largest frame carried in either direction. No segmentation offload is
/// offered, so a driver has no use for more.
pub const MAX_FRAME: usize = 0x1_0000;
/// Frames held per direction.
pub const MAX_QUEUED_FRAMES: usize = 256;

const VIRTIO_NET_HDR_SIZE: usize = 12;
const VIRTIO_NET_F_MAC: u64 = 1 << 5;
const VIRTIO_NET_F_STATUS: u64 = 1 << 16;
const VIRTIO_NET_S_LINK_UP: u16 = 1;

const RX: usize = 0;
const TX: usize = 1;

/// Deterministic pure-Rust `virtio-net` MMIO v2 device with loopback queue.
pub struct VirtioNet {
    mac: [u8; 6],
    transport: Transport<2>,
    tx_frames: VecDeque<Vec<u8>>,
    rx_frames: VecDeque<Vec<u8>>,
}

impl VirtioNet {
    pub fn new(mac: [u8; 6], irq_line: u8) -> Self {
        let features = VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS;
        Self {
            mac,
            transport: Transport::new(VIRTIO_DEV_NET, features, irq_line),
            tx_frames: VecDeque::new(),
            rx_frames: VecDeque::new(),
        }
    }

    /// Offer a frame to the guest. Dropped when the receive backlog is full.
    pub fn push_rx_frame(&mut self, frame: Vec<u8>) {
        if frame.len() <= MAX_FRAME && self.rx_frames.len() < MAX_QUEUED_FRAMES {
            self.rx_frames.push_back(frame);
        }
    }

    /// Oldest kept frame the guest transmitted.
    pub fn pop_tx_frame(&mut self) -> Option<Vec<u8>> {
        self.tx_frames.pop_front()
    }

    /// Consume one transmitted chain and return the bytes moved.
    fn transmit(&mut self, mem: &mut PhysMemory, mut chain: Chain) -> u32 {
        let mut moved = 0;
        let len = usize::try_from(chain.readable.remaining()).unwrap_or(usize::MAX);
        if (VIRTIO_NET_HDR_SIZE..=VIRTIO_NET_HDR_SIZE + MAX_FRAME).contains(&len) {
            let mut packet = vec![0u8; len];
            if chain.readable.read(mem, &mut packet).is_err() {
                self.transport.fail();
                return 0;
            }
            moved = len as u32;
            let frame = packet.split_off(VIRTIO_NET_HDR_SIZE);
            self.push_rx_frame(frame.clone());
            if self.tx_frames.len() == MAX_QUEUED_FRAMES {
                self.tx_frames.pop_front();
            }
            self.tx_frames.push_back(frame);
        }
        self.transport.complete(mem, TX, chain.head, 0);
        moved
    }

    /// Store `frame` in a receive chain and return the bytes moved. A chain too
    /// small for it comes back with length 0, which a driver counts as an error.
    fn receive(&mut self, mem: &mut PhysMemory, mut chain: Chain, frame: &[u8]) -> u32 {
        let mut header = [0u8; VIRTIO_NET_HDR_SIZE];
        header[10] = 1; // num_buffers
        let len = VIRTIO_NET_HDR_SIZE + frame.len();
        let mut written = 0;
        if chain.writable.remaining() >= len as u64 {
            let stored = chain
                .writable
                .write(mem, &header)
                .and_then(|()| chain.writable.write(mem, frame));
            if stored.is_err() {
                self.transport.fail();
                return 0;
            }
            written = len as u32;
        }
        self.transport.complete(mem, RX, chain.head, written);
        written
    }
}

impl IoDevice for VirtioNet {
    fn name(&self) -> &str {
        "virtio_net"
    }

    fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
        if let Some(offset) = offset.checked_sub(REG_CONFIG_BASE) {
            let mut config = [0u8; 8];
            config[..6].copy_from_slice(&self.mac);
            config[6..].copy_from_slice(&VIRTIO_NET_S_LINK_UP.to_le_bytes());
            return read_config(&config, offset, size);
        }
        read_dwords(offset, size, |reg| self.transport.read(reg))
    }

    fn mmio_write(&mut self, offset: u64, size: u8, value: u64) {
        write_dwords(offset, size, value, |reg, v| {
            if self.transport.write(reg, v) {
                self.rx_frames.clear();
            }
        });
    }

    fn service_dma(&mut self, mem: &mut PhysMemory) {
        let mut budget = SERVICE_BYTES;
        while budget > 0
            && self.transport.notified(TX)
            && let Some(chain) = self.transport.pop(mem, TX)
        {
            let moved = self.transmit(mem, chain);
            budget = budget.saturating_sub(COMMAND_COST + moved);
        }
        // Receive buffers wait for frames, so arriving frames need no notify.
        while budget > 0
            && !self.rx_frames.is_empty()
            && let Some(chain) = self.transport.pop(mem, RX)
            && let Some(frame) = self.rx_frames.pop_front()
        {
            let moved = self.receive(mem, chain, &frame);
            budget = budget.saturating_sub(COMMAND_COST + moved);
        }
    }

    fn reset(&mut self) {
        self.tx_frames.clear();
        self.rx_frames.clear();
        self.transport.reset();
    }

    fn poll_irqs(&mut self) -> Vec<IrqEvent> {
        self.transport.take_irq_events()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}
