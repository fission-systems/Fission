//! VirtIO-MMIO v2 transport and split virtqueues shared by the VirtIO devices.
//!
//! Reference: Virtual I/O Device (VIRTIO) 1.1, sections 2.1, 2.6 and 4.2.
//!
//! A driver error the device cannot attribute to one request (a ring outside
//! RAM, an available index further ahead than the queue is long, a descriptor
//! loop, a bad queue size) sets DEVICE_NEEDS_RESET, sends a configuration
//! change notification, and stops all queue processing until the driver writes
//! 0 to Status. Indirect descriptors, event indexes and notification
//! suppression are not offered.

use crate::system::bus::{BusError, IrqEvent, PhysMemory};
use crate::system::devices::dma::{IrqPin, SgList, guest_addr, set_high, set_low};

pub const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976; // "virt"
pub const VIRTIO_MMIO_VERSION: u32 = 2;
pub const VIRTIO_VENDOR_ID: u32 = 0x4649_5353; // "FISS"
/// Largest queue a driver may configure.
pub const QUEUE_NUM_MAX: u16 = 128;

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
/// Device-specific configuration space, which each device serves itself.
pub(super) const REG_CONFIG_BASE: u64 = 0x100;

const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FEATURES_OK: u32 = 8;
const STATUS_NEEDS_RESET: u32 = 0x40;

const INTERRUPT_USED: u32 = 1;
const INTERRUPT_CONFIG: u32 = 2;

const FEATURE_VERSION_1: u64 = 1 << 32;

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;
const DESC_F_INDIRECT: u16 = 4;

/// The driver broke the virtqueue protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct QueueError;

impl From<BusError> for QueueError {
    fn from(_: BusError) -> Self {
        Self
    }
}

/// One descriptor chain: device-readable buffers, then device-writable ones.
#[derive(Debug)]
pub(super) struct Chain {
    pub head: u16,
    pub readable: SgList,
    pub writable: SgList,
}

#[derive(Clone, Copy, Debug, Default)]
struct VirtQueue {
    num: u32,
    ready: bool,
    notified: bool,
    desc: u64,
    driver: u64,
    device: u64,
    next_avail: u16,
    next_used: u16,
}

impl VirtQueue {
    fn size(&self) -> u16 {
        self.num as u16
    }

    /// Whether the driver's queue size and ring alignment are legal.
    fn is_valid(&self) -> bool {
        self.num.is_power_of_two()
            && self.num <= u32::from(QUEUE_NUM_MAX)
            && self.desc.is_multiple_of(16)
            && self.driver.is_multiple_of(2)
            && self.device.is_multiple_of(4)
    }

    /// Take the next available chain, if there is one.
    fn pop(&mut self, mem: &PhysMemory) -> Result<Option<Chain>, QueueError> {
        let available = mem
            .read_u16(guest_addr(self.driver, 2)?)?
            .wrapping_sub(self.next_avail);
        if available == 0 {
            return Ok(None);
        }
        if available > self.size() {
            return Err(QueueError);
        }
        let slot = u64::from(self.next_avail % self.size());
        let head = mem.read_u16(guest_addr(self.driver, 4 + slot * 2)?)?;
        let chain = self.read_chain(mem, head)?;
        self.next_avail = self.next_avail.wrapping_add(1);
        Ok(Some(chain))
    }

    fn read_chain(&self, mem: &PhysMemory, head: u16) -> Result<Chain, QueueError> {
        let mut readable = Vec::new();
        let mut writable = Vec::new();
        let mut index = head;
        // A chain visits each descriptor at most once.
        for _ in 0..self.size() {
            if index >= self.size() {
                return Err(QueueError);
            }
            let mut raw = [0u8; 16];
            mem.read_bytes(guest_addr(self.desc, u64::from(index) * 16)?, &mut raw)?;
            let [
                a0,
                a1,
                a2,
                a3,
                a4,
                a5,
                a6,
                a7,
                l0,
                l1,
                l2,
                l3,
                f0,
                f1,
                n0,
                n1,
            ] = raw;
            let addr = u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
            let len = u32::from_le_bytes([l0, l1, l2, l3]);
            let flags = u16::from_le_bytes([f0, f1]);
            if (flags & DESC_F_INDIRECT) != 0 {
                return Err(QueueError);
            }
            if (flags & DESC_F_WRITE) != 0 {
                writable.push((addr, len));
            } else if writable.is_empty() {
                readable.push((addr, len));
            } else {
                return Err(QueueError);
            }
            if (flags & DESC_F_NEXT) == 0 {
                return Ok(Chain {
                    head,
                    readable: SgList::new(readable),
                    writable: SgList::new(writable),
                });
            }
            index = u16::from_le_bytes([n0, n1]);
        }
        Err(QueueError)
    }

    fn push_used(&mut self, mem: &mut PhysMemory, head: u16, len: u32) -> Result<(), QueueError> {
        let slot = u64::from(self.next_used % self.size());
        let mut elem = [0u8; 8];
        elem[..4].copy_from_slice(&u32::from(head).to_le_bytes());
        elem[4..].copy_from_slice(&len.to_le_bytes());
        mem.write_bytes(guest_addr(self.device, 4 + slot * 8)?, &elem)?;
        self.next_used = self.next_used.wrapping_add(1);
        mem.write_bytes(guest_addr(self.device, 2)?, &self.next_used.to_le_bytes())?;
        Ok(())
    }
}

/// Register file, queues and interrupt of one VirtIO-MMIO device.
#[derive(Debug)]
pub(super) struct Transport<const QUEUES: usize> {
    device_id: u32,
    features: u64,
    irq: IrqPin,
    device_features_sel: u32,
    driver_features_sel: u32,
    driver_features: u64,
    queue_sel: u32,
    queues: [VirtQueue; QUEUES],
    interrupt_status: u32,
    status: u32,
}

impl<const QUEUES: usize> Transport<QUEUES> {
    /// `features` are the device's own bits; VERSION_1 is always offered.
    pub(super) fn new(device_id: u32, features: u64, irq_line: u8) -> Self {
        Self {
            device_id,
            features: features | FEATURE_VERSION_1,
            irq: IrqPin::new(irq_line),
            device_features_sel: 0,
            driver_features_sel: 0,
            driver_features: 0,
            queue_sel: 0,
            queues: [VirtQueue::default(); QUEUES],
            interrupt_status: 0,
            status: 0,
        }
    }

    /// Return every register and queue to its reset value.
    pub(super) fn reset(&mut self) {
        self.device_features_sel = 0;
        self.driver_features_sel = 0;
        self.driver_features = 0;
        self.queue_sel = 0;
        self.queues = [VirtQueue::default(); QUEUES];
        self.status = 0;
        self.interrupt_status = 0;
        self.update_irq();
    }

    /// Whether queue processing is allowed.
    pub(super) fn running(&self) -> bool {
        (self.status & (STATUS_DRIVER_OK | STATUS_NEEDS_RESET)) == STATUS_DRIVER_OK
    }

    /// Whether the driver has asked for `queue` to be serviced.
    pub(super) fn notified(&self, queue: usize) -> bool {
        self.queues[queue].notified && self.queues[queue].ready
    }

    /// Next available chain of `queue`. An empty queue clears its notification;
    /// a protocol error stops the device.
    pub(super) fn pop(&mut self, mem: &PhysMemory, queue: usize) -> Option<Chain> {
        if !self.running() || !self.queues[queue].ready {
            return None;
        }
        match self.queues[queue].pop(mem) {
            Ok(Some(chain)) => Some(chain),
            Ok(None) => {
                self.queues[queue].notified = false;
                None
            }
            Err(QueueError) => {
                self.fail();
                None
            }
        }
    }

    /// Return a chain to the driver with `len` bytes written, and interrupt.
    /// A queue the driver has taken back meanwhile gets nothing.
    pub(super) fn complete(&mut self, mem: &mut PhysMemory, queue: usize, head: u16, len: u32) {
        if !self.queues[queue].ready {
            return;
        }
        match self.queues[queue].push_used(mem, head, len) {
            Ok(()) => {
                self.interrupt_status |= INTERRUPT_USED;
                self.update_irq();
            }
            Err(QueueError) => self.fail(),
        }
    }

    /// Stop until the driver resets the device.
    pub(super) fn fail(&mut self) {
        self.status |= STATUS_NEEDS_RESET;
        if (self.status & STATUS_DRIVER_OK) != 0 {
            self.interrupt_status |= INTERRUPT_CONFIG;
        }
        self.update_irq();
    }

    fn update_irq(&mut self) {
        self.irq.set(self.interrupt_status != 0);
    }

    pub(super) fn take_irq_events(&mut self) -> Vec<IrqEvent> {
        self.irq.take_events()
    }

    fn selected(&self) -> Option<&VirtQueue> {
        self.queues.get(self.queue_sel as usize)
    }

    pub(super) fn read(&self, offset: u64) -> u32 {
        match offset {
            REG_MAGIC => VIRTIO_MMIO_MAGIC,
            REG_VERSION => VIRTIO_MMIO_VERSION,
            REG_DEVICE_ID => self.device_id,
            REG_VENDOR_ID => VIRTIO_VENDOR_ID,
            REG_DEVICE_FEATURES => match self.device_features_sel {
                0 => self.features as u32,
                1 => (self.features >> 32) as u32,
                _ => 0,
            },
            // Zero tells the driver the selected queue does not exist.
            REG_QUEUE_NUM_MAX => self.selected().map_or(0, |_| u32::from(QUEUE_NUM_MAX)),
            REG_QUEUE_READY => self.selected().map_or(0, |q| u32::from(q.ready)),
            REG_INTERRUPT_STATUS => self.interrupt_status,
            REG_STATUS => self.status,
            _ => 0,
        }
    }

    /// Returns whether the write reset the device.
    pub(super) fn write(&mut self, offset: u64, value: u32) -> bool {
        match offset {
            REG_DEVICE_FEATURES_SEL => self.device_features_sel = value,
            REG_DRIVER_FEATURES_SEL => self.driver_features_sel = value,
            REG_DRIVER_FEATURES => match self.driver_features_sel {
                0 => set_low(&mut self.driver_features, value),
                1 => set_high(&mut self.driver_features, value),
                _ => {}
            },
            REG_QUEUE_SEL => self.queue_sel = value,
            REG_QUEUE_NOTIFY => {
                if let Some(queue) = self.queues.get_mut(value as usize) {
                    queue.notified = true;
                }
            }
            REG_INTERRUPT_ACK => {
                self.interrupt_status &= !value;
                self.update_irq();
            }
            REG_STATUS if value == 0 => {
                self.reset();
                return true;
            }
            REG_STATUS => self.write_status(value),
            _ => self.write_queue(offset, value),
        }
        false
    }

    fn write_status(&mut self, value: u32) {
        // Only a reset clears DEVICE_NEEDS_RESET.
        let mut status = (value & 0xFF) | (self.status & STATUS_NEEDS_RESET);
        let accepted = self.driver_features & !self.features == 0
            && self.driver_features & FEATURE_VERSION_1 != 0;
        if !accepted {
            // The driver re-reads Status to learn that its features were refused.
            status &= !STATUS_FEATURES_OK;
        }
        self.status = status;
    }

    fn write_queue(&mut self, offset: u64, value: u32) {
        let Some(queue) = self.queues.get_mut(self.queue_sel as usize) else {
            return;
        };
        match offset {
            REG_QUEUE_READY => {
                if value & 1 == 0 {
                    queue.ready = false;
                } else if queue.is_valid() {
                    queue.ready = true;
                } else {
                    self.fail();
                }
            }
            // The layout is fixed while the queue is ready.
            _ if queue.ready => {}
            REG_QUEUE_NUM => queue.num = value,
            REG_QUEUE_DESC_LO => set_low(&mut queue.desc, value),
            REG_QUEUE_DESC_HI => set_high(&mut queue.desc, value),
            REG_QUEUE_DRIVER_LO => set_low(&mut queue.driver, value),
            REG_QUEUE_DRIVER_HI => set_high(&mut queue.driver, value),
            REG_QUEUE_DEVICE_LO => set_low(&mut queue.device, value),
            REG_QUEUE_DEVICE_HI => set_high(&mut queue.device, value),
            _ => {}
        }
    }
}

/// Read `size` bytes at `offset` of a device's configuration space.
pub(super) fn read_config(config: &[u8], offset: u64, size: u8) -> u64 {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    config
        .iter()
        .skip(start)
        .take(usize::from(size))
        .rev()
        .fold(0, |acc, &byte| (acc << 8) | u64::from(byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DESC: u64 = 0x1000;
    const AVAIL: u64 = 0x2000;

    fn desc(mem: &mut PhysMemory, index: u64, addr: u64, len: u32, flags: u16, next: u16) {
        let mut raw = [0u8; 16];
        raw[..8].copy_from_slice(&addr.to_le_bytes());
        raw[8..12].copy_from_slice(&len.to_le_bytes());
        raw[12..14].copy_from_slice(&flags.to_le_bytes());
        raw[14..].copy_from_slice(&next.to_le_bytes());
        mem.write_bytes(DESC + index * 16, &raw).unwrap();
    }

    fn queue_with(avail_idx: u16, head: u16) -> (PhysMemory, VirtQueue) {
        let mut mem = PhysMemory::with_ram(0x8000);
        mem.write_bytes(AVAIL + 2, &avail_idx.to_le_bytes())
            .unwrap();
        mem.write_bytes(AVAIL + 4, &head.to_le_bytes()).unwrap();
        let queue = VirtQueue {
            num: 4,
            ready: true,
            desc: DESC,
            driver: AVAIL,
            device: 0x3000,
            ..VirtQueue::default()
        };
        (mem, queue)
    }

    #[test]
    fn a_chain_is_bounded_by_the_queue_size() {
        // Descriptors 0 -> 1 -> 0 never end.
        let (mut mem, mut queue) = queue_with(1, 0);
        desc(&mut mem, 0, 0x4000, 8, DESC_F_NEXT, 1);
        desc(&mut mem, 1, 0x4000, 8, DESC_F_NEXT, 0);
        assert!(matches!(queue.pop(&mem), Err(QueueError)));

        // A chain as long as the queue is legal.
        for i in 0..4u16 {
            let flags = if i < 3 { DESC_F_NEXT } else { 0 };
            desc(&mut mem, u64::from(i), 0x4000, 8, flags, i + 1);
        }
        let chain = queue.pop(&mem).unwrap().unwrap();
        assert_eq!(chain.readable.remaining(), 32);
        assert!(matches!(queue.pop(&mem), Ok(None)));
    }

    #[test]
    fn protocol_errors_are_reported_not_followed() {
        // The available index is further ahead than the queue is long.
        let (mem, mut queue) = queue_with(5, 0);
        assert!(matches!(queue.pop(&mem), Err(QueueError)));
        // Head and next indexes outside the table.
        let (mut mem, mut queue) = queue_with(1, 4);
        assert!(matches!(queue.pop(&mem), Err(QueueError)));
        mem.write_bytes(AVAIL + 4, &[0, 0]).unwrap();
        desc(&mut mem, 0, 0x4000, 8, DESC_F_NEXT, 9);
        assert!(matches!(queue.pop(&mem), Err(QueueError)));
        // Indirect table, and a readable buffer after a writable one.
        desc(&mut mem, 0, 0x4000, 16, DESC_F_INDIRECT, 0);
        assert!(matches!(queue.pop(&mem), Err(QueueError)));
        desc(&mut mem, 0, 0x4000, 8, DESC_F_WRITE | DESC_F_NEXT, 1);
        desc(&mut mem, 1, 0x4000, 8, 0, 0);
        assert!(matches!(queue.pop(&mem), Err(QueueError)));
        // Rings at the end of the address space.
        queue.driver = u64::MAX - 1;
        assert!(matches!(queue.pop(&mem), Err(QueueError)));
        queue.device = u64::MAX - 3;
        assert!(queue.push_used(&mut mem, 0, 0).is_err());
    }

    #[test]
    fn features_the_device_did_not_offer_clear_features_ok() {
        let mut t: Transport<1> = Transport::new(2, 1 << 9, 5);
        t.write(REG_DRIVER_FEATURES_SEL, 0);
        t.write(REG_DRIVER_FEATURES, 1 << 28);
        t.write(REG_DRIVER_FEATURES_SEL, 1);
        t.write(REG_DRIVER_FEATURES, 1);
        t.write(REG_STATUS, 0xB);
        assert_eq!(t.read(REG_STATUS), 3);
        t.write(REG_DRIVER_FEATURES_SEL, 0);
        t.write(REG_DRIVER_FEATURES, 1 << 9);
        t.write(REG_STATUS, 0xB);
        assert_eq!(t.read(REG_STATUS), 0xB);
        t.write(REG_QUEUE_SEL, 1);
        assert_eq!(t.read(REG_QUEUE_NUM_MAX), 0, "queue 1 does not exist");
    }

    #[test]
    fn an_illegal_queue_size_needs_a_reset() {
        for num in [0u32, 3, 256] {
            let mut t: Transport<1> = Transport::new(2, 0, 5);
            t.write(REG_STATUS, 7);
            t.write(REG_QUEUE_NUM, num);
            t.write(REG_QUEUE_READY, 1);
            assert_eq!(t.read(REG_QUEUE_READY), 0);
            assert_eq!(t.read(REG_STATUS), 0x47);
            assert_eq!(t.read(REG_INTERRUPT_STATUS), INTERRUPT_CONFIG);
            // Writing Status does not clear the condition; a reset does.
            t.write(REG_STATUS, 7);
            assert!(!t.running());
            assert!(t.write(REG_STATUS, 0));
            assert_eq!(t.read(REG_STATUS), 0);
            assert_eq!(t.read(REG_INTERRUPT_STATUS), 0);
        }
    }
}
