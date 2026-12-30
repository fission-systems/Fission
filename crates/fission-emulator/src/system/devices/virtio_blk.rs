//! VirtIO block device (`virtio-blk`) on the VirtIO-MMIO v2 transport.
//!
//! Requests complete in order: read, write and flush. Any other type completes
//! with UNSUPP; a length that is not whole sectors, a sector range past the end
//! of the disk, and a data buffer outside RAM complete with IOERR.

use std::any::Any;

use crate::system::bus::{IoDevice, IrqEvent, PhysMemory};
use crate::system::devices::ata::{BlockBackend, SECTOR_SIZE};
use crate::system::devices::dma::{
    COMMAND_COST, DiskTransfer, SERVICE_BYTES, on_disk, read_dwords, write_dwords,
};
use crate::system::devices::virtio_mmio::{Chain, REG_CONFIG_BASE, Transport, read_config};

pub const VIRTIO_DEV_BLK: u32 = 2;

const FEATURE_FLUSH: u64 = 1 << 9;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;

const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_IOERR: u8 = 1;
const VIRTIO_BLK_S_UNSUPP: u8 = 2;

/// A request whose data is still moving.
struct Request {
    head: u16,
    status_addr: u64,
    /// Bytes written to the guest if it succeeds, without the status byte.
    written: u32,
    transfer: DiskTransfer,
}

/// Cleanroom VirtIO-MMIO v2 block device.
pub struct VirtioBlk {
    disk: Box<dyn BlockBackend>,
    transport: Transport<1>,
    active: Option<Request>,
}

impl VirtioBlk {
    pub fn new(disk: Box<dyn BlockBackend>, irq_line: u8) -> Self {
        Self {
            disk,
            transport: Transport::new(VIRTIO_DEV_BLK, FEATURE_FLUSH, irq_line),
            active: None,
        }
    }

    /// Start `chain`. A request without data completes at once.
    fn start(&mut self, mem: &mut PhysMemory, mut chain: Chain) {
        let mut header = [0u8; 16];
        let status_addr = chain.writable.take_last_byte();
        let (Ok(()), Some(Ok(status_addr))) = (chain.readable.read(mem, &mut header), status_addr)
        else {
            // There is no status byte to report this to.
            self.transport.fail();
            return;
        };
        let [t0, t1, t2, t3, _, _, _, _, s0, s1, s2, s3, s4, s5, s6, s7] = header;
        let kind = u32::from_le_bytes([t0, t1, t2, t3]);
        let sector = u64::from_le_bytes([s0, s1, s2, s3, s4, s5, s6, s7]);
        let to_disk = kind == VIRTIO_BLK_T_OUT;
        let status = match kind {
            VIRTIO_BLK_T_IN | VIRTIO_BLK_T_OUT => {
                let sg = if to_disk {
                    chain.readable
                } else {
                    chain.writable
                };
                let bytes = sg.remaining();
                let sectors = bytes / SECTOR_SIZE as u64;
                if bytes.is_multiple_of(SECTOR_SIZE as u64)
                    && on_disk(self.disk.as_ref(), sector, sectors)
                    && let Ok(sectors) = u32::try_from(sectors)
                {
                    self.active = Some(Request {
                        head: chain.head,
                        status_addr,
                        written: if to_disk {
                            0
                        } else {
                            u32::try_from(bytes).unwrap_or(u32::MAX - 1)
                        },
                        transfer: DiskTransfer::new(sg, sector, sectors, to_disk),
                    });
                    return;
                }
                VIRTIO_BLK_S_IOERR
            }
            VIRTIO_BLK_T_FLUSH if self.disk.flush().is_ok() => VIRTIO_BLK_S_OK,
            VIRTIO_BLK_T_FLUSH => VIRTIO_BLK_S_IOERR,
            _ => VIRTIO_BLK_S_UNSUPP,
        };
        self.finish(mem, chain.head, status_addr, status, 0);
    }

    fn finish(
        &mut self,
        mem: &mut PhysMemory,
        head: u16,
        status_addr: u64,
        status: u8,
        written: u32,
    ) {
        if mem.write_bytes(status_addr, &[status]).is_err() {
            self.transport.fail();
            return;
        }
        self.transport.complete(mem, 0, head, written + 1);
    }
}

impl IoDevice for VirtioBlk {
    fn name(&self) -> &str {
        "virtio_blk"
    }

    fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
        if let Some(offset) = offset.checked_sub(REG_CONFIG_BASE) {
            return read_config(&self.disk.sector_count().to_le_bytes(), offset, size);
        }
        read_dwords(offset, size, |reg| self.transport.read(reg))
    }

    fn mmio_write(&mut self, offset: u64, size: u8, value: u64) {
        write_dwords(offset, size, value, |reg, v| {
            if self.transport.write(reg, v) {
                self.active = None;
            }
        });
    }

    fn service_dma(&mut self, mem: &mut PhysMemory) {
        let mut budget = SERVICE_BYTES;
        while budget > 0 {
            if let Some(request) = &mut self.active {
                let status = match request.transfer.run(self.disk.as_mut(), mem, &mut budget) {
                    Ok(false) => return,
                    Ok(true) => VIRTIO_BLK_S_OK,
                    Err(_) => VIRTIO_BLK_S_IOERR,
                };
                let (head, status_addr) = (request.head, request.status_addr);
                let written = if status == VIRTIO_BLK_S_OK {
                    request.written
                } else {
                    0
                };
                self.active = None;
                self.finish(mem, head, status_addr, status, written);
            }
            if !self.transport.notified(0) {
                return;
            }
            let Some(chain) = self.transport.pop(mem, 0) else {
                return;
            };
            budget = budget.saturating_sub(COMMAND_COST);
            self.start(mem, chain);
        }
    }

    fn reset(&mut self) {
        self.active = None;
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
