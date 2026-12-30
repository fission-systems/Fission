//! Physical memory bus, Port I/O routing, and device traits.
//!
//! Cleanroom design for full-system emulation (`ADR 0043`):
//! - Sparse 4 KiB-paged physical RAM so large guest address spaces allocate
//!   host memory only for pages actually written.
//! - Read-only ROM regions (writes ignored and counted in [`BusStats`]).
//! - Non-overlapping sorted MMIO regions dispatched to [`IoDevice`] handlers.
//! - Non-overlapping sorted x86 Port I/O ranges (`0x0000..=0xFFFF`).
//! - Explicit accounting of unhandled MMIO/PIO accesses; floating-bus reads
//!   return all-1s masked to access width so OS hardware probing does not
//!   mistake unmapped space for zeroed device registers.
//! - Bus-master devices reach guest memory only through [`PhysMemory`], from
//!   [`IoDevice::service_dma`], which [`SystemBus::tick`] calls once per tick.
//!   DMA to unmapped, read-only or MMIO space is an error the device must
//!   report to its driver; it never reaches another device's registers.
//! - Each IRQ line is the logical OR of the devices that drive it.

use std::any::Any;
use std::collections::BTreeMap;

/// Physical page size used by sparse RAM backing (4 KiB).
pub const PHYS_PAGE_SIZE: usize = 4096;
const PHYS_PAGE_MASK: u64 = !(PHYS_PAGE_SIZE as u64 - 1);

/// Opaque handle to a device registered on a [`SystemBus`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(pub usize);

/// Errors returned when configuring or directly accessing a [`SystemBus`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BusError {
    #[error("invalid address range [0x{start:X}, len=0x{len:X})")]
    InvalidRange { start: u64, len: u64 },
    #[error("overlapping {kind} region [0x{start:X}, 0x{end:X})")]
    OverlappingRegion {
        kind: &'static str,
        start: u64,
        end: u64,
    },
    #[error("unmapped physical range [0x{addr:X}, size={size})")]
    UnmappedRange { addr: u64, size: usize },
    #[error("invalid access size {size} (expected 1, 2, 4, or 8)")]
    InvalidAccessSize { size: u8 },
    #[error("ROM length mismatch: region len=0x{region_len:X}, data len=0x{data_len:X}")]
    RomLengthMismatch { region_len: u64, data_len: usize },
    #[error("unknown device id {0:?}")]
    UnknownDevice(DeviceId),
}

/// Counts of unhandled or disallowed bus accesses observed during a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BusStats {
    pub unhandled_mmio_reads: u64,
    pub unhandled_mmio_writes: u64,
    pub unhandled_pio_reads: u64,
    pub unhandled_pio_writes: u64,
    pub rom_write_attempts: u64,
    /// `(phys_addr, size, is_write)` of the most recent unhandled MMIO access.
    pub last_unhandled_mmio: Option<(u64, u8, bool)>,
    /// `(port, size, is_write)` of the most recent unhandled PIO access.
    pub last_unhandled_pio: Option<(u16, u8, bool)>,
}

/// Interrupt line action emitted by a device during a bus tick or access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqEvent {
    pub line: u8,
    pub asserted: bool,
}

/// Hardware device attached to a [`SystemBus`] via MMIO and/or Port I/O.
pub trait IoDevice: Send + Any {
    /// Human-readable device name for diagnostics.
    fn name(&self) -> &str;

    /// Read `size` bytes (1, 2, 4, or 8) from MMIO offset relative to region start.
    fn mmio_read(&mut self, _offset: u64, size: u8) -> u64 {
        width_mask(size)
    }

    /// Write `size` bytes (1, 2, 4, or 8) to MMIO offset relative to region start.
    fn mmio_write(&mut self, _offset: u64, _size: u8, _value: u64) {}

    /// Read `size` bytes (1, 2, or 4) from an absolute x86 I/O port.
    fn pio_read(&mut self, _port: u16, size: u8) -> u64 {
        width_mask(size)
    }

    /// Write `size` bytes (1, 2, or 4) to an absolute x86 I/O port.
    fn pio_write(&mut self, _port: u16, _size: u8, _value: u64) {}

    /// Reset device state to power-on defaults. Attached media and the
    /// device's own configuration (IRQ line, MAC, topology) are kept.
    ///
    /// There is no default body: a device that forgets its reset would keep
    /// DMAing into memory the next owner of the machine reuses.
    fn reset(&mut self);

    /// Advance internal timers/state by `cycles` simulated CPU cycles.
    fn tick(&mut self, _cycles: u64) {}

    /// Do the bus-master work the guest has already requested.
    ///
    /// Called once per [`SystemBus::tick`], after [`IoDevice::tick`]. Every
    /// address and length comes from the guest, so an implementation validates
    /// each one, bounds the work it does per call, and carries the rest over
    /// to the next tick.
    fn service_dma(&mut self, _mem: &mut PhysMemory) {}

    /// Drain pending IRQ state transitions since the previous poll.
    fn poll_irqs(&mut self) -> Vec<IrqEvent> {
        Vec::new()
    }

    /// Downcast helpers for bus wiring and tests.
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

/// Sparse 4 KiB-paged backing store for a physical RAM region.
#[derive(Clone, Debug, Default)]
pub struct SparseRam {
    pages: BTreeMap<u64, Box<[u8; PHYS_PAGE_SIZE]>>,
}

impl SparseRam {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of host-allocated 4 KiB pages.
    pub fn allocated_pages(&self) -> usize {
        self.pages.len()
    }

    /// Read bytes starting at region-relative `offset`. Unwritten pages read as 0.
    pub fn read(&self, offset: u64, buf: &mut [u8]) {
        let mut remaining = buf.len();
        let mut dst = 0usize;
        let mut cur = offset;
        while remaining > 0 {
            let page_base = cur & PHYS_PAGE_MASK;
            let page_off = (cur - page_base) as usize;
            let chunk = remaining.min(PHYS_PAGE_SIZE - page_off);
            if let Some(page) = self.pages.get(&page_base) {
                buf[dst..dst + chunk].copy_from_slice(&page[page_off..page_off + chunk]);
            } else {
                buf[dst..dst + chunk].fill(0);
            }
            cur += chunk as u64;
            dst += chunk;
            remaining -= chunk;
        }
    }

    /// Write bytes starting at region-relative `offset`.
    /// All-zero writes into unallocated pages do not allocate host memory.
    pub fn write(&mut self, offset: u64, data: &[u8]) {
        let mut remaining = data.len();
        let mut src = 0usize;
        let mut cur = offset;
        while remaining > 0 {
            let page_base = cur & PHYS_PAGE_MASK;
            let page_off = (cur - page_base) as usize;
            let chunk = remaining.min(PHYS_PAGE_SIZE - page_off);
            let slice = &data[src..src + chunk];
            if let Some(page) = self.pages.get_mut(&page_base) {
                page[page_off..page_off + chunk].copy_from_slice(slice);
            } else if slice.iter().any(|&b| b != 0) {
                let mut page = Box::new([0u8; PHYS_PAGE_SIZE]);
                page[page_off..page_off + chunk].copy_from_slice(slice);
                self.pages.insert(page_base, page);
            }
            cur += chunk as u64;
            src += chunk;
            remaining -= chunk;
        }
    }

    pub fn clear(&mut self) {
        self.pages.clear();
    }
}

enum MemoryKind {
    Ram(SparseRam),
    Rom(Vec<u8>),
    Mmio(DeviceId),
}

struct MemoryRegion {
    start: u64,
    /// Exclusive end address (computed with checked arithmetic, never wraps).
    end: u64,
    kind: MemoryKind,
}

#[derive(Clone, Copy, Debug)]
struct PioRegion {
    start: u16,
    /// Inclusive end port.
    end: u16,
    device: DeviceId,
}

/// The memory half of the physical address space: RAM, ROM and the MMIO windows.
///
/// This is what a bus-master device sees. Reads reach RAM and ROM, writes reach
/// RAM, and anything else is a [`BusError`].
#[derive(Default)]
pub struct PhysMemory(Vec<MemoryRegion>);

impl PhysMemory {
    #[cfg(test)]
    pub(crate) fn with_ram(len: u64) -> Self {
        let mut mem = Self::default();
        mem.insert(0, len, MemoryKind::Ram(SparseRam::new()))
            .expect("one region cannot overlap");
        mem
    }

    fn iter(&self) -> std::slice::Iter<'_, MemoryRegion> {
        self.0.iter()
    }

    /// Read bytes from RAM/ROM. Fails on unmapped or MMIO space.
    pub fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), BusError> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = checked_end(addr, buf.len() as u64)?;
        let mut cur = addr;
        let mut dst = 0usize;
        while cur < end {
            let idx = self.find_region(cur).ok_or(BusError::UnmappedRange {
                addr: cur,
                size: (end - cur) as usize,
            })?;
            let region = &self.0[idx];
            let chunk = ((region.end.min(end)) - cur) as usize;
            let rel = cur - region.start;
            match &region.kind {
                MemoryKind::Ram(ram) => ram.read(rel, &mut buf[dst..dst + chunk]),
                MemoryKind::Rom(rom) => {
                    let off = rel as usize;
                    buf[dst..dst + chunk].copy_from_slice(&rom[off..off + chunk]);
                }
                MemoryKind::Mmio(_) => {
                    return Err(BusError::UnmappedRange {
                        addr: cur,
                        size: chunk,
                    });
                }
            }
            cur += chunk as u64;
            dst += chunk;
        }
        Ok(())
    }

    /// Write bytes into RAM. Fails on unmapped, ROM, or MMIO space.
    pub fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), BusError> {
        self.store(addr, data, false)
    }

    pub fn read_u16(&self, addr: u64) -> Result<u16, BusError> {
        let mut raw = [0u8; 2];
        self.read_bytes(addr, &mut raw)?;
        Ok(u16::from_le_bytes(raw))
    }

    pub fn read_u32(&self, addr: u64) -> Result<u32, BusError> {
        let mut raw = [0u8; 4];
        self.read_bytes(addr, &mut raw)?;
        Ok(u32::from_le_bytes(raw))
    }

    pub fn read_u64(&self, addr: u64) -> Result<u64, BusError> {
        let mut raw = [0u8; 8];
        self.read_bytes(addr, &mut raw)?;
        Ok(u64::from_le_bytes(raw))
    }

    /// Whether every byte of `[addr, addr + len)` is RAM. An empty range is not.
    pub fn is_ram(&self, addr: u64, len: u64) -> bool {
        let Ok(end) = checked_end(addr, len) else {
            return false;
        };
        let mut cur = addr;
        while cur < end {
            let Some(idx) = self.find_region(cur) else {
                return false;
            };
            if !matches!(self.0[idx].kind, MemoryKind::Ram(_)) {
                return false;
            }
            cur = self.0[idx].end;
        }
        true
    }

    fn store(&mut self, addr: u64, data: &[u8], load_rom: bool) -> Result<(), BusError> {
        if data.is_empty() {
            return Ok(());
        }
        let end = checked_end(addr, data.len() as u64)?;
        let mut cur = addr;
        let mut src = 0usize;
        while cur < end {
            let idx = self.find_region(cur).ok_or(BusError::UnmappedRange {
                addr: cur,
                size: (end - cur) as usize,
            })?;
            let region = &mut self.0[idx];
            let chunk = ((region.end.min(end)) - cur) as usize;
            let rel = cur - region.start;
            match &mut region.kind {
                MemoryKind::Ram(ram) => ram.write(rel, &data[src..src + chunk]),
                MemoryKind::Rom(rom) if load_rom => {
                    let off = rel as usize;
                    rom[off..off + chunk].copy_from_slice(&data[src..src + chunk]);
                }
                MemoryKind::Rom(_) | MemoryKind::Mmio(_) => {
                    return Err(BusError::UnmappedRange {
                        addr: cur,
                        size: chunk,
                    });
                }
            }
            cur += chunk as u64;
            src += chunk;
        }
        Ok(())
    }

    fn find_region(&self, addr: u64) -> Option<usize> {
        let idx = self.0.partition_point(|r| r.end <= addr);
        self.0
            .get(idx)
            .filter(|r| addr >= r.start && addr < r.end)
            .map(|_| idx)
    }

    fn insert(&mut self, start: u64, len: u64, kind: MemoryKind) -> Result<(), BusError> {
        let end = checked_end(start, len)?;
        for r in &self.0 {
            if start < r.end && r.start < end {
                return Err(BusError::OverlappingRegion {
                    kind: "memory",
                    start,
                    end,
                });
            }
        }
        let pos = self.0.partition_point(|r| r.start < start);
        self.0.insert(pos, MemoryRegion { start, end, kind });
        Ok(())
    }
}

/// Physical address space, Port I/O router, and IRQ line aggregator.
pub struct SystemBus {
    regions: PhysMemory,
    pio: Vec<PioRegion>,
    devices: Vec<Box<dyn IoDevice>>,
    /// Lines (0..=63) each device currently drives high, by device index.
    device_irqs: Vec<u64>,
    /// Lines driven by [`SystemBus::set_irq_line`].
    manual_irqs: u64,
    /// OR of `device_irqs` and `manual_irqs`.
    irq_lines: u64,
    /// Lines that went low to high since [`SystemBus::take_irq_rises`].
    irq_rises: u64,
    stats: BusStats,
}

impl Default for SystemBus {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemBus {
    pub fn new() -> Self {
        Self {
            regions: PhysMemory::default(),
            pio: Vec::new(),
            devices: Vec::new(),
            device_irqs: Vec::new(),
            manual_irqs: 0,
            irq_lines: 0,
            irq_rises: 0,
            stats: BusStats::default(),
        }
    }

    /// Bus diagnostic statistics.
    pub fn stats(&self) -> &BusStats {
        &self.stats
    }

    /// Reset diagnostic counters without changing memory or devices.
    pub fn reset_stats(&mut self) {
        self.stats = BusStats::default();
    }

    /// Currently asserted IRQ line bitmap (bit `n` = IRQ line `n`).
    pub fn irq_lines(&self) -> u64 {
        self.irq_lines
    }

    /// Whether IRQ line `line` (0..64) is currently asserted.
    pub fn is_irq_asserted(&self, line: u8) -> bool {
        if line >= 64 {
            return false;
        }
        (self.irq_lines & (1u64 << line)) != 0
    }

    /// Lines that rose since the last call. A pulse that is already over is
    /// still reported, so an edge-triggered input cannot miss it.
    pub fn take_irq_rises(&mut self) -> u64 {
        std::mem::take(&mut self.irq_rises)
    }

    /// Register a device and return its [`DeviceId`].
    pub fn register_device(&mut self, device: Box<dyn IoDevice>) -> DeviceId {
        let id = DeviceId(self.devices.len());
        self.devices.push(device);
        self.device_irqs.push(0);
        id
    }

    /// Inspect a registered device by concrete type.
    pub fn device<T: 'static>(&self, id: DeviceId) -> Option<&T> {
        self.devices.get(id.0)?.as_any().downcast_ref::<T>()
    }

    /// Mutably access a registered device by concrete type.
    pub fn device_mut<T: 'static>(&mut self, id: DeviceId) -> Option<&mut T> {
        self.devices.get_mut(id.0)?.as_any_mut().downcast_mut::<T>()
    }

    /// Map a sparse physical RAM region covering `[start, start + len)`.
    pub fn map_ram(&mut self, start: u64, len: u64) -> Result<(), BusError> {
        self.regions
            .insert(start, len, MemoryKind::Ram(SparseRam::new()))
    }

    /// Map a read-only ROM region covering `[start, start + len)` populated from `data`.
    pub fn map_rom(&mut self, start: u64, data: Vec<u8>) -> Result<(), BusError> {
        self.regions
            .insert(start, data.len() as u64, MemoryKind::Rom(data))
    }

    /// Map an MMIO region covering `[start, start + len)` routed to `device`.
    pub fn map_mmio(&mut self, start: u64, len: u64, device: DeviceId) -> Result<(), BusError> {
        if device.0 >= self.devices.len() {
            return Err(BusError::UnknownDevice(device));
        }
        self.regions.insert(start, len, MemoryKind::Mmio(device))
    }

    /// Map an inclusive x86 I/O port range `[start, end]` to `device`.
    pub fn map_pio(&mut self, start: u16, end: u16, device: DeviceId) -> Result<(), BusError> {
        if device.0 >= self.devices.len() {
            return Err(BusError::UnknownDevice(device));
        }
        if end < start {
            return Err(BusError::InvalidRange {
                start: u64::from(start),
                len: 0,
            });
        }
        for existing in &self.pio {
            if start <= existing.end && existing.start <= end {
                return Err(BusError::OverlappingRegion {
                    kind: "PIO",
                    start: u64::from(start),
                    end: u64::from(end) + 1,
                });
            }
        }
        let pos = self.pio.partition_point(|r| r.start < start);
        self.pio.insert(pos, PioRegion { start, end, device });
        Ok(())
    }

    /// Total host-allocated RAM pages across all mapped RAM regions.
    pub fn allocated_ram_pages(&self) -> usize {
        self.regions
            .iter()
            .map(|r| match &r.kind {
                MemoryKind::Ram(ram) => ram.allocated_pages(),
                _ => 0,
            })
            .sum()
    }

    /// `[start, end)` of every mapped RAM region, in address order.
    pub fn ram_ranges(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.regions
            .iter()
            .filter(|r| matches!(r.kind, MemoryKind::Ram(_)))
            .map(|r| (r.start, r.end))
    }

    /// Load initial bytes into RAM or ROM (used by firmware/kernel loaders before boot).
    /// Fails if the span touches unmapped or MMIO space.
    pub fn load_phys_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), BusError> {
        self.regions.store(addr, data, true)
    }

    /// Read a byte slice directly from RAM/ROM (DMA helper). Fails on unmapped or MMIO space.
    pub fn read_phys_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), BusError> {
        self.regions.read_bytes(addr, buf)
    }

    /// Write a byte slice directly into RAM (DMA helper). Fails on unmapped, ROM, or MMIO space.
    pub fn write_phys_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), BusError> {
        self.regions.write_bytes(addr, data)
    }

    /// Read a scalar (1, 2, 4, or 8 bytes, little-endian) through RAM/ROM/MMIO.
    /// Unhandled MMIO returns all-1s masked to `size` and increments [`BusStats`].
    pub fn read_phys(&mut self, addr: u64, size: u8) -> u64 {
        if !matches!(size, 1 | 2 | 4 | 8) {
            self.record_unhandled_mmio(addr, size, false);
            return width_mask(size);
        }
        let Some(idx) = self.regions.find_region(addr) else {
            self.record_unhandled_mmio(addr, size, false);
            return width_mask(size);
        };
        let end = match addr.checked_add(u64::from(size)) {
            Some(end) => end,
            None => {
                self.record_unhandled_mmio(addr, size, false);
                return width_mask(size);
            }
        };
        // Fast path: access fits entirely inside one region.
        if end <= self.regions.0[idx].end {
            let rel = addr - self.regions.0[idx].start;
            return match &self.regions.0[idx].kind {
                MemoryKind::Ram(ram) => {
                    let mut buf = [0u8; 8];
                    ram.read(rel, &mut buf[..size as usize]);
                    u64::from_le_bytes(buf)
                }
                MemoryKind::Rom(rom) => {
                    let mut buf = [0u8; 8];
                    let off = rel as usize;
                    buf[..size as usize].copy_from_slice(&rom[off..off + size as usize]);
                    u64::from_le_bytes(buf)
                }
                MemoryKind::Mmio(dev_id) => {
                    let dev = dev_id.0;
                    let value = self.devices[dev].mmio_read(rel, size) & width_mask(size);
                    self.drain_device_irqs(dev);
                    value
                }
            };
        }
        // Slow path: split across region boundaries byte-by-byte.
        let mut out = 0u64;
        for i in 0..u64::from(size) {
            let byte = self.read_phys(addr + i, 1) & 0xFF;
            out |= byte << (i * 8);
        }
        out
    }

    /// Write a scalar (1, 2, 4, or 8 bytes, little-endian) through RAM/ROM/MMIO.
    /// ROM writes are ignored and counted; unhandled writes are counted.
    pub fn write_phys(&mut self, addr: u64, size: u8, value: u64) {
        if !matches!(size, 1 | 2 | 4 | 8) {
            self.record_unhandled_mmio(addr, size, true);
            return;
        }
        let Some(idx) = self.regions.find_region(addr) else {
            self.record_unhandled_mmio(addr, size, true);
            return;
        };
        let Some(end) = addr.checked_add(u64::from(size)) else {
            self.record_unhandled_mmio(addr, size, true);
            return;
        };
        if end <= self.regions.0[idx].end {
            let rel = addr - self.regions.0[idx].start;
            let masked = value & width_mask(size);
            match &mut self.regions.0[idx].kind {
                MemoryKind::Ram(ram) => {
                    let bytes = masked.to_le_bytes();
                    ram.write(rel, &bytes[..size as usize]);
                }
                MemoryKind::Rom(_) => {
                    self.stats.rom_write_attempts = self.stats.rom_write_attempts.saturating_add(1);
                }
                MemoryKind::Mmio(dev_id) => {
                    let dev = dev_id.0;
                    self.devices[dev].mmio_write(rel, size, masked);
                    self.drain_device_irqs(dev);
                }
            }
            return;
        }
        for i in 0..u64::from(size) {
            self.write_phys(addr + i, 1, (value >> (i * 8)) & 0xFF);
        }
    }

    pub fn read_phys_u8(&mut self, addr: u64) -> u8 {
        self.read_phys(addr, 1) as u8
    }
    pub fn read_phys_u16(&mut self, addr: u64) -> u16 {
        self.read_phys(addr, 2) as u16
    }
    pub fn read_phys_u32(&mut self, addr: u64) -> u32 {
        self.read_phys(addr, 4) as u32
    }
    pub fn read_phys_u64(&mut self, addr: u64) -> u64 {
        self.read_phys(addr, 8)
    }

    pub fn write_phys_u8(&mut self, addr: u64, value: u8) {
        self.write_phys(addr, 1, u64::from(value));
    }
    pub fn write_phys_u16(&mut self, addr: u64, value: u16) {
        self.write_phys(addr, 2, u64::from(value));
    }
    pub fn write_phys_u32(&mut self, addr: u64, value: u32) {
        self.write_phys(addr, 4, u64::from(value));
    }
    pub fn write_phys_u64(&mut self, addr: u64, value: u64) {
        self.write_phys(addr, 8, value);
    }

    /// Read `size` bytes (1, 2, or 4) from an x86 I/O port.
    /// Unmapped ports return all-1s masked to `size` and increment [`BusStats`].
    pub fn read_pio(&mut self, port: u16, size: u8) -> u64 {
        if !matches!(size, 1 | 2 | 4) {
            self.record_unhandled_pio(port, size, false);
            return width_mask(size);
        }
        if let Some(dev_id) = self.find_pio(port) {
            let dev = dev_id.0;
            let val = self.devices[dev].pio_read(port, size) & width_mask(size);
            self.drain_device_irqs(dev);
            return val;
        }
        self.record_unhandled_pio(port, size, false);
        width_mask(size)
    }

    /// Write `size` bytes (1, 2, or 4) to an x86 I/O port.
    pub fn write_pio(&mut self, port: u16, size: u8, value: u64) {
        if !matches!(size, 1 | 2 | 4) {
            self.record_unhandled_pio(port, size, true);
            return;
        }
        if let Some(dev_id) = self.find_pio(port) {
            let dev = dev_id.0;
            let masked = value & width_mask(size);
            self.devices[dev].pio_write(port, size, masked);
            self.drain_device_irqs(dev);
            return;
        }
        self.record_unhandled_pio(port, size, true);
    }

    /// Advance all attached devices by `cycles`, let bus masters do a bounded
    /// amount of DMA, and collect any IRQ updates.
    pub fn tick(&mut self, cycles: u64) {
        for idx in 0..self.devices.len() {
            self.devices[idx].tick(cycles);
            self.devices[idx].service_dma(&mut self.regions);
            self.drain_device_irqs(idx);
        }
    }

    /// Reset all devices and clear asserted IRQ lines (RAM and ROM contents are retained).
    pub fn reset_devices(&mut self) {
        for dev in &mut self.devices {
            dev.reset();
            // Transitions queued before the reset describe the old state.
            dev.poll_irqs();
        }
        self.device_irqs.fill(0);
        self.manual_irqs = 0;
        self.irq_lines = 0;
        self.irq_rises = 0;
    }

    /// Manually assert or deassert a bus IRQ line (0..64). This is one more
    /// driver of the line: it cannot pull down a line a device holds high.
    pub fn set_irq_line(&mut self, line: u8, asserted: bool) {
        set_line(&mut self.manual_irqs, line, asserted);
        self.update_irq_lines();
    }

    fn drain_device_irqs(&mut self, dev_idx: usize) {
        let events = self.devices[dev_idx].poll_irqs();
        for ev in events {
            set_line(&mut self.device_irqs[dev_idx], ev.line, ev.asserted);
            self.update_irq_lines();
        }
    }

    fn update_irq_lines(&mut self) {
        let lines = self
            .device_irqs
            .iter()
            .fold(self.manual_irqs, |acc, driven| acc | driven);
        self.irq_rises |= lines & !self.irq_lines;
        self.irq_lines = lines;
    }

    fn find_pio(&self, port: u16) -> Option<DeviceId> {
        let idx = self.pio.partition_point(|r| r.end < port);
        self.pio
            .get(idx)
            .filter(|r| port >= r.start && port <= r.end)
            .map(|r| r.device)
    }

    fn record_unhandled_mmio(&mut self, addr: u64, size: u8, is_write: bool) {
        if is_write {
            self.stats.unhandled_mmio_writes = self.stats.unhandled_mmio_writes.saturating_add(1);
        } else {
            self.stats.unhandled_mmio_reads = self.stats.unhandled_mmio_reads.saturating_add(1);
        }
        self.stats.last_unhandled_mmio = Some((addr, size, is_write));
    }

    fn record_unhandled_pio(&mut self, port: u16, size: u8, is_write: bool) {
        if is_write {
            self.stats.unhandled_pio_writes = self.stats.unhandled_pio_writes.saturating_add(1);
        } else {
            self.stats.unhandled_pio_reads = self.stats.unhandled_pio_reads.saturating_add(1);
        }
        self.stats.last_unhandled_pio = Some((port, size, is_write));
    }
}

#[inline]
pub const fn width_mask(size: u8) -> u64 {
    match size {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        8 => u64::MAX,
        _ => 0,
    }
}

fn set_line(lines: &mut u64, line: u8, asserted: bool) {
    let bit = 1u64.checked_shl(u32::from(line)).unwrap_or(0);
    if asserted {
        *lines |= bit;
    } else {
        *lines &= !bit;
    }
}

fn checked_end(start: u64, len: u64) -> Result<u64, BusError> {
    if len == 0 {
        return Err(BusError::InvalidRange { start, len });
    }
    start
        .checked_add(len)
        .ok_or(BusError::InvalidRange { start, len })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDevice {
        name: &'static str,
        reg: u64,
        last_port: u16,
        ticks: u64,
        pending: Vec<IrqEvent>,
        resets: u32,
    }

    impl TestDevice {
        fn new(name: &'static str) -> Self {
            Self {
                name,
                reg: 0x1234_5678,
                last_port: 0,
                ticks: 0,
                pending: Vec::new(),
                resets: 0,
            }
        }
    }

    impl IoDevice for TestDevice {
        fn name(&self) -> &str {
            self.name
        }

        fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
            (self.reg.wrapping_add(offset)) & width_mask(size)
        }

        fn mmio_write(&mut self, _offset: u64, size: u8, value: u64) {
            self.reg = value & width_mask(size);
        }

        fn pio_read(&mut self, port: u16, size: u8) -> u64 {
            self.last_port = port;
            self.reg & width_mask(size)
        }

        fn pio_write(&mut self, port: u16, size: u8, value: u64) {
            self.last_port = port;
            self.reg = value & width_mask(size);
            if port == 0x501 {
                self.pending.push(IrqEvent {
                    line: 4,
                    asserted: value != 0,
                });
            }
        }

        fn reset(&mut self) {
            self.reg = 0;
            self.resets += 1;
        }

        fn tick(&mut self, cycles: u64) {
            self.ticks += cycles;
        }

        fn poll_irqs(&mut self) -> Vec<IrqEvent> {
            std::mem::take(&mut self.pending)
        }

        fn as_any(&self) -> &dyn Any {
            self
        }

        fn as_any_mut(&mut self) -> &mut dyn Any {
            self
        }
    }

    #[test]
    fn sparse_ram_avoids_allocating_zero_pages_and_handles_page_crossings() {
        let mut bus = SystemBus::new();
        bus.map_ram(0x1000_0000, 0x1000_0000).unwrap();

        // Reading and writing zeros does not allocate any host pages.
        assert_eq!(bus.read_phys_u64(0x1000_0000), 0);
        bus.write_phys_u64(0x1000_0ff8, 0);
        assert_eq!(bus.allocated_ram_pages(), 0);

        // Cross-page write allocates exactly the two touched pages.
        bus.write_phys_u64(0x1000_0ffc, 0x1122_3344_5566_7788);
        assert_eq!(bus.allocated_ram_pages(), 2);
        assert_eq!(bus.read_phys_u64(0x1000_0ffc), 0x1122_3344_5566_7788);
        assert_eq!(bus.read_phys_u32(0x1000_0ffc), 0x5566_7788);
        assert_eq!(bus.read_phys_u32(0x1000_1000), 0x1122_3344);
    }

    #[test]
    fn rom_is_read_only_and_counts_write_attempts() {
        let mut bus = SystemBus::new();
        bus.map_rom(0xF0000, vec![0xAA, 0xBB, 0xCC, 0xDD]).unwrap();

        assert_eq!(bus.read_phys_u32(0xF0000), 0xDDCC_BBAA);
        bus.write_phys_u16(0xF0000, 0x1234);
        assert_eq!(bus.read_phys_u32(0xF0000), 0xDDCC_BBAA);
        assert_eq!(bus.stats().rom_write_attempts, 1);
        assert!(bus.write_phys_bytes(0xF0000, &[1, 2]).is_err());

        // Pre-boot loader can update ROM bytes explicitly.
        bus.load_phys_bytes(0xF0000, &[0x11, 0x22]).unwrap();
        assert_eq!(bus.read_phys_u32(0xF0000), 0xDDCC_2211);
    }

    #[test]
    fn rejects_overlapping_and_overflowing_regions() {
        let mut bus = SystemBus::new();
        let dev = bus.register_device(Box::new(TestDevice::new("d0")));
        bus.map_ram(0x1000, 0x2000).unwrap();

        assert!(matches!(
            bus.map_ram(0x2000, 0x1000),
            Err(BusError::OverlappingRegion { kind: "memory", .. })
        ));
        assert!(matches!(
            bus.map_ram(u64::MAX - 0x10, 0x100),
            Err(BusError::InvalidRange { .. })
        ));
        assert!(matches!(
            bus.map_mmio(0x4000, 0x100, DeviceId(99)),
            Err(BusError::UnknownDevice(DeviceId(99)))
        ));
        bus.map_pio(0x500, 0x503, dev).unwrap();
        assert!(matches!(
            bus.map_pio(0x503, 0x505, dev),
            Err(BusError::OverlappingRegion { kind: "PIO", .. })
        ));
    }

    #[test]
    fn mmio_pio_irqs_tick_and_unhandled_accounting() {
        let mut bus = SystemBus::new();
        let dev = bus.register_device(Box::new(TestDevice::new("testdev")));
        bus.map_mmio(0xFEE0_0000, 0x1000, dev).unwrap();
        bus.map_pio(0x500, 0x503, dev).unwrap();

        assert_eq!(bus.read_phys_u32(0xFEE0_0000), 0x1234_5678);
        bus.write_phys_u32(0xFEE0_0004, 0xDEAD_BEEF);
        assert_eq!(bus.read_pio(0x500, 4), 0xDEAD_BEEF);

        bus.write_pio(0x501, 1, 1);
        assert!(bus.is_irq_asserted(4));
        bus.write_pio(0x501, 1, 0);
        assert!(!bus.is_irq_asserted(4));

        // Unhandled accesses float high (all-1s) and are counted.
        assert_eq!(bus.read_phys_u16(0xDEAD_0000), 0xFFFF);
        assert_eq!(bus.read_pio(0x3F8, 1), 0xFF);
        bus.write_phys_u8(0xDEAD_0000, 0x42);
        bus.write_pio(0x3F8, 1, 0x41);
        assert_eq!(bus.stats().unhandled_mmio_reads, 1);
        assert_eq!(bus.stats().unhandled_mmio_writes, 1);
        assert_eq!(bus.stats().unhandled_pio_reads, 1);
        assert_eq!(bus.stats().unhandled_pio_writes, 1);

        bus.tick(500);
        assert_eq!(bus.device::<TestDevice>(dev).unwrap().ticks, 500);

        bus.reset_devices();
        let d = bus.device::<TestDevice>(dev).unwrap();
        assert_eq!(d.reg, 0);
        assert_eq!(d.resets, 1);
        assert_eq!(bus.irq_lines(), 0);
    }

    #[test]
    fn shared_irq_line_is_the_or_of_its_drivers_and_pulses_are_latched() {
        let mut bus = SystemBus::new();
        let a = bus.register_device(Box::new(TestDevice::new("a")));
        let b = bus.register_device(Box::new(TestDevice::new("b")));
        for (id, asserted) in [(a, true), (b, true), (a, false)] {
            bus.device_mut::<TestDevice>(id)
                .unwrap()
                .pending
                .push(IrqEvent { line: 4, asserted });
            bus.tick(1);
        }
        assert!(bus.is_irq_asserted(4), "device b still drives the line");
        bus.set_irq_line(4, true);
        bus.set_irq_line(4, false);
        assert!(bus.is_irq_asserted(4), "the host cannot pull b's line down");

        bus.take_irq_rises();
        let events = &mut bus.device_mut::<TestDevice>(b).unwrap().pending;
        for asserted in [false, true, false] {
            events.push(IrqEvent { line: 4, asserted });
        }
        bus.tick(1);
        assert!(!bus.is_irq_asserted(4));
        assert_eq!(bus.take_irq_rises(), 1 << 4);
        assert_eq!(bus.take_irq_rises(), 0);
    }

    #[test]
    fn dma_reaches_ram_only_and_rejects_wrapping_ranges() {
        let mut bus = SystemBus::new();
        let dev = bus.register_device(Box::new(TestDevice::new("d")));
        bus.map_ram(0x1000, 0x1000).unwrap();
        bus.map_rom(0x2000, vec![7; 0x1000]).unwrap();
        bus.map_mmio(0x3000, 0x1000, dev).unwrap();
        let mem = &mut bus.regions;

        assert!(mem.write_bytes(0x1FFE, &[1, 2]).is_ok());
        assert!(mem.write_bytes(0x2000, &[1]).is_err());
        assert_eq!(mem.read_u16(0x2000).unwrap(), 0x0707);
        assert!(mem.read_u32(0x3000).is_err());
        assert!(mem.read_u64(u64::MAX - 3).is_err());
        assert!(mem.write_bytes(u64::MAX, &[1]).is_err());
        assert!(mem.is_ram(0x1000, 0x1000));
        assert!(!mem.is_ram(0x1000, 0x1001));
        assert!(!mem.is_ram(u64::MAX, 2));
        assert_eq!(bus.device::<TestDevice>(dev).unwrap().reg, 0x1234_5678);
    }

    #[test]
    fn cross_region_scalar_reads_and_writes_split_cleanly() {
        let mut bus = SystemBus::new();
        bus.map_ram(0x1000, 2).unwrap();
        bus.map_ram(0x1002, 2).unwrap();
        bus.write_phys_u32(0x1000, 0x0102_0304);
        assert_eq!(bus.read_phys_u32(0x1000), 0x0102_0304);
        assert_eq!(bus.read_phys_u16(0x1000), 0x0304);
        assert_eq!(bus.read_phys_u16(0x1002), 0x0102);
    }
}
