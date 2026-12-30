//! I/O APIC (MMIO at `0xFEC0_0000`, 24 redirection table entries).

use std::any::Any;

use crate::system::bus::IoDevice;

pub const IOAPIC_DEFAULT_BASE: u64 = 0xFEC0_0000;
pub const IOAPIC_MMIO_SIZE: u64 = 0x1000;

const IOREGSEL: u64 = 0x00;
const IOWIN: u64 = 0x10;
const NUM_REDIR_ENTRIES: usize = 24;

/// Routed interrupt ready for delivery to a Local APIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoApicDelivery {
    pub vector: u8,
    pub dest: u8,
    pub delivery_mode: u8,
    pub level_triggered: bool,
}

/// Cleanroom 24-pin Intel 82093AA-style I/O APIC.
pub struct IoApic {
    id: u8,
    regsel: u8,
    redir: [u64; NUM_REDIR_ENTRIES],
    irq_state: u32,
    pending: Vec<IoApicDelivery>,
}

impl Default for IoApic {
    fn default() -> Self {
        Self::new(0)
    }
}

impl IoApic {
    pub fn new(id: u8) -> Self {
        // Mask all entries (bit 16) at reset.
        Self {
            id,
            regsel: 0,
            redir: [1 << 16; NUM_REDIR_ENTRIES],
            irq_state: 0,
            pending: Vec::new(),
        }
    }

    fn enqueue_entry(&mut self, entry: u64) {
        let vector = (entry & 0xFF) as u8;
        let delivery_mode = ((entry >> 8) & 0x07) as u8;
        let level_triggered = (entry & (1 << 15)) != 0;
        let dest = ((entry >> 56) & 0xFF) as u8;
        self.pending.push(IoApicDelivery {
            vector,
            dest,
            delivery_mode,
            level_triggered,
        });
    }

    /// Update GSI `irq` (0..24); edge-triggered inputs fire only on rising edges.
    pub fn set_irq(&mut self, irq: u8, asserted: bool) {
        if usize::from(irq) >= NUM_REDIR_ENTRIES {
            return;
        }
        let bit = 1u32 << irq;
        let was_asserted = (self.irq_state & bit) != 0;
        if asserted {
            self.irq_state |= bit;
        } else {
            self.irq_state &= !bit;
            return;
        }
        let entry = self.redir[usize::from(irq)];
        // Masked?
        if (entry & (1 << 16)) != 0 {
            return;
        }
        let level_triggered = (entry & (1 << 15)) != 0;
        if !level_triggered && was_asserted {
            return;
        }
        self.enqueue_entry(entry);
    }

    pub fn drain_deliveries(&mut self) -> Vec<IoApicDelivery> {
        std::mem::take(&mut self.pending)
    }

    fn read_indirect(&self) -> u32 {
        match self.regsel {
            0x00 => u32::from(self.id) << 24,
            // Version 0x11, max redirection entry = 23 (0x17).
            0x01 => 0x0017_0011,
            0x02 => u32::from(self.id) << 24,
            reg @ 0x10..=0x3F => {
                let idx = ((reg - 0x10) / 2) as usize;
                let entry = self.redir[idx];
                if (reg & 1) == 0 {
                    entry as u32
                } else {
                    (entry >> 32) as u32
                }
            }
            _ => 0,
        }
    }

    fn write_indirect(&mut self, value: u32) {
        match self.regsel {
            0x00 => self.id = ((value >> 24) & 0x0F) as u8,
            reg @ 0x10..=0x3F => {
                let idx = ((reg - 0x10) / 2) as usize;
                let prev = self.redir[idx];
                if (reg & 1) == 0 {
                    self.redir[idx] = (prev & 0xFFFF_FFFF_0000_0000) | u64::from(value);
                    let entry = self.redir[idx];
                    let unmasked = (prev & (1 << 16)) != 0 && (entry & (1 << 16)) == 0;
                    let level_triggered = (entry & (1 << 15)) != 0;
                    let asserted = (self.irq_state & (1u32 << idx)) != 0;
                    if unmasked && level_triggered && asserted {
                        self.enqueue_entry(entry);
                    }
                } else {
                    self.redir[idx] = (prev & 0x0000_0000_FFFF_FFFF) | (u64::from(value) << 32);
                }
            }
            _ => {}
        }
    }
}

impl IoDevice for IoApic {
    fn name(&self) -> &str {
        "ioapic"
    }

    fn mmio_read(&mut self, offset: u64, _size: u8) -> u64 {
        match offset {
            IOREGSEL => u64::from(self.regsel),
            IOWIN => u64::from(self.read_indirect()),
            _ => 0,
        }
    }

    fn mmio_write(&mut self, offset: u64, _size: u8, value: u64) {
        match offset {
            IOREGSEL => self.regsel = (value & 0xFF) as u8,
            IOWIN => self.write_indirect(value as u32),
            _ => {}
        }
    }

    fn reset(&mut self) {
        *self = Self::new(self.id);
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
    fn ioapic_version_and_redirection_delivery() {
        let mut ioapic = IoApic::new(2);
        ioapic.mmio_write(IOREGSEL, 4, 0x01);
        assert_eq!(ioapic.mmio_read(IOWIN, 4), 0x0017_0011);

        // Route GSI 2 (legacy PIT IRQ0 ISO) to vector 0x20, dest APIC 0, unmasked.
        ioapic.mmio_write(IOREGSEL, 4, 0x14);
        ioapic.mmio_write(IOWIN, 4, 0x20);
        ioapic.mmio_write(IOREGSEL, 4, 0x15);
        ioapic.mmio_write(IOWIN, 4, 0x00);

        ioapic.set_irq(2, true);
        // Holding an edge-triggered line high must not duplicate deliveries.
        ioapic.set_irq(2, true);
        let del = ioapic.drain_deliveries();
        assert_eq!(del.len(), 1);
        assert_eq!(del[0].vector, 0x20);
        assert_eq!(del[0].dest, 0);
        // Falling then rising edge delivers again.
        ioapic.set_irq(2, false);
        ioapic.set_irq(2, true);
        assert_eq!(ioapic.drain_deliveries().len(), 1);
    }

    #[test]
    fn ioapic_unmasking_asserted_level_irq_delivers_pending_vector() {
        let mut ioapic = IoApic::new(0);
        // Assert PCI GSI 11 while masked (default reset state).
        ioapic.set_irq(11, true);
        assert!(ioapic.drain_deliveries().is_empty());

        // Unmask GSI 11 as level-triggered (bit 15 = 1), vector 0x3B.
        ioapic.mmio_write(IOREGSEL, 4, 0x10 + 11 * 2);
        ioapic.mmio_write(IOWIN, 4, (1 << 15) | 0x3B);
        let del = ioapic.drain_deliveries();
        assert_eq!(del.len(), 1);
        assert_eq!(del[0].vector, 0x3B);
        assert!(del[0].level_triggered);

        // Edge-triggered GSI 5 asserted while masked must NOT fire solely on unmask.
        ioapic.set_irq(5, true);
        ioapic.mmio_write(IOREGSEL, 4, 0x10 + 5 * 2);
        ioapic.mmio_write(IOWIN, 4, 0x35);
        assert!(ioapic.drain_deliveries().is_empty());
    }
}
