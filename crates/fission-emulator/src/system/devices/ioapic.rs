//! I/O APIC (MMIO at `0xFEC0_0000`, 24 redirection table entries).
//!
//! An edge-triggered entry sends one message per rising edge; an edge that
//! arrives while the entry is masked is lost. A level-triggered entry sends
//! while its input is high, then waits (Remote IRR) until the Local APIC
//! broadcasts the EOI for its vector.
//!
//! Only Fixed and Lowest Priority messages are delivered. Entries programmed
//! for SMI, NMI, INIT or ExtINT send nothing. Inputs are logical levels, so
//! the polarity bit is stored but has no effect.

use std::any::Any;

use crate::system::bus::IoDevice;

pub const IOAPIC_DEFAULT_BASE: u64 = 0xFEC0_0000;
pub const IOAPIC_MMIO_SIZE: u64 = 0x1000;

const IOREGSEL: u64 = 0x00;
const IOWIN: u64 = 0x10;
const NUM_REDIR_ENTRIES: usize = 24;

const ENTRY_LOGICAL_DEST: u64 = 1 << 11;
const ENTRY_REMOTE_IRR: u64 = 1 << 14;
const ENTRY_LEVEL: u64 = 1 << 15;
const ENTRY_MASKED: u64 = 1 << 16;
/// Software-writable bits of an entry: vector, delivery mode, destination mode,
/// polarity, trigger mode, mask, and the destination field.
const ENTRY_WRITABLE: u64 = 0xFF00_0000_0001_AFFF;

/// Interrupt message on its way from an I/O APIC input to a Local APIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoApicDelivery {
    /// Input that sent the message.
    pub pin: u8,
    pub vector: u8,
    pub dest: u8,
    /// `dest` is a logical (LDR) rather than a physical (APIC ID) destination.
    pub logical_dest: bool,
    pub level_triggered: bool,
}

/// Cleanroom 24-pin Intel 82093AA-style I/O APIC.
pub struct IoApic {
    id: u8,
    regsel: u8,
    redir: [u64; NUM_REDIR_ENTRIES],
}

impl Default for IoApic {
    fn default() -> Self {
        Self::new(0)
    }
}

impl IoApic {
    pub fn new(id: u8) -> Self {
        Self {
            id,
            regsel: 0,
            redir: [ENTRY_MASKED; NUM_REDIR_ENTRIES],
        }
    }

    /// Messages the inputs request now: `lines` are the current levels of GSI
    /// 0..24 and `rises` the ones that rose since the last call.
    ///
    /// A level-triggered message is offered again on every call until
    /// [`IoApic::accept_level`] records that a Local APIC took it.
    pub fn deliveries(&self, lines: u32, rises: u32) -> Vec<IoApicDelivery> {
        let mut out = Vec::new();
        if lines | rises == 0 {
            return out;
        }
        for (pin, &entry) in self.redir.iter().enumerate() {
            let level_triggered = (entry & ENTRY_LEVEL) != 0;
            let requests = if level_triggered {
                (entry & ENTRY_REMOTE_IRR) == 0 && (lines & (1 << pin)) != 0
            } else {
                (rises & (1 << pin)) != 0
            };
            let fixed_or_lowest = matches!((entry >> 8) & 0x07, 0 | 1);
            if requests && fixed_or_lowest && (entry & ENTRY_MASKED) == 0 {
                out.push(IoApicDelivery {
                    pin: pin as u8,
                    vector: entry as u8,
                    dest: (entry >> 56) as u8,
                    logical_dest: (entry & ENTRY_LOGICAL_DEST) != 0,
                    level_triggered,
                });
            }
        }
        out
    }

    /// A Local APIC accepted the level-triggered message of `pin`.
    pub fn accept_level(&mut self, pin: u8) {
        if let Some(entry) = self.redir.get_mut(usize::from(pin)) {
            *entry |= ENTRY_REMOTE_IRR;
        }
    }

    /// EOI broadcast from a Local APIC: let entries with `vector` request again.
    pub fn eoi(&mut self, vector: u8) {
        for entry in &mut self.redir {
            if (*entry & ENTRY_LEVEL) != 0 && *entry as u8 == vector {
                *entry &= !ENTRY_REMOTE_IRR;
            }
        }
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
                let old = self.redir[((reg - 0x10) / 2) as usize];
                let new = if (reg & 1) == 0 {
                    (old & 0xFFFF_FFFF_0000_0000) | u64::from(value)
                } else {
                    (old & 0x0000_0000_FFFF_FFFF) | (u64::from(value) << 32)
                };
                // Remote IRR is read-only and means nothing for an edge entry,
                // so switching to edge clears it.
                let remote_irr = if (new & ENTRY_LEVEL) != 0 {
                    old & ENTRY_REMOTE_IRR
                } else {
                    0
                };
                self.redir[((reg - 0x10) / 2) as usize] = (new & ENTRY_WRITABLE) | remote_irr;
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

        let pin2 = 1 << 2;
        let sent = ioapic.deliveries(pin2, pin2);
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].vector, sent[0].dest, sent[0].pin), (0x20, 0, 2));
        // Holding an edge-triggered line high must not duplicate deliveries.
        assert!(ioapic.deliveries(pin2, 0).is_empty());
        assert_eq!(ioapic.deliveries(pin2, pin2).len(), 1);
    }

    #[test]
    fn unmasking_an_entry_sends_an_asserted_level_but_not_an_old_edge() {
        let mut ioapic = IoApic::new(0);
        let (pin5, pin11) = (1 << 5, 1 << 11);
        let lines = pin5 | pin11;
        assert!(ioapic.deliveries(lines, lines).is_empty());

        ioapic.mmio_write(IOREGSEL, 4, 0x10 + 11 * 2);
        ioapic.mmio_write(IOWIN, 4, 0x8000 | 0x3B);
        ioapic.mmio_write(IOREGSEL, 4, 0x10 + 5 * 2);
        ioapic.mmio_write(IOWIN, 4, 0x35);
        let sent = ioapic.deliveries(lines, 0);
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].vector, sent[0].level_triggered), (0x3B, true));
    }

    #[test]
    fn level_entry_waits_for_eoi_and_remote_irr_is_read_only() {
        let mut ioapic = IoApic::new(0);
        let pin10 = 1 << 10;
        let write_low = |ioapic: &mut IoApic, value: u64| {
            ioapic.mmio_write(IOREGSEL, 4, 0x24);
            ioapic.mmio_write(IOWIN, 4, value);
        };
        write_low(&mut ioapic, 0x8000 | 0x45);
        // Offered until a Local APIC takes it.
        assert_eq!(ioapic.deliveries(pin10, 0).len(), 1);
        assert_eq!(ioapic.deliveries(pin10, 0).len(), 1);
        ioapic.accept_level(10);
        assert_eq!(ioapic.mmio_read(IOWIN, 4), 0xC045);
        write_low(&mut ioapic, 0x8000 | 0x45);
        assert!(ioapic.deliveries(pin10, 0).is_empty());

        ioapic.eoi(0x46);
        assert!(ioapic.deliveries(pin10, 0).is_empty());
        ioapic.eoi(0x45);
        assert_eq!(ioapic.deliveries(pin10, 0).len(), 1);

        // Switching to edge and back clears a stuck Remote IRR.
        ioapic.accept_level(10);
        write_low(&mut ioapic, 0x1_0045);
        write_low(&mut ioapic, 0x8045);
        assert_eq!(ioapic.deliveries(pin10, 0).len(), 1);
        // An NMI-mode entry sends nothing rather than a wrong vector.
        write_low(&mut ioapic, 0x8000 | (4 << 8) | 0x45);
        assert!(ioapic.deliveries(pin10, 0).is_empty());
    }
}
