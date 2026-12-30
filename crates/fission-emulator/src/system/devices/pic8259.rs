//! Dual cascaded Intel 8259A Programmable Interrupt Controller (PIC).
//!
//! Master ports: `0x20` (cmd), `0x21` (data) — IRQs 0..=7 (cascade on IRQ2).
//! Slave ports:  `0xA0` (cmd), `0xA1` (data) — IRQs 8..=15.

use std::any::Any;

use crate::system::bus::IoDevice;

pub const PIC1_CMD: u16 = 0x20;
pub const PIC1_DATA: u16 = 0x21;
pub const PIC2_CMD: u16 = 0xA0;
pub const PIC2_DATA: u16 = 0xA1;

#[derive(Clone, Debug)]
struct Pic8259Chip {
    vector_offset: u8,
    imr: u8,
    irr: u8,
    isr: u8,
    icw_step: u8,
    icw4_needed: bool,
    read_isr: bool,
    auto_eoi: bool,
    special_mask: bool,
    elcr: u8,
}

impl Pic8259Chip {
    fn new(vector_offset: u8) -> Self {
        Self {
            vector_offset,
            imr: 0xFF,
            irr: 0,
            isr: 0,
            icw_step: 0,
            icw4_needed: false,
            read_isr: false,
            auto_eoi: false,
            special_mask: false,
            elcr: 0,
        }
    }

    fn reset(&mut self) {
        self.imr = 0xFF;
        self.irr = 0;
        self.isr = 0;
        self.icw_step = 0;
        self.icw4_needed = false;
        self.read_isr = false;
        self.auto_eoi = false;
        self.special_mask = false;
    }

    fn highest_pending(&self) -> Option<u8> {
        let eligible = self.irr & !self.imr;
        if eligible == 0 {
            return None;
        }
        let bit = eligible.trailing_zeros() as u8;
        if !self.special_mask && self.isr != 0 {
            let in_service = self.isr.trailing_zeros() as u8;
            if bit >= in_service {
                return None;
            }
        }
        Some(bit)
    }

    fn write_cmd(&mut self, value: u8) {
        if (value & 0x10) != 0 {
            // ICW1: begin initialization sequence.
            self.icw_step = 1;
            self.icw4_needed = (value & 0x01) != 0;
            self.imr = 0;
            self.isr = 0;
            self.irr = 0;
            self.read_isr = false;
            self.special_mask = false;
            return;
        }
        if (value & 0x08) == 0 {
            // OCW2: EOI commands.
            let eoi_cmd = value & 0xE0;
            match eoi_cmd {
                0x20 => {
                    // Non-specific EOI: clear highest-priority ISR bit.
                    if self.isr != 0 {
                        let bit = self.isr.trailing_zeros();
                        self.isr &= !(1u8 << bit);
                    }
                }
                0x60 => {
                    // Specific EOI.
                    let level = value & 0x07;
                    self.isr &= !(1u8 << level);
                }
                _ => {}
            }
        } else {
            // OCW3: read IRR/ISR, special mask mode.
            if (value & 0x02) != 0 {
                self.read_isr = (value & 0x01) != 0;
            }
            if (value & 0x40) != 0 {
                self.special_mask = (value & 0x20) != 0;
            }
        }
    }

    fn write_data(&mut self, value: u8) {
        match self.icw_step {
            1 => {
                // ICW2: vector base (low 3 bits ignored).
                self.vector_offset = value & 0xF8;
                self.icw_step = 2;
            }
            2 => {
                // ICW3: cascade wiring (handled implicitly via master IRQ2).
                self.icw_step = if self.icw4_needed { 3 } else { 0 };
            }
            3 => {
                // ICW4: mode flags (bit 1 = auto-EOI).
                self.auto_eoi = (value & 0x02) != 0;
                self.icw_step = 0;
            }
            _ => {
                // OCW1: interrupt mask register.
                self.imr = value;
            }
        }
    }

    fn read_cmd(&self) -> u8 {
        if self.read_isr { self.isr } else { self.irr }
    }

    fn read_data(&self) -> u8 {
        self.imr
    }

    fn set_irq(&mut self, pin: u8, asserted: bool) {
        if pin >= 8 {
            return;
        }
        let bit = 1u8 << pin;
        if asserted {
            self.irr |= bit;
        } else if (self.elcr & bit) != 0 {
            // Level-triggered clears when deasserted.
            self.irr &= !bit;
        }
    }
}

/// Cascaded master/slave 8259A PIC pair.
pub struct DualPic8259 {
    master: Pic8259Chip,
    slave: Pic8259Chip,
}

impl Default for DualPic8259 {
    fn default() -> Self {
        Self::new()
    }
}

impl DualPic8259 {
    /// Default PC-AT BIOS offsets (`0x08` master, `0x70` slave).
    pub fn new() -> Self {
        Self {
            master: Pic8259Chip::new(0x08),
            slave: Pic8259Chip::new(0x70),
        }
    }

    /// Assert or deassert legacy IRQ `0..=15`.
    pub fn set_irq(&mut self, irq: u8, asserted: bool) {
        if irq < 8 {
            self.master.set_irq(irq, asserted);
        } else if irq < 16 {
            self.slave.set_irq(irq - 8, asserted);
            self.sync_cascade();
        }
    }

    /// Acknowledge and return the highest-priority unmasked interrupt vector, if any.
    pub fn ack_next_vector(&mut self) -> Option<u8> {
        self.sync_cascade();
        let m_pin = self.master.highest_pending()?;
        if m_pin == 2
            && let Some(s_pin) = self.slave.highest_pending()
        {
            let s_bit = 1u8 << s_pin;
            if (self.slave.elcr & s_bit) == 0 {
                self.slave.irr &= !s_bit;
            }
            if !self.slave.auto_eoi {
                self.slave.isr |= s_bit;
            }
            let m_bit = 1u8 << 2;
            if !self.master.auto_eoi {
                self.master.isr |= m_bit;
            }
            self.sync_cascade();
            return Some(self.slave.vector_offset + s_pin);
        }
        if m_pin == 2 {
            // Spurious cascade IRQ.
            return None;
        }
        let m_bit = 1u8 << m_pin;
        if (self.master.elcr & m_bit) == 0 {
            self.master.irr &= !m_bit;
        }
        if !self.master.auto_eoi {
            self.master.isr |= m_bit;
        }
        Some(self.master.vector_offset + m_pin)
    }

    /// Whether an unmasked interrupt is currently deliverable to the CPU.
    pub fn has_pending(&self) -> bool {
        if let Some(m_pin) = self.master.highest_pending() {
            if m_pin == 2 {
                return self.slave.highest_pending().is_some();
            }
            return true;
        }
        false
    }

    pub fn master_offset(&self) -> u8 {
        self.master.vector_offset
    }

    pub fn slave_offset(&self) -> u8 {
        self.slave.vector_offset
    }

    fn sync_cascade(&mut self) {
        if self.slave.highest_pending().is_some() {
            self.master.irr |= 1 << 2;
        } else {
            self.master.irr &= !(1 << 2);
        }
    }
}

impl IoDevice for DualPic8259 {
    fn name(&self) -> &str {
        "pic8259"
    }

    fn pio_read(&mut self, port: u16, _size: u8) -> u64 {
        match port {
            PIC1_CMD => u64::from(self.master.read_cmd()),
            PIC1_DATA => u64::from(self.master.read_data()),
            PIC2_CMD => u64::from(self.slave.read_cmd()),
            PIC2_DATA => u64::from(self.slave.read_data()),
            0x4D0 => u64::from(self.master.elcr),
            0x4D1 => u64::from(self.slave.elcr),
            _ => 0xFF,
        }
    }

    fn pio_write(&mut self, port: u16, _size: u8, value: u64) {
        let b = (value & 0xFF) as u8;
        match port {
            PIC1_CMD => self.master.write_cmd(b),
            PIC1_DATA => self.master.write_data(b),
            PIC2_CMD => {
                self.slave.write_cmd(b);
                self.sync_cascade();
            }
            PIC2_DATA => {
                self.slave.write_data(b);
                self.sync_cascade();
            }
            0x4D0 => self.master.elcr = b,
            0x4D1 => self.slave.elcr = b,
            _ => {}
        }
    }

    fn reset(&mut self) {
        self.master.reset();
        self.slave.reset();
        self.master.vector_offset = 0x08;
        self.slave.vector_offset = 0x70;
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

    fn remap_pic(pic: &mut DualPic8259, master_base: u8, slave_base: u8) {
        pic.pio_write(PIC1_CMD, 1, 0x11);
        pic.pio_write(PIC2_CMD, 1, 0x11);
        pic.pio_write(PIC1_DATA, 1, u64::from(master_base));
        pic.pio_write(PIC2_DATA, 1, u64::from(slave_base));
        pic.pio_write(PIC1_DATA, 1, 0x04);
        pic.pio_write(PIC2_DATA, 1, 0x02);
        pic.pio_write(PIC1_DATA, 1, 0x01);
        pic.pio_write(PIC2_DATA, 1, 0x01);
        pic.pio_write(PIC1_DATA, 1, 0x00);
        pic.pio_write(PIC2_DATA, 1, 0x00);
    }

    #[test]
    fn icw_remap_priority_cascade_and_eoi() {
        let mut pic = DualPic8259::new();
        remap_pic(&mut pic, 0x20, 0x28);
        assert_eq!(pic.master_offset(), 0x20);
        assert_eq!(pic.slave_offset(), 0x28);

        // Slave IRQ14 (ATA primary) cascades via master IRQ2.
        pic.set_irq(14, true);
        assert!(pic.has_pending());
        assert_eq!(pic.ack_next_vector(), Some(0x2E));
        // Higher-priority IRQ0 preempts in-service IRQ2.
        pic.set_irq(0, true);
        assert_eq!(pic.ack_next_vector(), Some(0x20));
        // EOI clears IRQ0, then IRQ14.
        pic.pio_write(PIC1_CMD, 1, 0x20);
        pic.pio_write(PIC2_CMD, 1, 0x20);
        pic.pio_write(PIC1_CMD, 1, 0x20);
        // Read ISR via OCW3.
        pic.pio_write(PIC1_CMD, 1, 0x0B);
        assert_eq!(pic.pio_read(PIC1_CMD, 1), 0);
        assert!(!pic.has_pending());
    }

    #[test]
    fn elcr_level_triggered_keeps_irr_until_deasserted() {
        let mut pic = DualPic8259::new();
        remap_pic(&mut pic, 0x20, 0x28);
        // Mark master IRQ5 and slave IRQ11 (pin 3) as level-triggered.
        pic.pio_write(0x4D0, 1, 1 << 5);
        pic.pio_write(0x4D1, 1, 1 << 3);

        // Master IRQ5 stays pending across EOI until the line is deasserted.
        pic.set_irq(5, true);
        assert_eq!(pic.ack_next_vector(), Some(0x25));
        assert!(!pic.has_pending()); // masked by ISR until EOI
        pic.pio_write(PIC1_CMD, 1, 0x20); // EOI
        assert!(pic.has_pending());
        assert_eq!(pic.ack_next_vector(), Some(0x25));
        pic.set_irq(5, false);
        pic.pio_write(PIC1_CMD, 1, 0x20);
        assert!(!pic.has_pending());

        // Slave IRQ11 likewise re-asserts via cascade after EOI while high.
        pic.set_irq(11, true);
        assert_eq!(pic.ack_next_vector(), Some(0x2B));
        assert!(!pic.has_pending());
        pic.pio_write(PIC2_CMD, 1, 0x20);
        pic.pio_write(PIC1_CMD, 1, 0x20);
        assert!(pic.has_pending());
        assert_eq!(pic.ack_next_vector(), Some(0x2B));
        pic.set_irq(11, false);
        pic.pio_write(PIC2_CMD, 1, 0x20);
        pic.pio_write(PIC1_CMD, 1, 0x20);
        assert!(!pic.has_pending());
    }
}
