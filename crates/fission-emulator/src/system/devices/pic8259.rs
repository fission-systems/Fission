//! Dual cascaded Intel 8259A Programmable Interrupt Controller (PIC).
//!
//! Master ports: `0x20` (cmd), `0x21` (data) — IRQs 0..=7 (cascade on IRQ2).
//! Slave ports:  `0xA0` (cmd), `0xA1` (data) — IRQs 8..=15.
//! Edge/level control (ELCR): `0x4D0`, `0x4D1`.
//!
//! An edge-triggered input requests once per rising edge; an input whose ELCR
//! bit is set requests for as long as its line is high. Priorities are fixed
//! (IRQ0 highest): the rotate commands end the interrupt they name but do not
//! rotate. Poll mode is not modelled, and the PIC output drives the CPU
//! directly rather than through the Local APIC's LINT0.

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
    icw3_needed: bool,
    icw4_needed: bool,
    read_isr: bool,
    auto_eoi: bool,
    special_mask: bool,
    /// Inputs that request by level (1) rather than by edge (0).
    elcr: u8,
    /// Current level of the inputs.
    lines: u8,
}

impl Pic8259Chip {
    fn new(vector_offset: u8) -> Self {
        Self {
            vector_offset,
            imr: 0xFF,
            irr: 0,
            isr: 0,
            icw_step: 0,
            icw3_needed: false,
            icw4_needed: false,
            read_isr: false,
            auto_eoi: false,
            special_mask: false,
            elcr: 0,
            lines: 0,
        }
    }

    fn highest_pending(&self) -> Option<u8> {
        let mut eligible = self.irr & !self.imr;
        if self.special_mask {
            eligible &= !self.isr;
        }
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
            self.icw3_needed = (value & 0x02) == 0;
            self.icw4_needed = (value & 0x01) != 0;
            self.auto_eoi = false;
            self.imr = 0;
            self.isr = 0;
            // A line that is already high must fall and rise again to request.
            self.irr = self.lines & self.elcr;
            self.read_isr = false;
            self.special_mask = false;
            return;
        }
        if (value & 0x08) == 0 {
            // OCW2: EOI commands.
            let eoi_cmd = value & 0xE0;
            match eoi_cmd {
                0x20 | 0xA0 => {
                    // Non-specific EOI: clear highest-priority ISR bit.
                    if self.isr != 0 {
                        let bit = self.isr.trailing_zeros();
                        self.isr &= !(1u8 << bit);
                    }
                }
                0x60 | 0xE0 => {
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
                self.icw_step = match (self.icw3_needed, self.icw4_needed) {
                    (true, _) => 2,
                    (false, true) => 3,
                    (false, false) => 0,
                };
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

    /// Apply the current input levels, and the inputs that rose since the last call.
    fn update_inputs(&mut self, lines: u8, rises: u8) {
        self.lines = lines;
        self.irr = (self.irr & !self.elcr) | (rises & !self.elcr) | (lines & self.elcr);
    }

    /// Take `pin` into service. A level request stays up until its line falls.
    fn acknowledge(&mut self, pin: u8) {
        let bit = 1u8 << pin;
        self.irr &= !(bit & !self.elcr);
        if !self.auto_eoi {
            self.isr |= bit;
        }
    }

    fn set_elcr(&mut self, value: u8) {
        let changed = self.elcr ^ value;
        self.elcr = value;
        self.irr = (self.irr & !changed) | (self.lines & value);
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

    /// Apply the level of IRQ lines `0..=15` and the lines that rose since the
    /// last call.
    pub fn update_inputs(&mut self, lines: u16, rises: u16) {
        // IRQ2 is the cascade input, not a device line.
        self.master
            .update_inputs((lines & 0xFB) as u8, (rises & 0xFB) as u8);
        self.slave
            .update_inputs((lines >> 8) as u8, (rises >> 8) as u8);
        self.sync_cascade();
    }

    /// Acknowledge and return the highest-priority unmasked interrupt vector, if any.
    pub fn ack_next_vector(&mut self) -> Option<u8> {
        self.sync_cascade();
        let m_pin = self.master.highest_pending()?;
        if m_pin != 2 {
            self.master.acknowledge(m_pin);
            return Some(self.master.vector_offset | m_pin);
        }
        // `sync_cascade` raises the cascade input only for a pending slave input.
        let s_pin = self.slave.highest_pending()?;
        self.slave.acknowledge(s_pin);
        self.master.acknowledge(2);
        self.sync_cascade();
        Some(self.slave.vector_offset | s_pin)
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
            // IRQ0..=2, IRQ8 and IRQ13 are always edge-triggered.
            0x4D0 => self.master.set_elcr(b & 0xF8),
            0x4D1 => self.slave.set_elcr(b & 0xDE),
            _ => {}
        }
    }

    fn reset(&mut self) {
        // The board wiring recorded in ELCR is set up by the machine preset,
        // which does not run again on a reset.
        let (master_elcr, slave_elcr) = (self.master.elcr, self.slave.elcr);
        *self = Self::new();
        self.master.elcr = master_elcr;
        self.slave.elcr = slave_elcr;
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
        pic.update_inputs(1 << 14, 1 << 14);
        assert!(pic.has_pending());
        assert_eq!(pic.ack_next_vector(), Some(0x2E));
        // Higher-priority IRQ0 preempts in-service IRQ2.
        pic.update_inputs((1 << 14) | 1, 1);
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
        for (irq, vector) in [(5, 0x25), (11, 0x2B)] {
            let mut pic = DualPic8259::new();
            remap_pic(&mut pic, 0x20, 0x28);
            let line = 1u16 << irq;
            let [master, slave] = line.to_le_bytes();
            pic.pio_write(0x4D0, 1, u64::from(master));
            pic.pio_write(0x4D1, 1, u64::from(slave));
            let eoi = |pic: &mut DualPic8259| {
                if irq >= 8 {
                    pic.pio_write(PIC2_CMD, 1, 0x20);
                }
                pic.pio_write(PIC1_CMD, 1, 0x20);
            };

            pic.update_inputs(line, line);
            assert_eq!(pic.ack_next_vector(), Some(vector));
            assert!(!pic.has_pending(), "IRQ{irq} is in service");
            // The line is still high, so the request outlives the EOI.
            eoi(&mut pic);
            assert!(pic.has_pending(), "IRQ{irq}");
            assert_eq!(pic.ack_next_vector(), Some(vector));
            pic.update_inputs(0, 0);
            eoi(&mut pic);
            assert!(!pic.has_pending(), "IRQ{irq}");
        }
    }
}
