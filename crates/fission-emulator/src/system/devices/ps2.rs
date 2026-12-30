//! 8042 PS/2 keyboard controller (`0x60`/`0x64`) and Fast A20 gate (`0x92`).

use std::any::Any;
use std::collections::VecDeque;

use crate::system::bus::{IoDevice, IrqEvent};

pub const PS2_DATA: u16 = 0x60;
pub const PS2_STATUS_CMD: u16 = 0x64;
pub const FAST_A20_PORT: u16 = 0x92;

const STATUS_OBF: u8 = 1 << 0;
const STATUS_SYS: u8 = 1 << 2;

/// Cleanroom 8042 PS/2 controller + A20 gate control.
pub struct Ps2Controller {
    output_queue: VecDeque<u8>,
    pending_cmd: Option<u8>,
    config_byte: u8,
    output_port: u8,
    a20_enabled: bool,
    reset_requested: bool,
    pending_irqs: Vec<IrqEvent>,
}

impl Default for Ps2Controller {
    fn default() -> Self {
        Self::new()
    }
}

impl Ps2Controller {
    pub fn new() -> Self {
        Self {
            output_queue: VecDeque::new(),
            pending_cmd: None,
            config_byte: 0x01,
            output_port: 0x03, // A20 enabled by default for modern kernels.
            a20_enabled: true,
            reset_requested: false,
            pending_irqs: Vec::new(),
        }
    }

    pub fn a20_enabled(&self) -> bool {
        self.a20_enabled
    }

    pub fn reset_requested(&self) -> bool {
        self.reset_requested
    }

    /// Push a keyboard scancode into the controller output buffer and assert IRQ1.
    pub fn push_scancode(&mut self, scancode: u8) {
        self.output_queue.push_back(scancode);
        if (self.config_byte & 0x01) != 0 {
            self.pending_irqs.push(IrqEvent {
                line: 1,
                asserted: true,
            });
        }
    }

    fn handle_cmd(&mut self, cmd: u8) {
        match cmd {
            0x20 => self.output_queue.push_back(self.config_byte),
            0x60 => self.pending_cmd = Some(0x60),
            0xAA => self.output_queue.push_back(0x55), // Self-test passed.
            0xAB => self.output_queue.push_back(0x00), // Port 1 test passed.
            0xAD | 0xAE | 0xA7 | 0xA8 => {}            // Enable/disable ports.
            0xD0 => self.output_queue.push_back(self.output_port),
            0xD1 => self.pending_cmd = Some(0xD1),
            0xFE => self.reset_requested = true, // Pulse CPU reset line.
            _ => {}
        }
    }

    fn handle_data(&mut self, value: u8) {
        if let Some(cmd) = self.pending_cmd.take() {
            match cmd {
                0x60 => self.config_byte = value,
                0xD1 => {
                    self.output_port = value;
                    self.a20_enabled = (value & 0x02) != 0;
                    if (value & 0x01) == 0 {
                        self.reset_requested = true;
                    }
                }
                _ => {}
            }
            return;
        }
        // Keyboard device command fallback: ACK (0xFA).
        if value == 0xFF {
            self.output_queue.push_back(0xFA);
            self.output_queue.push_back(0xAA);
        } else {
            self.output_queue.push_back(0xFA);
        }
    }
}

impl IoDevice for Ps2Controller {
    fn name(&self) -> &str {
        "ps2_8042"
    }

    fn pio_read(&mut self, port: u16, _size: u8) -> u64 {
        match port {
            PS2_DATA => {
                let b = self.output_queue.pop_front().unwrap_or(0);
                if self.output_queue.is_empty() {
                    self.pending_irqs.push(IrqEvent {
                        line: 1,
                        asserted: false,
                    });
                }
                u64::from(b)
            }
            PS2_STATUS_CMD => {
                let mut status = STATUS_SYS;
                if !self.output_queue.is_empty() {
                    status |= STATUS_OBF;
                }
                u64::from(status)
            }
            FAST_A20_PORT => u64::from(if self.a20_enabled { 0x02u8 } else { 0x00u8 }),
            _ => 0xFF,
        }
    }

    fn pio_write(&mut self, port: u16, _size: u8, value: u64) {
        let b = (value & 0xFF) as u8;
        match port {
            PS2_DATA => self.handle_data(b),
            PS2_STATUS_CMD => self.handle_cmd(b),
            FAST_A20_PORT => {
                self.a20_enabled = (b & 0x02) != 0;
                if (b & 0x01) != 0 {
                    self.reset_requested = true;
                }
            }
            _ => {}
        }
    }

    fn reset(&mut self) {
        *self = Self::new();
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
    fn ps2_self_test_a20_and_scancode_irq() {
        let mut ps2 = Ps2Controller::new();
        ps2.pio_write(PS2_STATUS_CMD, 1, 0xAA);
        assert_eq!(ps2.pio_read(PS2_STATUS_CMD, 1) & 1, 1);
        assert_eq!(ps2.pio_read(PS2_DATA, 1), 0x55);

        // Toggle A20 via Fast A20 port.
        ps2.pio_write(FAST_A20_PORT, 1, 0x00);
        assert!(!ps2.a20_enabled());
        ps2.pio_write(FAST_A20_PORT, 1, 0x02);
        assert!(ps2.a20_enabled());

        // Scancode raises IRQ1 and clears once read.
        ps2.push_scancode(0x1E);
        assert_eq!(
            ps2.poll_irqs().last(),
            Some(&IrqEvent {
                line: 1,
                asserted: true
            })
        );
        assert_eq!(ps2.pio_read(PS2_DATA, 1), 0x1E);
        assert_eq!(
            ps2.poll_irqs().last(),
            Some(&IrqEvent {
                line: 1,
                asserted: false
            })
        );

        // CPU reset pulse via 0xFE.
        ps2.pio_write(PS2_STATUS_CMD, 1, 0xFE);
        assert!(ps2.reset_requested());
    }
}
