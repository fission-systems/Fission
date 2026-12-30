//! 8042 PS/2 keyboard controller (`0x60`/`0x64`) and Fast A20 gate (`0x92`).
//!
//! IRQ1 follows the output buffer: it is high while a byte waits and the
//! configuration byte enables it, with a new edge for every byte. There is no
//! mouse. The port disable bits are stored but do not hold the keyboard back.

use std::any::Any;
use std::collections::VecDeque;

use crate::system::bus::{IoDevice, IrqEvent};
use crate::system::devices::dma::IrqPin;

pub const PS2_DATA: u16 = 0x60;
pub const PS2_STATUS_CMD: u16 = 0x64;
pub const FAST_A20_PORT: u16 = 0x92;

const CONFIG_IRQ1: u8 = 1 << 0;
const CONFIG_PORT1_DISABLED: u8 = 1 << 4;
const CONFIG_PORT2_DISABLED: u8 = 1 << 5;
/// Bytes waiting for the guest. A guest that never reads loses the rest.
const OUTPUT_LIMIT: usize = 16;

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
    irq1: IrqPin,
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
            config_byte: CONFIG_IRQ1,
            output_port: 0x03, // A20 enabled by default for modern kernels.
            a20_enabled: true,
            reset_requested: false,
            irq1: IrqPin::new(1),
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
        self.output(scancode);
    }

    fn output(&mut self, byte: u8) {
        if self.output_queue.len() < OUTPUT_LIMIT {
            self.output_queue.push_back(byte);
        }
        self.update_irq();
    }

    fn update_irq(&mut self) {
        self.irq1
            .set(!self.output_queue.is_empty() && self.config_byte & CONFIG_IRQ1 != 0);
    }

    fn handle_cmd(&mut self, cmd: u8) {
        match cmd {
            0x20 => self.output(self.config_byte),
            0x60 => self.pending_cmd = Some(0x60),
            0xAA => self.output(0x55), // Self-test passed.
            0xAB => self.output(0x00), // Port 1 test passed.
            0xAD => self.config_byte |= CONFIG_PORT1_DISABLED,
            0xAE => self.config_byte &= !CONFIG_PORT1_DISABLED,
            0xA7 => self.config_byte |= CONFIG_PORT2_DISABLED,
            0xA8 => self.config_byte &= !CONFIG_PORT2_DISABLED,
            0xD0 => self.output((self.output_port & !0x02) | (u8::from(self.a20_enabled) << 1)),
            0xD1 => self.pending_cmd = Some(0xD1),
            0xFE => self.reset_requested = true, // Pulse CPU reset line.
            _ => {}
        }
    }

    fn handle_data(&mut self, value: u8) {
        if let Some(cmd) = self.pending_cmd.take() {
            match cmd {
                0x60 => {
                    self.config_byte = value;
                    self.update_irq();
                }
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
        self.output(0xFA);
        if value == 0xFF {
            self.output(0xAA);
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
                // The next byte, if any, is a new event.
                self.irq1.set(false);
                self.update_irq();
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
        self.irq1.take_events()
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

    #[test]
    fn every_queued_byte_has_its_own_irq1_edge_and_the_queue_is_bounded() {
        let edges = |ps2: &mut Ps2Controller| -> Vec<bool> {
            ps2.poll_irqs().iter().map(|event| event.asserted).collect()
        };
        let mut ps2 = Ps2Controller::new();
        ps2.pio_write(PS2_DATA, 1, 0xFF);
        assert_eq!(edges(&mut ps2), [true]);
        assert_eq!(ps2.pio_read(PS2_DATA, 1), 0xFA);
        assert_eq!(edges(&mut ps2), [false, true]);
        assert_eq!(ps2.pio_read(PS2_DATA, 1), 0xAA);
        assert_eq!(edges(&mut ps2), [false]);

        for _ in 0..1000 {
            ps2.pio_write(PS2_DATA, 1, 0xF4);
        }
        assert_eq!(ps2.output_queue.len(), OUTPUT_LIMIT);

        ps2.reset();
        ps2.pio_write(PS2_STATUS_CMD, 1, 0xAD);
        ps2.pio_write(PS2_STATUS_CMD, 1, 0x20);
        assert_eq!(ps2.pio_read(PS2_DATA, 1), 0x11);
    }
}
