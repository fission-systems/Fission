//! 8042 PS/2 keyboard controller (`0x60`/`0x64`) and Fast A20 gate (`0x92`).
//!
//! IRQ1 follows the output buffer: it is high while a byte waits and the
//! configuration byte enables it, with a new edge for every byte. The keyboard
//! uses scan code set 2 and nothing else. There is no mouse and no port for one:
//! what is meant for it gets no answer. The port disable bits are stored but do
//! not hold the keyboard back.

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
const CONFIG_TRANSLATION: u8 = 1 << 6;
/// Bytes waiting for the guest. A guest that never reads loses the rest.
const OUTPUT_LIMIT: usize = 16;

const STATUS_OBF: u8 = 1 << 0;
const STATUS_SYS: u8 = 1 << 2;

/// Cleanroom 8042 PS/2 controller + A20 gate control.
pub struct Ps2Controller {
    output_queue: VecDeque<u8>,
    /// The controller command that takes the next data byte.
    pending_cmd: Option<u8>,
    /// The keyboard command that takes the next data byte.
    keyboard_cmd: Option<u8>,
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
            keyboard_cmd: None,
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
            // Write the output port, the keyboard's or the mouse's output buffer,
            // or to the mouse.
            0xD1..=0xD4 => self.pending_cmd = Some(cmd),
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
                0xD2 => self.output(value),
                // There is no mouse, nor a port that would send the byte back.
                _ => {}
            }
            return;
        }
        self.keyboard_data(value);
    }

    /// A byte for the keyboard: a command, or the parameter of the one before.
    fn keyboard_data(&mut self, value: u8) {
        // ECHO is the one command that is not acknowledged.
        const ECHO: u8 = 0xEE;
        let parameter_of = self.keyboard_cmd.take();
        if value == ECHO && parameter_of.is_none() {
            return self.output(ECHO);
        }
        self.output(0xFA);
        match (parameter_of, value) {
            // Which scan code set: 2, as the controller translates it.
            (Some(0xF0), 0) => self.output(self.translated(0x02, 0x41)),
            (Some(_), _) => {}
            // LEDs, scan code set and typematic rate have a parameter.
            (None, 0xED | 0xF0 | 0xF3) => self.keyboard_cmd = Some(value),
            (None, 0xF2) => {
                self.output(0xAB);
                self.output(self.translated(0x83, 0x41));
            }
            (None, 0xFF) => self.output(0xAA),
            (None, _) => {}
        }
    }

    /// What the guest reads for a byte `plain` of the keyboard's, which is
    /// `translated` when the controller translates scan codes to set 1.
    fn translated(&self, plain: u8, translated: u8) -> u8 {
        if self.config_byte & CONFIG_TRANSLATION != 0 {
            translated
        } else {
            plain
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

    /// What the guest reads after it wrote `command` to port 0x64, unless it is
    /// 0, and `data` to port 0x60.
    fn answers(ps2: &mut Ps2Controller, command: u8, data: &[u8]) -> Vec<u64> {
        if command != 0 {
            ps2.pio_write(PS2_STATUS_CMD, 1, command.into());
        }
        for &byte in data {
            ps2.pio_write(PS2_DATA, 1, byte.into());
        }
        let mut read = Vec::new();
        while ps2.pio_read(PS2_STATUS_CMD, 1) & 1 != 0 {
            read.push(ps2.pio_read(PS2_DATA, 1));
        }
        read
    }

    /// A byte for the output buffer or for the mouse went to the keyboard,
    /// which acknowledged it.
    #[test]
    fn controller_commands_take_their_own_data_byte() {
        let mut ps2 = Ps2Controller::new();
        assert_eq!(answers(&mut ps2, 0xD2, &[0x5A]), [0x5A]);
        for mouse in [0xD3, 0xD4] {
            assert_eq!(answers(&mut ps2, mouse, &[0xF4]), [0u64; 0]);
        }
        // The byte after it is the keyboard's again.
        assert_eq!(answers(&mut ps2, 0xD2, &[0x5A, 0xF4]), [0x5A, 0xFA]);
    }

    #[test]
    fn the_keyboard_answers_echo_and_identify() {
        let mut ps2 = Ps2Controller::new();
        assert_eq!(answers(&mut ps2, 0, &[0xEE]), [0xEE]);
        assert_eq!(answers(&mut ps2, 0, &[0xF2]), [0xFA, 0xAB, 0x83]);
        assert_eq!(answers(&mut ps2, 0, &[0xF0, 0]), [0xFA, 0xFA, 0x02]);
        // Scan code translation applies to answers too.
        assert_eq!(answers(&mut ps2, 0x60, &[0x41]), [0u64; 0]);
        assert_eq!(answers(&mut ps2, 0, &[0xF2]), [0xFA, 0xAB, 0x41]);
        // A parameter is no command.
        for command in [0xED, 0xF0, 0xF3] {
            assert_eq!(answers(&mut ps2, 0, &[command, 0x02]), [0xFA, 0xFA]);
            assert_eq!(answers(&mut ps2, 0, &[command, 0xEE]), [0xFA, 0xFA]);
        }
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
