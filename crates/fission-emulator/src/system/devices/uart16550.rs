//! 16550A UART serial controller (COM1..COM4).
//!
//! Register map (base `0x3F8` for COM1, IRQ4):
//! - +0: RBR (read) / THR (write) / DLL (DLAB=1)
//! - +1: IER / DLM (DLAB=1)
//! - +2: IIR (read) / FCR (write)
//! - +3: LCR (bit 7 = DLAB)
//! - +4: MCR (bit 4 = loopback)
//! - +5: LSR (bit 0 = DR, bit 5 = THRE, bit 6 = TEMT)
//! - +6: MSR
//! - +7: SCR

use std::any::Any;
use std::collections::VecDeque;

use crate::system::bus::{IoDevice, IrqEvent};

pub const COM1_BASE: u16 = 0x3F8;
pub const COM2_BASE: u16 = 0x2F8;
pub const COM1_IRQ: u8 = 4;
pub const COM2_IRQ: u8 = 3;

const IER_RDA: u8 = 1 << 0;
const IER_THRE: u8 = 1 << 1;

const IIR_NO_INT: u8 = 0x01;
const IIR_THRE: u8 = 0x02;
const IIR_RDA: u8 = 0x04;
const IIR_FIFO_ENABLED: u8 = 0xC0;

const LCR_DLAB: u8 = 1 << 7;
const MCR_LOOPBACK: u8 = 1 << 4;

const LSR_DR: u8 = 1 << 0;
const LSR_THRE: u8 = 1 << 5;
const LSR_TEMT: u8 = 1 << 6;

const MSR_CTS: u8 = 1 << 4;
const MSR_DSR: u8 = 1 << 5;
const MSR_RI: u8 = 1 << 6;
const MSR_DCD: u8 = 1 << 7;

const RX_FIFO_LIMIT: usize = 64;
/// Transmitted bytes kept until [`Uart16550::take_output`]; later ones are
/// counted and dropped.
const TX_CAPTURE_LIMIT: usize = 16 << 20;

/// Cleanroom 16550A UART model capturing transmitted bytes and serving queued input.
pub struct Uart16550 {
    base_port: u16,
    irq_line: u8,
    ier: u8,
    fcr: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    thre_pending: bool,
    irq_asserted: bool,
    pending_irqs: Vec<IrqEvent>,
    rx_queue: VecDeque<u8>,
    tx_output: Vec<u8>,
    tx_dropped: u64,
}

impl Uart16550 {
    pub fn new(base_port: u16, irq_line: u8) -> Self {
        Self {
            base_port,
            irq_line,
            ier: 0,
            fcr: 0,
            lcr: 0,
            mcr: 0,
            scr: 0,
            dll: 0x01,
            dlm: 0x00,
            thre_pending: false,
            irq_asserted: false,
            pending_irqs: Vec::new(),
            rx_queue: VecDeque::new(),
            tx_output: Vec::new(),
            tx_dropped: 0,
        }
    }

    pub fn com1() -> Self {
        Self::new(COM1_BASE, COM1_IRQ)
    }

    pub fn com2() -> Self {
        Self::new(COM2_BASE, COM2_IRQ)
    }

    /// Bytes transmitted by the guest since creation or [`Self::take_output`],
    /// up to 16 MiB.
    pub fn output(&self) -> &[u8] {
        &self.tx_output
    }

    /// Transmitted bytes lost because nobody drained the full capture buffer.
    pub fn dropped_output(&self) -> u64 {
        self.tx_dropped
    }

    /// Drain transmitted bytes as a UTF-8 lossy string (convenience for logs/tests).
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.tx_output)
    }

    /// Enqueue incoming host bytes into the receive FIFO.
    pub fn push_input(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.rx_queue.len() >= RX_FIFO_LIMIT {
                break;
            }
            self.rx_queue.push_back(b);
        }
        self.update_irq();
    }

    /// Configured baud-rate divisor (`DLL | (DLM << 8)`).
    pub fn divisor(&self) -> u16 {
        u16::from_le_bytes([self.dll, self.dlm])
    }

    fn dlab(&self) -> bool {
        (self.lcr & LCR_DLAB) != 0
    }

    fn current_iir(&self) -> u8 {
        let fifo_bits = if (self.fcr & 1) != 0 {
            IIR_FIFO_ENABLED
        } else {
            0
        };
        if (self.ier & IER_RDA) != 0 && !self.rx_queue.is_empty() {
            fifo_bits | IIR_RDA
        } else if (self.ier & IER_THRE) != 0 && self.thre_pending {
            fifo_bits | IIR_THRE
        } else {
            fifo_bits | IIR_NO_INT
        }
    }

    fn update_irq(&mut self) {
        let want = (self.current_iir() & IIR_NO_INT) == 0;
        if want != self.irq_asserted {
            self.irq_asserted = want;
            self.pending_irqs.push(IrqEvent {
                line: self.irq_line,
                asserted: want,
            });
        }
    }

    fn read_reg(&mut self, offset: u16) -> u8 {
        match offset {
            0 => {
                if self.dlab() {
                    self.dll
                } else {
                    let b = self.rx_queue.pop_front().unwrap_or(0);
                    self.update_irq();
                    b
                }
            }
            1 => {
                if self.dlab() {
                    self.dlm
                } else {
                    self.ier
                }
            }
            2 => {
                let iir = self.current_iir();
                if (iir & 0x0F) == IIR_THRE {
                    self.thre_pending = false;
                    self.update_irq();
                }
                iir
            }
            3 => self.lcr,
            4 => self.mcr,
            5 => {
                let mut lsr = LSR_THRE | LSR_TEMT;
                if !self.rx_queue.is_empty() {
                    lsr |= LSR_DR;
                }
                lsr
            }
            6 => {
                if (self.mcr & MCR_LOOPBACK) != 0 {
                    // Loopback wires RTS->CTS, DTR->DSR, OUT1->RI, OUT2->DCD.
                    let mut msr = 0u8;
                    if (self.mcr & 0x02) != 0 {
                        msr |= MSR_CTS;
                    }
                    if (self.mcr & 0x01) != 0 {
                        msr |= MSR_DSR;
                    }
                    if (self.mcr & 0x04) != 0 {
                        msr |= MSR_RI;
                    }
                    if (self.mcr & 0x08) != 0 {
                        msr |= MSR_DCD;
                    }
                    msr
                } else {
                    MSR_CTS | MSR_DSR | MSR_DCD
                }
            }
            7 => self.scr,
            _ => 0xFF,
        }
    }

    fn write_reg(&mut self, offset: u16, value: u8) {
        match offset {
            0 => {
                if self.dlab() {
                    self.dll = value;
                } else if (self.mcr & MCR_LOOPBACK) != 0 {
                    if self.rx_queue.len() < RX_FIFO_LIMIT {
                        self.rx_queue.push_back(value);
                    }
                    self.thre_pending = true;
                    self.update_irq();
                } else {
                    if self.tx_output.len() < TX_CAPTURE_LIMIT {
                        self.tx_output.push(value);
                    } else {
                        self.tx_dropped += 1;
                    }
                    self.thre_pending = true;
                    self.update_irq();
                }
            }
            1 => {
                if self.dlab() {
                    self.dlm = value;
                } else {
                    let prev_thre = (self.ier & IER_THRE) != 0;
                    self.ier = value & 0x0F;
                    if !prev_thre && (self.ier & IER_THRE) != 0 {
                        // Transmitter is always ready in this model.
                        self.thre_pending = true;
                    }
                    self.update_irq();
                }
            }
            2 => {
                self.fcr = value;
                if (value & 0x02) != 0 {
                    self.rx_queue.clear();
                }
                self.update_irq();
            }
            3 => self.lcr = value,
            4 => self.mcr = value & 0x1F,
            5 | 6 => {}
            7 => self.scr = value,
            _ => {}
        }
    }
}

impl IoDevice for Uart16550 {
    fn name(&self) -> &str {
        "uart16550"
    }

    fn pio_read(&mut self, port: u16, size: u8) -> u64 {
        let Some(offset) = port.checked_sub(self.base_port) else {
            return 0xFF;
        };
        if size == 1 {
            u64::from(self.read_reg(offset))
        } else {
            let mut out = 0u64;
            for i in 0..u16::from(size) {
                out |= u64::from(self.read_reg(offset + i)) << (i * 8);
            }
            out
        }
    }

    fn pio_write(&mut self, port: u16, size: u8, value: u64) {
        let Some(offset) = port.checked_sub(self.base_port) else {
            return;
        };
        for i in 0..u16::from(size) {
            self.write_reg(offset + i, ((value >> (i * 8)) & 0xFF) as u8);
        }
    }

    fn reset(&mut self) {
        self.ier = 0;
        self.fcr = 0;
        self.lcr = 0;
        self.mcr = 0;
        self.scr = 0;
        self.dll = 0x01;
        self.dlm = 0x00;
        self.thre_pending = false;
        self.rx_queue.clear();
        self.update_irq();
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
    fn serial_tx_rx_dlab_and_loopback() {
        let mut uart = Uart16550::com1();
        // Configure divisor = 0x000C (9600 baud) via DLAB.
        uart.pio_write(COM1_BASE + 3, 1, u64::from(LCR_DLAB));
        uart.pio_write(COM1_BASE, 1, 0x0C);
        uart.pio_write(COM1_BASE + 1, 1, 0x00);
        assert_eq!(uart.divisor(), 0x000C);

        // Leave DLAB, 8N1.
        uart.pio_write(COM1_BASE + 3, 1, 0x03);
        uart.pio_write(COM1_BASE + 7, 1, 0x5A);
        assert_eq!(uart.pio_read(COM1_BASE + 7, 1), 0x5A);

        // Transmit "hi".
        assert_eq!(
            uart.pio_read(COM1_BASE + 5, 1) & u64::from(LSR_THRE),
            u64::from(LSR_THRE)
        );
        uart.pio_write(COM1_BASE, 1, u64::from(b'h'));
        uart.pio_write(COM1_BASE, 1, u64::from(b'i'));
        assert_eq!(uart.output(), b"hi");

        // Loopback probe (used by Linux 8250_early/serial probe).
        uart.pio_write(COM1_BASE + 4, 1, u64::from(MCR_LOOPBACK | 0x0B));
        uart.pio_write(COM1_BASE, 1, 0xAE);
        assert_eq!(
            uart.pio_read(COM1_BASE + 5, 1) & u64::from(LSR_DR),
            u64::from(LSR_DR)
        );
        assert_eq!(uart.pio_read(COM1_BASE, 1), 0xAE);
        assert_eq!(uart.output(), b"hi");
        // DTR, RTS, OUT1 and OUT2 come back as DSR, CTS, RI and DCD.
        for (mcr, msr) in [(1u8, 0x20), (2, 0x10), (4, 0x40), (8, 0x80), (0xF, 0xF0)] {
            uart.pio_write(COM1_BASE + 4, 1, u64::from(MCR_LOOPBACK | mcr));
            assert_eq!(uart.pio_read(COM1_BASE + 6, 1), msr, "MCR 0x{mcr:X}");
        }

        // Enable RDA IRQ and inject input.
        uart.pio_write(COM1_BASE + 4, 1, 0x0B);
        uart.pio_write(COM1_BASE + 1, 1, u64::from(IER_RDA));
        uart.push_input(b"Z");
        let irqs = uart.poll_irqs();
        assert_eq!(
            irqs.last(),
            Some(&IrqEvent {
                line: COM1_IRQ,
                asserted: true
            })
        );
        assert_eq!(uart.pio_read(COM1_BASE + 2, 1) & 0x0F, u64::from(IIR_RDA));
        assert_eq!(uart.pio_read(COM1_BASE, 1), u64::from(b'Z'));
        assert_eq!(
            uart.poll_irqs().last(),
            Some(&IrqEvent {
                line: COM1_IRQ,
                asserted: false
            })
        );
    }
}
