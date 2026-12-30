//! Intel 8254 Programmable Interval Timer (PIT).
//!
//! Ports:
//! - `0x40`: channel 0 (system timer -> IRQ0)
//! - `0x41`: channel 1 (legacy DRAM refresh)
//! - `0x42`: channel 2 (PC speaker / calibration gate via port `0x61`)
//! - `0x43`: mode/command register
//! - `0x61`: NMI status & control (speaker gate bit 0, OUT2 feedback bit 5)

use std::any::Any;

use crate::system::bus::{IoDevice, IrqEvent};

pub const PIT_CH0: u16 = 0x40;
pub const PIT_CH1: u16 = 0x41;
pub const PIT_CH2: u16 = 0x42;
pub const PIT_CMD: u16 = 0x43;
pub const PORT_61: u16 = 0x61;

/// Nominal 8254 input clock frequency (1.193182 MHz).
pub const PIT_FREQ_HZ: u64 = 1_193_182;

#[derive(Clone, Debug)]
struct PitChannel {
    reload: u16,
    count: u16,
    latched: Option<u16>,
    mode: u8,
    access: u8,
    read_hi: bool,
    write_hi: bool,
    armed: bool,
    out: bool,
}

impl Default for PitChannel {
    fn default() -> Self {
        Self {
            reload: 0,
            count: 0,
            latched: None,
            mode: 3,
            access: 3,
            read_hi: false,
            write_hi: false,
            armed: true,
            out: true,
        }
    }
}

impl PitChannel {
    fn effective_reload(&self) -> u32 {
        if self.reload == 0 {
            0x1_0000
        } else {
            u32::from(self.reload)
        }
    }

    fn read_byte(&mut self) -> u8 {
        let val = self.latched.unwrap_or(self.count);
        match self.access {
            1 => {
                self.latched = None;
                (val & 0xFF) as u8
            }
            2 => {
                self.latched = None;
                (val >> 8) as u8
            }
            3 => {
                if !self.read_hi {
                    self.read_hi = true;
                    (val & 0xFF) as u8
                } else {
                    self.read_hi = false;
                    self.latched = None;
                    (val >> 8) as u8
                }
            }
            _ => 0,
        }
    }

    fn write_byte(&mut self, value: u8) {
        match self.access {
            1 => {
                self.reload = (self.reload & 0xFF00) | u16::from(value);
                self.count = self.reload;
                self.armed = true;
                self.out = self.mode != 0;
            }
            2 => {
                self.reload = (self.reload & 0x00FF) | (u16::from(value) << 8);
                self.count = self.reload;
                self.armed = true;
                self.out = self.mode != 0;
            }
            3 => {
                if !self.write_hi {
                    self.reload = (self.reload & 0xFF00) | u16::from(value);
                    self.write_hi = true;
                } else {
                    self.reload = (self.reload & 0x00FF) | (u16::from(value) << 8);
                    self.write_hi = false;
                    self.count = self.reload;
                    self.armed = true;
                    self.out = self.mode != 0;
                }
            }
            _ => {}
        }
    }

    /// Advance this channel by `pit_ticks`. Returns `true` if a terminal event fired.
    fn advance(&mut self, pit_ticks: u64) -> bool {
        if !self.armed || pit_ticks == 0 {
            return false;
        }
        let period = u64::from(self.effective_reload());
        let cur = if self.count == 0 {
            period
        } else {
            u64::from(self.count)
        };
        if pit_ticks < cur {
            self.count = (cur - pit_ticks) as u16;
            return false;
        }
        match self.mode {
            0 => {
                // One-shot interrupt on terminal count.
                self.count = 0;
                self.armed = false;
                let rose = !self.out;
                self.out = true;
                rose
            }
            _ => {
                // Modes 2 & 3 (rate / square wave): reload periodically.
                let rem = (pit_ticks - cur) % period;
                self.count = (period - rem) as u16;
                self.out = rem < (period / 2);
                true
            }
        }
    }
}

/// Cleanroom Intel 8254 PIT model.
pub struct Pit8254 {
    channels: [PitChannel; 3],
    port_61: u8,
    /// Accumulated CPU cycles waiting to convert into PIT ticks.
    cycle_acc: u64,
    /// Nominal simulated CPU cycles per PIT tick (default: 1000 ≈ 1.19 GHz).
    cycles_per_tick: u64,
    pending_irqs: Vec<IrqEvent>,
    irq0_pulses: u64,
    irq0_asserted: bool,
}

impl Default for Pit8254 {
    fn default() -> Self {
        Self::new()
    }
}

impl Pit8254 {
    pub fn new() -> Self {
        Self {
            channels: [
                PitChannel::default(),
                PitChannel::default(),
                PitChannel::default(),
            ],
            port_61: 0,
            cycle_acc: 0,
            cycles_per_tick: 1000,
            pending_irqs: Vec::new(),
            irq0_pulses: 0,
            irq0_asserted: false,
        }
    }

    fn release_irq0_pulse(&mut self) {
        if self.irq0_asserted {
            self.irq0_asserted = false;
            self.pending_irqs.push(IrqEvent {
                line: 0,
                asserted: false,
            });
        }
    }

    pub fn set_cycles_per_tick(&mut self, cycles_per_tick: u64) {
        self.cycles_per_tick = cycles_per_tick.max(1);
    }

    pub fn irq0_pulses(&self) -> u64 {
        self.irq0_pulses
    }

    fn write_cmd(&mut self, value: u8) {
        let ch_idx = (value >> 6) & 0x03;
        if ch_idx == 3 {
            // Read-back command (minimal latch support for channels selected by bits 1..=3).
            if (value & 0x20) == 0 {
                for i in 0..3 {
                    if (value & (1 << (i + 1))) != 0 {
                        self.channels[i].latched = Some(self.channels[i].count);
                        self.channels[i].read_hi = false;
                    }
                }
            }
            return;
        }
        let ch = &mut self.channels[ch_idx as usize];
        let access = (value >> 4) & 0x03;
        if access == 0 {
            ch.latched = Some(ch.count);
            ch.read_hi = false;
            return;
        }
        ch.access = access;
        let raw_mode = (value >> 1) & 0x07;
        ch.mode = if raw_mode >= 6 {
            raw_mode - 4
        } else {
            raw_mode
        };
        ch.read_hi = false;
        ch.write_hi = false;
    }
}

impl IoDevice for Pit8254 {
    fn name(&self) -> &str {
        "pit8254"
    }

    fn pio_read(&mut self, port: u16, _size: u8) -> u64 {
        match port {
            PIT_CH0..=PIT_CH2 => u64::from(self.channels[(port - PIT_CH0) as usize].read_byte()),
            PIT_CMD => 0xFF,
            PORT_61 => {
                let mut val = self.port_61 & 0x0F;
                if self.channels[2].out {
                    val |= 1 << 5;
                }
                // Toggle refresh-detect bit 4 so legacy calibration loops advance.
                self.port_61 ^= 1 << 4;
                val |= self.port_61 & (1 << 4);
                u64::from(val)
            }
            _ => 0xFF,
        }
    }

    fn pio_write(&mut self, port: u16, _size: u8, value: u64) {
        let b = (value & 0xFF) as u8;
        match port {
            PIT_CH0..=PIT_CH2 => self.channels[(port - PIT_CH0) as usize].write_byte(b),
            PIT_CMD => self.write_cmd(b),
            PORT_61 => self.port_61 = (self.port_61 & 0xF0) | (b & 0x0F),
            _ => {}
        }
    }

    fn tick(&mut self, cycles: u64) {
        self.cycle_acc = self.cycle_acc.saturating_add(cycles);
        let ticks = self.cycle_acc / self.cycles_per_tick;
        if ticks == 0 {
            self.release_irq0_pulse();
            return;
        }
        self.cycle_acc %= self.cycles_per_tick;
        if self.channels[0].advance(ticks) {
            self.irq0_pulses = self.irq0_pulses.saturating_add(1);
            self.irq0_asserted = true;
            self.pending_irqs.push(IrqEvent {
                line: 0,
                asserted: true,
            });
        } else {
            self.release_irq0_pulse();
        }
        let _ = self.channels[1].advance(ticks);
        if (self.port_61 & 1) != 0 {
            let _ = self.channels[2].advance(ticks);
        }
    }

    fn reset(&mut self) {
        self.channels = [
            PitChannel::default(),
            PitChannel::default(),
            PitChannel::default(),
        ];
        self.port_61 = 0;
        self.cycle_acc = 0;
        self.irq0_asserted = false;
        self.pending_irqs.clear();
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
    fn pit_mode2_fires_irq0_and_latch_reads_snapshot() {
        let mut pit = Pit8254::new();
        pit.set_cycles_per_tick(1);
        // Channel 0, lobyte/hibyte, mode 2 (rate generator).
        pit.pio_write(PIT_CMD, 1, 0x34);
        pit.pio_write(PIT_CH0, 1, 100);
        pit.pio_write(PIT_CH0, 1, 0);

        pit.tick(40);
        assert_eq!(pit.irq0_pulses(), 0);
        // Latch channel 0.
        pit.pio_write(PIT_CMD, 1, 0x00);
        let lo = pit.pio_read(PIT_CH0, 1);
        let hi = pit.pio_read(PIT_CH0, 1);
        assert_eq!((hi << 8) | lo, 60);

        pit.tick(65);
        assert_eq!(pit.irq0_pulses(), 1);
        assert_eq!(
            pit.poll_irqs(),
            vec![IrqEvent {
                line: 0,
                asserted: true
            }]
        );
    }

    #[test]
    fn pit_channel2_one_shot_drives_port61_out2() {
        let mut pit = Pit8254::new();
        pit.set_cycles_per_tick(1);
        pit.pio_write(PORT_61, 1, 0x01); // Gate ch2 on.
        pit.pio_write(PIT_CMD, 1, 0xB0); // ch2, lobyte/hibyte, mode 0.
        pit.pio_write(PIT_CH2, 1, 20);
        pit.pio_write(PIT_CH2, 1, 0);
        assert_eq!(pit.pio_read(PORT_61, 1) & 0x20, 0);
        pit.tick(25);
        assert_eq!(pit.pio_read(PORT_61, 1) & 0x20, 0x20);
    }

    #[test]
    fn pit_mode2_emits_falling_edge_so_ioapic_delivers_multiple_ticks() {
        use crate::system::devices::ioapic::IOAPIC_DEFAULT_BASE;
        use crate::system::devices::lapic::{LAPIC_DEFAULT_BASE, LocalApic};
        use crate::system::machine::PcMachine;

        let mut m = PcMachine::new(0x40_0000).unwrap();
        m.bus
            .device_mut::<Pit8254>(m.pit)
            .unwrap()
            .set_cycles_per_tick(1);
        // Channel 0, lo/hi, mode 2, reload = 10 ticks.
        m.bus.write_pio(PIT_CMD, 1, 0x34);
        m.bus.write_pio(PIT_CH0, 1, 10);
        m.bus.write_pio(PIT_CH0, 1, 0);
        // Enable LAPIC and unmask IOAPIC GSI2 (IRQ0 ISO) as edge-triggered vector 0x32.
        m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x0F0, 0x1FF);
        m.bus.write_phys_u32(IOAPIC_DEFAULT_BASE, 0x14);
        m.bus.write_phys_u32(IOAPIC_DEFAULT_BASE + 0x10, 0x32);

        let mut delivered = 0u32;
        for _ in 0..35 {
            m.tick_and_route(1);
            if m.bus
                .device_mut::<LocalApic>(m.lapic)
                .unwrap()
                .ack_next_vector()
                == Some(0x32)
            {
                delivered += 1;
                m.bus.write_phys_u32(LAPIC_DEFAULT_BASE + 0x0B0, 0); // EOI
            }
        }
        assert_eq!(delivered, 3);
    }
}
