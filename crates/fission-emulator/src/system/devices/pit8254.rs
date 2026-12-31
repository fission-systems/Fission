//! Intel 8254 Programmable Interval Timer (PIT).
//!
//! Ports:
//! - `0x40`: channel 0 (system timer -> IRQ0)
//! - `0x41`: channel 1 (legacy DRAM refresh)
//! - `0x42`: channel 2 (PC speaker / calibration gate via port `0x61`)
//! - `0x43`: mode/command register
//! - `0x61`: NMI status & control (speaker gate bit 0, OUT2 feedback bit 5)
//!
//! IRQ0 follows OUT0 and the interrupt controllers see its rising edge: modes 0
//! and 4 give one edge per count written, modes 2 and 3 one per period. Modes 1
//! and 5 need a rising GATE, which only channel 2 has, so they never raise IRQ0.
//! The HPET can take IRQ0 over ([`Pit8254::set_irq0_connected`]).
//! Counts are binary: the BCD bit of the control word is accepted and ignored.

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
    /// Counting mode 0..=5.
    mode: u8,
    /// Byte access: 1 = low, 2 = high, 3 = low then high.
    access: u8,
    reload: u16,
    /// Free-running counter value (periodic modes derive theirs from `left`).
    count: u16,
    /// A full count has been written since the control word.
    loaded: bool,
    /// Clocks until OUT next rises; `None` when nothing is scheduled.
    left: Option<u32>,
    gate: bool,
    out: bool,
    latched_count: Option<u16>,
    latched_status: Option<u8>,
    read_hi: bool,
    write_hi: bool,
}

impl Default for PitChannel {
    /// Mode 3 with the maximum period, as PC firmware leaves channel 0.
    fn default() -> Self {
        Self {
            mode: 3,
            access: 3,
            reload: 0,
            count: 0,
            loaded: true,
            left: Some(0x1_0000),
            gate: true,
            out: true,
            latched_count: None,
            latched_status: None,
            read_hi: false,
            write_hi: false,
        }
    }
}

impl PitChannel {
    /// Clocks in one count: a written 0 means 65536.
    fn period(&self) -> u32 {
        if self.reload == 0 {
            0x1_0000
        } else {
            u32::from(self.reload)
        }
    }

    fn periodic(&self) -> bool {
        matches!(self.mode, 2 | 3)
    }

    fn write_control(&mut self, value: u8) {
        self.access = (value >> 4) & 0x03;
        // Modes 6 and 7 are aliases of 2 and 3.
        let mode = (value >> 1) & 0x07;
        self.mode = if mode >= 6 { mode - 4 } else { mode };
        self.loaded = false;
        self.left = None;
        self.out = self.mode != 0;
        self.latched_count = None;
        self.latched_status = None;
        self.read_hi = false;
        self.write_hi = false;
    }

    fn current_count(&self) -> u16 {
        match (self.mode, self.left) {
            (2, Some(left)) => left as u16,
            // Mode 3 counts down by two, twice per period.
            (3, Some(left)) => {
                let half = self.period() / 2;
                let phase = if left > half { left - half } else { left };
                phase.wrapping_mul(2) as u16
            }
            _ => self.count,
        }
    }

    fn latch_count(&mut self) {
        // A second latch before the first is read has no effect.
        if self.latched_count.is_none() {
            self.latched_count = Some(self.current_count());
        }
    }

    fn latch_status(&mut self) {
        if self.latched_status.is_none() {
            self.latched_status = Some(
                (u8::from(self.out) << 7)
                    | (u8::from(!self.loaded) << 6)
                    | (self.access << 4)
                    | (self.mode << 1),
            );
        }
    }

    fn read_byte(&mut self) -> u8 {
        if let Some(status) = self.latched_status.take() {
            return status;
        }
        let [low, high] = self
            .latched_count
            .unwrap_or_else(|| self.current_count())
            .to_le_bytes();
        let (byte, last) = match self.access {
            1 => (low, true),
            2 => (high, true),
            _ if !self.read_hi => (low, false),
            _ => (high, true),
        };
        self.read_hi = !last;
        if last {
            self.latched_count = None;
        }
        byte
    }

    fn write_byte(&mut self, value: u8) {
        let [low, high] = self.reload.to_le_bytes();
        match self.access {
            1 => self.reload = u16::from(value),
            2 => self.reload = u16::from(value) << 8,
            _ if !self.write_hi => {
                self.reload = u16::from_le_bytes([value, high]);
                self.write_hi = true;
                if self.mode == 0 {
                    // The first byte of a new count stops the running one.
                    self.left = None;
                    self.out = false;
                }
                return;
            }
            _ => {
                self.reload = u16::from_le_bytes([low, value]);
                self.write_hi = false;
            }
        }
        self.loaded = true;
        // Modes 1 and 5 start on a rising GATE instead.
        if !matches!(self.mode, 1 | 5) {
            self.start();
        }
    }

    /// Load the counter and schedule the next rising edge of OUT.
    fn start(&mut self) {
        self.count = self.reload;
        self.out = !matches!(self.mode, 0 | 1);
        self.left = Some(match self.mode {
            // The strobe is low for one clock after the count expires.
            4 | 5 => self.period() + 1,
            _ => self.period(),
        });
    }

    fn set_gate(&mut self, gate: bool) {
        let rising = gate && !self.gate;
        self.gate = gate;
        if !gate && self.periodic() {
            // A low GATE stops the count and forces OUT high.
            self.out = true;
        }
        if rising && self.loaded && !matches!(self.mode, 0 | 4) {
            self.start();
        }
    }

    /// Advance by `ticks` input clocks. Returns whether OUT rose.
    fn advance(&mut self, ticks: u64) -> bool {
        // GATE pauses the software-started modes and stops the periodic ones.
        if ticks == 0 || !self.loaded || (!self.gate && !matches!(self.mode, 1 | 5)) {
            return false;
        }
        self.count = self.count.wrapping_sub(ticks as u16);
        let Some(left) = self.left else {
            return false;
        };
        let left = u64::from(left);
        let rose = ticks >= left;
        self.left = if !rose {
            Some((left - ticks) as u32)
        } else if self.periodic() {
            let period = u64::from(self.period());
            Some((period - (ticks - left) % period) as u32)
        } else {
            None
        };
        self.out = match (self.mode, self.left) {
            (0 | 1, left) => left.is_none(),
            (3, Some(left)) => left > self.period() / 2,
            (_, left) => left != Some(1),
        };
        rose
    }
}

/// Cleanroom Intel 8254 PIT model.
pub struct Pit8254 {
    channels: [PitChannel; 3],
    port_61: u8,
    /// Accumulated CPU cycles waiting to convert into PIT ticks.
    cycle_acc: u64,
    /// Cycles (nanoseconds) per PIT tick. The default, 838, is the nearest to
    /// the 838.1 of the 1.193182 MHz input clock.
    cycles_per_tick: u64,
    pending_irqs: Vec<IrqEvent>,
    /// Level of OUT0 last reported on IRQ0. Starts high, like OUT0, so that
    /// power-on is not reported as an edge.
    irq0_level: bool,
    irq0_connected: bool,
    irq0_pulses: u64,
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
                PitChannel {
                    gate: false,
                    ..PitChannel::default()
                },
            ],
            port_61: 0,
            cycle_acc: 0,
            cycles_per_tick: 838,
            pending_irqs: Vec::new(),
            irq0_level: true,
            irq0_connected: true,
            irq0_pulses: 0,
        }
    }

    pub fn set_cycles_per_tick(&mut self, cycles_per_tick: u64) {
        self.cycles_per_tick = cycles_per_tick.max(1);
    }

    /// Whether OUT0 drives IRQ0.
    pub fn set_irq0_connected(&mut self, connected: bool) {
        if connected != self.irq0_connected {
            self.irq0_connected = connected;
            self.pending_irqs.push(IrqEvent {
                line: 0,
                asserted: connected && self.irq0_level,
            });
        }
    }

    pub fn irq0_pulses(&self) -> u64 {
        self.irq0_pulses
    }

    fn write_cmd(&mut self, value: u8) {
        let select = usize::from(value >> 6);
        if select == 3 {
            // Read-back command: active-low latch bits for the selected channels.
            for (i, ch) in self.channels.iter_mut().enumerate() {
                if (value & (2 << i)) != 0 {
                    if (value & 0x20) == 0 {
                        ch.latch_count();
                    }
                    if (value & 0x10) == 0 {
                        ch.latch_status();
                    }
                }
            }
        } else if (value & 0x30) == 0 {
            self.channels[select].latch_count();
        } else {
            self.channels[select].write_control(value);
        }
    }

    /// Report OUT0 on IRQ0. `rose` marks an edge that may already be over.
    fn update_irq0(&mut self, rose: bool) {
        let out = self.channels[0].out;
        if rose {
            self.irq0_pulses = self.irq0_pulses.saturating_add(1);
            if self.irq0_level {
                self.push_irq0(false);
            }
            self.push_irq0(true);
        }
        if out != self.irq0_level {
            self.push_irq0(out);
        }
    }

    fn push_irq0(&mut self, level: bool) {
        self.irq0_level = level;
        if self.irq0_connected {
            self.pending_irqs.push(IrqEvent {
                line: 0,
                asserted: level,
            });
        }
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
            PORT_61 => {
                self.port_61 = (self.port_61 & 0xF0) | (b & 0x0F);
                self.channels[2].set_gate((b & 1) != 0);
            }
            _ => {}
        }
        self.update_irq0(false);
    }

    fn tick(&mut self, cycles: u64) {
        self.cycle_acc = self.cycle_acc.saturating_add(cycles);
        let ticks = self.cycle_acc / self.cycles_per_tick;
        if ticks == 0 {
            return;
        }
        self.cycle_acc %= self.cycles_per_tick;
        let rose = self.channels[0].advance(ticks);
        self.update_irq0(rose);
        self.channels[1].advance(ticks);
        self.channels[2].advance(ticks);
    }

    fn reset(&mut self) {
        let cycles_per_tick = self.cycles_per_tick;
        *self = Self::new();
        self.cycles_per_tick = cycles_per_tick;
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
        // IRQ0 falls and rises once, and stays up until the next period.
        let levels = |pit: &mut Pit8254| -> Vec<bool> {
            pit.poll_irqs().iter().map(|ev| ev.asserted).collect()
        };
        assert_eq!(levels(&mut pit), vec![false, true]);
        pit.tick(50);
        assert_eq!(levels(&mut pit), Vec::<bool>::new());
    }

    #[test]
    fn pit_one_shot_modes_raise_irq0_at_most_once() {
        for (mode, edges) in [(0u64, 1), (1, 0), (4, 1), (5, 0)] {
            let mut pit = Pit8254::new();
            pit.set_cycles_per_tick(1);
            pit.pio_write(PIT_CMD, 1, 0x30 | (mode << 1));
            pit.pio_write(PIT_CH0, 1, 10);
            pit.pio_write(PIT_CH0, 1, 0);
            for _ in 0..100 {
                pit.tick(7);
            }
            pit.tick(u64::MAX);
            assert_eq!(pit.irq0_pulses(), edges, "mode {mode}");
        }
    }

    #[test]
    fn pit_read_back_latches_status_then_count() {
        let mut pit = Pit8254::new();
        pit.set_cycles_per_tick(1);
        pit.pio_write(PIT_CMD, 1, 0x30);
        pit.pio_write(PIT_CMD, 1, 0xE2); // Read back: status only, channel 0.
        assert_eq!(pit.pio_read(PIT_CH0, 1), 0x70, "null count, OUT low");
        pit.pio_write(PIT_CH0, 1, 0x34);
        pit.pio_write(PIT_CH0, 1, 0x12);
        pit.tick(4);
        pit.pio_write(PIT_CMD, 1, 0xC2); // Read back: status and count.
        pit.tick(100);
        assert_eq!(pit.pio_read(PIT_CH0, 1), 0x30);
        assert_eq!(pit.pio_read(PIT_CH0, 1), 0x30);
        assert_eq!(pit.pio_read(PIT_CH0, 1), 0x12);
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
        // Mode 1 (hardware one-shot) restarts on each rising gate.
        pit.pio_write(PIT_CMD, 1, 0xB2);
        pit.pio_write(PIT_CH2, 1, 20);
        pit.pio_write(PIT_CH2, 1, 0);
        pit.tick(25);
        assert_eq!(pit.pio_read(PORT_61, 1) & 0x20, 0x20);
        pit.pio_write(PORT_61, 1, 0x00);
        pit.pio_write(PORT_61, 1, 0x01);
        assert_eq!(pit.pio_read(PORT_61, 1) & 0x20, 0);
        pit.tick(25);
        assert_eq!(pit.pio_read(PORT_61, 1) & 0x20, 0x20);
    }

    #[test]
    fn pit_mode2_emits_falling_edge_so_ioapic_delivers_multiple_ticks() {
        use crate::system::devices::{IOAPIC_DEFAULT_BASE, LAPIC_DEFAULT_BASE, LocalApic};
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
