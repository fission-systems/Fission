//! High Precision Event Timer (HPET, MMIO at `0xFED0_0000`, 3 timers).
//!
//! Timers interrupt through I/O APIC inputs 20..=23, edge or level triggered.
//! With legacy replacement routing timer 0 takes the place of the PIT (IRQ0)
//! and timer 1 that of the RTC (IRQ8). FSB delivery is not modelled, and the
//! capability registers say so.

use std::any::Any;

use crate::system::bus::{IoDevice, IrqEvent};

pub const HPET_DEFAULT_BASE: u64 = 0xFED0_0000;
pub const HPET_MMIO_SIZE: u64 = 0x400;

const REG_GCAP_ID: u64 = 0x000;
const REG_GEN_CONF: u64 = 0x010;
const REG_GEN_INT_STATUS: u64 = 0x020;
const REG_MAIN_COUNTER: u64 = 0x0F0;

/// Low half of the capability register, repeated in the ACPI HPET table:
/// vendor 0x8086, legacy replacement routing (bit 15), 64-bit counter, 3
/// timers, revision 1.
pub const HPET_BLOCK_ID: u32 = (0x8086 << 16) | (1 << 15) | (1 << 13) | (2 << 8) | 1;

/// 100 ns tick period (10 MHz counter) in femtoseconds (`10^8 fs`).
const COUNTER_CLK_PERIOD_FS: u64 = 100_000_000;

/// General configuration: the counter runs, and legacy replacement routing.
const ENABLE: u64 = 1 << 0;
const LEGACY: u64 = 1 << 1;

const REG_TIMERS: std::ops::Range<u64> = 0x100..0x160;

/// I/O APIC inputs a timer can be routed to.
const ROUTE_CAP: u64 = 0x00F0_0000;

const TN_INT_LEVEL: u64 = 1 << 1;
const TN_INT_ENABLE: u64 = 1 << 2;
const TN_PERIODIC: u64 = 1 << 3;
const TN_PERIODIC_CAP: u64 = 1 << 4;
const TN_SIZE_CAP: u64 = 1 << 5;
const TN_VAL_SET: u64 = 1 << 6;
const TN_32BIT: u64 = 1 << 8;
const TN_ROUTE: u64 = 0x1F << 9;

#[derive(Clone, Copy, Debug)]
struct HpetTimer {
    config: u64,
    comparator: u64,
    period: u64,
}

impl HpetTimer {
    fn new() -> Self {
        Self {
            config: (ROUTE_CAP << 32) | TN_SIZE_CAP | TN_PERIODIC_CAP,
            comparator: u64::MAX,
            period: 0,
        }
    }

    fn has(&self, bit: u64) -> bool {
        (self.config & bit) != 0
    }

    /// Bits of the main counter this timer compares.
    fn width_mask(&self) -> u64 {
        if self.has(TN_32BIT) {
            u64::from(u32::MAX)
        } else {
            u64::MAX
        }
    }

    /// The bus line this timer interrupts on, if it is enabled and routed.
    /// `legacy` is the line legacy replacement gives it, whatever its route.
    fn route(&self, legacy: Option<u8>) -> Option<u8> {
        let route = (self.config & TN_ROUTE) >> 9;
        let line = legacy.or(((ROUTE_CAP >> route) & 1 != 0).then_some(route as u8));
        line.filter(|_| self.has(TN_INT_ENABLE))
    }

    fn write_config(&mut self, value: u64) {
        let writable =
            TN_INT_LEVEL | TN_INT_ENABLE | TN_PERIODIC | TN_VAL_SET | TN_32BIT | TN_ROUTE;
        let old_route = self.config & TN_ROUTE;
        self.config = (self.config & !writable) | (value & writable);
        // An unsupported route does not stick, which is how a driver finds out.
        if (ROUTE_CAP >> ((value & TN_ROUTE) >> 9)) & 1 == 0 {
            self.config = (self.config & !TN_ROUTE) | old_route;
        }
        self.comparator &= self.width_mask();
        self.period &= self.width_mask();
    }

    /// In periodic mode a comparator write sets the period, and the comparator
    /// itself only when VAL_SET was written first.
    fn write_comparator(&mut self, value: u64, mask: u64) {
        let mask = mask & self.width_mask();
        let merge = |old: u64| (old & !mask) | (value & mask);
        if !self.has(TN_PERIODIC) || self.has(TN_VAL_SET) {
            self.comparator = merge(self.comparator);
        }
        if self.has(TN_PERIODIC) {
            self.period = merge(self.period);
        }
        self.config &= !TN_VAL_SET;
    }

    /// Count `ticks` from main counter value `old`. Returns whether the
    /// comparator matched, and moves a periodic comparator past the new count.
    fn advance(&mut self, old: u64, ticks: u64) -> bool {
        let mask = self.width_mask();
        // Ticks until the next match, 1..=2^width.
        let distance = u128::from(self.comparator.wrapping_sub(old).wrapping_sub(1) & mask) + 1;
        if u128::from(ticks) < distance {
            return false;
        }
        if self.has(TN_PERIODIC) && self.period != 0 {
            // `distance` is at least 1, so this fits in 64 bits.
            let past = (u128::from(ticks) - distance) as u64;
            let matches = past / self.period + 1;
            self.comparator = self
                .comparator
                .wrapping_add(matches.wrapping_mul(self.period))
                & mask;
        }
        true
    }
}

/// HPET with three 64-bit timers.
pub struct Hpet {
    gen_conf: u64,
    int_status: u64,
    main_counter: u64,
    timers: [HpetTimer; 3],
    cycle_acc: u64,
    cycles_per_tick: u64,
    /// Lines level-triggered timers currently hold high.
    driven: u64,
    pending_irqs: Vec<IrqEvent>,
}

impl Default for Hpet {
    fn default() -> Self {
        Self::new()
    }
}

impl Hpet {
    pub fn new() -> Self {
        Self {
            gen_conf: 0,
            int_status: 0,
            main_counter: 0,
            timers: [HpetTimer::new(); 3],
            cycle_acc: 0,
            cycles_per_tick: 100,
            driven: 0,
            pending_irqs: Vec::new(),
        }
    }

    pub fn set_cycles_per_tick(&mut self, cycles: u64) {
        self.cycles_per_tick = cycles.max(1);
    }

    pub fn main_counter(&self) -> u64 {
        self.main_counter
    }

    fn enabled(&self) -> bool {
        (self.gen_conf & ENABLE) != 0
    }

    /// Whether timers 0 and 1 interrupt instead of the PIT and the RTC.
    pub fn replaces_legacy_timers(&self) -> bool {
        self.gen_conf == ENABLE | LEGACY
    }

    /// Bus lines of timers 0 and 1 under legacy replacement. Line 0 is IRQ0 of
    /// the 8259A pair and, by the MADT's override, input 2 of the I/O APIC.
    fn legacy_line(&self, timer: usize) -> Option<u8> {
        match timer {
            0 if self.replaces_legacy_timers() => Some(0),
            1 if self.replaces_legacy_timers() => Some(8),
            _ => None,
        }
    }

    fn read_qword(&self, offset: u64) -> u64 {
        match offset {
            REG_GCAP_ID => (COUNTER_CLK_PERIOD_FS << 32) | u64::from(HPET_BLOCK_ID),
            REG_GEN_CONF => self.gen_conf,
            REG_GEN_INT_STATUS => self.int_status,
            REG_MAIN_COUNTER => self.main_counter,
            o if REG_TIMERS.contains(&o) => {
                let idx = ((o - 0x100) / 0x20) as usize;
                let reg = (o - 0x100) % 0x20;
                match reg {
                    // VAL_SET is write-only.
                    0x00 => self.timers[idx].config & !TN_VAL_SET,
                    0x08 => self.timers[idx].comparator,
                    _ => 0,
                }
            }
            _ => 0,
        }
    }

    /// Write the bytes of `value` selected by `mask` to an aligned register.
    fn write_qword(&mut self, offset: u64, value: u64, mask: u64) {
        let merged = (self.read_qword(offset) & !mask) | (value & mask);
        match offset {
            REG_GEN_CONF => self.gen_conf = merged & (ENABLE | LEGACY),
            // Write 1 to clear.
            REG_GEN_INT_STATUS => self.int_status &= !(value & mask),
            REG_MAIN_COUNTER => self.main_counter = merged,
            o if REG_TIMERS.contains(&o) => {
                let timer = &mut self.timers[((o - 0x100) / 0x20) as usize];
                match (o - 0x100) % 0x20 {
                    0x00 => timer.write_config(merged),
                    0x08 => timer.write_comparator(value, mask),
                    _ => {}
                }
            }
            _ => {}
        }
        self.update_lines();
    }

    /// Drive the lines of level-triggered timers from their status bits.
    fn update_lines(&mut self) {
        let mut wanted = 0u64;
        if self.enabled() {
            for (idx, timer) in self.timers.iter().enumerate() {
                if (self.int_status & (1 << idx)) != 0
                    && let Some(line) = timer.route(self.legacy_line(idx))
                {
                    wanted |= 1 << line;
                }
            }
        }
        let mut changed = wanted ^ self.driven;
        self.driven = wanted;
        while changed != 0 {
            let line = changed.trailing_zeros() as u8;
            changed &= changed - 1;
            self.pending_irqs.push(IrqEvent {
                line,
                asserted: (wanted & (1 << line)) != 0,
            });
        }
    }
}

impl IoDevice for Hpet {
    fn name(&self) -> &str {
        "hpet"
    }

    fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
        let aligned = offset & !0x07;
        let shift = ((offset & 0x07) * 8) as u32;
        let val = self.read_qword(aligned) >> shift;
        val & crate::system::bus::width_mask(size)
    }

    fn mmio_write(&mut self, offset: u64, size: u8, value: u64) {
        let aligned = offset & !0x07;
        let shift = ((offset & 0x07) * 8) as u32;
        let mask = crate::system::bus::width_mask(size) << shift;
        self.write_qword(aligned, value << shift, mask);
    }

    fn tick(&mut self, cycles: u64) {
        if !self.enabled() {
            return;
        }
        self.cycle_acc = self.cycle_acc.saturating_add(cycles);
        let ticks = self.cycle_acc / self.cycles_per_tick;
        if ticks == 0 {
            return;
        }
        self.cycle_acc %= self.cycles_per_tick;
        let old = self.main_counter;
        self.main_counter = old.wrapping_add(ticks);
        let legacy = [0, 1, 2].map(|idx| self.legacy_line(idx));
        for (idx, timer) in self.timers.iter_mut().enumerate() {
            if !timer.advance(old, ticks) {
                continue;
            }
            if timer.has(TN_INT_LEVEL) {
                self.int_status |= 1 << idx;
            } else if let Some(line) = timer.route(legacy[idx]) {
                // An edge-triggered timer pulses its line and sets no status.
                for asserted in [true, false] {
                    self.pending_irqs.push(IrqEvent { line, asserted });
                }
            }
        }
        self.update_lines();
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

    fn started() -> Hpet {
        let mut hpet = Hpet::new();
        hpet.set_cycles_per_tick(1);
        hpet.mmio_write(REG_GEN_CONF, 8, 1);
        hpet
    }

    fn events(hpet: &mut Hpet) -> Vec<(u8, bool)> {
        hpet.poll_irqs()
            .iter()
            .map(|ev| (ev.line, ev.asserted))
            .collect()
    }

    #[test]
    fn level_timer_holds_its_line_until_status_is_cleared() {
        let mut hpet = started();
        assert_eq!(hpet.mmio_read(REG_GCAP_ID, 8) >> 32, COUNTER_CLK_PERIOD_FS);
        hpet.mmio_write(0x100, 8, (20 << 9) | TN_INT_ENABLE | TN_INT_LEVEL);
        hpet.mmio_write(0x108, 8, 50);
        hpet.tick(25);
        assert_eq!(hpet.main_counter(), 25);
        assert!(events(&mut hpet).is_empty());
        hpet.tick(30);
        assert_eq!(hpet.main_counter(), 55);
        assert_eq!(events(&mut hpet), vec![(20, true)]);
        assert_eq!(hpet.mmio_read(REG_GEN_INT_STATUS, 8), 1);
        hpet.mmio_write(REG_GEN_INT_STATUS, 8, 1);
        assert_eq!(hpet.mmio_read(REG_GEN_INT_STATUS, 8), 0);
        assert_eq!(events(&mut hpet), vec![(20, false)]);
    }

    #[test]
    fn unsupported_routes_do_not_stick() {
        let mut hpet = started();
        hpet.mmio_write(0x100, 8, (21 << 9) | TN_INT_ENABLE);
        hpet.mmio_write(0x100, 8, (2 << 9) | TN_INT_ENABLE);
        assert_eq!((hpet.mmio_read(0x100, 8) & TN_ROUTE) >> 9, 21);
    }

    #[test]
    fn hpet_legacy_replacement_routing_and_val_set_auto_clear() {
        let mut hpet = started();
        assert_ne!(hpet.mmio_read(REG_GCAP_ID, 8) & (1 << 15), 0);
        hpet.mmio_write(REG_GEN_CONF, 8, 0xFF);
        assert_eq!(hpet.mmio_read(REG_GEN_CONF, 8), 3);

        // Timer 0: every 20, timer 1: once at 30; their routes do not matter.
        let config = (5 << 9) | TN_VAL_SET | TN_PERIODIC | TN_INT_ENABLE;
        hpet.mmio_write(0x100, 8, config);
        hpet.mmio_write(0x108, 8, 20);
        assert!(!hpet.timers[0].has(TN_VAL_SET), "VAL_SET must clear itself");
        hpet.mmio_write(0x120, 8, (7 << 9) | TN_INT_ENABLE);
        hpet.mmio_write(0x128, 8, 30);
        // Timer 2 keeps its own.
        hpet.mmio_write(0x140, 8, (22 << 9) | TN_INT_ENABLE);
        hpet.mmio_write(0x148, 8, 50);
        for (ticks, line) in [(25, 0), (10, 8), (10, 0), (10, 22)] {
            hpet.tick(ticks);
            assert_eq!(events(&mut hpet), [(line, true), (line, false)]);
        }

        // Without it, timer 0 has no route that interrupts.
        hpet.mmio_write(REG_GEN_CONF, 8, 1);
        hpet.tick(10);
        assert!(events(&mut hpet).is_empty());
    }

    #[test]
    fn val_set_separates_the_first_expiry_from_the_period() {
        let mut hpet = started();
        hpet.tick(1000);
        // The Linux sequence: periodic + VAL_SET, first expiry, then period.
        hpet.mmio_write(
            0x100,
            4,
            (20 << 9) | TN_INT_ENABLE | TN_PERIODIC | TN_VAL_SET | TN_32BIT,
        );
        hpet.mmio_write(0x108, 4, 1500);
        hpet.mmio_write(0x108, 4, 100);
        assert_eq!(hpet.mmio_read(0x108, 8), 1500);
        hpet.tick(499);
        assert!(events(&mut hpet).is_empty());
        hpet.tick(1);
        assert_eq!(events(&mut hpet), vec![(20, true), (20, false)]);
        hpet.tick(100);
        assert_eq!(events(&mut hpet).len(), 2);
        // One long tick covers many periods and leaves the timer running.
        hpet.tick(100_000);
        assert_eq!(events(&mut hpet).len(), 2);
        assert_eq!(hpet.mmio_read(0x108, 8), 101_700);
        hpet.tick(100);
        assert_eq!(events(&mut hpet).len(), 2);
    }

    #[test]
    fn a_32_bit_timer_matches_across_the_32_bit_wrap() {
        let mut hpet = Hpet::new();
        hpet.set_cycles_per_tick(1);
        hpet.mmio_write(REG_MAIN_COUNTER, 8, 0xFFFF_FFF0);
        hpet.mmio_write(0x100, 8, (20 << 9) | TN_INT_ENABLE | TN_32BIT);
        assert_ne!(hpet.mmio_read(0x100, 8) & TN_32BIT, 0);
        hpet.mmio_write(0x108, 4, 0x10);
        hpet.mmio_write(REG_GEN_CONF, 8, 1);
        hpet.tick(0x1F);
        assert!(events(&mut hpet).is_empty());
        hpet.tick(1);
        assert_eq!(events(&mut hpet).len(), 2);
        assert_eq!(hpet.main_counter(), 0x1_0000_0010);
    }
}
