//! High Precision Event Timer (HPET, MMIO at `0xFED0_0000`, 3 timers).

use std::any::Any;

use crate::system::bus::{IoDevice, IrqEvent};

pub const HPET_DEFAULT_BASE: u64 = 0xFED0_0000;
pub const HPET_MMIO_SIZE: u64 = 0x400;

const REG_GCAP_ID: u64 = 0x000;
const REG_GEN_CONF: u64 = 0x010;
const REG_GEN_INT_STATUS: u64 = 0x020;
const REG_MAIN_COUNTER: u64 = 0x0F0;

/// 100 ns tick period (10 MHz counter) in femtoseconds (`10^8 fs`).
const COUNTER_CLK_PERIOD_FS: u64 = 100_000_000;

#[derive(Clone, Copy, Debug, Default)]
struct HpetTimer {
    config: u64,
    comparator: u64,
    period: u64,
}

/// Cleanroom HPET model required by modern Linux and Windows kernels.
pub struct Hpet {
    gen_conf: u64,
    int_status: u64,
    main_counter: u64,
    timers: [HpetTimer; 3],
    cycle_acc: u64,
    cycles_per_tick: u64,
    pending_irqs: Vec<IrqEvent>,
}

impl Default for Hpet {
    fn default() -> Self {
        Self::new()
    }
}

impl Hpet {
    pub fn new() -> Self {
        // Advertise 64-bit capable, periodic capable, IRQ routes 0..15.
        let base_cap: u64 = (0xFFFFu64 << 32) | (1 << 5) | (1 << 4);
        Self {
            gen_conf: 0,
            int_status: 0,
            main_counter: 0,
            timers: [HpetTimer {
                config: base_cap,
                comparator: u64::MAX,
                period: 0,
            }; 3],
            cycle_acc: 0,
            cycles_per_tick: 100,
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
        (self.gen_conf & 1) != 0
    }

    fn effective_route(&self, idx: usize) -> u8 {
        // Per IA-PC HPET Spec 1.0a §2.3.4, LEG_RT_CNF (bit 1 of GEN_CONF)
        // overrides Timer 0 -> IRQ2 and Timer 1 -> IRQ8 regardless of Tn_INT_ROUTE_CNF.
        if (self.gen_conf & 0x02) != 0 {
            match idx {
                0 => return 2,
                1 => return 8,
                _ => {}
            }
        }
        ((self.timers[idx].config >> 9) & 0x1F) as u8
    }

    fn read_qword(&self, offset: u64) -> u64 {
        match offset {
            // Rev=1, NUM_TIM_CAP=2 (3 timers), COUNT_SIZE_CAP=1 (64-bit), LEG_RT_CAP=1, vendor=0x8086.
            REG_GCAP_ID => {
                (COUNTER_CLK_PERIOD_FS << 32)
                    | (0x8086u64 << 16)
                    | (1 << 15)
                    | (1 << 13)
                    | (2 << 8)
                    | 1
            }
            REG_GEN_CONF => self.gen_conf,
            REG_GEN_INT_STATUS => self.int_status,
            REG_MAIN_COUNTER => self.main_counter,
            o if (0x100..0x160).contains(&o) => {
                let idx = ((o - 0x100) / 0x20) as usize;
                let reg = (o - 0x100) % 0x20;
                match reg {
                    0x00 => self.timers[idx].config,
                    0x08 => self.timers[idx].comparator,
                    _ => 0,
                }
            }
            _ => 0,
        }
    }

    fn write_qword(&mut self, offset: u64, value: u64) {
        match offset {
            REG_GEN_CONF => self.gen_conf = value & 0x03,
            REG_GEN_INT_STATUS => {
                // Write-1-to-clear; emit deassert events for cleared timer bits so
                // level-triggered IRQ lines do not remain latched high.
                let cleared = self.int_status & value;
                self.int_status &= !value;
                for idx in 0..3 {
                    if (cleared & (1 << idx)) != 0 {
                        let route = self.effective_route(idx);
                        self.pending_irqs.push(IrqEvent {
                            line: route,
                            asserted: false,
                        });
                    }
                }
            }
            REG_MAIN_COUNTER => self.main_counter = value,
            o if (0x100..0x160).contains(&o) => {
                let idx = ((o - 0x100) / 0x20) as usize;
                let reg = (o - 0x100) % 0x20;
                match reg {
                    0x00 => {
                        let ro_caps =
                            self.timers[idx].config & ((0xFFFFu64 << 32) | (1 << 5) | (1 << 4));
                        self.timers[idx].config = ro_caps | (value & 0x0000_0000_0000_7E7E);
                    }
                    0x08 => {
                        let periodic = (self.timers[idx].config & (1 << 3)) != 0;
                        let val_set = (self.timers[idx].config & (1 << 6)) != 0;
                        if periodic && !val_set && self.timers[idx].period != 0 {
                            self.timers[idx].period = value;
                        } else {
                            self.timers[idx].comparator = value;
                            if periodic {
                                self.timers[idx].period = value;
                            }
                        }
                        // VAL_SET_CNF (bit 6) is auto-cleared on comparator write (HPET 1.0a §2.3.8).
                        self.timers[idx].config &= !(1 << 6);
                    }
                    _ => {}
                }
            }
            _ => {}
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
        let prev = self.read_qword(aligned);
        let next = (prev & !mask) | ((value << shift) & mask);
        self.write_qword(aligned, next);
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
        let new = old.wrapping_add(ticks);
        self.main_counter = new;

        for idx in 0..3 {
            let cmp = self.timers[idx].comparator;
            if old < cmp && new >= cmp {
                let irq_en = (self.timers[idx].config & (1 << 2)) != 0;
                if irq_en {
                    let route = self.effective_route(idx);
                    self.int_status |= 1 << idx;
                    self.pending_irqs.push(IrqEvent {
                        line: route,
                        asserted: true,
                    });
                }
                if (self.timers[idx].config & (1 << 3)) != 0 && self.timers[idx].period > 0 {
                    self.timers[idx].comparator = self.timers[idx]
                        .comparator
                        .wrapping_add(self.timers[idx].period);
                }
            }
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
    fn hpet_counter_and_comparator_fire_irq() {
        let mut hpet = Hpet::new();
        hpet.set_cycles_per_tick(1);
        let gcap = hpet.mmio_read(REG_GCAP_ID, 8);
        assert_eq!(gcap >> 32, COUNTER_CLK_PERIOD_FS);

        // Configure timer 0: IRQ route 2, enable IRQ (bit 2).
        hpet.mmio_write(0x100, 8, (2 << 9) | (1 << 2));
        hpet.mmio_write(0x108, 8, 50);
        hpet.mmio_write(REG_GEN_CONF, 8, 1);

        hpet.tick(25);
        assert_eq!(hpet.main_counter(), 25);
        assert!(hpet.poll_irqs().is_empty());
        hpet.tick(30);
        assert_eq!(hpet.main_counter(), 55);
        assert_eq!(
            hpet.poll_irqs(),
            vec![IrqEvent {
                line: 2,
                asserted: true
            }]
        );
        // Write-1-to-clear interrupt status deasserts the IRQ line.
        assert_eq!(hpet.mmio_read(REG_GEN_INT_STATUS, 8), 1);
        hpet.mmio_write(REG_GEN_INT_STATUS, 8, 1);
        assert_eq!(hpet.mmio_read(REG_GEN_INT_STATUS, 8), 0);
        assert_eq!(
            hpet.poll_irqs(),
            vec![IrqEvent {
                line: 2,
                asserted: false
            }]
        );
    }

    #[test]
    fn hpet_legacy_replacement_routing_and_val_set_auto_clear() {
        let mut hpet = Hpet::new();
        hpet.set_cycles_per_tick(1);
        // Enable GEN_CONF: ENABLE (bit 0) | LEG_RT_CNF (bit 1).
        hpet.mmio_write(REG_GEN_CONF, 8, 0x03);

        // Timer 0 periodic with route set to 5 (ignored under LEG_RT_CNF -> IRQ2) and VAL_SET_CNF (bit 6).
        hpet.mmio_write(0x100, 8, (5 << 9) | (1 << 6) | (1 << 3) | (1 << 2));
        hpet.mmio_write(0x108, 8, 20);
        assert_eq!(
            hpet.mmio_read(0x100, 8) & (1 << 6),
            0,
            "VAL_SET_CNF must auto-clear"
        );

        // Timer 1 one-shot with route 7 (overridden under LEG_RT_CNF -> IRQ8).
        hpet.mmio_write(0x120, 8, (7 << 9) | (1 << 2));
        hpet.mmio_write(0x128, 8, 30);

        hpet.tick(25);
        assert_eq!(
            hpet.poll_irqs(),
            vec![IrqEvent {
                line: 2,
                asserted: true
            }]
        );
        // Periodic timer 0 reloaded to 40; timer 1 fires at 30 on IRQ8.
        hpet.tick(10);
        assert_eq!(
            hpet.poll_irqs(),
            vec![IrqEvent {
                line: 8,
                asserted: true
            }]
        );
        hpet.tick(10);
        assert_eq!(
            hpet.poll_irqs(),
            vec![IrqEvent {
                line: 2,
                asserted: true
            }]
        );
    }
}
