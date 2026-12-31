//! Local APIC (xAPIC MMIO at `0xFEE0_0000` and x2APIC MSR bridge `0x800..=0x83F`).

use std::any::Any;

use crate::system::bus::IoDevice;

pub const LAPIC_DEFAULT_BASE: u64 = 0xFEE0_0000;
pub const LAPIC_MMIO_SIZE: u64 = 0x1000;

const REG_ID: u64 = 0x020;
const REG_VER: u64 = 0x030;
const REG_TPR: u64 = 0x080;
const REG_PPR: u64 = 0x0A0;
const REG_EOI: u64 = 0x0B0;
const REG_LDR: u64 = 0x0D0;
const REG_DFR: u64 = 0x0E0;
const REG_SVR: u64 = 0x0F0;
const REG_ISR_BASE: u64 = 0x100;
const REG_TMR_BASE: u64 = 0x180;
const REG_IRR_BASE: u64 = 0x200;
const REG_ESR: u64 = 0x280;
const REG_ICR_LO: u64 = 0x300;
const REG_ICR_HI: u64 = 0x310;
const REG_LVT_TIMER: u64 = 0x320;
const REG_LVT_THERMAL: u64 = 0x330;
const REG_LVT_PERF: u64 = 0x340;
const REG_LVT_LINT0: u64 = 0x350;
const REG_LVT_LINT1: u64 = 0x360;
const REG_LVT_ERROR: u64 = 0x370;
const REG_TIMER_INIT: u64 = 0x380;
const REG_TIMER_CURR: u64 = 0x390;
const REG_TIMER_DIV: u64 = 0x3E0;

const LVT_MASKED: u32 = 1 << 16;
const SVR_ENABLED: u32 = 1 << 8;

/// IPI command issued via the Local APIC Interrupt Command Register (ICR).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpiCommand {
    pub dest: u32,
    pub vector: u8,
    pub delivery_mode: u8,
    pub shorthand: u8,
}

/// Cleanroom Local APIC model (single-vCPU core + x2APIC MSR bridge + IPI log).
pub struct LocalApic {
    id: u32,
    tpr: u32,
    ldr: u32,
    dfr: u32,
    svr: u32,
    esr: u32,
    isr: [u32; 8],
    tmr: [u32; 8],
    irr: [u32; 8],
    icr_lo: u32,
    icr_hi: u32,
    lvt_timer: u32,
    lvt_thermal: u32,
    lvt_perf: u32,
    lvt_lint0: u32,
    lvt_lint1: u32,
    lvt_error: u32,
    timer_init: u32,
    timer_curr: u32,
    timer_div_conf: u32,
    cycle_acc: u64,
    pending_ipis: Vec<IpiCommand>,
    nmi_pending: bool,
    eoi_count: u64,
}

impl Default for LocalApic {
    fn default() -> Self {
        Self::new(0)
    }
}

impl LocalApic {
    pub fn new(apic_id: u8) -> Self {
        Self {
            id: u32::from(apic_id),
            tpr: 0,
            ldr: 0,
            dfr: 0xFFFF_FFFF,
            svr: 0x0000_00FF, // Disabled until software sets bit 8.
            esr: 0,
            isr: [0; 8],
            tmr: [0; 8],
            irr: [0; 8],
            icr_lo: 0,
            icr_hi: 0,
            lvt_timer: LVT_MASKED,
            lvt_thermal: LVT_MASKED,
            lvt_perf: LVT_MASKED,
            lvt_lint0: LVT_MASKED,
            lvt_lint1: LVT_MASKED,
            lvt_error: LVT_MASKED,
            timer_init: 0,
            timer_curr: 0,
            timer_div_conf: 0,
            cycle_acc: 0,
            pending_ipis: Vec::new(),
            nmi_pending: false,
            eoi_count: 0,
        }
    }

    /// Latch a non-maskable interrupt (bypasses SVR enable, TPR/CR8, and IF).
    pub fn raise_nmi(&mut self) {
        self.nmi_pending = true;
    }

    /// Consume a pending NMI, if any.
    pub fn take_nmi(&mut self) -> bool {
        std::mem::take(&mut self.nmi_pending)
    }

    pub fn enabled(&self) -> bool {
        (self.svr & SVR_ENABLED) != 0
    }

    pub fn eoi_count(&self) -> u64 {
        self.eoi_count
    }

    pub fn tpr(&self) -> u32 {
        self.tpr
    }

    pub fn set_tpr(&mut self, value: u32) {
        self.tpr = value & 0xFF;
    }

    pub fn drain_ipis(&mut self) -> Vec<IpiCommand> {
        std::mem::take(&mut self.pending_ipis)
    }

    /// Latch an incoming interrupt vector in the IRR.
    pub fn raise_vector(&mut self, vector: u8) {
        if !self.enabled() {
            return;
        }
        let idx = (vector / 32) as usize;
        let bit = 1u32 << (vector % 32);
        self.irr[idx] |= bit;
    }

    /// Highest pending vector in IRR eligible under TPR and current ISR priority.
    pub fn highest_pending_vector(&self) -> Option<u8> {
        if !self.enabled() {
            return None;
        }
        let irr_vec = highest_bit(&self.irr)?;
        let ppr = self.processor_priority();
        if (irr_vec >> 4) <= (ppr >> 4) {
            return None;
        }
        Some(irr_vec)
    }

    /// Acknowledge the highest pending vector: move IRR bit -> ISR bit.
    pub fn ack_next_vector(&mut self) -> Option<u8> {
        let vec = self.highest_pending_vector()?;
        let idx = (vec / 32) as usize;
        let bit = 1u32 << (vec % 32);
        self.irr[idx] &= !bit;
        self.isr[idx] |= bit;
        Some(vec)
    }

    pub fn processor_priority(&self) -> u8 {
        let isr_class = highest_bit(&self.isr).unwrap_or(0) >> 4;
        let tpr_class = ((self.tpr >> 4) & 0x0F) as u8;
        isr_class.max(tpr_class) << 4
    }

    /// x2APIC MSR read bridge for MSR indices `0x800..=0x83F`.
    pub fn read_x2apic_msr(&mut self, msr: u32) -> Option<u64> {
        if !(0x800..=0x83F).contains(&msr) {
            return None;
        }
        let reg = u64::from((msr - 0x800) << 4);
        if reg == REG_ID {
            return Some(u64::from(self.id));
        }
        if reg == REG_ICR_LO {
            return Some((u64::from(self.icr_hi) << 32) | u64::from(self.icr_lo));
        }
        Some(u64::from(self.read_reg(reg)))
    }

    /// x2APIC MSR write bridge for MSR indices `0x800..=0x83F`.
    pub fn write_x2apic_msr(&mut self, msr: u32, value: u64) -> bool {
        if !(0x800..=0x83F).contains(&msr) {
            return false;
        }
        let reg = u64::from((msr - 0x800) << 4);
        if reg == REG_ICR_LO {
            self.icr_hi = (value >> 32) as u32;
            self.write_icr_lo(value as u32, self.icr_hi);
            return true;
        }
        self.write_reg(reg, value as u32);
        true
    }

    fn timer_divisor(&self) -> u64 {
        let code = ((self.timer_div_conf & 0x08) >> 1) | (self.timer_div_conf & 0x03);
        match code {
            0 => 2,
            1 => 4,
            2 => 8,
            3 => 16,
            4 => 32,
            5 => 64,
            6 => 128,
            _ => 1,
        }
    }

    fn read_reg(&self, offset: u64) -> u32 {
        match offset {
            REG_ID => self.id << 24,
            // Version 0x14, max LVT entry = 5 (6 entries total).
            REG_VER => 0x0005_0014,
            REG_TPR => self.tpr,
            REG_PPR => u32::from(self.processor_priority()),
            REG_LDR => self.ldr,
            REG_DFR => self.dfr,
            REG_SVR => self.svr,
            o if (REG_ISR_BASE..REG_ISR_BASE + 0x80).contains(&o) => {
                self.isr[((o - REG_ISR_BASE) / 0x10) as usize]
            }
            o if (REG_TMR_BASE..REG_TMR_BASE + 0x80).contains(&o) => {
                self.tmr[((o - REG_TMR_BASE) / 0x10) as usize]
            }
            o if (REG_IRR_BASE..REG_IRR_BASE + 0x80).contains(&o) => {
                self.irr[((o - REG_IRR_BASE) / 0x10) as usize]
            }
            REG_ESR => self.esr,
            REG_ICR_LO => self.icr_lo,
            REG_ICR_HI => self.icr_hi,
            REG_LVT_TIMER => self.lvt_timer,
            REG_LVT_THERMAL => self.lvt_thermal,
            REG_LVT_PERF => self.lvt_perf,
            REG_LVT_LINT0 => self.lvt_lint0,
            REG_LVT_LINT1 => self.lvt_lint1,
            REG_LVT_ERROR => self.lvt_error,
            REG_TIMER_INIT => self.timer_init,
            REG_TIMER_CURR => self.timer_curr,
            REG_TIMER_DIV => self.timer_div_conf,
            _ => 0,
        }
    }

    fn write_reg(&mut self, offset: u64, value: u32) {
        match offset {
            REG_ID => self.id = (value >> 24) & 0xFF,
            REG_TPR => self.tpr = value & 0xFF,
            REG_EOI => {
                self.eoi_count = self.eoi_count.saturating_add(1);
                if let Some(vec) = highest_bit(&self.isr) {
                    let idx = (vec / 32) as usize;
                    self.isr[idx] &= !(1u32 << (vec % 32));
                }
            }
            REG_LDR => self.ldr = value,
            REG_DFR => self.dfr = value,
            REG_SVR => self.svr = value,
            REG_ESR => self.esr = 0,
            REG_ICR_LO => self.write_icr_lo(value, self.icr_hi >> 24),
            REG_ICR_HI => self.icr_hi = value,
            REG_LVT_TIMER => self.lvt_timer = value,
            REG_LVT_THERMAL => self.lvt_thermal = value,
            REG_LVT_PERF => self.lvt_perf = value,
            REG_LVT_LINT0 => self.lvt_lint0 = value,
            REG_LVT_LINT1 => self.lvt_lint1 = value,
            REG_LVT_ERROR => self.lvt_error = value,
            REG_TIMER_INIT => {
                self.timer_init = value;
                self.timer_curr = value;
                self.cycle_acc = 0;
            }
            REG_TIMER_DIV => self.timer_div_conf = value & 0x0B,
            _ => {}
        }
    }

    fn write_icr_lo(&mut self, value: u32, dest: u32) {
        // Bit 12 (delivery status) always clears immediately (idle).
        self.icr_lo = value & !(1 << 12);
        let vec = (value & 0xFF) as u8;
        let delivery_mode = ((value >> 8) & 0x07) as u8;
        let shorthand = ((value >> 18) & 0x03) as u8;
        if delivery_mode == 4 && (shorthand == 1 || (shorthand == 0 && dest == self.id)) {
            self.raise_nmi();
        } else if shorthand == 1 || (shorthand == 0 && dest == self.id && delivery_mode == 0) {
            self.raise_vector(vec);
        } else {
            self.pending_ipis.push(IpiCommand {
                dest,
                vector: vec,
                delivery_mode,
                shorthand,
            });
        }
    }
}

fn highest_bit(words: &[u32; 8]) -> Option<u8> {
    for (idx, &word) in words.iter().enumerate().rev() {
        if word != 0 {
            let bit = 31 - word.leading_zeros() as usize;
            return Some((idx * 32 + bit) as u8);
        }
    }
    None
}

impl IoDevice for LocalApic {
    fn name(&self) -> &str {
        "lapic"
    }

    fn mmio_read(&mut self, offset: u64, size: u8) -> u64 {
        let aligned = offset & !0x0F;
        let shift = ((offset & 0x03) * 8) as u32;
        (u64::from(self.read_reg(aligned)) >> shift) & crate::system::bus::width_mask(size)
    }

    fn mmio_write(&mut self, offset: u64, _size: u8, value: u64) {
        self.write_reg(offset & !0x0F, value as u32);
    }

    fn tick(&mut self, cycles: u64) {
        if self.timer_init == 0 || self.timer_curr == 0 {
            return;
        }
        let div = self.timer_divisor();
        self.cycle_acc = self.cycle_acc.saturating_add(cycles);
        let ticks = self.cycle_acc / div;
        if ticks == 0 {
            return;
        }
        self.cycle_acc %= div;
        let curr = u64::from(self.timer_curr);
        if ticks < curr {
            self.timer_curr = (curr - ticks) as u32;
            return;
        }
        if (self.lvt_timer & LVT_MASKED) == 0 {
            let vec = (self.lvt_timer & 0xFF) as u8;
            self.raise_vector(vec);
        }
        let mode = (self.lvt_timer >> 17) & 0x03;
        if mode == 1 {
            // Periodic mode.
            let reload = u64::from(self.timer_init);
            let rem = (ticks - curr) % reload;
            self.timer_curr = (reload - rem) as u32;
        } else {
            self.timer_curr = 0;
        }
    }

    fn reset(&mut self) {
        *self = Self::new(self.id as u8);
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
    fn lapic_timer_tpr_eoi_and_x2apic_bridge() {
        let mut apic = LocalApic::new(0);
        // Enable APIC with spurious vector 0xFF.
        apic.mmio_write(REG_SVR, 4, 0x1FF);
        assert!(apic.enabled());
        assert_eq!(apic.mmio_read(REG_VER, 4), 0x0005_0014);

        // Configure periodic timer on vector 0x40, divide by 1.
        apic.mmio_write(REG_TIMER_DIV, 4, 0x0B);
        apic.mmio_write(REG_LVT_TIMER, 4, (1 << 17) | 0x40);
        apic.mmio_write(REG_TIMER_INIT, 4, 10);
        apic.tick(12);
        assert_eq!(apic.highest_pending_vector(), Some(0x40));

        // Raising TPR to class 4 masks vector 0x40.
        apic.mmio_write(REG_TPR, 4, 0x40);
        assert_eq!(apic.highest_pending_vector(), None);
        apic.mmio_write(REG_TPR, 4, 0x00);
        assert_eq!(apic.ack_next_vector(), Some(0x40));
        assert_eq!(apic.processor_priority(), 0x40);

        // EOI via x2APIC MSR clears ISR.
        assert!(apic.write_x2apic_msr(0x80B, 0));
        assert_eq!(apic.eoi_count(), 1);
        assert_eq!(apic.processor_priority(), 0);
        assert_eq!(apic.read_x2apic_msr(0x802), Some(0));
    }

    #[test]
    fn x2apic_icr_uses_full_32bit_dest_field() {
        let mut apic = LocalApic::new(0);
        apic.mmio_write(REG_SVR, 4, 0x1FF);

        // Send Fixed IPI vector 0x52 to APIC ID 1 via x2APIC MSR 0x830.
        // Previously `icr_hi >> 24` collapsed dest 1 -> 0 and self-delivered to BSP.
        assert!(apic.write_x2apic_msr(0x830, (1u64 << 32) | 0x52));
        assert_eq!(apic.highest_pending_vector(), None);
        let ipis = apic.drain_ipis();
        assert_eq!(ipis.len(), 1);
        assert_eq!(ipis[0].dest, 1);
        assert_eq!(ipis[0].vector, 0x52);
        assert_eq!(ipis[0].delivery_mode, 0);

        // Full 32-bit x2APIC destination IDs (> 255) are preserved intact.
        assert!(apic.write_x2apic_msr(0x830, (0x0001_0005u64 << 32) | 0x61));
        let ipis = apic.drain_ipis();
        assert_eq!(ipis.len(), 1);
        assert_eq!(ipis[0].dest, 0x0001_0005);
        assert_eq!(ipis[0].vector, 0x61);
    }
}
