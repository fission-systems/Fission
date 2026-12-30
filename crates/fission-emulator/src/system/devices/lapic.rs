//! Local APIC (xAPIC MMIO at `0xFEE0_0000` or x2APIC MSRs `0x800..=0x83F`).
//!
//! `IA32_APIC_BASE` belongs to the CPU model, which tells the APIC which of the
//! two interfaces the guest has chosen; the other one does not answer.
//!
//! The machine runs one CPU. An IPI addressed to it is delivered when its mode
//! is Fixed or Lowest Priority. One for another CPU goes nowhere. An NMI, SMI,
//! INIT or start-up message to the only CPU is not modelled, and
//! [`LocalApic::refused`] makes `SystemRunner` stop there. The TSC-deadline
//! timer mode is not modelled either (and not advertised by CPUID): a timer
//! programmed for it behaves as a one-shot.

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
/// Exists only as x2APIC MSR `0x83F`.
const REG_SELF_IPI: u64 = 0x3F0;

const LVT_MASKED: u32 = 1 << 16;
const SVR_ENABLED: u32 = 1 << 8;

/// Cleanroom Local APIC model (single-vCPU core + x2APIC MSR bridge).
pub struct LocalApic {
    id: u32,
    x2apic: bool,
    refused: Option<&'static str>,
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
    /// Level-triggered vectors ended since [`LocalApic::take_level_eoi`].
    level_eois: [u32; 8],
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
            x2apic: false,
            refused: None,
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
            level_eois: [0; 8],
            eoi_count: 0,
        }
    }

    pub fn enabled(&self) -> bool {
        (self.svr & SVR_ENABLED) != 0
    }

    pub fn eoi_count(&self) -> u64 {
        self.eoi_count
    }

    /// Follow `IA32_APIC_BASE.EXTD`.
    pub fn set_x2apic_mode(&mut self, enabled: bool) {
        self.x2apic = enabled;
    }

    /// What the guest asked of the APIC that is not modelled, if anything.
    pub fn refused(&self) -> Option<&'static str> {
        self.refused
    }

    /// The task-priority register, which `CR8` is a view of in either mode.
    pub fn task_priority(&self) -> u8 {
        self.tpr as u8
    }

    pub fn set_task_priority(&mut self, priority: u8) {
        self.tpr = u32::from(priority);
    }

    /// Next level-triggered vector the guest has ended, for the EOI broadcast
    /// to the I/O APIC.
    pub fn take_level_eoi(&mut self) -> Option<u8> {
        let vector = highest_bit(&self.level_eois)?;
        set_vector(&mut self.level_eois, vector, false);
        Some(vector)
    }

    /// Latch an incoming edge-triggered interrupt vector in the IRR.
    pub fn raise_vector(&mut self, vector: u8) {
        self.accept(vector, false);
    }

    /// Latch an incoming interrupt in the IRR. Returns whether it was accepted:
    /// a software-disabled APIC takes nothing, and vectors 0..=15 are illegal.
    pub fn accept(&mut self, vector: u8, level_triggered: bool) -> bool {
        if !self.enabled() || vector < 16 {
            return false;
        }
        set_vector(&mut self.irr, vector, true);
        set_vector(&mut self.tmr, vector, level_triggered);
        true
    }

    /// Whether a message with this destination is addressed to this APIC.
    pub fn is_destination(&self, dest: u32, logical: bool) -> bool {
        match (logical, self.x2apic) {
            (false, false) => dest == self.id || dest & 0xFF == 0xFF,
            (false, true) => dest == self.id || dest == u32::MAX,
            (true, true) if dest == u32::MAX => true,
            (true, true) => {
                let ldr = self.logical_id();
                dest >> 16 == ldr >> 16 && dest & ldr & 0xFFFF != 0
            }
            (true, false) => {
                let ldr = self.ldr >> 24;
                if self.dfr >> 28 == 0 {
                    // Cluster model: cluster number, then one bit per APIC.
                    (dest >> 4 == ldr >> 4 || dest >> 4 == 0x0F) && dest & ldr & 0x0F != 0
                } else {
                    dest & ldr != 0
                }
            }
        }
    }

    /// Logical ID: software-assigned in xAPIC mode, derived from the APIC ID in
    /// x2APIC mode.
    fn logical_id(&self) -> u32 {
        if self.x2apic {
            ((self.id >> 4) << 16) | (1 << (self.id & 0x0F))
        } else {
            self.ldr
        }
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
        set_vector(&mut self.irr, vec, false);
        set_vector(&mut self.isr, vec, true);
        Some(vec)
    }

    pub fn processor_priority(&self) -> u8 {
        let isr_class = highest_bit(&self.isr).unwrap_or(0) >> 4;
        let tpr_class = ((self.tpr >> 4) & 0x0F) as u8;
        isr_class.max(tpr_class) << 4
    }

    /// `RDMSR` of `0x800..=0x83F` in x2APIC mode. `None` raises `#GP`.
    pub fn read_x2apic_msr(&self, msr: u32) -> Option<u64> {
        if !self.x2apic || !(0x800..=0x83F).contains(&msr) {
            return None;
        }
        let reg = u64::from((msr - 0x800) << 4);
        match reg {
            REG_ID => Some(u64::from(self.id)),
            REG_ICR_LO => Some((u64::from(self.icr_hi) << 32) | u64::from(self.icr_lo)),
            // Not present, or write-only, in x2APIC mode.
            REG_DFR | REG_ICR_HI | REG_EOI | REG_SELF_IPI => None,
            _ => Some(u64::from(self.read_reg(reg))),
        }
    }

    /// `WRMSR` to `0x800..=0x83F` in x2APIC mode. `false` raises `#GP`.
    pub fn write_x2apic_msr(&mut self, msr: u32, value: u64) -> bool {
        if !self.x2apic || !(0x800..=0x83F).contains(&msr) {
            return false;
        }
        let reg = u64::from((msr - 0x800) << 4);
        match reg {
            // Read-only, or not present, in x2APIC mode.
            REG_ID | REG_LDR | REG_DFR | REG_ICR_HI => return false,
            REG_ICR_LO => self.icr_hi = (value >> 32) as u32,
            REG_SELF_IPI => {
                self.raise_vector(value as u8);
                return true;
            }
            _ => {}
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
            REG_LDR => self.logical_id(),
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
            REG_TPR => self.tpr = value & 0xFF,
            REG_EOI => {
                self.eoi_count = self.eoi_count.saturating_add(1);
                if let Some(vec) = highest_bit(&self.isr) {
                    set_vector(&mut self.isr, vec, false);
                    if has_vector(&self.tmr, vec) {
                        set_vector(&mut self.level_eois, vec, true);
                    }
                }
            }
            REG_LDR => self.ldr = value,
            REG_DFR => self.dfr = value,
            REG_SVR => self.svr = value,
            REG_ESR => self.esr = 0,
            REG_ICR_LO => {
                // Bit 12 (delivery status) always clears immediately (idle).
                self.icr_lo = value & !(1 << 12);
                let dest = if self.x2apic {
                    self.icr_hi
                } else {
                    self.icr_hi >> 24
                };
                let to_self = match (value >> 18) & 0x03 {
                    0 => self.is_destination(dest, (value & (1 << 11)) != 0),
                    // Self, and all including self.
                    1 | 2 => true,
                    _ => false,
                };
                let deassert = (value & (1 << 14)) == 0;
                match (value >> 8) & 0x07 {
                    _ if !to_self => {}
                    0 | 1 => self.raise_vector(value as u8),
                    // INIT level de-assert does nothing on current processors.
                    5 if deassert => {}
                    _ => {
                        self.refused =
                            Some("an NMI, SMI, INIT or start-up message to the only processor");
                    }
                }
            }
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
}

fn has_vector(words: &[u32; 8], vector: u8) -> bool {
    words[usize::from(vector / 32)] & (1 << (vector % 32)) != 0
}

fn set_vector(words: &mut [u32; 8], vector: u8, set: bool) {
    let word = &mut words[usize::from(vector / 32)];
    let bit = 1u32 << (vector % 32);
    if set {
        *word |= bit;
    } else {
        *word &= !bit;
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
        if self.x2apic {
            return crate::system::bus::width_mask(size);
        }
        let aligned = offset & !0x0F;
        let shift = ((offset & 0x03) * 8) as u32;
        (u64::from(self.read_reg(aligned)) >> shift) & crate::system::bus::width_mask(size)
    }

    fn mmio_write(&mut self, offset: u64, _size: u8, value: u64) {
        if self.x2apic {
            return;
        }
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
        assert!(!apic.write_x2apic_msr(0x80B, 0), "still in xAPIC mode");
        apic.set_x2apic_mode(true);
        assert!(apic.write_x2apic_msr(0x80B, 0));
        assert_eq!(apic.eoi_count(), 1);
        assert_eq!(apic.processor_priority(), 0);
        assert_eq!(apic.read_x2apic_msr(0x802), Some(0));
    }

    #[test]
    fn x2apic_icr_uses_all_32_destination_bits_and_self_ipi_works() {
        let mut apic = LocalApic::new(0);
        apic.set_x2apic_mode(true);
        assert!(apic.write_x2apic_msr(0x80F, 0x1FF));
        // Fixed IPI to APIC ID 0x100: the low byte is this CPU's ID, the CPU is not.
        assert!(apic.write_x2apic_msr(0x830, (0x100 << 32) | 0x51));
        assert_eq!(apic.highest_pending_vector(), None);
        // Physical, broadcast, and logical (cluster 0, bit 0) destinations.
        for (icr, vector) in [
            (0x52, 0x52),
            ((0xFFFF_FFFF << 32) | 0x53, 0x53),
            ((1 << 32) | (1 << 11) | 0x54, 0x54),
            ((0xFFFF_FFFF << 32) | (1 << 11) | 0x55, 0x55),
        ] {
            assert!(apic.write_x2apic_msr(0x830, icr));
            assert_eq!(apic.ack_next_vector(), Some(vector));
            assert!(apic.write_x2apic_msr(0x80B, 0));
        }
        assert!(apic.write_x2apic_msr(0x83F, 0x65));
        assert_eq!(apic.ack_next_vector(), Some(0x65));
        assert_eq!(apic.read_x2apic_msr(0x80D), Some(1));
        assert!(!apic.write_x2apic_msr(0x80D, 2), "LDR is read-only");
        assert_eq!(apic.read_x2apic_msr(0x83F), None, "SELF IPI is write-only");
    }

    /// CR8 is read after every system instruction, whatever the APIC's mode.
    #[test]
    fn task_priority_access_leaves_the_apic_in_xapic_mode() {
        let mut apic = LocalApic::new(0);
        apic.mmio_write(REG_SVR, 4, 0x1FF);
        apic.set_task_priority(0x20);
        assert_eq!(apic.task_priority(), 0x20);
        assert_eq!(apic.mmio_read(REG_TPR, 4), 0x20);
        // Logical destination 2 in bits 31:24, as xAPIC mode has it.
        apic.mmio_write(REG_LDR, 4, 0x0200_0000);
        apic.mmio_write(REG_ICR_HI, 4, 0x0200_0000);
        apic.mmio_write(REG_ICR_LO, 4, (1 << 11) | 0x51);
        assert_eq!(apic.ack_next_vector(), Some(0x51));
    }

    #[test]
    fn only_the_interface_of_the_current_mode_answers() {
        let mut apic = LocalApic::new(0);
        assert_eq!(apic.read_x2apic_msr(0x802), None);
        assert_eq!(apic.mmio_read(REG_VER, 4), 0x0005_0014);
        apic.set_x2apic_mode(true);
        assert_eq!(apic.read_x2apic_msr(0x803), Some(0x0005_0014));
        assert_eq!(apic.mmio_read(REG_VER, 4), 0xFFFF_FFFF);
        apic.mmio_write(REG_SVR, 4, 0x1FF);
        assert!(!apic.enabled());
    }

    #[test]
    fn messages_the_cpu_does_not_model_are_refused_when_they_reach_it() {
        let sent = |icr_hi: u64, icr_lo: u64| {
            let mut apic = LocalApic::new(0);
            apic.mmio_write(REG_ICR_HI, 4, icr_hi);
            apic.mmio_write(REG_ICR_LO, 4, icr_lo);
            apic.refused().is_some()
        };
        assert!(sent(0, 0x4400), "NMI to APIC ID 0");
        assert!(sent(0, 0x4500), "INIT to APIC ID 0");
        assert!(!sent(0, 0x8500), "INIT level de-assert");
        assert!(!sent(1 << 24, 0x4500), "INIT to a CPU that is not there");
        assert!(!sent(0, 0xC_4608), "start-up to all but this CPU");
    }

    #[test]
    fn only_level_triggered_vectors_broadcast_their_eoi() {
        let mut apic = LocalApic::new(0);
        assert!(!apic.accept(0x45, true), "disabled APIC takes nothing");
        apic.mmio_write(REG_SVR, 4, 0x1FF);
        assert!(!apic.accept(0x0F, true));
        assert!(apic.accept(0x45, true));
        assert_eq!(apic.ack_next_vector(), Some(0x45));
        assert_eq!(apic.take_level_eoi(), None);
        apic.mmio_write(REG_EOI, 4, 0);
        assert_eq!(apic.take_level_eoi(), Some(0x45));
        assert_eq!(apic.take_level_eoi(), None);

        // The same vector arriving by edge does not broadcast.
        assert!(apic.accept(0x45, false));
        apic.ack_next_vector();
        apic.mmio_write(REG_EOI, 4, 0);
        assert_eq!(apic.take_level_eoi(), None);
    }

    #[test]
    fn xapic_logical_destinations_follow_ldr_and_dfr() {
        let mut apic = LocalApic::new(0);
        apic.mmio_write(REG_LDR, 4, 0x0200_0000);
        assert!(apic.is_destination(0x03, true));
        assert!(!apic.is_destination(0x01, true));
        assert!(apic.is_destination(0xFF, false));
        assert!(!apic.is_destination(2, false));
        // Cluster 1, member bit 1.
        apic.mmio_write(REG_DFR, 4, 0x0FFF_FFFF);
        apic.mmio_write(REG_LDR, 4, 0x1200_0000);
        assert!(apic.is_destination(0x13, true));
        assert!(!apic.is_destination(0x23, true));
    }
}
