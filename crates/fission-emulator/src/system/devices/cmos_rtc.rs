//! MC146818 CMOS / Real-Time Clock (`0x70` index + NMI disable bit, `0x71` data).
//!
//! The clock is stopped at a fixed date so replays and tests stay reproducible:
//! it never advances. A guest that enables the alarm, periodic or update-ended
//! interrupt, which would never fire, is refused ([`CmosRtc::refused`]).
//! Storage keeps what the guest writes.

use std::any::Any;

use crate::system::bus::IoDevice;

pub const CMOS_INDEX: u16 = 0x70;
pub const CMOS_DATA: u16 = 0x71;

const STATUS_B: usize = 0x0B;
/// The periodic, alarm and update-ended interrupt enables of Status B.
const INTERRUPT_ENABLES: u8 = 0x70;

/// Cleanroom MC146818 CMOS/RTC device.
pub struct CmosRtc {
    index: u8,
    nmi_disabled: bool,
    regs: [u8; 128],
}

impl CmosRtc {
    /// Construct with deterministic default date `2026-12-30 00:00:00` and RAM size metadata.
    pub fn new(ram_bytes: u64) -> Self {
        let mut rtc = Self {
            index: 0,
            nmi_disabled: false,
            regs: [0u8; 128],
        };
        rtc.init_defaults(ram_bytes);
        rtc
    }

    pub fn nmi_disabled(&self) -> bool {
        self.nmi_disabled
    }

    /// What the guest asked of the clock that is not modelled, if anything.
    pub fn refused(&self) -> Option<&'static str> {
        ((self.regs[STATUS_B] & INTERRUPT_ENABLES) != 0)
            .then_some("interrupts of the real-time clock, which stands still")
    }

    fn init_defaults(&mut self, ram_bytes: u64) {
        self.regs.fill(0);
        // Status A: 32.768 kHz divider, 1024 Hz rate; UIP bit 7 always 0.
        self.regs[0x0A] = 0x26;
        // Status B: 24-hour mode (bit 1), BCD mode (bit 2 = 0).
        self.regs[STATUS_B] = 0x02;
        // Status D: valid RAM and time.
        self.regs[0x0D] = 0x80;
        // Fixed deterministic timestamp (BCD).
        self.regs[0x00] = 0x00; // seconds
        self.regs[0x02] = 0x00; // minutes
        self.regs[0x04] = 0x00; // hours
        self.regs[0x06] = 0x04; // day of week
        self.regs[0x07] = 0x30; // day
        self.regs[0x08] = 0x12; // month
        self.regs[0x09] = 0x26; // year
        self.regs[0x32] = 0x20; // century
        // Conventional memory size in KiB (640 KiB).
        let base_kb: u16 = 640;
        self.regs[0x15] = (base_kb & 0xFF) as u8;
        self.regs[0x16] = (base_kb >> 8) as u8;
        // Extended memory above 1 MiB (capped to 65535 KiB for 0x17/0x18).
        let ext_kb = ram_bytes
            .saturating_sub(0x10_0000)
            .checked_div(1024)
            .unwrap_or(0)
            .min(0xFFFF) as u16;
        self.regs[0x17] = (ext_kb & 0xFF) as u8;
        self.regs[0x18] = (ext_kb >> 8) as u8;
        self.regs[0x30] = (ext_kb & 0xFF) as u8;
        self.regs[0x31] = (ext_kb >> 8) as u8;
        // Extended memory above 16 MiB in 64 KiB blocks (0x34/0x35).
        let ext16_64k = ram_bytes
            .saturating_sub(0x100_0000)
            .checked_div(65536)
            .unwrap_or(0)
            .min(0xFFFF) as u16;
        self.regs[0x34] = (ext16_64k & 0xFF) as u8;
        self.regs[0x35] = (ext16_64k >> 8) as u8;
    }
}

impl IoDevice for CmosRtc {
    fn name(&self) -> &str {
        "cmos_rtc"
    }

    fn pio_read(&mut self, port: u16, _size: u8) -> u64 {
        match port {
            CMOS_INDEX => 0xFF,
            CMOS_DATA => {
                let idx = (self.index & 0x7F) as usize;
                let val = self.regs[idx];
                if idx == 0x0C {
                    // Reading Status C clears pending IRQ flags.
                    self.regs[0x0C] = 0;
                }
                u64::from(val)
            }
            _ => 0xFF,
        }
    }

    fn pio_write(&mut self, port: u16, _size: u8, value: u64) {
        let b = (value & 0xFF) as u8;
        match port {
            CMOS_INDEX => {
                self.nmi_disabled = (b & 0x80) != 0;
                self.index = b & 0x7F;
            }
            CMOS_DATA => {
                let idx = (self.index & 0x7F) as usize;
                // Status C and D are read-only.
                if idx != 0x0C && idx != 0x0D {
                    self.regs[idx] = b;
                }
            }
            _ => {}
        }
    }

    /// The battery keeps the RAM; RESET clears the interrupt enables of
    /// Status B and the flags of Status C.
    fn reset(&mut self) {
        self.index = 0;
        self.nmi_disabled = false;
        self.regs[STATUS_B] &= !(INTERRUPT_ENABLES | 0x08);
        self.regs[0x0C] = 0;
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
    fn cmos_reports_memory_date_and_nmi_mask() {
        let mut rtc = CmosRtc::new(128 * 1024 * 1024);
        rtc.pio_write(CMOS_INDEX, 1, 0x80 | 0x0D);
        assert!(rtc.nmi_disabled());
        assert_eq!(rtc.pio_read(CMOS_DATA, 1), 0x80);

        rtc.pio_write(CMOS_INDEX, 1, 0x09);
        assert_eq!(rtc.pio_read(CMOS_DATA, 1), 0x26);
        rtc.pio_write(CMOS_INDEX, 1, 0x32);
        assert_eq!(rtc.pio_read(CMOS_DATA, 1), 0x20);
        // 128 MiB - 16 MiB = 112 MiB = 1792 * 64 KiB (0x0700).
        rtc.pio_write(CMOS_INDEX, 1, 0x34);
        let lo = rtc.pio_read(CMOS_DATA, 1);
        rtc.pio_write(CMOS_INDEX, 1, 0x35);
        let hi = rtc.pio_read(CMOS_DATA, 1);
        assert_eq!((hi << 8) | lo, 1792);
    }
}
