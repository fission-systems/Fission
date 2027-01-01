//! 8-bit microcontroller machines: the MCS-51 and HC05/HC08/HCS08 descriptors,
//! and the reset state of the parts that run without an operating system.

use super::{
    ArchInfo, CallingConvention, DefaultNan, Endianness, FloatArithmetic, NanPolicy, Si4440Cc,
    TruncOverflow,
};

/// HC05/HC08/HCS08 entry convention (`HCS08.cspec`; HC05 has no `H`).
struct HcCc {
    args: &'static [&'static str],
}

impl CallingConvention for HcCc {
    fn killed_by_call(&self) -> &[&'static str] {
        self.args
    }
    fn arg_regs(&self) -> &[&'static str] {
        self.args
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn return_slot_offset(&self) -> u64 {
        1
    }
    fn models_call_frame(&self) -> bool {
        false
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        // SP points below the two bytes of return address.
        3 + n as u64
    }
}

/// Where execution starts when an image names no entry of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetEntry {
    /// The processor starts at this address.
    At(u64),
    /// The processor reads a big-endian 16-bit address from here.
    Vector16(u64),
}

/// The state a microcontroller is in before its first instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McuReset {
    pub stack_pointer: u64,
    /// Addresses a flat image does not carry that exist on the part, mapped
    /// read-write. Empty where data lives in spaces that need no mapping
    /// (MCS-51).
    ///
    /// For STM8 and HC05/HC08/HCS08 it is the whole 64 KiB space: RAM size and
    /// stack address are device facts a flat image does not state, and
    /// compiled code reads addresses nothing is at (SDCC skips an instruction
    /// with a `bit a, longmem`). No peripheral is modelled: such an address
    /// holds what was last written there, and zero before that.
    pub memory: std::ops::Range<u64>,
    pub entry: ResetEntry,
    /// Bytes at the bottom of `INTMEM` that are the registers, so that an
    /// access through a pointer reaches the register the direct form names.
    /// Zero where registers are not in data memory.
    pub register_window: u64,
    /// `(address, value)` of the `SFR` bytes reset leaves non-zero.
    pub sfr: &'static [(u64, u8)],
}

impl ArchInfo {
    fn mcu_8bit(
        name: &'static str,
        gp_regs: &'static [&'static str],
        cc: Box<dyn CallingConvention>,
    ) -> Self {
        Self {
            name,
            pointer_size: 2,
            endian: Endianness::Big,
            nan_policy: NanPolicy::Unverified,
            default_nan: DefaultNan::Unverified,
            trunc_overflow: TruncOverflow::SaturateI64Mask,
            float_arithmetic: FloatArithmetic::Ieee754,
            pc_reg: "PC",
            sp_reg: "SP",
            gp_regs,
            cc,
        }
    }

    /// Intel MCS-51 and the relatives that keep its `INTMEM`/`SFR` spaces
    /// (`8051.ldefs`). `mx51` and `80251` put data in the code space, so they
    /// need a memory map before they can run, and are not listed.
    pub fn mcs51(name: &'static str) -> Self {
        Self::mcu_8bit(
            name,
            &[
                "ACC", "DPTR", "B", "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "PSW", "SP",
                "PC",
            ],
            Box::new(Si4440Cc),
        )
    }

    /// Freescale HC05.
    pub fn hc05() -> Self {
        Self::mcu_8bit(
            "HC05:BE:16:default",
            &["A", "X", "SP", "PC", "CCR"],
            Box::new(HcCc { args: &["A", "X"] }),
        )
    }

    /// Freescale HC08 and HCS08.
    pub fn hcs08(name: &'static str) -> Self {
        Self::mcu_8bit(
            name,
            &["A", "HIX", "SP", "PC", "CCR"],
            Box::new(HcCc {
                args: &["A", "HIX"],
            }),
        )
    }

    /// Reset state, for the 8-bit parts whose value is known.
    ///
    /// - MCS-51: SP is 07H and execution starts at 0000H (Intel MCS-51 User's
    ///   Manual, "Reset"). The port latches P0-P3 are FFH; P2 is the page of
    ///   `movx @Ri`. Internal RAM 00H-07H is R0-R7 of register bank 0, the
    ///   only bank the specs model. The window is an emulator fact: the specs
    ///   give `@Ri` an `INTMEM` access, so static analysis does not see that
    ///   it can reach a register.
    /// - HC05/HC08/HCS08: SP is $00FF and PC comes from $FFFE (CPU08 and HCS08
    ///   Reference Manuals, "Reset").
    /// - STM8: reset enters at 0x8000 (PM0044). SP is the last RAM address,
    ///   which the device sets; 0x17FF is that of the 6 KiB STM8S parts.
    pub fn mcu_reset(&self) -> Option<McuReset> {
        let family = self.name.split(':').next().unwrap_or("");
        match family {
            "8051" | "80390" => Some(McuReset {
                stack_pointer: 0x07,
                memory: 0..0,
                entry: ResetEntry::At(0),
                register_window: 8,
                sfr: &[(0x80, 0xFF), (0x90, 0xFF), (0xA0, 0xFF), (0xB0, 0xFF)],
            }),
            "HC05" | "HC08" | "HCS08" => Some(McuReset {
                stack_pointer: 0x00FF,
                memory: 0..0x1_0000,
                entry: ResetEntry::Vector16(0xFFFE),
                register_window: 0,
                sfr: &[],
            }),
            "STM8" => Some(McuReset {
                stack_pointer: 0x17FF,
                memory: 0..0x1_0000,
                entry: ResetEntry::At(0x8000),
                register_window: 0,
                sfr: &[],
            }),
            _ => None,
        }
    }

    /// What an indirect branch, call or return target counts, in bytes.
    ///
    /// P-code gives such a target in addressable units of the code space. The
    /// Padauk ROM is word-addressed (`pdk_common.sinc`, `wordsize=2`), and its
    /// `CALL` pushes a word address. Other word-addressed languages are not
    /// listed: some of their specs push byte addresses, so each needs its own
    /// check before it is scaled.
    pub fn indirect_target_scale(&self) -> u64 {
        if self.name.starts_with("pdk") || self.name.starts_with("pm") {
            2
        } else {
            1
        }
    }
}
