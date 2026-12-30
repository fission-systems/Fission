//! Guest FP control/status encoding for IEEE arithmetic and generic casts.
//! Not an instruction decoder: explicit rounding immediates,
//! FTZ/DAZ, physical x87 stack state and trapping exception delivery are separate.
use anyhow::{Result, ensure};

use crate::softfloat::{FpContext, FpFlags, RoundingMode, X87Precision};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FpRegisters {
    Mxcsr,
    Arm,
    /// Narrowing an ext80 register value into an IEEE memory format.
    X87Store,
    X87Arithmetic,
    /// A guest whose control register is read for the rounding direction
    /// alone; its exception flags are not modelled, so status is unchanged.
    /// RISC-V `frm` (unprivileged ISA, "F", rounding mode encoding).
    Riscv,
    /// Power ISA `FPSCR.RN` (Book I, 4.2.2).
    PowerPc,
    /// SPARC V9 `FSR.RD` (5.1.7), the value of bits 31:30.
    Sparc,
    /// z/Architecture BFP rounding mode, FPC bits 29-31.
    S390,
}

/// The `rm` field (bits 14:12) of a RISC-V instruction that has one, unless it
/// is DYN (7), which names `frm`. In the other OP-FP instructions those bits
/// select the operation.
pub(crate) fn riscv_static_rounding(code: [u8; 6]) -> Option<u64> {
    let insn = u32::from_le_bytes([code[0], code[1], code[2], code[3]]);
    let has_rm = match insn & 0x7f {
        // FMADD, FMSUB, FNMSUB, FNMADD
        0x43 | 0x47 | 0x4b | 0x4f => true,
        // OP-FP, by funct5: add, sub, mul, div, sqrt, float and integer source conversions
        0x53 => matches!(insn >> 27, 0..=3 | 0x08 | 0x0b | 0x1a),
        _ => false,
    };
    let rm = u64::from(insn >> 12) & 7;
    (has_rm && rm != 7).then_some(rm)
}

/// The BFP rounding modifier of a z/Architecture instruction (`M3` of the RRF-e
/// conversions and LOAD ROUNDED, `M5` of the vector ones), in the encoding of
/// the FPC rounding mode. `None` when the FPC applies.
pub(crate) fn s390_static_rounding(code: [u8; 6]) -> Result<Option<u64>> {
    let modifier = match code {
        [
            0xb3,
            0x44 | 0x90 | 0x91 | 0x94 | 0x95 | 0xa0 | 0xa1 | 0xa4 | 0xa5,
            fields,
            ..,
        ]
        | [0xe7, _, _, fields, _, 0xc1 | 0xc3 | 0xc5] => fields >> 4,
        _ => 0,
    };
    Ok(match modifier {
        0 => None,
        // Prepare for shorter precision is FPC mode 7, refused as that is.
        3 => Some(7),
        4..=7 => Some(u64::from(modifier - 4)),
        _ => anyhow::bail!("s390x rounding modifier {modifier} not implemented"),
    })
}

/// The x87 instruction a `round` or `trunc` p-code op is a step of. Each
/// raises its own flags (Intel SDM vol. 2A, FIST, FISTTP, FRNDINT, FPREM1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum X87Integral {
    /// FRNDINT: ST0 made integral by FCW.RC.
    Frndint,
    /// FIST(P): the `round` step carries the status of the whole instruction;
    /// the `trunc` after it stores `bytes`.
    Fist { bytes: u32 },
    /// FISTTP: `trunc` of ST0 itself, toward zero.
    Fisttp,
    /// FPREM1's quotient: nearest-even, with no status of its own.
    Quotient,
}

impl X87Integral {
    /// FISTTP truncates and FPREM1 rounds its quotient to nearest-even,
    /// whatever FCW.RC says.
    pub(crate) fn fixed_rounding(self) -> Option<RoundingMode> {
        match self {
            Self::Fisttp => Some(RoundingMode::TowardZero),
            Self::Quotient => Some(RoundingMode::NearestEven),
            Self::Frndint | Self::Fist { .. } => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FpEnvironment {
    pub registers: FpRegisters,
    control: u64,
    pub status: u64,
    pub rounding: RoundingMode,
    /// MXCSR.DAZ: a subnormal input is read as a zero of the same sign.
    daz: bool,
    /// MXCSR.FTZ: a tiny result is replaced by a zero of the same sign
    /// (only while the underflow exception is masked).
    ftz: bool,
    /// Set for an x87 `round`/`trunc` step, which has its own status rules.
    pub integral: Option<X87Integral>,
}

impl FpEnvironment {
    pub(crate) fn new(registers: FpRegisters, control: u64, status: u64) -> Result<Self> {
        let rounding = match registers {
            FpRegisters::Mxcsr => {
                ensure!(control & !0xffff == 0, "reserved MXCSR bits");
                match (control >> 13) & 3 {
                    0 => RoundingMode::NearestEven,
                    1 => RoundingMode::TowardNegative,
                    2 => RoundingMode::TowardPositive,
                    _ => RoundingMode::TowardZero,
                }
            }
            FpRegisters::X87Store | FpRegisters::X87Arithmetic => {
                ensure!(control & !0xffff == 0, "invalid x87 control-word width");
                ensure!(
                    status & (1 << 7) == 0,
                    "pending x87 exception not implemented"
                );
                if registers == FpRegisters::X87Arithmetic {
                    ensure!((control >> 8) & 3 != 1, "reserved x87 precision control");
                }
                // Precision control is not the destination precision of FST:
                // a memory store rounds to the width of its memory operand.
                match (control >> 10) & 3 {
                    0 => RoundingMode::NearestEven,
                    1 => RoundingMode::TowardNegative,
                    2 => RoundingMode::TowardPositive,
                    _ => RoundingMode::TowardZero,
                }
            }
            FpRegisters::Riscv => match control {
                0 => RoundingMode::NearestEven,
                1 => RoundingMode::TowardZero,
                2 => RoundingMode::TowardNegative,
                3 => RoundingMode::TowardPositive,
                _ => anyhow::bail!("RISC-V rounding mode {control} not implemented"),
            },
            FpRegisters::PowerPc | FpRegisters::Sparc | FpRegisters::S390 => match control {
                0 => RoundingMode::NearestEven,
                1 => RoundingMode::TowardZero,
                2 => RoundingMode::TowardPositive,
                3 => RoundingMode::TowardNegative,
                _ => anyhow::bail!("{registers:?} rounding mode {control} not implemented"),
            },
            FpRegisters::Arm => {
                // Conservatively refuse non-IEEE extensions and default-NaN,
                // half-format and flush modes until they have their own model.
                ensure!(
                    control & !((3 << 22) | (0x1f << 8) | (1 << 15)) == 0,
                    "unsupported FPCR mode"
                );
                match (control >> 22) & 3 {
                    0 => RoundingMode::NearestEven,
                    1 => RoundingMode::TowardPositive,
                    2 => RoundingMode::TowardNegative,
                    _ => RoundingMode::TowardZero,
                }
            }
        };
        let mxcsr = registers == FpRegisters::Mxcsr;
        Ok(Self {
            registers,
            control,
            status,
            rounding,
            daz: mxcsr && control & (1 << 6) != 0,
            ftz: mxcsr && control & (1 << 15) != 0,
            integral: None,
        })
    }

    /// DAZ: an input that is subnormal in `size`-byte IEEE format reads as
    /// a zero of the same sign.
    pub(crate) fn flush_input(self, size: u32, bits: u128) -> u128 {
        if self.daz && is_subnormal(size, bits) {
            sign_only(size, bits)
        } else {
            bits
        }
    }

    /// Does this input raise the denormal-operand flag? Not under DAZ: the
    /// operand is a zero by then.
    pub(crate) fn raises_denormal_operand(self, size: u32, bits: u128) -> bool {
        !self.daz && is_subnormal(size, bits)
    }

    /// FTZ: with underflow masked, a tiny (subnormal) result becomes a signed
    /// zero and sets underflow and inexact. With underflow unmasked the trap
    /// would be delivered, which is not modelled.
    pub(crate) fn flush_result(self, size: u32, bits: u128, flags: &mut FpFlags) -> Result<u128> {
        if !self.ftz || !is_subnormal(size, bits) {
            return Ok(bits);
        }
        ensure!(
            self.control & (1 << 11) != 0,
            "MXCSR FTZ with the underflow exception unmasked not implemented"
        );
        flags.underflow = true;
        flags.inexact = true;
        Ok(sign_only(size, bits))
    }

    /// An exact tiny x87 result sets no flag, but still traps when the
    /// underflow exception is unmasked.
    pub(crate) fn x87_underflow_is_masked(self) -> bool {
        self.control & (1 << 4) != 0
    }

    pub(crate) fn context(self) -> FpContext {
        FpContext {
            rounding: self.rounding,
            x87_precision: if self.registers == FpRegisters::X87Arithmetic {
                match (self.control >> 8) & 3 {
                    0 => X87Precision::Single,
                    2 => X87Precision::Double,
                    _ => X87Precision::Extended,
                }
            } else {
                X87Precision::Extended
            },
            ..Default::default()
        }
    }

    /// Merge sticky status without altering unrelated bits or pretending an
    /// enabled architectural exception was delivered. The caller refuses
    /// the operation before committing its result if this returns an error.
    pub(crate) fn finish(self, flags: FpFlags, denormal_operand: bool) -> Result<u64> {
        let bit = |flag: bool, shift: u32| u64::from(flag) << shift;
        match self.registers {
            FpRegisters::Riscv | FpRegisters::PowerPc | FpRegisters::Sparc | FpRegisters::S390 => {
                Ok(self.status)
            }
            FpRegisters::Mxcsr => {
                let raised = bit(flags.invalid, 0)
                    | bit(denormal_operand, 1)
                    | bit(flags.divide_by_zero, 2)
                    | bit(flags.overflow, 3)
                    | bit(flags.underflow, 4)
                    | bit(flags.inexact, 5);
                ensure!(
                    raised & !(self.control >> 7) == 0,
                    "unmasked MXCSR exception delivery not implemented"
                );
                Ok(self.status | raised)
            }
            FpRegisters::X87Store | FpRegisters::X87Arithmetic => {
                let raised = bit(flags.invalid, 0)
                    | bit(denormal_operand, 1)
                    | bit(flags.divide_by_zero, 2)
                    | bit(flags.overflow, 3)
                    | bit(flags.underflow, 4)
                    | bit(flags.inexact, 5);
                ensure!(
                    raised & !self.control == 0,
                    "unmasked x87 exception delivery not implemented"
                );
                // Preserve sticky flags and TOP, but replace C1 for the
                // current operation. The caller sets it if magnitude rounded up.
                Ok((self.status & !(1 << 9)) | raised)
            }
            FpRegisters::Arm => {
                let raised = bit(flags.invalid, 0)
                    | bit(flags.divide_by_zero, 1)
                    | bit(flags.overflow, 2)
                    | bit(flags.underflow, 3)
                    | bit(flags.inexact, 4);
                ensure!(
                    raised & (self.control >> 8) == 0,
                    "enabled FPCR exception delivery not implemented"
                );
                Ok(self.status | raised)
            }
        }
    }
}

/// Canonical ext80 signed zero, normal, infinity or NaN. Denormals need the
/// denormal-operand exception and the other encodings are unsupported.
pub(crate) fn is_x87_modelled(bits: u128) -> bool {
    let exponent = (bits >> 64) & 0x7fff;
    let significand = bits as u64;
    (exponent == 0 && significand == 0) || (exponent != 0 && significand & (1 << 63) != 0)
}

/// An ext80 denormal or pseudo-denormal: a zero exponent with a nonzero
/// significand.
pub(crate) fn is_x87_denormal(bits: u128) -> bool {
    (bits >> 64) & 0x7fff == 0 && bits as u64 != 0
}

fn sign_only(size: u32, bits: u128) -> u128 {
    bits & (1u128 << (size * 8 - 1))
}

pub(crate) fn is_subnormal(size: u32, bits: u128) -> bool {
    let (exp, frac) = match size {
        2 => (5, 10),
        4 => (8, 23),
        8 => (11, 52),
        _ => return false,
    };
    bits & (((1u128 << exp) - 1) << frac) == 0 && bits & ((1u128 << frac) - 1) != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn register_rounding_encodings_and_sticky_flags_differ_by_isa() {
        let flags = FpFlags {
            divide_by_zero: true,
            inexact: true,
            ..Default::default()
        };
        let x86 =
            FpEnvironment::new(FpRegisters::Mxcsr, 0x1f80 | (2 << 13), 0x1f81 | (2 << 13)).unwrap();
        assert_eq!(x86.rounding, RoundingMode::TowardPositive);
        assert_eq!(x86.finish(flags, true).unwrap(), x86.status | 0x26);
        let arm = FpEnvironment::new(FpRegisters::Arm, 1 << 22, 1 << 27).unwrap();
        assert_eq!(arm.rounding, RoundingMode::TowardPositive);
        assert_eq!(arm.finish(flags, true).unwrap(), (1 << 27) | 0x12);
        assert_eq!(
            FpEnvironment::new(FpRegisters::Arm, 2 << 22, 0)
                .unwrap()
                .rounding,
            RoundingMode::TowardNegative
        );
    }
    #[test]
    fn refuses_trap_and_flush_modes() {
        let flags = FpFlags {
            invalid: true,
            ..Default::default()
        };
        assert!(FpEnvironment::new(FpRegisters::Mxcsr, 0x1f80 | (1 << 16), 0).is_err());
        assert!(FpEnvironment::new(FpRegisters::Arm, 1 << 24, 0).is_err());
        assert!(
            FpEnvironment::new(FpRegisters::Mxcsr, 0x1f00, 0)
                .unwrap()
                .finish(flags, false)
                .is_err()
        );
        assert!(
            FpEnvironment::new(FpRegisters::Arm, 1 << 8, 0)
                .unwrap()
                .finish(flags, false)
                .is_err()
        );
        assert!(is_subnormal(4, 1));
        assert!(!is_subnormal(4, 0x00800000));
        assert!(!is_subnormal(8, 0x8000000000000000));
    }

    const DAZ: u64 = 1 << 6;
    const FTZ: u64 = 1 << 15;

    /// SDM Vol. 1 10.2.3.4: DAZ reads a denormal source as a zero of the same
    /// sign and so raises no denormal-operand flag.
    #[test]
    fn daz_reads_a_denormal_input_as_a_signed_zero() {
        let on = FpEnvironment::new(FpRegisters::Mxcsr, 0x1f80 | DAZ, 0).unwrap();
        let off = FpEnvironment::new(FpRegisters::Mxcsr, 0x1f80, 0).unwrap();
        let neg_denormal = 0x8000_0001u128;
        assert_eq!(on.flush_input(4, neg_denormal), 0x8000_0000);
        assert_eq!(off.flush_input(4, neg_denormal), neg_denormal);
        // Normals, zeros and 64-bit denormals follow the same rule.
        assert_eq!(on.flush_input(4, 0x0080_0000), 0x0080_0000);
        assert_eq!(on.flush_input(8, 1), 0);
        assert!(!on.raises_denormal_operand(4, neg_denormal));
        assert!(off.raises_denormal_operand(4, neg_denormal));
    }

    /// FTZ: a tiny result becomes a signed zero with UE and PE set, but only
    /// while the underflow exception is masked (UM, bit 11).
    #[test]
    fn ftz_flushes_a_tiny_result_when_underflow_is_masked() {
        let ftz = FpEnvironment::new(FpRegisters::Mxcsr, 0x1f80 | FTZ, 0).unwrap();
        let mut flags = FpFlags::default();
        assert_eq!(
            ftz.flush_result(4, 0x8000_0400, &mut flags).unwrap(),
            0x8000_0000
        );
        assert!(flags.underflow && flags.inexact);
        // A normal result is untouched and sets nothing.
        let mut flags = FpFlags::default();
        assert_eq!(
            ftz.flush_result(4, 0x0080_0000, &mut flags).unwrap(),
            0x0080_0000
        );
        assert_eq!(flags, FpFlags::default());
        // Without FTZ a denormal result stays.
        let plain = FpEnvironment::new(FpRegisters::Mxcsr, 0x1f80, 0).unwrap();
        assert_eq!(
            plain.flush_result(4, 1, &mut FpFlags::default()).unwrap(),
            1
        );
        // FTZ with UM clear would trap on hardware: refused, not guessed.
        let unmasked =
            FpEnvironment::new(FpRegisters::Mxcsr, (0x1f80 & !(1 << 11)) | FTZ, 0).unwrap();
        assert!(
            unmasked
                .flush_result(4, 1, &mut FpFlags::default())
                .is_err()
        );
    }
}
