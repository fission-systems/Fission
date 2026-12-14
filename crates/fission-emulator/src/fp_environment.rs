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
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FpEnvironment {
    pub registers: FpRegisters,
    control: u64,
    pub status: u64,
    pub rounding: RoundingMode,
}

impl FpEnvironment {
    pub(crate) fn new(registers: FpRegisters, control: u64, status: u64) -> Result<Self> {
        let rounding = match registers {
            FpRegisters::Mxcsr => {
                ensure!(control & !0xffff == 0, "reserved MXCSR bits");
                ensure!(
                    control & ((1 << 6) | (1 << 15)) == 0,
                    "MXCSR DAZ/FTZ not implemented"
                );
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
        Ok(Self {
            registers,
            control,
            status,
            rounding,
        })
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

/// Canonical ext80 finite normal or signed zero; all other encodings
/// require exception/denormal/stack handling beyond the admitted domain.
pub(crate) fn is_x87_normal_or_zero(bits: u128) -> bool {
    let exponent = (bits >> 64) & 0x7fff;
    let significand = bits as u64;
    (exponent == 0 && significand == 0)
        || (exponent != 0 && exponent != 0x7fff && significand & (1 << 63) != 0)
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
        assert!(FpEnvironment::new(FpRegisters::Mxcsr, 0x1f80 | (1 << 15), 0).is_err());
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
}
