//! Explicit lane semantics for a typed vector evaluator. These primitives
//! are used by the explicit typed HIR/PreHIR vector tree evaluator; the
//! scalar tree interpreter still refuses vectors rather than treating an
//! opaque aggregate as a vector or coercing a wide value to i64.

use anyhow::{Context, Result, bail, ensure};
use fission_emulator::arch::{DefaultNan, NanPolicy};
use fission_emulator::float_ops::FloatBinOp;
use fission_emulator::softfloat::{self, Format, FpContext};
use fission_midend_core::vector::{LaneType, VectorType};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VectorValue {
    ty: VectorType,
    // Canonical lane order: lane zero first, little-endian lane bytes.
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaneOp {
    Add,
    Sub,
    Mul,
    Div,
    BitAnd,
    BitOr,
    BitXor,
    /// Per-lane P-code shifts; counts >= element width do not wrap.
    Shl,
    LogicalShr,
    ArithmeticShr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanePredicate {
    Equal,
    NotEqual,
    SignedLess,
    SignedLessEqual,
    UnsignedLess,
    UnsignedLessEqual,
    FloatLess,
}

impl VectorValue {
    pub fn new(ty: VectorType, bytes: Vec<u8>) -> Result<Self> {
        ensure!(
            ty.bytes() == bytes.len(),
            "vector value does not match its shape"
        );
        Ok(Self { ty, bytes })
    }
    pub fn ty(&self) -> VectorType {
        self.ty
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn lane_range(&self, index: usize) -> Result<std::ops::Range<usize>> {
        ensure!(index < self.ty.lanes(), "vector lane out of range");
        let width = self.ty.lane().bytes();
        Ok(index * width..(index + 1) * width)
    }

    pub fn extract(&self, index: usize) -> Result<u64> {
        let range = self.lane_range(index)?;
        let mut raw = [0u8; 8];
        raw[..range.len()].copy_from_slice(&self.bytes[range]);
        Ok(u64::from_le_bytes(raw))
    }

    pub fn insert(&mut self, index: usize, bits: u64) -> Result<()> {
        let range = self.lane_range(index)?;
        let width = range.len();
        ensure!(
            width == 8 || bits >> (width * 8) == 0,
            "lane bits exceed declared width"
        );
        self.bytes[range].copy_from_slice(&bits.to_le_bytes()[..width]);
        Ok(())
    }

    /// An explicit shuffle of the same number of lanes, without implicitly
    /// inheriting an ISA-specific 128-bit partition rule.
    pub fn shuffle(&self, indices: &[usize]) -> Result<Self> {
        ensure!(
            indices.len() == self.ty.lanes(),
            "vector shuffle shape mismatch"
        );
        let mut out = Vec::with_capacity(self.bytes.len());
        for &index in indices {
            out.extend_from_slice(&self.bytes[self.lane_range(index)?]);
        }
        Self::new(self.ty, out)
    }

    /// Exact wrapping integer lanes or native FP lanes. Integer division
    /// requires a separate signedness and zero/overflow contract and is
    /// intentionally refused. Explicit FP policy/context comes from the
    /// intended semantics, not guessed from machine state.
    pub fn binary(
        &self,
        rhs: &Self,
        op: LaneOp,
        policy: NanPolicy,
        dn: DefaultNan,
        ctx: &mut FpContext,
    ) -> Result<Self> {
        ensure!(self.ty == rhs.ty, "vector operand shapes differ");
        let ty = self.ty.lane();
        let mut result = Self::new(self.ty, vec![0; self.ty.bytes()])?;
        // Commit sticky FP flags only when every lane was admitted.
        let mut next = *ctx;
        for i in 0..self.ty.lanes() {
            let a = self.extract(i)?;
            let b = rhs.extract(i)?;
            let bits = if ty.is_float() {
                let fmt = format(ty)?;
                let op = match op {
                    LaneOp::Add => FloatBinOp::Add,
                    LaneOp::Sub => FloatBinOp::Sub,
                    LaneOp::Mul => FloatBinOp::Mul,
                    LaneOp::Div => FloatBinOp::Div,
                    _ => bail!("bitwise operation requires explicit integer reinterpretation"),
                };
                ensure!(
                    policy != NanPolicy::Unverified
                        || (!softfloat::is_nan(fmt, a.into()) && !softfloat::is_nan(fmt, b.into())),
                    "unverified vector NaN policy"
                );
                let bits = softfloat::binop_with_context(
                    op,
                    fmt,
                    policy,
                    dn,
                    a.into(),
                    b.into(),
                    &mut next,
                )
                .context("unsupported FP vector arithmetic")?;
                ensure!(
                    dn != DefaultNan::Unverified || !softfloat::is_nan(fmt, bits),
                    "unverified vector default NaN"
                );
                bits as u64
            } else {
                let raw = match op {
                    LaneOp::Add => a.wrapping_add(b),
                    LaneOp::Sub => a.wrapping_sub(b),
                    LaneOp::Mul => a.wrapping_mul(b),
                    LaneOp::BitAnd => a & b,
                    LaneOp::BitOr => a | b,
                    LaneOp::BitXor => a ^ b,
                    LaneOp::Shl => {
                        if b >= (ty.bytes() * 8) as u64 {
                            0
                        } else {
                            a << b
                        }
                    }
                    LaneOp::LogicalShr => {
                        if b >= (ty.bytes() * 8) as u64 {
                            0
                        } else {
                            a >> b
                        }
                    }
                    LaneOp::ArithmeticShr => {
                        let count = b.min((ty.bytes() * 8 - 1) as u64);
                        (sign_extend(a, ty) >> count) as u64
                    }
                    LaneOp::Div => bail!("integer vector division requires explicit semantics"),
                };
                raw & lane_mask(ty)
            };
            result.insert(i, bits)?;
        }
        *ctx = next;
        Ok(result)
    }

    /// Lane negation is modular for integers and a sign-bit operation for FP.
    /// It preserves NaN payloads (including signaling) and sticky flags.
    pub fn negate(&self) -> Result<Self> {
        let ty = self.ty.lane();
        let mut result = self.clone();
        for i in 0..self.ty.lanes() {
            let bits = self.extract(i)?;
            let bits = if ty.is_float() {
                bits ^ (1u64 << (ty.bytes() * 8 - 1))
            } else {
                0u64.wrapping_sub(bits) & lane_mask(ty)
            };
            result.insert(i, bits)?;
        }
        Ok(result)
    }

    /// Bitwise complement is defined only on explicitly integer lanes.
    pub fn bit_not(&self) -> Result<Self> {
        ensure!(
            !self.ty.lane().is_float(),
            "FP complement requires integer reinterpretation"
        );
        Self::new(self.ty, self.bytes.iter().map(|b| !b).collect())
    }

    /// Explicit full-lane all-ones/zero comparison mask. FP comparisons
    /// implement IEEE predicates, not ISA-dependent signaling exceptions.
    pub fn compare(&self, rhs: &Self, pred: LanePredicate) -> Result<Self> {
        ensure!(self.ty == rhs.ty, "vector operand shapes differ");
        let ty = self.ty.lane();
        let mut result = Self::new(self.ty.mask_type(), vec![0; self.ty.bytes()])?;
        for i in 0..self.ty.lanes() {
            let a = self.extract(i)?;
            let b = rhs.extract(i)?;
            let yes = if ty.is_float() {
                let op = match pred {
                    LanePredicate::Equal => FloatBinOp::Equal,
                    LanePredicate::NotEqual => FloatBinOp::NotEqual,
                    LanePredicate::FloatLess => FloatBinOp::Less,
                    _ => bail!("integer predicate on FP vector"),
                };
                softfloat::binop(
                    op,
                    format(ty)?,
                    NanPolicy::FirstOperand,
                    DefaultNan::Negative,
                    a.into(),
                    b.into(),
                ) != 0
            } else {
                match pred {
                    LanePredicate::Equal => a == b,
                    LanePredicate::NotEqual => a != b,
                    LanePredicate::UnsignedLess => a < b,
                    LanePredicate::SignedLess => sign_extend(a, ty) < sign_extend(b, ty),
                    LanePredicate::UnsignedLessEqual => a <= b,
                    LanePredicate::SignedLessEqual => sign_extend(a, ty) <= sign_extend(b, ty),
                    LanePredicate::FloatLess => bail!("FP predicate on integer vector"),
                }
            };
            result.insert(i, if yes { lane_mask(ty) } else { 0 })?;
        }
        Ok(result)
    }
}

fn lane_mask(ty: LaneType) -> u64 {
    u64::MAX >> (64 - ty.bytes() * 8)
}
fn sign_extend(v: u64, ty: LaneType) -> i64 {
    let shift = 64 - ty.bytes() * 8;
    ((v << shift) as i64) >> shift
}
fn format(ty: LaneType) -> Result<Format> {
    match ty {
        LaneType::F32 => Ok(Format::Single),
        LaneType::F64 => Ok(Format::Double),
        _ => bail!("not an FP lane"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_emulator::softfloat::RoundingMode;
    #[test]
    fn wide_integer_lanes_wrap_without_cross_lane_carry() {
        let ty = VectorType::new(LaneType::I8, 64).unwrap();
        let a = VectorValue::new(ty, vec![255; 64]).unwrap();
        let b = VectorValue::new(ty, (0..64).collect()).unwrap();
        let c = a
            .binary(
                &b,
                LaneOp::Add,
                NanPolicy::FirstOperand,
                DefaultNan::Negative,
                &mut FpContext::default(),
            )
            .unwrap();
        assert_eq!(c.bytes()[0], 255);
        assert_eq!(c.bytes()[63], 62);
        let mask = a.compare(&b, LanePredicate::SignedLess).unwrap();
        assert_eq!(mask.bytes(), &[255; 64]);
        assert!(a.shuffle(&[0; 63]).is_err());
        let reverse = b.shuffle(&(0..64).rev().collect::<Vec<_>>()).unwrap();
        assert_eq!(reverse.extract(0).unwrap(), 63);
        assert_eq!(reverse.extract(63).unwrap(), 0);
    }
    #[test]
    fn fp_lanes_use_independent_rounding_and_accumulate_flags() {
        let ty = VectorType::new(LaneType::F32, 4).unwrap();
        let value = |lanes: [u32; 4]| {
            VectorValue::new(ty, lanes.into_iter().flat_map(u32::to_le_bytes).collect()).unwrap()
        };
        let a = value([0x3f800000, 0x40000000, 0x7f7fffff, 0x80000000]);
        let b = value([0x33800000, 0x40000000, 0x7f7fffff, 0x80000000]);
        let mut ctx = FpContext {
            rounding: RoundingMode::TowardPositive,
            ..Default::default()
        };
        let c = a
            .binary(
                &b,
                LaneOp::Add,
                NanPolicy::FirstOperand,
                DefaultNan::Negative,
                &mut ctx,
            )
            .unwrap();
        assert_eq!(c, value([0x3f800001, 0x40800000, 0x7f800000, 0x80000000]));
        assert!(ctx.flags.inexact && ctx.flags.overflow);
        let mask = a.compare(&b, LanePredicate::Equal).unwrap();
        assert_eq!(mask.ty(), ty.mask_type());
        assert_eq!(mask.extract(0).unwrap(), 0);
        assert_eq!(mask.extract(3).unwrap(), u64::from(u32::MAX));
        assert!(a.compare(&b, LanePredicate::SignedLess).is_err());
    }
    #[test]
    fn shape_and_lane_indices_are_checked() {
        let ty = VectorType::new(LaneType::I16, 8).unwrap();
        let mut a = VectorValue::new(ty, vec![0; 16]).unwrap();
        assert!(a.insert(8, 1).is_err());
        assert!(a.insert(1, 0x10000).is_err());
        assert!(VectorValue::new(ty, vec![0; 8]).is_err());
        a.insert(7, 0xabcd).unwrap();
        assert_eq!(a.extract(7).unwrap(), 0xabcd);
        let idx = [7, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(a.shuffle(&idx).unwrap().extract(0).unwrap(), 0xabcd);
    }
}
