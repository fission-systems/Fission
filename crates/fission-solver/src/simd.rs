//! ISA-neutral packed symbolic vector operations. Lane 0 occupies the least
//! significant bits. The existing BV/FP solver owns every scalar circuit.
//! Instruction decoding, register aliasing and upper-register clearing are
//! deliberately left to the machine-state layer.
use crate::{FloatLayout, FpOperation, Sort, SymExpr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimdError {
    InvalidShape,
    InvalidSort,
    ShapeMismatch,
    InvalidIndex,
    InvalidOperation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackedShape {
    width: u32,
    lane_width: u32,
}
impl PackedShape {
    pub fn new(width: u32, lane_width: u32) -> Result<Self, SimdError> {
        if !matches!(width, 128 | 256 | 512)
            || !matches!(lane_width, 8 | 16 | 32 | 64 | 128)
            || width % lane_width != 0
        {
            return Err(SimdError::InvalidShape);
        }
        Ok(Self { width, lane_width })
    }
    pub const fn width(self) -> u32 {
        self.width
    }
    pub const fn lane_width(self) -> u32 {
        self.lane_width
    }
    pub const fn lanes(self) -> u32 {
        self.width / self.lane_width
    }
}

#[derive(Debug, Clone)]
pub struct PackedVector {
    shape: PackedShape,
    bits: SymExpr,
    lanes: Vec<SymExpr>,
}

/// A physical 64-bit AVX-512 mask payload. A result with fewer than 64
/// predicates has zero in every unused high bit. The caller distinguishes
/// an unmasked instruction from reading k0 as a regular mask operand.
#[derive(Debug, Clone)]
pub struct Opmask {
    bits: SymExpr,
    predicates: Vec<SymExpr>,
}

#[derive(Debug, Clone, Copy)]
pub enum IntOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    Lshr,
    Ashr,
    UnsignedSatAdd,
    UnsignedSatSub,
    SignedSatAdd,
    SignedSatSub,
}
#[derive(Debug, Clone, Copy)]
pub enum MaskOp {
    And,
    Or,
    Xor,
    AndNot,
    Xnor,
}
#[derive(Debug, Clone, Copy)]
pub enum IntPredicate {
    Eq,
    Ne,
    Ult,
    Ule,
    Slt,
    Sle,
}
#[derive(Debug, Clone, Copy)]
pub enum FpPredicate {
    Eq,
    Ne,
    OrderedNe,
    Lt,
    Le,
    Ordered,
    Unordered,
}

/// Unmasked is an explicit policy, not the contents of k0.
#[derive(Debug, Clone, Copy)]
pub enum WriteMask<'a> {
    Unmasked,
    Zero(&'a Opmask),
    Merge {
        mask: &'a Opmask,
        old: &'a PackedVector,
    },
}

#[derive(Debug, Clone)]
pub struct PackedFpResult {
    pub value: PackedVector,
    /// OR of the five FP exception bits from active lanes only.
    /// This reports raised flags, not architectural sticky state or traps.
    pub raised: SymExpr,
}

fn bx(e: SymExpr) -> Box<SymExpr> {
    Box::new(e)
}
fn c(v: u64, w: u32) -> SymExpr {
    SymExpr::new_const(v, w)
}
fn extract(e: SymExpr, lsb: u32, size: u32) -> SymExpr {
    SymExpr::Extract {
        expr: bx(e),
        lsb,
        size,
    }
}
fn ite(cond: SymExpr, t: SymExpr, f: SymExpr) -> SymExpr {
    SymExpr::Ite {
        cond: bx(cond),
        t: bx(t),
        f: bx(f),
    }
}
fn pack(lanes: impl IntoIterator<Item = SymExpr>) -> SymExpr {
    lanes
        .into_iter()
        .reduce(|lo, hi| SymExpr::Concat(bx(hi), bx(lo)))
        .expect("nonempty lanes")
}
fn or(a: SymExpr, b: SymExpr) -> SymExpr {
    SymExpr::Or(bx(a), bx(b))
}
fn and(a: SymExpr, b: SymExpr) -> SymExpr {
    SymExpr::And(bx(a), bx(b))
}
fn not1(a: SymExpr) -> SymExpr {
    SymExpr::Xor(bx(a), bx(c(1, 1)))
}
fn fp_cast(expr: SymExpr, to_float: bool) -> SymExpr {
    SymExpr::FpBitcast {
        expr: bx(expr),
        to_float,
    }
}
fn check_sort(e: &SymExpr, sort: Sort) -> Result<(), SimdError> {
    if e.checked_sort().ok() == Some(sort) {
        Ok(())
    } else {
        Err(SimdError::InvalidSort)
    }
}
fn raw(v: u128, w: u32) -> SymExpr {
    SymExpr::new_bv_from_le_bytes(&v.to_le_bytes()[..w.div_ceil(8) as usize], w)
        .expect("validated lane width")
}

impl Opmask {
    pub fn new(bits: SymExpr) -> Result<Self, SimdError> {
        check_sort(&bits, Sort::BitVector(64))?;
        let predicates = (0..64).map(|i| extract(bits.clone(), i, 1)).collect();
        Ok(Self { bits, predicates })
    }
    /// Predicates are ordered from low lane to high lane.
    pub fn from_predicates(preds: Vec<SymExpr>) -> Result<Self, SimdError> {
        let count = preds.len() as u32;
        if count == 0 || count > 64 {
            return Err(SimdError::InvalidShape);
        }
        for p in &preds {
            check_sort(p, Sort::BitVector(1))?;
        }
        Ok(Self::pack_predicates(preds))
    }
    fn pack_predicates(preds: Vec<SymExpr>) -> Self {
        let n = preds.len() as u32;
        let bits = pack(preds.iter().cloned());
        let mut predicates = preds;
        predicates.resize_with(64, || c(0, 1));
        let bits = if n == 64 {
            bits
        } else {
            SymExpr::Concat(bx(c(0, 64 - n)), bx(bits))
        };
        Self { bits, predicates }
    }
    pub fn expr(&self) -> &SymExpr {
        &self.bits
    }
    pub fn into_expr(self) -> SymExpr {
        self.bits
    }
    pub fn lane(&self, i: u32) -> Result<SymExpr, SimdError> {
        if i >= 64 {
            return Err(SimdError::InvalidIndex);
        }
        Ok(self.predicates[i as usize].clone())
    }
    /// Width-specific k-register logic; every unused high register bit is zero.
    pub fn logical(&self, rhs: &Self, op: MaskOp, width: u32) -> Result<Self, SimdError> {
        if !matches!(width, 8 | 16 | 32 | 64) {
            return Err(SimdError::InvalidShape);
        }
        Ok(Self::pack_predicates(
            (0..width)
                .map(|i| {
                    let a = self.predicates[i as usize].clone();
                    let b = rhs.predicates[i as usize].clone();
                    match op {
                        MaskOp::And => and(a, b),
                        MaskOp::Or => or(a, b),
                        MaskOp::Xor => SymExpr::Xor(bx(a), bx(b)),
                        MaskOp::AndNot => and(not1(a), b),
                        MaskOp::Xnor => not1(SymExpr::Xor(bx(a), bx(b))),
                    }
                })
                .collect(),
        ))
    }
    pub fn inverted(&self, width: u32) -> Result<Self, SimdError> {
        if !matches!(width, 8 | 16 | 32 | 64) {
            return Err(SimdError::InvalidShape);
        }
        Ok(Self::pack_predicates(
            (0..width)
                .map(|i| not1(self.predicates[i as usize].clone()))
                .collect(),
        ))
    }
}

impl PackedVector {
    pub fn new(shape: PackedShape, bits: SymExpr) -> Result<Self, SimdError> {
        check_sort(&bits, Sort::BitVector(shape.width))?;
        let lanes = (0..shape.lanes())
            .map(|i| extract(bits.clone(), i * shape.lane_width, shape.lane_width))
            .collect();
        Ok(Self { shape, bits, lanes })
    }
    pub fn from_lanes(shape: PackedShape, lanes: Vec<SymExpr>) -> Result<Self, SimdError> {
        if lanes.len() != shape.lanes() as usize {
            return Err(SimdError::InvalidShape);
        }
        for lane in &lanes {
            check_sort(lane, Sort::BitVector(shape.lane_width))?;
        }
        Ok(Self {
            shape,
            bits: pack(lanes.iter().cloned()),
            lanes,
        })
    }
    pub const fn shape(&self) -> PackedShape {
        self.shape
    }
    pub fn expr(&self) -> &SymExpr {
        &self.bits
    }
    pub fn into_expr(self) -> SymExpr {
        self.bits
    }
    pub fn lane(&self, i: u32) -> Result<SymExpr, SimdError> {
        if i >= self.shape.lanes() {
            return Err(SimdError::InvalidIndex);
        }
        Ok(self.lane_unchecked(i))
    }
    fn lane_unchecked(&self, i: u32) -> SymExpr {
        self.lanes[i as usize].clone()
    }
    fn same(&self, rhs: &Self) -> Result<(), SimdError> {
        if self.shape == rhs.shape {
            Ok(())
        } else {
            Err(SimdError::ShapeMismatch)
        }
    }
    fn make(&self, lanes: impl IntoIterator<Item = SymExpr>) -> Self {
        let lanes: Vec<_> = lanes.into_iter().collect();
        Self {
            shape: self.shape,
            bits: pack(lanes.iter().cloned()),
            lanes,
        }
    }
    pub fn int_binary(&self, rhs: &Self, op: IntOp) -> Result<Self, SimdError> {
        self.same(rhs)?;
        Ok(self.make((0..self.shape.lanes()).map(|i| {
            integer(
                op,
                self.lane_unchecked(i),
                rhs.lane_unchecked(i),
                self.shape.lane_width,
            )
        })))
    }
    pub fn int_compare(&self, rhs: &Self, pred: IntPredicate) -> Result<Opmask, SimdError> {
        self.same(rhs)?;
        Ok(Opmask::pack_predicates(
            (0..self.shape.lanes())
                .map(|i| {
                    let a = bx(self.lane_unchecked(i));
                    let b = bx(rhs.lane_unchecked(i));
                    match pred {
                        IntPredicate::Eq => SymExpr::Eq(a, b),
                        IntPredicate::Ne => SymExpr::Neq(a, b),
                        IntPredicate::Ult => SymExpr::Ult(a, b),
                        IntPredicate::Ule => SymExpr::Ule(a, b),
                        IntPredicate::Slt => SymExpr::Slt(a, b),
                        IntPredicate::Sle => SymExpr::Sle(a, b),
                    }
                })
                .collect(),
        ))
    }

    /// A compare's one-bit predicates become all-zero/all-one vector lanes.
    pub fn expand_mask(shape: PackedShape, mask: &Opmask) -> Self {
        let w = shape.lane_width;
        let lanes: Vec<_> = (0..shape.lanes())
            .map(|i| {
                ite(
                    mask.predicates[i as usize].clone(),
                    raw(u128::MAX >> (128 - w), w),
                    c(0, w),
                )
            })
            .collect();
        Self {
            shape,
            bits: pack(lanes.iter().cloned()),
            lanes,
        }
    }

    fn check_mask(&self, policy: WriteMask<'_>) -> Result<(), SimdError> {
        if let WriteMask::Merge { old, .. } = policy {
            self.same(old)?;
        }
        Ok(())
    }
    fn lane_mask(&self, policy: WriteMask<'_>, i: u32, value: SymExpr) -> SymExpr {
        match policy {
            WriteMask::Unmasked => value,
            WriteMask::Zero(mask) => ite(
                mask.predicates[i as usize].clone(),
                value,
                c(0, self.shape.lane_width),
            ),
            WriteMask::Merge { mask, old } => ite(
                mask.predicates[i as usize].clone(),
                value,
                old.lane_unchecked(i),
            ),
        }
    }
    pub fn masked(&self, policy: WriteMask<'_>) -> Result<Self, SimdError> {
        self.check_mask(policy)?;
        Ok(self.make(
            (0..self.shape.lanes()).map(|i| self.lane_mask(policy, i, self.lane_unchecked(i))),
        ))
    }

    /// Static two-source lane selection: indices 0..N read self, N..2N rhs.
    /// A single-source shuffle passes self as rhs. Invalid selectors refuse.
    pub fn shuffle(&self, rhs: &Self, indices: &[u32]) -> Result<Self, SimdError> {
        self.same(rhs)?;
        let n = self.shape.lanes();
        if indices.len() != n as usize || indices.iter().any(|&i| i >= 2 * n) {
            return Err(SimdError::InvalidIndex);
        }
        Ok(self.make(indices.iter().map(|&i| {
            if i < n {
                self.lane_unchecked(i)
            } else {
                rhs.lane_unchecked(i - n)
            }
        })))
    }

    /// Per-lane symbolic permutation within power-of-two groups. Selection
    /// uses only the low log2(group_lanes) control bits. Groups never cross.
    /// Use group_lanes=N for a full-width permutation, or 128/lane_width
    /// for 128-bit sublane confinement.
    pub fn permute(&self, control: &Self, group_lanes: u32) -> Result<Self, SimdError> {
        self.same(control)?;
        let n = self.shape.lanes();
        if !group_lanes.is_power_of_two() || group_lanes > n {
            return Err(SimdError::InvalidShape);
        }
        Ok(self.make((0..n).map(|i| {
            let start = i / group_lanes * group_lanes;
            let sel = control.lane_unchecked(i);
            let mut candidates: Vec<_> = (start..start + group_lanes)
                .map(|j| self.lane_unchecked(j))
                .collect();
            for bit in 0..group_lanes.trailing_zeros() {
                let cond = extract(sel.clone(), bit, 1);
                candidates = candidates
                    .chunks_exact(2)
                    .map(|p| ite(cond.clone(), p[1].clone(), p[0].clone()))
                    .collect();
            }
            candidates.pop().expect("nonempty permutation")
        })))
    }

    fn float_layout(&self) -> Result<(), SimdError> {
        if FloatLayout::from_width(self.shape.lane_width).is_none() {
            Err(SimdError::InvalidShape)
        } else {
            Ok(())
        }
    }
    /// Numeric FP compare. NaNs are unordered; Ne includes unordered while
    /// OrderedNe excludes it. No ISA-specific signaling predicate is implied.
    pub fn fp_compare(&self, rhs: &Self, pred: FpPredicate) -> Result<Opmask, SimdError> {
        self.same(rhs)?;
        self.float_layout()?;
        Ok(Opmask::pack_predicates(
            (0..self.shape.lanes())
                .map(|i| {
                    let a = fp_cast(self.lane_unchecked(i), true);
                    let b = fp_cast(rhs.lane_unchecked(i), true);
                    let unordered = || {
                        or(
                            SymExpr::FIsNan(bx(a.clone())),
                            SymExpr::FIsNan(bx(b.clone())),
                        )
                    };
                    match pred {
                        FpPredicate::Eq => SymExpr::FEq(bx(a), bx(b)),
                        FpPredicate::Ne => SymExpr::FNeq(bx(a), bx(b)),
                        FpPredicate::OrderedNe => {
                            and(not1(unordered()), SymExpr::FNeq(bx(a), bx(b)))
                        }
                        FpPredicate::Lt => SymExpr::FLt(bx(a), bx(b)),
                        FpPredicate::Le => SymExpr::FLe(bx(a), bx(b)),
                        FpPredicate::Ordered => not1(unordered()),
                        FpPredicate::Unordered => unordered(),
                    }
                })
                .collect(),
        ))
    }

    /// Lane-wise FP arithmetic, with explicitly typed rounding and inactive
    /// lane exception suppression. Conversion with a different lane shape
    /// is not this operation and is rejected.
    pub fn fp_arithmetic(
        &self,
        rhs: Option<&Self>,
        op: FpOperation,
        mode: SymExpr,
        policy: WriteMask<'_>,
    ) -> Result<PackedFpResult, SimdError> {
        self.float_layout()?;
        if matches!(op, FpOperation::Convert(_)) || op.operands() != 1 + usize::from(rhs.is_some())
        {
            return Err(SimdError::InvalidOperation);
        }
        if let Some(rhs) = rhs {
            self.same(rhs)?;
        }
        check_sort(&mode, Sort::BitVector(3))?;
        self.check_mask(policy)?;
        let mut flags = c(0, 5);
        let mut lanes = Vec::new();
        for i in 0..self.shape.lanes() {
            let a = fp_cast(self.lane_unchecked(i), true);
            let b = rhs.map(|r| fp_cast(r.lane_unchecked(i), true));
            let val = fp_cast(
                SymExpr::new_fp_eval(op, mode.clone(), a.clone(), b.clone(), false),
                false,
            );
            let raised = SymExpr::new_fp_eval(op, mode.clone(), a, b, true);
            let active = match policy {
                WriteMask::Unmasked => raised,
                WriteMask::Zero(mask) | WriteMask::Merge { mask, .. } => {
                    ite(mask.predicates[i as usize].clone(), raised, c(0, 5))
                }
            };
            flags = or(flags, active);
            lanes.push(self.lane_mask(policy, i, val));
        }
        Ok(PackedFpResult {
            value: self.make(lanes),
            raised: flags,
        })
    }

    /// Apply a writemask to a mask-register destination, always clearing
    /// inactive and unused bits (k-register destinations have no merge form).
    pub fn masked_compare(&self, result: &Opmask, write: &Opmask) -> Opmask {
        Opmask::pack_predicates(
            (0..self.shape.lanes())
                .map(|i| {
                    and(
                        result.predicates[i as usize].clone(),
                        write.predicates[i as usize].clone(),
                    )
                })
                .collect(),
        )
    }
}

fn integer(op: IntOp, a: SymExpr, b: SymExpr, w: u32) -> SymExpr {
    use IntOp::*;
    match op {
        Add => SymExpr::Add(bx(a), bx(b)),
        Sub => SymExpr::Sub(bx(a), bx(b)),
        Mul => SymExpr::Mul(bx(a), bx(b)),
        And => SymExpr::And(bx(a), bx(b)),
        Or => SymExpr::Or(bx(a), bx(b)),
        Xor => SymExpr::Xor(bx(a), bx(b)),
        Shl => SymExpr::Shl(bx(a), bx(b)),
        Lshr => SymExpr::Lshr(bx(a), bx(b)),
        Ashr => SymExpr::Ashr(bx(a), bx(b)),
        UnsignedSatAdd => {
            let sum = SymExpr::Add(bx(a.clone()), bx(b));
            ite(
                SymExpr::Ult(bx(sum.clone()), bx(a)),
                raw(u128::MAX >> (128 - w), w),
                sum,
            )
        }
        UnsignedSatSub => {
            let under = SymExpr::Ult(bx(a.clone()), bx(b.clone()));
            ite(under, c(0, w), SymExpr::Sub(bx(a), bx(b)))
        }
        SignedSatAdd | SignedSatSub => {
            let sub = matches!(op, SignedSatSub);
            let result = if sub {
                SymExpr::Sub(bx(a.clone()), bx(b.clone()))
            } else {
                SymExpr::Add(bx(a.clone()), bx(b.clone()))
            };
            let sa = extract(a, w - 1, 1);
            let sb = extract(b, w - 1, 1);
            let sr = extract(result.clone(), w - 1, 1);
            let sides = SymExpr::Xor(bx(sa.clone()), bx(sb));
            let different = SymExpr::Xor(bx(sa.clone()), bx(sr));
            let overflow = and(if sub { sides } else { not1(sides) }, different);
            let min = raw(1u128 << (w - 1), w);
            let max = raw((1u128 << (w - 1)) - 1, w);
            ite(overflow, ite(sa, min, max), result)
        }
    }
}
