//! Fission's own p-code operations: lane arithmetic and the bit operations
//! p-code has no operator for ([ADR 0036]).
//!
//! A SLEIGH specification declares one with `define pcodeop <name>;` and uses
//! it like any user operation, so the lifted op is an ordinary `CALLOTHER`.
//! What makes it part of the IR is that its name means the same on every
//! processor and its result is defined here, once, for every consumer. They
//! are few and small on purpose: an instruction is a composition of them, not
//! an operation of its own.
//!
//! A *lane* is a run of `lane` bytes of a value; lane 0 is the least
//! significant, whatever the guest's byte order. `lane` is always the last
//! operand, a constant. Every operation is pure and total: it reads its
//! operands, writes its result, and cannot trap.
//!
//! [ADR 0036]: https://github.com/fission-systems/Fission/blob/main/docs/adr/0036-extended-pcode-operations.md

use serde::{Deserialize, Serialize};

/// The widest lane, in bytes.
const MAX_LANE: usize = 16;

macro_rules! extended_ops {
    ($($(#[$doc:meta])* $variant:ident = $name:literal,)*) => {
        /// An operation of the extended p-code set.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum ExtendedOp {
            $($(#[$doc])* $variant,)*
        }

        impl ExtendedOp {
            /// Every operation.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// The name a specification declares it by.
            #[must_use]
            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }

            /// The operation a user operation's name stands for.
            #[must_use]
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $($name => Some(Self::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

extended_ops! {
    /// `(x, lane)`: each lane sign-extended to `lane * size(out) / size(x)` bytes.
    SignExtend = "lane_sext",
    /// `(x, lane)`: each lane zero-extended likewise.
    ZeroExtend = "lane_zext",
    /// `(x, lane)`: the low `lane * size(out) / size(x)` bytes of each lane.
    Truncate = "lane_trunc",
    /// `(x, lane)`: as `lane_trunc`, but a signed lane out of the signed range
    /// of the narrow lane gives its nearest value.
    SaturateSigned = "lane_sat_s",
    /// `(x, lane)`: a signed lane saturated to the unsigned range.
    SaturateSignedToUnsigned = "lane_sat_su",
    /// `(x, lane)`: an unsigned lane saturated to the unsigned range.
    SaturateUnsigned = "lane_sat_u",
    /// `(a, b, lane)`: sums, modulo the lane.
    Add = "lane_add",
    /// `(a, b, lane)`: differences, modulo the lane.
    Sub = "lane_sub",
    /// `(a, b, lane)`: products, modulo the lane.
    Mul = "lane_mul",
    /// `(a, b, lane)`: signed quotients, toward zero; the lowest value over -1
    /// wraps to itself, and a zero divisor gives 0.
    DivSigned = "lane_div_s",
    /// `(a, b, lane)`: unsigned quotients; a zero divisor gives 0.
    DivUnsigned = "lane_div_u",
    /// `(a, b, lane)`: signed minima.
    MinSigned = "lane_min_s",
    /// `(a, b, lane)`: unsigned minima.
    MinUnsigned = "lane_min_u",
    /// `(a, b, lane)`: signed maxima.
    MaxSigned = "lane_max_s",
    /// `(a, b, lane)`: unsigned maxima.
    MaxUnsigned = "lane_max_u",
    /// `(a, b, lane)`: all ones where equal, else zero.
    Equal = "lane_eq",
    /// `(a, b, lane)`: all ones where `a < b`, signed.
    LessSigned = "lane_lt_s",
    /// `(a, b, lane)`: all ones where `a < b`, unsigned.
    LessUnsigned = "lane_lt_u",
    /// `(a, count, lane)`: every lane shifted left by the one unsigned
    /// `count`; a count of the lane's width or more shifts everything out.
    ShiftLeft = "lane_shl",
    /// `(a, count, lane)`: every lane shifted right, zeros in.
    ShiftRightLogical = "lane_shr_u",
    /// `(a, count, lane)`: every lane shifted right, copies of its sign in.
    ShiftRightArithmetic = "lane_shr_s",
    /// `(a, counts, lane)`: as `lane_shl`, each lane by its own unsigned count.
    ShiftLeftEach = "lane_shlv",
    /// `(a, counts, lane)`: as `lane_shr_u`, each lane by its own count.
    ShiftRightLogicalEach = "lane_shrv_u",
    /// `(a, counts, lane)`: as `lane_shr_s`, each lane by its own count.
    ShiftRightArithmeticEach = "lane_shrv_s",
    /// `(x, lane)`: `x[0] + x[1], x[2] + x[3], ...`, modulo the lane.
    AddPairs = "lane_add_pairs",
    /// `(x, lane)`: lanes 0, 2, 4, ... of `x`, packed.
    Even = "lane_even",
    /// `(x, lane)`: lanes 1, 3, 5, ... of `x`, packed.
    Odd = "lane_odd",
    /// `(a, b, lane)`: `a[0], b[0], a[1], b[1], ...`.
    Interleave = "lane_interleave",
    /// `(x, lane)`: `x`, one lane, in every lane of the result.
    Splat = "lane_splat",
    /// `(x, lane)`: bit `i` of the result is the top bit of lane `i`.
    SignMask = "lane_sign_mask",
    /// `(bits, lane)`: lane `i` of the result is all ones where bit `i` is set.
    ExpandMask = "lane_expand_mask",
    /// `(x, lane)`: the bits of each lane in the opposite order.
    BitReverse = "lane_bit_reverse",
    /// `(x, lane)`: the number of ones in each lane.
    PopulationCount = "lane_popcount",
    /// `(x, lane)`: the number of zeros above each lane's highest one; a zero
    /// lane gives its width.
    LeadingZeros = "lane_clz",
    /// `(table, indices, lane)`: lane `i` of the result is the lane of `table`
    /// whose number is lane `i` of `indices`, zero past the table's end.
    Lookup = "lane_lookup",
    /// `(a, b)`: the carry-less (GF(2) polynomial) product.
    CarrylessMultiply = "carryless_multiply",
}

/// Why operands do not form an operation of the set. The specification that
/// wrote them is wrong; there is no value to give.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedOpError {
    /// The operation.
    pub op: ExtendedOp,
    /// What does not fit.
    pub reason: String,
}

impl std::fmt::Display for ExtendedOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.op.name(), self.reason)
    }
}

impl std::error::Error for ExtendedOpError {}

/// A value, or a lane of one, least significant byte first.
#[derive(Clone, Copy)]
struct Bytes<'a>(&'a [u8]);

impl std::ops::Deref for Bytes<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.0
    }
}

impl<'a> Bytes<'a> {
    fn unsigned(self) -> u128 {
        let bytes = self.iter().rev();
        bytes.fold(0, |acc, b| acc << 8 | u128::from(*b))
    }

    fn signed(self) -> i128 {
        let unused = 128 - self.len() as u32 * 8;
        (self.unsigned() << unused) as i128 >> unused
    }

    /// As a shift of at most 128, which shifts everything out.
    fn shift_count(self) -> u32 {
        let (low, high) = self.split_at(self.len().min(MAX_LANE));
        match high.iter().all(|b| *b == 0) {
            true => Bytes(low).unsigned().min(128) as u32,
            false => 128,
        }
    }

    fn shifted_left(self, count: u32) -> u128 {
        self.unsigned().checked_shl(count).unwrap_or(0)
    }

    fn shifted_right(self, count: u32) -> u128 {
        self.unsigned().checked_shr(count).unwrap_or(0)
    }

    fn shifted_right_signed(self, count: u32) -> u128 {
        (self.signed() >> count.min(127)) as u128
    }

    /// Whether bit `i` is set; those past the end are not.
    fn bit(self, i: usize) -> bool {
        self.get(i / 8).is_some_and(|b| b >> (i % 8) & 1 == 1)
    }

    fn lanes(self, size: usize) -> impl Iterator<Item = Bytes<'a>> {
        self.0.chunks(size).map(Bytes)
    }
}

/// The largest signed value of `bytes` bytes.
fn signed_max(bytes: usize) -> i128 {
    i128::MAX >> (128 - bytes * 8)
}

fn unsigned_max(bytes: usize) -> u128 {
    u128::MAX >> (128 - bytes * 8)
}

fn all_ones(condition: bool) -> u128 {
    if condition { u128::MAX } else { 0 }
}

impl ExtendedOp {
    /// Operands before the lane size.
    #[must_use]
    pub fn value_operands(self) -> usize {
        use ExtendedOp as Op;
        match self {
            Op::Add
            | Op::Sub
            | Op::Mul
            | Op::DivSigned
            | Op::DivUnsigned
            | Op::MinSigned
            | Op::MinUnsigned
            | Op::MaxSigned
            | Op::MaxUnsigned
            | Op::Equal
            | Op::LessSigned
            | Op::LessUnsigned
            | Op::ShiftLeft
            | Op::ShiftRightLogical
            | Op::ShiftRightArithmetic
            | Op::ShiftLeftEach
            | Op::ShiftRightLogicalEach
            | Op::ShiftRightArithmeticEach
            | Op::Interleave
            | Op::Lookup
            | Op::CarrylessMultiply => 2,
            _ => 1,
        }
    }

    /// Whether the last operand is a lane size.
    #[must_use]
    pub fn takes_lane(self) -> bool {
        self != Self::CarrylessMultiply
    }

    /// The operation's value: `operands` and the result are bytes, least
    /// significant first, the lane size included as the last operand.
    ///
    /// # Errors
    ///
    /// When the number of operands, their sizes and the lane do not fit each
    /// other.
    pub fn evaluate(self, operands: &[&[u8]], out: usize) -> Result<Vec<u8>, ExtendedOpError> {
        let error = |reason: String| ExtendedOpError { op: self, reason };
        let expected = self.value_operands() + usize::from(self.takes_lane());
        if operands.len() != expected {
            let reason = format!("{} operands, not {expected}", operands.len());
            return Err(error(reason));
        }
        let operands: Vec<Bytes> = operands.iter().map(|v| Bytes(v)).collect();
        let (values, lane) = operands.split_at(self.value_operands());
        if out == 0 || values.iter().any(|v| v.is_empty()) {
            return Err(error("an empty operand or result".into()));
        }
        let Some(lane) = lane.first() else {
            return Ok(carryless_multiply(values[0], values[1], out));
        };
        let lane = match lane.shift_count() as usize {
            lane if lane.is_power_of_two() && lane <= MAX_LANE => lane,
            lane => return Err(error(format!("a lane of {lane} bytes"))),
        };
        self.on_lanes(values, Shape { lane, out }).ok_or_else(|| {
            let sizes: Vec<usize> = values.iter().map(|v| v.len()).collect();
            error(format!(
                "operands of {sizes:?} bytes and a result of {out} do not fit lanes of {lane}"
            ))
        })
    }

    /// `None` when the sizes do not fit.
    fn on_lanes(self, values: &[Bytes], shape: Shape) -> Option<Vec<u8>> {
        match values {
            [x, y] => self.on_two(*x, *y, shape),
            _ => self.on_one(values[0], shape),
        }
    }

    fn on_one(self, x: Bytes, shape: Shape) -> Option<Vec<u8>> {
        use ExtendedOp as Op;
        let Shape { lane, out } = shape;
        match self {
            Op::BitReverse | Op::PopulationCount | Op::LeadingZeros => shape
                .keeps(x)
                .then(|| map(x, lane, lane, |l| self.count_or_reverse(l))),
            Op::AddPairs | Op::Even | Op::Odd => self.on_pairs(x, shape),
            Op::Splat => (x.len() == lane && out % lane == 0).then(|| x.repeat(out / lane)),
            Op::SignMask => sign_mask(x, shape),
            Op::ExpandMask => expand_mask(x, shape),
            _ => self.resize(x, shape),
        }
    }

    fn on_two(self, x: Bytes, y: Bytes, shape: Shape) -> Option<Vec<u8>> {
        use ExtendedOp as Op;
        match self {
            Op::ShiftLeft | Op::ShiftRightLogical | Op::ShiftRightArithmetic => {
                self.shift(x, y, shape)
            }
            Op::Interleave => interleave(x, y, shape),
            Op::Lookup => lookup(x, y, shape),
            _ => (shape.keeps(x) && shape.keeps(y)).then(|| {
                let lane = shape.lane;
                let pairs = x.lanes(lane).zip(y.lanes(lane));
                pairs
                    .flat_map(|(a, b)| self.combine(a, b).to_le_bytes().into_iter().take(lane))
                    .collect()
            }),
        }
    }

    /// Every lane made wider or narrower.
    fn resize(self, x: Bytes, shape: Shape) -> Option<Vec<u8>> {
        use ExtendedOp as Op;
        let size = shape.resized(x)?;
        let fits = match self {
            Op::SignExtend | Op::ZeroExtend => size >= shape.lane,
            _ => size <= shape.lane,
        };
        let top = signed_max(size);
        fits.then(|| {
            map(x, shape.lane, size, |l| match self {
                Op::SignExtend => l.signed() as u128,
                Op::SaturateSigned => l.signed().clamp(-top - 1, top) as u128,
                Op::SaturateSignedToUnsigned => (l.signed().max(0) as u128).min(unsigned_max(size)),
                Op::SaturateUnsigned => l.unsigned().min(unsigned_max(size)),
                _ => l.unsigned(),
            })
        })
    }

    /// Every lane by the same count.
    fn shift(self, x: Bytes, count: Bytes, shape: Shape) -> Option<Vec<u8>> {
        use ExtendedOp as Op;
        let count = count.shift_count();
        shape.keeps(x).then(|| {
            map(x, shape.lane, shape.lane, |l| match self {
                Op::ShiftLeft => l.shifted_left(count),
                Op::ShiftRightLogical => l.shifted_right(count),
                _ => l.shifted_right_signed(count),
            })
        })
    }

    /// The bits of one lane, counted or reversed.
    fn count_or_reverse(self, lane: Bytes) -> u128 {
        let bits = lane.unsigned();
        let unused = 128 - lane.len() as u32 * 8;
        match self {
            Self::PopulationCount => bits.count_ones().into(),
            Self::LeadingZeros => (bits.leading_zeros() - unused).into(),
            _ => bits.reverse_bits() >> unused,
        }
    }

    /// One lane out of every two.
    fn on_pairs(self, x: Bytes, shape: Shape) -> Option<Vec<u8>> {
        let Shape { lane, out } = shape;
        (x.len() % (2 * lane) == 0 && out * 2 == x.len()).then(|| {
            map(x, 2 * lane, lane, |pair| {
                let (low, high) = pair.split_at(lane);
                let (low, high) = (Bytes(low), Bytes(high));
                match self {
                    Self::Even => low.unsigned(),
                    Self::Odd => high.unsigned(),
                    _ => low.unsigned().wrapping_add(high.unsigned()),
                }
            })
        })
    }

    /// One lane of an operation on two values of the same shape.
    fn combine(self, a: Bytes, b: Bytes) -> u128 {
        use ExtendedOp as Op;
        match self {
            Op::Sub => a.unsigned().wrapping_sub(b.unsigned()),
            Op::Mul => a.unsigned().wrapping_mul(b.unsigned()),
            Op::DivSigned => match b.signed() {
                0 => 0,
                divisor => a.signed().wrapping_div(divisor) as u128,
            },
            Op::DivUnsigned => a.unsigned().checked_div(b.unsigned()).unwrap_or(0),
            Op::MinSigned => a.signed().min(b.signed()) as u128,
            Op::MinUnsigned => a.unsigned().min(b.unsigned()),
            Op::MaxSigned => a.signed().max(b.signed()) as u128,
            Op::MaxUnsigned => a.unsigned().max(b.unsigned()),
            Op::Equal => all_ones(a.0 == b.0),
            Op::LessSigned => all_ones(a.signed() < b.signed()),
            Op::LessUnsigned => all_ones(a.unsigned() < b.unsigned()),
            Op::ShiftLeftEach => a.shifted_left(b.shift_count()),
            Op::ShiftRightLogicalEach => a.shifted_right(b.shift_count()),
            Op::ShiftRightArithmeticEach => a.shifted_right_signed(b.shift_count()),
            _ => a.unsigned().wrapping_add(b.unsigned()),
        }
    }
}

/// The lane size of an operation and the size of its result, in bytes.
#[derive(Clone, Copy)]
struct Shape {
    lane: usize,
    out: usize,
}

impl Shape {
    /// Whether `x` is made of whole lanes and the result is as large.
    fn keeps(self, x: Bytes) -> bool {
        x.len() % self.lane == 0 && self.out == x.len()
    }

    /// The lane size of a result with as many lanes as `x` has.
    fn resized(self, x: Bytes) -> Option<usize> {
        let lanes = x.len() / self.lane;
        let resized = self.out.checked_div(lanes)?;
        let fits = lanes * self.lane == x.len() && lanes * resized == self.out;
        (fits && (1..=MAX_LANE).contains(&resized)).then_some(resized)
    }
}

fn interleave(x: Bytes, y: Bytes, Shape { lane, out }: Shape) -> Option<Vec<u8>> {
    (x.len() % lane == 0 && y.len() == x.len() && out == 2 * x.len()).then(|| {
        let pairs = x.lanes(lane).zip(y.lanes(lane));
        pairs.flat_map(|(a, b)| [a.0, b.0].concat()).collect()
    })
}

/// The lanes of `table` that the lanes of `indices` number.
fn lookup(table: Bytes, indices: Bytes, shape: Shape) -> Option<Vec<u8>> {
    let lane = shape.lane;
    (table.len() % lane == 0 && shape.keeps(indices)).then(|| {
        map(indices, lane, lane, |index| {
            let index = usize::try_from(index.unsigned()).ok();
            index
                .and_then(|i| table.lanes(lane).nth(i))
                .map_or(0, Bytes::unsigned)
        })
    })
}

fn sign_mask(x: Bytes, Shape { lane, out }: Shape) -> Option<Vec<u8>> {
    (x.len() % lane == 0 && x.len() / lane <= out * 8).then(|| {
        let mut mask = vec![0; out];
        for (i, l) in x.lanes(lane).enumerate() {
            mask[i / 8] |= u8::from(l.signed() < 0) << (i % 8);
        }
        mask
    })
}

fn expand_mask(x: Bytes, Shape { lane, out }: Shape) -> Option<Vec<u8>> {
    (out % lane == 0 && out / lane <= x.len() * 8).then(|| {
        (0..out)
            .map(|at| all_ones(x.bit(at / lane)) as u8)
            .collect()
    })
}

/// `f` of every `from` bytes of `x`, `to` bytes of each kept.
fn map(x: Bytes, from: usize, to: usize, f: impl Fn(Bytes) -> u128) -> Vec<u8> {
    x.lanes(from)
        .flat_map(|l| f(l).to_le_bytes().into_iter().take(to))
        .collect()
}

fn carryless_multiply(a: Bytes, b: Bytes, out: usize) -> Vec<u8> {
    let mut product = vec![0; out];
    for i in (0..a.len() * 8).filter(|i| a.bit(*i)) {
        for j in (0..b.len() * 8).filter(|j| b.bit(*j) && i + j < out * 8) {
            product[(i + j) / 8] ^= 1 << ((i + j) % 8);
        }
    }
    product
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `op` over little-endian integers of the given sizes.
    fn run(op: ExtendedOp, operands: &[(u128, usize)], out: usize) -> Result<u128, String> {
        let bytes: Vec<Vec<u8>> = operands
            .iter()
            .map(|(v, size)| v.to_le_bytes()[..*size].to_vec())
            .collect();
        let slices: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
        op.evaluate(&slices, out)
            .map(|v| Bytes(&v).unsigned())
            .map_err(|e| e.to_string())
    }

    #[test]
    fn every_operation_has_one_name() {
        for op in ExtendedOp::ALL {
            assert_eq!(ExtendedOp::from_name(op.name()), Some(*op));
        }
        assert_eq!(ExtendedOp::from_name("lane_nothing"), None);
    }

    type Row = (ExtendedOp, Vec<(u128, usize)>, usize, u128);

    fn check(rows: Vec<Row>) {
        for (op, operands, out, expected) in rows {
            let got = run(op, &operands, out);
            assert_eq!(got, Ok(expected), "{} {operands:x?}", op.name());
        }
    }

    #[test]
    fn resized_lanes_are_as_documented() {
        use ExtendedOp as Op;
        let x = 0x8001_7fff_00ff_ff80;
        check(vec![
            (Op::SignExtend, vec![(0x80_7f, 2), (1, 1)], 4, 0xff80_007f),
            (Op::ZeroExtend, vec![(0x80_7f, 2), (1, 1)], 4, 0x0080_007f),
            (Op::Truncate, vec![(x, 8), (2, 1)], 4, 0x01ff_ff80),
            (Op::SaturateSigned, vec![(x, 8), (2, 1)], 4, 0x807f_7f80),
            (
                Op::SaturateSignedToUnsigned,
                vec![(x, 8), (2, 1)],
                4,
                0x00ff_ff00,
            ),
            (Op::SaturateUnsigned, vec![(x, 8), (2, 1)], 4, 0xffff_ffff),
        ]);
    }

    #[test]
    fn sums_and_extrema_are_as_documented() {
        use ExtendedOp as Op;
        let x = 0x8001_7fff_00ff_ff80;
        let y = 0x0001_0001_ff00_0080;
        check(vec![
            (
                Op::Add,
                vec![(x, 8), (y, 8), (2, 1)],
                8,
                0x8002_8000_ffff_0000,
            ),
            (
                Op::Sub,
                vec![(x, 8), (y, 8), (2, 1)],
                8,
                0x8000_7ffe_01ff_ff00,
            ),
            (
                Op::Mul,
                vec![(0x00ff_0003, 4), (0x0101_fffe, 4), (2, 1)],
                4,
                0xffff_fffa,
            ),
            (
                Op::MinSigned,
                vec![(x, 8), (y, 8), (2, 1)],
                8,
                0x8001_0001_ff00_ff80,
            ),
            (
                Op::MinUnsigned,
                vec![(x, 8), (y, 8), (2, 1)],
                8,
                0x0001_0001_00ff_0080,
            ),
            (
                Op::MaxSigned,
                vec![(x, 8), (y, 8), (2, 1)],
                8,
                0x0001_7fff_00ff_0080,
            ),
            (
                Op::MaxUnsigned,
                vec![(x, 8), (y, 8), (2, 1)],
                8,
                0x8001_7fff_ff00_ff80,
            ),
        ]);
    }

    #[test]
    fn quotients_are_as_documented() {
        use ExtendedOp as Op;
        // The lowest value over -1, a negative dividend, and a zero divisor.
        let (a, b) = (0x8000_fff9_8000_0007, 0xffff_0002_0000_0002);
        check(vec![
            (
                Op::DivSigned,
                vec![(a, 8), (b, 8), (2, 1)],
                8,
                0x8000_fffd_0000_0003,
            ),
            (
                Op::DivUnsigned,
                vec![(a, 8), (b, 8), (2, 1)],
                8,
                0x0000_7ffc_0000_0003,
            ),
        ]);
        let lowest = [(1 << 127, 16), (u128::MAX, 16), (16, 1)];
        assert_eq!(run(Op::DivSigned, &lowest, 16), Ok(1 << 127));
    }

    #[test]
    fn compares_are_as_documented() {
        use ExtendedOp as Op;
        let x = 0x8001_7fff_00ff_ff80;
        let y = 0x0001_0001_ff00_0080;
        check(vec![
            (Op::Equal, vec![(0x0102, 2), (0x0103, 2), (1, 1)], 2, 0xff00),
            (
                Op::LessSigned,
                vec![(x, 8), (y, 8), (2, 1)],
                8,
                0xffff_0000_0000_ffff,
            ),
            (
                Op::LessUnsigned,
                vec![(x, 8), (y, 8), (2, 1)],
                8,
                0x0000_0000_ffff_0000,
            ),
        ]);
    }

    #[test]
    fn shifts_are_as_documented() {
        use ExtendedOp as Op;
        check(vec![
            (
                Op::ShiftLeft,
                vec![(0x8001_7fff, 4), (1, 1), (2, 1)],
                4,
                0x0002_fffe,
            ),
            (
                Op::ShiftRightLogical,
                vec![(0x8001_7fff, 4), (1, 1), (2, 1)],
                4,
                0x4000_3fff,
            ),
            (
                Op::ShiftRightArithmetic,
                vec![(0x8001_7fff, 4), (1, 1), (2, 1)],
                4,
                0xc000_3fff,
            ),
            (
                Op::ShiftLeftEach,
                vec![(0x8001_7fff, 4), (0x0801_0700, 4), (1, 1)],
                4,
                0x0002_80ff,
            ),
            (
                Op::ShiftRightLogicalEach,
                vec![(0x8001_7fff, 4), (0x0900_0304, 4), (1, 1)],
                4,
                0x0001_0f0f,
            ),
            (
                Op::ShiftRightArithmeticEach,
                vec![(0x8001_7fff, 4), (0x0900_0304, 4), (1, 1)],
                4,
                0xff01_0fff,
            ),
        ]);
    }

    #[test]
    fn moves_are_as_documented() {
        use ExtendedOp as Op;
        let x = 0x8001_7fff_00ff_ff80;
        check(vec![
            (
                Op::PopulationCount,
                vec![(0x8001_7fff, 4), (2, 1)],
                4,
                0x0002_000f,
            ),
            (
                Op::LeadingZeros,
                vec![(0x00ff_0000, 4), (2, 1)],
                4,
                0x0008_0010,
            ),
            (
                Op::Lookup,
                vec![(0x4433_2211, 4), (0xff00_0403, 4), (1, 1)],
                4,
                0x0011_0044,
            ),
            // The table may be wider than the indices, or narrower.
            (Op::Lookup, vec![(0x4433_2211, 4), (2, 1), (1, 1)], 1, 0x33),
            (Op::AddPairs, vec![(x, 8), (2, 1)], 4, 0x0000_007f),
            (Op::Even, vec![(x, 8), (2, 1)], 4, 0x7fff_ff80),
            (Op::Odd, vec![(x, 8), (2, 1)], 4, 0x8001_00ff),
            (
                Op::Interleave,
                vec![(0x2211, 2), (0xbbaa, 2), (1, 1)],
                4,
                0xbb22_aa11,
            ),
            (Op::Splat, vec![(0xab, 1), (1, 1)], 4, 0xabab_abab),
            (Op::SignMask, vec![(x, 8), (2, 1)], 1, 0b1001),
            (
                Op::ExpandMask,
                vec![(0b1001, 1), (2, 1)],
                8,
                0xffff_0000_0000_ffff,
            ),
            (Op::BitReverse, vec![(0x01_10, 2), (1, 1)], 2, 0x80_08),
            (
                Op::CarrylessMultiply,
                vec![(0b111, 1), (0b11, 1)],
                2,
                0b1001,
            ),
        ]);
    }

    #[test]
    fn a_count_of_the_width_or_more_shifts_everything_out() {
        use ExtendedOp as Op;
        for count in [16, 17, 127, 128, 1 << 40] {
            let by = |op| run(op, &[(0x8001_7fff, 4), (count, 8), (2, 1)], 4);
            assert_eq!(by(Op::ShiftLeft), Ok(0), "{count}");
            assert_eq!(by(Op::ShiftRightLogical), Ok(0), "{count}");
            assert_eq!(by(Op::ShiftRightArithmetic), Ok(0xffff_0000), "{count}");
        }
        let whole = [(u128::MAX, 16), (1 << 100, 16), (16, 1)];
        assert_eq!(run(Op::ShiftRightLogical, &whole, 16), Ok(0));
    }

    /// The widest lane has no wider integer to compute in.
    #[test]
    fn a_lane_of_sixteen_bytes_saturates_and_wraps() {
        use ExtendedOp as Op;
        let min = 1_u128 << 127;
        let to = |op, v| run(op, &[(v, 16), (16, 1)], 8);
        assert_eq!(to(Op::SaturateSigned, min), Ok(1 << 63));
        assert_eq!(to(Op::SaturateSigned, min - 1), Ok((1 << 63) - 1));
        assert_eq!(to(Op::SaturateSignedToUnsigned, min), Ok(0));
        assert_eq!(to(Op::SaturateUnsigned, min), Ok(u128::from(u64::MAX)));
        assert_eq!(run(Op::Add, &[(min, 16), (min, 16), (16, 1)], 16), Ok(0));
    }

    #[test]
    fn operands_that_do_not_fit_are_refused() {
        use ExtendedOp as Op;
        for (op, operands, out) in [
            (Op::Add, vec![(0, 8), (0, 8)], 8),
            (Op::Add, vec![(0, 8), (0, 4), (2, 1)], 8),
            (Op::Add, vec![(0, 8), (0, 8), (3, 1)], 8),
            (Op::Add, vec![(0, 8), (0, 8), (0, 1)], 8),
            (Op::Add, vec![(0, 2), (0, 2), (4, 1)], 2),
            (Op::SignExtend, vec![(0, 8), (2, 1)], 4),
            (Op::Truncate, vec![(0, 8), (2, 1)], 16),
            (Op::ZeroExtend, vec![(0, 2), (4, 1)], 8),
            (Op::Even, vec![(0, 4), (4, 1)], 2),
            (Op::ShiftLeftEach, vec![(0, 8), (0, 1), (2, 1)], 8),
            (Op::PopulationCount, vec![(0, 8), (2, 1)], 4),
            (Op::Lookup, vec![(0, 16), (0, 8), (1, 1)], 16),
            (Op::Lookup, vec![(0, 6), (0, 8), (4, 1)], 8),
            (Op::Splat, vec![(0, 2), (1, 1)], 8),
            (Op::SignMask, vec![(0, 16), (1, 1)], 1),
            (Op::ExpandMask, vec![(0, 1), (1, 1)], 16),
        ] {
            assert!(
                run(op, &operands, out).is_err(),
                "{} {operands:?}",
                op.name()
            );
        }
    }
}
