//! Host-independent IEEE 754 arithmetic for guest floating point.
//!
//! Every float p-code op the evaluator runs goes through this module and
//! only this module (#1930). Nothing here executes a host `f32` / `f64`
//! instruction: values are carried as raw bits and computed with integers, so
//! a result cannot depend on the CPU the emulator happens to run on.
//!
//! What the host used to decide, and is now explicit:
//! - the sign and payload of a NaN *produced* by an invalid operation
//!   (`inf - inf`, `0 * inf`, `0 / 0`, `sqrt(-1)`): x86 returns the negative
//!   quiet NaN, AArch64 the positive one, and the guest's choice is a
//!   [`DefaultNan`] fact of its architecture, not of the host;
//! - the payload mapping of a NaN across a precision change;
//! - float-to-integer truncation of NaN and of out-of-range values.
//!
//! The compatibility API rounds to nearest-even. Explicit context APIs
//! expose all four IEEE rounding modes and sticky IEEE arithmetic flags
//! for binary16/32/64 and canonical x87 extended values. Mapping these to guest control/status registers,
//! traps, DAZ and FTZ is separate from the arithmetic core.
//!
//! Formats: IEEE binary16, binary32, binary64 and canonical x87 extended80
//! values use native significand precision; x87 division and square root
//! use bounded long arithmetic without truncating to binary64. The x87
//! precision-control field, tag stack and hardware-specific NaN selection
//! are not modeled by this arithmetic layer.

use std::cmp::Ordering;

use crate::arch::{DefaultNan, NanPolicy};
use crate::float_ops::FloatBinOp;

/// IEEE 754 rounding direction for operations that obey a dynamic mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RoundingMode {
    #[default]
    NearestEven,
    TowardZero,
    TowardPositive,
    TowardNegative,
}

impl RoundingMode {
    fn directed_up(self, sign: bool) -> bool {
        matches!(
            (self, sign),
            (Self::TowardPositive, false) | (Self::TowardNegative, true)
        )
    }
}

/// Sticky IEEE arithmetic exception flags, independent of architecture
/// encoding. Underflow uses tininess after rounding. No denormal-operand
/// flag or trapping/exception masks are modeled here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FpFlags {
    pub invalid: bool,
    pub divide_by_zero: bool,
    pub overflow: bool,
    pub underflow: bool,
    pub inexact: bool,
}

/// x87 significand precision; the extended exponent range is unchanged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum X87Precision {
    Single,
    Double,
    #[default]
    Extended,
}

impl X87Precision {
    fn bits(self) -> i32 {
        match self {
            Self::Single => 24,
            Self::Double => 53,
            Self::Extended => 64,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FpContext {
    pub rounding: RoundingMode,
    pub flags: FpFlags,
    pub x87_precision: X87Precision,
    /// Whether the last rounding incremented the result's magnitude.
    pub rounded_up: bool,
}

/// A guest float format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Half,
    Single,
    Double,
    /// x87 extended: 64-bit significand with an explicit integer bit.
    X87,
}

impl Format {
    /// The format of a float varnode of `size` bytes.
    pub fn from_size(size: u32) -> Option<Self> {
        match size {
            2 => Some(Self::Half),
            4 => Some(Self::Single),
            8 => Some(Self::Double),
            10 => Some(Self::X87),
            _ => None,
        }
    }

    /// Stored fraction bits (without the x87 explicit integer bit).
    const fn frac_bits(self) -> u32 {
        match self {
            Self::Half => 10,
            Self::Single => 23,
            Self::Double => 52,
            Self::X87 => 63,
        }
    }

    const fn exp_bits(self) -> u32 {
        match self {
            Self::Half => 5,
            Self::Single => 8,
            Self::Double => 11,
            Self::X87 => 15,
        }
    }

    /// Significand precision `p`, the explicit integer bit included.
    const fn precision(self) -> u32 {
        match self {
            Self::X87 => 64,
            _ => self.frac_bits() + 1,
        }
    }

    const fn bias(self) -> i32 {
        (1 << (self.exp_bits() - 1)) - 1
    }

    /// Bit position of the exponent field. x87 has the integer bit below it.
    const fn exp_shift(self) -> u32 {
        match self {
            Self::X87 => 64,
            _ => self.frac_bits(),
        }
    }

    const fn sign_shift(self) -> u32 {
        self.exp_shift() + self.exp_bits()
    }

    const fn exp_all_ones(self) -> u128 {
        (1u128 << self.exp_bits()) - 1
    }

    /// The quiet bit of a NaN fraction: the top fraction bit.
    const fn quiet_bit(self) -> u128 {
        1u128 << (self.frac_bits() - 1)
    }
}

const fn low_mask(bits: u32) -> u128 {
    if bits >= 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

fn bit_len(v: u128) -> i32 {
    128 - v.leading_zeros() as i32
}

// ── Unpacked values ─────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
enum Class {
    Zero,
    Inf,
    /// A NaN, carrying its fraction field (quiet bit included).
    Nan(u128),
    /// `m * 2^e`, with `m` normalised to exactly `precision` bits.
    Finite {
        e: i32,
        m: u128,
    },
}

#[derive(Clone, Copy, Debug)]
struct Unpacked {
    sign: bool,
    class: Class,
}

fn unpack(fmt: Format, bits: u128) -> Unpacked {
    let sign = (bits >> fmt.sign_shift()) & 1 == 1;
    let exp = ((bits >> fmt.exp_shift()) & fmt.exp_all_ones()) as i32;
    let frac_bits = fmt.frac_bits();
    let frac = bits & low_mask(frac_bits);
    if exp as u128 == fmt.exp_all_ones() {
        let class = if frac == 0 {
            Class::Inf
        } else {
            Class::Nan(frac)
        };
        return Unpacked { sign, class };
    }
    let (m_raw, e_raw) = match fmt {
        // x87: the integer bit is part of the stored significand, and a
        // denormal has the minimum exponent.
        Format::X87 => (
            bits & low_mask(64),
            (if exp == 0 { 1 } else { exp }) - fmt.bias() - 63,
        ),
        _ if exp == 0 => (frac, 1 - fmt.bias() - frac_bits as i32),
        _ => (
            frac | (1u128 << frac_bits),
            exp - fmt.bias() - frac_bits as i32,
        ),
    };
    if m_raw == 0 {
        return Unpacked {
            sign,
            class: Class::Zero,
        };
    }
    let lift = fmt.precision() as i32 - bit_len(m_raw);
    Unpacked {
        sign,
        class: Class::Finite {
            e: e_raw - lift,
            m: m_raw << lift,
        },
    }
}

// ── Packing ─────────────────────────────────────────────────────────────────

fn pack(fmt: Format, sign: bool, biased: u128, field: u128) -> u128 {
    (u128::from(sign) << fmt.sign_shift()) | (biased << fmt.exp_shift()) | field
}

fn zero(fmt: Format, sign: bool) -> u128 {
    pack(fmt, sign, 0, 0)
}

/// The integer bit an x87 infinity or NaN carries.
const fn special_int_bit(fmt: Format) -> u128 {
    match fmt {
        Format::X87 => 1u128 << 63,
        _ => 0,
    }
}

fn inf(fmt: Format, sign: bool) -> u128 {
    pack(fmt, sign, fmt.exp_all_ones(), special_int_bit(fmt))
}

fn nan(fmt: Format, sign: bool, frac: u128) -> u128 {
    pack(fmt, sign, fmt.exp_all_ones(), special_int_bit(fmt) | frac)
}

/// Whether the sign bit is set, of a NaN too.
pub(crate) fn is_negative(fmt: Format, bits: u128) -> bool {
    unpack(fmt, bits).sign
}

/// The NaN an invalid operation produces on the guest.
pub(crate) fn default_nan(fmt: Format, dn: DefaultNan) -> u128 {
    let payload = match dn {
        DefaultNan::LegacyMips | DefaultNan::Sh4 => fmt.quiet_bit() - 1,
        // Sign clear, fraction all ones: m68k and SPARC.
        DefaultNan::AllOnes => (fmt.quiet_bit() << 1) - 1,
        DefaultNan::PaRisc => fmt.quiet_bit() >> 1,
        _ => fmt.quiet_bit(),
    };
    nan(fmt, dn == DefaultNan::Negative, payload)
}

/// `bits`, a result of an arithmetic operation or a conversion, with a NaN
/// replaced by the default NaN on a guest that generates no other
/// ([`DefaultNan::Sh4`]).
pub fn canonical_nan(fmt: Format, dn: DefaultNan, bits: u128) -> u128 {
    if dn == DefaultNan::Sh4 && is_nan(fmt, bits) {
        default_nan(fmt, dn)
    } else {
        bits
    }
}

/// Round `m * 2^e` to nearest-even in `fmt` and encode it.
///
/// The caller folds any bits it discarded below `m` into `m`'s lowest bit
/// (jamming) and keeps at least two bits of `m` below the rounding position,
/// so the rounding decision is exact.
fn round_pack(fmt: Format, sign: bool, e: i32, m: u128) -> u128 {
    round_pack_context(fmt, sign, e, m, &mut FpContext::default())
}

/// IEEE tininess detected after rounding (the x86 rule): the nonzero
/// `m * 2^e`, rounded to the format's precision as if the exponent range
/// were unbounded, lies below the smallest normal. Rounding at the subnormal
/// floor instead can carry a value into the smallest normal that the
/// unbounded rounding leaves below it, and that value still underflows.
///
/// `p` is the rounding precision: the format's, or for x87 the significand
/// precision selected by the control word (SDM: "taking into account
/// precision control").
fn tiny_after_rounding(
    fmt: Format,
    p: i32,
    sign: bool,
    e: i32,
    m: u128,
    rounding: RoundingMode,
) -> bool {
    let emin = 1 - fmt.bias();
    let n = bit_len(m);
    let lsb = e + n - p;
    if lsb + p - 1 >= emin {
        return false;
    }
    if lsb <= e {
        // Exact at full precision, and its leading bit is below emin.
        return true;
    }
    let s = (lsb - e) as u32;
    let (q, rem, half) = (m >> s, m & low_mask(s), 1u128 << (s - 1));
    let up = match rounding {
        RoundingMode::NearestEven => rem > half || (rem == half && q & 1 == 1),
        mode => rem != 0 && mode.directed_up(sign),
    };
    let carried = q + u128::from(up) == 1u128 << p;
    lsb + p - 1 + i32::from(carried) < emin
}

fn round_pack_context(fmt: Format, sign: bool, e: i32, m: u128, ctx: &mut FpContext) -> u128 {
    ctx.rounded_up = false;
    if m == 0 {
        return zero(fmt, sign);
    }
    let storage_precision = fmt.precision() as i32;
    let p = if fmt == Format::X87 {
        ctx.x87_precision.bits()
    } else {
        storage_precision
    };
    let padding = (storage_precision - p) as u32;
    let frac_bits = p - 1;
    let n = bit_len(m);
    let floor = 1 - fmt.bias() - frac_bits;
    let mut lsb = (e + n - p).max(floor);
    let shift = lsb - e;
    let (mut sig, inexact) = if shift <= 0 {
        (m << (-shift) as u32, false)
    } else {
        let (q, rem, nearest_up) = if shift > n {
            (0, m, false)
        } else {
            let s = shift as u32;
            let (q, rem, half) = if s == 128 {
                (0, m, 1u128 << 127)
            } else {
                (m >> s, m & low_mask(s), 1u128 << (s - 1))
            };
            (q, rem, rem > half || (rem == half && q & 1 == 1))
        };
        let up = match ctx.rounding {
            RoundingMode::NearestEven => nearest_up,
            mode => rem != 0 && mode.directed_up(sign),
        };
        ctx.rounded_up = up;
        (q + u128::from(up), rem != 0)
    };
    ctx.flags.inexact |= inexact;
    // Underflow is tiny and inexact; an exact subnormal is not underflow.
    ctx.flags.underflow |= inexact && tiny_after_rounding(fmt, p, sign, e, m, ctx.rounding);
    if sig == 1u128 << p {
        sig >>= 1;
        lsb += 1;
    }
    if sig == 0 || bit_len(sig) < p {
        return pack(fmt, sign, 0, sig << padding);
    }
    let biased = lsb + p - 1 + fmt.bias();
    if biased as i64 >= fmt.exp_all_ones() as i64 {
        ctx.flags.overflow = true;
        ctx.flags.inexact = true;
        return if ctx.rounding == RoundingMode::NearestEven || ctx.rounding.directed_up(sign) {
            inf(fmt, sign)
        } else {
            let field = if fmt == Format::X87 {
                low_mask(p as u32) << padding
            } else {
                low_mask(fmt.frac_bits())
            };
            pack(fmt, sign, fmt.exp_all_ones() - 1, field)
        };
    }
    let field = match fmt {
        Format::X87 => sig << padding,
        _ => sig & low_mask(fmt.frac_bits()),
    };
    pack(fmt, sign, biased as u128, field)
}

// ── NaN rules ───────────────────────────────────────────────────────────────

/// True when `bits` encodes a NaN of `fmt`.
pub fn is_nan(fmt: Format, bits: u128) -> bool {
    matches!(unpack(fmt, bits).class, Class::Nan(_))
}

fn is_snan(fmt: Format, bits: u128) -> bool {
    matches!(unpack(fmt, bits).class, Class::Nan(f) if f & fmt.quiet_bit() == 0)
}

/// `bits` with the quiet bit set; sign and payload kept.
pub fn quiet(fmt: Format, bits: u128) -> u128 {
    bits | fmt.quiet_bit()
}

/// Pick and quiet the propagated NaN of a binary operation according to the
/// guest architecture's [`NanPolicy`], on the raw bits before any widening
/// (which on hardware quiets a signaling NaN and erases the distinction).
fn propagate_nan(fmt: Format, a: u128, b: u128, policy: NanPolicy) -> Option<u128> {
    let pick = |x: u128| Some(quiet(fmt, x));
    match policy {
        NanPolicy::Canonical => {
            (is_nan(fmt, a) || is_nan(fmt, b)).then(|| default_nan(fmt, DefaultNan::Positive))
        }
        // The evaluator refuses a NaN operand under `Unverified` before it
        // gets here; any other caller gets the IEEE first-operand order.
        NanPolicy::FirstOperand | NanPolicy::Unverified => {
            if is_nan(fmt, a) {
                pick(a)
            } else if is_nan(fmt, b) {
                pick(b)
            } else {
                None
            }
        }
        NanPolicy::LegacyMips => {
            (is_nan(fmt, a) || is_nan(fmt, b)).then(|| default_nan(fmt, DefaultNan::LegacyMips))
        }
        NanPolicy::SignalingSecondOperand => [(b, true), (a, true), (b, false), (a, false)]
            .into_iter()
            .find(|&(x, signaling)| {
                if signaling {
                    is_snan(fmt, x)
                } else {
                    is_nan(fmt, x)
                }
            })
            .and_then(|(x, _)| pick(x)),
        NanPolicy::SignalingFirst | NanPolicy::SignalingFirstAddendLeads => {
            if is_snan(fmt, a) {
                pick(a)
            } else if is_snan(fmt, b) {
                pick(b)
            } else if is_nan(fmt, a) {
                pick(a)
            } else if is_nan(fmt, b) {
                pick(b)
            } else {
                None
            }
        }
    }
}

// ── Arithmetic ──────────────────────────────────────────────────────────────

/// Alignment guard bits for addition. Any `p <= 64` plus the carry fits u128.
const ADD_GUARD: i32 = 60;
/// Numerator pre-shift for division; `p <= 53` keeps `m << DIV_SHIFT` in u128
/// and leaves the quotient far more than `p + 2` bits.
const DIV_SHIFT: u32 = 72;
/// Radicand pre-shift for the square root (even, so the root's exponent is an
/// integer).
const SQRT_SHIFT: u32 = 68;

fn add(fmt: Format, a: Unpacked, b: Unpacked, dn: DefaultNan, ctx: &mut FpContext) -> u128 {
    use Class::{Finite, Inf, Zero};
    match (a.class, b.class) {
        (Inf, Inf) if a.sign != b.sign => {
            ctx.flags.invalid = true;
            default_nan(fmt, dn)
        }
        (Inf, _) => inf(fmt, a.sign),
        (_, Inf) => inf(fmt, b.sign),
        // Opposite-signed exact zeros use -0 only when rounding downward.
        (Zero, Zero) => zero(
            fmt,
            if a.sign == b.sign {
                a.sign
            } else {
                ctx.rounding == RoundingMode::TowardNegative
            },
        ),
        (Zero, Finite { e, m }) => round_pack_context(fmt, b.sign, e, m, ctx),
        (Finite { e, m }, Zero) => round_pack_context(fmt, a.sign, e, m, ctx),
        (Finite { e: ea, m: ma }, Finite { e: eb, m: mb }) => {
            // Normalised significands: a larger exponent is a larger value.
            let (big_sign, be, bm, small_sign, se, sm) = if (ea, ma) >= (eb, mb) {
                (a.sign, ea, ma, b.sign, eb, mb)
            } else {
                (b.sign, eb, mb, a.sign, ea, ma)
            };
            let d = (be - se) as u32;
            let big = bm << ADD_GUARD;
            let full = sm << ADD_GUARD;
            // Align the smaller operand, jamming what falls off into bit 0.
            let small = if d >= 128 {
                u128::from(full != 0)
            } else {
                (full >> d) | u128::from(full & low_mask(d) != 0)
            };
            let mag = if big_sign == small_sign {
                big + small
            } else {
                big - small
            };
            if mag == 0 {
                return zero(fmt, ctx.rounding == RoundingMode::TowardNegative);
            }
            round_pack_context(fmt, big_sign, be - ADD_GUARD, mag, ctx)
        }
        _ => {
            ctx.flags.invalid = true;
            default_nan(fmt, dn)
        }
    }
}

fn mul(fmt: Format, a: Unpacked, b: Unpacked, dn: DefaultNan, ctx: &mut FpContext) -> u128 {
    use Class::{Finite, Inf, Zero};
    let sign = a.sign != b.sign;
    match (a.class, b.class) {
        (Inf, Zero) | (Zero, Inf) => {
            ctx.flags.invalid = true;
            default_nan(fmt, dn)
        }
        (Inf, _) | (_, Inf) => inf(fmt, sign),
        (Zero, _) | (_, Zero) => zero(fmt, sign),
        (Finite { e: ea, m: ma }, Finite { e: eb, m: mb }) => {
            round_pack_context(fmt, sign, ea + eb, ma * mb, ctx)
        }
        _ => {
            ctx.flags.invalid = true;
            default_nan(fmt, dn)
        }
    }
}

/// `m * 2^e` with `m`'s top bit moved to [`FUSED_TOP`]; exact.
fn at_fused_top(e: i32, m: u128) -> (i32, u128) {
    let lift = FUSED_TOP - bit_len(m);
    (e - lift, m << lift)
}

/// Where [`add_exact`] puts the top bit of both operands: one bit for the
/// carry above it, and 20 zero bits below a 106-bit product.
const FUSED_TOP: i32 = 126;

/// The sum of two signed `(sign, e, m)` values, `m` at most 106 bits, as a
/// sign and a jammed `(e, m)`; `None` when it is exactly zero.
fn add_exact(a: (bool, i32, u128), b: (bool, i32, u128)) -> Option<(bool, i32, u128)> {
    let lift = |(sign, e, m)| {
        let (e, m) = at_fused_top(e, m);
        (sign, e, m)
    };
    let (a, b) = (lift(a), lift(b));
    let (big, small) = if (a.1, a.2) >= (b.1, b.2) {
        (a, b)
    } else {
        (b, a)
    };
    // Bits fall off only when the exponents differ by more than the 20 zero
    // bits, and then the difference keeps its top bits: jamming is exact.
    let d = (big.1 - small.1) as u32;
    let aligned = if d >= 128 {
        1
    } else {
        (small.2 >> d) | u128::from(small.2 & low_mask(d) != 0)
    };
    let m = if big.0 == small.0 {
        big.2 + aligned
    } else {
        big.2 - aligned
    };
    (m != 0).then_some((big.0, big.1, m))
}

/// The NaN operand of `a * b + c` that propagates, `Some(None)` for the
/// default NaN and `None` where the operands decide nothing.
///
/// `FirstOperand` is the order `a`, `c`, `b` of Power ISA Book I 4.3.2.
/// `SignalingFirst` is figure 19-24 of the z/Architecture Principles of
/// Operation: a signaling NaN before a quiet one, each in the order `a`, `b`,
/// `c`, and infinity times zero is invalid whatever `c` is. AArch64 shares the
/// policy but takes its addend first; its specification does not use this
/// operation.
fn fused_nan(fmt: Format, policy: NanPolicy, [a, b, c]: [u128; 3]) -> Option<Option<u128>> {
    let first = |order: [u128; 3], test: fn(Format, u128) -> bool| {
        order.into_iter().find(|&x| test(fmt, x))
    };
    if policy == NanPolicy::Canonical {
        return first([a, b, c], is_nan).map(|_| None);
    }
    if policy == NanPolicy::SignalingFirstAddendLeads {
        let signaling = first([c, a, b], is_snan);
        if let Some(n) = signaling.or_else(|| first([c, a, b], is_nan)) {
            return Some(Some(n));
        }
        return None;
    }
    if policy != NanPolicy::SignalingFirst {
        return first([a, c, b], is_nan).map(Some);
    }
    let invalid = matches!(
        (unpack(fmt, a).class, unpack(fmt, b).class),
        (Class::Inf, Class::Zero) | (Class::Zero, Class::Inf)
    );
    if invalid {
        return Some(None);
    }
    let signaling = first([a, b, c], is_snan);
    signaling.or_else(|| first([a, b, c], is_nan)).map(Some)
}

/// The NaN result of Arm's `FPMulAdd(addend, op1, op2)` for `op1 * op2 +
/// addend`, given as `[op1, op2, addend]`, or `None` where no operand is a NaN.
///
/// `FPProcessNaNs3` takes a signaling NaN before a quiet one, each in the
/// order addend, op1, op2; a quiet NaN addend with infinity times zero is the
/// default NaN (DDI 0487, `shared/functions/float/fpmuladd`).
pub(crate) fn arm_fused_nan(fmt: Format, dn: DefaultNan, [a, b, c]: [u128; 3]) -> Option<u128> {
    let order = [c, a, b];
    let signaling = order.into_iter().find(|&x| is_snan(fmt, x));
    let n = signaling.or_else(|| order.into_iter().find(|&x| is_nan(fmt, x)))?;
    let infinity_times_zero = matches!(
        (unpack(fmt, a).class, unpack(fmt, b).class),
        (Class::Inf, Class::Zero) | (Class::Zero, Class::Inf)
    );
    Some(
        if infinity_times_zero && is_nan(fmt, c) && !is_snan(fmt, c) {
            default_nan(fmt, dn)
        } else {
            quiet(fmt, n)
        },
    )
}

/// [`fused_multiply_add_with_context`], rounded to nearest even.
pub fn fused_multiply_add(
    src: Format,
    dst: Format,
    nans: (NanPolicy, DefaultNan),
    operands: [u128; 3],
) -> Option<u128> {
    fused_multiply_add_with_context(src, dst, nans, operands, &mut FpContext::default())
}

/// `a * b + c` on operands of `src`, rounded once in `ctx`'s direction to `dst`
/// (PowerPC `fmadds` rounds a sum of doubles to single).
///
/// `nans` says which NaN operand propagates (see `fused_nan`) and which NaN
/// an invalid operation makes. `None` for the x87 format, whose exact product
/// needs 128 bits.
pub fn fused_multiply_add_with_context(
    src: Format,
    dst: Format,
    nans: (NanPolicy, DefaultNan),
    [a, b, c]: [u128; 3],
    ctx: &mut FpContext,
) -> Option<u128> {
    use Class::Finite;
    if src == Format::X87 || dst == Format::X87 {
        return None;
    }
    let (policy, dn) = nans;
    if let Some(n) = fused_nan(src, policy, [a, b, c]) {
        return Some(n.map_or(default_nan(dst, dn), |n| {
            canonical_nan(dst, dn, convert(src, dst, quiet(src, n)))
        }));
    }
    let (ua, ub, uc) = (unpack(src, a), unpack(src, b), unpack(src, c));
    if let Some(special) = fused_infinity(dst, dn, [ua, ub, uc]) {
        return Some(special);
    }
    let sign = ua.sign != ub.sign;
    let product = match (ua.class, ub.class) {
        (Finite { e: ea, m: ma }, Finite { e: eb, m: mb }) => Some((sign, ea + eb, ma * mb)),
        _ => None,
    };
    let addend = match uc.class {
        Finite { e, m } => Some((uc.sign, e, m)),
        _ => None,
    };
    let sum = match (product, addend) {
        (None, None) => return Some(sum_of_zeros(dst, sign, uc.sign, ctx.rounding)),
        (Some(p), Some(q)) => add_exact(p, q),
        (one, other) => one.or(other),
    };
    Some(match sum {
        Some((sign, e, m)) => round_pack_context(dst, sign, e, m, ctx),
        // Exact cancellation (IEEE 754-2019 6.3).
        None => zero(dst, ctx.rounding == RoundingMode::TowardNegative),
    })
}

/// What an infinite operand makes of `a * b + c`, the invalid cases included.
/// `None` when all three are finite.
fn fused_infinity(dst: Format, dn: DefaultNan, [a, b, c]: [Unpacked; 3]) -> Option<u128> {
    use Class::{Inf, Zero};
    let sign = a.sign != b.sign;
    match (a.class, b.class, c.class) {
        (Inf, Zero, _) | (Zero, Inf, _) => Some(default_nan(dst, dn)),
        (Inf, _, Inf) | (_, Inf, Inf) if c.sign != sign => Some(default_nan(dst, dn)),
        (Inf, _, _) | (_, Inf, _) => Some(inf(dst, sign)),
        (_, _, Inf) => Some(inf(dst, c.sign)),
        _ => None,
    }
}

/// A sum of zeros of one sign keeps it; of two signs it is +0, or -0 toward
/// negative.
fn sum_of_zeros(fmt: Format, a: bool, b: bool, rounding: RoundingMode) -> u128 {
    let negative = if rounding == RoundingMode::TowardNegative {
        a || b
    } else {
        a && b
    };
    zero(fmt, negative)
}

fn div(fmt: Format, a: Unpacked, b: Unpacked, dn: DefaultNan, ctx: &mut FpContext) -> u128 {
    use Class::{Finite, Inf, Zero};
    let sign = a.sign != b.sign;
    match (a.class, b.class) {
        (Inf, Inf) | (Zero, Zero) => {
            ctx.flags.invalid = true;
            default_nan(fmt, dn)
        }
        (Inf, _) => inf(fmt, sign),
        (_, Inf) => zero(fmt, sign),
        (Zero, _) => zero(fmt, sign),
        // Finite divided by zero.
        (_, Zero) => {
            ctx.flags.divide_by_zero = true;
            inf(fmt, sign)
        }
        (Finite { e: ea, m: ma }, Finite { e: eb, m: mb }) => {
            let (q, sticky) = if fmt == Format::X87 {
                // Produce quotient bits without constructing a 136-bit
                // numerator. The remainder always stays below mb (< 2^64).
                let mut q = ma / mb;
                let mut rem = ma % mb;
                for _ in 0..DIV_SHIFT {
                    rem <<= 1;
                    q = (q << 1) | (rem / mb);
                    rem %= mb;
                }
                (q, u128::from(rem != 0))
            } else {
                let num = ma << DIV_SHIFT;
                (num / mb, u128::from(num % mb != 0))
            };
            round_pack_context(fmt, sign, ea - eb - DIV_SHIFT as i32, q | sticky, ctx)
        }
        _ => {
            ctx.flags.invalid = true;
            default_nan(fmt, dn)
        }
    }
}

/// `a - q * b` with `q` the quotient truncated toward zero (C `fmod`, the JVM's `frem`): exact,
/// smaller than `b` in magnitude and with the sign of `a`. `None` where IEEE 754 gives a NaN (a NaN
/// operand, an infinite `a`, a zero `b`), which the guest's own rule then names.
pub fn remainder(fmt: Format, a: u128, b: u128) -> Option<u128> {
    use Class::{Finite, Inf, Nan, Zero};
    let (ua, ub) = (unpack(fmt, a), unpack(fmt, b));
    match (ua.class, ub.class) {
        (Nan(_) | Inf, _) | (_, Nan(_) | Zero) => None,
        (Zero, _) | (_, Inf) => Some(a),
        // Both significands have their top bit set, so the smaller exponent is the smaller value.
        (Finite { e: ea, .. }, Finite { e: eb, .. }) if ea < eb => Some(a),
        (Finite { e: ea, m: ma }, Finite { e: eb, m: mb }) => {
            let rest = (eb..ea).fold(ma % mb, |rest, _| (rest << 1) % mb);
            Some(match rest {
                0 => zero(fmt, ua.sign),
                _ => round_pack(fmt, ua.sign, eb, rest),
            })
        }
    }
}

fn isqrt(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = 1u128 << ((bit_len(n) + 1) / 2);
    loop {
        let y = (x + n / x) / 2;
        if y >= x {
            return x;
        }
        x = y;
    }
}

// Digit-by-digit square root of m << shift, whose radicand can exceed
// u128. The partial root and remainder are at most 70 bits here.
fn sqrt_shifted(m: u128, shift: u32) -> (u128, bool) {
    let pairs = (bit_len(m) as u32 + shift).div_ceil(2);
    let mut root = 0u128;
    let mut rem = 0u128;
    for pair in (0..pairs).rev() {
        let bit = 2 * pair;
        let digit = if bit >= shift {
            (m >> (bit - shift)) & 3
        } else {
            0
        };
        rem = (rem << 2) | digit;
        let trial = (root << 2) | 1;
        root <<= 1;
        if rem >= trial {
            rem -= trial;
            root |= 1;
        }
    }
    (root, rem == 0)
}

fn sqrt_unpacked(fmt: Format, a: Unpacked, dn: DefaultNan, ctx: &mut FpContext) -> u128 {
    match a.class {
        Class::Zero => zero(fmt, a.sign),
        Class::Inf if !a.sign => inf(fmt, false),
        Class::Finite { e, m } if !a.sign => {
            let (mut m, mut e) = (m, e);
            if e & 1 != 0 {
                m <<= 1;
                e -= 1;
            }
            let shift = if fmt == Format::X87 { 74 } else { SQRT_SHIFT };
            let (root, exact) = if fmt == Format::X87 {
                sqrt_shifted(m, shift)
            } else {
                let radicand = m << shift;
                let root = isqrt(radicand);
                (root, root * root == radicand)
            };
            round_pack_context(
                fmt,
                false,
                (e - shift as i32) / 2,
                root | u128::from(!exact),
                ctx,
            )
        }
        _ => {
            ctx.flags.invalid = true;
            default_nan(fmt, dn)
        }
    }
}

/// Compare two values. `None` when either is a NaN.
fn compare(fmt: Format, a: u128, b: u128) -> Option<Ordering> {
    let (ua, ub) = (unpack(fmt, a), unpack(fmt, b));
    // Magnitude rank: zero < finite < infinity.
    let rank = |c: Class| match c {
        Class::Zero => Some((0u8, 0i32, 0u128)),
        Class::Finite { e, m } => Some((1, e, m)),
        Class::Inf => Some((2, 0, 0)),
        Class::Nan(_) => None,
    };
    let (ra, rb) = (rank(ua.class)?, rank(ub.class)?);
    if ra.0 == 0 && rb.0 == 0 {
        return Some(Ordering::Equal);
    }
    Some(match (ua.sign, ub.sign) {
        (false, true) => Ordering::Greater,
        (true, false) => Ordering::Less,
        (false, false) => ra.cmp(&rb),
        (true, true) => rb.cmp(&ra),
    })
}

/// Reject x87 unsupported encodings (unnormals and pseudo-specials).
/// Pseudo-denormals are accepted and normalize upon arithmetic.
fn unsupported_x87(fmt: Format, bits: u128) -> bool {
    fmt == Format::X87 && ((bits >> 64) & 0x7fff) != 0 && bits & (1u128 << 63) == 0
}

/// A binary operation at the format's native precision.
pub fn binop(
    op: FloatBinOp,
    fmt: Format,
    policy: NanPolicy,
    dn: DefaultNan,
    a: u128,
    b: u128,
) -> u128 {
    if unsupported_x87(fmt, a) || unsupported_x87(fmt, b) {
        return match op {
            FloatBinOp::NotEqual => 1,
            FloatBinOp::Equal | FloatBinOp::Less | FloatBinOp::LessEqual => 0,
            _ => default_nan(fmt, dn),
        };
    }
    native_binop(op, fmt, policy, dn, a, b, &mut FpContext::default())
}

/// Explicit rounding and sticky flags at native precision. Comparison flags
/// depend on the ISA's quiet/signaling predicate and are not admitted here.
pub fn binop_with_context(
    op: FloatBinOp,
    fmt: Format,
    policy: NanPolicy,
    dn: DefaultNan,
    a: u128,
    b: u128,
    ctx: &mut FpContext,
) -> Option<u128> {
    ctx.rounded_up = false;
    if !matches!(
        op,
        FloatBinOp::Add | FloatBinOp::Sub | FloatBinOp::Mul | FloatBinOp::Div
    ) {
        return None;
    }
    if unsupported_x87(fmt, a) || unsupported_x87(fmt, b) {
        ctx.flags.invalid = true;
        return Some(default_nan(fmt, dn));
    }
    Some(native_binop(op, fmt, policy, dn, a, b, ctx))
}

fn native_binop(
    op: FloatBinOp,
    fmt: Format,
    policy: NanPolicy,
    dn: DefaultNan,
    a: u128,
    b: u128,
    ctx: &mut FpContext,
) -> u128 {
    match op {
        FloatBinOp::Add | FloatBinOp::Sub | FloatBinOp::Mul | FloatBinOp::Div => {
            ctx.flags.invalid |= is_snan(fmt, a) || is_snan(fmt, b);
            if let Some(n) = propagate_nan(fmt, a, b, policy) {
                return canonical_nan(fmt, dn, n);
            }
            let ua = unpack(fmt, a);
            let mut ub = unpack(fmt, b);
            match op {
                FloatBinOp::Add => add(fmt, ua, ub, dn, ctx),
                FloatBinOp::Sub => {
                    ub.sign = !ub.sign;
                    add(fmt, ua, ub, dn, ctx)
                }
                FloatBinOp::Mul => mul(fmt, ua, ub, dn, ctx),
                _ => div(fmt, ua, ub, dn, ctx),
            }
        }
        _ => compare_op(op, fmt, a, b),
    }
}

/// A float comparison; every predicate is false on a NaN except `!=`.
fn compare_op(op: FloatBinOp, fmt: Format, a: u128, b: u128) -> u128 {
    let ord = compare(fmt, a, b);
    u128::from(match op {
        FloatBinOp::Equal => ord == Some(Ordering::Equal),
        FloatBinOp::NotEqual => ord != Some(Ordering::Equal),
        FloatBinOp::Less => ord == Some(Ordering::Less),
        _ => matches!(ord, Some(Ordering::Less | Ordering::Equal)),
    })
}

/// Square root. A NaN input comes back quieted; the root of a negative
/// number is the guest's default NaN.
pub fn sqrt(fmt: Format, dn: DefaultNan, a: u128) -> u128 {
    sqrt_with_context(fmt, dn, a, &mut FpContext::default()).expect("native format")
}

pub fn sqrt_with_context(
    fmt: Format,
    dn: DefaultNan,
    a: u128,
    ctx: &mut FpContext,
) -> Option<u128> {
    ctx.rounded_up = false;
    if unsupported_x87(fmt, a) {
        ctx.flags.invalid = true;
        return Some(default_nan(fmt, dn));
    }
    if is_nan(fmt, a) {
        ctx.flags.invalid |= is_snan(fmt, a);
        return Some(canonical_nan(fmt, dn, quiet(fmt, a)));
    }
    Some(sqrt_unpacked(fmt, unpack(fmt, a), dn, ctx))
}

/// How [`round_integral`] picks the integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegralRound {
    Ceil,
    Floor,
    /// Nearest, halves away from zero (C `round`).
    Nearest,
    /// Nearest, halves to even (C `roundeven`).
    NearestEven,
    Truncate,
}

/// Round to an integral value in the same format. A NaN comes back quieted.
pub fn round_integral(fmt: Format, mode: IntegralRound, a: u128) -> u128 {
    let u = unpack(fmt, a);
    match u.class {
        Class::Nan(_) => quiet(fmt, a),
        Class::Zero | Class::Inf => a,
        Class::Finite { e, m } => {
            if e >= 0 {
                return a;
            }
            let s = (-e) as u32;
            let (mut q, nonzero, at_least_half, half) = if s >= 128 {
                (0u128, true, false, false)
            } else {
                let rem = m & low_mask(s);
                let half = 1u128 << (s - 1);
                (m >> s, rem != 0, rem >= half, rem == half)
            };
            let up = match mode {
                IntegralRound::Ceil => !u.sign && nonzero,
                IntegralRound::Floor => u.sign && nonzero,
                IntegralRound::Nearest => at_least_half,
                IntegralRound::NearestEven => at_least_half && (!half || q & 1 != 0),
                IntegralRound::Truncate => false,
            };
            q += u128::from(up);
            round_pack(fmt, u.sign, 0, q)
        }
    }
}

/// An ext80 value made integral by the context's rounding direction, as
/// FIST(P), FISTTP and FRNDINT do: invalid for a signaling NaN or an
/// unsupported encoding (which gives the real indefinite), inexact when the
/// value changes and `rounded_up` when its magnitude grew (C1).
pub(crate) fn x87_round_integral(a: u128, ctx: &mut FpContext) -> u128 {
    if unsupported_x87(Format::X87, a) {
        ctx.flags.invalid = true;
        ctx.rounded_up = false;
        return default_nan(Format::X87, DefaultNan::Negative);
    }
    let mode = match ctx.rounding {
        RoundingMode::NearestEven => IntegralRound::NearestEven,
        RoundingMode::TowardNegative => IntegralRound::Floor,
        RoundingMode::TowardPositive => IntegralRound::Ceil,
        RoundingMode::TowardZero => IntegralRound::Truncate,
    };
    ctx.flags.invalid |= is_snan(Format::X87, a);
    let result = round_integral(Format::X87, mode, a);
    let changed = !is_nan(Format::X87, a) && result != a;
    ctx.flags.inexact |= changed;
    let magnitude = (1u128 << 79) - 1;
    ctx.rounded_up = changed && (result & magnitude) > (a & magnitude);
    result
}

/// The x87 NaN result of a two-operand instruction (Intel SDM vol. 1,
/// "Rules for handling NaNs"): a lone NaN is quieted; of a signaling and a
/// quiet one the quiet one wins; otherwise the larger significand, and of
/// two equal significands the positive one. `None` when neither operand is a
/// NaN.
pub(crate) fn x87_propagated_nan(a: u128, b: u128, ctx: &mut FpContext) -> Option<u128> {
    let fmt = Format::X87;
    let chosen = match (is_nan(fmt, a), is_nan(fmt, b)) {
        (false, false) => return None,
        (true, false) => a,
        (false, true) => b,
        (true, true) if is_snan(fmt, a) != is_snan(fmt, b) => {
            if is_snan(fmt, a) {
                b
            } else {
                a
            }
        }
        (true, true) => {
            let rank = |v: u128| (v as u64, v >> 79 == 0);
            if rank(b) > rank(a) { b } else { a }
        }
    };
    ctx.flags.invalid |= is_snan(fmt, a) || is_snan(fmt, b);
    ctx.rounded_up = false;
    Some(quiet(fmt, chosen))
}

// ── Conversions ─────────────────────────────────────────────────────────────

/// Power ISA `DOUBLE()` (Book I 4.6.2): the register format of a single read
/// from memory. Every finite value is exact and a NaN keeps its fraction, so a
/// signaling NaN stays signaling.
pub fn ppc_double_from_single(word: u32) -> u64 {
    let bits = u128::from(word);
    if is_nan(Format::Single, bits) {
        let sign = u64::from(word >> 31) << 63;
        return sign | (0x7ff << 52) | (u64::from(word & 0x007f_ffff) << 29);
    }
    convert(Format::Single, Format::Double, bits) as u64
}

/// Power ISA `SINGLE()` (Book I 4.6.3): the memory word of a register holding
/// a single. It takes bits and never rounds; a value below the single range is
/// denormalized by truncation, and one below a single denormal (undefined in
/// the manual) is a signed zero.
pub fn ppc_single_from_double(double: u64) -> u32 {
    let exponent = (double >> 52) & 0x7ff;
    if exponent > 896 || double << 1 == 0 {
        return (((double >> 62) << 30) | ((double >> 29) & 0x3fff_ffff)) as u32;
    }
    let sign = ((double >> 63) as u32) << 31;
    if exponent < 874 {
        return sign;
    }
    let significand = (1 << 52) | (double & ((1 << 52) - 1));
    sign | (significand >> (926 - exponent)) as u32
}

/// Convert between formats. A NaN keeps its sign and the top bits of its
/// payload and is quieted, on x86 and AArch64 alike (Intel SDM `CVTSS2SD`,
/// Arm ARM `FPConvertNaN`).
pub fn convert(src: Format, dst: Format, bits: u128) -> u128 {
    convert_context_impl(src, dst, bits, &mut FpContext::default())
}

/// Convert canonical IEEE/x87 values under an explicit rounding context.
/// Unsupported x87 encodings are refused without changing sticky state.
pub fn convert_with_context(
    src: Format,
    dst: Format,
    bits: u128,
    ctx: &mut FpContext,
) -> Option<u128> {
    if unsupported_x87(src, bits) {
        return None;
    }
    Some(convert_context_impl(src, dst, bits, ctx))
}

fn convert_context_impl(src: Format, dst: Format, bits: u128, ctx: &mut FpContext) -> u128 {
    ctx.flags.invalid |= is_snan(src, bits);
    let u = unpack(src, bits);
    match u.class {
        Class::Zero => zero(dst, u.sign),
        Class::Inf => inf(dst, u.sign),
        Class::Nan(frac) => {
            let (fs, fd) = (src.frac_bits(), dst.frac_bits());
            let payload = if fd >= fs {
                frac << (fd - fs)
            } else {
                frac >> (fs - fd)
            };
            nan(dst, u.sign, payload | dst.quiet_bit())
        }
        Class::Finite { e, m } => round_pack_context(dst, u.sign, e, m, ctx),
    }
}

/// Convert with the Arm round-to-odd mode (FCVTXN): truncate toward zero and,
/// when discarded bits are nonzero, force the destination significand's least
/// significant bit to one. Finite overflow clamps to the largest finite value
/// of `dst`, as AArch64 FCVTXN does.
pub fn convert_round_to_odd(src: Format, dst: Format, bits: u128) -> u128 {
    let u = unpack(src, bits);
    match u.class {
        Class::Zero => zero(dst, u.sign),
        Class::Inf => inf(dst, u.sign),
        Class::Nan(frac) => {
            let (fs, fd) = (src.frac_bits(), dst.frac_bits());
            let payload = if fd >= fs {
                frac << (fd - fs)
            } else {
                frac >> (fs - fd)
            };
            nan(dst, u.sign, payload | dst.quiet_bit())
        }
        Class::Finite { e, m } => {
            let precision = dst.precision() as i32;
            let frac_bits = dst.frac_bits();
            let n = bit_len(m);
            let floor = 1 - dst.bias() - frac_bits as i32;
            let mut lsb = (e + n - precision).max(floor);
            let shift = lsb - e;
            let mut sig = if shift <= 0 {
                m << (-shift) as u32
            } else {
                let s = shift as u32;
                if s >= 128 {
                    u128::from(m != 0)
                } else {
                    let q = m >> s;
                    let rem = m & low_mask(s);
                    q | u128::from(rem != 0)
                }
            };
            if sig == 0 {
                return zero(dst, u.sign);
            }
            if sig == 1u128 << precision {
                sig >>= 1;
                lsb += 1;
            }
            if bit_len(sig) < precision {
                return pack(dst, u.sign, 0, sig);
            }
            let biased = lsb + precision - 1 + dst.bias();
            if biased as i64 >= dst.exp_all_ones() as i64 {
                // FCVTXN clamps finite overflow to the largest finite value.
                return pack(dst, u.sign, dst.exp_all_ones() - 1, low_mask(frac_bits));
            }
            pack(dst, u.sign, biased as u128, sig & low_mask(frac_bits))
        }
    }
}

/// A signed integer as a float of `fmt`, rounded to nearest-even.
pub fn int_to_float(fmt: Format, value: i64) -> u128 {
    round_pack(fmt, value < 0, 0, u128::from(value.unsigned_abs()))
}

/// An unsigned integer converted directly at the destination precision.
/// Going through i64 or binary64 would lose the high bit or double-round a
/// conversion to binary32.
pub fn uint_to_float(fmt: Format, value: u64) -> u128 {
    round_pack(fmt, false, 0, u128::from(value))
}

/// Explicit rounding and sticky flags for integer-to-native-float casts.
pub fn int_to_float_with_context(fmt: Format, value: i64, ctx: &mut FpContext) -> Option<u128> {
    Some(round_pack_context(
        fmt,
        value < 0,
        0,
        u128::from(value.unsigned_abs()),
        ctx,
    ))
}

/// A signed 128-bit integer as a float of `fmt`, rounded to nearest-even.
pub fn int128_to_float(fmt: Format, value: i128) -> u128 {
    round_pack(fmt, value < 0, 0, value.unsigned_abs())
}

/// Convert a signed 128-bit integer to `fmt` with explicit sticky flags.
pub fn int128_to_float_with_context(fmt: Format, value: i128, ctx: &mut FpContext) -> Option<u128> {
    Some(round_pack_context(
        fmt,
        value < 0,
        0,
        value.unsigned_abs(),
        ctx,
    ))
}

pub fn uint_to_float_with_context(fmt: Format, value: u64, ctx: &mut FpContext) -> Option<u128> {
    Some(round_pack_context(fmt, false, 0, u128::from(value), ctx))
}

/// Truncate towards zero to an unsigned integer. Refuse NaN, infinity and
/// values outside the destination range rather than saturating or wrapping.
/// A negative fraction with an integer part of zero is representable.
pub fn float_to_uint(fmt: Format, bits: u128, width: u32) -> Option<u64> {
    if !(1..=64).contains(&width) {
        return None;
    }
    let u = unpack(fmt, bits);
    match u.class {
        Class::Zero => Some(0),
        Class::Finite { e, m } => {
            let mag = if e >= 0 {
                if bit_len(m) + e > width as i32 {
                    return None;
                }
                m << e as u32
            } else if (-e) as u32 >= 128 {
                0
            } else {
                m >> (-e) as u32
            };
            if (u.sign && mag != 0) || mag > low_mask(width) {
                None
            } else {
                Some(mag as u64)
            }
        }
        _ => None,
    }
}

/// What truncating a float toward zero to a signed integer gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Truncated {
    /// The integer part, which fits the requested width.
    Value(i64),
    Nan,
    /// An infinity, or an integer part outside the signed range of the width.
    OutOfRange {
        negative: bool,
    },
}

/// Truncate a float toward zero to a signed integer of `out_bytes` bytes
/// (1..=8). What a NaN or an out-of-range value *becomes* is the guest's
/// rule, applied by the caller ([`crate::arch::TruncOverflow`]).
pub fn float_to_int(fmt: Format, bits: u128, out_bytes: u32) -> Truncated {
    let width = (out_bytes.clamp(1, 8) * 8) as i32;
    let u = unpack(fmt, bits);
    let out_of_range = Truncated::OutOfRange { negative: u.sign };
    match u.class {
        Class::Nan(_) => Truncated::Nan,
        Class::Zero => Truncated::Value(0),
        Class::Inf => out_of_range,
        Class::Finite { e, m } => {
            let mag: u128 = if e >= 0 {
                if bit_len(m) + e > 64 {
                    return out_of_range;
                }
                m << e as u32
            } else if (-e) as u32 >= 128 {
                0
            } else {
                m >> (-e) as u32
            };
            // |min| = 2^(width-1) is representable, |max| + 1 is not.
            let limit = 1u128 << (width - 1);
            if mag > limit || (mag == limit && !u.sign) {
                return out_of_range;
            }
            let mag = mag as i128;
            Truncated::Value(if u.sign { -mag } else { mag } as i64)
        }
    }
}

/// The low `out_bytes` bytes (as an unsigned value) of the exact integer a
/// float truncates to, in two's complement: the modular conversion of Arm
/// `FJCVTZS` (JavaScript `ToInt32`). A NaN and an infinity are 0.
pub fn float_to_int_modular(fmt: Format, bits: u128, out_bytes: u32) -> u64 {
    let width = out_bytes.clamp(1, 8) * 8;
    let u = unpack(fmt, bits);
    let Class::Finite { e, m } = u.class else {
        return 0;
    };
    let mag: u128 = if e >= 0 {
        if e as u32 >= width {
            0 // every set bit is above the kept width
        } else {
            m << e as u32
        }
    } else if (-e) as u32 >= 128 {
        0
    } else {
        m >> (-e) as u32
    };
    let low = mag as u64;
    let signed = if u.sign { low.wrapping_neg() } else { low };
    if width == 64 {
        signed
    } else {
        signed & ((1u64 << width) - 1)
    }
}

/// `bits` with its sign bit flipped (`FLOAT_NEG`); payload untouched.
pub fn negate(fmt: Format, bits: u128) -> u128 {
    bits ^ (1u128 << fmt.sign_shift())
}

/// `bits` with its sign bit cleared (`FLOAT_ABS`); payload untouched.
pub fn abs(fmt: Format, bits: u128) -> u128 {
    bits & !(1u128 << fmt.sign_shift())
}

#[cfg(test)]
mod tests {
    #[test]
    fn explicit_rounding_modes_cover_ties_signed_zero_and_overflow() {
        use RoundingMode::*;
        let arithmetic = |op, a, b, ctx: &mut FpContext| {
            binop_with_context(
                op,
                Format::Single,
                NanPolicy::FirstOperand,
                DefaultNan::Negative,
                a,
                b,
                ctx,
            )
            .unwrap()
        };
        // 1 + 2^-24: exactly halfway between 1 and the next binary32.
        for (rounding, positive, negative, cancellation, over) in [
            (NearestEven, 0x3f800000, 0xbf800000, 0, 0x7f800000),
            (TowardZero, 0x3f800000, 0xbf800000, 0, 0x7f7fffff),
            (TowardPositive, 0x3f800001, 0xbf800000, 0, 0x7f800000),
            (
                TowardNegative,
                0x3f800000,
                0xbf800001,
                0x80000000,
                0x7f7fffff,
            ),
        ] {
            let mut ctx = FpContext {
                rounding,
                ..Default::default()
            };
            assert_eq!(
                arithmetic(FloatBinOp::Add, 0x3f800000, 0x33800000, &mut ctx),
                positive
            );
            assert!(ctx.flags.inexact);
            assert_eq!(
                arithmetic(FloatBinOp::Add, 0xbf800000, 0xb3800000, &mut ctx),
                negative
            );
            assert_eq!(
                arithmetic(FloatBinOp::Add, 0x3f800000, 0xbf800000, &mut ctx),
                cancellation
            );
            assert_eq!(
                arithmetic(FloatBinOp::Mul, 0x7f7fffff, 0x40000000, &mut ctx),
                over
            );
            assert!(ctx.flags.overflow && ctx.flags.inexact);
        }
    }

    #[test]
    fn underflow_tininess_is_detected_after_rounding_at_full_precision() {
        let narrow = |v: f64, rounding| {
            let mut ctx = FpContext {
                rounding,
                ..Default::default()
            };
            let r =
                convert_with_context(Format::Double, Format::Single, v.to_bits().into(), &mut ctx)
                    .unwrap();
            (r, ctx.flags)
        };
        let min_normal = 2f64.powi(-126);
        // 2^-126 * (1 - 0.75 * 2^-24): the subnormal grid rounds it up to the
        // smallest normal, but at 24 bits with an unbounded exponent it
        // rounds to 2^-126 - 2^-150, which is tiny: underflow.
        let (r, flags) = narrow(
            min_normal * (1.0 - 0.75 * 2f64.powi(-24)),
            RoundingMode::NearestEven,
        );
        assert_eq!(r, 0x0080_0000);
        assert!(flags.inexact && flags.underflow, "{flags:?}");
        // 2^-126 * (1 - 0.25 * 2^-24) rounds to 2^-126 either way: not tiny.
        let (r, flags) = narrow(
            min_normal * (1.0 - 0.25 * 2f64.powi(-24)),
            RoundingMode::NearestEven,
        );
        assert_eq!(r, 0x0080_0000);
        assert!(flags.inexact && !flags.underflow, "{flags:?}");
        // Upward rounding carries both roundings to 2^-126: not tiny.
        let (r, flags) = narrow(
            min_normal * (1.0 - 0.75 * 2f64.powi(-24)),
            RoundingMode::TowardPositive,
        );
        assert_eq!(r, 0x0080_0000);
        assert!(flags.inexact && !flags.underflow, "{flags:?}");
    }

    #[test]
    fn sticky_flags_distinguish_exact_subnormal_underflow_invalid_and_divzero() {
        let run = |op, a, b, ctx: &mut FpContext| {
            binop_with_context(
                op,
                Format::Single,
                NanPolicy::FirstOperand,
                DefaultNan::Negative,
                a,
                b,
                ctx,
            )
            .unwrap()
        };
        let mut ctx = FpContext::default();
        assert_eq!(
            run(FloatBinOp::Div, 0x00800000, 0x40000000, &mut ctx),
            0x00400000
        );
        assert_eq!(ctx.flags, FpFlags::default());
        assert_eq!(run(FloatBinOp::Div, 1, 0x40000000, &mut ctx), 0);
        assert!(ctx.flags.underflow && ctx.flags.inexact);
        assert_eq!(run(FloatBinOp::Div, 0x3f800000, 0, &mut ctx), 0x7f800000);
        assert!(ctx.flags.divide_by_zero && !ctx.flags.invalid);
        assert_eq!(run(FloatBinOp::Div, 0, 0, &mut ctx), 0xffc00000);
        assert!(ctx.flags.invalid && ctx.flags.divide_by_zero && ctx.flags.underflow);
        let mut ctx = FpContext {
            rounding: RoundingMode::TowardPositive,
            ..Default::default()
        };
        assert_eq!(run(FloatBinOp::Div, 1, 0x40000000, &mut ctx), 1);
        assert!(ctx.flags.underflow && ctx.flags.inexact);
        ctx.flags = FpFlags::default();
        let _ = run(FloatBinOp::Add, 0x7f800001, 0x3f800000, &mut ctx);
        assert!(ctx.flags.invalid);
        ctx.flags = FpFlags::default();
        let _ = run(FloatBinOp::Add, 0x7fc00001, 0x3f800000, &mut ctx);
        assert_eq!(ctx.flags, FpFlags::default());
    }

    #[test]
    fn explicit_rounding_applies_to_float_conversion_integer_conversion_and_sqrt() {
        let mut ctx = FpContext {
            rounding: RoundingMode::TowardPositive,
            ..Default::default()
        };
        // 2^24 + 1 is precisely halfway between binary32 integers.
        assert_eq!(
            int_to_float_with_context(Format::Single, 16_777_217, &mut ctx),
            Some(0x4b800001)
        );
        assert!(ctx.flags.inexact);
        ctx.flags = FpFlags::default();
        assert_eq!(
            convert_with_context(Format::Double, Format::Single, 0x3ff0000010000000, &mut ctx),
            Some(0x3f800001)
        );
        assert!(ctx.flags.inexact);
        ctx.flags = FpFlags::default();
        assert_eq!(
            sqrt_with_context(Format::Single, DefaultNan::Negative, 0x40000000, &mut ctx),
            Some(0x3fb504f4)
        );
        assert!(ctx.flags.inexact);
        ctx.rounding = RoundingMode::TowardNegative;
        assert_eq!(
            sqrt_with_context(Format::Single, DefaultNan::Negative, 0x40000000, &mut ctx),
            Some(0x3fb504f3)
        );
        assert_eq!(
            sqrt_with_context(Format::X87, DefaultNan::Negative, 0, &mut ctx),
            Some(0)
        );
    }

    use super::*;

    const ADD: FloatBinOp = FloatBinOp::Add;

    fn f32_bits(v: f32) -> u128 {
        u128::from(v.to_bits())
    }

    fn f64_bits(v: f64) -> u128 {
        u128::from(v.to_bits())
    }

    fn run32(op: FloatBinOp, a: u32, b: u32) -> u32 {
        binop(
            op,
            Format::Single,
            NanPolicy::FirstOperand,
            DefaultNan::Negative,
            u128::from(a),
            u128::from(b),
        ) as u32
    }

    fn run64(op: FloatBinOp, a: u64, b: u64) -> u64 {
        binop(
            op,
            Format::Double,
            NanPolicy::FirstOperand,
            DefaultNan::Negative,
            u128::from(a),
            u128::from(b),
        ) as u64
    }

    /// A small deterministic generator (SplitMix64): the tests need
    /// reproducible pseudo-random bit patterns, not entropy.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        /// A pattern biased toward the edge cases: tiny/huge exponents,
        /// subnormals, zeros, and operands close in magnitude.
        fn bits64(&mut self) -> u64 {
            let r = self.next();
            match r % 8 {
                0 => r.rotate_left(17) & 0x800f_ffff_ffff_ffff, // subnormal
                1 => r.rotate_left(9) & 0xffff_ffff_ffff_ffff & !(0x7ffu64 << 52), // exp 0
                2 => (r.rotate_left(5) & 0x800f_ffff_ffff_ffff) | (0x3fe_u64 << 52),
                3 => (r.rotate_left(5) & 0x800f_ffff_ffff_ffff) | (0x3ff_u64 << 52),
                4 if r & 0x100 != 0 => (r & 1) << 63, // +0 / -0
                _ => r.rotate_left(3),
            }
        }

        fn bits32(&mut self) -> u32 {
            let r = self.next();
            match r % 8 {
                0 => (r >> 7) as u32 & 0x807f_ffff,
                1 => (r >> 11) as u32 & !(0xffu32 << 23),
                2 => ((r >> 5) as u32 & 0x807f_ffff) | (0x7e << 23),
                3 => ((r >> 5) as u32 & 0x807f_ffff) | (0x7f << 23),
                4 if r & 0x100 != 0 => ((r & 1) as u32) << 31, // +0 / -0
                _ => (r >> 13) as u32,
            }
        }
    }

    /// The host's own IEEE 754 arithmetic is an independent oracle for
    /// every *non-NaN* result: IEEE 754 fixes those bit for bit. NaN results
    /// are exactly what the host does not fix, so they are not compared.
    #[test]
    fn single_arithmetic_matches_ieee_for_every_non_nan_result() {
        let mut rng = Rng(1);
        for _ in 0..400_000 {
            let (a, b) = (rng.bits32(), rng.bits32());
            let (fa, fb) = (f32::from_bits(a), f32::from_bits(b));
            if fa.is_nan() || fb.is_nan() {
                continue;
            }
            for (op, want) in [
                (FloatBinOp::Add, fa + fb),
                (FloatBinOp::Sub, fa - fb),
                (FloatBinOp::Mul, fa * fb),
                (FloatBinOp::Div, fa / fb),
            ] {
                if want.is_nan() {
                    continue;
                }
                assert_eq!(
                    run32(op, a, b),
                    want.to_bits(),
                    "{op:?} {a:#010x} {b:#010x}"
                );
            }
        }
    }

    #[test]
    fn double_arithmetic_matches_ieee_for_every_non_nan_result() {
        let mut rng = Rng(2);
        for _ in 0..400_000 {
            let (a, b) = (rng.bits64(), rng.bits64());
            let (fa, fb) = (f64::from_bits(a), f64::from_bits(b));
            if fa.is_nan() || fb.is_nan() {
                continue;
            }
            for (op, want) in [
                (FloatBinOp::Add, fa + fb),
                (FloatBinOp::Sub, fa - fb),
                (FloatBinOp::Mul, fa * fb),
                (FloatBinOp::Div, fa / fb),
            ] {
                if want.is_nan() {
                    continue;
                }
                assert_eq!(
                    run64(op, a, b),
                    want.to_bits(),
                    "{op:?} {a:#018x} {b:#018x}"
                );
            }
        }
    }

    /// `fmod` is exact, so the host's `%` is an oracle for every bit of a non-NaN result.
    #[test]
    fn remainder_matches_ieee_and_leaves_nan_to_the_caller() {
        let mut rng = Rng(3);
        for _ in 0..200_000 {
            let (a, b) = (rng.bits32(), rng.bits32());
            let want = f32::from_bits(a) % f32::from_bits(b);
            assert_eq!(
                remainder(Format::Single, u128::from(a), u128::from(b)),
                (!want.is_nan()).then(|| f32_bits(want)),
                "{a:#010x} {b:#010x}"
            );
            let (a, b) = (rng.bits64(), rng.bits64());
            let want = f64::from_bits(a) % f64::from_bits(b);
            assert_eq!(
                remainder(Format::Double, u128::from(a), u128::from(b)),
                (!want.is_nan()).then(|| f64_bits(want)),
                "{a:#018x} {b:#018x}"
            );
        }
    }

    /// Random operands, half of them with an addend near the product so that
    /// the sum cancels; the host's `mul_add` is the oracle.
    const POWER: (NanPolicy, DefaultNan) = (NanPolicy::FirstOperand, DefaultNan::Positive);

    /// Figure 19-24 of the z/Architecture Principles of Operation.
    #[test]
    fn fused_multiply_add_prefers_a_signaling_nan_and_an_invalid_product() {
        let nans = (NanPolicy::SignalingFirst, DefaultNan::Positive);
        let run = |abc| fused_multiply_add(Format::Single, Format::Single, nans, abc).unwrap();
        let (one, inf) = (0x3f80_0000, 0x7f80_0000);
        let (qb, qc, sc) = (0x7fc0_0001, 0xffc0_0002, 0x7f80_0003);
        assert_eq!(run([one, qb, qc]), qb);
        assert_eq!(run([one, qb, sc]), 0x7fc0_0003);
        assert_eq!(run([inf, 0, qc]), 0x7fc0_0000);
    }

    #[test]
    fn fused_multiply_add_matches_ieee_for_every_non_nan_result() {
        let run = |fmt, abc| fused_multiply_add(fmt, fmt, POWER, abc).unwrap();
        let mut rng = Rng(11);
        for i in 0..400_000 {
            let (a, b, r) = (rng.bits32(), rng.bits32(), rng.bits32());
            let near = (f32::from_bits(a) * f32::from_bits(b)).to_bits();
            let c = if i % 2 == 0 {
                r
            } else {
                near ^ 0x8000_0000 ^ (r & 3)
            };
            let want = f32::from_bits(a).mul_add(f32::from_bits(b), f32::from_bits(c));
            if !want.is_nan() {
                let got = run(Format::Single, [a, b, c].map(u128::from));
                assert_eq!(got as u32, want.to_bits(), "{a:#x} {b:#x} {c:#x}");
            }
            let (a, b, r) = (rng.bits64(), rng.bits64(), rng.bits64());
            let near = (f64::from_bits(a) * f64::from_bits(b)).to_bits();
            let c = if i % 2 == 0 {
                r
            } else {
                near ^ (1 << 63) ^ (r & 3)
            };
            let want = f64::from_bits(a).mul_add(f64::from_bits(b), f64::from_bits(c));
            if !want.is_nan() {
                let got = run(Format::Double, [a, b, c].map(u128::from));
                assert_eq!(got as u64, want.to_bits(), "{a:#x} {b:#x} {c:#x}");
            }
        }
    }

    #[test]
    fn fused_multiply_add_narrows_once_and_orders_nans() {
        let d = |v: f64| f64_bits(v);
        let run = |abc| fused_multiply_add(Format::Double, Format::Single, POWER, abc).unwrap();
        // 1 + 2^-24 + 2^-60: rounding to double first loses 2^-60 and then
        // ties to 1.0; one rounding goes up.
        let one_and_half_ulp = d(1.0 + 2f64.powi(-24));
        assert_eq!(
            run([d(2f64.powi(-30)), d(2f64.powi(-30)), one_and_half_ulp]),
            0x3f80_0001
        );
        let (qa, qc) = (0x7ff8_0000_2000_0000u128, 0xfff8_0000_4000_0000u128);
        assert_eq!(run([qa, d(1.0), qc]), 0x7fc0_0001);
        assert_eq!(run([d(1.0), qa, qc]), 0xffc0_0002);
        assert_eq!(run([d(f64::INFINITY), d(0.0), d(1.0)]), 0x7fc0_0000);
        assert_eq!(run([d(-1.0), d(0.0), d(-0.0)]), 0x8000_0000);
        assert_eq!(run([d(1.0), d(1.0), d(-1.0)]), 0);
    }

    #[test]
    fn sqrt_matches_ieee_for_every_non_nan_result() {
        let mut rng = Rng(3);
        for _ in 0..200_000 {
            let a = rng.bits64();
            let want = f64::from_bits(a).sqrt();
            if !want.is_nan() {
                let got = sqrt(Format::Double, DefaultNan::Negative, u128::from(a)) as u64;
                assert_eq!(got, want.to_bits(), "sqrt {a:#018x}");
            }
            let a = rng.bits32();
            let want = f32::from_bits(a).sqrt();
            if !want.is_nan() {
                let got = sqrt(Format::Single, DefaultNan::Negative, u128::from(a)) as u32;
                assert_eq!(got, want.to_bits(), "sqrtf {a:#010x}");
            }
        }
    }

    #[test]
    fn precision_changes_match_ieee() {
        let mut rng = Rng(4);
        for _ in 0..200_000 {
            let a = rng.bits64();
            let d = f64::from_bits(a);
            if !d.is_nan() {
                let got = convert(Format::Double, Format::Single, u128::from(a)) as u32;
                assert_eq!(got, (d as f32).to_bits(), "f64->f32 {a:#018x}");
            }
            let s = rng.bits32();
            let f = f32::from_bits(s);
            if !f.is_nan() {
                let got = convert(Format::Single, Format::Double, u128::from(s)) as u64;
                assert_eq!(got, (f as f64).to_bits(), "f32->f64 {s:#010x}");
            }
        }
    }

    #[test]
    fn integer_conversions_match_ieee() {
        let mut rng = Rng(5);
        for _ in 0..200_000 {
            let i =
                (rng.next() >> (rng.next() % 64)) as i64 * if rng.next() & 1 == 0 { 1 } else { -1 };
            assert_eq!(
                int_to_float(Format::Double, i) as u64,
                (i as f64).to_bits(),
                "i64->f64 {i}"
            );
            assert_eq!(
                int_to_float(Format::Single, i) as u32,
                (i as f32).to_bits(),
                "i64->f32 {i}"
            );
            let a = rng.bits64();
            let d = f64::from_bits(a);
            if !d.is_nan() {
                // `as i64` saturates; "out of range" is the same boundary.
                let want = match float_to_int(Format::Double, u128::from(a), 8) {
                    Truncated::Value(v) => v,
                    Truncated::OutOfRange { negative: true } => i64::MIN,
                    Truncated::OutOfRange { negative: false } => i64::MAX,
                    Truncated::Nan => unreachable!(),
                };
                assert_eq!(want, d as i64, "{a:#x}");
            }
        }
    }

    #[test]
    fn rounding_to_integral_matches_ieee() {
        let mut rng = Rng(6);
        for _ in 0..200_000 {
            // Every other value is a multiple of a half: a tie, or integral.
            let r = rng.bits64();
            let a = if r % 2 == 0 {
                r
            } else {
                ((r as i32 >> 8) as f64 / 2.0).to_bits()
            };
            let d = f64::from_bits(a);
            if d.is_nan() {
                continue;
            }
            for (mode, want) in [
                (IntegralRound::Ceil, d.ceil()),
                (IntegralRound::Floor, d.floor()),
                (IntegralRound::Nearest, d.round()),
                (IntegralRound::NearestEven, d.round_ties_even()),
                (IntegralRound::Truncate, d.trunc()),
            ] {
                assert_eq!(
                    round_integral(Format::Double, mode, u128::from(a)) as u64,
                    want.to_bits(),
                    "{mode:?} {a:#018x}"
                );
            }
        }
    }

    /// binary16 has only 65536 patterns, so check it exhaustively against the
    /// binary64 computation it must agree with (a half result is the correctly
    /// rounded value of the exact one, and `f64` holds a half-precision sum
    /// exactly).
    #[test]
    fn half_round_trips_through_double_for_every_pattern() {
        for bits in 0u128..=0xffff {
            let wide = convert(Format::Half, Format::Double, bits);
            let back = convert(Format::Double, Format::Half, wide);
            if is_nan(Format::Half, bits) {
                assert_eq!(back, bits | 0x0200, "NaN {bits:#06x}");
            } else {
                assert_eq!(back, bits, "{bits:#06x}");
            }
        }
        // Spot values.
        assert_eq!(convert(Format::Half, Format::Single, 0x3e00), f32_bits(1.5));
        assert_eq!(
            convert(Format::Single, Format::Half, f32_bits(65520.0)),
            0x7c00
        );
        assert_eq!(
            convert(Format::Single, Format::Half, f32_bits(65519.0)),
            0x7bff
        );
    }

    #[test]
    fn x87_tininess_uses_the_precision_control_significand() {
        // 2^-16382 * (1 - 2^-30): exact at 64 bits and below the smallest
        // normal, but under single precision control it rounds up to
        // exactly 2^-16382, so it is not tiny and must not raise UE.
        let (m, e) = ((1u128 << 30) - 1, -16382 - 30);
        let mut ctx = FpContext {
            x87_precision: X87Precision::Single,
            ..Default::default()
        };
        let bits = round_pack_context(Format::X87, false, e, m, &mut ctx);
        assert_eq!(bits, (1u128 << 64) | (1u128 << 63));
        assert!(ctx.flags.inexact);
        assert!(!ctx.flags.underflow);
        // Control: at full extended precision the same value is exact.
        let mut ctx = FpContext::default();
        round_pack_context(Format::X87, false, e, m, &mut ctx);
        assert!(!ctx.flags.inexact && !ctx.flags.underflow);
    }

    #[test]
    fn x87_context_conversions_do_not_double_round_or_lose_integer_bits() {
        let x = |exp: u128, sig: u128| (exp << 64) | sig;
        // 1 + 2^-53 + 2^-63: above the binary64 halfway point by one x87 ulp.
        let just_above = x(0x3fff, 0x8000_0000_0000_0401);
        let halfway = x(0x3fff, 0x8000_0000_0000_0400);
        for (mode, half, above) in [
            (
                RoundingMode::NearestEven,
                0x3ff0_0000_0000_0000,
                0x3ff0_0000_0000_0001,
            ),
            (
                RoundingMode::TowardNegative,
                0x3ff0_0000_0000_0000,
                0x3ff0_0000_0000_0000,
            ),
            (
                RoundingMode::TowardPositive,
                0x3ff0_0000_0000_0001,
                0x3ff0_0000_0000_0001,
            ),
            (
                RoundingMode::TowardZero,
                0x3ff0_0000_0000_0000,
                0x3ff0_0000_0000_0000,
            ),
        ] {
            let mut ctx = FpContext {
                rounding: mode,
                ..Default::default()
            };
            assert_eq!(
                convert_with_context(Format::X87, Format::Double, halfway, &mut ctx),
                Some(half)
            );
            assert!(ctx.flags.inexact);
            ctx.flags = FpFlags::default();
            assert_eq!(
                convert_with_context(Format::X87, Format::Double, just_above, &mut ctx),
                Some(above)
            );
            assert!(ctx.flags.inexact);
            ctx.flags = FpFlags::default();
            assert_eq!(
                uint_to_float_with_context(Format::X87, u64::MAX, &mut ctx),
                Some(x(0x403e, u64::MAX as u128))
            );
            assert_eq!(
                int_to_float_with_context(Format::X87, i64::MIN, &mut ctx),
                Some(x(0xc03e, 0x8000_0000_0000_0000))
            );
            assert_eq!(
                convert_with_context(Format::Double, Format::X87, 0x3ff0_0000_0000_0001, &mut ctx),
                Some(x(0x3fff, 0x8000_0000_0000_0800))
            );
            assert_eq!(ctx.flags, FpFlags::default());
        }
    }

    #[test]
    fn x87_context_conversion_refuses_unnormals_transactionally() {
        let mut ctx = FpContext::default();
        ctx.flags.inexact = true;
        let before = ctx;
        let invalid_encoding = (0x3fffu128 << 64) | 1;
        assert_eq!(
            convert_with_context(Format::X87, Format::Double, invalid_encoding, &mut ctx),
            None
        );
        assert_eq!(ctx, before);
    }

    #[test]
    fn x87_full_significand_and_exponent_arithmetic() {
        let x = |exp: u128, sig: u128| (exp << 64) | sig;
        let one = x(0x3fff, 0x8000000000000000);
        let one_ulp = x(0x3fc0, 0x8000000000000000); // 2^-63
        let three = x(0x4000, 0xc000000000000000);
        let two = x(0x4000, 0x8000000000000000);
        let mut ctx = FpContext::default();
        let run = |op, a, b, ctx: &mut FpContext| {
            binop_with_context(
                op,
                Format::X87,
                NanPolicy::FirstOperand,
                DefaultNan::Negative,
                a,
                b,
                ctx,
            )
            .unwrap()
        };
        assert_eq!(run(FloatBinOp::Add, one, one_ulp, &mut ctx), one + 1);
        assert_eq!(run(FloatBinOp::Sub, one + 1, one, &mut ctx), one_ulp);
        assert_eq!(run(FloatBinOp::Mul, one + 1, two, &mut ctx), two + 1);
        let huge = x(0x5000, 0x8000000000000000);
        assert_eq!(run(FloatBinOp::Mul, huge, two, &mut ctx), huge + (1 << 64));
        assert_eq!(run(FloatBinOp::Div, huge, huge, &mut ctx), one);
        assert_eq!(ctx.flags, FpFlags::default());
        assert_eq!(
            run(FloatBinOp::Div, one, three, &mut ctx),
            x(0x3ffd, 0xaaaaaaaaaaaaaaab)
        );
        assert!(ctx.flags.inexact);
        ctx.rounding = RoundingMode::TowardZero;
        assert_eq!(
            run(FloatBinOp::Div, one, three, &mut ctx),
            x(0x3ffd, 0xaaaaaaaaaaaaaaaa)
        );
        assert_eq!(
            sqrt_with_context(Format::X87, DefaultNan::Negative, two, &mut ctx),
            Some(x(0x3fff, 0xb504f333f9de6484))
        );
        ctx.rounding = RoundingMode::TowardPositive;
        assert_eq!(
            sqrt_with_context(Format::X87, DefaultNan::Negative, two, &mut ctx),
            Some(x(0x3fff, 0xb504f333f9de6485))
        );
        ctx.flags = FpFlags::default();
        let _ = run(FloatBinOp::Add, (0x3fff_u128 << 64) | 1, one, &mut ctx);
        assert!(ctx.flags.invalid);
    }

    #[test]
    fn x87_round_trips_and_decodes_known_values() {
        // 1.0 is the integer bit alone at exponent 16383.
        let one = convert(Format::Double, Format::X87, f64_bits(1.0));
        assert_eq!(one, (0x3fffu128 << 64) | (1u128 << 63));
        assert_eq!(
            convert(Format::Double, Format::X87, f64_bits(-0.0)) >> 79,
            1
        );
        for v in [
            1.0,
            -2.5,
            0.1,
            1e300,
            -1e-300,
            f64::MIN_POSITIVE,
            f64::from_bits(1),
            f64::MAX,
            0.0,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            let x = convert(Format::Double, Format::X87, f64_bits(v));
            assert_eq!(
                convert(Format::X87, Format::Double, x) as u64,
                v.to_bits(),
                "{v:e}"
            );
        }
        let nan_x = convert(Format::Double, Format::X87, f64_bits(f64::NAN));
        assert!(is_nan(Format::X87, nan_x));
        // x87 comparison is exact: two extended values one ulp apart differ
        // even though both round to the same binary64.
        let a = (0x3fffu128 << 64) | (1u128 << 63);
        let b = a + 1;
        assert_eq!(
            convert(Format::X87, Format::Double, a),
            convert(Format::X87, Format::Double, b)
        );
        assert_eq!(
            binop(
                FloatBinOp::Less,
                Format::X87,
                NanPolicy::FirstOperand,
                DefaultNan::Negative,
                a,
                b
            ),
            1
        );
    }

    /// The guest's NaN rule is the guest's: an invalid operation returns the
    /// default NaN of its architecture whatever the host would produce.
    #[test]
    fn invalid_operations_yield_the_guest_default_nan() {
        let inf = f32_bits(f32::INFINITY);
        let zero = f32_bits(0.0);
        let neg = f32_bits(-1.0);
        for (dn, want) in [
            (DefaultNan::Negative, 0xffc0_0000u128),
            (DefaultNan::Positive, 0x7fc0_0000),
            (DefaultNan::LegacyMips, 0x7fbf_ffff),
            (DefaultNan::AllOnes, 0x7fff_ffff),
            (DefaultNan::PaRisc, 0x7fa0_0000),
        ] {
            let run = |op, a, b| binop(op, Format::Single, NanPolicy::FirstOperand, dn, a, b);
            assert_eq!(run(FloatBinOp::Sub, inf, inf), want, "inf - inf");
            assert_eq!(
                run(ADD, inf, f32_bits(f32::NEG_INFINITY)),
                want,
                "inf + -inf"
            );
            assert_eq!(run(FloatBinOp::Mul, zero, inf), want, "0 * inf");
            assert_eq!(run(FloatBinOp::Div, zero, zero), want, "0 / 0");
            assert_eq!(run(FloatBinOp::Div, inf, inf), want, "inf / inf");
            assert_eq!(sqrt(Format::Single, dn, neg), want, "sqrt(-1)");
        }
        // Half, double and x87 follow the same rule at their own width.
        let d = |dn| {
            binop(
                FloatBinOp::Sub,
                Format::Double,
                NanPolicy::FirstOperand,
                dn,
                f64_bits(f64::INFINITY),
                f64_bits(f64::INFINITY),
            )
        };
        assert_eq!(d(DefaultNan::Negative), 0xfff8_0000_0000_0000);
        assert_eq!(d(DefaultNan::Positive), 0x7ff8_0000_0000_0000);
        assert_eq!(d(DefaultNan::LegacyMips), 0x7ff7_ffff_ffff_ffff);
        assert_eq!(d(DefaultNan::PaRisc), 0x7ff4_0000_0000_0000);
        let h = binop(
            FloatBinOp::Sub,
            Format::Half,
            NanPolicy::FirstOperand,
            DefaultNan::Negative,
            0x7c00,
            0x7c00,
        );
        assert_eq!(h, 0xfe00);
    }

    #[test]
    fn nan_conversion_keeps_sign_and_top_payload_and_quiets() {
        // sNaN f32 with payload 1 -> f64: payload shifts up, quiet bit set.
        let s = u128::from(0x7fa0_0001u32);
        assert_eq!(
            convert(Format::Single, Format::Double, s),
            0x7ff4_0000_2000_0000u128 | (1u128 << 51)
        );
        // f64 -> f32 keeps the top 23 payload bits and sets the quiet bit.
        let d = u128::from(0xfff0_0000_2000_0001u64);
        assert_eq!(convert(Format::Double, Format::Single, d), 0xffc0_0001);
    }

    #[test]
    fn float_to_int_reports_range_by_output_width() {
        let t = |v: f64, bytes| float_to_int(Format::Double, f64_bits(v), bytes);
        assert_eq!(t(f64::NAN, 4), Truncated::Nan);
        assert_eq!(
            t(f64::INFINITY, 8),
            Truncated::OutOfRange { negative: false }
        );
        assert_eq!(
            t(f64::NEG_INFINITY, 8),
            Truncated::OutOfRange { negative: true }
        );
        assert_eq!(t(1e30, 8), Truncated::OutOfRange { negative: false });
        // The i64 boundary: -2^63 fits, 2^63 does not.
        assert_eq!(t(-9.223372036854775808e18, 8), Truncated::Value(i64::MIN));
        assert_eq!(
            t(9.223372036854775808e18, 8),
            Truncated::OutOfRange { negative: false }
        );
        // The i32 boundary: -2^31 fits, 2^31 does not, 2^31 - 1 fits.
        assert_eq!(t(-2147483648.0, 4), Truncated::Value(i64::from(i32::MIN)));
        assert_eq!(
            t(2147483648.0, 4),
            Truncated::OutOfRange { negative: false }
        );
        assert_eq!(t(2147483647.9, 4), Truncated::Value(i64::from(i32::MAX)));
        assert_eq!(t(-2147483648.9, 4), Truncated::Value(i64::from(i32::MIN)));
        assert_eq!(
            t(-2147483649.0, 4),
            Truncated::OutOfRange { negative: true }
        );
        // Fractions truncate toward zero; -0.9 is 0, not out of range.
        assert_eq!(t(-2.9, 4), Truncated::Value(-2));
        assert_eq!(t(-0.9, 4), Truncated::Value(0));
        assert_eq!(float_to_int(Format::Half, 0xc300, 2), Truncated::Value(-3));
        // 3e9 fits eight bytes and not four.
        assert_eq!(t(3e9, 8), Truncated::Value(3_000_000_000));
        assert_eq!(t(3e9, 4), Truncated::OutOfRange { negative: false });
        assert_eq!(
            float_to_int(Format::Half, 0x7bff, 1),
            Truncated::OutOfRange { negative: false }
        );
    }

    /// Signed zero is the corner a random generator reaches least and a wrong
    /// round-to-nearest rule gets wrong first. Expected bits are written out
    /// from IEEE 754-2019 6.3 and 5.4, not taken from the host.
    #[test]
    fn signed_zero_arithmetic_is_ieee() {
        let (pz, nz) = (0.0f64.to_bits(), (-0.0f64).to_bits());
        let (one, neg1) = (1.0f64.to_bits(), (-1.0f64).to_bits());
        let (pinf, ninf) = (f64::INFINITY.to_bits(), f64::NEG_INFINITY.to_bits());
        let cases: [(FloatBinOp, u64, u64, u64); 16] = [
            (FloatBinOp::Add, pz, nz, pz), // +0 + -0 = +0
            (FloatBinOp::Add, nz, pz, pz),
            (FloatBinOp::Add, nz, nz, nz), // -0 + -0 = -0
            (FloatBinOp::Add, pz, pz, pz),
            (FloatBinOp::Sub, pz, pz, pz),    // +0 - +0 = +0
            (FloatBinOp::Sub, nz, pz, nz),    // -0 - +0 = -0
            (FloatBinOp::Sub, pz, nz, pz),    // +0 - -0 = +0
            (FloatBinOp::Sub, one, one, pz),  // x - x = +0
            (FloatBinOp::Add, one, neg1, pz), // x + -x = +0
            (FloatBinOp::Mul, nz, one, nz),
            (FloatBinOp::Mul, nz, neg1, pz),
            (FloatBinOp::Mul, pz, neg1, nz),
            (FloatBinOp::Div, pz, neg1, nz),   // 0 / -1 = -0
            (FloatBinOp::Div, one, nz, ninf),  // 1 / -0 = -inf
            (FloatBinOp::Div, neg1, nz, pinf), // -1 / -0 = +inf
            (FloatBinOp::Div, one, ninf, nz),  // 1 / -inf = -0
        ];
        for (op, a, b, want) in cases {
            assert_eq!(run64(op, a, b), want, "{op:?} {a:#018x} {b:#018x}");
        }
        // Single and half: spot the sign of a zero result.
        assert_eq!(
            run32(FloatBinOp::Add, 0x8000_0000, 0x8000_0000),
            0x8000_0000
        );
        assert_eq!(run32(FloatBinOp::Add, 0x8000_0000, 0), 0);
        assert_eq!(run32(FloatBinOp::Mul, 0x8000_0000, 0xbf80_0000), 0);
        let h = |op, a: u128, b: u128| {
            binop(
                op,
                Format::Half,
                NanPolicy::FirstOperand,
                DefaultNan::Negative,
                a,
                b,
            )
        };
        assert_eq!(h(FloatBinOp::Add, 0x8000, 0x8000), 0x8000);
        assert_eq!(h(FloatBinOp::Add, 0x8000, 0), 0);
        assert_eq!(h(FloatBinOp::Sub, 0x3c00, 0x3c00), 0);
        // Square root and rounding to integral keep the sign of a zero.
        let dn = DefaultNan::Negative;
        assert_eq!(sqrt(Format::Double, dn, u128::from(nz)), u128::from(nz));
        assert_eq!(sqrt(Format::Double, dn, u128::from(pz)), u128::from(pz));
        let r = |m, v: f64| round_integral(Format::Double, m, f64_bits(v)) as u64;
        assert_eq!(r(IntegralRound::Ceil, -0.5), nz);
        assert_eq!(r(IntegralRound::Nearest, -0.4), nz);
        assert_eq!(r(IntegralRound::Floor, 0.5), pz);
        assert_eq!(r(IntegralRound::Floor, -0.0), nz);
        assert_eq!(r(IntegralRound::Ceil, -0.0), nz);
        // Against the host, over every pair of these edge values, non-NaN
        // results only.
        let edge = [
            pz,
            nz,
            one,
            neg1,
            pinf,
            ninf,
            f64::MIN_POSITIVE.to_bits(),
            1u64,
            0x8000_0000_0000_0001,
            f64::MAX.to_bits(),
            (-f64::MAX).to_bits(),
        ];
        for &a in &edge {
            for &b in &edge {
                let (x, y) = (f64::from_bits(a), f64::from_bits(b));
                for (op, want) in [
                    (FloatBinOp::Add, x + y),
                    (FloatBinOp::Sub, x - y),
                    (FloatBinOp::Mul, x * y),
                    (FloatBinOp::Div, x / y),
                ] {
                    if !want.is_nan() {
                        assert_eq!(run64(op, a, b), want.to_bits(), "{op:?} {a:#x} {b:#x}");
                    }
                }
            }
        }
    }

    // ── binary16 against an independent reference ───────────────────────────
    //
    // `f64` holds the exact sum, difference and product of two halves, and a
    // correctly rounded `f64` quotient or root rounds to the same half as the
    // true value (53 >= 2 * 11 + 2). The reference below decodes and rounds
    // halves by a different route from `softfloat` (scaling and
    // `round_ties_even`, not integer shifts).

    fn ref_half_to_f64(bits: u16) -> f64 {
        let sign = if bits >> 15 == 1 { -1.0 } else { 1.0 };
        let exp = i32::from((bits >> 10) & 0x1f);
        let frac = f64::from(bits & 0x3ff);
        let scale = |n: i32| f64::from_bits(((1023 + n) as u64) << 52);
        match exp {
            0 => sign * frac * scale(-24),
            0x1f if frac == 0.0 => sign * f64::INFINITY,
            0x1f => f64::NAN,
            _ => sign * (1024.0 + frac) * scale(exp - 15 - 10),
        }
    }

    fn ref_f64_to_half(v: f64) -> u16 {
        let sign = if v.is_sign_negative() { 0x8000u16 } else { 0 };
        let a = v.abs();
        if a.is_infinite() || a >= 65520.0 {
            return sign | 0x7c00;
        }
        if a == 0.0 {
            return sign;
        }
        let scale = |n: i32| f64::from_bits(((1023 + n) as u64) << 52);
        let e2 = ((a.to_bits() >> 52) & 0x7ff) as i32 - 1023;
        let q = e2.max(-14) - 10;
        let r = (a * scale(-q)).round_ties_even();
        let (mant, qe) = if r >= 2048.0 {
            (r / 2.0, q + 1)
        } else {
            (r, q)
        };
        let mant = mant as u32;
        if mant == 0 {
            return sign;
        }
        if mant < 1024 {
            return sign | mant as u16; // subnormal: q == -24
        }
        let biased = qe + 10 + 15;
        if biased >= 31 {
            return sign | 0x7c00;
        }
        sign | ((biased as u16) << 10) | (mant as u16 - 1024)
    }

    #[test]
    fn half_arithmetic_matches_the_independent_reference() {
        // The reference round trip is itself exact on every non-NaN half.
        for bits in 0u16..=0xffff {
            let v = ref_half_to_f64(bits);
            if !v.is_nan() {
                assert_eq!(ref_f64_to_half(v), bits, "reference {bits:#06x}");
            }
        }
        let h = |op, a: u16, b: u16| {
            binop(
                op,
                Format::Half,
                NanPolicy::FirstOperand,
                DefaultNan::Negative,
                u128::from(a),
                u128::from(b),
            ) as u16
        };
        let mut rng = Rng(7);
        for _ in 0..600_000 {
            // Bias toward the ends of the range: subnormals, near-overflow.
            let pick = |rng: &mut Rng| -> u16 {
                let r = rng.next();
                match r % 6 {
                    0 => (r >> 8) as u16 & 0x83ff,
                    1 => ((r >> 8) as u16 & 0x83ff) | 0x7800,
                    2 if r & 0x100 != 0 => ((r >> 9) as u16 & 1) << 15,
                    _ => (r >> 8) as u16,
                }
            };
            let (a, b) = (pick(&mut rng), pick(&mut rng));
            let (x, y) = (ref_half_to_f64(a), ref_half_to_f64(b));
            if x.is_nan() || y.is_nan() {
                continue;
            }
            for (op, want) in [
                (FloatBinOp::Add, x + y),
                (FloatBinOp::Sub, x - y),
                (FloatBinOp::Mul, x * y),
                (FloatBinOp::Div, x / y),
            ] {
                if want.is_nan() {
                    continue;
                }
                assert_eq!(
                    h(op, a, b),
                    ref_f64_to_half(want),
                    "{op:?} {a:#06x} {b:#06x}"
                );
            }
            let root = x.sqrt();
            if !root.is_nan() {
                let got = sqrt(Format::Half, DefaultNan::Negative, u128::from(a)) as u16;
                assert_eq!(got, ref_f64_to_half(root), "sqrt {a:#06x}");
            }
        }
    }

    // ── f64 -> half boundaries (they replace the deleted host-helper tests) ─

    fn d2h(v: f64) -> u16 {
        convert(Format::Double, Format::Half, f64_bits(v)) as u16
    }

    #[test]
    fn double_to_half_known_values_and_boundaries() {
        assert_eq!(d2h(0.0), 0x0000);
        assert_eq!(d2h(-0.0), 0x8000);
        assert_eq!(d2h(1.0), 0x3c00);
        assert_eq!(d2h(-1.0), 0xbc00);
        assert_eq!(d2h(1.5), 0x3e00);
        assert_eq!(d2h(65504.0), 0x7bff);
        assert_eq!(d2h(2f64.powi(-14)), 0x0400);
        assert_eq!(d2h(2f64.powi(-24)), 0x0001);
        assert_eq!(d2h(1023.0 * 2f64.powi(-24)), 0x03ff);
        assert_eq!(d2h(f64::INFINITY), 0x7c00);
        assert_eq!(d2h(f64::NEG_INFINITY), 0xfc00);
        // Overflow threshold: 65520 is halfway between 65504 and 2^16.
        assert_eq!(d2h(65520.0), 0x7c00);
        assert_eq!(d2h(65519.999), 0x7bff);
        assert_eq!(d2h(-65520.0), 0xfc00);
        assert_eq!(d2h(-65519.999), 0xfbff);
        // Underflow and subnormal ties-to-even.
        let half_subnormal = 2f64.powi(-25);
        assert_eq!(d2h(half_subnormal), 0x0000);
        assert_eq!(d2h(f64::from_bits(half_subnormal.to_bits() + 1)), 0x0001);
        assert_eq!(d2h(3.0 * half_subnormal), 0x0002);
        assert_eq!(d2h(5.0 * half_subnormal), 0x0002);
        assert_eq!(d2h(-2f64.powi(-26)), 0x8000);
        assert_eq!(d2h(-f64::MIN_POSITIVE), 0x8000);
        // Subnormal-to-normal carry at 2^-14 - 2^-25.
        assert_eq!(d2h(2f64.powi(-14) - half_subnormal), 0x0400);
        assert_eq!(
            d2h(2f64.powi(-14) - half_subnormal - 2f64.powi(-26)),
            0x03ff
        );
        // Direct rounding: a value just below a tie must not be nudged onto
        // it by an intermediate binary32 (the double-rounding trap).
        let just_below_mid_even = 1.0 + 2f64.powi(-11) - 2f64.powi(-25);
        let just_below_mid_odd = (1.0 + 2f64.powi(-10)) + 2f64.powi(-11) - 2f64.powi(-25);
        assert_eq!(d2h(just_below_mid_even), 0x3c00);
        assert_eq!(d2h(just_below_mid_odd), 0x3c01);
        assert_eq!(
            convert(
                Format::Single,
                Format::Half,
                f32_bits(just_below_mid_odd as f32)
            ),
            0x3c02,
            "through binary32 first, the same value becomes the tie and rounds the other way"
        );
        // A NaN whose only payload bit is low stays a NaN.
        assert_eq!(d2h(f64::from_bits(0x7ff0_0000_0000_0001)), 0x7e00);
        assert_eq!(d2h(f64::from_bits(0xfff0_0000_0000_0001)), 0xfe00);
    }

    /// 0.1 + 0.2 is the classic: neither operand is exact and the sum rounds
    /// up to 0.30000000000000004, not to the double nearest 0.3.
    #[test]
    fn point_one_plus_point_two() {
        assert_eq!(
            run64(ADD, 0x3fb9_9999_9999_999a, 0x3fc9_9999_9999_999a),
            0x3fd3_3333_3333_3334
        );
        assert_eq!(
            run64(ADD, 0x3fb9_9999_9999_999a, 0x3fc9_9999_9999_999a),
            (0.1f64 + 0.2f64).to_bits()
        );
        assert_ne!(0x3fd3_3333_3333_3334, 0.3f64.to_bits());
        assert_eq!(run32(ADD, 0x3dcc_cccd, 0x3e4c_cccd), 0x3e99_999a);
    }

    /// Int-to-float into a narrow format used to round twice (i64 -> f64 ->
    /// f32). 2^53 + 2^29 + 1 is just above the f32 tie after the first
    /// rounding drops the +1, so the double rounding lands one ulp low.
    #[test]
    fn int_to_single_rounds_once() {
        let i = (1i64 << 53) + (1i64 << 29) + 1;
        let once = int_to_float(Format::Single, i) as u32;
        assert_eq!(once, (i as f32).to_bits());
        let twice = ((i as f64) as f32).to_bits();
        // The oracle itself says the two-step route is wrong for this input.
        assert_ne!(once, twice);
    }
}

#[cfg(test)]
mod ppc_single_format_tests {
    use super::{ppc_double_from_single, ppc_single_from_double};

    #[test]
    fn loads_and_stores_move_bits_without_conversion() {
        // A signaling NaN stays signaling both ways.
        assert_eq!(ppc_double_from_single(0x7f80_0001), 0x7ff0_0000_2000_0000);
        assert_eq!(ppc_single_from_double(0x7ff0_0000_2000_0000), 0x7f80_0001);
        // Every single survives the round trip, denormals included.
        for word in [
            0,
            0x8000_0000,
            1,
            0x007f_ffff,
            0x0080_0000,
            0x3f80_0000,
            0xff80_0000,
        ] {
            assert_eq!(ppc_single_from_double(ppc_double_from_single(word)), word);
        }
        // Extra fraction bits are dropped, not rounded.
        assert_eq!(ppc_single_from_double(0x3ff0_0000_1fff_ffff), 0x3f80_0000);
        // Below the smallest single denormal (2^-149): a signed zero.
        assert_eq!(ppc_single_from_double(0xb690_0000_0000_0000), 0x8000_0000);
    }
}
