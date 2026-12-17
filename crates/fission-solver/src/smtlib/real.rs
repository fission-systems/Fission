//! Exact rational literals and their correctly rounded floating-point value.
//!
//! SMT-LIB writes `((_ to_fp 8 24) RNE 0.1)` and `(/ 1.0 3.0)`: the Real is
//! an exact rational, rounded once to the target format under the named
//! mode. Nothing here goes through a host float. The arithmetic is a small
//! unsigned big integer (no dependency), bounded so that a hostile literal
//! cannot ask for unbounded work.

use std::cmp::Ordering;

/// Largest numerator or denominator, in bits, a literal may have.
pub(super) const MAX_LITERAL_BITS: usize = 4096;

/// An unsigned integer, little-endian 64-bit limbs, no trailing zero limb.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Big(Vec<u64>);

impl Big {
    pub(super) fn from_u64(x: u64) -> Self {
        Big(if x == 0 { vec![] } else { vec![x] })
    }

    pub(super) fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    fn trim(mut self) -> Self {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
        self
    }

    pub(super) fn bit_len(&self) -> usize {
        match self.0.last() {
            None => 0,
            Some(top) => self.0.len() * 64 - top.leading_zeros() as usize,
        }
    }

    fn bit(&self, i: usize) -> bool {
        self.0
            .get(i / 64)
            .is_some_and(|limb| limb >> (i % 64) & 1 == 1)
    }

    /// `self * m + a`.
    pub(super) fn mul_small_add(&self, m: u64, a: u64) -> Self {
        let mut carry = u128::from(a);
        let mut out = Vec::with_capacity(self.0.len() + 1);
        for &limb in &self.0 {
            let v = u128::from(limb) * u128::from(m) + carry;
            out.push(v as u64);
            carry = v >> 64;
        }
        out.push(carry as u64);
        Big(out).trim()
    }

    pub(super) fn shl(&self, n: usize) -> Self {
        if self.is_zero() {
            return self.clone();
        }
        let (limbs, bits) = (n / 64, n % 64);
        let mut out = vec![0u64; limbs];
        let mut carry = 0u64;
        for &limb in &self.0 {
            if bits == 0 {
                out.push(limb);
            } else {
                out.push(limb << bits | carry);
                carry = limb >> (64 - bits);
            }
        }
        out.push(carry);
        Big(out).trim()
    }

    pub(super) fn mul(&self, other: &Big) -> Big {
        let mut out = vec![0u64; self.0.len() + other.0.len()];
        for (i, &a) in self.0.iter().enumerate() {
            let mut carry = 0u128;
            for (j, &b) in other.0.iter().enumerate() {
                let v = u128::from(a) * u128::from(b) + u128::from(out[i + j]) + carry;
                out[i + j] = v as u64;
                carry = v >> 64;
            }
            out[i + other.0.len()] = carry as u64;
        }
        Big(out).trim()
    }

    pub(super) fn add(&self, other: &Big) -> Big {
        let mut out = Vec::with_capacity(self.0.len().max(other.0.len()) + 1);
        let mut carry = false;
        for i in 0..self.0.len().max(other.0.len()) {
            let (v, c1) = self
                .0
                .get(i)
                .copied()
                .unwrap_or(0)
                .overflowing_add(other.0.get(i).copied().unwrap_or(0));
            let (v, c2) = v.overflowing_add(u64::from(carry));
            out.push(v);
            carry = c1 || c2;
        }
        out.push(u64::from(carry));
        Big(out).trim()
    }

    /// `self - other`, which must not be negative.
    pub(super) fn sub(&self, other: &Big) -> Big {
        let mut out = self.clone();
        out.sub_assign(other);
        out
    }

    pub(super) fn cmp_big(&self, other: &Big) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }

    /// `self - other`, which must not be negative.
    fn sub_assign(&mut self, other: &Big) {
        let mut borrow = false;
        for i in 0..self.0.len() {
            let rhs = other.0.get(i).copied().unwrap_or(0);
            let (v, b1) = self.0[i].overflowing_sub(rhs);
            let (v, b2) = v.overflowing_sub(u64::from(borrow));
            self.0[i] = v;
            borrow = b1 || b2;
        }
        debug_assert!(!borrow, "Big::sub_assign underflow");
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    /// `self = self * 2 + bit`.
    fn shl1_or(&mut self, bit: bool) {
        let mut carry = u64::from(bit);
        for limb in &mut self.0 {
            let next = *limb >> 63;
            *limb = *limb << 1 | carry;
            carry = next;
        }
        if carry != 0 {
            self.0.push(carry);
        }
    }

    /// Quotient and remainder, by restoring division one bit at a time.
    pub(super) fn divrem(&self, d: &Big) -> (Big, Big) {
        assert!(!d.is_zero(), "division by zero");
        let n = self.bit_len();
        let mut quotient = vec![0u64; self.0.len()];
        let mut rem = Big(vec![]);
        for i in (0..n).rev() {
            rem.shl1_or(self.bit(i));
            if rem.cmp_big(d) != Ordering::Less {
                rem.sub_assign(d);
                quotient[i / 64] |= 1 << (i % 64);
            }
        }
        (Big(quotient).trim(), rem)
    }

    pub(super) fn to_u128(&self) -> u128 {
        debug_assert!(self.0.len() <= 2);
        self.0
            .iter()
            .enumerate()
            .fold(0, |v, (i, &limb)| v | u128::from(limb) << (64 * i))
    }
}

/// A signed exact fraction; the denominator is never zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Rational {
    pub neg: bool,
    pub num: Big,
    pub den: Big,
}

impl Rational {
    /// A decimal numeral: digits with an optional `.` and digits.
    pub(super) fn from_decimal(text: &str) -> Result<Self, String> {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let digits_ok = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        if whole.is_empty() || !digits_ok(whole) || !digits_ok(fraction) {
            return Err(format!("malformed numeral {text}"));
        }
        if text.contains('.') && fraction.is_empty() {
            return Err(format!("malformed decimal {text}"));
        }
        let mut num = Big::from_u64(0);
        let mut den = Big::from_u64(1);
        for digit in whole.bytes().chain(fraction.bytes()) {
            num = num.mul_small_add(10, u64::from(digit - b'0'));
            if num.bit_len() > MAX_LITERAL_BITS {
                return Err("real literal is too large".into());
            }
        }
        for _ in 0..fraction.len() {
            den = den.mul_small_add(10, 0);
            if den.bit_len() > MAX_LITERAL_BITS {
                return Err("real literal is too large".into());
            }
        }
        Ok(Rational {
            neg: false,
            num,
            den,
        })
    }

    pub(super) fn negated(mut self) -> Self {
        self.neg = !self.neg && !self.num.is_zero();
        self
    }

    pub(super) fn zero() -> Self {
        Rational {
            neg: false,
            num: Big::from_u64(0),
            den: Big::from_u64(1),
        }
    }

    pub(super) fn one() -> Self {
        Rational {
            neg: false,
            num: Big::from_u64(1),
            den: Big::from_u64(1),
        }
    }

    pub(super) fn is_zero(&self) -> bool {
        self.num.is_zero()
    }

    fn checked(self) -> Result<Self, String> {
        if self.num.bit_len() > MAX_LITERAL_BITS || self.den.bit_len() > MAX_LITERAL_BITS {
            return Err("real value is too large".into());
        }
        Ok(Rational {
            neg: self.neg && !self.num.is_zero(),
            ..self
        })
    }

    pub(super) fn plus(&self, other: &Rational) -> Result<Self, String> {
        let a = self.num.mul(&other.den);
        let b = other.num.mul(&self.den);
        let den = self.den.mul(&other.den);
        let (neg, num) = if self.neg == other.neg {
            (self.neg, a.add(&b))
        } else if a.cmp_big(&b) != Ordering::Less {
            (self.neg, a.sub(&b))
        } else {
            (other.neg, b.sub(&a))
        };
        Rational { neg, num, den }.checked()
    }

    pub(super) fn times(&self, other: &Rational) -> Result<Self, String> {
        Rational {
            neg: self.neg != other.neg,
            num: self.num.mul(&other.num),
            den: self.den.mul(&other.den),
        }
        .checked()
    }

    /// The order of the two values.
    pub(super) fn compare(&self, other: &Rational) -> Ordering {
        match (self.is_zero(), other.is_zero()) {
            (true, true) => return Ordering::Equal,
            (true, false) => {
                return if other.neg {
                    Ordering::Greater
                } else {
                    Ordering::Less
                }
            }
            (false, true) => {
                return if self.neg {
                    Ordering::Less
                } else {
                    Ordering::Greater
                }
            }
            _ => {}
        }
        if self.neg != other.neg {
            return if self.neg {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }
        let magnitude = self.num.mul(&other.den).cmp_big(&other.num.mul(&self.den));
        if self.neg {
            magnitude.reverse()
        } else {
            magnitude
        }
    }

    /// `self / other`.
    pub(super) fn divided_by(&self, other: &Rational) -> Result<Self, String> {
        if other.num.is_zero() {
            return Err("division by zero in a real literal".into());
        }
        let num = self.num.mul(&other.den);
        let den = self.den.mul(&other.num);
        if num.bit_len() > MAX_LITERAL_BITS || den.bit_len() > MAX_LITERAL_BITS {
            return Err("real literal is too large".into());
        }
        Ok(Rational {
            neg: self.neg != other.neg && !num.is_zero(),
            num,
            den,
        })
    }

    /// The raw bits of this value rounded to the IEEE format with `eb`
    /// exponent bits and `sb` significand bits (hidden bit included) under
    /// `mode`: 0 RNE, 1 RNA, 2 RTP, 3 RTN, 4 RTZ (anything else is RNE).
    /// Real has no negative zero, so an exact zero is `+0`; a nonzero value
    /// that rounds to zero keeps its sign.
    pub(super) fn round_to_ieee(&self, eb: u32, sb: u32, mode: u8) -> u128 {
        let p = sb as i64;
        let bias = (1i64 << (eb - 1)) - 1;
        let (emin, emax) = (1 - bias, bias);
        let sign_bit = |neg: bool| u128::from(neg) << (eb + sb - 1);
        if self.num.is_zero() {
            return 0;
        }
        // 2^e <= num/den < 2^(e+1)
        let mut e = self.num.bit_len() as i64 - self.den.bit_len() as i64;
        let below = if e >= 0 {
            self.num.cmp_big(&self.den.shl(e as usize)) == Ordering::Less
        } else {
            self.num.shl((-e) as usize).cmp_big(&self.den) == Ordering::Less
        };
        if below {
            e -= 1;
        }
        let mut exponent = e.max(emin);
        let q = exponent - (p - 1);
        let (n, d) = if q >= 0 {
            (self.num.clone(), self.den.shl(q as usize))
        } else {
            (self.num.shl((-q) as usize), self.den.clone())
        };
        let (m, rem) = n.divrem(&d);
        let mut m = m.to_u128();
        let twice = rem.shl(1);
        let half = twice.cmp_big(&d);
        let inexact = !rem.is_zero();
        let round_up = match mode {
            1 => half != Ordering::Less,
            2 => inexact && !self.neg,
            3 => inexact && self.neg,
            4 => false,
            _ => half == Ordering::Greater || (half == Ordering::Equal && m & 1 == 1),
        };
        m += u128::from(round_up);
        if m == 1u128 << p {
            m >>= 1;
            exponent += 1;
        }
        let hidden = 1u128 << (p - 1);
        if m >= hidden && exponent > emax {
            let to_infinity = match mode {
                2 => !self.neg,
                3 => self.neg,
                4 => false,
                _ => true,
            };
            let field = if to_infinity {
                (1u128 << eb) - 1
            } else {
                (1u128 << eb) - 2
            };
            let fraction = if to_infinity { 0 } else { hidden - 1 };
            return sign_bit(self.neg) | field << (p - 1) | fraction;
        }
        let (field, fraction) = if m >= hidden {
            ((exponent + bias) as u128, m - hidden)
        } else {
            (0, m)
        };
        sign_bit(self.neg) | field << (p - 1) | fraction
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(text: &str) -> Rational {
        Rational::from_decimal(text).unwrap()
    }

    #[test]
    fn big_arithmetic_agrees_with_u128() {
        let values = [
            0u128,
            1,
            2,
            3,
            10,
            u64::MAX as u128,
            1 << 64,
            (1 << 100) + 12345,
        ];
        let to_big = |v: u128| Big(vec![v as u64, (v >> 64) as u64]).trim();
        for &a in &values {
            for &b in &values {
                if b != 0 {
                    let (q, r) = to_big(a).divrem(&to_big(b));
                    assert_eq!((q.to_u128(), r.to_u128()), (a / b, a % b), "{a} / {b}");
                }
                if a.checked_mul(b).is_some() {
                    assert_eq!(to_big(a).mul(&to_big(b)).to_u128(), a * b, "{a} * {b}");
                }
                assert_eq!(to_big(a).cmp_big(&to_big(b)), a.cmp(&b));
            }
            assert_eq!(to_big(a).shl(7).to_u128(), a << 7, "{a} shl");
            assert_eq!(to_big(a).bit_len(), (128 - a.leading_zeros()) as usize);
        }
    }

    #[test]
    fn decimals_round_like_the_host_parser_in_nearest_even() {
        // The host's `parse` is correctly rounded to nearest even: an
        // independent oracle for mode 0, including subnormals and overflow.
        let texts = [
            "0.1",
            "0.2",
            "0.3",
            "3.14159265358979323846264338327950288",
            "16777217",
            "16777216.5",
            "9007199254740993",
            "0.000000000000000000000000000000000000000000001",
            "0.0000000000000000000000000000000000000000000007006492321624085354618647916449580656401309",
            "0.00000000000000000000000000000000000000000000070064923216240853546186479164495806564013",
            "340282356779733661637539395458142568447",
            "340282356779733661637539395458142568448",
            "340282366920938463463374607431768211456",
            "179769313486231580793728971405303415079934132710037826936173778980444968292764750946649017977587207096330286416692887910946555547851940402630657488671505820681908902000708383676273854845817711531764475730270069855571366959622842914819860834936475292719074168444365510704342711559699508093042880177904174497791",
            "179769313486231570814527423731704356798070567525844996598917476803157260780028538760589558632766878171540458953514382464234321326889464182768467546703537516986049910576551282076245490090389328944075868508455133942304583236903222948165808559332123348274797826204144723168738177180919299881250404026184124858368",
            "123456789.987654321",
            "0.5",
            "1.5",
            "2.5",
            "1",
            "0",
        ];
        for text in texts {
            let r = dec(text);
            let want32 = u128::from(text.parse::<f32>().unwrap().to_bits());
            let want64 = u128::from(text.parse::<f64>().unwrap().to_bits());
            assert_eq!(r.round_to_ieee(8, 24, 0), want32, "binary32 {text}");
            assert_eq!(r.round_to_ieee(11, 53, 0), want64, "binary64 {text}");
            // a negative literal is the mirror image
            let neg = dec(text).negated();
            if !r.num.is_zero() {
                assert_eq!(neg.round_to_ieee(8, 24, 0), want32 | 1 << 31, "-{text}");
            }
        }
    }

    #[test]
    fn directed_modes_bracket_the_value() {
        // 0.1 is between two binary32 neighbours; RTP/RTN pick each side,
        // RTZ the one toward zero, for both signs.
        let r = dec("0.1");
        let rne = r.round_to_ieee(8, 24, 0);
        let up = r.round_to_ieee(8, 24, 2);
        let down = r.round_to_ieee(8, 24, 3);
        assert_eq!(down + 1, up);
        assert!(rne == up || rne == down);
        assert_eq!(r.round_to_ieee(8, 24, 4), down);
        let n = r.clone().negated();
        assert_eq!(n.round_to_ieee(8, 24, 2), down | 1 << 31);
        assert_eq!(n.round_to_ieee(8, 24, 3), up | 1 << 31);
        assert_eq!(n.round_to_ieee(8, 24, 4), down | 1 << 31);
    }

    #[test]
    fn overflow_underflow_and_ties_follow_the_mode() {
        let huge = dec("340282366920938463463374607431768211456"); // 2^128
        assert_eq!(huge.round_to_ieee(8, 24, 0), 0x7f80_0000);
        assert_eq!(huge.round_to_ieee(8, 24, 4), 0x7f7f_ffff);
        assert_eq!(huge.round_to_ieee(8, 24, 2), 0x7f80_0000);
        assert_eq!(huge.round_to_ieee(8, 24, 3), 0x7f7f_ffff);
        let n = huge.clone().negated();
        assert_eq!(n.round_to_ieee(8, 24, 2), 0xff7f_ffff);
        assert_eq!(n.round_to_ieee(8, 24, 3), 0xff80_0000);
        // just above half of the smallest binary32 subnormal rounds up to it
        let tie = dec("0.00000000000000000000000000000000000000000000070064923216240853546186479164495806564013097741");
        assert_eq!(tie.round_to_ieee(8, 24, 0), 1, "just above the tie");
        assert_eq!(
            dec("0.0000000000000000000000000000000000000000000007").round_to_ieee(8, 24, 0),
            0
        );
        // a nonzero value rounding to zero keeps its sign
        assert_eq!(
            dec("0.0000000000000000000000000000000000000000000001")
                .negated()
                .round_to_ieee(8, 24, 4),
            1 << 31
        );
        // an exact zero has no sign in Real
        assert_eq!(dec("0").negated().round_to_ieee(8, 24, 3), 0);
    }

    #[test]
    fn arithmetic_and_order_are_exact() {
        let r = |n: i64, d: u64| {
            let value = Rational {
                neg: n < 0,
                num: Big::from_u64(n.unsigned_abs()),
                den: Big::from_u64(d),
            };
            value
        };
        let values: Vec<(i64, u64)> = vec![
            (0, 1),
            (1, 2),
            (-1, 2),
            (3, 7),
            (-5, 3),
            (1, 1),
            (-1, 1),
            (10, 4),
        ];
        for &(an, ad) in &values {
            for &(bn, bd) in &values {
                let (a, b) = (r(an, ad), r(bn, bd));
                let (fa, fb) = (an as f64 / ad as f64, bn as f64 / bd as f64);
                let check = |got: &Rational, want: f64, what: &str| {
                    let got_f = if got.num.is_zero() {
                        0.0
                    } else {
                        let v = got.num.to_u128() as f64 / got.den.to_u128() as f64;
                        if got.neg {
                            -v
                        } else {
                            v
                        }
                    };
                    assert!(
                        (got_f - want).abs() < 1e-12,
                        "{an}/{ad} {what} {bn}/{bd}: {got_f} vs {want}"
                    );
                    assert!(!got.neg || !got.num.is_zero(), "negative zero");
                };
                check(&a.plus(&b).unwrap(), fa + fb, "+");
                check(&a.plus(&b.clone().negated()).unwrap(), fa - fb, "-");
                check(&a.times(&b).unwrap(), fa * fb, "*");
                assert_eq!(
                    a.compare(&b),
                    fa.partial_cmp(&fb).unwrap(),
                    "{an}/{ad} vs {bn}/{bd}"
                );
            }
        }
    }

    #[test]
    fn division_is_exact() {
        let third = dec("1").divided_by(&dec("3")).unwrap();
        assert_eq!(
            third.round_to_ieee(8, 24, 0),
            u128::from((1.0f32 / 3.0).to_bits())
        );
        assert_eq!(
            third.round_to_ieee(11, 53, 0),
            u128::from((1.0f64 / 3.0).to_bits())
        );
        assert!(dec("1").divided_by(&dec("0")).is_err());
        assert!(dec("1").divided_by(&dec("0.0")).is_err());
    }

    #[test]
    fn literals_that_are_not_numerals_or_are_too_large_are_refused() {
        for bad in ["", ".5", "1.", "1.2.3", "1e5", "0x10", "-1", "a"] {
            assert!(Rational::from_decimal(bad).is_err(), "{bad:?}");
        }
        let long = "9".repeat(1300);
        assert!(Rational::from_decimal(&long).is_err());
    }
}
