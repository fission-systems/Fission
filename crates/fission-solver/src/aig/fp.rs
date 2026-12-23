//! Symbolic round-to-nearest, ties-to-even floating-point value circuits.
//! All vectors are little-endian. Exponents are signed, unbiased, and widened
//! before any arithmetic. The three low significand bits are guard/round/sticky.
use super::{const_to_bits, AigLit, AigManager, FloatLayout, FpConversion, ShiftKind};

const F: AigLit = AigLit::FALSE;
const T: AigLit = AigLit::TRUE;
// Holds both extrema of every supported format, plus normalization and
// exponent sums/differences, including when converting between formats.
const EXP_WIDTH: u32 = 19;

/// How `fp.rem` finds `A * 2^d' mod B'`; see [`AigManager::fp_rem`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RemStrategy {
    LongDivision,
    ModularExponent,
}

#[derive(Clone, Copy)]
pub(super) enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
}

struct Unpacked {
    sign: AigLit,
    exp: Vec<AigLit>,
    sig: Vec<AigLit>,
    zero: AigLit,
    infinity: AigLit,
    nan: AigLit,
    invalid: AigLit,
}

/// Little-endian flags: invalid, divide by zero, overflow, underflow, inexact.
pub(super) struct Outcome {
    pub value: Vec<AigLit>,
    pub flags: [AigLit; 5],
}

impl AigManager {
    fn fp_mode(&mut self, mode: &[AigLit], code: u64) -> AigLit {
        self.add_eq(mode, &const_to_bits(code, 3))
    }

    fn fp_increment(
        &mut self,
        mode: &[AigLit],
        sign: AigLit,
        grs: &[AigLit],
        lsb: AigLit,
    ) -> AigLit {
        let low = self.add_or(grs[0], grs[1]);
        let discarded = self.add_or(low, grs[2]);
        let tie_or_more = self.add_or(low, lsb);
        let nearest_even = self.add_and(grs[2], tie_or_more);
        let rna = self.fp_mode(mode, 1);
        let rtp = self.fp_mode(mode, 2);
        let rtn = self.fp_mode(mode, 3);
        let rtz = self.fp_mode(mode, 4);
        let plus = self.add_and(rtp, sign.not());
        let minus = self.add_and(rtn, sign);
        let directed = self.add_or(plus, minus);
        let directed = self.add_and(directed, discarded);
        let away = self.add_and(rna, grs[2]);
        let non_rne = self.fp_any(&[rna, rtp, rtn, rtz]);
        let even = self.add_and(non_rne.not(), nearest_even);
        self.fp_any(&[directed, away, even])
    }

    fn fp_mask_flags(
        &mut self,
        result: &mut Outcome,
        special: AigLit,
        invalid: AigLit,
        divzero: AigLit,
    ) {
        for f in &mut result.flags[2..] {
            *f = self.add_and(*f, special.not());
        }
        result.flags[0] = invalid;
        result.flags[1] = divzero;
    }

    fn fp_any(&mut self, bits: &[AigLit]) -> AigLit {
        bits.iter().copied().fold(F, |a, b| self.add_or(a, b))
    }

    fn fp_exp_const(_layout: FloatLayout, value: i64) -> Vec<AigLit> {
        const_to_bits(value as u64, EXP_WIDTH)
    }

    fn fp_exp_add(&mut self, a: &[AigLit], b: &[AigLit]) -> Vec<AigLit> {
        self.add_ripple_carry_adder(a, b, F)
    }

    // Normalize without losing any low bits: conditional shifts by powers of
    // two, with a matching signed exponent decrement.
    fn fp_normalize(
        &mut self,
        mut sig: Vec<AigLit>,
        mut exp: Vec<AigLit>,
    ) -> (Vec<AigLit>, Vec<AigLit>) {
        let n = sig.len();
        let mut step = 1usize;
        while step * 2 < n {
            step *= 2;
        }
        while step != 0 {
            let shift = self.fp_any(&sig[n - step..]).not();
            let mut shifted = vec![F; step];
            shifted.extend_from_slice(&sig[..n - step]);
            sig = self.mux_bits(shift, &shifted, &sig);
            let delta = const_to_bits((-(step as i64)) as u64, exp.len() as u32);
            let decreased = self.fp_exp_add(&exp, &delta);
            exp = self.mux_bits(shift, &decreased, &exp);
            step /= 2;
        }
        (sig, exp)
    }

    // A saturating right shifter that ORs every discarded bit into bit 0.
    // The exponent distance can have a different width than the significand.
    fn fp_shift_jam(&mut self, bits: &[AigLit], amount: &[AigLit]) -> Vec<AigLit> {
        let n = bits.len();
        let mut value = bits.to_vec();
        let mut stage = 0;
        while stage < amount.len() && (1usize << stage) < n {
            let k = 1usize << stage;
            let mut shifted = value[k..].to_vec();
            shifted.resize(n, F);
            let dropped = self.fp_any(&value[..k]);
            shifted[0] = self.add_or(shifted[0], dropped);
            value = self.mux_bits(amount[stage], &shifted, &value);
            stage += 1;
        }
        let too_far = self.fp_any(&amount[stage..]);
        let mut saturated = vec![F; n];
        saturated[0] = self.fp_any(&value);
        self.mux_bits(too_far, &saturated, &value)
    }

    fn fp_unpack(&mut self, bits: &[AigLit], l: FloatLayout) -> Unpacked {
        let f = l.fraction_bits as usize;
        let canonical = self.float_numeric_payload(bits);
        let raw_exp = &canonical[f..canonical.len() - 1];
        let exp_nonzero = self.fp_any(raw_exp);
        let mut sig = canonical[..f].to_vec();
        sig.push(exp_nonzero);
        let zero = self.fp_any(&sig).not();
        let exp_all_one = raw_exp.iter().copied().fold(T, |a, b| self.add_and(a, b));
        let fraction_nonzero = self.fp_any(&sig[..f]);
        let nan = self.add_float_is_nan(bits);
        let invalid = self.add_float_invalid(bits);
        let signaling = self.add_and(nan, bits[f - 1].not());
        let invalid_encoding = self.add_or(signaling, invalid);
        let nan = self.add_or(nan, invalid);
        let infinity = self.add_and(exp_all_one, fraction_nonzero.not());
        let mut effective = raw_exp.to_vec();
        effective[0] = self.add_or(effective[0], exp_nonzero.not());
        effective.resize(EXP_WIDTH as usize, F);
        let bias = (1i64 << (l.exponent_bits - 1)) - 1;
        let exp = self.fp_exp_add(&effective, &Self::fp_exp_const(l, -bias));
        let (sig, exp) = self.fp_normalize(sig, exp);
        Unpacked {
            sign: bits[bits.len() - 1],
            exp,
            sig,
            zero,
            infinity,
            nan,
            invalid: invalid_encoding,
        }
    }

    fn fp_zero(l: FloatLayout, sign: AigLit) -> Vec<AigLit> {
        let mut out = vec![F; l.width as usize];
        out[l.width as usize - 1] = sign;
        out
    }

    fn fp_inf(l: FloatLayout, sign: AigLit) -> Vec<AigLit> {
        let mut out = Self::fp_zero(l, sign);
        for bit in &mut out[l.exponent_lsb() as usize..l.width as usize - 1] {
            *bit = T;
        }
        if l.explicit_integer_bit {
            out[l.fraction_bits as usize] = T;
        }
        out
    }

    // IEEE specifies a quiet NaN result, not a unique sign/payload. A fresh
    // payload is shared by the interned operation, never fixed to canonical NaN.
    fn fp_nan(&mut self, l: FloatLayout) -> Vec<AigLit> {
        let sign = self.fresh_bits(1)[0];
        let mut out = Self::fp_inf(l, sign);
        let f = l.fraction_bits as usize;
        out[..f - 1].copy_from_slice(&self.fresh_bits(f - 1));
        out[f - 1] = T;
        out
    }

    // Input has p+4 bits: a possible carry, p significand bits, and G/R/S.
    fn fp_round_pack(
        &mut self,
        l: FloatLayout,
        sign: AigLit,
        mut sig: Vec<AigLit>,
        mut exp: Vec<AigLit>,
        mode: &[AigLit],
    ) -> Outcome {
        let p = l.fraction_bits as usize + 1;
        debug_assert_eq!(sig.len(), p + 4);
        let carry = sig[p + 3];
        let shifted = self.fp_shift_jam(&sig, &[T]);
        sig = self.mux_bits(carry, &shifted, &sig);
        let next = self.fp_exp_add(&exp, &Self::fp_exp_const(l, 1));
        exp = self.mux_bits(carry, &next, &exp);
        sig.truncate(p + 3);
        (sig, exp) = self.fp_normalize(sig, exp);
        let bias = (1i64 << (l.exponent_bits - 1)) - 1;
        let emin = Self::fp_exp_const(l, 1 - bias);
        let under = self.add_slt(&exp, &emin);
        let dist = self.add_subtracter(&emin, &exp).0;
        let shifted = self.fp_shift_jam(&sig, &dist);
        sig = self.mux_bits(under, &shifted, &sig);
        exp = self.mux_bits(under, &emin, &exp);

        let discarded = self.fp_any(&sig[..3]);
        let increment = self.fp_increment(mode, sign, &sig[..3], sig[3]);
        let mut retained = sig[3..].to_vec();
        retained.push(F);
        let rounded = self.add_ripple_carry_adder(&retained, &[], increment);
        let rounded_carry = rounded[p];
        let mantissa = self.mux_bits(rounded_carry, &rounded[1..], &rounded[..p]);
        let next = self.fp_exp_add(&exp, &Self::fp_exp_const(l, 1));
        exp = self.mux_bits(rounded_carry, &next, &exp);
        let overflow = self.add_slt(&Self::fp_exp_const(l, bias), &exp);
        let biased = self.fp_exp_add(&exp, &Self::fp_exp_const(l, bias));
        let normal = mantissa[p - 1];
        let mut out = mantissa[..p - 1].to_vec();
        if l.explicit_integer_bit {
            out.push(normal);
        }
        for &bit in &biased[..l.exponent_bits as usize] {
            out.push(self.add_and(normal, bit));
        }
        out.push(sign);
        // An all-zero input may carry an irrelevant exponent. Do not let
        // that exponent turn a zero significand into infinity.
        let nonzero = self.fp_any(&mantissa);
        let overflow = self.add_and(overflow, nonzero);
        let rtp = self.fp_mode(mode, 2);
        let rtn = self.fp_mode(mode, 3);
        let rtz = self.fp_mode(mode, 4);
        let opposite_plus = self.add_and(rtp, sign);
        let opposite_minus = self.add_and(rtn, sign.not());
        let saturate = self.fp_any(&[rtz, opposite_plus, opposite_minus]);
        let mut max = Self::fp_inf(l, sign);
        max[..l.fraction_bits as usize].fill(T);
        max[l.exponent_lsb() as usize] = F;
        let inf_or_max = self.mux_bits(saturate, &max, &Self::fp_inf(l, sign));
        let value = self.mux_bits(overflow, &inf_or_max, &out);
        let inexact = self.add_or(discarded, overflow);
        // Tininess after rounding; exact subnormals do not raise underflow.
        let underflow = self.add_and(normal.not(), discarded);
        let underflow = self.add_and(underflow, overflow.not());
        Outcome {
            value,
            flags: [F, F, overflow, underflow, inexact],
        }
    }

    fn fp_extended_sig(sig: &[AigLit]) -> Vec<AigLit> {
        let mut out = vec![F; 3];
        out.extend_from_slice(sig);
        out.push(F);
        out
    }

    pub(super) fn fp_binary(
        &mut self,
        l: FloatLayout,
        a: &[AigLit],
        b: &[AigLit],
        op: BinaryOp,
    ) -> Vec<AigLit> {
        self.fp_binary_mode(l, a, b, op, &[F; 3]).value
    }

    pub(super) fn fp_binary_mode(
        &mut self,
        l: FloatLayout,
        a: &[AigLit],
        b: &[AigLit],
        op: BinaryOp,
        mode: &[AigLit],
    ) -> Outcome {
        let a = self.fp_unpack(a, l);
        let mut b = self.fp_unpack(b, l);
        let p = l.fraction_bits as usize + 1;
        if matches!(op, BinaryOp::Sub) {
            b.sign = b.sign.not();
        }
        let sign_xor = self.add_xor(a.sign, b.sign);
        let either_nan = self.add_or(a.nan, b.nan);
        let either_inf = self.add_or(a.infinity, b.infinity);
        let either_zero = self.add_or(a.zero, b.zero);
        let (mut result, invalid, inf, zero, sign) = match op {
            BinaryOp::Add | BinaryOp::Sub => {
                let exp_lt = self.add_slt(&a.exp, &b.exp);
                let exp_eq = self.add_eq(&a.exp, &b.exp);
                let sig_lt = self.add_ult(&a.sig, &b.sig);
                let same_exp_lt = self.add_and(exp_eq, sig_lt);
                let smaller = self.add_or(exp_lt, same_exp_lt);
                // Zero is smaller than every nonzero number even when its
                // arbitrary normalization exponent happens to be greater.
                let a_zero_only = self.add_and(a.zero, b.zero.not());
                let b_zero_only = self.add_and(b.zero, a.zero.not());
                let smaller = self.add_or(smaller, a_zero_only);
                let smaller = self.add_and(smaller, b_zero_only.not());
                let big_exp = self.mux_bits(smaller, &b.exp, &a.exp);
                let small_exp = self.mux_bits(smaller, &a.exp, &b.exp);
                let big = self.mux_bits(smaller, &b.sig, &a.sig);
                let small = self.mux_bits(smaller, &a.sig, &b.sig);
                let distance = self.add_subtracter(&big_exp, &small_exp).0;
                let big = Self::fp_extended_sig(&big);
                let small = self.fp_shift_jam(&Self::fp_extended_sig(&small), &distance);
                let sum = self.fp_exp_add(&big, &small);
                let diff = self.add_subtracter(&big, &small).0;
                let sig = self.mux_bits(sign_xor, &diff, &sum);
                let sign = self.add_ite(smaller, b.sign, a.sign);
                let exact_zero = self.fp_any(&sig).not();
                let cancel = self.add_and(exact_zero, sign_xor);
                let rtn = self.fp_mode(mode, 3);
                let sign = self.add_ite(cancel, rtn, sign);
                let finite = self.fp_round_pack(l, sign, sig, big_exp, mode);
                let both_inf = self.add_and(a.infinity, b.infinity);
                let invalid = self.add_and(both_inf, sign_xor);
                let inf_sign = self.add_ite(a.infinity, a.sign, b.sign);
                (finite, invalid, either_inf, F, inf_sign)
            }
            BinaryOp::Mul => {
                let mut aa = a.sig.clone();
                aa.resize(2 * p, F);
                let product = self.add_multiplier(&aa, &b.sig);
                let mut sig = product[p - 4..].to_vec();
                let sticky = self.fp_any(&product[..p - 4]);
                sig[0] = self.add_or(sig[0], sticky);
                let exp = self.fp_exp_add(&a.exp, &b.exp);
                let finite = self.fp_round_pack(l, sign_xor, sig, exp, mode);
                let invalid = self.add_and(either_inf, either_zero);
                (finite, invalid, either_inf, either_zero, sign_xor)
            }
            BinaryOp::Div => {
                let below = self.add_ult(&a.sig, &b.sig);
                let mut numerator = vec![F; p + 2];
                numerator.extend_from_slice(&a.sig);
                numerator.push(F);
                let mut shifted = vec![F];
                shifted.extend_from_slice(&numerator[..numerator.len() - 1]);
                numerator = self.mux_bits(below, &shifted, &numerator);
                let (quotient, remainder) = self.add_udiv_urem(&numerator, &b.sig);
                let mut sig = quotient[..p + 3].to_vec();
                sig.push(F);
                let sticky = self.fp_any(&remainder);
                sig[0] = self.add_or(sig[0], sticky);
                let exp = self.add_subtracter(&a.exp, &b.exp).0;
                let lower = self.fp_exp_add(&exp, &Self::fp_exp_const(l, -1));
                let exp = self.mux_bits(below, &lower, &exp);
                let finite = self.fp_round_pack(l, sign_xor, sig, exp, mode);
                let both_inf = self.add_and(a.infinity, b.infinity);
                let both_zero = self.add_and(a.zero, b.zero);
                let invalid = self.add_or(both_inf, both_zero);
                let inf = self.add_or(a.infinity, b.zero);
                let zero = self.add_or(a.zero, b.infinity);
                (finite, invalid, inf, zero, sign_xor)
            }
        };
        result.value = self.mux_bits(zero, &Self::fp_zero(l, sign), &result.value);
        result.value = self.mux_bits(inf, &Self::fp_inf(l, sign), &result.value);
        let nan = self.add_or(either_nan, invalid);
        let nan_value = self.fp_nan(l);
        result.value = self.mux_bits(nan, &nan_value, &result.value);
        let invalid = self.fp_any(&[a.invalid, b.invalid, invalid]);
        let divzero = if matches!(op, BinaryOp::Div) {
            let excluded = self.fp_any(&[a.zero, a.infinity, either_nan]);
            self.add_and(b.zero, excluded.not())
        } else {
            F
        };
        let special = self.fp_any(&[nan, inf, zero]);
        self.fp_mask_flags(&mut result, special, invalid, divzero);
        result
    }

    /// Resize a normalized significand before the shared rounding stage.
    /// Right shifts jam all discarded bits; widening is exact.
    fn fp_resize_sig(&mut self, sig: &[AigLit], target_p: usize) -> Vec<AigLit> {
        let target = target_p + 3;
        let mut out = if sig.len() > target {
            let drop = sig.len() - target;
            let mut v = sig[drop..].to_vec();
            let sticky = self.fp_any(&sig[..drop]);
            v[0] = self.add_or(v[0], sticky);
            v
        } else {
            let mut v = vec![F; target - sig.len()];
            v.extend_from_slice(sig);
            v
        };
        out.push(F);
        out
    }

    pub(super) fn fp_convert(&mut self, bits: &[AigLit], conversion: FpConversion) -> Vec<AigLit> {
        let mode = if matches!(conversion, FpConversion::FloatToInt { .. }) {
            [F, F, T]
        } else {
            [F; 3]
        };
        self.fp_convert_mode(bits, conversion, &mode).value
    }

    pub(super) fn fp_convert_mode(
        &mut self,
        bits: &[AigLit],
        conversion: FpConversion,
        mode: &[AigLit],
    ) -> Outcome {
        use FpConversion::*;
        match conversion {
            FloatToFloat { width } => {
                let Some(src) = FloatLayout::from_width(bits.len() as u32) else {
                    self.note_unsupported("invalid FP conversion source".into());
                    return Outcome {
                        value: self.fresh_bits(width.clamp(1, 128) as usize),
                        flags: [F; 5],
                    };
                };
                let Some(dst) = FloatLayout::from_width(width) else {
                    self.note_unsupported("invalid FP conversion target".into());
                    return Outcome {
                        value: self.fresh_bits(width.clamp(1, 128) as usize),
                        flags: [F; 5],
                    };
                };
                let a = self.fp_unpack(bits, src);
                let sig = self.fp_resize_sig(&a.sig, dst.fraction_bits as usize + 1);
                let mut result = self.fp_round_pack(dst, a.sign, sig, a.exp, mode);
                result.value = self.mux_bits(a.infinity, &Self::fp_inf(dst, a.sign), &result.value);
                let nan = self.fp_nan(dst);
                result.value = self.mux_bits(a.nan, &nan, &result.value);
                let special = self.fp_any(&[a.nan, a.infinity, a.zero]);
                self.fp_mask_flags(&mut result, special, a.invalid, F);
                result
            }
            IntToFloat { width, signed } => {
                let Some(dst) = FloatLayout::from_width(width) else {
                    self.note_unsupported("invalid integer-to-FP target".into());
                    return Outcome {
                        value: self.fresh_bits(width.clamp(1, 128) as usize),
                        flags: [F; 5],
                    };
                };
                if !(1..=128).contains(&bits.len()) {
                    self.note_unsupported("invalid integer-to-FP source".into());
                    return Outcome {
                        value: self.fresh_bits(width as usize),
                        flags: [F; 5],
                    };
                }
                let sign = if signed { bits[bits.len() - 1] } else { F };
                let neg = self.add_neg(bits);
                // Two's-complement minimum has unsigned magnitude 2^(N-1).
                let magnitude = self.mux_bits(sign, &neg, bits);
                let exp = Self::fp_exp_const(dst, bits.len() as i64 - 1);
                let (sig, exp) = self.fp_normalize(magnitude, exp);
                let sig = self.fp_resize_sig(&sig, dst.fraction_bits as usize + 1);
                self.fp_round_pack(dst, sign, sig, exp, mode)
            }
            FloatToInt { width, signed } => {
                let Some(src) = FloatLayout::from_width(bits.len() as u32) else {
                    self.note_unsupported("invalid FP-to-integer source".into());
                    return Outcome {
                        value: self.fresh_bits(width.clamp(1, 128) as usize),
                        flags: [F; 5],
                    };
                };
                if !(1..=128).contains(&width) {
                    self.note_unsupported("invalid FP-to-integer target".into());
                    return Outcome {
                        value: self.fresh_bits(width.clamp(1, 128) as usize),
                        flags: [F; 5],
                    };
                }
                let a = self.fp_unpack(bits, src);
                let n = width as usize;
                let work = (n + 1).max(a.sig.len());
                let mut magnitude = vec![F; 3];
                magnitude.extend_from_slice(&a.sig);
                magnitude.resize(work + 3, F);
                let delta = self
                    .add_subtracter(&a.exp, &Self::fp_exp_const(src, src.fraction_bits as i64))
                    .0;
                let negative = *delta.last().expect("subtracter delta has sign bit");
                let abs = self.add_neg(&delta);
                let amount = self.mux_bits(negative, &abs, &delta);
                let mut shift_amount = amount[..amount.len().min(work + 3)].to_vec();
                if amount.len() > work + 3 {
                    let high = self.fp_any(&amount[work + 3..]);
                    shift_amount[work + 2] = self.add_or(shift_amount[work + 2], high);
                }
                shift_amount.resize(work + 3, F);
                let left = self.add_shift(&magnitude, &shift_amount, ShiftKind::Left);
                let right = self.fp_shift_jam(&magnitude, &amount);
                let extended = self.mux_bits(negative, &right, &left);
                let discarded = self.fp_any(&extended[..3]);
                let increment = self.fp_increment(mode, a.sign, &extended[..3], extended[3]);
                magnitude = extended[3..].to_vec();
                magnitude.push(F);
                magnitude = self.add_ripple_carry_adder(&magnitude, &[], increment);
                let work = magnitude.len();
                // An exponent >= N is out of range even if the shift saturated.
                let too_large = self
                    .add_slt(&a.exp, &Self::fp_exp_const(src, n as i64))
                    .not();
                let too_large = self.add_and(too_large, a.zero.not());
                let high = self.fp_any(&magnitude[n..]);
                let mut invalid = self.add_or(too_large, high);
                if signed {
                    let mut positive_limit = vec![T; n - 1];
                    positive_limit.resize(work, F);
                    let mut negative_limit = vec![F; work];
                    negative_limit[n - 1] = T;
                    let limit = self.mux_bits(a.sign, &negative_limit, &positive_limit);
                    let out_of_range = self.add_ult(&limit, &magnitude);
                    invalid = self.add_or(invalid, out_of_range);
                } else {
                    let nonzero = self.fp_any(&magnitude);
                    let negative_nonzero = self.add_and(a.sign, nonzero);
                    invalid = self.add_or(invalid, negative_nonzero);
                }
                let special = self.add_or(a.nan, a.infinity);
                invalid = self.add_or(invalid, special);
                let raw = &magnitude[..n];
                let neg = self.add_neg(raw);
                let result = self.mux_bits(a.sign, &neg, raw);
                // SMT-LIB leaves the result unspecified on invalid conversion.
                // Preserve that uncertainty rather than claim an ISA's sentinel.
                let unspecified = self.fresh_bits(n);
                let value = self.mux_bits(invalid, &unspecified, &result);
                let inexact = self.add_and(discarded, invalid.not());
                Outcome {
                    value,
                    flags: [invalid, F, F, F, inexact],
                }
            }
        }
    }

    /// SMT-LIB `fp.min` / `fp.max`. A NaN operand yields the other operand,
    /// two zeros yield the second, except `(+0, -0)` and `(-0, +0)`, which are
    /// unspecified: a zero whose sign is one shared choice per operand order
    /// and width (z3 keeps one pair of constants per declaration). That is
    /// every function SMT-LIB allows, since those are the only inputs it
    /// leaves open. Two NaNs give a fresh quiet NaN. Only the invalid flag can
    /// be raised, by a signaling NaN.
    pub(super) fn fp_minmax(
        &mut self,
        l: FloatLayout,
        a: &[AigLit],
        b: &[AigLit],
        max: bool,
    ) -> Outcome {
        let (_, a_first) = if max {
            self.float_compare(b, a)
        } else {
            self.float_compare(a, b)
        };
        let a_nan = self.add_float_is_nan(a);
        let b_nan = self.add_float_is_nan(b);
        let a_bad = self.add_float_invalid(a);
        let b_bad = self.add_float_invalid(b);
        let a_nan_like = self.add_or(a_nan, a_bad);
        let b_nan_like = self.add_or(b_nan, b_bad);
        let f = l.fraction_bits as usize;
        let a_sig = self.add_and(a_nan, a[f - 1].not());
        let b_sig = self.add_and(b_nan, b[f - 1].not());
        let invalid = self.fp_any(&[a_sig, b_sig, a_bad, b_bad]);

        let (a_pay, b_pay) = (self.float_numeric_payload(a), self.float_numeric_payload(b));
        let a_zero = self.add_eq(&a_pay[..a_pay.len() - 1], &[]);
        let b_zero = self.add_eq(&b_pay[..b_pay.len() - 1], &[]);
        let both_zero = self.add_and(a_zero, b_zero);
        let (a_sign, b_sign) = (a[a.len() - 1], b[b.len() - 1]);
        let signs_differ = self.add_xor(a_sign, b_sign);
        let opposite_zeros = self.add_and(both_zero, signs_differ);

        let choice = match self.fp_minmax_zero_sign.get(&(max, a.len())) {
            Some(choice) => *choice,
            None => {
                let bits = self.fresh_bits(2);
                let choice = [bits[0], bits[1]];
                self.fp_minmax_zero_sign.insert((max, a.len()), choice);
                choice
            }
        };
        // (+0, -0) takes the first choice, (-0, +0) the second.
        let zero_sign = self.add_ite(a_sign, choice[1], choice[0]);

        let mut value = self.mux_bits(a_first, a, b);
        value = self.mux_bits(both_zero, b, &value);
        value = self.mux_bits(opposite_zeros, &Self::fp_zero(l, zero_sign), &value);
        value = self.mux_bits(b_nan_like, a, &value);
        value = self.mux_bits(a_nan_like, b, &value);
        // A NaN comes out only when both operands are NaN; like every other
        // NaN result it is quiet with an unconstrained payload.
        let both_nan = self.add_and(a_nan_like, b_nan_like);
        let nan_value = self.fp_nan(l);
        value = self.mux_bits(both_nan, &nan_value, &value);
        Outcome {
            value,
            flags: [invalid, F, F, F, F],
        }
    }

    /// SMT-LIB `fp.fma`: `a * b + c` rounded once. The product stays exact
    /// (2p bits), the addend is aligned against it with a sticky bit, and the
    /// sum is normalized *before* it is cut to p+3 bits, so a cancellation
    /// of any depth keeps every significant bit. Special values follow IEEE:
    /// a NaN, `inf * 0`, or opposite infinities give NaN; an infinite product
    /// or addend gives that infinity; a zero product gives `c` (an exact zero
    /// sums to `+0`, or `-0` under RTN, unless both zeros share a sign).
    pub(super) fn fp_fma(
        &mut self,
        l: FloatLayout,
        x: &[AigLit],
        y: &[AigLit],
        z: &[AigLit],
        mode: &[AigLit],
    ) -> Outcome {
        let a = self.fp_unpack(x, l);
        let b = self.fp_unpack(y, l);
        let c = self.fp_unpack(z, l);
        let p = l.fraction_bits as usize + 1;
        let product_sign = self.add_xor(a.sign, b.sign);

        // Exact product, normalized so that its top bit is bit 2p-1.
        let mut wide = a.sig.clone();
        wide.resize(2 * p, F);
        let product = self.add_multiplier(&wide, &b.sig);
        let top = product[2 * p - 1];
        let mut doubled = vec![F];
        doubled.extend_from_slice(&product[..2 * p - 1]);
        let product_sig = self.mux_bits(top, &product, &doubled);
        let exp = self.fp_exp_add(&a.exp, &b.exp);
        let exp_up = self.fp_exp_add(&exp, &Self::fp_exp_const(l, 1));
        let product_exp = self.mux_bits(top, &exp_up, &exp);
        let mut addend_sig = vec![F; p];
        addend_sig.extend_from_slice(&c.sig);

        let product_zero = self.add_or(a.zero, b.zero);
        // The smaller operand is shifted right; a zero is smaller than every
        // nonzero value however its placeholder exponent compares.
        let exp_lt = self.add_slt(&product_exp, &c.exp);
        let exp_eq = self.add_eq(&product_exp, &c.exp);
        let sig_lt = self.add_ult(&product_sig, &addend_sig);
        let same_exp_lt = self.add_and(exp_eq, sig_lt);
        let smaller = self.add_or(exp_lt, same_exp_lt);
        let product_zero_only = self.add_and(product_zero, c.zero.not());
        let addend_zero_only = self.add_and(c.zero, product_zero.not());
        let smaller = self.add_or(smaller, product_zero_only);
        let smaller = self.add_and(smaller, addend_zero_only.not());
        let big_exp = self.mux_bits(smaller, &c.exp, &product_exp);
        let small_exp = self.mux_bits(smaller, &product_exp, &c.exp);
        let big = self.mux_bits(smaller, &addend_sig, &product_sig);
        let small = self.mux_bits(smaller, &product_sig, &addend_sig);
        let distance = self.add_subtracter(&big_exp, &small_exp).0;
        let big = Self::fp_extended_sig(&big);
        let small = self.fp_shift_jam(&Self::fp_extended_sig(&small), &distance);
        let sign_differs = self.add_xor(product_sign, c.sign);
        let sum = self.fp_exp_add(&big, &small);
        let diff = self.add_subtracter(&big, &small).0;
        let mut sig = self.mux_bits(sign_differs, &diff, &sum);
        let sign = self.add_ite(smaller, c.sign, product_sign);
        let exact_zero = self.fp_any(&sig).not();
        let cancel = self.add_and(exact_zero, sign_differs);
        let rtn = self.fp_mode(mode, 3);
        let sign = self.add_ite(cancel, rtn, sign);

        // Fold the carry, normalize the whole sum, then cut it to p+3 bits
        // with everything below the cut jammed into the sticky bit.
        let carry = sig[2 * p + 3];
        let folded = self.fp_shift_jam(&sig, &[T]);
        sig = self.mux_bits(carry, &folded, &sig);
        let next = self.fp_exp_add(&big_exp, &Self::fp_exp_const(l, 1));
        let exp = self.mux_bits(carry, &next, &big_exp);
        sig.truncate(2 * p + 3);
        let (sig, exp) = self.fp_normalize(sig, exp);
        let sig = self.fp_resize_sig(&sig, p);
        let mut result = self.fp_round_pack(l, sign, sig, exp, mode);

        // Special values.
        let a_inf_b_zero = self.add_and(a.infinity, b.zero);
        let b_inf_a_zero = self.add_and(b.infinity, a.zero);
        let inf_times_zero = self.add_or(a_inf_b_zero, b_inf_a_zero);
        let product_inf = self.add_or(a.infinity, b.infinity);
        let inf_conflict = {
            let both = self.add_and(product_inf, c.infinity);
            self.add_and(both, sign_differs)
        };
        let nan_input = self.fp_any(&[a.nan, b.nan, c.nan]);
        let nan = self.fp_any(&[nan_input, inf_times_zero, inf_conflict]);
        let infinite = self.add_or(product_inf, c.infinity);
        let inf_sign = self.add_ite(product_inf, product_sign, c.sign);
        // A zero product leaves the addend alone; two zeros of one sign keep
        // it, opposite signs give +0 (-0 under RTN).
        let zero_sign = self.add_ite(sign_differs, rtn, c.sign);
        let zero_sum = Self::fp_zero(l, zero_sign);
        let zero_product_value = self.mux_bits(c.zero, &zero_sum, z);
        result.value = self.mux_bits(product_zero, &zero_product_value, &result.value);
        result.value = self.mux_bits(infinite, &Self::fp_inf(l, inf_sign), &result.value);
        let nan_value = self.fp_nan(l);
        result.value = self.mux_bits(nan, &nan_value, &result.value);
        let invalid = self.fp_any(&[
            a.invalid,
            b.invalid,
            c.invalid,
            inf_times_zero,
            inf_conflict,
        ]);
        let special = self.fp_any(&[nan, infinite, product_zero]);
        self.fp_mask_flags(&mut result, special, invalid, F);
        result
    }

    /// SMT-LIB `fp.rem`: the IEEE remainder `a - b * n`, `n` the integer
    /// nearest `a / b` (ties to even). Both significands are integers of
    /// `p` bits (`A`, `B`) and the exponent distance `d = ea - eb` makes
    /// `a / b = A * 2^d / B`. With `d' = d + 1`, the division of
    /// `M = A * 2^d'` by `B' = 2B` has the same quotient, and its remainder
    /// `R` is the exact remainder in units of `2^(eb - p)`. A *core*
    /// ([`RemStrategy`]) returns `R` and the quotient's last bit; the
    /// remainder is `R`, or `B' - R` with the sign flipped when `R > B` (or
    /// `R == B` and the quotient is odd). The result is exact, so the packing
    /// step never rounds. `d' < 0` means `|a| < |b| / 2`: the result is `a`.
    pub(super) fn fp_rem(&mut self, l: FloatLayout, x: &[AigLit], y: &[AigLit]) -> Outcome {
        self.fp_rem_with(l, x, y, Self::rem_strategy(l))
    }

    /// The cheaper core for a layout, by node count: the long division is
    /// linear in the exponent range, the modular exponentiation is
    /// logarithmic in it and quadratic in the significand.
    pub(super) fn rem_strategy(l: FloatLayout) -> RemStrategy {
        let p = l.fraction_bits as usize + 1;
        let bias = (1usize << (l.exponent_bits - 1)) - 1;
        let max_shift = 2 * bias + p - 1;
        let width = p + 2;
        let stages = (usize::BITS - max_shift.leading_zeros()) as usize;
        // Measured: 81k / 1.17M AIG nodes for binary32 / binary64 division,
        // 55k / 315k / 678k / 1.90M for modular exponent on binary32 / 64 /
        // extended80 / binary128 (`(squarings + 2) * width^2 * 14`, plus the
        // one-hot word).
        let prefix = Self::rem_prefix_bits(width, stages);
        let division = (max_shift + p) * width * 10;
        let exponent = (stages - prefix + 2) * width * width * 14 + (1usize << prefix) * width * 10;
        if exponent < division {
            RemStrategy::ModularExponent
        } else {
            RemStrategy::LongDivision
        }
    }

    pub(super) fn fp_rem_with(
        &mut self,
        l: FloatLayout,
        x: &[AigLit],
        y: &[AigLit],
        strategy: RemStrategy,
    ) -> Outcome {
        let a = self.fp_unpack(x, l);
        let b = self.fp_unpack(y, l);
        let p = l.fraction_bits as usize + 1;
        let bias = (1i64 << (l.exponent_bits - 1)) - 1;
        let max_shift = (2 * bias) as usize + p - 1;
        let width = p + 2;

        let diff = self.add_subtracter(&a.exp, &b.exp).0;
        let shift = self.fp_exp_add(&diff, &Self::fp_exp_const(l, 1));
        let far = shift[EXP_WIDTH as usize - 1];
        let stages = (usize::BITS - max_shift.leading_zeros()) as usize;

        // B' = 2B and B, both as `width`-bit values.
        let mut doubled = vec![F];
        doubled.extend_from_slice(&b.sig);
        doubled.resize(width, F);
        let mut half = b.sig.clone();
        half.resize(width, F);

        let (rem, odd) = match strategy {
            RemStrategy::LongDivision => {
                self.rem_long_division(&a.sig, &shift, stages, max_shift, &doubled)
            }
            RemStrategy::ModularExponent => {
                self.rem_modular_exponent(&a.sig, &shift, stages, &doubled)
            }
        };

        let above = self.add_ult(&half, &rem);
        let tie = self.add_eq(&half, &rem);
        let tie_odd = self.add_and(tie, odd);
        let up = self.add_or(above, tie_odd);
        let flipped = self.add_subtracter(&doubled, &rem).0;
        let magnitude = self.mux_bits(up, &flipped, &rem);
        let sign = self.add_xor(a.sign, up);
        let (sig, exp) = self.fp_normalize(magnitude[..p + 1].to_vec(), b.exp.clone());
        let sig = self.fp_resize_sig(&sig, p);
        let mut value = self.fp_round_pack(l, sign, sig, exp, &[F; 3]).value;

        let unchanged = self.fp_any(&[far, a.zero, b.infinity]);
        value = self.mux_bits(unchanged, x, &value);
        let nan = self.fp_any(&[a.nan, b.nan, a.infinity, b.zero]);
        let nan_value = self.fp_nan(l);
        value = self.mux_bits(nan, &nan_value, &value);
        let any_nan = self.add_or(a.nan, b.nan);
        let undefined = self.add_or(a.infinity, b.zero);
        let fresh = self.add_and(any_nan.not(), undefined);
        let invalid = self.fp_any(&[a.invalid, b.invalid, fresh]);
        Outcome {
            value,
            flags: [invalid, F, F, F, F],
        }
    }

    /// `A * 2^d' mod B'` and the last bit of the quotient, by one restoring
    /// step per bit of the shifted dividend: `2 * bias + 2p - 1` steps of
    /// `p + 2` bits. `shift` is `d'`; `doubled` is `B'`.
    fn rem_long_division(
        &mut self,
        sig: &[AigLit],
        shift: &[AigLit],
        stages: usize,
        max_shift: usize,
        doubled: &[AigLit],
    ) -> (Vec<AigLit>, AigLit) {
        let width = doubled.len();
        let steps = max_shift + sig.len();
        // M = A << d', most significant bit last.
        let mut dividend = sig.to_vec();
        dividend.resize(steps, F);
        for stage in 0..stages {
            let by = 1usize << stage;
            let mut moved = vec![F; by.min(steps)];
            moved.extend_from_slice(&dividend[..steps.saturating_sub(by)]);
            dividend = self.mux_bits(shift[stage], &moved, &dividend);
        }
        let mut rem = vec![F; width];
        let mut odd = F;
        for bit in (0..steps).rev() {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let mut next = vec![dividend[bit]];
            next.extend_from_slice(&rem[..width - 1]);
            let (reduced, no_borrow) = self.add_subtracter(&next, doubled);
            rem = self.mux_bits(no_borrow, &reduced, &next);
            odd = no_borrow;
        }
        (rem, odd)
    }

    /// The same pair from `A * 2^d' mod N` with `N = 2B'`: the remainder
    /// modulo `2B'` is `R` plus `B'` exactly when the quotient is odd.
    /// `2^d' mod N` is square-and-multiply over the bits of `d'`, so the
    /// cost is `log2(range)` modular squarings of `p + 2` bits, not one step
    /// per binade. This is what makes binary128 and extended80 possible.
    ///
    /// The top bits of `d'` need no squaring: `2^v` for a small `v` is a
    /// one-hot word, one barrel shift, and reducing it modulo `N` takes one
    /// doubling step per bit above `N`'s width. How many bits to take this
    /// way is where those steps cost about as much as the squaring they
    /// replace.
    fn rem_modular_exponent(
        &mut self,
        sig: &[AigLit],
        shift: &[AigLit],
        stages: usize,
        doubled: &[AigLit],
    ) -> (Vec<AigLit>, AigLit) {
        let width = doubled.len();
        // `doubled` has p + 1 significant bits, so N = 2B' has p + 2.
        let mut n = vec![F];
        n.extend_from_slice(&doubled[..width - 1]);

        let prefix = Self::rem_prefix_bits(width, stages);
        let mut power = self.rem_power_of_two(&shift[stages - prefix..stages], &n);
        for k in (0..stages - prefix).rev() {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let squared = self.fp_mod_square(&power, &n);
            let mut twice = vec![F];
            twice.extend_from_slice(&squared);
            let (reduced, no_borrow) = self.add_subtracter(&twice, &n);
            let twice = self.mux_bits(no_borrow, &reduced, &twice)[..width].to_vec();
            power = self.mux_bits(shift[k], &twice, &squared);
        }
        let mut dividend = sig.to_vec();
        dividend.resize(width, F);
        let product = self.fp_product(&dividend, &power);
        let residue = self.fp_mod_reduce(&product, &n);
        let (reduced, no_borrow) = self.add_subtracter(&residue, doubled);
        let rem = self.mux_bits(no_borrow, &reduced, &residue);
        (rem, no_borrow)
    }

    /// How many top bits of `d'` become a one-hot word instead of squarings:
    /// each extra bit doubles the word and its doubling steps, and saves one
    /// squaring, so it pays while the word is under about `1.25 * width`.
    fn rem_prefix_bits(width: usize, stages: usize) -> usize {
        let mut prefix = 1;
        while prefix < stages && (1usize << prefix) * 4 < width * 5 {
            prefix += 1;
        }
        prefix
    }

    /// `2^v mod n` for the `v` the bits spell (least significant first),
    /// `n` having its top bit set: a one-hot word of `2^bits` positions,
    /// whose top `width - 1` bits are already below `n`, then one doubling
    /// step per remaining bit.
    fn rem_power_of_two(&mut self, bits: &[AigLit], n: &[AigLit]) -> Vec<AigLit> {
        let width = n.len();
        let size = 1usize << bits.len();
        let mut one_hot = vec![F; size];
        one_hot[0] = T;
        for (stage, &bit) in bits.iter().enumerate() {
            let by = 1usize << stage;
            let mut moved = vec![F; by];
            moved.extend_from_slice(&one_hot[..size - by]);
            one_hot = self.mux_bits(bit, &moved, &one_hot);
        }
        if size < width {
            one_hot.resize(width, F);
            return one_hot;
        }
        let mut rem = one_hot[size - (width - 1)..].to_vec();
        rem.push(F);
        for bit in (0..size - (width - 1)).rev() {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let mut next = vec![one_hot[bit]];
            next.extend_from_slice(&rem);
            let (reduced, no_borrow) = self.add_subtracter(&next, n);
            rem = self.mux_bits(no_borrow, &reduced, &next)[..width].to_vec();
        }
        rem
    }

    /// `a^2 mod n` for a `width`-bit operand below `n`.
    fn fp_mod_square(&mut self, a: &[AigLit], n: &[AigLit]) -> Vec<AigLit> {
        let product = self.fp_square(a);
        self.fp_mod_reduce(&product, n)
    }

    /// The exact `2 * width`-bit product of two `width`-bit values: row `i`
    /// is `a * b_i` added at offset `i`, over the `width` positions it can
    /// reach (what is above is still zero, so the carry out is the next bit
    /// and nothing needs to ripple further).
    fn fp_product(&mut self, a: &[AigLit], b: &[AigLit]) -> Vec<AigLit> {
        let width = a.len();
        let mut product = vec![F; 2 * width];
        for (i, &multiplier) in b.iter().enumerate() {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let mut carry = F;
            for j in 0..width {
                let partial = self.add_and(a[j], multiplier);
                let (sum, next) = self.add_full_adder(product[i + j], partial, carry);
                product[i + j] = sum;
                carry = next;
            }
            product[i + width] = carry;
        }
        product
    }

    /// The exact square: `a^2 = sum of a_i * 2^(2i) * (1 + 2 * (a >> (i + 1)))`,
    /// each cross product `a_i * a_j` once, so about half the partial
    /// products of [`Self::fp_product`]. The running sum after row `i` is at
    /// most `2 * a * (a mod 2^(i+1))`, below `2^(width + i + 2)`, so row `i`
    /// reaches position `width + i + 1` and no further (the last square is
    /// below `2^(2 * width)`, so nothing carries out of the top).
    fn fp_square(&mut self, a: &[AigLit]) -> Vec<AigLit> {
        let width = a.len();
        let mut product = vec![F; 2 * width];
        for i in 0..width {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let mut carry = F;
            // Position 2i holds a_i; 2i+1 is empty; position i+j+1 holds
            // a_i * a_j for j > i.
            for position in 2 * i..=width + i {
                let bit = if position == 2 * i {
                    a[i]
                } else if position == 2 * i + 1 {
                    F
                } else {
                    let j = position - i - 1;
                    self.add_and(a[i], a[j])
                };
                let (sum, next) = self.add_full_adder(product[position], bit, carry);
                product[position] = sum;
                carry = next;
            }
            if width + i + 1 < 2 * width {
                product[width + i + 1] = carry;
            }
        }
        product
    }

    /// `product mod n` for a `2 * width`-bit product of values below `n`
    /// (`n` has its top bit set): the high half is already below `n`, so it
    /// is the first remainder, then one restoring step per low bit.
    fn fp_mod_reduce(&mut self, product: &[AigLit], n: &[AigLit]) -> Vec<AigLit> {
        let width = n.len();
        let mut rem = product[width..].to_vec();
        for bit in (0..width).rev() {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let mut next = vec![product[bit]];
            next.extend_from_slice(&rem);
            let (reduced, no_borrow) = self.add_subtracter(&next, n);
            rem = self.mux_bits(no_borrow, &reduced, &next)[..width].to_vec();
        }
        rem
    }

    /// SMT-LIB `fp.roundToIntegral`: the significand is shifted right by
    /// `p - 1 - exponent` keeping guard/round/sticky, rounded by the mode,
    /// and the (exact) integer is repacked. Exponents at or above `p - 1`
    /// are already integral. A zero result keeps the operand's sign.
    /// Raises inexact when anything was discarded and invalid on a
    /// signaling NaN.
    pub(super) fn fp_round_to_integral(
        &mut self,
        l: FloatLayout,
        bits: &[AigLit],
        mode: &[AigLit],
    ) -> Outcome {
        let a = self.fp_unpack(bits, l);
        let p = l.fraction_bits as usize + 1;
        let top = Self::fp_exp_const(l, p as i64 - 1);
        let below = self.add_slt(&a.exp, &top);
        let shift = self.add_subtracter(&top, &a.exp).0;
        let mut wide = vec![F; 3];
        wide.extend_from_slice(&a.sig);
        let shifted = self.fp_shift_jam(&wide, &shift);
        let discarded = self.fp_any(&shifted[..3]);
        let increment = self.fp_increment(mode, a.sign, &shifted[..3], shifted[3]);
        let mut integer = shifted[3..].to_vec();
        integer.push(F);
        let integer = self.add_ripple_carry_adder(&integer, &[], increment);
        let zero_result = self.fp_any(&integer).not();
        let (sig, exp) =
            self.fp_normalize(integer[..p].to_vec(), Self::fp_exp_const(l, p as i64 - 1));
        let packed = self.fp_round_pack(l, a.sign, Self::fp_extended_sig(&sig), exp, &[F; 3]);
        let signed_zero = Self::fp_zero(l, a.sign);
        let mut value = self.mux_bits(zero_result, &signed_zero, &packed.value);
        value = self.mux_bits(below, &value, bits);
        value = self.mux_bits(a.zero, &signed_zero, &value);
        value = self.mux_bits(a.infinity, &Self::fp_inf(l, a.sign), &value);
        let nan_value = self.fp_nan(l);
        value = self.mux_bits(a.nan, &nan_value, &value);
        let special = self.fp_any(&[a.nan, a.zero, a.infinity]);
        let inexact = self.add_and(discarded, below);
        let inexact = self.add_and(inexact, special.not());
        Outcome {
            value,
            flags: [a.invalid, F, F, F, inexact],
        }
    }

    pub(super) fn fp_sqrt(&mut self, l: FloatLayout, bits: &[AigLit]) -> Vec<AigLit> {
        self.fp_sqrt_mode(l, bits, &[F; 3]).value
    }

    pub(super) fn fp_sqrt_mode(
        &mut self,
        l: FloatLayout,
        bits: &[AigLit],
        mode: &[AigLit],
    ) -> Outcome {
        let a = self.fp_unpack(bits, l);
        let p = l.fraction_bits as usize + 1;
        let odd = a.exp[0];
        let mut exponent = a.exp[1..].to_vec();
        exponent.push(*a.exp.last().expect("float exponent is non-empty"));
        // Radicand = significand * 2^(p+5 + odd), so integer square
        // root gives p+3 bits (including G/R/S).
        let mut radicand = vec![F; p + 5];
        radicand.extend_from_slice(&a.sig);
        radicand.push(F);
        let mut shifted = vec![F];
        shifted.extend_from_slice(&radicand[..radicand.len() - 1]);
        radicand = self.mux_bits(odd, &shifted, &radicand);
        let n = radicand.len() / 2;
        debug_assert_eq!(n, p + 3);
        let mut root = vec![F; n];
        let mut rem = vec![F; n + 2];
        for k in (0..n).rev() {
            let mut next = vec![radicand[2 * k], radicand[2 * k + 1]];
            next.extend_from_slice(&rem[..rem.len() - 2]);
            let mut trial = vec![T, F];
            trial.extend_from_slice(&root);
            let (difference, fits) = self.add_subtracter(&next, &trial);
            rem = self.mux_bits(fits, &difference, &next);
            root.rotate_right(1);
            root[0] = fits;
        }
        let sticky = self.fp_any(&rem);
        root[0] = self.add_or(root[0], sticky);
        root.push(F);
        let mut result = self.fp_round_pack(l, F, root, exponent, mode);
        let signed_zero = Self::fp_zero(l, a.sign);
        result.value = self.mux_bits(a.zero, &signed_zero, &result.value);
        result.value = self.mux_bits(a.infinity, &Self::fp_inf(l, F), &result.value);
        let negative_nonzero = self.add_and(a.sign, a.zero.not());
        let nan = self.add_or(a.nan, negative_nonzero);
        let nan_value = self.fp_nan(l);
        result.value = self.mux_bits(nan, &nan_value, &result.value);
        let negative_numeric = self.add_and(negative_nonzero, a.nan.not());
        let invalid = self.add_or(a.invalid, negative_numeric);
        let special = self.fp_any(&[nan, a.zero, a.infinity]);
        self.fp_mask_flags(&mut result, special, invalid, F);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aig::AigNode;
    use crate::ast::{FloatClass, SymExpr};

    pub(super) fn evaluate(
        aig: &AigManager,
        inputs: &[(&SymExpr, u128)],
        output: &[AigLit],
    ) -> u128 {
        let mut values = vec![false; aig.nodes.len() + 1];
        for (expr, raw) in inputs {
            let SymExpr::Var { id, .. } = expr else {
                unreachable!()
            };
            for (i, bit) in aig.get_var_bits(*id).unwrap().iter().enumerate() {
                values[bit.index() as usize] = raw >> i & 1 != 0;
            }
        }
        let lit = |values: &[bool], x: AigLit| values[x.index() as usize] != x.is_inverted();
        for (i, node) in aig.nodes.iter().enumerate() {
            if let AigNode::And(a, b) = *node {
                values[i + 1] = lit(&values, a) && lit(&values, b);
            }
        }
        output
            .iter()
            .enumerate()
            .fold(0, |v, (i, x)| v | ((lit(&values, *x) as u128) << i))
    }

    pub(super) fn patterns(l: FloatLayout) -> Vec<u128> {
        let exp = ((1u128 << l.exponent_bits) - 1) << l.exponent_lsb();
        let f = l.fraction_bits;
        let j = if l.explicit_integer_bit {
            1u128 << f
        } else {
            0
        };
        let one = (((1u128 << (l.exponent_bits - 1)) - 1) << l.exponent_lsb()) | j;
        let frac = (1u128 << f) - 1;
        let pos = [
            0,
            1,
            frac,
            (1u128 << l.exponent_lsb()) | j,
            one - 1,
            one,
            one + 1,
            one + (1u128 << l.exponent_lsb()),
            (exp - (1u128 << l.exponent_lsb())) | j | frac,
            exp | j,
            exp | j | 1,
            exp | j | (1u128 << (f - 1)),
        ];
        let sign = 1u128 << (l.width - 1);
        pos.into_iter().chain(pos.map(|x| x | sign)).collect()
    }

    fn circuit(width: u32, op: usize) -> (AigManager, SymExpr, SymExpr, Vec<AigLit>) {
        let a = SymExpr::new_float_var("a", width);
        let b = SymExpr::new_float_var("b", width);
        let ax = Box::new(a.clone());
        let bx = Box::new(b.clone());
        let expr = match op {
            0 => SymExpr::FAdd(ax, bx),
            1 => SymExpr::FSub(ax, bx),
            2 => SymExpr::FMul(ax, bx),
            3 => SymExpr::FDiv(ax, bx),
            _ => SymExpr::FSqrt(ax),
        };
        let mut aig = AigManager::new();
        let result = aig.lower_expr(&expr);
        assert!(aig.unsupported().is_empty(), "{:?}", aig.unsupported());
        assert_eq!(result.len(), width as usize);
        (aig, a, b, result)
    }

    pub(super) fn random(seed: &mut u128) -> u128 {
        *seed ^= *seed << 23;
        *seed ^= *seed >> 17;
        *seed ^= *seed << 26;
        *seed
    }

    pub(super) fn compare(
        l: FloatLayout,
        got: u128,
        want: Option<u128>,
        a: u128,
        b: u128,
        op: usize,
    ) {
        if let Some(want) = want {
            assert_eq!(got, want, "width={} op={op} a={a:#x} b={b:#x}", l.width);
        } else {
            assert_eq!(
                l.classify_le_bytes(&got.to_le_bytes()[..l.width as usize / 8]),
                Some(FloatClass::QuietNaN),
                "width={} op={op} a={a:#x} b={b:#x}",
                l.width
            );
        }
    }

    #[test]
    fn symbolic_arithmetic_matches_native_f32_f64() {
        for width in [32, 64] {
            let l = FloatLayout::from_width(width).unwrap();
            let mut seed = 0x67adef8322b371u128;
            let mask = (1u128 << width) - 1;
            let edge = patterns(l);
            let mut pairs: Vec<_> = edge
                .iter()
                .flat_map(|a| edge.iter().map(move |b| (*a, *b)))
                .collect();
            for _ in 0..1024 {
                pairs.push((random(&mut seed) & mask, random(&mut seed) & mask));
            }
            // Close exponents exercise severe cancellation and signed zero.
            for _ in 0..512 {
                let a = random(&mut seed) & mask;
                let b = a
                    ^ (random(&mut seed) & ((1u128 << l.fraction_bits) - 1))
                    ^ (1u128 << (width - 1));
                pairs.push((a, b));
            }
            for op in 0..5 {
                let (aig, x, y, out) = circuit(width, op);
                for &(a, b) in &pairs {
                    let want = if width == 32 {
                        let (x, y) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
                        let z = match op {
                            0 => x + y,
                            1 => x - y,
                            2 => x * y,
                            3 => x / y,
                            _ => x.sqrt(),
                        };
                        (!z.is_nan()).then_some(z.to_bits() as u128)
                    } else {
                        let (x, y) = (f64::from_bits(a as u64), f64::from_bits(b as u64));
                        let z = match op {
                            0 => x + y,
                            1 => x - y,
                            2 => x * y,
                            3 => x / y,
                            _ => x.sqrt(),
                        };
                        (!z.is_nan()).then_some(z.to_bits() as u128)
                    };
                    let inputs = if op == 4 {
                        vec![(&x, a)]
                    } else {
                        vec![(&x, a), (&y, b)]
                    };
                    compare(l, evaluate(&aig, &inputs, &out), want, a, b, op);
                }
            }
        }
    }

    /// Use Z3's native FP theory as a separate process. Batch concrete oracle
    /// queries, then evaluate the actual *symbolic* AIG with each input pair.
    #[test]
    #[ignore = "requires Z3 process"]
    fn symbolic_arithmetic_matches_native_z3_all_layouts() {
        use std::process::{Command, Stdio};
        let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
        for width in [16, 32, 64, 80, 128] {
            let l = FloatLayout::from_width(width).unwrap();
            let f = l.fraction_bits;
            let eb = l.exponent_bits;
            let mut seed = 0xf36a48245bc123u128;
            let mask = u128::MAX >> (128 - width);
            let edge = patterns(l);
            let mut pairs: Vec<_> = edge
                .iter()
                .flat_map(|a| edge.iter().map(move |b| (*a, *b)))
                .collect();
            for _ in 0..128 {
                pairs.push((random(&mut seed) & mask, random(&mut seed) & mask));
            }
            for _ in 0..128 {
                let a = random(&mut seed) & mask;
                pairs.push((
                    a,
                    a ^ (random(&mut seed) & ((1u128 << f) - 1)) ^ (1u128 << (width - 1)),
                ));
            }
            let classify = |raw: u128| {
                l.classify_le_bytes(&raw.to_le_bytes()[..width as usize / 8])
                    .unwrap()
            };
            let native = |raw: u128| {
                if width == 80 {
                    if classify(raw) == FloatClass::Unsupported {
                        return "(_ NaN 15 64)".to_string();
                    }
                    let mut e = (raw >> 64) & 0x7fff;
                    if e == 0 && raw & (1u128 << 63) != 0 {
                        e = 1;
                    }
                    format!(
                        "(fp #b{} (_ bv{e} 15) (_ bv{} 63))",
                        raw >> 79,
                        raw & ((1u128 << 63) - 1)
                    )
                } else {
                    format!("((_ to_fp {eb} {}) (_ bv{raw} {width}))", f + 1)
                }
            };
            for op in 0..5 {
                let (aig, x, y, out) = circuit(width, op);
                let mut script = String::new();
                for &(a, b) in &pairs {
                    let x = native(a);
                    let y = native(b);
                    let term = match op {
                        0 => format!("(fp.add RNE {x} {y})"),
                        1 => format!("(fp.sub RNE {x} {y})"),
                        2 => format!("(fp.mul RNE {x} {y})"),
                        3 => format!("(fp.div RNE {x} {y})"),
                        _ => format!("(fp.sqrt RNE {x})"),
                    };
                    let bw = eb + f + 1;
                    script+=&format!("(simplify (fp.isNaN {term}))\n(simplify (ite (fp.isNaN {term}) (_ bv0 {bw}) (fp.to_ieee_bv {term})))\n");
                }
                let path = std::env::temp_dir().join(format!(
                    "fission-fp-{}-{width}-{op}.smt2",
                    std::process::id()
                ));
                // Write to a file to avoid filling the stdout pipe while sending a batch.
                std::fs::write(&path, script).unwrap();
                let input = std::fs::File::open(&path).unwrap();
                let child = Command::new(&z3)
                    .args(["-smt2", "-in", "-T:60"])
                    .stdin(Stdio::from(input))
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                let output = child.wait_with_output().unwrap();
                std::fs::remove_file(path).unwrap();
                assert!(output.status.success());
                let text = String::from_utf8(output.stdout).unwrap();
                let rows: Vec<_> = text.lines().collect();
                assert_eq!(rows.len(), pairs.len() * 2, "{text}");
                for ((a, b), row) in pairs.iter().zip(rows.chunks_exact(2)) {
                    let want = match row[0] {
                        "true" => None,
                        "false" => {
                            let v = if let Some(s) = row[1].strip_prefix("#x") {
                                u128::from_str_radix(s, 16).unwrap()
                            } else if let Some(s) = row[1].strip_prefix("#b") {
                                u128::from_str_radix(s, 2).unwrap()
                            } else {
                                panic!("bad oracle value {}", row[1])
                            };
                            Some(if width == 80 {
                                let e = (v >> 63) & 0x7fff;
                                (v & ((1u128 << 63) - 1))
                                    | ((e != 0) as u128) << 63
                                    | (v >> 63) << 64
                            } else {
                                v
                            })
                        }
                        other => panic!("bad oracle predicate {other}"),
                    };
                    let inputs = if op == 4 {
                        vec![(&x, *a)]
                    } else {
                        vec![(&x, *a), (&y, *b)]
                    };
                    compare(l, evaluate(&aig, &inputs, &out), want, *a, *b, op);
                }
                println!("FP{width} op={op}: {} cases", pairs.len());
            }
        }
    }
}

#[cfg(test)]
mod round_to_integral_tests {
    use super::{tests, *};
    use crate::ast::{FpOperation, SymExpr};

    fn f16_to_f64(raw: u128) -> f64 {
        let sign = if raw >> 15 & 1 == 1 { -1.0 } else { 1.0 };
        let exp = (raw >> 10 & 0x1f) as i32;
        let frac = (raw & 0x3ff) as f64;
        match exp {
            0 => sign * frac * 2f64.powi(-24),
            31 if frac == 0.0 => sign * f64::INFINITY,
            31 => f64::NAN,
            _ => sign * (1.0 + frac / 1024.0) * 2f64.powi(exp - 15),
        }
    }

    /// Host reference for the five modes: Rust's float rounding functions.
    fn reference(x: f64, mode: u128) -> f64 {
        match mode {
            0 => x.round_ties_even(),
            1 => x.round(),
            2 => x.ceil(),
            3 => x.floor(),
            _ => x.trunc(),
        }
    }

    /// Every binary16 value under every rounding mode against the host's
    /// own rounding, including the sign of a zero result and ties.
    #[test]
    fn round_to_integral_matches_host_rounding_on_every_binary16() {
        let x = SymExpr::new_float_var("x", 16);
        let m = SymExpr::new_var("rm", 3);
        let e = SymExpr::new_fp_eval(
            FpOperation::RoundToIntegral,
            m.clone(),
            x.clone(),
            None,
            false,
        );
        let mut aig = AigManager::new();
        let out = aig.lower_expr(&e);
        assert!(aig.unsupported().is_empty());
        let flags = SymExpr::new_fp_eval(
            FpOperation::RoundToIntegral,
            m.clone(),
            x.clone(),
            None,
            true,
        );
        let flag_bits = aig.lower_expr(&flags);
        for mode in 0..5u128 {
            for raw in 0..=0xffffu128 {
                let got = tests::evaluate(&aig, &[(&x, raw), (&m, mode)], &out);
                let input = f16_to_f64(raw);
                let want = reference(input, mode);
                let got_value = f16_to_f64(got);
                if input.is_nan() {
                    assert!(got_value.is_nan(), "mode {mode} raw {raw:#x}");
                    assert_eq!(got >> 9 & 1, 1, "NaN result must be quiet");
                    continue;
                }
                assert_eq!(
                    got_value.to_bits(),
                    want.to_bits(),
                    "mode {mode} raw {raw:#x}: x={input} got={got_value} want={want}"
                );
                // inexact exactly when rounding changed the value
                let flags = tests::evaluate(&aig, &[(&x, raw), (&m, mode)], &flag_bits);
                let inexact = input.is_finite() && want != input;
                assert_eq!(flags, u128::from(inexact) << 4, "mode {mode} raw {raw:#x}");
            }
        }
    }

    /// Ties and neighbours for binary32 against the host's f32 rounding.
    #[test]
    fn round_to_integral_matches_host_rounding_on_binary32_ties() {
        let x = SymExpr::new_float_var("x", 32);
        let m = SymExpr::new_var("rm", 3);
        let e = SymExpr::new_fp_eval(
            FpOperation::RoundToIntegral,
            m.clone(),
            x.clone(),
            None,
            false,
        );
        let mut aig = AigManager::new();
        let out = aig.lower_expr(&e);
        let mut values: Vec<f32> = (-64..=64).map(|i| i as f32 * 0.25).collect();
        for base in [8_388_606.0f32, 8_388_607.0, 8_388_608.0, 16_777_216.0] {
            values.extend([base - 0.5, base, base + 0.5, -base, -(base - 0.5)]);
        }
        values.extend([
            f32::MIN_POSITIVE,
            1.0e-40,
            -1.0e-40,
            0.49999997,
            0.5000001,
            1.5,
            2.5,
        ]);
        for v in values {
            for mode in 0..5u128 {
                let want = match mode {
                    0 => v.round_ties_even(),
                    1 => v.round(),
                    2 => v.ceil(),
                    3 => v.floor(),
                    _ => v.trunc(),
                };
                let got = tests::evaluate(&aig, &[(&x, v.to_bits() as u128), (&m, mode)], &out);
                assert_eq!(got as u32, want.to_bits(), "mode {mode} x={v}");
            }
        }
    }
}

#[cfg(test)]
mod fma_host_tests {
    use super::{tests, *};
    use crate::ast::SymExpr;

    fn circuit(width: u32) -> (AigManager, [SymExpr; 4], Vec<AigLit>, Vec<AigLit>) {
        let (x, y, z) = (
            SymExpr::new_float_var("x", width),
            SymExpr::new_float_var("y", width),
            SymExpr::new_float_var("z", width),
        );
        let m = SymExpr::new_var("rm", 3);
        let mut aig = AigManager::new();
        let value = aig.lower_expr(&SymExpr::new_fp_fma(
            m.clone(),
            x.clone(),
            y.clone(),
            z.clone(),
            false,
        ));
        let flags = aig.lower_expr(&SymExpr::new_fp_fma(
            m.clone(),
            x.clone(),
            y.clone(),
            z.clone(),
            true,
        ));
        assert!(aig.unsupported().is_empty());
        (aig, [x, y, z, m], value, flags)
    }

    fn next(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    /// Fused multiply-add in binary32 against the host's `f32::mul_add`
    /// (one rounding, nearest even), with the flags the host can corroborate:
    /// invalid exactly when a NaN appears from non-NaN operands (or a
    /// signaling NaN is read), overflow exactly when finite operands give an
    /// infinity.
    #[test]
    fn binary32_fma_matches_the_host() {
        let (aig, [x, y, z, m], value, flags) = circuit(32);
        let l = FloatLayout::from_width(32).unwrap();
        let mut seed = 0x2545f4914f6cdd1du64;
        let mut inputs: Vec<(u32, u32, u32)> = Vec::new();
        let edge: Vec<u32> = tests::patterns(l).iter().map(|&v| v as u32).collect();
        for &a in &edge {
            for &b in &edge {
                for &c in &edge {
                    inputs.push((a, b, c));
                }
            }
        }
        for _ in 0..4000 {
            inputs.push((
                next(&mut seed) as u32,
                next(&mut seed) as u32,
                next(&mut seed) as u32,
            ));
        }
        // exponents that make product and addend overlap, and exact cancellation
        for _ in 0..4000 {
            let field = |seed: &mut u64| 100 + next(seed) % 56;
            let make = |sign: u64, field: u64, frac: u64| {
                (sign << 31 | field << 23 | frac & 0x7f_ffff) as u32
            };
            let (a, b) = (
                make(next(&mut seed) & 1, field(&mut seed), next(&mut seed)),
                make(next(&mut seed) & 1, field(&mut seed), next(&mut seed)),
            );
            let product = f64::from(f32::from_bits(a)) * f64::from(f32::from_bits(b));
            let near = (product as f32).to_bits() ^ 0x8000_0000;
            let wiggle = (next(&mut seed) % 5) as i64 - 2;
            let c = (i64::from(near & 0x7fff_ffff) + wiggle).max(0) as u32 | (near & 0x8000_0000);
            inputs.push((a, b, c));
            inputs.push((
                a,
                b,
                make(next(&mut seed) & 1, field(&mut seed), next(&mut seed)),
            ));
        }
        for (a, b, c) in inputs {
            let (fa, fb, fc) = (f32::from_bits(a), f32::from_bits(b), f32::from_bits(c));
            let want = fa.mul_add(fb, fc);
            let given = [
                (&x, u128::from(a)),
                (&y, u128::from(b)),
                (&z, u128::from(c)),
                (&m, 0),
            ];
            let got = tests::evaluate(&aig, &given, &value) as u32;
            if want.is_nan() {
                assert!(
                    f32::from_bits(got).is_nan(),
                    "{a:#x} {b:#x} {c:#x}: got {got:#x}"
                );
            } else {
                assert_eq!(got, want.to_bits(), "{a:#x} {b:#x} {c:#x}");
            }
            let raised = tests::evaluate(&aig, &given, &flags);
            let signaling = |v: f32| v.is_nan() && v.to_bits() & 0x40_0000 == 0;
            let any_nan = fa.is_nan() || fb.is_nan() || fc.is_nan();
            let invalid =
                signaling(fa) || signaling(fb) || signaling(fc) || (want.is_nan() && !any_nan);
            // Whether `inf * 0 + quietNaN` signals is implementation-defined
            // in IEEE 754, so only the unambiguous cases are compared.
            if !any_nan || signaling(fa) || signaling(fb) || signaling(fc) {
                assert_eq!(raised & 1 == 1, invalid, "invalid {a:#x} {b:#x} {c:#x}");
            }
            let finite = fa.is_finite() && fb.is_finite() && fc.is_finite();
            assert_eq!(
                raised >> 2 & 1 == 1,
                finite && want.is_infinite(),
                "overflow {a:#x} {b:#x} {c:#x}"
            );
        }
    }

    #[test]
    fn binary64_fma_matches_the_host() {
        let (aig, [x, y, z, m], value, _) = circuit(64);
        let mut seed = 0x9e3779b97f4a7c15u64;
        for _ in 0..3000 {
            let field = |seed: &mut u64| 1000 + next(seed) % 48;
            let make = |sign: u64, field: u64, frac: u64| {
                sign << 63 | field << 52 | frac & ((1 << 52) - 1)
            };
            let a = make(next(&mut seed) & 1, field(&mut seed), next(&mut seed));
            let b = make(next(&mut seed) & 1, field(&mut seed), next(&mut seed));
            let near = (f64::from_bits(a) * f64::from_bits(b)).to_bits() ^ (1 << 63);
            let wiggle = (next(&mut seed) % 5) as i64 - 2;
            let c = ((near & !(1 << 63)) as i64 + wiggle).max(0) as u64 | (near & (1 << 63));
            for c in [
                c,
                make(next(&mut seed) & 1, field(&mut seed), next(&mut seed)),
            ] {
                let want = f64::from_bits(a).mul_add(f64::from_bits(b), f64::from_bits(c));
                let given = [
                    (&x, u128::from(a)),
                    (&y, u128::from(b)),
                    (&z, u128::from(c)),
                    (&m, 0),
                ];
                let got = tests::evaluate(&aig, &given, &value) as u64;
                assert_eq!(got, want.to_bits(), "{a:#x} {b:#x} {c:#x}");
            }
        }
    }
}

#[cfg(test)]
mod conversion_tests {
    use super::{tests, *};
    use crate::ast::{FloatClass, SymExpr};
    use std::process::{Command, Stdio};

    fn native(l: FloatLayout, raw: u128) -> String {
        if l.width == 80 {
            let class = l.classify_le_bytes(&raw.to_le_bytes()[..10]).unwrap();
            if class == FloatClass::Unsupported {
                return "(_ NaN 15 64)".into();
            }
            let mut exp = (raw >> 64) & 0x7fff;
            if exp == 0 && raw & (1u128 << 63) != 0 {
                exp = 1;
            }
            format!(
                "(fp #b{} (_ bv{exp} 15) (_ bv{} 63))",
                raw >> 79,
                raw & ((1u128 << 63) - 1)
            )
        } else {
            format!(
                "((_ to_fp {} {}) (_ bv{raw} {}))",
                l.exponent_bits,
                l.fraction_bits + 1,
                l.width
            )
        }
    }

    fn raw_bv(s: &str) -> u128 {
        if let Some(s) = s.strip_prefix("#x") {
            u128::from_str_radix(s, 16).unwrap()
        } else if let Some(s) = s.strip_prefix("#b") {
            u128::from_str_radix(s, 2).unwrap()
        } else {
            panic!("expected oracle BV, got {s}")
        }
    }

    fn oracle(z3: &str, script: String) -> Vec<String> {
        use std::io::Write;
        // Use file-backed stdin so stdout cannot deadlock the writer.
        let mut child = Command::new(z3)
            .args(["-smt2", "-in", "-T:60"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let writer = std::thread::spawn(move || stdin.write_all(script.as_bytes()).unwrap());
        let result = child.wait_with_output().unwrap();
        writer.join().unwrap();
        assert!(result.status.success());
        String::from_utf8(result.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn encode_target(l: FloatLayout, v: u128) -> u128 {
        if l.width == 80 {
            let e = (v >> 63) & 0x7fff;
            (v & ((1u128 << 63) - 1)) | ((e != 0) as u128) << 63 | (v >> 63) << 64
        } else {
            v
        }
    }

    fn fp_oracle_term(expr: &str, l: FloatLayout) -> String {
        let w = l.exponent_bits + l.fraction_bits + 1;
        format!("(simplify (fp.isNaN {expr}))\n(simplify (ite (fp.isNaN {expr}) (_ bv0 {w}) (fp.to_ieee_bv {expr})))\n")
    }

    // Independent integer-range definition: truncate the rational represented
    // by the input, and check that the mathematical integer fits the range.
    fn valid_int(l: FloatLayout, raw: u128, n: u32, signed: bool) -> bool {
        let class = l
            .classify_le_bytes(&raw.to_le_bytes()[..l.width as usize / 8])
            .unwrap();
        if matches!(
            class,
            FloatClass::Infinity
                | FloatClass::QuietNaN
                | FloatClass::SignalingNaN
                | FloatClass::Unsupported
        ) {
            return false;
        }
        let exp = (raw >> l.exponent_lsb()) & ((1u128 << l.exponent_bits) - 1);
        let bias = (1i32 << (l.exponent_bits - 1)) - 1;
        let f = l.fraction_bits;
        let j = if l.explicit_integer_bit {
            raw >> f & 1
        } else {
            u128::from(exp != 0)
        };
        let sig = (raw & ((1u128 << f) - 1)) | (j << f);
        let shift = (exp.max(1) as i32) - bias - f as i32;
        let mag = if shift >= 0 {
            if shift >= 128 || sig > u128::MAX >> (shift as u32) {
                return false;
            }
            sig << (shift as u32)
        } else if shift <= -128 {
            0
        } else {
            sig >> (-shift as u32)
        };
        let neg = raw >> (l.width - 1) != 0;
        if signed {
            mag <= (1u128 << (n - 1)) - u128::from(!neg)
        } else {
            (!neg || mag == 0) && mag <= u128::MAX >> (128 - n)
        }
    }

    fn input(w: u32, float: bool, conv: FpConversion) -> (AigManager, SymExpr, Vec<AigLit>) {
        let x = if float {
            SymExpr::new_float_var("x", w)
        } else {
            SymExpr::new_var("x", w)
        };
        let expr = SymExpr::new_fconvert(x.clone(), conv);
        let mut aig = AigManager::new();
        let out = aig.lower_expr(&expr);
        assert!(aig.unsupported().is_empty(), "{:?}", aig.unsupported());
        (aig, x, out)
    }

    #[test]
    #[ignore = "requires Z3 process"]
    fn fp_symbolic_rounding_modes_match_z3() {
        use crate::ast::FpOperation as O;
        let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
        let modes = ["RNE", "RNA", "RTP", "RTN", "RTZ"];
        let mut count = 0;
        let mut seed = 0xbcd34321e4f342u128;
        for width in [16, 32, 64, 80, 128] {
            let l = FloatLayout::from_width(width).unwrap();
            let edge = tests::patterns(l);
            let mut pairs: Vec<_> = edge
                .iter()
                .flat_map(|a| edge.iter().map(move |b| (*a, *b)))
                .collect();
            for _ in 0..32 {
                pairs.push((
                    tests::random(&mut seed) & (u128::MAX >> (128 - width)),
                    tests::random(&mut seed) & (u128::MAX >> (128 - width)),
                ));
            }
            for (op, name) in [
                (O::Add, "add"),
                (O::Sub, "sub"),
                (O::Mul, "mul"),
                (O::Div, "div"),
                (O::Sqrt, "sqrt"),
                (O::Min, "min"),
                (O::Max, "max"),
                (O::RoundToIntegral, "roundToIntegral"),
            ] {
                let takes_mode = !matches!(op, O::Min | O::Max);
                let x = SymExpr::new_float_var("x", width);
                let y = SymExpr::new_float_var("y", width);
                let m = SymExpr::new_var("rm", 3);
                let e = SymExpr::new_fp_eval(
                    op,
                    m.clone(),
                    x.clone(),
                    op.binary().then_some(y.clone()),
                    false,
                );
                let mut aig = AigManager::new();
                let out = aig.lower_expr(&e);
                assert!(aig.unsupported().is_empty());
                // fp.min/fp.max of +0 and -0 is unspecified: z3 leaves the term
                // unevaluated, so those pairs are checked for "some signed zero".
                let sign = |raw: u128| raw >> (width - 1) & 1;
                let is_zero = |raw: u128| {
                    let canonical_exp =
                        (raw >> l.exponent_lsb()) & ((1u128 << l.exponent_bits) - 1);
                    let frac = raw & ((1u128 << l.fraction_bits) - 1);
                    let j = if l.explicit_integer_bit {
                        raw >> l.fraction_bits & 1
                    } else {
                        0
                    };
                    canonical_exp == 0 && frac == 0 && j == 0
                };
                let (pairs, open): (Vec<_>, Vec<_>) = pairs.iter().copied().partition(|&(a, b)| {
                    !(matches!(op, O::Min | O::Max)
                        && is_zero(a)
                        && is_zero(b)
                        && sign(a) != sign(b))
                });
                for &(a, b) in &open {
                    let got = tests::evaluate(&aig, &[(&x, a), (&m, 0), (&y, b)], &out);
                    assert!(is_zero(got), "{name} of opposite zeros gave {got:#x}");
                    count += 1;
                }
                for (code, rm) in modes.iter().enumerate() {
                    if !takes_mode && code != 0 {
                        continue;
                    }
                    let script = pairs
                        .iter()
                        .map(|&(a, b)| {
                            let a = native(l, a);
                            let args = if op.binary() {
                                format!("{a} {}", native(l, b))
                            } else {
                                a
                            };
                            let rm = if takes_mode {
                                format!("{rm} ")
                            } else {
                                String::new()
                            };
                            fp_oracle_term(&format!("(fp.{name} {rm}{args})"), l)
                        })
                        .collect();
                    let lines = oracle(&z3, script);
                    assert_eq!(lines.len(), pairs.len() * 2);
                    for (&(a, b), row) in pairs.iter().zip(lines.chunks_exact(2)) {
                        let expected = if row[0] == "true" {
                            None
                        } else {
                            assert_eq!(row[0], "false");
                            Some(encode_target(l, raw_bv(&row[1])))
                        };
                        let mut inputs = vec![(&x, a), (&m, code as u128)];
                        if op.binary() {
                            inputs.push((&y, b));
                        }
                        tests::compare(
                            l,
                            tests::evaluate(&aig, &inputs, &out),
                            expected,
                            a,
                            b,
                            code,
                        );
                        count += 1;
                    }
                }
            }
        }
        println!("{count} arithmetic rounding-mode cases");
    }

    /// Triples that reach the fused circuit's hard paths: every edge pattern,
    /// raw random bits, products whose exponent sits within two of the
    /// addend's (deep cancellation and every alignment), exact and
    /// one-ulp-off cancellation, and subnormal/overflow-sized operands.
    fn fma_triples(l: FloatLayout, seed: &mut u128) -> Vec<(u128, u128, u128)> {
        let mask = u128::MAX >> (128 - l.width);
        let edge = tests::patterns(l);
        let mut out = Vec::new();
        for &a in &edge {
            for &b in &edge {
                for &c in &edge {
                    out.push((a, b, c));
                }
            }
        }
        for _ in 0..48 {
            out.push((
                tests::random(seed) & mask,
                tests::random(seed) & mask,
                tests::random(seed) & mask,
            ));
        }
        let bias = (1i64 << (l.exponent_bits - 1)) - 1;
        let max_field = (1i64 << l.exponent_bits) - 2;
        let build = |sign: u128, field: i64, frac: u128| -> u128 {
            let field = field.clamp(0, max_field + 1) as u128;
            let j = if l.explicit_integer_bit && field != 0 {
                1u128 << l.fraction_bits
            } else {
                0
            };
            let frac = frac & ((1u128 << l.fraction_bits) - 1);
            sign << (l.width - 1) | field << l.exponent_lsb() | j | frac
        };
        let frac_bits = |seed: &mut u128| tests::random(seed);
        for _ in 0..160 {
            let (sa, sb, sc) = (
                tests::random(seed) & 1,
                tests::random(seed) & 1,
                tests::random(seed) & 1,
            );
            // Exponent fields near 1 (subnormal edge), the bias, and the top.
            let pick = |seed: &mut u128| -> i64 {
                let r = (tests::random(seed) % 7) as i64 - 3;
                match tests::random(seed) % 3 {
                    0 => (1 + r.abs()).min(max_field),
                    1 => bias + r,
                    _ => max_field - r.abs(),
                }
            };
            let (ea, eb) = (pick(seed), pick(seed));
            let delta = (tests::random(seed) % 5) as i64 - 2;
            let ec = ea + eb - bias + delta;
            out.push((
                build(sa, ea, frac_bits(seed)),
                build(sb, eb, frac_bits(seed)),
                build(sc, ec, frac_bits(seed)),
            ));
        }
        // c = -(a * 1) plus a few units in the last place.
        for _ in 0..80 {
            let a = build(
                tests::random(seed) & 1,
                bias + (tests::random(seed) % 5) as i64 - 2,
                frac_bits(seed),
            );
            let one = build(tests::random(seed) & 1, bias, 0);
            let sign = 1u128 << (l.width - 1);
            let product_sign = (a ^ one) & sign;
            let target = (a & !sign) | (product_sign ^ sign);
            let k = (tests::random(seed) % 5) as i128 - 2;
            let low = (target & (mask >> 1)) as i128 + k;
            let c = (target & sign) | (low.max(0) as u128 & (mask >> 1));
            out.push((a, one, c & mask));
        }
        out
    }

    #[test]
    #[ignore = "requires Z3 process"]
    fn fp_fma_matches_z3() {
        let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
        let modes = ["RNE", "RNA", "RTP", "RTN", "RTZ"];
        let mut count = 0;
        let mut seed = 0x51ab9d3c77f1u128;
        for width in [16, 32, 64, 80, 128] {
            let l = FloatLayout::from_width(width).unwrap();
            let triples = fma_triples(l, &mut seed);
            let (x, y, z, m) = (
                SymExpr::new_float_var("x", width),
                SymExpr::new_float_var("y", width),
                SymExpr::new_float_var("z", width),
                SymExpr::new_var("rm", 3),
            );
            let e = SymExpr::new_fp_fma(m.clone(), x.clone(), y.clone(), z.clone(), false);
            let mut aig = AigManager::new();
            let out = aig.lower_expr(&e);
            assert!(aig.unsupported().is_empty());
            for (code, rm) in modes.iter().enumerate() {
                let script = triples
                    .iter()
                    .map(|&(a, b, c)| {
                        fp_oracle_term(
                            &format!(
                                "(fp.fma {rm} {} {} {})",
                                native(l, a),
                                native(l, b),
                                native(l, c)
                            ),
                            l,
                        )
                    })
                    .collect();
                let lines = oracle(&z3, script);
                assert_eq!(lines.len(), triples.len() * 2);
                for (&(a, b, c), row) in triples.iter().zip(lines.chunks_exact(2)) {
                    let expected = if row[0] == "true" {
                        None
                    } else {
                        assert_eq!(row[0], "false");
                        Some(encode_target(l, raw_bv(&row[1])))
                    };
                    let got = tests::evaluate(
                        &aig,
                        &[(&x, a), (&y, b), (&z, c), (&m, code as u128)],
                        &out,
                    );
                    tests::compare(l, got, expected, a, b, code);
                    count += 1;
                }
            }
        }
        println!("{count} fma cases");
    }

    /// Pairs for `fp.rem`: every edge pattern pair, random pairs, exponents
    /// within a few binades of each other (the nearest-integer step), and
    /// near-multiples `(k + frac) * y` in binary32/binary64 (ties included).
    fn rem_pairs(l: FloatLayout, seed: &mut u128) -> Vec<(u128, u128)> {
        let mask = u128::MAX >> (128 - l.width);
        let edge = tests::patterns(l);
        let mut out: Vec<(u128, u128)> = edge
            .iter()
            .flat_map(|&a| edge.iter().map(move |&b| (a, b)))
            .collect();
        for _ in 0..96 {
            out.push((tests::random(seed) & mask, tests::random(seed) & mask));
        }
        let field_mask = (1u128 << l.exponent_bits) - 1;
        for _ in 0..192 {
            let a = tests::random(seed) & mask;
            let ea = a >> l.exponent_lsb() & field_mask;
            let eb = (ea as i64 + (tests::random(seed) % 7) as i64 - 3).clamp(0, field_mask as i64)
                as u128;
            let b = tests::random(seed) & mask;
            let b = b & !(field_mask << l.exponent_lsb()) | eb << l.exponent_lsb();
            out.push((a, b));
        }
        // Ties in every layout: y = 2^e, x = (2k + 1) * 2^(e - 1), so x / y
        // is exactly half way between two integers.
        let bias = (1i64 << (l.exponent_bits - 1)) - 1;
        let build = |sign: u128, exp: i64, mantissa: u128, top: u32| -> u128 {
            let j = if l.explicit_integer_bit {
                1u128 << l.fraction_bits
            } else {
                0
            };
            let frac = (mantissa ^ (1u128 << top)) << (l.fraction_bits - top);
            let field = (exp + top as i64 + bias) as u128;
            sign << (l.width - 1) | field << l.exponent_lsb() | j | frac
        };
        for _ in 0..96 {
            let e = (tests::random(seed) % 80) as i64 - 40;
            let k = tests::random(seed) % 1000;
            let m = 2 * k + 1;
            let top = 127 - m.leading_zeros();
            let sign = tests::random(seed) & 1;
            let y = build(tests::random(seed) & 1, e, 1, 0);
            out.push((build(sign, e - 1, m, top), y));
        }
        for _ in 0..192 {
            let y = (tests::random(seed) as u64 % 400) as f64 / 8.0 + 0.125;
            let k = (tests::random(seed) % 64) as f64;
            let frac = [0.0, 0.5, 0.25, 0.75, 1.5][(tests::random(seed) % 5) as usize];
            let scale = 2f64.powi((tests::random(seed) % 20) as i32 - 10);
            let sign = if tests::random(seed) & 1 == 0 {
                1.0
            } else {
                -1.0
            };
            let (y, x) = (y * scale, sign * (k + frac) * y * scale);
            match l.width {
                32 => out.push((
                    u128::from((x as f32).to_bits()),
                    u128::from((y as f32).to_bits()),
                )),
                64 => out.push((u128::from(x.to_bits()), u128::from(y.to_bits()))),
                _ => {}
            }
        }
        out
    }

    /// `fp.rem` in every layout, with the lowering budget raised for the
    /// widest circuits.
    #[test]
    #[ignore = "requires Z3 process"]
    fn fp_rem_matches_z3() {
        let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
        let mut count = 0;
        let mut seed = 0x7e31_c0de_2a11u128;
        for width in [16, 32, 64, 80, 128] {
            let l = FloatLayout::from_width(width).unwrap();
            let pairs = rem_pairs(l, &mut seed);
            let (x, y) = (
                SymExpr::new_float_var("x", width),
                SymExpr::new_float_var("y", width),
            );
            let m = SymExpr::new_var("rm", 3);
            let e = SymExpr::new_fp_eval(
                crate::ast::FpOperation::Rem,
                m.clone(),
                x.clone(),
                Some(y.clone()),
                false,
            );
            let mut aig = AigManager::new();
            aig.set_lowering_budget(crate::aig::LoweringBudget {
                max_aig_nodes: 20_000_000,
                ..Default::default()
            });
            let out = aig.lower_expr(&e);
            assert!(aig.unsupported().is_empty(), "{:?}", aig.unsupported());
            let script = pairs
                .iter()
                .map(|&(a, b)| {
                    fp_oracle_term(&format!("(fp.rem {} {})", native(l, a), native(l, b)), l)
                })
                .collect();
            let lines = oracle(&z3, script);
            assert_eq!(lines.len(), pairs.len() * 2);
            for (&(a, b), row) in pairs.iter().zip(lines.chunks_exact(2)) {
                let expected = if row[0] == "true" {
                    None
                } else {
                    assert_eq!(row[0], "false");
                    Some(encode_target(l, raw_bv(&row[1])))
                };
                let got = tests::evaluate(&aig, &[(&x, a), (&y, b), (&m, 0)], &out);
                tests::compare(l, got, expected, a, b, 0);
                count += 1;
            }
        }
        println!("{count} rem cases");
    }

    #[test]
    #[ignore = "requires Z3 process"]
    fn fp_conversion_rounding_modes_match_z3() {
        use crate::ast::FpOperation as O;
        let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
        let modes = ["RNE", "RNA", "RTP", "RTN", "RTZ"];
        let mut count = 0;
        let mut seed = 0xb34edf335u128;
        for width in [16, 32, 64, 80, 128] {
            let src = FloatLayout::from_width(width).unwrap();
            let mut vals = tests::patterns(src);
            for _ in 0..16 {
                vals.push(tests::random(&mut seed) & (u128::MAX >> (128 - width)));
            }
            let x = SymExpr::new_float_var("x", width);
            let m = SymExpr::new_var("rm", 3);
            for target in [16, 32, 64, 80, 128] {
                let dst = FloatLayout::from_width(target).unwrap();
                let mut aig = AigManager::new();
                let out = aig.lower_expr(&SymExpr::new_fp_eval(
                    O::Convert(FpConversion::FloatToFloat { width: target }),
                    m.clone(),
                    x.clone(),
                    None,
                    false,
                ));
                for (code, rm) in modes.iter().enumerate() {
                    let script = vals
                        .iter()
                        .map(|&v| {
                            fp_oracle_term(
                                &format!(
                                    "((_ to_fp {} {}) {rm} {})",
                                    dst.exponent_bits,
                                    dst.fraction_bits + 1,
                                    native(src, v)
                                ),
                                dst,
                            )
                        })
                        .collect();
                    let rows = oracle(&z3, script);
                    assert_eq!(rows.len(), vals.len() * 2);
                    for (&raw, row) in vals.iter().zip(rows.chunks_exact(2)) {
                        let want = if row[0] == "true" {
                            None
                        } else {
                            assert_eq!(row[0], "false");
                            Some(encode_target(dst, raw_bv(&row[1])))
                        };
                        tests::compare(
                            dst,
                            tests::evaluate(&aig, &[(&x, raw), (&m, code as u128)], &out),
                            want,
                            raw,
                            0,
                            code,
                        );
                        count += 1;
                    }
                }
            }
            for n in [8, 32, 128] {
                for signed in [false, true] {
                    let mut aig = AigManager::new();
                    let c = O::Convert(FpConversion::FloatToInt { width: n, signed });
                    let out =
                        aig.lower_expr(&SymExpr::new_fp_eval(c, m.clone(), x.clone(), None, false));
                    let flags =
                        aig.lower_expr(&SymExpr::new_fp_eval(c, m.clone(), x.clone(), None, true));
                    let iv = SymExpr::new_var("i", n);
                    let c = O::Convert(FpConversion::IntToFloat { width, signed });
                    let iout = aig.lower_expr(&SymExpr::new_fp_eval(
                        c,
                        m.clone(),
                        iv.clone(),
                        None,
                        false,
                    ));
                    let mask = u128::MAX >> (128 - n);
                    let mut ints = vec![0, 1, mask, 1u128 << (n - 1), (1u128 << (n - 1)) - 1];
                    for _ in 0..16 {
                        ints.push(tests::random(&mut seed) & mask);
                    }
                    for (code, rm) in modes.iter().enumerate() {
                        // Round to an integral FP value first, then use the
                        // independent mathematical RTZ range test on that value.
                        let script = vals
                            .iter()
                            .map(|&v| {
                                fp_oracle_term(
                                    &format!("(fp.roundToIntegral {rm} {})", native(src, v)),
                                    src,
                                )
                            })
                            .collect();
                        let rows = oracle(&z3, script);
                        assert_eq!(rows.len(), vals.len() * 2);
                        let mut defined = Vec::new();
                        for (&raw, row) in vals.iter().zip(rows.chunks_exact(2)) {
                            let valid = row[0] == "false"
                                && valid_int(src, encode_target(src, raw_bv(&row[1])), n, signed);
                            let got =
                                tests::evaluate(&aig, &[(&x, raw), (&m, code as u128)], &flags);
                            assert_eq!(
                                got & 1,
                                u128::from(!valid),
                                "FP{width} int{n} signed={signed} {rm} {raw:#x}"
                            );
                            if valid {
                                defined.push(raw);
                            }
                            count += 1;
                        }
                        let op = if signed { "fp.to_sbv" } else { "fp.to_ubv" };
                        let script = defined
                            .iter()
                            .map(|&v| {
                                format!("(simplify ((_ {op} {n}) {rm} {}))\n", native(src, v))
                            })
                            .collect();
                        let rows = oracle(&z3, script);
                        assert_eq!(rows.len(), defined.len());
                        for (&raw, row) in defined.iter().zip(rows) {
                            assert_eq!(
                                tests::evaluate(&aig, &[(&x, raw), (&m, code as u128)], &out),
                                raw_bv(&row)
                            );
                            count += 1;
                        }
                        let op = if signed { "to_fp" } else { "to_fp_unsigned" };
                        let script = ints
                            .iter()
                            .map(|&v| {
                                fp_oracle_term(
                                    &format!(
                                        "((_ {op} {} {}) {rm} (_ bv{v} {n}))",
                                        src.exponent_bits,
                                        src.fraction_bits + 1
                                    ),
                                    src,
                                )
                            })
                            .collect();
                        let rows = oracle(&z3, script);
                        assert_eq!(rows.len(), ints.len() * 2);
                        for (&raw, row) in ints.iter().zip(rows.chunks_exact(2)) {
                            assert_eq!(row[0], "false");
                            assert_eq!(
                                tests::evaluate(&aig, &[(&iv, raw), (&m, code as u128)], &iout),
                                encode_target(src, raw_bv(&row[1]))
                            );
                            count += 1;
                        }
                    }
                }
            }
        }
        println!("{count} conversion rounding-mode/value/invalid checks");
    }

    #[test]
    #[ignore = "requires Z3 process"]
    fn fp_conversions_match_native_z3() {
        let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
        let mut seed = 0xdafef3453923471u128;
        let mut count = 0;
        for width in [16, 32, 64, 80, 128] {
            let l = FloatLayout::from_width(width).unwrap();
            let mut values = tests::patterns(l);
            for _ in 0..64 {
                values.push(tests::random(&mut seed) & (u128::MAX >> (128 - width)));
            }
            for target in [16, 32, 64, 80, 128] {
                let dst = FloatLayout::from_width(target).unwrap();
                let (aig, x, out) =
                    input(width, true, FpConversion::FloatToFloat { width: target });
                let script = values
                    .iter()
                    .map(|&v| {
                        fp_oracle_term(
                            &format!(
                                "((_ to_fp {} {}) RNE {})",
                                dst.exponent_bits,
                                dst.fraction_bits + 1,
                                native(l, v)
                            ),
                            dst,
                        )
                    })
                    .collect();
                let lines = oracle(&z3, script);
                assert_eq!(lines.len(), values.len() * 2);
                for (&raw, row) in values.iter().zip(lines.chunks_exact(2)) {
                    let expected = if row[0] == "true" {
                        None
                    } else {
                        assert_eq!(row[0], "false");
                        Some(encode_target(dst, raw_bv(&row[1])))
                    };
                    tests::compare(
                        dst,
                        tests::evaluate(&aig, &[(&x, raw)], &out),
                        expected,
                        raw,
                        0,
                        100,
                    );
                    count += 1;
                }
            }
            for n in [1, 8, 16, 32, 64, 128] {
                for signed in [false, true] {
                    let (aig, x, out) =
                        input(width, true, FpConversion::FloatToInt { width: n, signed });
                    let defined: Vec<_> = values
                        .iter()
                        .copied()
                        .filter(|&raw| valid_int(l, raw, n, signed))
                        .collect();
                    let op = if signed { "fp.to_sbv" } else { "fp.to_ubv" };
                    let script = defined
                        .iter()
                        .map(|&raw| format!("(simplify ((_ {op} {n}) RTZ {}))\n", native(l, raw)))
                        .collect();
                    let lines = oracle(&z3, script);
                    assert_eq!(lines.len(), defined.len());
                    for (&raw, row) in defined.iter().zip(lines) {
                        assert_eq!(
                            tests::evaluate(&aig, &[(&x, raw)], &out),
                            raw_bv(&row),
                            "FP{width}->int{n} signed={signed} raw={raw:#x}"
                        );
                        count += 1;
                    }
                    let (aig, x, out) = input(n, false, FpConversion::IntToFloat { width, signed });
                    let mask = u128::MAX >> (128 - n);
                    let mut ints = vec![0, 1, mask, 1u128 << (n - 1), (1u128 << (n - 1)) - 1];
                    for _ in 0..64 {
                        ints.push(tests::random(&mut seed) & mask);
                    }
                    let op = if signed { "to_fp" } else { "to_fp_unsigned" };
                    let script = ints
                        .iter()
                        .map(|&raw| {
                            fp_oracle_term(
                                &format!(
                                    "((_ {op} {} {}) RNE (_ bv{raw} {n}))",
                                    l.exponent_bits,
                                    l.fraction_bits + 1
                                ),
                                l,
                            )
                        })
                        .collect();
                    let lines = oracle(&z3, script);
                    assert_eq!(lines.len(), ints.len() * 2);
                    for (&raw, row) in ints.iter().zip(lines.chunks_exact(2)) {
                        assert_eq!(row[0], "false");
                        assert_eq!(
                            tests::evaluate(&aig, &[(&x, raw)], &out),
                            encode_target(l, raw_bv(&row[1])),
                            "int{n}->FP{width} signed={signed} raw={raw:#x}"
                        );
                        count += 1;
                    }
                }
            }
        }
        println!("{count} native Z3 conversion cases");
    }
}

/// `fp.rem` against the host: Rust's `%` is C `fmod` (exact, sign of the
/// dividend), and the nearest-integer quotient is recovered from it.
#[cfg(test)]
mod rem_host_tests {
    use super::{tests, *};
    use crate::ast::{FpOperation, SymExpr};
    use std::collections::HashMap;

    /// IEEE 754 `remainder(x, y)` from `fmod`, for operands that are exact in
    /// binary64.
    fn host_rem(x: f64, y: f64) -> f64 {
        if x.is_nan() || y.is_nan() || x.is_infinite() || y == 0.0 {
            return f64::NAN;
        }
        if y.is_infinite() {
            return x;
        }
        let r = x % y;
        let (ay, ar) = (y.abs(), r.abs());
        // ay - ar is exact once ar >= ay / 2; below that it is above ar anyway.
        let other = ay - ar;
        let step = |r: f64| r - ay.copysign(r);
        if ar < other {
            r
        } else if ar > other {
            step(r)
        } else {
            // Tie: the quotient `n` is odd exactly when |x| mod 2|y| >= |y|.
            let odd = x.abs() % (2.0 * ay) >= ay;
            if odd {
                step(r)
            } else {
                r
            }
        }
    }

    fn f16_to_f64(raw: u128) -> f64 {
        let sign = if raw >> 15 & 1 == 1 { -1.0 } else { 1.0 };
        let exp = (raw >> 10 & 0x1f) as i32;
        let frac = (raw & 0x3ff) as f64;
        match exp {
            0 => sign * frac * 2f64.powi(-24),
            31 if frac == 0.0 => sign * f64::INFINITY,
            31 => f64::NAN,
            _ => sign * (1.0 + frac / 1024.0) * 2f64.powi(exp - 15),
        }
    }

    fn next(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    struct Rem {
        aig: AigManager,
        x: SymExpr,
        y: SymExpr,
        value: Vec<AigLit>,
        flags: Vec<AigLit>,
    }

    fn circuit(width: u32, strategy: Option<RemStrategy>) -> Rem {
        let (x, y) = (
            SymExpr::new_float_var("x", width),
            SymExpr::new_float_var("y", width),
        );
        let m = SymExpr::new_var("rm", 3);
        let mut aig = AigManager::new();
        let (value, flags) = if let Some(strategy) = strategy {
            let l = FloatLayout::from_width(width).unwrap();
            let (xb, yb) = (aig.lower_expr(&x), aig.lower_expr(&y));
            let out = aig.fp_rem_with(l, &xb, &yb, strategy);
            (out.value, out.flags.to_vec())
        } else {
            let make = |flags| {
                SymExpr::new_fp_eval(
                    FpOperation::Rem,
                    m.clone(),
                    x.clone(),
                    Some(y.clone()),
                    flags,
                )
            };
            (aig.lower_expr(&make(false)), aig.lower_expr(&make(true)))
        };
        assert!(aig.unsupported().is_empty(), "{:?}", aig.unsupported());
        Rem {
            aig,
            x,
            y,
            value,
            flags,
        }
    }

    /// Check one pair; `to_f64` reads a pattern, `signaling` says whether a
    /// pattern is a signaling NaN.
    fn check(c: &Rem, a: u128, b: u128, to_f64: &dyn Fn(u128) -> f64, quiet_bit: u32, width: u32) {
        let (fa, fb) = (to_f64(a), to_f64(b));
        let given = [(&c.x, a), (&c.y, b)];
        let got = tests::evaluate(&c.aig, &given, &c.value);
        let want = host_rem(fa, fb);
        let got_f = to_f64(got);
        if want.is_nan() {
            assert!(got_f.is_nan(), "{a:#x} rem {b:#x}: got {got:#x}");
            assert_eq!(got >> quiet_bit & 1, 1, "{a:#x} rem {b:#x}: not quiet");
        } else {
            assert_eq!(
                got_f.to_bits(),
                want.to_bits(),
                "{a:#x} rem {b:#x}: {fa} rem {fb}: got {got_f} ({got:#x}) want {want}"
            );
        }
        let raised = tests::evaluate(&c.aig, &given, &c.flags);
        let signaling =
            |raw: u128, f: f64| f.is_nan() && raw >> quiet_bit & 1 == 0 && raw < 1 << width;
        let any_nan = fa.is_nan() || fb.is_nan();
        let invalid = signaling(a, fa) || signaling(b, fb) || (!any_nan && want.is_nan());
        assert_eq!(raised, u128::from(invalid), "flags {a:#x} rem {b:#x}");
    }

    /// A pattern, and `k * y + frac * y` built in binary64 and kept only if
    /// the narrower format holds it exactly (ties and near-ties).
    fn near_multiple(
        seed: &mut u64,
        y: f64,
        from_f64: &dyn Fn(f64) -> Option<u128>,
    ) -> Option<u128> {
        let k = (next(seed) % (1 << 12)) as f64;
        let frac = [0.0, 0.5, 0.25, 0.75, 0.5, 1.0, 1.5][(next(seed) % 7) as usize];
        let sign = if next(seed) & 1 == 0 { 1.0 } else { -1.0 };
        from_f64(sign * (k + frac) * y)
    }

    #[test]
    fn rem_matches_the_host_on_binary16() {
        for strategy in [RemStrategy::LongDivision, RemStrategy::ModularExponent] {
            rem_binary16(strategy);
        }
    }

    fn rem_binary16(strategy: RemStrategy) {
        let c = circuit(16, Some(strategy));
        let to_f64 = |raw: u128| f16_to_f64(raw);
        let table: HashMap<u64, u128> = (0..=0xffffu128)
            .filter(|&r| !f16_to_f64(r).is_nan())
            .map(|r| (f16_to_f64(r).to_bits(), r))
            .collect();
        let from_f64 = |v: f64| table.get(&v.to_bits()).copied();
        // Every dividend against the smallest subnormal and 1.0 ...
        for y in [0x0001u128, 0x3c00] {
            for x in 0..=0xffffu128 {
                check(&c, x, y, &to_f64, 9, 16);
            }
        }
        // ... and a sample against the other edge divisors.
        let mut seed = 0x1234_5678_9abc_def1u64;
        for y in [0x0000u128, 0x03ff, 0x3800, 0x7bff, 0x7c00, 0x7e00, 0x5640] {
            for _ in 0..2_000 {
                let x = u128::from(next(&mut seed) & 0xffff);
                check(&c, x, y, &to_f64, 9, 16);
            }
        }
        for _ in 0..6_000 {
            let a = u128::from(next(&mut seed) & 0xffff);
            let b = u128::from(next(&mut seed) & 0xffff);
            check(&c, a, b, &to_f64, 9, 16);
            if let Some(a) = near_multiple(&mut seed, to_f64(b).abs(), &from_f64) {
                if to_f64(b).is_finite() {
                    check(&c, a, b, &to_f64, 9, 16);
                }
            }
        }
    }

    #[test]
    fn rem_matches_the_host_on_binary32() {
        for strategy in [RemStrategy::LongDivision, RemStrategy::ModularExponent] {
            rem_binary32(strategy);
        }
    }

    fn rem_binary32(strategy: RemStrategy) {
        let c = circuit(32, Some(strategy));
        let to_f64 = |raw: u128| f64::from(f32::from_bits(raw as u32));
        let from_f64 =
            |v: f64| (f64::from(v as f32) == v).then(|| u128::from((v as f32).to_bits()));
        let edge: Vec<u128> = [
            0u32,
            0x8000_0000,
            1,
            0x007f_ffff,
            0x0080_0000,
            0x3f80_0000,
            0x3f00_0000,
            0x7f7f_ffff,
            0xff7f_ffff,
            0x7f80_0000,
            0x7fc0_0000,
            0x7fa0_0000,
            0x4b00_0001,
            0x0000_0100,
        ]
        .iter()
        .map(|&v| u128::from(v))
        .collect();
        let mut seed = 0xfeed_beef_1234_5671u64;
        for &a in &edge {
            for &b in &edge {
                check(&c, a, b, &to_f64, 22, 32);
            }
            for _ in 0..300 {
                let r = u128::from(next(&mut seed) as u32);
                check(&c, r, a, &to_f64, 22, 32);
                check(&c, a, r, &to_f64, 22, 32);
            }
        }
        for _ in 0..4_000 {
            let a = u128::from(next(&mut seed) as u32);
            let b = u128::from(next(&mut seed) as u32);
            check(&c, a, b, &to_f64, 22, 32);
            let y = to_f64(b).abs();
            if y.is_finite() {
                if let Some(a) = near_multiple(&mut seed, y, &from_f64) {
                    check(&c, a, b, &to_f64, 22, 32);
                }
            }
            // Equal exponents and small distances: the nearest-integer step.
            let near = (b & 0x7f80_0000) | (u128::from(next(&mut seed) as u32) & 0x807f_ffff);
            check(&c, near, b, &to_f64, 22, 32);
        }
    }

    #[test]
    fn rem_matches_the_host_on_binary64() {
        // The default strategy, then the long division as a second opinion.
        for strategy in [None, Some(RemStrategy::LongDivision)] {
            rem_binary64(strategy);
        }
    }

    fn rem_binary64(strategy: Option<RemStrategy>) {
        let c = circuit(64, strategy);
        let to_f64 = |raw: u128| f64::from_bits(raw as u64);
        let from_f64 = |v: f64| Some(u128::from(v.to_bits()));
        let mut seed = 0x0bad_cafe_dead_beefu64;
        let edge: [u64; 8] = [
            0,
            1,
            0x000f_ffff_ffff_ffff,
            0x0010_0000_0000_0000,
            0x3ff0_0000_0000_0000,
            0x7fef_ffff_ffff_ffff,
            0x7ff0_0000_0000_0000,
            0x7ff8_0000_0000_0000,
        ];
        for &a in &edge {
            for &b in &edge {
                check(&c, u128::from(a), u128::from(b), &to_f64, 51, 64);
            }
        }
        let cases = if strategy.is_some() { 24 } else { 150 };
        for _ in 0..cases {
            let a = u128::from(next(&mut seed));
            let b = u128::from(next(&mut seed));
            check(&c, a, b, &to_f64, 51, 64);
            let y = to_f64(b).abs();
            if y.is_finite() && y.is_normal() && y < 1e300 {
                if let Some(a) = near_multiple(&mut seed, y, &from_f64) {
                    check(&c, a, b, &to_f64, 51, 64);
                }
            }
        }
    }

    /// The modular pieces of the exponent strategy, on constants (which fold
    /// to constants): `2^v mod n`, and the exact product and square.
    #[test]
    fn rem_modular_pieces_match_integers() {
        fn lits(value: u128, width: usize) -> Vec<AigLit> {
            (0..width)
                .map(|i| if value >> i & 1 == 1 { T } else { F })
                .collect()
        }
        fn read(bits: &[AigLit]) -> u128 {
            bits.iter().enumerate().fold(0, |acc, (i, &bit)| {
                assert!(bit == T || bit == F, "folded to a constant");
                acc | (u128::from(bit == T) << i)
            })
        }
        let mut aig = AigManager::new();
        // Words wider than `n` (here 8 to 10 bits, one-hot words of 16 to
        // 64 positions), so the top of the word is nonzero.
        for width in [8usize, 9, 10] {
            for n in [
                1u128 << (width - 1),
                (1u128 << width) - 1,
                (3u128 << (width - 2)) | 5,
            ] {
                let n_bits = lits(n, width);
                for bits in [3usize, 4, 5, 6] {
                    for v in 0..1u128 << bits {
                        let power = aig.rem_power_of_two(&lits(v, bits), &n_bits);
                        let expect = (0..v).fold(1u128, |acc, _| acc * 2 % n);
                        assert_eq!(read(&power), expect, "2^{v} mod {n}, width {width}");
                    }
                }
                for a in (0..n).step_by(7) {
                    let square = aig.fp_square(&lits(a, width));
                    assert_eq!(read(&square), a * a, "{a}^2");
                    let product = aig.fp_product(&lits(a, width), &lits(n - 1 - a, width));
                    assert_eq!(read(&product), a * (n - 1 - a), "{a}*(n-1-a)");
                    let reduced = aig.fp_mod_reduce(&product, &n_bits);
                    assert_eq!(read(&reduced), a * (n - 1 - a) % n, "mod {n}");
                }
            }
        }
    }
}
