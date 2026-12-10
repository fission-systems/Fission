//! Symbolic round-to-nearest, ties-to-even floating-point value circuits.
//! All vectors are little-endian. Exponents are signed, unbiased, and widened
//! before any arithmetic. The three low significand bits are guard/round/sticky.
use super::{const_to_bits, AigLit, AigManager, FloatLayout, FpConversion, ShiftKind};

const F: AigLit = AigLit::FALSE;
const T: AigLit = AigLit::TRUE;
// Holds both extrema of every supported format, plus normalization and
// exponent sums/differences, including when converting between formats.
const EXP_WIDTH: u32 = 19;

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
}

impl AigManager {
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
    ) -> Vec<AigLit> {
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

        let low = self.add_or(sig[0], sig[1]);
        let tie_or_more = self.add_or(low, sig[3]);
        let increment = self.add_and(sig[2], tie_or_more);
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
        self.mux_bits(overflow, &Self::fp_inf(l, sign), &out)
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
                let sign = self.add_and(sign, cancel.not());
                let finite = self.fp_round_pack(l, sign, sig, big_exp);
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
                let finite = self.fp_round_pack(l, sign_xor, sig, exp);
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
                let finite = self.fp_round_pack(l, sign_xor, sig, exp);
                let both_inf = self.add_and(a.infinity, b.infinity);
                let both_zero = self.add_and(a.zero, b.zero);
                let invalid = self.add_or(both_inf, both_zero);
                let inf = self.add_or(a.infinity, b.zero);
                let zero = self.add_or(a.zero, b.infinity);
                (finite, invalid, inf, zero, sign_xor)
            }
        };
        result = self.mux_bits(zero, &Self::fp_zero(l, sign), &result);
        result = self.mux_bits(inf, &Self::fp_inf(l, sign), &result);
        let nan = self.add_or(either_nan, invalid);
        let nan_value = self.fp_nan(l);
        self.mux_bits(nan, &nan_value, &result)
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
        use FpConversion::*;
        match conversion {
            FloatToFloat { width } => {
                let Some(src) = FloatLayout::from_width(bits.len() as u32) else {
                    self.note_unsupported("invalid FP conversion source".into());
                    return self.fresh_bits(width.clamp(1, 128) as usize);
                };
                let Some(dst) = FloatLayout::from_width(width) else {
                    self.note_unsupported("invalid FP conversion target".into());
                    return self.fresh_bits(width.clamp(1, 128) as usize);
                };
                let a = self.fp_unpack(bits, src);
                let sig = self.fp_resize_sig(&a.sig, dst.fraction_bits as usize + 1);
                let result = self.fp_round_pack(dst, a.sign, sig, a.exp);
                let result = self.mux_bits(a.infinity, &Self::fp_inf(dst, a.sign), &result);
                let nan = self.fp_nan(dst);
                self.mux_bits(a.nan, &nan, &result)
            }
            IntToFloat { width, signed } => {
                let Some(dst) = FloatLayout::from_width(width) else {
                    self.note_unsupported("invalid integer-to-FP target".into());
                    return self.fresh_bits(width.clamp(1, 128) as usize);
                };
                if !(1..=128).contains(&bits.len()) {
                    self.note_unsupported("invalid integer-to-FP source".into());
                    return self.fresh_bits(width as usize);
                }
                let sign = if signed { bits[bits.len() - 1] } else { F };
                let neg = self.add_neg(bits);
                // Two's-complement minimum has unsigned magnitude 2^(N-1).
                let magnitude = self.mux_bits(sign, &neg, bits);
                let exp = Self::fp_exp_const(dst, bits.len() as i64 - 1);
                let (sig, exp) = self.fp_normalize(magnitude, exp);
                let sig = self.fp_resize_sig(&sig, dst.fraction_bits as usize + 1);
                self.fp_round_pack(dst, sign, sig, exp)
            }
            FloatToInt { width, signed } => {
                let Some(src) = FloatLayout::from_width(bits.len() as u32) else {
                    self.note_unsupported("invalid FP-to-integer source".into());
                    return self.fresh_bits(width.clamp(1, 128) as usize);
                };
                if !(1..=128).contains(&width) {
                    self.note_unsupported("invalid FP-to-integer target".into());
                    return self.fresh_bits(width.clamp(1, 128) as usize);
                }
                let a = self.fp_unpack(bits, src);
                let n = width as usize;
                let work = (n + 1).max(a.sig.len());
                let mut magnitude = a.sig.clone();
                magnitude.resize(work, F);
                let delta = self
                    .add_subtracter(&a.exp, &Self::fp_exp_const(src, src.fraction_bits as i64))
                    .0;
                let negative = *delta.last().unwrap();
                let abs = self.add_neg(&delta);
                let amount = self.mux_bits(negative, &abs, &delta);
                // Saturate high shift amounts; never truncate bits of the exponent.
                let mut shift_amount = amount[..amount.len().min(work)].to_vec();
                if amount.len() > work {
                    let high = self.fp_any(&amount[work..]);
                    shift_amount[work - 1] = self.add_or(shift_amount[work - 1], high);
                }
                shift_amount.resize(work, F);
                let left = self.add_shift(&magnitude, &shift_amount, ShiftKind::Left);
                let right = self.add_shift(&magnitude, &shift_amount, ShiftKind::LogicalRight);
                magnitude = self.mux_bits(negative, &right, &left);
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
                self.mux_bits(invalid, &unspecified, &result)
            }
        }
    }

    pub(super) fn fp_sqrt(&mut self, l: FloatLayout, bits: &[AigLit]) -> Vec<AigLit> {
        let a = self.fp_unpack(bits, l);
        let p = l.fraction_bits as usize + 1;
        let odd = a.exp[0];
        let mut exponent = a.exp[1..].to_vec();
        exponent.push(*a.exp.last().unwrap());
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
        let finite = self.fp_round_pack(l, F, root, exponent);
        let signed_zero = Self::fp_zero(l, a.sign);
        let result = self.mux_bits(a.zero, &signed_zero, &finite);
        let result = self.mux_bits(a.infinity, &Self::fp_inf(l, F), &result);
        let negative_nonzero = self.add_and(a.sign, a.zero.not());
        let nan = self.add_or(a.nan, negative_nonzero);
        let nan_value = self.fp_nan(l);
        self.mux_bits(nan, &nan_value, &result)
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
