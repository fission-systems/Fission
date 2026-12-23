use super::{AigLit, AigManager, ShiftKind, SignedDivision};
use crate::ast::FloatLayout;

impl AigManager {
    /// `a - b` and whether it did *not* borrow -- that is, whether `a >= b`.
    pub(super) fn add_subtracter(&mut self, a: &[AigLit], b: &[AigLit]) -> (Vec<AigLit>, AigLit) {
        let len = a.len().max(b.len());
        let mut diff = Vec::with_capacity(len);
        let mut carry = AigLit::TRUE;
        for i in 0..len {
            if self.call_budget_exceeded.is_some() {
                diff.resize(len, AigLit::FALSE);
                return (diff, AigLit::FALSE);
            }
            let x = a.get(i).copied().unwrap_or(AigLit::FALSE);
            let y = b.get(i).copied().unwrap_or(AigLit::FALSE).not();
            let (sum, next) = self.add_full_adder(x, y, carry);
            diff.push(sum);
            carry = next;
        }
        (diff, carry)
    }

    /// `a * b` modulo `2^width`, shift-and-add.
    pub(super) fn add_multiplier(&mut self, a: &[AigLit], b: &[AigLit]) -> Vec<AigLit> {
        let width = a.len().max(b.len());
        let bit = |bits: &[AigLit], i: usize| bits.get(i).copied().unwrap_or(AigLit::FALSE);
        let mut product = vec![AigLit::FALSE; width];
        for i in 0..width {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let multiplier_bit = bit(b, i);
            let mut partial = vec![AigLit::FALSE; width];
            for j in 0..width - i {
                if self.call_budget_exceeded.is_some() {
                    break;
                }
                partial[i + j] = self.add_and(bit(a, j), multiplier_bit);
            }
            product = self.add_ripple_carry_adder(&product, &partial, AigLit::FALSE);
        }
        product
    }

    /// Unsigned `a / b` and `a % b`, by restoring division -- the circuit
    /// Z3 builds in `bit_blaster_tpl_def.h`'s `mk_udiv_urem` (MIT License,
    /// Copyright (c) Microsoft Corporation).
    ///
    /// Division by zero needs no special case and gets the SMT-LIB answer:
    /// every subtraction of zero succeeds, so the quotient is all ones and the
    /// remainder is the dividend.
    pub(super) fn add_udiv_urem(
        &mut self,
        a: &[AigLit],
        b: &[AigLit],
    ) -> (Vec<AigLit>, Vec<AigLit>) {
        let width = a.len().max(b.len());
        if self.adaptive_lowering_enabled && width <= 64 {
            if let Some(divisor) = Self::constant_value_from_bits(b) {
                return self.add_udiv_urem_by_constant(a, divisor, width);
            }
        }
        let pad = |bits: &[AigLit]| -> Vec<AigLit> {
            (0..width)
                .map(|i| bits.get(i).copied().unwrap_or(AigLit::FALSE))
                .collect()
        };
        let (a, b) = (pad(a), pad(b));
        let mut partial = vec![AigLit::FALSE; width];
        partial[0] = a[width - 1];
        let mut quotient = vec![AigLit::FALSE; width];
        for step in 0..width {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let (difference, fits) = self.add_subtracter(&partial, &b);
            quotient[width - 1 - step] = fits;
            if step < width - 1 {
                // Keep the difference if it fitted, then bring the next
                // dividend bit down. The top bit that falls off is always
                // zero: a partial remainder before the last step holds at
                // most `step + 1` bits.
                let mut next = vec![AigLit::FALSE; width];
                for j in (1..width).rev() {
                    if self.call_budget_exceeded.is_some() {
                        break;
                    }
                    next[j] = self.add_ite(fits, difference[j - 1], partial[j - 1]);
                }
                next[0] = a[width - step - 2];
                partial = next;
            } else {
                for j in 0..width {
                    if self.call_budget_exceeded.is_some() {
                        break;
                    }
                    partial[j] = self.add_ite(fits, difference[j], partial[j]);
                }
            }
        }
        (quotient, partial)
    }

    fn add_udiv_urem_by_constant(
        &mut self,
        a: &[AigLit],
        divisor: u64,
        width: usize,
    ) -> (Vec<AigLit>, Vec<AigLit>) {
        let mask = if width >= 64 {
            u64::MAX
        } else {
            (1u64 << width) - 1
        };
        let divisor = divisor & mask;
        let pad = |bits: &[AigLit], len: usize| -> Vec<AigLit> {
            (0..len)
                .map(|i| bits.get(i).copied().unwrap_or(AigLit::FALSE))
                .collect()
        };
        if divisor == 0 {
            self.stats.constant_divisions += 1;
            self.stats.adaptive_lowering_hits += 1;
            return (vec![AigLit::TRUE; width], pad(a, width));
        }
        if divisor == 1 {
            self.stats.constant_divisions += 1;
            self.stats.adaptive_lowering_hits += 1;
            return (pad(a, width), vec![AigLit::FALSE; width]);
        }
        if divisor.is_power_of_two() {
            self.stats.constant_divisions += 1;
            self.stats.adaptive_lowering_hits += 1;
            let shift = divisor.trailing_zeros() as usize;
            let quotient = (0..width)
                .map(|i| a.get(i + shift).copied().unwrap_or(AigLit::FALSE))
                .collect();
            let remainder = (0..width)
                .map(|i| {
                    if i < shift {
                        a.get(i).copied().unwrap_or(AigLit::FALSE)
                    } else {
                        AigLit::FALSE
                    }
                })
                .collect();
            return (quotient, remainder);
        }
        let dividend_effective = Self::effective_width_from_bits(a).min(width);
        if dividend_effective == 0 {
            self.stats.constant_divisions += 1;
            self.stats.adaptive_lowering_hits += 1;
            return (vec![AigLit::FALSE; width], vec![AigLit::FALSE; width]);
        }
        let divide_width = dividend_effective;
        if divide_width < 64 && (divisor >> divide_width) != 0 {
            self.stats.constant_divisions += 1;
            self.stats.adaptive_lowering_hits += 1;
            return (vec![AigLit::FALSE; width], pad(a, width));
        }
        let a_div = pad(a, divide_width);
        let divisor_bits: Vec<AigLit> = (0..divide_width)
            .map(|i| {
                if (divisor >> i) & 1 == 1 {
                    AigLit::TRUE
                } else {
                    AigLit::FALSE
                }
            })
            .collect();
        let divisor_width = 64 - divisor.leading_zeros() as usize;
        let remainder_width = divisor_width.saturating_add(1).min(divide_width);
        let mut partial = vec![AigLit::FALSE; remainder_width];
        partial[0] = a_div[divide_width - 1];
        let mut quotient = vec![AigLit::FALSE; divide_width];
        for step in 0..divide_width {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let (difference, fits) =
                self.add_subtracter(&partial, &divisor_bits[..remainder_width]);
            quotient[divide_width - 1 - step] = fits;
            if step < divide_width - 1 {
                let mut next = vec![AigLit::FALSE; remainder_width];
                for j in (1..remainder_width).rev() {
                    if self.call_budget_exceeded.is_some() {
                        break;
                    }
                    next[j] = self.add_ite(fits, difference[j - 1], partial[j - 1]);
                }
                next[0] = a_div[divide_width - step - 2];
                partial = next;
            } else {
                for j in 0..remainder_width {
                    if self.call_budget_exceeded.is_some() {
                        break;
                    }
                    partial[j] = self.add_ite(fits, difference[j], partial[j]);
                }
            }
        }
        self.stats.constant_divisions += 1;
        self.stats.adaptive_lowering_hits += 1;
        quotient.resize(width, AigLit::FALSE);
        partial.resize(width, AigLit::FALSE);
        (quotient, partial)
    }

    /// Two's-complement negation: invert and add one.
    pub(super) fn add_neg(&mut self, a: &[AigLit]) -> Vec<AigLit> {
        let inverted: Vec<AigLit> = a.iter().map(|lit| lit.not()).collect();
        self.add_ripple_carry_adder(&inverted, &[], AigLit::TRUE)
    }

    /// `c ? t : e` bit by bit, padding the shorter side with zeros.
    pub(super) fn mux_bits(&mut self, c: AigLit, t: &[AigLit], e: &[AigLit]) -> Vec<AigLit> {
        let width = t.len().max(e.len());
        (0..width)
            .map(|i| {
                let then_bit = t.get(i).copied().unwrap_or(AigLit::FALSE);
                let else_bit = e.get(i).copied().unwrap_or(AigLit::FALSE);
                self.add_ite(c, then_bit, else_bit)
            })
            .collect()
    }

    /// A shift by a symbolic amount: a barrel shifter, one stage per amount
    /// bit that can still move something, then saturation for everything
    /// larger. SMT-LIB: shifting by the width or more gives zero, or all sign
    /// bits for an arithmetic right shift.
    ///
    /// This used to be the identity -- `x << y` lowered as `x` -- so
    /// `x << 1 == 2` for `x = 1` came back UNSAT.
    pub(super) fn add_shift(
        &mut self,
        a: &[AigLit],
        amount: &[AigLit],
        kind: ShiftKind,
    ) -> Vec<AigLit> {
        let width = a.len();
        if width == 0 {
            return Vec::new();
        }
        let fill = if kind == ShiftKind::ArithmeticRight {
            a[width - 1]
        } else {
            AigLit::FALSE
        };
        // The caller refuses an amount of another width (noted unsupported).
        debug_assert_eq!(amount.len(), width, "a shift amount has the value's width");
        let mut out = a.to_vec();
        let mut stage = 0usize;
        while (1usize << stage) < width {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let step = 1usize << stage;
            let shifted: Vec<AigLit> = (0..width)
                .map(|j| match kind {
                    ShiftKind::Left if j >= step => out[j - step],
                    ShiftKind::Left => AigLit::FALSE,
                    _ if j + step < width => out[j + step],
                    _ => fill,
                })
                .collect();
            out = self.mux_bits(amount[stage], &shifted, &out);
            stage += 1;
        }
        // Any higher amount bit set means a shift of at least the width.
        let mut too_far = AigLit::FALSE;
        for &bit in &amount[stage..] {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            too_far = self.add_or(too_far, bit);
        }
        let saturated = vec![fill; width];
        self.mux_bits(too_far, &saturated, &out)
    }

    /// A shift by a constant, without building a shifter -- and without
    /// allocating the shift amount: this used to start from
    /// `vec![FALSE; shift]`, so a large constant allocated that many bits.
    pub(super) fn shift_by_constant(a: &[AigLit], amount: u64, kind: ShiftKind) -> Vec<AigLit> {
        let width = a.len();
        let fill = match (kind, a.last()) {
            (ShiftKind::ArithmeticRight, Some(&msb)) => msb,
            _ => AigLit::FALSE,
        };
        let shift = usize::try_from(amount).unwrap_or(usize::MAX);
        (0..width)
            .map(|j| match kind {
                ShiftKind::Left => j.checked_sub(shift).map_or(AigLit::FALSE, |from| a[from]),
                _ => j
                    .checked_add(shift)
                    .filter(|&from| from < width)
                    .map_or(fill, |from| a[from]),
            })
            .collect()
    }

    /// Signed quotient, remainder or modulus, straight from the SMT-LIB
    /// definitions: divide the magnitudes once, then fix the sign.
    ///
    /// Z3's `mk_sdiv_srem_smod` builds four unsigned dividers, one per sign
    /// combination, and chooses between them; one divider over absolute
    /// values computes the same functions. Division by zero needs no special
    /// case: it inherits `bvudiv`/`bvurem`'s answers through the formulas.
    pub(super) fn add_signed_division(
        &mut self,
        a: &[AigLit],
        b: &[AigLit],
        kind: SignedDivision,
    ) -> Vec<AigLit> {
        let width = a.len().max(b.len());
        if width == 0 {
            return Vec::new();
        }
        let pad = |bits: &[AigLit]| -> Vec<AigLit> {
            (0..width)
                .map(|i| bits.get(i).copied().unwrap_or(AigLit::FALSE))
                .collect()
        };
        let (a, b) = (pad(a), pad(b));
        let (a_negative, b_negative) = (a[width - 1], b[width - 1]);

        let neg_a = self.add_neg(&a);
        let neg_b = self.add_neg(&b);
        let abs_a = self.mux_bits(a_negative, &neg_a, &a);
        let abs_b = self.mux_bits(b_negative, &neg_b, &b);
        let (quotient, remainder) = self.add_udiv_urem(&abs_a, &abs_b);

        match kind {
            // Negative exactly when the signs differ.
            SignedDivision::Quotient => {
                let signs_differ = self.add_xor(a_negative, b_negative);
                let negated = self.add_neg(&quotient);
                self.mux_bits(signs_differ, &negated, &quotient)
            }
            // The dividend's sign.
            SignedDivision::Remainder => {
                let negated = self.add_neg(&remainder);
                self.mux_bits(a_negative, &negated, &remainder)
            }
            // The divisor's sign -- and zero stays zero, which is the case a
            // sign fix-up applied unconditionally gets wrong: `-u + t` would
            // turn a zero remainder into `t`.
            SignedDivision::Modulus => {
                let negated = self.add_neg(&remainder);
                let negated_plus_b = self.add_ripple_carry_adder(&negated, &b, AigLit::FALSE);
                let plus_b = self.add_ripple_carry_adder(&remainder, &b, AigLit::FALSE);
                // (a<0, b<0) -> -u ; (a<0, b>=0) -> -u + b
                let when_a_negative = self.mux_bits(b_negative, &negated, &negated_plus_b);
                // (a>=0, b<0) -> u + b ; (a>=0, b>=0) -> u
                let when_a_positive = self.mux_bits(b_negative, &plus_b, &remainder);
                let signed = self.mux_bits(a_negative, &when_a_negative, &when_a_positive);
                let zero = vec![AigLit::FALSE; width];
                let remainder_is_zero = self.add_eq(&remainder, &zero);
                self.mux_bits(remainder_is_zero, &zero, &signed)
            }
        }
    }

    /// `a < b`, unsigned: the borrow out of `a - b`, as a carry chain.
    ///
    /// Both operands at the wider width. This used to size the chain by `a`
    /// alone, so a wider `b` had its high bits ignored.
    pub(super) fn add_ult(&mut self, a: &[AigLit], b: &[AigLit]) -> AigLit {
        let width = a.len().max(b.len());
        let mut carry = AigLit::TRUE;
        for i in 0..width {
            if self.call_budget_exceeded.is_some() {
                return AigLit::FALSE;
            }
            let x = a.get(i).copied().unwrap_or(AigLit::FALSE);
            let y = b.get(i).copied().unwrap_or(AigLit::FALSE).not();
            let x_xor_y = self.add_xor(x, y);
            let both = self.add_and(x, y);
            let propagated = self.add_and(x_xor_y, carry);
            carry = self.add_or(both, propagated);
        }
        // carry out set: no borrow, a >= b.
        carry.not()
    }

    /// `a < b`, signed: flip both sign bits, then compare unsigned.
    ///
    /// On the bits themselves, with no constant involved. This used to XOR
    /// with the constant `1 << (size * 8 - 1)` -- a size read as *bytes*.
    /// Called with a size in bits, as fission-dir and every test do, a 6-bit
    /// operand got the mask `1 << 47`, which truncates to zero: the flip did
    /// nothing, and every signed comparison was silently unsigned. `27 <s 62`
    /// (62 being -2 in six bits) came back SAT. At 64 bits the mask was
    /// `1 << 511`, which overflows.
    pub(super) fn add_slt(&mut self, a: &[AigLit], b: &[AigLit]) -> AigLit {
        let width = a.len().max(b.len());
        if width == 0 {
            return AigLit::FALSE;
        }
        let pad = |bits: &[AigLit]| -> Vec<AigLit> {
            (0..width)
                .map(|i| bits.get(i).copied().unwrap_or(AigLit::FALSE))
                .collect()
        };
        let (mut a, mut b) = (pad(a), pad(b));
        a[width - 1] = a[width - 1].not();
        b[width - 1] = b[width - 1].not();
        self.add_ult(&a, &b)
    }

    pub fn add_full_adder(&mut self, a: AigLit, b: AigLit, cin: AigLit) -> (AigLit, AigLit) {
        // Seven gates, not nine: `a ^ b` is built from `a & b` and `!a & !b`
        // so the carry reuses `a & b`, and `(a ^ b) ^ cin` is built from
        // `(a ^ b) & cin` so the carry reuses that too.
        let both = self.add_and(a, b);
        let neither = self.add_and(a.not(), b.not());
        let a_xor_b = self.add_and(both.not(), neither.not());
        let carried = self.add_and(a_xor_b, cin);
        let cleared = self.add_and(a_xor_b.not(), cin.not());
        let sum = self.add_and(carried.not(), cleared.not());
        // cout = (a & b) | ((a ^ b) & cin)
        let cout = self.add_and(both.not(), carried.not()).not();
        (sum, cout)
    }

    pub fn add_ripple_carry_adder(
        &mut self,
        a_bits: &[AigLit],
        b_bits: &[AigLit],
        cin: AigLit,
    ) -> Vec<AigLit> {
        let len = std::cmp::max(a_bits.len(), b_bits.len());
        let mut sum_bits = Vec::with_capacity(len);
        let mut carry = cin;
        for i in 0..len {
            if self.call_budget_exceeded.is_some() {
                sum_bits.resize(len, AigLit::FALSE);
                return sum_bits;
            }
            let a = a_bits.get(i).copied().unwrap_or(AigLit::FALSE);
            let b = b_bits.get(i).copied().unwrap_or(AigLit::FALSE);
            let (sum, next_carry) = self.add_full_adder(a, b, carry);
            sum_bits.push(sum);
            carry = next_carry;
        }
        sum_bits
    }

    /// Bit pattern of a supported symbolic float operand. Unsupported widths
    /// taint the query; callers must never treat the placeholder as a verdict.
    pub(super) fn float_operand_bits(&mut self, bits: Vec<AigLit>) -> Vec<AigLit> {
        let width = bits.len();
        if FloatLayout::from_width(width as u32).is_none() {
            self.note_unsupported(format!("unsupported float bit-pattern width {width}"));
        }
        bits
    }

    /// Numeric `(equal, less)` of two same-layout floats: NaNs and invalid
    /// x87 encodings are unordered (both false), zeros of either sign are
    /// equal, everything else follows IEEE order.
    pub(super) fn float_compare(&mut self, a: &[AigLit], b: &[AigLit]) -> (AigLit, AigLit) {
        let a_nan = self.add_float_is_nan(a);
        let b_nan = self.add_float_is_nan(b);
        let a_invalid = self.add_float_invalid(a);
        let b_invalid = self.add_float_invalid(b);
        let nan = self.add_or(a_nan, b_nan);
        let invalid = self.add_or(a_invalid, b_invalid);
        let ordered = self.add_or(nan, invalid).not();
        let a = self.float_numeric_payload(a);
        let b = self.float_numeric_payload(b);
        let a_zero = self.add_eq(&a[..a.len() - 1], &[]);
        let b_zero = self.add_eq(&b[..b.len() - 1], &[]);
        let both_zero = self.add_and(a_zero, b_zero);
        let raw_equal = self.add_eq(&a, &b);
        let equal_or_zero = self.add_or(raw_equal, both_zero);
        let equal = self.add_and(ordered, equal_or_zero);
        let a_key = self.float_order_key(&a);
        let b_key = self.float_order_key(&b);
        let key_lt = self.add_ult(&a_key, &b_key);
        let nonzero_lt = self.add_and(key_lt, both_zero.not());
        let less = self.add_and(ordered, nonzero_lt);
        (equal, less)
    }

    pub(super) fn add_float_is_nan(&mut self, bits: &[AigLit]) -> AigLit {
        let Some(layout) = FloatLayout::from_width(bits.len() as u32) else {
            return AigLit::FALSE; // unsupported was recorded by float_operand_bits
        };
        let exponent = &bits[layout.exponent_lsb() as usize..bits.len() - 1];
        let fraction = &bits[..layout.fraction_bits as usize];
        let exp_all1 = exponent
            .iter()
            .copied()
            .fold(AigLit::TRUE, |acc, bit| self.add_and(acc, bit));
        let mant_nz = fraction
            .iter()
            .copied()
            .fold(AigLit::FALSE, |acc, bit| self.add_or(acc, bit));
        let nan = self.add_and(exp_all1, mant_nz);
        if layout.explicit_integer_bit {
            self.add_and(nan, bits[layout.fraction_bits as usize])
        } else {
            nan
        }
    }

    /// x87 encodings with nonzero exponent and J=0 are unsupported. They
    /// produce an unordered result in the masked-invalid value abstraction,
    /// not a genuine NaN classification. Actual traps/flags are not modeled.
    pub(super) fn add_float_invalid(&mut self, bits: &[AigLit]) -> AigLit {
        if bits.len() != 80 {
            return AigLit::FALSE;
        }
        let exponent_nonzero = bits[64..79]
            .iter()
            .copied()
            .fold(AigLit::FALSE, |acc, bit| self.add_or(acc, bit));
        self.add_and(exponent_nonzero, bits[63].not())
    }

    /// Canonical numerical payload: x87 pseudo-denormals (E=0,J=1)
    /// have the same value as E=1,J=1. Drop the explicit integer bit after
    /// canonicalization; the remaining 79 bits order like an implicit format.
    pub(super) fn float_numeric_payload(&mut self, bits: &[AigLit]) -> Vec<AigLit> {
        if bits.len() != 80 {
            return bits.to_vec();
        }
        let exponent_zero = self.add_eq(&bits[64..79], &[]);
        let pseudo = self.add_and(exponent_zero, bits[63]);
        let mut normalized = bits[..63].to_vec();
        normalized.push(self.add_or(bits[64], pseudo));
        normalized.extend_from_slice(&bits[65..80]);
        normalized
    }

    /// For non-NaNs, complement negative encodings and flip the sign bit
    /// of nonnegative encodings. Unsigned ordering then matches IEEE
    /// numerical order, except -0/+0 which the predicate handles separately.
    fn float_order_key(&mut self, bits: &[AigLit]) -> Vec<AigLit> {
        let (&sign, magnitude) = bits.split_last().expect("validated float width");
        let mut key: Vec<_> = magnitude
            .iter()
            .map(|&bit| self.add_xor(bit, sign))
            .collect();
        key.push(sign.not());
        key
    }
}
