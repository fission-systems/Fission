use super::expr_ops::full_bits_mask;
use super::{AigLit, AigManager, CircuitCost, ShiftKind};
use crate::known_bits::KnownBits;
use crate::validate::DagNodeId;

impl AigManager {
    pub(super) fn adaptive_known_bit(known: &KnownBits, index: usize) -> Option<AigLit> {
        if index >= known.width() as usize {
            return None;
        }
        let bit = index as u32;
        if known.known_zero().bit(bit) {
            Some(AigLit::FALSE)
        } else if known.known_one().bit(bit) {
            Some(AigLit::TRUE)
        } else {
            None
        }
    }

    pub(super) fn effective_width_from_bits(bits: &[AigLit]) -> usize {
        bits.iter()
            .rposition(|&bit| bit != AigLit::FALSE)
            .map_or(0, |index| index + 1)
    }

    pub(super) fn constant_value_from_bits(bits: &[AigLit]) -> Option<u64> {
        if bits.len() > 64 {
            return None;
        }
        let mut value = 0u64;
        for (index, &bit) in bits.iter().enumerate() {
            if bit == AigLit::TRUE {
                value |= 1u64 << index;
            } else if bit != AigLit::FALSE {
                return None;
            }
        }
        Some(value)
    }

    fn add_majority_adaptive(&mut self, a: AigLit, b: AigLit, c: AigLit) -> AigLit {
        if a == AigLit::FALSE {
            return self.add_and(b, c);
        }
        if a == AigLit::TRUE {
            return self.add_or(b, c);
        }
        if b == AigLit::FALSE {
            return self.add_and(a, c);
        }
        if b == AigLit::TRUE {
            return self.add_or(a, c);
        }
        if c == AigLit::FALSE {
            return self.add_and(a, b);
        }
        if c == AigLit::TRUE {
            return self.add_or(a, b);
        }
        // (a & b) | (c & (a | b))
        let both = self.add_and(a, b);
        let either = self.add_or(a, b);
        let carried = self.add_and(c, either);
        self.add_or(both, carried)
    }

    fn add_ripple_carry_adder_adaptive(
        &mut self,
        a_bits: &[AigLit],
        b_bits: &[AigLit],
        cin: AigLit,
        width: usize,
        known: Option<&KnownBits>,
    ) -> (Vec<AigLit>, AigLit) {
        self.add_ripple_carry_adder_adaptive_masked(
            a_bits,
            b_bits,
            cin,
            width,
            known,
            full_bits_mask(width),
        )
    }

    pub(super) fn add_ripple_carry_adder_adaptive_masked(
        &mut self,
        a_bits: &[AigLit],
        b_bits: &[AigLit],
        cin: AigLit,
        width: usize,
        known: Option<&KnownBits>,
        output_mask: u64,
    ) -> (Vec<AigLit>, AigLit) {
        let mut sum_bits = Vec::with_capacity(width);
        let mut carry = cin;
        for index in 0..width {
            if self.call_budget_exceeded.is_some() {
                sum_bits.resize(width, AigLit::FALSE);
                return (sum_bits, AigLit::FALSE);
            }
            let a = a_bits.get(index).copied().unwrap_or(AigLit::FALSE);
            let b = b_bits.get(index).copied().unwrap_or(AigLit::FALSE);
            let demanded = (output_mask >> index) & 1 == 1;
            if !demanded {
                // The carry still propagates, but an undemanded sum gate is
                // dead: compute only the majority transition.
                carry = self.add_majority_adaptive(a, b, carry);
                sum_bits.push(AigLit::FALSE);
                continue;
            }
            if let Some(fixed) = known.and_then(|bits| Self::adaptive_known_bit(bits, index)) {
                carry = self.add_majority_adaptive(a, b, carry);
                sum_bits.push(fixed);
                self.stats.known_bit_substitutions += 1;
                self.stats.adaptive_lowering_hits += 1;
                continue;
            }
            let (sum, next) = if a == AigLit::FALSE && b == AigLit::FALSE {
                (carry, AigLit::FALSE)
            } else if a == AigLit::TRUE && b == AigLit::TRUE {
                (carry, AigLit::TRUE)
            } else if (a == AigLit::FALSE && b == AigLit::TRUE)
                || (a == AigLit::TRUE && b == AigLit::FALSE)
            {
                (carry.not(), carry)
            } else {
                self.add_full_adder(a, b, carry)
            };
            sum_bits.push(sum);
            carry = next;
        }
        (sum_bits, carry)
    }

    pub(super) fn add_multiplier_by_constant(
        &mut self,
        a_bits: &[AigLit],
        value: u64,
        width: usize,
    ) -> Vec<AigLit> {
        let mask = if width >= 64 {
            u64::MAX
        } else {
            (1u64 << width) - 1
        };
        let value = value & mask;
        let mut padded = a_bits.to_vec();
        padded.resize(width, AigLit::FALSE);
        if value == 0 {
            return vec![AigLit::FALSE; width];
        }
        if value == 1 {
            return padded;
        }
        if value.is_power_of_two() {
            return Self::shift_by_constant(
                &padded,
                u64::from(value.trailing_zeros()),
                ShiftKind::Left,
            );
        }
        enum ConstantMulStrategy {
            ShiftAdd,
            Mersenne(u32),
            Complement(u64),
        }
        let mut best_cost = Self::constant_mul_shift_add_cost(value, width);
        let mut strategy = ConstantMulStrategy::ShiftAdd;
        let mut candidates = 1u64;
        if value.count_ones() > 2 {
            if let Some(shift) = value
                .checked_add(1)
                .filter(|next| next.is_power_of_two())
                .map(|next| next.trailing_zeros())
                .or_else(|| (value == mask).then_some(width as u32))
            {
                if shift <= 64 {
                    candidates += 1;
                    let cost = Self::constant_mul_sub_cost(width);
                    if cost.better_than(best_cost) {
                        best_cost = cost;
                        strategy = ConstantMulStrategy::Mersenne(shift);
                    }
                }
            }
        }
        let modulus_complement = value.wrapping_neg() & mask;
        if modulus_complement != 0 && modulus_complement.count_ones() < value.count_ones() {
            candidates += 1;
            let cost = Self::constant_mul_negate_cost(width)
                .add(Self::constant_mul_best_cost(modulus_complement, width));
            if cost.better_than(best_cost) {
                strategy = ConstantMulStrategy::Complement(modulus_complement);
            }
        }
        if candidates > 1 {
            self.stats.cost_model_decisions += 1;
        }
        match strategy {
            ConstantMulStrategy::Mersenne(shift) => {
                let shifted = Self::shift_by_constant(&padded, u64::from(shift), ShiftKind::Left);
                return self.sub_adaptive(&shifted, &padded, None);
            }
            ConstantMulStrategy::Complement(modulus_complement) => {
                let inner = self.add_multiplier_by_constant(&padded, modulus_complement, width);
                let inverted: Vec<AigLit> = inner.iter().map(|bit| bit.not()).collect();
                return self
                    .add_ripple_carry_adder_adaptive(&inverted, &[], AigLit::TRUE, width, None)
                    .0;
            }
            ConstantMulStrategy::ShiftAdd => {}
        }
        let mut accumulator: Option<Vec<AigLit>> = None;
        let mut bits = value;
        while bits != 0 {
            if self.call_budget_exceeded.is_some() {
                break;
            }
            let shift = bits.trailing_zeros();
            let partial = Self::shift_by_constant(&padded, u64::from(shift), ShiftKind::Left);
            accumulator = Some(match accumulator {
                None => partial,
                Some(previous) => self.add_ripple_carry_adder(&previous, &partial, AigLit::FALSE),
            });
            bits &= bits - 1;
        }
        accumulator.unwrap_or_else(|| vec![AigLit::FALSE; width])
    }

    fn constant_mul_shift_add_cost(value: u64, width: usize) -> CircuitCost {
        let additions = u64::from(value.count_ones().saturating_sub(1));
        let w = width as u64;
        CircuitCost::new(
            additions.saturating_mul(w).saturating_mul(7),
            additions.saturating_mul(w).min(u64::from(u32::MAX)) as u32,
            additions.saturating_mul(w),
        )
    }

    pub(crate) fn constant_mul_negate_cost(width: usize) -> CircuitCost {
        let w = width as u64;
        CircuitCost::new(w.saturating_mul(7), w.min(u64::from(u32::MAX)) as u32, w)
    }

    fn constant_mul_sub_cost(width: usize) -> CircuitCost {
        Self::constant_mul_negate_cost(width)
    }

    pub(crate) fn constant_mul_best_cost(value: u64, width: usize) -> CircuitCost {
        let mask = if width >= 64 {
            u64::MAX
        } else {
            (1u64 << width) - 1
        };
        let value = value & mask;
        if value == 0 || value == 1 || value.is_power_of_two() {
            return CircuitCost::new(0, 0, width as u64);
        }
        let mut best = Self::constant_mul_shift_add_cost(value, width);
        if value.count_ones() > 2 {
            if let Some(shift) = value
                .checked_add(1)
                .filter(|next| next.is_power_of_two())
                .map(|next| next.trailing_zeros())
                .or_else(|| (value == mask).then_some(width as u32))
            {
                if shift <= 64 {
                    let candidate = Self::constant_mul_sub_cost(width);
                    if candidate.better_than(best) {
                        best = candidate;
                    }
                }
            }
        }
        let complement = value.wrapping_neg() & mask;
        if complement != 0 && complement.count_ones() < value.count_ones() {
            let candidate = Self::constant_mul_negate_cost(width)
                .add(Self::constant_mul_best_cost(complement, width));
            if candidate.better_than(best) {
                best = candidate;
            }
        }
        best
    }

    fn add_multiplier_sparse(
        &mut self,
        a_bits: &[AigLit],
        b_bits: &[AigLit],
        width: usize,
    ) -> Vec<AigLit> {
        if width == 0 {
            return Vec::new();
        }
        let a_active: Vec<usize> = (0..width)
            .filter(|&i| a_bits.get(i).copied().unwrap_or(AigLit::FALSE) != AigLit::FALSE)
            .collect();
        let b_active: Vec<usize> = (0..width)
            .filter(|&i| b_bits.get(i).copied().unwrap_or(AigLit::FALSE) != AigLit::FALSE)
            .collect();
        if a_active.is_empty() || b_active.is_empty() {
            return vec![AigLit::FALSE; width];
        }
        let full_candidates = (width as u64).saturating_mul(width as u64 + 1) / 2;
        let mut candidate_pairs = 0u64;
        // Use the operand with fewer set/unknown bits as the outer row, so a
        // sparse multiplier skips entire zero rows and inner zero terms.
        let (outer_indices, outer_bits, inner_indices, inner_bits) =
            if b_active.len() <= a_active.len() {
                (&b_active, b_bits, &a_active, a_bits)
            } else {
                (&a_active, a_bits, &b_active, b_bits)
            };
        let mut product: Option<Vec<AigLit>> = None;
        for &i in outer_indices {
            if i >= width || self.call_budget_exceeded.is_some() {
                continue;
            }
            let multiplier_bit = outer_bits.get(i).copied().unwrap_or(AigLit::FALSE);
            if multiplier_bit == AigLit::FALSE {
                continue;
            }
            let mut partial = vec![AigLit::FALSE; width];
            let mut any_terms = false;
            for &j in inner_indices {
                let Some(position) = i.checked_add(j).filter(|&pos| pos < width) else {
                    if j > width.saturating_sub(i) {
                        break;
                    }
                    continue;
                };
                candidate_pairs += 1;
                let inner_bit = inner_bits.get(j).copied().unwrap_or(AigLit::FALSE);
                let term = self.add_and(inner_bit, multiplier_bit);
                if term != AigLit::FALSE {
                    partial[position] = term;
                    any_terms = true;
                }
            }
            if !any_terms {
                continue;
            }
            product = Some(match product {
                None => partial,
                Some(previous) => self.add_product_row(&previous, &partial, width),
            });
        }
        if candidate_pairs < full_candidates {
            self.stats.range_aware_multiplications += 1;
            self.stats.skipped_partial_products += full_candidates - candidate_pairs;
            self.stats.adaptive_lowering_hits += 1;
        }
        product.unwrap_or_else(|| vec![AigLit::FALSE; width])
    }

    fn add_product_row(
        &mut self,
        product: &[AigLit],
        partial: &[AigLit],
        width: usize,
    ) -> Vec<AigLit> {
        let effective =
            Self::effective_width_from_bits(product).max(Self::effective_width_from_bits(partial));
        let needed = if effective == 0 {
            0
        } else {
            effective.saturating_add(1).min(width)
        };
        if needed == 0 {
            return vec![AigLit::FALSE; width];
        }
        let mut sum =
            self.add_ripple_carry_adder(&product[..needed], &partial[..needed], AigLit::FALSE);
        sum.resize(width, AigLit::FALSE);
        sum
    }

    pub(super) fn mul_adaptive(&mut self, a_bits: &[AigLit], b_bits: &[AigLit]) -> Vec<AigLit> {
        let width = a_bits.len().max(b_bits.len());
        if width == 0 {
            return Vec::new();
        }
        let constant_case = if let Some(value) = Self::constant_value_from_bits(a_bits) {
            Some((value, b_bits))
        } else {
            Self::constant_value_from_bits(b_bits).map(|value| (value, a_bits))
        };
        if let Some((value, operand)) = constant_case {
            self.stats.constant_multiplications += 1;
            self.stats.adaptive_lowering_hits += 1;
            let mask = if width >= 64 {
                u64::MAX
            } else {
                (1u64 << width) - 1
            };
            let value = value & mask;
            let effective_operand = Self::effective_width_from_bits(operand);
            if value == 0 || effective_operand == 0 {
                return vec![AigLit::FALSE; width];
            }
            let constant_width = 64 - value.leading_zeros() as usize;
            let needed = effective_operand.saturating_add(constant_width).min(width);
            if needed < width {
                self.stats.effective_width_operations += 1;
            }
            let mut product = self.add_multiplier_by_constant(operand, value, needed);
            product.resize(width, AigLit::FALSE);
            return product;
        }
        let effective_a = Self::effective_width_from_bits(a_bits);
        let effective_b = Self::effective_width_from_bits(b_bits);
        let needed = effective_a.saturating_add(effective_b).min(width);
        if needed == 0 {
            return vec![AigLit::FALSE; width];
        }
        if needed < width {
            self.stats.effective_width_operations += 1;
            self.stats.adaptive_lowering_hits += 1;
        }
        let mut product = self.add_multiplier_sparse(a_bits, b_bits, needed);
        product.resize(width, AigLit::FALSE);
        product
    }

    pub(super) fn add_adaptive(
        &mut self,
        a_bits: &[AigLit],
        b_bits: &[AigLit],
        known: Option<&KnownBits>,
    ) -> Vec<AigLit> {
        let width = a_bits.len().max(b_bits.len());
        if width == 0 {
            return Vec::new();
        }
        let max_effective =
            Self::effective_width_from_bits(a_bits).max(Self::effective_width_from_bits(b_bits));
        let needed = if max_effective == 0 {
            0
        } else {
            max_effective.saturating_add(1).min(width)
        };
        let mut sum = if needed == 0 {
            Vec::new()
        } else {
            self.add_ripple_carry_adder_adaptive(a_bits, b_bits, AigLit::FALSE, needed, known)
                .0
        };
        if needed < width {
            sum.resize(width, AigLit::FALSE);
            self.stats.effective_width_operations += 1;
            self.stats.carry_chain_prunings += (width - needed) as u64;
            self.stats.adaptive_lowering_hits += 1;
        }
        sum
    }

    pub(super) fn sub_adaptive(
        &mut self,
        a_bits: &[AigLit],
        b_bits: &[AigLit],
        known: Option<&KnownBits>,
    ) -> Vec<AigLit> {
        let width = a_bits.len().max(b_bits.len());
        if width == 0 {
            return Vec::new();
        }
        let max_effective =
            Self::effective_width_from_bits(a_bits).max(Self::effective_width_from_bits(b_bits));
        let needed = max_effective.min(width);
        let b_inverted: Vec<AigLit> = (0..needed)
            .map(|index| b_bits.get(index).copied().unwrap_or(AigLit::FALSE).not())
            .collect();
        let (mut difference, carry) = if needed == 0 {
            (Vec::new(), AigLit::TRUE)
        } else {
            self.add_ripple_carry_adder_adaptive(a_bits, &b_inverted, AigLit::TRUE, needed, known)
        };
        let tail = carry.not();
        if needed < width {
            difference.resize(width, tail);
            self.stats.effective_width_operations += 1;
            self.stats.carry_chain_prunings += (width - needed) as u64;
            self.stats.adaptive_lowering_hits += 1;
        }
        difference
    }

    fn add_ult_core(&mut self, a: &[AigLit], b: &[AigLit], width: usize) -> AigLit {
        let mut carry = AigLit::TRUE;
        for index in 0..width {
            if self.call_budget_exceeded.is_some() {
                return AigLit::FALSE;
            }
            let x = a.get(index).copied().unwrap_or(AigLit::FALSE);
            let y = b.get(index).copied().unwrap_or(AigLit::FALSE).not();
            carry = self.add_majority_adaptive(x, y, carry);
        }
        carry.not()
    }

    pub(super) fn add_ult_adaptive(&mut self, a: &[AigLit], b: &[AigLit]) -> AigLit {
        let width = a.len().max(b.len());
        let mut effective = width;
        while effective > 0 {
            let index = effective - 1;
            let ai = a.get(index).copied().unwrap_or(AigLit::FALSE);
            let bi = b.get(index).copied().unwrap_or(AigLit::FALSE);
            if ai == bi {
                effective -= 1;
                continue;
            }
            if ai == AigLit::TRUE && bi == AigLit::FALSE {
                self.stats.comparator_narrowings += 1;
                self.stats.adaptive_lowering_hits += 1;
                return AigLit::FALSE;
            }
            if ai == AigLit::FALSE && bi == AigLit::TRUE {
                self.stats.comparator_narrowings += 1;
                self.stats.adaptive_lowering_hits += 1;
                return AigLit::TRUE;
            }
            break;
        }
        if effective == 0 {
            if width > 0 {
                self.stats.comparator_narrowings += 1;
                self.stats.adaptive_lowering_hits += 1;
            }
            return AigLit::FALSE;
        }
        if effective < width {
            self.stats.comparator_narrowings += 1;
            self.stats.adaptive_lowering_hits += 1;
        }
        self.add_ult_core(a, b, effective)
    }

    pub(super) fn add_slt_adaptive(&mut self, a: &[AigLit], b: &[AigLit]) -> AigLit {
        let width = a.len().max(b.len());
        if width == 0 {
            return AigLit::FALSE;
        }
        let padded = |bits: &[AigLit]| -> Vec<AigLit> {
            (0..width)
                .map(|index| bits.get(index).copied().unwrap_or(AigLit::FALSE))
                .collect()
        };
        let mut a_padded = padded(a);
        let mut b_padded = padded(b);
        let sign_a = a_padded[width - 1];
        let sign_b = b_padded[width - 1];
        if sign_a == sign_b {
            self.stats.comparator_narrowings += 1;
            self.stats.adaptive_lowering_hits += 1;
            if width == 1 {
                return AigLit::FALSE;
            }
            return self.add_ult_adaptive(&a_padded[..width - 1], &b_padded[..width - 1]);
        }
        if sign_a == AigLit::TRUE && sign_b == AigLit::FALSE {
            self.stats.comparator_narrowings += 1;
            self.stats.adaptive_lowering_hits += 1;
            return AigLit::TRUE;
        }
        if sign_a == AigLit::FALSE && sign_b == AigLit::TRUE {
            self.stats.comparator_narrowings += 1;
            self.stats.adaptive_lowering_hits += 1;
            return AigLit::FALSE;
        }
        a_padded[width - 1] = sign_a.not();
        b_padded[width - 1] = sign_b.not();
        self.add_ult_adaptive(&a_padded, &b_padded)
    }

    pub(super) fn apply_adaptive_known_bits(&mut self, id: DagNodeId, bits: &mut [AigLit]) {
        if !self.adaptive_lowering_enabled || !self.expr_dag.node(id).is_pure_bv {
            return;
        }
        let Some(known) = self.expr_dag.known_bits(id) else {
            return;
        };
        if known.width() as usize != bits.len() {
            return;
        }
        let mut changed = 0u64;
        for (index, bit) in bits.iter_mut().enumerate() {
            if let Some(fixed) = Self::adaptive_known_bit(&known, index) {
                if *bit != fixed {
                    *bit = fixed;
                    changed += 1;
                }
            }
        }
        if changed > 0 {
            self.stats.known_bit_substitutions += changed;
            self.stats.adaptive_lowering_hits += 1;
        }
    }
}
