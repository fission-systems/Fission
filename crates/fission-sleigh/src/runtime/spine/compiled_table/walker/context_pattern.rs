//! Context changes and pattern-expression evaluation.
use super::*;

impl<'a, 'b, 'p> CompiledParserWalker<'a, 'b, 'p> {
    pub(super) fn apply_context_change(
        &mut self,
        change: &crate::compiler::CompiledContextOp,
    ) -> Result<()> {
        if let Some(expr) = &change.expr {
            let saved_cursor = self.cursor;
            let raw = context_change_expr_word(self.eval_pattern_expression(expr)?)?;
            self.cursor = saved_cursor;
            let value = shifted_context_change_word(raw, change.shift)?;
            set_packed_context_word(
                &mut self.context_register,
                change.word_index,
                value,
                context_change_mask_word(change.mask)?,
            )?;
            set_packed_context_word(
                &mut self.context_known_mask,
                change.word_index,
                context_change_mask_word(change.mask)?,
                context_change_mask_word(change.mask)?,
            )?;
            if crate::runtime::diagnostics::terminal_reselect_trace_enabled() {
                eprintln!(
                    "[context-change expr] word={} mask=0x{:08x} value=0x{:08x} ctx=0x{:016x} known=0x{:016x}",
                    change.word_index,
                    context_change_mask_word(change.mask)?,
                    value,
                    self.context_register,
                    self.context_known_mask,
                );
            }
            Ok(())
        } else {
            if change.bit_offset >= 64 {
                let value = u32::try_from(change.value)
                    .map_err(|_| anyhow!("context word value exceeds u32"))?;
                let mask = context_change_mask_word(change.mask)?;
                set_packed_context_word(
                    &mut self.context_register,
                    change.word_index,
                    value,
                    mask,
                )?;
                set_packed_context_word(
                    &mut self.context_known_mask,
                    change.word_index,
                    mask,
                    mask,
                )?;
                return Ok(());
            }
            let field_mask = if change.bit_width >= 64 {
                u64::MAX
            } else {
                (1u64 << change.bit_width) - 1
            };
            let masked_value = change.value & field_mask;
            set_packed_context_bits(
                &mut self.context_register,
                change.bit_offset,
                change.bit_width,
                masked_value,
            )?;
            set_packed_context_bits(
                &mut self.context_known_mask,
                change.bit_offset,
                change.bit_width,
                field_mask,
            )?;
            if crate::runtime::diagnostics::terminal_reselect_trace_enabled() {
                eprintln!(
                    "[context-change bits] start={} width={} value=0x{:x} ctx=0x{:016x} known=0x{:016x}",
                    change.bit_offset,
                    change.bit_width,
                    masked_value,
                    self.context_register,
                    self.context_known_mask,
                );
            }
            Ok(())
        }
    }

    pub(super) fn token_base_for_sla_field(&mut self, operand_absolute_offset: usize) -> usize {
        operand_absolute_offset
    }

    pub(super) fn advance_cursor_past_sla_field(
        &mut self,
        token_base: usize,
        encoded_size: u32,
    ) -> Result<()> {
        if self.sla_field_is_within_constructor_minimum(token_base, encoded_size)? {
            return Ok(());
        }
        let field_end = token_base
            .checked_add(checked_u32_to_usize(
                encoded_size,
                "SLA token field encoded size",
            )?)
            .ok_or_else(|| anyhow!("SLA token field end offset overflowed"))?;
        self.cursor = self.cursor.max(field_end);
        Ok(())
    }

    fn sla_field_is_within_constructor_minimum(
        &self,
        token_base: usize,
        encoded_size: u32,
    ) -> Result<bool> {
        let constructor_end = self
            .ctx
            .cursor
            .checked_add(checked_u32_to_usize(
                self.selection.constructor.minimum_length,
                "constructor minimum length",
            )?)
            .ok_or_else(|| anyhow!("constructor minimum token range overflowed"))?;
        let token_end = token_base
            .checked_add(checked_u32_to_usize(
                encoded_size,
                "SLA token field encoded size",
            )?)
            .ok_or_else(|| anyhow!("SLA token field end offset overflowed"))?;
        Ok(token_base == self.ctx.cursor && token_end <= constructor_end)
    }

    pub(super) fn eval_operand_pattern_expression(
        &mut self,
        expr: &CompiledPatternExpression,
        operand_absolute_offset: usize,
        _role: &str,
    ) -> Result<(i64, u32)> {
        let token_base = self.token_base_for_sla_field(operand_absolute_offset);
        let value = self.eval_pattern_expression_at(expr, token_base)?;
        let encoded_size = if let Some(span) = pattern_expression_primary_sla_token_span(0, expr)? {
            let encoded_size = span.byte_width()?;
            let span_end = span.relative_end()?;
            self.advance_cursor_past_sla_field(token_base, span_end)?;
            encoded_size
        } else {
            0
        };
        Ok((value, encoded_size))
    }

    pub(super) fn eval_pattern_expression(
        &mut self,
        expr: &CompiledPatternExpression,
    ) -> Result<i64> {
        self.eval_pattern_expression_at(expr, self.ctx.cursor)
    }

    fn eval_pattern_expression_at(
        &mut self,
        expr: &CompiledPatternExpression,
        token_base: usize,
    ) -> Result<i64> {
        match expr {
            CompiledPatternExpression::Constant(value) => Ok(*value),
            CompiledPatternExpression::InstStart => {
                super::binding_address_use::read_pc();
                let word_size = self.compiled.sla_default_space_word_size();
                Ok(u64_to_i64_bits(self.ctx.address / word_size))
            }
            CompiledPatternExpression::InstNext => {
                // Prefer shared root fallthrough so trailing immediates are included.
                let word_size = self.compiled.sla_default_space_word_size();
                Ok(u64_to_i64_bits(self.resolve_inst_next_addr()? / word_size))
            }
            CompiledPatternExpression::InstNext2 => {
                bail!("pattern expression inst_next2 requires delayed instruction context")
            }
            CompiledPatternExpression::TokenField {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
            } => Ok(u64_to_i64_bits(read_sla_token_field_at(
                self.ctx,
                token_base,
                *big_endian,
                *sign_bit,
                *bit_start,
                *bit_end,
                *byte_start,
                *byte_end,
                *shift,
            )?)),
            CompiledPatternExpression::ContextField {
                sign_bit,
                bit_start,
                bit_end,
                byte_start: _,
                byte_end: _,
                shift: _,
            } => {
                let bit_width = bit_end
                    .checked_sub(*bit_start)
                    .and_then(|value| value.checked_add(1))
                    .ok_or_else(|| anyhow!("invalid context field {}..{}", bit_start, bit_end))?;
                let raw = u64::from(packed_context_bits(
                    self.context_register,
                    *bit_start,
                    bit_width,
                )?);
                pattern_context_bits_i64(raw, bit_width, *sign_bit)
            }
            CompiledPatternExpression::OperandValue { index } => {
                self.eval_operand_value_expression(*index)
            }
            CompiledPatternExpression::Add(lhs, rhs) => checked_pattern_add(
                self.eval_pattern_expression_at(lhs, token_base)?,
                self.eval_pattern_expression_at(rhs, token_base)?,
            ),
            CompiledPatternExpression::Sub(lhs, rhs) => checked_pattern_sub(
                self.eval_pattern_expression_at(lhs, token_base)?,
                self.eval_pattern_expression_at(rhs, token_base)?,
            ),
            CompiledPatternExpression::Mul(lhs, rhs) => Ok(wrapping_pattern_mul(
                self.eval_pattern_expression_at(lhs, token_base)?,
                self.eval_pattern_expression_at(rhs, token_base)?,
            )),
            CompiledPatternExpression::Div(lhs, rhs) => {
                let rhs = self.eval_pattern_expression_at(rhs, token_base)?;
                checked_pattern_div(self.eval_pattern_expression_at(lhs, token_base)?, rhs)
            }
            CompiledPatternExpression::LeftShift(lhs, rhs) => checked_pattern_left_shift(
                self.eval_pattern_expression_at(lhs, token_base)?,
                self.eval_pattern_expression_at(rhs, token_base)?,
            ),
            CompiledPatternExpression::RightShift(lhs, rhs) => checked_pattern_right_shift(
                self.eval_pattern_expression_at(lhs, token_base)?,
                self.eval_pattern_expression_at(rhs, token_base)?,
            ),
            CompiledPatternExpression::And(lhs, rhs) => Ok(self
                .eval_pattern_expression_at(lhs, token_base)?
                & self.eval_pattern_expression_at(rhs, token_base)?),
            CompiledPatternExpression::Or(lhs, rhs) => Ok(self
                .eval_pattern_expression_at(lhs, token_base)?
                | self.eval_pattern_expression_at(rhs, token_base)?),
            CompiledPatternExpression::Xor(lhs, rhs) => Ok(self
                .eval_pattern_expression_at(lhs, token_base)?
                ^ self.eval_pattern_expression_at(rhs, token_base)?),
            CompiledPatternExpression::Negate(inner) => {
                checked_pattern_negate(self.eval_pattern_expression_at(inner, token_base)?)
            }
            CompiledPatternExpression::Not(inner) => {
                Ok(!self.eval_pattern_expression_at(inner, token_base)?)
            }
        }
    }

    // The selection borrows immutable frontend metadata. Keep that lifetime
    // rather than adding a temporary Arc owner across mutable walker calls.
    pub(super) fn operand_spec_for_expression(
        &self,
        operand_index: usize,
    ) -> Result<&'a CompiledOperandSpec> {
        let constructor = self.selection.constructor;
        constructor
            .constructor_template
            .handles
            .get(operand_index)
            .map(|handle| handle.spec.as_ref())
            .ok_or_else(|| anyhow!("missing operand {operand_index} for pattern expression"))
    }

    pub(super) fn eval_operand_value_expression(&mut self, operand_index: usize) -> Result<i64> {
        let spec = self.operand_spec_for_expression(operand_index)?;
        let operand_absolute_offset = self.operand_absolute_offset(spec)?;
        match spec {
            CompiledOperandSpec::SlaTokenField {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                ..
            }
            | CompiledOperandSpec::SlaVarnodeList {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                ..
            }
            | CompiledOperandSpec::SlaValueMap {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                ..
            } => Ok(u64_to_i64_bits(read_sla_token_field_at(
                self.ctx,
                operand_absolute_offset,
                *big_endian,
                *sign_bit,
                *bit_start,
                *bit_end,
                *byte_start,
                *byte_end,
                *shift,
            )?)),
            CompiledOperandSpec::SlaVarnodeListExpression { expr, .. }
            | CompiledOperandSpec::SlaValueMapExpression { expr, .. }
            | CompiledOperandSpec::SlaPatternExpression { expr, .. } => {
                let token_base = self.token_base_for_sla_field(operand_absolute_offset);
                self.eval_pattern_expression_at(expr, token_base)
            }
            CompiledOperandSpec::ContextFieldExtraction {
                bit_offset,
                bit_width,
                sign_extend,
            } => {
                let raw = u64::from(packed_context_bits(
                    self.context_register,
                    *bit_offset,
                    *bit_width,
                )?);
                pattern_context_bits_i64(raw, *bit_width, *sign_extend)
            }
            CompiledOperandSpec::SlaFixedVarnode { .. }
            | CompiledOperandSpec::SubtableEvaluation { .. } => {
                self.decode_operand(operand_index)?;
                let handle = self
                    .handles
                    .get(operand_index)
                    .and_then(|value| value.as_ref())
                    .ok_or_else(|| {
                        anyhow!("operand {operand_index} was not decoded for pattern expression")
                    })?;
                let fixed = &handle.fixed;
                if fixed.offset_space.is_none()
                    && fixed
                        .space
                        .as_ref()
                        .is_some_and(|space| &*space.name == "const" || space.index == 0)
                {
                    return Ok(u64_to_i64_bits(fixed.offset_offset));
                }
                bail!(
                    "operand {operand_index} has no evaluable defining expression for pattern expression"
                )
            }
        }
    }
}
