//! Operand decoding, offsets and operand binding.
use super::*;

impl<'a, 'b, 'p> CompiledParserWalker<'a, 'b, 'p> {
    pub(super) fn decode_operand(&mut self, operand_index: usize) -> Result<()> {
        if self
            .handles
            .get(operand_index)
            .is_some_and(|handle| handle.is_some())
        {
            return Ok(());
        }
        let template: &'a crate::compiler::CompiledHandleTemplate = self
            .selection
            .constructor
            .constructor_template
            .handles
            .get(operand_index)
            .ok_or_else(|| anyhow!("missing handle template {operand_index}"))?;
        if let Err(err) = self.decode_operand_framed(operand_index, template) {
            if err.downcast_ref::<SleighParserPath>().is_none() {
                self.pool.walk_stack.push(WalkFrame::Operand(operand_index));
            }
            return Err(err);
        }
        Ok(())
    }

    fn decode_operand_framed(
        &mut self,
        operand_index: usize,
        template: &'a crate::compiler::CompiledHandleTemplate,
    ) -> Result<()> {
        if self.owns_inst_next {
            // Active operand is counted via local construct/cursor progress; keep
            // only *later* operands in unbound_min.
            let op_min = template.minimum_length as usize;
            let u = self.inst_next_shared.unbound_min.get();
            self.inst_next_shared
                .unbound_min
                .set(u.saturating_sub(op_min));
            // Keep floor in sync if root minimum_length grew.
            let r = self.inst_next_shared.root_min_length.get();
            self.inst_next_shared
                .root_min_length
                .set(r.max(self.minimum_length));
        }
        let operand_absolute_offset = self.operand_absolute_offset(&template.spec)?;
        let binding = self.bind_operand(template, operand_absolute_offset)?;
        let handle_index = operand_index;
        let operand_relative_length = match binding.subtable_state.as_ref() {
            Some(state) => state.relative_length,
            None => usize::try_from(template.minimum_length)
                .map_err(|_| anyhow!("operand minimum length exceeds usize"))?,
        };
        if self.owns_inst_next {
            let end = operand_absolute_offset.saturating_add(operand_relative_length);
            let b = self.inst_next_shared.bound_end.get();
            self.inst_next_shared
                .bound_end
                .set(b.max(end).max(self.cursor));
        }
        if self.bind_mode == BindMode::Full {
            self.walker.record_operand_node(
                operand_index,
                0,
                operand_absolute_offset,
                operand_relative_length,
                handle_index,
            );
        }
        self.operand_extents[operand_index] = Some(OperandExtent {
            absolute_offset: operand_absolute_offset,
            relative_length: operand_relative_length,
        });
        let fixed = match binding.fixed {
            Some(fixed) => fixed,
            None if !binding.requires_fixed => RuntimeFixedHandle::default(),
            None => bail!(
                "missing_sla_exported_fixed_handle: operand {operand_index} did not produce a fixed handle"
            ),
        };
        self.handles[operand_index] = Some(RuntimeHandle {
            operand_index,
            spec: std::sync::Arc::clone(&template.spec),
            fixed,
            debug_value: binding.debug_value,
            subtable_state: binding.subtable_state,
        });
        Ok(())
    }

    pub(super) fn operand_absolute_offset(&self, spec: &CompiledOperandSpec) -> Result<usize> {
        let Some((reloffset, offsetbase)) = operand_spec_offsets(spec) else {
            return self.offset_irrelevant_operand_start(spec);
        };
        let base = self.offset_for_operand_base(offsetbase, "operand offset")?;
        checked_relative_offset(base, reloffset, "operand offset")
    }

    fn offset_irrelevant_operand_start(&self, spec: &CompiledOperandSpec) -> Result<usize> {
        match spec {
            CompiledOperandSpec::SlaFixedVarnode { .. }
            | CompiledOperandSpec::ContextFieldExtraction { .. } => Ok(self.ctx.cursor),
            other => bail!("SLA operand spec is missing offset metadata: {other:?}"),
        }
    }

    fn offset_for_operand_base(&self, offsetbase: i32, role: &str) -> Result<usize> {
        if offsetbase < 0 {
            return Ok(self.ctx.cursor);
        }
        let index = usize::try_from(offsetbase)
            .map_err(|_| anyhow!("{role} base {offsetbase} does not fit usize"))?;
        let extent = self
            .operand_extents
            .get(index)
            .ok_or_else(|| anyhow!("{role} base {offsetbase} is out of range"))?
            .as_ref()
            .ok_or_else(|| anyhow!("{role} base {offsetbase} has unresolved offset"))?;
        extent
            .absolute_offset
            .checked_add(extent.relative_length)
            .ok_or_else(|| anyhow!("{role} base {offsetbase} end offset overflowed"))
    }

    pub(super) fn max_operand_end(&self) -> Result<usize> {
        let mut max_end = self.ctx.cursor;
        for extent in self.operand_extents.iter().flatten() {
            let end = extent
                .absolute_offset
                .checked_add(extent.relative_length)
                .ok_or_else(|| anyhow!("operand end offset overflowed"))?;
            max_end = max_end.max(end);
        }
        Ok(max_end)
    }

    pub(super) fn constructor_minimum_end(&self) -> Result<usize> {
        self.ctx
            .cursor
            .checked_add(self.minimum_length)
            .ok_or_else(|| anyhow!("constructor minimum length overflowed"))
    }

    pub(super) fn subtable_offset_from_sla_operands(
        &self,
        reloffset: Option<i32>,
        offsetbase: Option<i32>,
    ) -> Result<Option<usize>> {
        let Some(rel) = reloffset else {
            return Ok(None);
        };
        let base_index = offsetbase
            .ok_or_else(|| anyhow!("subtable offset missing base for reloffset {rel}"))?;
        let base = self.offset_for_operand_base(base_index, "subtable offset")?;
        Ok(Some(checked_relative_offset(base, rel, "subtable offset")?))
    }

    fn bind_operand(
        &mut self,
        template: &CompiledHandleTemplate,
        operand_absolute_offset: usize,
    ) -> Result<OperandBinding> {
        match template.spec.as_ref() {
            CompiledOperandSpec::SlaTokenField {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                reloffset: _,
                offsetbase: _,
            } => {
                let token_base = self.token_base_for_sla_field(operand_absolute_offset);
                let value = read_sla_token_field_at(
                    self.ctx,
                    token_base,
                    *big_endian,
                    *sign_bit,
                    *bit_start,
                    *bit_end,
                    *byte_start,
                    *byte_end,
                    *shift,
                )?;
                let encoded_size =
                    checked_sla_field_encoded_size(*byte_start, *byte_end, "token field")?;
                self.advance_cursor_past_sla_field(token_base, encoded_size)?;
                Ok(OperandBinding::with_fixed(
                    BoundOperand::Immediate {
                        value,
                        encoded_size,
                        signed: *sign_bit,
                    },
                    fixed_handle_for_const_value(value, encoded_size),
                ))
            }
            CompiledOperandSpec::SlaVarnodeList {
                big_endian,
                sign_bit: _,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                entries,
                reloffset: _,
                offsetbase: _,
            } => {
                let token_base = self.token_base_for_sla_field(operand_absolute_offset);
                let selector = read_sla_token_field_at(
                    self.ctx,
                    token_base,
                    *big_endian,
                    false,
                    *bit_start,
                    *bit_end,
                    *byte_start,
                    *byte_end,
                    *shift,
                )?;
                let encoded_size =
                    checked_sla_field_encoded_size(*byte_start, *byte_end, "varnode list")?;
                self.advance_cursor_past_sla_field(token_base, encoded_size)?;
                let selector_index = checked_selector_index_u64(selector, "varnode list")?;
                let display_index = checked_selector_display_index(selector_index, "varnode list")?;
                let entry = varnode_list_entry(
                    entries,
                    selector_index,
                    selector,
                    &self.compiled.entry_id,
                    &self.ctx,
                )?;
                Ok(OperandBinding::with_fixed(
                    BoundOperand::NamedVarnode {
                        name: entry.name.clone(),
                        display_index: Some(display_index),
                        size: entry.size,
                    },
                    fixed_handle_from_resolved_varnode(entry),
                ))
            }
            CompiledOperandSpec::SlaVarnodeListExpression {
                expr,
                entries,
                reloffset: _,
                offsetbase: _,
            } => {
                let (selector, _) = self.eval_operand_pattern_expression(
                    expr,
                    operand_absolute_offset,
                    "varnode list",
                )?;
                let selector_index = checked_selector_index_i64(selector, "varnode list")?;
                let display_index = checked_selector_display_index(selector_index, "varnode list")?;
                let entry = varnode_list_entry(
                    entries,
                    selector_index,
                    selector,
                    &self.compiled.entry_id,
                    &self.ctx,
                )?;
                Ok(OperandBinding::with_fixed(
                    BoundOperand::NamedVarnode {
                        name: entry.name.clone(),
                        display_index: Some(display_index),
                        size: entry.size,
                    },
                    fixed_handle_from_resolved_varnode(entry),
                ))
            }
            CompiledOperandSpec::SlaValueMap {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                values,
                reloffset: _,
                offsetbase: _,
            } => {
                let token_base = self.token_base_for_sla_field(operand_absolute_offset);
                let selector = read_sla_token_field_at(
                    self.ctx,
                    token_base,
                    *big_endian,
                    false,
                    *bit_start,
                    *bit_end,
                    *byte_start,
                    *byte_end,
                    *shift,
                )?;
                let selector_index = checked_selector_index_u64(selector, "value map")?;
                let value = values.get(selector_index).copied().ok_or_else(|| {
                    anyhow!(
                        "value map selector {} out of range for {} entries",
                        selector,
                        values.len()
                    )
                })?;
                let encoded_size =
                    checked_sla_field_encoded_size(*byte_start, *byte_end, "value map")?;
                self.advance_cursor_past_sla_field(token_base, encoded_size)?;
                let value_bits = i64_to_u64_bits(value);
                Ok(OperandBinding::with_fixed(
                    BoundOperand::Immediate {
                        value: value_bits,
                        encoded_size,
                        signed: *sign_bit || value < 0,
                    },
                    fixed_handle_for_const_value(value_bits, encoded_size),
                ))
            }
            CompiledOperandSpec::SlaValueMapExpression {
                expr,
                values,
                reloffset: _,
                offsetbase: _,
            } => {
                let (selector, encoded_size) = self.eval_operand_pattern_expression(
                    expr,
                    operand_absolute_offset,
                    "value map",
                )?;
                let selector_index = checked_selector_index_i64(selector, "value map")?;
                let value = values.get(selector_index).copied().ok_or_else(|| {
                    anyhow!(
                        "value map selector {} out of range for {} entries",
                        selector,
                        values.len()
                    )
                })?;
                let value_bits = i64_to_u64_bits(value);
                Ok(OperandBinding::with_fixed(
                    BoundOperand::Immediate {
                        value: value_bits,
                        encoded_size,
                        signed: value < 0,
                    },
                    fixed_handle_for_const_value(value_bits, encoded_size),
                ))
            }
            CompiledOperandSpec::SlaFixedVarnode { varnode } => Ok(OperandBinding::with_fixed(
                BoundOperand::NamedVarnode {
                    name: varnode.name.clone(),
                    display_index: None,
                    size: varnode.size,
                },
                fixed_handle_from_resolved_varnode(varnode),
            )),
            CompiledOperandSpec::SlaPatternExpression {
                expr,
                reloffset: _,
                offsetbase: _,
            } => {
                let (value, encoded_size) = self.eval_operand_pattern_expression(
                    expr,
                    operand_absolute_offset,
                    "pattern token",
                )?;
                let value_bits = i64_to_u64_bits(value);
                Ok(OperandBinding::with_fixed(
                    BoundOperand::Immediate {
                        value: value_bits,
                        encoded_size,
                        signed: value < 0,
                    },
                    fixed_handle_for_const_value(value_bits, encoded_size),
                ))
            }
            CompiledOperandSpec::ContextFieldExtraction {
                bit_offset,
                bit_width,
                sign_extend,
            } => {
                let val = u64::from(packed_context_bits(
                    self.context_register,
                    *bit_offset,
                    *bit_width,
                )?);
                let value = if *sign_extend {
                    sign_extend_bits(val, *bit_width)
                } else {
                    val
                };
                let encoded_size = (*bit_width / 8).max(1);
                Ok(OperandBinding::with_fixed(
                    BoundOperand::Immediate {
                        value,
                        encoded_size,
                        signed: *sign_extend,
                    },
                    fixed_handle_for_const_value(value, encoded_size),
                ))
            }
            CompiledOperandSpec::SubtableEvaluation {
                table_name,
                reloffset,
                offsetbase,
            } => {
                let cursor_start = self.cursor;
                let sub_state = self.decode_subtable(
                    table_name,
                    Some(*reloffset),
                    Some(*offsetbase),
                    Some(operand_absolute_offset),
                )?;
                self.context_register = sub_state.context_register;
                self.context_known_mask = sub_state.context_known_mask;
                let spec_derived_sla_operand = self
                    .selection
                    .constructor
                    .constructor_template
                    .template_source
                    == CompiledTemplateSource::SpecDerived
                    && operand_spec_offsets(&template.spec).is_some();
                let sub_relative_length = sub_state
                    .length
                    .checked_sub(self.ctx.cursor)
                    .ok_or_else(|| anyhow!("subtable length resolved before instruction start"))?;
                if spec_derived_sla_operand {
                    self.minimum_length = self.minimum_length.max(sub_relative_length);
                    self.cursor = cursor_start;
                } else if !subtable_consumes_sequential_bytes(self.compiled, table_name, 0)? {
                    self.minimum_length = self.minimum_length.max(sub_relative_length);
                    self.cursor = cursor_start;
                } else {
                    self.cursor = self.cursor.max(sub_state.length);
                }
                if self.owns_inst_next {
                    let r = self.inst_next_shared.root_min_length.get();
                    self.inst_next_shared
                        .root_min_length
                        .set(r.max(self.minimum_length));
                }
                // Return the exported handle from the sub-constructor. If no
                // handle is exported, only pure guard subtables may continue:
                // the parent ConstructTpl must not reference this operand
                // handle. This keeps no-export subtables out of raw P-code
                // handle resolution instead of inventing dummy handles.
                let exported = match sub_state.exported_handle.as_ref() {
                    Some(exported) => exported,
                    None => {
                        if constructor_template_references_handle(
                            self.handle_references,
                            template.operand_index,
                        )? {
                            bail!(
                                "missing_sla_exported_fixed_handle: subtable {table_name} did not export handle for referenced operand {}",
                                template.operand_index
                            );
                        }
                        return Ok(OperandBinding::guard_only(sub_state));
                    }
                };
                let value = if exported.debug_value.is_some() {
                    Some(display_value_for_exported_handle(exported, &sub_state)?)
                } else {
                    None
                };
                Ok(OperandBinding {
                    debug_value: value,
                    fixed: Some(exported.fixed.clone()),
                    subtable_state: Some(Box::new(sub_state)),
                    requires_fixed: true,
                })
            }
        }
    }
}
