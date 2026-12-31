//! Subtable decoding.
use super::*;

impl<'a, 'b, 'p> CompiledParserWalker<'a, 'b, 'p> {
    pub(super) fn decode_subtable(
        &mut self,
        table_name: &str,
        reloffset: Option<i32>,
        offsetbase: Option<i32>,
        operand_absolute_offset: Option<usize>,
    ) -> Result<RuntimeConstructState> {
        let subtable = self.compiled.subtables.get(table_name);
        self.decode_subtable_framed(
            subtable,
            table_name,
            reloffset,
            offsetbase,
            operand_absolute_offset,
        )
        .map_err(|err| {
            if err.downcast_ref::<SleighParserPath>().is_none() {
                let frame = WalkFrame::Subtable(match subtable {
                    Some(subtable) => subtable_shared_name(subtable, table_name),
                    None => table_name.into(),
                });
                self.pool.walk_stack.push(frame);
            }
            err
        })
    }

    fn decode_subtable_framed(
        &mut self,
        subtable: Option<&'a CompiledSubtableDefinition>,
        table_name: &str,
        reloffset: Option<i32>,
        offsetbase: Option<i32>,
        operand_absolute_offset: Option<usize>,
    ) -> Result<RuntimeConstructState> {
        let depth = self.depth + 1;
        if depth > MAX_PARSE_DEPTH {
            bail!(
                "SLEIGH exceeded maximum parse depth ({MAX_PARSE_DEPTH}) descending into subtable {table_name}"
            );
        }
        let mut sub_ctx = (*self.ctx).clone();
        sub_ctx.cursor = if let Some(offset) = operand_absolute_offset {
            offset
        } else if let Some(offset) =
            self.subtable_offset_from_sla_operands(reloffset, offsetbase)?
        {
            offset
        } else if self.selection.constructor.context_changes.is_empty() {
            self.cursor
        } else {
            let pattern = self.selection.matched_leaf_pattern.ok_or_else(|| {
                anyhow!("context-dependent subtable {table_name} missing terminal SLA pattern")
            })?;
            let consumed_instruction_bytes = disjoint_pattern_instruction_byte_len(pattern)?;
            if consumed_instruction_bytes == 0 {
                self.cursor
            } else {
                let cursor_delta = self
                    .cursor
                    .checked_sub(self.ctx.cursor)
                    .ok_or_else(|| anyhow!("subtable cursor resolved before instruction start"))?;
                let advance = consumed_instruction_bytes.max(cursor_delta);
                self.ctx
                    .cursor
                    .checked_add(advance)
                    .ok_or_else(|| anyhow!("subtable cursor overflowed"))?
            }
        };
        sub_ctx.context_register = self.context_register;
        sub_ctx.context_known_mask = self.context_known_mask;
        if crate::runtime::diagnostics::terminal_reselect_trace_enabled() {
            eprintln!(
                "[decode-subtable] table={} cursor=0x{:x} ctx=0x{:016x} known=0x{:016x}",
                table_name, sub_ctx.cursor, sub_ctx.context_register, sub_ctx.context_known_mask,
            );
        }

        let decode_no_match_address = subtable_decode_address(&sub_ctx)?;
        let forced = sub_ctx
            .forced
            .and_then(|forced| forced.get(&(table_name.to_string(), sub_ctx.cursor)));
        let selection = match forced {
            Some(choice) => {
                let subtable = subtable
                    .ok_or_else(|| anyhow!("missing subtable {table_name} for forced selection"))?;
                forced_selection(subtable, table_name, &sub_ctx, choice)?
            }
            None => select_constructor_in_with_mode(
                subtable,
                table_name,
                &sub_ctx,
                self.bind_mode == BindMode::Full,
            )?
            .ok_or_else(|| {
                anyhow!("DecodeNoMatch in subtable {table_name} at 0x{decode_no_match_address:x}")
            })?,
        };
        if crate::runtime::diagnostics::terminal_reselect_trace_enabled() {
            eprintln!(
                "[decode-subtable selection] table={} ctor={} mnemonic={} source={}",
                table_name,
                selection.constructor_index,
                selection.constructor.mnemonic,
                selection.constructor.source,
            );
        }

        bind_instruction_with_inst_next(
            self.compiled,
            self.strategy,
            &sub_ctx,
            selection,
            Some(self.inst_next_shared),
            depth,
            self.bind_mode,
            self.pool,
        )
    }
}
