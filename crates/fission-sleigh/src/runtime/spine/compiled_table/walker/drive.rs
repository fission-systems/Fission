//! Walker construction, the walk loop and finish.
use super::*;

impl<'a, 'b, 'p> CompiledParserWalker<'a, 'b, 'p> {
    /// A walk of `selection` at nesting `depth`. `owns_inst_next` is set for
    /// the walk that keeps `inst_next` up to date (the root's first walk).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        compiled: &'a CompiledFrontend,
        strategy: RuntimeDecodeStrategy,
        ctx: &'a CompiledInstructionContext<'b>,
        selection: RuntimeSelection<'a>,
        inst_next_shared: &'p InstNextShared,
        owns_inst_next: bool,
        depth: usize,
        bind_mode: BindMode,
        pool: &'p mut DecodePool,
    ) -> Result<Self> {
        let replace_current_wrapper = selection.constructor.is_replace_current_wrapper();
        let opcode_len = if replace_current_wrapper {
            0
        } else if selection.constructor.constructor_template.template_source
            == CompiledTemplateSource::SpecDerived
        {
            if selection.is_instruction_root
                && constructor_consumes_sequential_operand_bytes(compiled, selection.constructor)?
            {
                instruction_terminal_pattern_len(&selection)?
            } else if selection.is_instruction_root {
                // Some instruction-level constructors encode address bytes directly in the
                // terminal matcher instead of through a descendant operand subtable. If the
                // matcher is context-only, the SLA-derived constructor minimum length is the
                // typed cursor advance before binding displacement/address operands.
                spec_derived_instruction_opcode_len(&selection)?
            } else {
                0
            }
        } else {
            opcode_len_from_matcher(&selection.constructor.matcher)?.ok_or_else(|| {
                anyhow!("native matcher has no instruction byte span for opcode length")
            })?
        };
        let minimum_length = checked_u32_to_usize(
            selection.constructor.minimum_length,
            "constructor minimum length",
        )?;
        let cursor = ctx
            .cursor
            .checked_add(opcode_len)
            .ok_or_else(|| anyhow!("constructor cursor overflowed"))?;

        if pool.frames.len() <= depth {
            pool.frames.resize_with(depth + 1, FrameBuffers::default);
        }
        let target_len = selection.constructor.constructor_template.handles.len();
        let frame = &mut pool.frames[depth];

        frame.handles.clear();
        frame.handles.resize_with(target_len, || None);

        frame.operand_extents.clear();
        frame.operand_extents.resize(target_len, None);
        frame.context_commit_values.clear();

        // Fixed per constructor, so computed on its first walk and kept. A
        // failure is not kept: it is computed again here to report it.
        let handle_references = match selection.constructor.handle_references.get_or_init(|| {
            let mut refs = Vec::new();
            constructor_template_handle_reference_bitmap(
                &selection.constructor.constructor_template,
                &mut refs,
            )
            .ok()
            .map(|()| refs.into())
        }) {
            Some(refs) => &refs[..],
            None => {
                constructor_template_handle_reference_bitmap(
                    &selection.constructor.constructor_template,
                    &mut Vec::new(),
                )?;
                bail!("handle reference bitmap failed once but not again")
            }
        };

        let walker = if bind_mode == BindMode::Full {
            spine::RuntimeParserWalker::new(ctx.cursor, opcode_len, target_len)
        } else {
            spine::RuntimeParserWalker::empty()
        };

        Ok(Self {
            compiled,
            strategy,
            ctx,
            selection,
            minimum_length,
            context_register: ctx.context_register,
            context_known_mask: ctx.context_known_mask,
            cursor,
            pool,
            handle_references,
            walker,
            inst_next_shared,
            owns_inst_next,
            depth,
            bind_mode,
        })
    }

    pub(super) fn resolve_inst_next_addr(&self) -> Result<u64> {
        // Nested export often leaves `cursor` at the field base (fields inside
        // constructor minimum do not advance the cursor). Use construct end and
        // operand ends so InstNext is at least past the current field.
        let local_construct_end = self.constructor_minimum_end()?;
        let local_end = local_construct_end
            .max(self.cursor)
            .max(self.max_operand_end().unwrap_or(self.cursor));
        Ok(self
            .inst_next_shared
            .inst_next_addr(local_end, local_construct_end))
    }

    pub(super) fn walk(mut self) -> Result<RuntimeConstructState> {
        // Record the constructor frame only if `walk_steps` or `finish` fails
        // without an attached `SleighParserPath`, keeping the success path zero-alloc.
        let constructor = self.selection.constructor;
        let replaced = match self.walk_steps() {
            Ok(replaced) => replaced,
            Err(err) => {
                if err.downcast_ref::<SleighParserPath>().is_none() {
                    self.pool
                        .walk_stack
                        .push(WalkFrame::Constructor(std::sync::Arc::clone(constructor)));
                }
                return Err(err);
            }
        };
        if let Some(replaced) = replaced {
            return Ok(replaced);
        }
        match self.finish() {
            Ok(state) => Ok(state),
            Err(err) => {
                if err.downcast_ref::<SleighParserPath>().is_none() {
                    self.pool
                        .walk_stack
                        .push(WalkFrame::Constructor(std::sync::Arc::clone(constructor)));
                }
                Err(err)
            }
        }
    }

    /// The constructor's context changes and decode steps, or the state that
    /// replaced it (a `replace_current` subtable).
    fn walk_steps(&mut self) -> Result<Option<RuntimeConstructState>> {
        // `constructor` copies out the `&'a CompiledExecutableConstructor`
        // reference itself (a `Copy` type, independent of `self`'s borrow),
        // so the two loops below can iterate `constructor`'s fields by
        // reference and still freely call `&mut self` methods inside them --
        // without it, borrowing straight off `self.selection.constructor`
        // for the loop's duration would conflict with those calls, which is
        // why this used to clone `context_changes`/`decode_steps` wholesale
        // on every constructor walk (the runtime decode hot path) just to
        // sidestep the borrow.
        let constructor = self.selection.constructor;
        let capture_commit =
            |this: &mut Self, commit: &crate::compiler::CompiledContextCommit| -> Result<()> {
                let value =
                    packed_context_word(this.context_register, commit.word_index)? & commit.mask;
                this.context_commit_values.push(value);
                Ok(())
            };
        let mut commit_cursor = 0usize;
        while commit_cursor < constructor.context_commits.len()
            && constructor.context_commits[commit_cursor].change_index == 0
        {
            capture_commit(self, &constructor.context_commits[commit_cursor])?;
            commit_cursor += 1;
        }
        let mut applied_changes: u32 = 0;
        for change in &constructor.context_changes {
            self.apply_context_change(change)?;
            applied_changes = applied_changes.saturating_add(1);
            while commit_cursor < constructor.context_commits.len()
                && constructor.context_commits[commit_cursor].change_index <= applied_changes
            {
                capture_commit(self, &constructor.context_commits[commit_cursor])?;
                commit_cursor += 1;
            }
        }
        // Commits whose recorded position exceeds the op list (only possible
        // in a malformed artifact) still snapshot the final context.
        while commit_cursor < constructor.context_commits.len() {
            capture_commit(self, &constructor.context_commits[commit_cursor])?;
            commit_cursor += 1;
        }

        for step in &constructor.constructor_template.decode_steps {
            match step {
                CompiledOperandDecodeStep::DecodeOperand { operand_index } => {
                    self.decode_operand(*operand_index)?;
                }
                CompiledOperandDecodeStep::DescendSubtable {
                    table_name,
                    replace_current,
                } => {
                    // Mirror Ghidra's operand positioning from the handle template:
                    // ParserWalker uses getOffset(offsetbase) + reloffset before
                    // descending into a subtable.
                    let mut subtable_offset = (None, None, None);
                    for h in &constructor.constructor_template.handles {
                        if let CompiledOperandSpec::SubtableEvaluation {
                            table_name: ref tn,
                            reloffset,
                            offsetbase,
                        } = h.spec.as_ref()
                        {
                            if tn.as_str() == table_name.as_str() {
                                subtable_offset = (
                                    Some(*reloffset),
                                    Some(*offsetbase),
                                    Some(self.operand_absolute_offset(&h.spec)?),
                                );
                                break;
                            }
                        }
                    }
                    let (reloffset, offsetbase, operand_absolute_offset) = subtable_offset;
                    // Capture this wrapper's own instruction-relative pattern before
                    // `decode_subtable` potentially replaces it entirely -- e.g. an x86
                    // legacy prefix byte's constructor matches only that byte, then
                    // (replace_current) hands off completely to the constructor for the
                    // rest of the instruction. Ghidra's own InstructionPrototype still
                    // folds the wrapper's pattern into the final instruction mask (see
                    // `instruction_pattern_mask`'s doc comment), so it can't just be
                    // dropped here even though the wrapper's identity otherwise is.
                    let wrapper_absolute_offset = self.ctx.cursor;
                    let wrapper_pattern = (self.bind_mode == BindMode::Full && *replace_current)
                        .then(|| self.selection.matched_leaf_pattern.cloned())
                        .flatten();
                    let mut sub_state = self.decode_subtable(
                        table_name,
                        reloffset,
                        offsetbase,
                        operand_absolute_offset,
                    )?;
                    if *replace_current {
                        if let Some(pattern) = wrapper_pattern {
                            sub_state
                                .replaced_wrapper_patterns
                                .push((wrapper_absolute_offset, pattern));
                        }
                        // A `replace_current` wrapper hands the rest of the
                        // match to its child, but its own consumed bytes (for
                        // example KVX's context-only `B` wrapper around
                        // `E_bcu`, whose minimum length is one 32-bit
                        // syllable) still contribute to the instruction's
                        // length. Fold the wrapper end into the replaced state
                        // when the child did not already reach it.
                        let wrapper_end = self
                            .ctx
                            .cursor
                            .checked_add(self.minimum_length)
                            .ok_or_else(|| anyhow!("replace_current wrapper length overflowed"))?;
                        if sub_state.length < wrapper_end {
                            sub_state.length = wrapper_end;
                            let wrapper_relative = wrapper_end
                                .checked_sub(sub_state.absolute_offset)
                                .ok_or_else(|| {
                                    anyhow!("replace_current wrapper length before child start")
                                })?;
                            sub_state.relative_length =
                                sub_state.relative_length.max(wrapper_relative);
                        }
                        return Ok(Some(sub_state));
                    }
                    self.context_register = sub_state.context_register;
                    self.context_known_mask = sub_state.context_known_mask;
                }
            }
        }

        Ok(None)
    }

    fn finish(&mut self) -> Result<RuntimeConstructState> {
        let mut handles = Vec::with_capacity(self.handles.len());
        for opt in &mut self.handles {
            let handle = opt
                .take()
                .ok_or_else(|| anyhow!("incomplete handle decode"))?;
            handles.push(handle);
        }
        if !handles
            .windows(2)
            .all(|pair| pair[0].operand_index <= pair[1].operand_index)
        {
            handles.sort_by_key(|handle| handle.operand_index);
        }
        let exported_handle = self.materialize_export_handle(&handles)?;
        let operands = if self.bind_mode == BindMode::Full {
            handles
                .iter()
                .filter_map(|handle| handle.debug_value.clone())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };

        let length = self
            .cursor
            .max(self.constructor_minimum_end()?)
            .max(self.max_operand_end()?);
        let absolute_offset = self.ctx.cursor;
        let relative_length = length
            .checked_sub(absolute_offset)
            .ok_or_else(|| anyhow!("constructor length resolved before instruction start"))?;
        if self.depth == 0 && relative_length == 0 {
            bail!("instruction constructor resolved to zero instruction byte length");
        }

        Ok(RuntimeConstructState {
            subtable_id: self.selection.subtable_id,
            constructor_id: self.selection.constructor_id,
            constructor_slot: self.selection.constructor_slot,
            constructor: std::sync::Arc::clone(self.selection.constructor),
            construct_nodes: std::mem::replace(
                &mut self.walker,
                spine::RuntimeParserWalker::empty(),
            )
            .into_nodes(),
            handles,
            exported_handle,
            operands,
            context_register: self.context_register,
            context_known_mask: self.context_known_mask,
            context_commit_values: std::mem::take(&mut self.context_commit_values),
            absolute_offset,
            relative_length,
            length,
            match_trace: self.selection.trace.take(),
            replaced_wrapper_patterns: Vec::new(),
        })
    }
}
