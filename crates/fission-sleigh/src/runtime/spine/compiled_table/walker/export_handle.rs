//! Export-handle and fixed-handle materialization.
use super::*;

impl<'a, 'b, 'p> CompiledParserWalker<'a, 'b, 'p> {
    pub(super) fn materialize_export_handle(
        &mut self,
        handles: &[RuntimeHandle],
    ) -> Result<Option<RuntimeHandle>> {
        let constructor: &'a CompiledExecutableConstructor = self.selection.constructor;
        let Some(export_tpl) = constructor.constructor_template.result.as_ref() else {
            return Ok(None);
        };
        let fixed = self.fixed_handle_from_handle_tpl(export_tpl, handles)?;
        let value = self
            .display_operand_from_exported_display_template(handles)
            .transpose()?;
        // An operand that computes a register's offset (`reg = (n * 4) +
        // 0x1000; export *[register]:4 reg`) displays as that number. What it
        // exports is a register varnode, and Ghidra prints a listing operand
        // from its exported varnode: the register's name. Only a bare number
        // is replaced; a name the spec attached already is the name.
        let value = match value {
            Some(BoundOperand::Immediate { .. }) => match self.exported_register_name(&fixed) {
                Some((name, size)) => Some(BoundOperand::NamedVarnode {
                    name,
                    display_index: None,
                    size,
                }),
                None => value,
            },
            value => value,
        };
        let spec = constructor.export_handle_spec.get_or_init(|| {
            CompiledOperandSpec::SubtableEvaluation {
                table_name: constructor.source.clone(),
                reloffset: 0,
                offsetbase: -1,
            }
            .into()
        });
        Ok(Some(RuntimeHandle {
            operand_index: usize::MAX,
            spec: std::sync::Arc::clone(spec),
            fixed,
            debug_value: value,
            subtable_state: None,
        }))
    }

    /// The register `.sla` names at the static varnode `fixed`, with its size.
    fn exported_register_name(
        &self,
        fixed: &RuntimeFixedHandle,
    ) -> Option<(std::sync::Arc<str>, u32)> {
        let space = fixed.space.as_ref()?;
        if fixed.offset_space.is_some() {
            return None;
        }
        let key = (space.index, fixed.offset_offset, fixed.size);
        let names = &self.compiled.sla_register_names;
        let at = names
            .binary_search_by(|(s, o, z, _)| (*s, *o, *z).cmp(&key))
            .ok()?;
        Some((std::sync::Arc::clone(&names[at].3), fixed.size))
    }

    fn display_operand_from_exported_display_template(
        &self,
        handles: &[RuntimeHandle],
    ) -> Option<Result<BoundOperand>> {
        // The value of the one distinct displayed operand that has one; none
        // when no operand or more than one distinct operand has a value.
        let template = &self.selection.constructor.display_template;
        let flowthru = template.flowthru_operand_index;
        let displayed = flowthru.into_iter().chain(
            template
                .pieces
                .iter()
                .filter(|_| flowthru.is_none())
                .filter_map(|piece| match piece {
                    crate::compiler::CompiledDisplayPiece::OperandRef(index) => Some(*index),
                    crate::compiler::CompiledDisplayPiece::Literal(_) => None,
                }),
        );
        let mut found: Option<(usize, &BoundOperand)> = None;
        for index in displayed {
            let Some(value) = handles
                .get(index)
                .and_then(|handle| handle.debug_value.as_ref())
            else {
                continue;
            };
            match found {
                None => found = Some((index, value)),
                Some((seen, _)) if seen == index => {}
                Some(_) => return None,
            }
        }
        found.map(|(_, value)| Ok(value.clone()))
    }

    fn fixed_handle_from_handle_tpl(
        &mut self,
        handle_tpl: &CompiledHandleTpl,
        handles: &[RuntimeHandle],
    ) -> Result<RuntimeFixedHandle> {
        let is_unstarred = matches!(
            handle_tpl.ptr_space.as_ref(),
            Some(CompiledSpaceTpl::Const(inner))
                if matches!(inner.as_ref(), CompiledConstTpl::Real { value: 0 })
        );
        if is_unstarred {
            // Ghidra `HandleTpl::fix` when `ptrspace.getType() == ConstTpl::real`:
            // `space` uses `fillinSpace` (`export_space` = `fixed.space`), and
            // `offset` uses `fillinOffset` (`export_offset` preserving dynamic handles).
            let space = handle_tpl
                .space
                .as_ref()
                .map(|space| self.resolve_export_fillin_space_tpl(space, handles))
                .transpose()?;
            let size = handle_tpl
                .size
                .as_ref()
                .map(|value| self.resolve_export_const_tpl(value, handles))
                .transpose()
                .and_then(|value| required_const_tpl_u32(value, "export HandleTpl size"))?;
            if let Some(CompiledConstTpl::Handle {
                handle_index,
                selector: CompiledHandleSelector::Offset,
                plus: None,
            }) = handle_tpl.ptr_offset.as_ref()
            {
                let handle_index = checked_handle_index(*handle_index, "export")?;
                let source = handles
                    .get(handle_index)
                    .ok_or_else(|| anyhow!("export handle {} is missing", handle_index))?;
                let fixed = &source.fixed;
                let fixable = space.is_some()
                    && (fixed.offset_space.is_none()
                        || (fixed.offset_size != 0 && fixed.temp_space.is_some()));
                return Ok(RuntimeFixedHandle {
                    space,
                    size,
                    offset_space: fixed.offset_space.clone(),
                    offset_offset: fixed.offset_offset,
                    offset_size: fixed.offset_size,
                    temp_space: fixed.temp_space.clone(),
                    temp_offset: fixed.temp_offset,
                    fixable,
                });
            }
            let offset_offset = handle_tpl
                .ptr_offset
                .as_ref()
                .map(|value| self.resolve_export_const_tpl(value, handles))
                .transpose()?
                .ok_or_else(|| anyhow!("export HandleTpl ptr_offset is missing"))?;
            return Ok(RuntimeFixedHandle {
                space: space.clone(),
                size,
                offset_space: None,
                offset_offset,
                offset_size: 0,
                temp_space: None,
                temp_offset: 0,
                fixable: space.is_some(),
            });
        }

        let space = handle_tpl
            .space
            .as_ref()
            .map(|space| self.resolve_export_space_tpl(space, handles))
            .transpose()?;
        let size = handle_tpl
            .size
            .as_ref()
            .map(|value| self.resolve_export_const_tpl(value, handles))
            .transpose()
            .and_then(|value| required_const_tpl_u32(value, "export HandleTpl size"))?;
        let offset_space = handle_tpl
            .ptr_space
            .as_ref()
            .map(|space| self.resolve_export_space_tpl(space, handles))
            .transpose()?;
        let offset_offset = handle_tpl
            .ptr_offset
            .as_ref()
            .map(|value| self.resolve_export_const_tpl(value, handles))
            .transpose()?
            .ok_or_else(|| anyhow!("export HandleTpl ptr_offset is missing"))?;
        let offset_size = handle_tpl
            .ptr_size
            .as_ref()
            .map(|value| self.resolve_export_const_tpl(value, handles))
            .transpose()
            .and_then(|value| required_const_tpl_u32(value, "export HandleTpl ptr_size"))?;
        let temp_space = handle_tpl
            .temp_space
            .as_ref()
            .map(|space| self.resolve_export_space_tpl(space, handles))
            .transpose()?;
        let temp_offset = handle_tpl
            .temp_offset
            .as_ref()
            .map(|value| self.resolve_export_const_tpl(value, handles))
            .transpose()?
            .ok_or_else(|| anyhow!("export HandleTpl temp_offset is missing"))?;
        // Ghidra: HandleTpl.fix() sets offset_space = null when the pointer space is
        // the constant address space (TYPE_CONSTANT). This distinguishes static handles
        // (register/RAM at a constant offset) from truly dynamic handles (pointer in unique).
        // Without this, register operands with const ptr_space incorrectly appear dynamic.
        let is_const_space = offset_space
            .as_ref()
            .is_some_and(|s| s.index == 0 || &*s.name == "const");
        let (offset_space, offset_offset, offset_size, temp_space, temp_offset) = if is_const_space
        {
            // Convert constant offset_space to static handle: multiply offset by addressable unit
            // size. For RAM (word_size=1) this is a no-op; for other spaces it scales correctly.
            let space_ref = space
                .as_ref()
                .ok_or_else(|| anyhow!("static HandleTpl missing target space"))?;
            let target_space = self
                .compiled
                .sla_space(space_ref.index)
                .ok_or_else(|| anyhow!("static HandleTpl target space missing SLA metadata"))?;
            let addr_unit = if target_space.index == 0
                || &*target_space.name == "const"
                || &*target_space.name == "unique"
            {
                1
            } else if target_space.word_size == 0 {
                bail!(
                    "static HandleTpl target space {} has word_size=0",
                    target_space.name
                );
            } else {
                u64::from(target_space.word_size)
            };
            let offset = offset_offset
                .checked_mul(addr_unit)
                .ok_or_else(|| anyhow!("static HandleTpl address-unit scaling overflowed"))?;
            // Ghidra `AddrSpace::wrapOffset`: an address computed in a
            // disassembly expression wraps at the space's width. Xtensa L32R
            // computes its literal's address as a 64-bit sum that relies on it.
            let offset = match target_space.addr_size {
                size @ 1..=7 if !matches!(&*target_space.name, "const" | "unique") => {
                    let modulus = (1u64 << (size * 8)) * addr_unit;
                    if offset < modulus {
                        offset
                    } else {
                        super::binding_address_use::read_pc();
                        if self
                            .compiled
                            .is_outside_code_space(space_ref.index, self.ctx.address)
                        {
                            offset
                        } else {
                            offset % modulus
                        }
                    }
                }
                _ => offset,
            };
            (None, offset, 0u32, None, 0u64)
        } else {
            (
                offset_space,
                offset_offset,
                offset_size,
                temp_space,
                temp_offset,
            )
        };
        let fixable = space.is_some()
            && (offset_space.is_none() || (offset_size != 0 && temp_space.is_some()));
        Ok(RuntimeFixedHandle {
            space,
            size,
            offset_space,
            offset_offset,
            offset_size,
            temp_space,
            temp_offset,
            fixable,
        })
    }

    fn resolve_export_fillin_space_tpl(
        &mut self,
        space: &CompiledSpaceTpl,
        handles: &[RuntimeHandle],
    ) -> Result<RuntimeSpaceRef> {
        if let CompiledSpaceTpl::Const(inner) = space {
            if let CompiledConstTpl::Handle {
                handle_index,
                selector: CompiledHandleSelector::Space,
                plus,
            } = inner.as_ref()
            {
                reject_non_offset_handle_plus(*plus, "export")?;
                let handle_index = checked_handle_index(*handle_index, "export")?;
                let handle = handles
                    .get(handle_index)
                    .ok_or_else(|| anyhow!("export handle {} is missing", handle_index))?;
                return handle
                    .fixed
                    .space
                    .clone()
                    .ok_or_else(|| anyhow!("export fixed handle missing space"));
            }
        }
        self.resolve_export_space_tpl(space, handles)
    }

    fn resolve_export_space_tpl(
        &mut self,
        space: &CompiledSpaceTpl,
        handles: &[RuntimeHandle],
    ) -> Result<RuntimeSpaceRef> {
        match space {
            CompiledSpaceTpl::SpaceRef(space) => Ok(RuntimeSpaceRef::from_compiled(space)),
            CompiledSpaceTpl::Const(value) => {
                let index = self.resolve_export_const_tpl(value, handles)?;
                if let Some(space_ref) = self.compiled.sla_space(index) {
                    return Ok(RuntimeSpaceRef::from_compiled(space_ref));
                }
                bail!("export SpaceTpl references unknown SLA space id {index}")
            }
        }
    }

    pub(super) fn resolve_export_const_tpl(
        &mut self,
        value: &CompiledConstTpl,
        handles: &[RuntimeHandle],
    ) -> Result<u64> {
        match value {
            CompiledConstTpl::Real { value } => Ok(*value),
            CompiledConstTpl::Integer { value, .. } if *value >= 0 => u64::try_from(*value)
                .map_err(|_| anyhow!("positive export integer ConstTpl exceeds u64")),
            CompiledConstTpl::Integer { value, .. } => Ok(i64_to_u64_bits(*value)),
            CompiledConstTpl::SpaceId(space) => Ok(space.index),
            CompiledConstTpl::CurSpace => self.compiled.sla_default_cur_space_index(),
            CompiledConstTpl::Handle {
                handle_index,
                selector,
                plus,
            } => {
                let handle_index = checked_handle_index(*handle_index, "export")?;
                let handle = handles
                    .get(handle_index)
                    .ok_or_else(|| anyhow!("export handle {} is missing", handle_index))?;
                if matches!(selector, CompiledHandleSelector::OffsetPlus) {
                    let plus =
                        plus.ok_or_else(|| anyhow!("export offset_plus handle is missing plus"))?;
                    return resolve_offset_plus_pub(handle, plus);
                }
                let value = match selector {
                    CompiledHandleSelector::Space => {
                        if handle.fixed.offset_space.is_some() {
                            handle
                                .fixed
                                .temp_space
                                .as_ref()
                                .map(|space| space.index)
                                .ok_or_else(|| {
                                    anyhow!("export dynamic handle missing temp_space")
                                })?
                        } else {
                            handle
                                .fixed
                                .space
                                .as_ref()
                                .map(|space| space.index)
                                .ok_or_else(|| anyhow!("export fixed handle missing space"))?
                        }
                    }
                    CompiledHandleSelector::Offset => {
                        if handle.fixed.offset_space.is_some() {
                            handle.fixed.temp_offset
                        } else {
                            handle.fixed.offset_offset
                        }
                    }
                    CompiledHandleSelector::Size => u64::from(handle.fixed.size),
                    CompiledHandleSelector::OffsetPlus => unreachable!(),
                };
                reject_non_offset_handle_plus(*plus, "export")?;
                Ok(value)
            }
            CompiledConstTpl::InstStart => {
                super::binding_address_use::read_pc();
                Ok(self.ctx.address)
            }
            CompiledConstTpl::InstNext => self.resolve_inst_next_addr(),
            other => bail!("export ConstTpl {:?} is unsupported", other),
        }
    }
}
