//! Relocation operands (`RelocationOperand`) applied to what an instruction
//! computes.
//!
//! The relocation says which symbol an operand refers to. The number the
//! instruction ends up with does not: an undefined symbol plus an offset lands
//! in the next symbol's slot, and a GOT- or thread-relative field is added to a
//! base that only exists at run time.

use super::*;
use fission_loader::loader::types::{RelocationOperand, RelocationOperandKind};

/// The terms of an address sum, flattened over the adds of one instruction.
#[derive(Default)]
struct AddressTerms<'p> {
    constant: u64,
    /// Terms that are neither constants nor a scaled index.
    plain: Vec<(&'p Varnode, Option<LoweringSite>)>,
    /// Every term that stays in the address, in operand order.
    kept: Vec<&'p Varnode>,
}

fn mask_to_size(value: u64, size: u32) -> u64 {
    match size.checked_mul(8) {
        Some(bits) if (1..64).contains(&bits) => value & ((1_u64 << bits) - 1),
        _ => value,
    }
}

/// A symbol's address, plus `offset` bytes.
fn symbol_address(name: String, offset: i64) -> PreHirExpr {
    let base = PreHirExpr::AddressOfGlobal(name);
    if offset == 0 {
        return base;
    }
    PreHirExpr::PtrOffset {
        base: Box::new(base),
        offset,
    }
}

impl<'a> PreviewBuilder<'a> {
    /// The relocation operands inside the instruction at `address`, with their
    /// sites.
    fn operands_in_instruction(
        &self,
        address: u64,
    ) -> impl Iterator<Item = (u64, RelocationOperand)> + '_ {
        let operands = &self.options.relocation_operands;
        let end = if operands.is_empty() {
            address
        } else {
            self.instruction_extent_end(address)
        };
        (address..end).filter_map(|site| operands.get(&site).map(|&operand| (site, operand)))
    }

    /// The symbol name at relocation site `site`. An assembler-local label
    /// (`.L0`, `.LC1`) is a position, not a variable, so it names nothing.
    pub(super) fn relocation_symbol(&self, site: u64) -> Option<&str> {
        self.options
            .relocation_names
            .get(&site)
            .map(String::as_str)
            .filter(|name| !name.is_empty() && !name.starts_with(".L"))
    }

    /// The symbol and offset a link-time constant of the instruction at
    /// `address` refers to, when a relocation of that instruction holds it.
    pub(super) fn symbol_for_constant(
        &self,
        address: u64,
        value: u64,
        size: u32,
    ) -> Option<(String, i64)> {
        let value = mask_to_size(value, size);
        for (site, operand) in self.operands_in_instruction(address) {
            let field = mask_to_size(operand.value as u64, size);
            let offset = match operand.kind {
                RelocationOperandKind::Absolute if value == field && value != 0 => operand.addend,
                RelocationOperandKind::PcRelative => {
                    // The distance from the field to the next instruction: the
                    // field and any immediate after it.
                    let tail = mask_to_size(value.wrapping_sub(field).wrapping_sub(site), size);
                    if !(4..=8).contains(&tail) {
                        continue;
                    }
                    operand.addend.checked_add(tail as i64)?
                }
                _ => continue,
            };
            let Some(symbol) = self.relocation_symbol(site) else {
                continue;
            };
            // The loader's spelling of the symbol, where it has one at the
            // symbol's own address.
            let start = mask_to_size(value.wrapping_sub(offset as u64), size);
            let name = match self.options.global_names.get(&start) {
                Some(name) => name.clone(),
                None => sanitize_c_identifier(symbol),
            };
            return Some((name, offset));
        }
        None
    }

    /// The constant `vn` of the instruction being lowered, as the symbol
    /// address its relocation says it is.
    pub(in crate::midend::builder) fn relocated_constant(
        &mut self,
        vn: &Varnode,
    ) -> Option<PreHirExpr> {
        if self.options.relocation_operands.is_empty() {
            return None;
        }
        let site = self.current_lowering_site?;
        let address = self
            .pcode
            .blocks
            .get(site.block_idx)?
            .ops
            .get(site.op_idx)?
            .address;
        let value = mask_to_size(vn.constant_val as u64, vn.size);
        let (name, offset) = self.symbol_for_constant(address, value, vn.size)?;
        if offset == 0 && is_string_literal_name(&name) {
            self.record_string_literal_address(&name, value);
        }
        Some(symbol_address(name, offset))
    }

    /// The address a direct memory operand (the RAM varnode `vn`) of the
    /// instruction at `address` refers to, when a relocation of that
    /// instruction holds it: `mov ext_a+0x8(%rip), %rax` reads `ext_a`, not
    /// whatever symbol sits 8 bytes after it.
    pub(in crate::midend::builder) fn relocated_memory_operand(
        &self,
        vn: &Varnode,
        address: u64,
    ) -> Option<PreHirExpr> {
        if self.options.relocation_operands.is_empty()
            || vn.is_constant
            || vn.space_id != UNIQUE_SPACE_ID
            || !self.pcode_uses_runtime_space_numbering()
        {
            return None;
        }
        let (name, offset) =
            self.symbol_for_constant(address, vn.offset, self.options.pointer_size)?;
        self.has_declared_address(&name)
            .then(|| symbol_address(name, offset))
    }

    /// [`Self::relocated_memory_operand`] read at the instruction being
    /// lowered, when the address alone would not name it: a symbol's own start
    /// is read by its name.
    pub(in crate::midend::builder) fn relocated_memory_read(
        &self,
        vn: &Varnode,
    ) -> Option<PreHirExpr> {
        let site = self.current_lowering_site?;
        let address = self
            .pcode
            .blocks
            .get(site.block_idx)?
            .ops
            .get(site.op_idx)?
            .address;
        let ptr = self.relocated_memory_operand(vn, address)?;
        if matches!(&ptr, PreHirExpr::AddressOfGlobal(name)
            if self.options.global_names.get(&vn.offset) == Some(name))
        {
            return None;
        }
        Some(PreHirExpr::Load {
            ptr: Box::new(ptr),
            ty: type_from_size(vn.size, false),
        })
    }

    /// The symbol whose GOT slot the `Load` `op` reads through a register: the
    /// GOT base and the slot's place in it are only known at run time, but the
    /// relocation says which symbol the slot holds.
    pub(super) fn got_slot_symbol(
        &self,
        op: &PcodeOp,
        ptr: &Varnode,
        use_site: Option<LoweringSite>,
    ) -> Option<&str> {
        if op.opcode != PcodeOpcode::Load {
            return None;
        }
        let (site, _) = self
            .operands_in_instruction(op.address)
            .find(|(_, operand)| operand.kind == RelocationOperandKind::GotSlot)?;
        let base = match self.lookup_def_site_at(ptr, use_site) {
            Some((_, def)) if def.opcode == PcodeOpcode::IntAdd && def.address == op.address => {
                def.inputs.iter().find(|input| !input.is_constant)?
            }
            _ => ptr,
        };
        if base.is_constant || self.is_stack_pointer_operand(base) {
            return None;
        }
        self.relocation_symbol(site)
    }

    /// Whether `vn` holds the GOT base: the value an instruction computing
    /// `_GLOBAL_OFFSET_TABLE_` wrote, possibly copied.
    fn is_got_base(&self, vn: &Varnode, use_site: Option<LoweringSite>, budget: usize) -> bool {
        if budget == 0 {
            return false;
        }
        let Some((site, def)) = self.lookup_def_site_at(vn, use_site) else {
            return false;
        };
        if self
            .operands_in_instruction(def.address)
            .any(|(_, operand)| operand.kind == RelocationOperandKind::GotBase)
        {
            return true;
        }
        def.opcode == PcodeOpcode::Copy
            && def
                .inputs
                .first()
                .is_some_and(|input| self.is_got_base(input, Some(site), budget - 1))
    }

    fn collect_address_terms<'p>(
        &self,
        op: &'p PcodeOp,
        use_site: Option<LoweringSite>,
        budget: usize,
        terms: &mut AddressTerms<'p>,
    ) where
        'a: 'p,
    {
        for input in op.inputs.iter().take(2) {
            if input.is_constant {
                terms.constant = terms.constant.wrapping_add(input.constant_val as u64);
                continue;
            }
            let def = self
                .lookup_def_site_at(input, use_site)
                .filter(|(_, def)| def.address == op.address);
            match def {
                Some((site, def)) if def.opcode == PcodeOpcode::IntAdd && budget > 0 => {
                    self.collect_address_terms(def, Some(site), budget - 1, terms);
                }
                Some((_, def))
                    if matches!(def.opcode, PcodeOpcode::IntMult | PcodeOpcode::IntLeft) =>
                {
                    terms.kept.push(input);
                }
                _ => {
                    terms.plain.push((input, use_site));
                    terms.kept.push(input);
                }
            }
        }
    }

    /// The thread-local access a relocation of the instruction at `address`
    /// describes: its symbol and addend. The base register holds the thread
    /// pointer, which is no part of the variable.
    pub(super) fn thread_access(&self, address: u64) -> Option<(String, i64)> {
        let (site, operand) = self
            .operands_in_instruction(address)
            .find(|(_, operand)| operand.kind == RelocationOperandKind::ThreadAccess)?;
        let name = sanitize_c_identifier(self.relocation_symbol(site)?);
        Some((name, operand.addend))
    }

    /// Whether the instruction at `address` adds a field the loader left
    /// unapplied.
    pub(in crate::midend::builder) fn has_unapplied_operand(&self, address: u64) -> bool {
        self.operands_in_instruction(address)
            .any(|(_, operand)| operand.kind == RelocationOperandKind::UnappliedLow)
    }

    /// What `op` computes in an instruction whose field the loader left
    /// unapplied (`lw a0, %lo(tbl)(a5)`, with `a5` holding the unapplied high
    /// part and an index): the symbol's address plus the computed value.
    /// `op` is the address sum of a load or store, or the register move an
    /// `addi` with a zero field decodes to.
    pub(in crate::midend::builder) fn unapplied_address(
        &mut self,
        op: &PcodeOp,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if self.options.relocation_operands.is_empty() {
            return Ok(None);
        }
        let Some((site, operand)) = self
            .operands_in_instruction(op.address)
            .find(|(_, operand)| operand.kind == RelocationOperandKind::UnappliedLow)
        else {
            return Ok(None);
        };
        let Some(symbol) = self.relocation_symbol(site).map(sanitize_c_identifier) else {
            return Ok(None);
        };
        let Some(output) = op.output.as_ref() else {
            return Ok(None);
        };
        let is_move = op.opcode == PcodeOpcode::Copy
            && is_register_space_id(output.space_id)
            && op
                .inputs
                .first()
                .is_some_and(|input| is_register_space_id(input.space_id));
        if !is_move && op.opcode != PcodeOpcode::IntAdd {
            return Ok(None);
        }
        let computed = if is_move {
            self.lower_varnode(&op.inputs[0], visiting)?
        } else {
            self.lower_binary_op(op, visiting)?
        };
        let address = symbol_address(symbol, operand.addend);
        Ok(Some(match computed {
            PreHirExpr::Const(0, _) => address,
            computed => PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(address),
                rhs: Box::new(computed),
                ty: type_from_size(output.size, false),
            },
        }))
    }

    /// The `IntAdd` `op` that adds a GOT- or thread-relative field to its
    /// base, as the symbol's address plus whatever else the instruction adds
    /// (an index). The base is dropped: `%gs:` or the GOT register plus the
    /// field *is* the symbol's address.
    pub(in crate::midend::builder) fn relocated_base_address(
        &mut self,
        op: &PcodeOp,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if self.options.relocation_operands.is_empty() {
            return Ok(None);
        }
        let Some((site, operand)) =
            self.operands_in_instruction(op.address)
                .find(|(_, operand)| {
                    matches!(
                        operand.kind,
                        RelocationOperandKind::GotRelative | RelocationOperandKind::ThreadOffset
                    )
                })
        else {
            return Ok(None);
        };
        let Some(symbol) = self.relocation_symbol(site).map(sanitize_c_identifier) else {
            return Ok(None);
        };
        let Some(output) = op.output.as_ref() else {
            return Ok(None);
        };
        let mut terms = AddressTerms::default();
        self.collect_address_terms(op, self.current_lowering_site, 4, &mut terms);
        if mask_to_size(terms.constant, output.size)
            != mask_to_size(operand.value as u64, output.size)
        {
            return Ok(None);
        }
        let bases: Vec<&Varnode> = terms
            .plain
            .iter()
            .filter(|(term, use_site)| match operand.kind {
                RelocationOperandKind::ThreadOffset => {
                    self.register_namer().is_thread_or_segment_base(term)
                }
                _ => self.is_got_base(term, *use_site, 4),
            })
            .map(|&(term, _)| term)
            .collect();
        let [base] = bases[..] else {
            return Ok(None);
        };
        let mut address = symbol_address(symbol, operand.addend);
        for term in terms.kept {
            if std::ptr::eq(term, base) {
                continue;
            }
            address = PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(address),
                rhs: Box::new(self.lower_varnode(term, visiting)?),
                ty: type_from_size(output.size, false),
            };
        }
        Ok(Some(address))
    }
}
