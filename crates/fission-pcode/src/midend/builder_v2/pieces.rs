//! Varnode reading, multi-piece assembly, and piece-splitting output writes.
//!
//! Strictly ISA-agnostic (ADR 0009): endianness (`is_big_endian`) and storage
//! widths drive every extract/assemble shift uniformly across all targets.

use fission_midend_core::ir::{
    BindingId, MlilPreviewError, NirScalarSsa, NirType, SsaAccessPiece, SsaOpSite, SsaStorageKey,
    SsaUseSite, SsaValueDefinition, SsaValueId, StmtOrigin,
};
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt};
use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};

use super::lower_op::OpLowerer;
use super::storage::{V2Tables, float_type, uint_type};

/// Extract the raw unsigned constant value of a constant varnode, masked to `vn.size` bytes.
pub(super) fn const_u64(vn: &Varnode) -> u64 {
    let raw = if vn.offset != 0 {
        vn.offset
    } else {
        vn.constant_val as u64
    };
    let bits = vn.size.saturating_mul(8);
    if bits == 0 {
        0
    } else if bits >= 64 {
        raw
    } else {
        raw & ((1u64 << bits) - 1)
    }
}

pub(super) fn cast_expr(expr: PreHirExpr, ty: NirType) -> PreHirExpr {
    match &expr {
        PreHirExpr::Const(_, existing) if existing == &ty => expr,
        PreHirExpr::Cast { ty: existing, .. } if existing == &ty => expr,
        _ => PreHirExpr::Cast {
            ty,
            expr: Box::new(expr),
        },
    }
}

pub(super) fn coerce_float_operand(expr: PreHirExpr, vn: &Varnode) -> PreHirExpr {
    let fty = float_type(vn.size);
    if !matches!(fty, NirType::Unknown)
        && let PreHirExpr::Const(bits, NirType::Int { .. } | NirType::Unknown) = expr
    {
        return PreHirExpr::Const(bits, fty);
    }
    expr
}

pub(super) fn expr_type_width(expr: &PreHirExpr, tables: &V2Tables) -> Option<u32> {
    match expr {
        PreHirExpr::Var(name) => tables
            .bindings
            .iter()
            .find(|b| b.name == *name)
            .and_then(|b| match b.ty {
                NirType::Int { bits, .. } | NirType::Float { bits } => Some(bits.div_ceil(8)),
                NirType::Bool => Some(1),
                _ => None,
            }),
        PreHirExpr::Const(_, ty)
        | PreHirExpr::Cast { ty, .. }
        | PreHirExpr::Unary { ty, .. }
        | PreHirExpr::Binary { ty, .. }
        | PreHirExpr::Select { ty, .. }
        | PreHirExpr::Call { ty, .. }
        | PreHirExpr::Load { ty, .. }
        | PreHirExpr::FieldAccess { ty, .. } => match ty {
            NirType::Int { bits, .. } | NirType::Float { bits } => Some(bits.div_ceil(8)),
            NirType::Bool => Some(1),
            _ => None,
        },
        PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::PtrOffset { .. } => Some(8),
        PreHirExpr::Index { elem_ty, .. } => match elem_ty {
            NirType::Int { bits, .. } | NirType::Float { bits } => Some(bits.div_ceil(8)),
            NirType::Bool => Some(1),
            _ => None,
        },
        PreHirExpr::AggregateCopy { size, .. } => Some(*size),
    }
}

pub(super) fn piece_shift_bytes(
    base_offset: u64,
    total_bytes: u32,
    piece_offset: u64,
    piece_size: u32,
    is_big_endian: bool,
) -> u64 {
    let rel_off = piece_offset.saturating_sub(base_offset);
    if is_big_endian {
        u64::from(total_bytes)
            .saturating_sub(rel_off)
            .saturating_sub(u64::from(piece_size))
    } else {
        rel_off
    }
}

fn extract_subrange_expr(
    var_name: String,
    whole_base: u64,
    whole_bytes: u32,
    read_base: u64,
    read_bytes: u32,
    is_big_endian: bool,
) -> PreHirExpr {
    if read_base == whole_base && read_bytes == whole_bytes {
        return PreHirExpr::Var(var_name);
    }
    let shift_bytes = piece_shift_bytes(
        whole_base,
        whole_bytes,
        read_base,
        read_bytes,
        is_big_endian,
    );
    let mut expr = PreHirExpr::Var(var_name);
    if shift_bytes > 0 {
        let whole_ty = uint_type(whole_bytes);
        expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(cast_expr(expr, whole_ty.clone())),
            rhs: Box::new(PreHirExpr::Const(
                (shift_bytes * 8) as i64,
                whole_ty.clone(),
            )),
            ty: whole_ty,
        };
    }
    cast_expr(expr, uint_type(read_bytes))
}

fn contiguous_single_space_span(
    pieces: &[(SsaStorageKey, SsaValueId)],
    base_offset: Option<u64>,
    total_bytes: u32,
) -> Option<(u64, u64)> {
    if pieces.is_empty() || total_bytes == 0 || total_bytes > 64 {
        return None;
    }
    let space_id = pieces[0].0.space_id;
    if pieces.iter().any(|(s, _)| s.space_id != space_id) {
        return None;
    }
    let mut sorted: Vec<SsaStorageKey> = pieces.iter().map(|(s, _)| *s).collect();
    sorted.sort_by_key(|s| s.offset);
    let read_base = base_offset.unwrap_or(sorted[0].offset);
    let mut cursor = read_base;
    let mut sum = 0u32;
    for s in sorted {
        if s.size == 0 || s.offset != cursor {
            return None;
        }
        cursor = cursor.saturating_add(u64::from(s.size));
        sum = sum.saturating_add(s.size);
    }
    (sum == total_bytes).then_some((space_id, read_base))
}

/// Assemble a multi-piece SSA expression honoring target byte order.
/// When every piece comes contiguously from the same formal parameter or the
/// same pre-allocated whole operation output, reads the whole binding directly.
pub(super) fn assemble_pieces(
    pieces: &[(SsaStorageKey, SsaValueId)],
    base_offset: Option<u64>,
    ssa: &NirScalarSsa,
    tables: &V2Tables,
    is_big_endian: bool,
    total_bytes: u32,
) -> Option<PreHirExpr> {
    if pieces.is_empty() {
        return None;
    }
    if pieces.len() == 1 {
        let binding_id = tables.binding_for_value(pieces[0].1)?;
        return Some(PreHirExpr::Var(tables.binding_name(binding_id).to_string()));
    }
    if let Some((space_id, read_base)) =
        contiguous_single_space_span(pieces, base_offset, total_bytes)
    {
        let read_end = u128::from(read_base) + u128::from(total_bytes);
        if space_id == tables.active_reg_space
            && pieces.iter().all(|&(_, vid)| {
                ssa.value(vid)
                    .is_some_and(|v| v.definition == SsaValueDefinition::Input)
            })
            && let Some(&(_, param_off, param_width, param_bid)) =
                tables.reg_param_bindings.iter().find(|&&(_, off, sz, _)| {
                    u128::from(read_base) >= u128::from(off)
                        && read_end <= u128::from(off) + u128::from(sz)
                })
        {
            return Some(extract_subrange_expr(
                tables.binding_name(param_bid).to_string(),
                param_off,
                param_width,
                read_base,
                total_bytes,
                is_big_endian,
            ));
        }
        if space_id == tables.active_reg_space
            && pieces.iter().all(|&(_, vid)| {
                ssa.value(vid)
                    .is_some_and(|v| v.definition == SsaValueDefinition::Input)
            })
            && let Some(&(hw_off, hw_width, hw_bid)) =
                tables.enclosing_hw_inputs.iter().find(|&&(off, sz, _)| {
                    u128::from(read_base) >= u128::from(off)
                        && read_end <= u128::from(off) + u128::from(sz)
                })
        {
            return Some(extract_subrange_expr(
                tables.binding_name(hw_bid).to_string(),
                hw_off,
                hw_width,
                read_base,
                total_bytes,
                is_big_endian,
            ));
        }
        let first_def = ssa.value(pieces[0].1).map(|v| v.definition);
        if let Some(SsaValueDefinition::Operation(def_site)) = first_def
            && pieces.iter().all(|&(_, vid)| {
                ssa.value(vid)
                    .is_some_and(|v| v.definition == SsaValueDefinition::Operation(def_site))
            })
            && let Some(whole) = tables.lookup_whole_op_output(def_site)
            && whole.space_id == space_id
            && u128::from(read_base) >= u128::from(whole.base_offset)
            && read_end <= u128::from(whole.base_offset) + u128::from(whole.total_bytes)
            && pieces
                .iter()
                .all(|(_, vid)| whole.piece_values.contains(vid))
        {
            return Some(extract_subrange_expr(
                tables.binding_name(whole.binding).to_string(),
                whole.base_offset,
                whole.total_bytes,
                read_base,
                total_bytes,
                is_big_endian,
            ));
        }
    }
    let min_off = base_offset.or_else(|| pieces.iter().map(|(s, _)| s.offset).min())?;
    let target_ty = uint_type(total_bytes);
    let mut acc: Option<PreHirExpr> = None;
    for &(storage, val_id) in pieces {
        let binding_id = tables.binding_for_value(val_id)?;
        let shift_bytes = piece_shift_bytes(
            min_off,
            total_bytes,
            storage.offset,
            storage.size,
            is_big_endian,
        );
        let piece_var = PreHirExpr::Var(tables.binding_name(binding_id).to_string());
        let piece_unsigned = if storage.size < total_bytes {
            cast_expr(piece_var, uint_type(storage.size))
        } else {
            piece_var
        };
        let mut piece_expr = cast_expr(piece_unsigned, target_ty.clone());
        if shift_bytes > 0 {
            piece_expr = PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(piece_expr),
                rhs: Box::new(PreHirExpr::Const(
                    (shift_bytes * 8) as i64,
                    target_ty.clone(),
                )),
                ty: target_ty.clone(),
            };
        }
        acc = Some(match acc {
            None => piece_expr,
            Some(prev) => PreHirExpr::Binary {
                op: PreHirBinaryOp::Or,
                lhs: Box::new(prev),
                rhs: Box::new(piece_expr),
                ty: target_ty.clone(),
            },
        });
    }
    acc
}

type ActivePiece = (SsaStorageKey, SsaValueId, BindingId);

impl<'a> OpLowerer<'a> {
    pub(super) fn read_transfer_target(
        &mut self,
        site: SsaOpSite,
        input_index: usize,
        vn: &Varnode,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if !self
            .control
            .is_non_sp_control_varnode(vn, self.register_namer)
        {
            return self.read_varnode(site, input_index, vn);
        }
        let mut cur_site = site;
        let mut cur_idx = input_index;
        let mut cur_vn = vn.clone();
        for _ in 0..16 {
            let use_site = SsaUseSite {
                block: cur_site.block,
                op: cur_site.op,
                input: cur_idx as u32,
            };
            let Some(pieces) = self.ssa.operation_inputs.get(&use_site).cloned() else {
                break;
            };
            let Some(first_val) = pieces.first().and_then(|p| self.ssa.value(p.value)) else {
                break;
            };
            let SsaValueDefinition::Operation(def_site) = first_val.definition else {
                break;
            };
            let Some(def_op) = self
                .pcode
                .blocks
                .get(def_site.block as usize)
                .and_then(|b| b.ops.get(def_site.op as usize))
            else {
                break;
            };
            if !matches!(
                def_op.opcode,
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt
            ) {
                break;
            }
            let Some(src_vn) = def_op.inputs.first().cloned() else {
                break;
            };
            if src_vn.is_constant
                || !self
                    .control
                    .is_non_sp_control_varnode(&src_vn, self.register_namer)
            {
                return self.read_varnode(def_site, 0, &src_vn);
            }
            cur_site = def_site;
            cur_idx = 0;
            cur_vn = src_vn;
        }
        self.read_varnode(cur_site, cur_idx, &cur_vn)
    }

    pub(super) fn read_varnode(
        &mut self,
        site: SsaOpSite,
        input_index: usize,
        vn: &Varnode,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if vn.is_constant {
            let raw = const_u64(vn);
            if let Some(lit) = self.literals.resolve_constant(raw, vn.size) {
                return Ok(lit);
            }
            return Ok(PreHirExpr::Const(raw as i64, uint_type(vn.size)));
        }
        if let Some(tracked) = self.control.tracked_constant_for(vn) {
            return Ok(PreHirExpr::Const(tracked as i64, uint_type(vn.size)));
        }
        if self.numbering.is_address_space(vn.space_id) {
            let ty = uint_type(vn.size);
            return Ok(PreHirExpr::Load {
                ptr: Box::new(PreHirExpr::Const(
                    vn.offset as i64,
                    NirType::Ptr(Box::new(ty.clone())),
                )),
                ty,
            });
        }
        let use_site = SsaUseSite {
            block: site.block,
            op: site.op,
            input: input_index as u32,
        };
        let Some(pieces) = self.ssa.operation_inputs.get(&use_site).cloned() else {
            return Err(MlilPreviewError::UnsupportedExprVarnodeLowering);
        };
        if let Some(addr_expr) = self.exact_stack_addr_for_pieces(&pieces) {
            return Ok(addr_expr);
        }
        self.assemble_access_pieces(&pieces, Some(vn.offset), vn.size)
            .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)
    }

    pub(super) fn assemble_access_pieces(
        &self,
        pieces: &[SsaAccessPiece],
        base_offset: Option<u64>,
        total_bytes: u32,
    ) -> Option<PreHirExpr> {
        let resolved: Vec<(SsaStorageKey, SsaValueId)> = pieces
            .iter()
            .filter_map(|p| Some((self.ssa.value(p.value)?.storage, p.value)))
            .collect();
        if resolved.len() != pieces.len() {
            return None;
        }
        assemble_pieces(
            &resolved,
            base_offset,
            self.ssa,
            self.tables,
            self.options.is_big_endian,
            total_bytes,
        )
    }

    pub(super) fn varnode_is_bool(
        &self,
        site: SsaOpSite,
        input_index: usize,
        vn: &Varnode,
    ) -> bool {
        if vn.is_constant || vn.size != 1 {
            return false;
        }
        let use_site = SsaUseSite {
            block: site.block,
            op: site.op,
            input: input_index as u32,
        };
        self.ssa
            .operation_inputs
            .get(&use_site)
            .is_some_and(|pieces| pieces.len() == 1 && self.tables.value_is_bool(pieces[0].value))
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_shifted_piece_extracts(
        &mut self,
        tmp_name: &str,
        full_ty: &NirType,
        pieces: Vec<(ActivePiece, u64)>,
        mark_pure_extract: bool,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) {
        for ((storage, _, bid), shift_bytes) in pieces {
            let mut val = PreHirExpr::Var(tmp_name.to_string());
            if shift_bytes > 0 {
                val = PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shr,
                    lhs: Box::new(val),
                    rhs: Box::new(PreHirExpr::Const((shift_bytes * 8) as i64, full_ty.clone())),
                    ty: full_ty.clone(),
                };
            }
            val = cast_expr(val, uint_type(storage.size));
            let piece_name = self.tables.binding_name(bid).to_string();
            if mark_pure_extract {
                self.tables
                    .pure_piece_extract_vars
                    .insert(piece_name.clone());
            }
            stmts.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(piece_name),
                rhs: val,
                origin,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_zext_access_pieces(
        &mut self,
        active: Vec<ActivePiece>,
        matched_whole: Option<BindingId>,
        base_offset: u64,
        total_bytes: u32,
        src_bytes: u32,
        rhs: PreHirExpr,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) {
        let mut low_pieces = Vec::new();
        let mut zero_pieces = Vec::new();
        for item in active {
            let shift_bytes = piece_shift_bytes(
                base_offset,
                total_bytes,
                item.0.offset,
                item.0.size,
                self.options.is_big_endian,
            );
            if shift_bytes >= u64::from(src_bytes) {
                zero_pieces.push(item);
            } else {
                low_pieces.push((item, shift_bytes));
            }
        }
        if matched_whole.is_none()
            && low_pieces.len() == 1
            && low_pieces[0].1 == 0
            && low_pieces[0].0.0.size == src_bytes
        {
            let lhs_name = self.tables.binding_name(low_pieces[0].0.2).to_string();
            stmts.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs_name),
                rhs: cast_expr(rhs, uint_type(src_bytes)),
                origin,
            });
        } else {
            let full_ty = uint_type(total_bytes);
            let tmp = matched_whole
                .unwrap_or_else(|| self.tables.alloc_temp(total_bytes, full_ty.clone()));
            let tmp_name = self.tables.binding_name(tmp).to_string();
            stmts.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(tmp_name.clone()),
                rhs: cast_expr(rhs, full_ty.clone()),
                origin,
            });
            self.emit_shifted_piece_extracts(
                &tmp_name,
                &full_ty,
                low_pieces,
                matched_whole.is_some(),
                origin,
                stmts,
            );
        }
        for (storage, _, bid) in zero_pieces {
            let piece_name = self.tables.binding_name(bid).to_string();
            stmts.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(piece_name),
                rhs: PreHirExpr::Const(0, uint_type(storage.size)),
                origin,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_general_access_pieces(
        &mut self,
        active: Vec<ActivePiece>,
        matched_whole: Option<BindingId>,
        base_offset: u64,
        total_bytes: u32,
        rhs: PreHirExpr,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) {
        let full_ty = uint_type(total_bytes);
        let tmp =
            matched_whole.unwrap_or_else(|| self.tables.alloc_temp(total_bytes, full_ty.clone()));
        let tmp_name = self.tables.binding_name(tmp).to_string();
        stmts.push(PreHirStmt::Assign {
            lhs: PreHirLValue::Var(tmp_name.clone()),
            rhs: cast_expr(rhs, full_ty.clone()),
            origin,
        });
        let shifted = active
            .into_iter()
            .map(|item| {
                let shift_bytes = piece_shift_bytes(
                    base_offset,
                    total_bytes,
                    item.0.offset,
                    item.0.size,
                    self.options.is_big_endian,
                );
                (item, shift_bytes)
            })
            .collect();
        self.emit_shifted_piece_extracts(
            &tmp_name,
            &full_ty,
            shifted,
            matched_whole.is_some(),
            origin,
            stmts,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn write_access_pieces(
        &mut self,
        site: SsaOpSite,
        pieces: &[SsaAccessPiece],
        base_offset: u64,
        total_bytes: u32,
        rhs: PreHirExpr,
        zext_source_bytes: Option<u32>,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) {
        let active: Vec<ActivePiece> = pieces
            .iter()
            .filter_map(|p| {
                let storage = self.ssa.value(p.value)?.storage;
                let bid = self.tables.binding_for_value(p.value)?;
                Some((storage, p.value, bid))
            })
            .collect();
        if active.is_empty() {
            return;
        }
        if active.len() == 1 && active[0].0.size == total_bytes {
            let lhs_name = self.tables.binding_name(active[0].2).to_string();
            stmts.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs_name),
                rhs,
                origin,
            });
            return;
        }
        let matched_whole = self
            .tables
            .lookup_whole_op_output(site)
            .filter(|w| w.base_offset == base_offset && w.total_bytes == total_bytes)
            .map(|w| w.binding);
        if let Some(src_bytes) = zext_source_bytes
            && src_bytes > 0
            && src_bytes < total_bytes
        {
            self.write_zext_access_pieces(
                active,
                matched_whole,
                base_offset,
                total_bytes,
                src_bytes,
                rhs,
                origin,
                stmts,
            );
            return;
        }
        self.write_general_access_pieces(
            active,
            matched_whole,
            base_offset,
            total_bytes,
            rhs,
            origin,
            stmts,
        );
    }

    pub(super) fn write_op_output(
        &mut self,
        site: SsaOpSite,
        op: &PcodeOp,
        rhs: PreHirExpr,
        origin: StmtOrigin,
        stmts: &mut Vec<PreHirStmt>,
    ) {
        let Some(output) = op.output.as_ref() else {
            return;
        };
        if !output.is_constant && self.numbering.is_address_space(output.space_id) {
            let ty = uint_type(output.size);
            stmts.push(PreHirStmt::Assign {
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Const(
                        output.offset as i64,
                        NirType::Ptr(Box::new(ty.clone())),
                    )),
                    ty: ty.clone(),
                },
                rhs: cast_expr(rhs, ty),
                origin,
            });
            return;
        }
        if self.control.is_hard_control_varnode(output) {
            return;
        }
        let zext_source_bytes = (op.opcode == PcodeOpcode::IntZExt)
            .then(|| op.inputs.first().map(|v| v.size))
            .flatten();
        if let Some(pieces) = self.ssa.operation_outputs.get(&site).cloned() {
            self.write_access_pieces(
                site,
                &pieces,
                output.offset,
                output.size,
                rhs,
                zext_source_bytes,
                origin,
                stmts,
            );
        }
    }
}
