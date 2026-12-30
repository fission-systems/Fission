use super::*;

impl<'a> PreviewBuilder<'a> {
    /// Load element type: float when same-block non-copy consumers are
    /// float-class only. Unique temps reuse offsets across the function, so
    /// this deliberately does not scan later blocks.
    pub(in crate::midend::builder) fn memory_load_type_for_output(
        &self,
        _op: &PcodeOp,
        output: &Varnode,
    ) -> NirType {
        let Some(site) = self.current_lowering_site else {
            return type_from_size(output.size, false);
        };
        let Some(block) = self.pcode.blocks.get(site.block_idx) else {
            return type_from_size(output.size, false);
        };
        let mut work: Vec<(usize, Varnode)> = vec![(site.op_idx, output.clone())];
        let mut saw_float = false;
        let mut saw_non_float = false;
        let mut visited = 0usize;
        while let Some((def_op_idx, vn)) = work.pop() {
            visited += 1;
            if visited > 24 {
                break;
            }
            for (use_idx, use_op) in block.ops.iter().enumerate().skip(def_op_idx + 1) {
                if !use_op.inputs.iter().any(|input| {
                    input.space_id == vn.space_id
                        && input.offset == vn.offset
                        && input.size == vn.size
                }) {
                    continue;
                }
                match use_op.opcode {
                    PcodeOpcode::Copy | PcodeOpcode::Cast => {
                        if let Some(out) = use_op.output.as_ref() {
                            work.push((use_idx, out.clone()));
                        }
                    }
                    PcodeOpcode::FloatAdd
                    | PcodeOpcode::FloatSub
                    | PcodeOpcode::FloatMult
                    | PcodeOpcode::FloatDiv
                    | PcodeOpcode::FloatNeg
                    | PcodeOpcode::FloatAbs
                    | PcodeOpcode::FloatSqrt
                    | PcodeOpcode::FloatCeil
                    | PcodeOpcode::FloatFloor
                    | PcodeOpcode::FloatRound
                    | PcodeOpcode::FloatEqual
                    | PcodeOpcode::FloatNotEqual
                    | PcodeOpcode::FloatLess
                    | PcodeOpcode::FloatLessEqual
                    | PcodeOpcode::FloatNan
                    | PcodeOpcode::FloatTrunc
                    | PcodeOpcode::FloatFloat2Float => {
                        saw_float = true;
                    }
                    // Spill/reload of the loaded value is not counter-evidence.
                    PcodeOpcode::Store => {}
                    _ => {
                        saw_non_float = true;
                    }
                }
            }
        }
        if saw_float && !saw_non_float {
            float_type_from_size(output.size)
        } else {
            type_from_size(output.size, false)
        }
    }

    /// Lower `op` at the current lowering site. A caller that lowers a
    /// definition at the site of a different use goes through
    /// `lower_def_op_at`, which is the only way to reach this from outside
    /// the builder.
    pub(in crate::midend::builder) fn lower_def_op(
        &mut self,
        op: &PcodeOp,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        self.with_lowering_trace(false, |this| {
            if op.opcode == PcodeOpcode::Copy
                && let Some(address) = this.stack_local_address_expr(op)
            {
                Ok(address)
            } else {
                this.lower_def_op_inner(op, visiting)
            }
        })
    }

    /// Lower `op` as the definition at `site`, for a use at the enclosing
    /// lowering site. Reads inside it are lowered at `site`; the join-web
    /// repair (V5) compares that with the site the expression is placed at,
    /// at each read (`note_join_web_read_result`). This entry also records
    /// the definition itself when its expression names a web, which covers a
    /// web name that reaches the expression through a cached binding instead
    /// of a read.
    pub(in crate::midend) fn lower_def_op_at(
        &mut self,
        site: LoweringSite,
        op: &PcodeOp,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        let use_site = self.current_lowering_site;
        let result = self.with_lowering_site(site, |this| this.lower_def_op(op, visiting));
        if let (Ok(expr), Some(use_site)) = (&result, use_site)
            && use_site != site
        {
            self.note_def_reevaluation(site, use_site, expr);
        }
        result
    }

    fn lower_def_op_inner(
        &mut self,
        op: &PcodeOp,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        match op.opcode {
            PcodeOpcode::Copy => {
                let input = &op.inputs[0];
                let expr = self.lower_varnode(input, visiting)?;
                Ok(self.coerce_varnode_storage_view(expr, input, false))
            }
            PcodeOpcode::IntZExt => {
                // Zero-extend from a narrower source must first keep only the source
                // width. Classic x86 `movzx r32/r64, r8` after a wider ADD (e.g. RC4
                // keystream `(s[i]+s[j]) % 256`) is exactly this: the p-code is
                // `INT_ZEXT edx <- al` after `INT_ADD eax, …`. If the low-byte
                // truncation is lost, the sum is used as a pointer index and can
                // go out of bounds of a 256-byte table.
                let output = op
                    .output
                    .as_ref()
                    .ok_or(MlilPreviewError::UnsupportedExprAddressMaterialization)?;
                let input = op
                    .inputs
                    .first()
                    .ok_or(MlilPreviewError::UnsupportedExprAddressMaterialization)?;
                let expr = self.lower_varnode(input, visiting)?;
                let expr = self.opaque_integer_operand_view(expr, input, op.opcode);
                // Partial-register ZExt (`movzx r32, al` / `movzx r32, ax`) must keep a
                // source-width truncation before widening. Prefer an explicit narrow cast
                // plus AND mask so normalize cannot drop the low-byte lane when the parent
                // was a wider ADD (RC4 keystream index: `(s[i]+s[j]) % 256`).
                // Do not apply this to full-width 4→8 ZExt (ordinary zero-extend).
                if input.size > 0 && input.size <= 2 && input.size < output.size {
                    let narrow_ty = type_from_size(input.size, false);
                    let out_ty = pcode_output_type_from_size(op.opcode, output.size);
                    let bits = (input.size as u32).saturating_mul(8);
                    let mask = (1i64 << bits) - 1;
                    let truncated = PreHirExpr::Cast {
                        ty: narrow_ty,
                        expr: Box::new(expr),
                    };
                    return Ok(PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(truncated),
                        rhs: Box::new(PreHirExpr::Const(mask, out_ty.clone())),
                        ty: out_ty,
                    });
                }
                // A 32-bit signed SUBPIECE (or signed arithmetic result) must
                // be interpreted as unsigned at 32 bits before widening. A
                // cast directly to u64 would instead sign-extend in C.
                // The exception is a register widened into itself (x86-64
                // `rax = zext(eax)` after a 32-bit write): the storage already
                // names that lane, and the register-width merge reads the
                // plain widening as the register's own value.
                let low_lane_offset = if self.options.is_big_endian {
                    output
                        .offset
                        .saturating_add(u64::from(output.size.saturating_sub(input.size)))
                } else {
                    output.offset
                };
                let own_low_lane = !input.is_constant
                    && !output.is_constant
                    && input.space_id == output.space_id
                    && input.offset == low_lane_offset;
                let expr = if own_low_lane {
                    expr
                } else {
                    Self::view_zext_source_as_unsigned(expr, input.size, output.size)
                };
                Ok(PreHirExpr::Cast {
                    ty: pcode_output_type_from_size(op.opcode, output.size),
                    expr: Box::new(expr),
                })
            }
            PcodeOpcode::Cast | PcodeOpcode::IntSExt => {
                let output = op
                    .output
                    .as_ref()
                    .ok_or(MlilPreviewError::UnsupportedExprAddressMaterialization)?;
                let expr = self.lower_varnode(&op.inputs[0], visiting)?;
                let expr = if op.opcode == PcodeOpcode::IntSExt {
                    let expr = self.opaque_integer_operand_view(expr, &op.inputs[0], op.opcode);
                    Self::view_sext_source_as_signed(expr, op.inputs[0].size, output.size)
                } else {
                    expr
                };
                Ok(PreHirExpr::Cast {
                    ty: if op.opcode == PcodeOpcode::IntSExt {
                        pcode_output_type_from_size(op.opcode, output.size)
                    } else {
                        type_from_size(output.size, false)
                    },
                    expr: Box::new(expr),
                })
            }
            PcodeOpcode::Load => {
                if op.inputs.len() < 2 {
                    return Err(MlilPreviewError::UnsupportedExprMemoryBackedVarnode);
                }
                let out = op
                    .output
                    .as_ref()
                    .ok_or(MlilPreviewError::UnsupportedExprMemoryBackedVarnode)?;
                // When this load's only consumers are float ops (or copies into
                // float ops), recover float element type instead of uint-by-size.
                let load_ty = self.memory_load_type_for_output(op, out);
                if let Some(extract) = self.try_covering_stack_slot_load(op, &load_ty) {
                    Ok(extract)
                } else if let Some((slot_name, _)) =
                    self.try_stack_slot_lvalue_for_memory_op(op, &op.inputs[1], load_ty.clone())
                {
                    Ok(PreHirExpr::Var(slot_name))
                } else if let Some(peb_expr) = self.try_peb_field_var(&op.inputs[1]) {
                    Ok(peb_expr)
                } else if let Some(teb_expr) = self.try_teb_field_var(&op.inputs[1]) {
                    Ok(teb_expr)
                } else if let Some(global) = self.resolve_relocated_load_pointer(op, 16) {
                    // A pointer-width load through a relocated slot (e.g. a GOT
                    // or literal-pool entry) yields the symbol's address, but a
                    // narrower load reads the scalar object directly (e.g. a
                    // 4-byte TLS `R_X86_64_TPOFF32` load `%fs:[tls_b]`).
                    if out.size == self.options.pointer_size {
                        Ok(if global.byte_offset == 0 {
                            PreHirExpr::AddressOfGlobal(global.name)
                        } else {
                            PreHirExpr::PtrOffset {
                                base: Box::new(PreHirExpr::AddressOfGlobal(global.name)),
                                offset: global.byte_offset,
                            }
                        })
                    } else if global.byte_offset == 0 {
                        Ok(PreHirExpr::Var(global.name))
                    } else {
                        Ok(PreHirExpr::Load {
                            ptr: Box::new(PreHirExpr::PtrOffset {
                                base: Box::new(PreHirExpr::AddressOfGlobal(global.name)),
                                offset: global.byte_offset,
                            }),
                            ty: load_ty,
                        })
                    }
                } else if let Some(addr) = self.resolve_global_address(&op.inputs[1], 16)
                    && let Some(value) = self.read_readonly_scalar_from_binary(addr, out.size)
                {
                    Ok(PreHirExpr::Const(value as i64, load_ty))
                } else {
                    Ok(PreHirExpr::Load {
                        ptr: Box::new(self.lower_memory_pointer(&op.inputs[1], visiting)?),
                        ty: load_ty,
                    })
                }
            }
            PcodeOpcode::PtrAdd | PcodeOpcode::PtrSub => self.lower_ptr_op(op, visiting),
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntDiv
            | PcodeOpcode::IntSDiv
            | PcodeOpcode::IntRem
            | PcodeOpcode::IntSRem
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
            | PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr
            | PcodeOpcode::BoolXor
            | PcodeOpcode::FloatAdd
            | PcodeOpcode::FloatDiv
            | PcodeOpcode::FloatMult
            | PcodeOpcode::FloatSub
            | PcodeOpcode::FloatEqual
            | PcodeOpcode::FloatNotEqual
            | PcodeOpcode::FloatLess
            | PcodeOpcode::FloatLessEqual => self.lower_binary_op(op, visiting),
            PcodeOpcode::FloatInt2Float => {
                let output = op
                    .output
                    .as_ref()
                    .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
                let in_size = op.inputs[0].size;
                let expr = self.lower_varnode(&op.inputs[0], visiting)?;
                // P-code INT2FLOAT always reads its integer input as signed
                // two's complement. Preserve that signedness explicitly so a
                // variable or wide literal defaulted to unsigned (e.g. x87 fild
                // of a signed dword) does not convert as a large positive value.
                let in_bits = in_size.saturating_mul(8);
                let non_negative_literal = in_bits > 0
                    && in_bits <= 64
                    && matches!(
                        expr,
                        PreHirExpr::Const(v, _)
                            if v >= 0 && (v as u64) < (1u64 << (in_bits - 1))
                    );
                let signed_expr = if non_negative_literal || in_size == 0 || in_size > 16 {
                    expr
                } else {
                    PreHirExpr::Cast {
                        ty: type_from_size(in_size, true),
                        expr: Box::new(expr),
                    }
                };
                Ok(PreHirExpr::Cast {
                    ty: float_type_from_size(output.size),
                    expr: Box::new(signed_expr),
                })
            }
            PcodeOpcode::FloatFloat2Float => {
                let output = op
                    .output
                    .as_ref()
                    .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
                let expr = self.lower_varnode(&op.inputs[0], visiting)?;
                let expr = self.float_operand(expr, &op.inputs[0]);
                Ok(PreHirExpr::Cast {
                    ty: float_type_from_size(output.size),
                    expr: Box::new(expr),
                })
            }
            // `FLOAT_TRUNC` is a float-to-*integer* truncating conversion
            // (Ghidra's own `TypeOpFloatTrunc` declares output metatype
            // `TYPE_INT`, input `TYPE_FLOAT` -- unlike CEIL/FLOOR/ROUND
            // below, which stay float-to-float) -- i.e. `(int)x`, not
            // `trunc(x)`.
            PcodeOpcode::FloatTrunc => {
                let output = op
                    .output
                    .as_ref()
                    .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
                let expr = self.lower_varnode(&op.inputs[0], visiting)?;
                let expr = self.float_operand(expr, &op.inputs[0]);
                // `cfg::with_unsigned_float_truncs` labels the unsigned ones.
                let signed = op.asm_mnemonic.as_deref()
                    != Some(crate::midend::cfg::UNSIGNED_FLOAT_TRUNC_LABEL);
                Ok(PreHirExpr::Cast {
                    ty: type_from_size(output.size, signed),
                    expr: Box::new(expr),
                })
            }
            PcodeOpcode::FloatNeg => {
                let output = op
                    .output
                    .as_ref()
                    .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
                let expr = self.lower_varnode(&op.inputs[0], visiting)?;
                let expr = self.float_operand(expr, &op.inputs[0]);
                self.note_operand_metatypes(op.opcode, &[&expr]);
                Ok(PreHirExpr::Unary {
                    op: PreHirUnaryOp::Neg,
                    expr: Box::new(expr),
                    ty: float_type_from_size(output.size),
                })
            }
            // ABS/SQRT/CEIL/FLOOR/ROUND stay float-to-float (Ghidra's own
            // `TypeOpFunc` declarations all use `TYPE_FLOAT, TYPE_FLOAT`)
            // and, unlike the CPU-flag-level intrinsics below
            // (`__carry`/`__sborrow`, which have no real C equivalent),
            // these correspond exactly to real `<math.h>` functions, so
            // they're rendered under their real libc names rather than a
            // synthetic `__`-prefixed marker.
            PcodeOpcode::FloatAbs
            | PcodeOpcode::FloatSqrt
            | PcodeOpcode::FloatCeil
            | PcodeOpcode::FloatFloor
            | PcodeOpcode::FloatRound => {
                let ty = op
                    .output
                    .as_ref()
                    .map(|out| float_type_from_size(out.size))
                    .unwrap_or(NirType::Unknown);
                // libm names the single- and extended-precision operations
                // apart; spelling them as the `double` one says the operand
                // was converted.
                let size = op.output.as_ref().map_or(8, |out| out.size);
                let name = match (op.opcode, size) {
                    (PcodeOpcode::FloatAbs, ..=4) => "fabsf",
                    (PcodeOpcode::FloatAbs, 5..=8) => "fabs",
                    (PcodeOpcode::FloatAbs, _) => "fabsl",
                    (PcodeOpcode::FloatSqrt, ..=4) => "sqrtf",
                    (PcodeOpcode::FloatSqrt, 5..=8) => "sqrt",
                    (PcodeOpcode::FloatSqrt, _) => "sqrtl",
                    (PcodeOpcode::FloatCeil, ..=4) => "ceilf",
                    (PcodeOpcode::FloatCeil, 5..=8) => "ceil",
                    (PcodeOpcode::FloatCeil, _) => "ceill",
                    (PcodeOpcode::FloatFloor, ..=4) => "floorf",
                    (PcodeOpcode::FloatFloor, 5..=8) => "floor",
                    (PcodeOpcode::FloatFloor, _) => "floorl",
                    (PcodeOpcode::FloatRound, ..=4) => "roundf",
                    (PcodeOpcode::FloatRound, 5..=8) => "round",
                    (PcodeOpcode::FloatRound, _) => "roundl",
                    _ => unreachable!(),
                };
                self.lower_intrinsic_call(op, visiting, name, ty)
            }
            PcodeOpcode::FloatNan => {
                self.lower_intrinsic_call(op, visiting, "__isnan", NirType::Bool)
            }
            PcodeOpcode::IntNegate | PcodeOpcode::BoolNegate | PcodeOpcode::Int2Comp => {
                let expr = self.lower_varnode(&op.inputs[0], visiting)?;
                let expr = if matches!(op.opcode, PcodeOpcode::IntNegate | PcodeOpcode::Int2Comp) {
                    self.opaque_integer_operand_view(expr, &op.inputs[0], op.opcode)
                } else {
                    expr
                };
                self.note_operand_metatypes(op.opcode, &[&expr]);
                let output = op
                    .output
                    .as_ref()
                    .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
                let ty = if op.opcode == PcodeOpcode::BoolNegate {
                    type_from_size(output.size, false)
                } else {
                    pcode_output_type_from_size(op.opcode, output.size)
                };
                let op = match op.opcode {
                    PcodeOpcode::IntNegate => PreHirUnaryOp::BitNot,
                    PcodeOpcode::BoolNegate => PreHirUnaryOp::Not,
                    PcodeOpcode::Int2Comp => PreHirUnaryOp::Neg,
                    _ => return Err(MlilPreviewError::UnsupportedExprVarnodeLowering),
                };
                Ok(PreHirExpr::Unary {
                    op,
                    expr: Box::new(expr),
                    ty,
                })
            }
            PcodeOpcode::IntCarry => {
                self.lower_intrinsic_call(op, visiting, "__carry", NirType::Bool)
            }
            PcodeOpcode::IntSCarry => {
                self.lower_intrinsic_call(op, visiting, "__scarry", NirType::Bool)
            }
            PcodeOpcode::IntSBorrow => {
                self.lower_intrinsic_call(op, visiting, "__sborrow", NirType::Bool)
            }
            PcodeOpcode::PopCount => {
                let output = op
                    .output
                    .as_ref()
                    .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
                self.lower_intrinsic_call(
                    op,
                    visiting,
                    "__popcount",
                    type_from_size(output.size, false),
                )
            }
            PcodeOpcode::LzCount => {
                let output = op
                    .output
                    .as_ref()
                    .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
                self.lower_intrinsic_call(
                    op,
                    visiting,
                    "__lzcnt",
                    type_from_size(output.size, false),
                )
            }
            PcodeOpcode::Call
            | PcodeOpcode::CallInd
            | PcodeOpcode::CallOther
            | PcodeOpcode::ValueUserOp => self.lower_call(op, None, visiting),
            PcodeOpcode::Piece => self.lower_piece_op(op, visiting),
            PcodeOpcode::SubPiece => self.lower_subpiece_op(op, visiting),
            PcodeOpcode::MultiEqual => self.lower_multiequal(op, visiting),
            PcodeOpcode::Indirect => {
                if let Some(input) = op.inputs.first() {
                    self.lower_varnode(input, visiting)
                } else {
                    Err(MlilPreviewError::UnsupportedExprIndirectValueSource)
                }
            }
            _ => {
                self.record_unsupported_inventory_event(
                    "lower_def_op_unsupported",
                    op.output.as_ref(),
                    Some(op),
                    Some(op.opcode),
                    self.current_lowering_site
                        .map(|site| self.pcode.blocks[site.block_idx].start_address),
                    Some(u64::from(op.seq_num)),
                    false,
                    "opcode_not_lowered",
                );
                self.debug_preview_log(&format!(
                    "[mlil-preview] stage=lower_def_op_unsupported opcode={:?} asm={}\n",
                    op.opcode,
                    op.asm_mnemonic.as_deref().unwrap_or("<none>")
                ));
                Err(MlilPreviewError::UnsupportedPattern("opcode"))
            }
        }
    }

    pub(in crate::midend) fn lower_multiequal(
        &mut self,
        op: &PcodeOp,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        let mut lowered: Vec<Option<PreHirExpr>> = Vec::with_capacity(op.inputs.len());
        for input in &op.inputs {
            match self.lower_varnode(input, visiting) {
                Ok(expr) => lowered.push(Some(expr)),
                Err(_) => lowered.push(None),
            }
        }

        // Collect only the successfully-lowered expressions.
        let resolved: Vec<&PreHirExpr> = lowered.iter().filter_map(Option::as_ref).collect();

        if resolved.is_empty() {
            // All inputs failed — nothing to coalesce.
            return Err(MlilPreviewError::UnsupportedExprMultiequal);
        }

        // Check whether all successfully-resolved inputs have the same
        // canonical expression (ignoring cast wrappers).  If so, that value
        // is the definitive join — this covers both the "all-same" case and
        // the "partial failure with a unique surviving value" case (e.g. one
        // predecessor is a loop back-edge whose def-chain failed because the
        // back-edge varnode traces to the same MultiEqual, and the other
        // predecessor resolves to the function-entry value).
        let canonical = strip_casts(resolved[0]);
        if resolved.iter().all(|e| strip_casts(e) == canonical) {
            return Ok(resolved[0].clone());
        }

        Err(MlilPreviewError::UnsupportedExprMultiequal)
    }

    /// Lower the pointer operand of a memory access.
    ///
    /// Same as `lower_varnode`, except frame arithmetic stays arithmetic:
    /// `&local` is what the address *value* means, and putting it under the
    /// dereference the access already carries only spells the same slot twice.
    pub(in crate::midend) fn lower_memory_pointer(
        &mut self,
        ptr: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if let Some(address) = self.fixed_frame_address_for_varnode(ptr) {
            return Ok(address);
        }
        let outer = std::mem::replace(&mut self.lowering_memory_pointer, true);
        let lowered = self.lower_varnode(ptr, visiting);
        self.lowering_memory_pointer = outer;
        lowered
    }

    pub(in crate::midend) fn lower_ptr_op(
        &mut self,
        op: &PcodeOp,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if let Some(address) = self.stack_local_address_expr(op) {
            return Ok(address);
        }
        let base = self.lower_varnode(&op.inputs[0], visiting)?;
        let offset = if op.inputs.len() > 1 && op.inputs[1].is_constant {
            op.inputs[1].constant_val
        } else {
            0
        };
        if op.opcode == PcodeOpcode::PtrAdd && op.inputs.len() > 2 && op.inputs[2].is_constant {
            let index = self.lower_varnode(&op.inputs[1], visiting)?;
            let elem_ty = type_from_size(op.inputs[2].constant_val as u32, false);
            return Ok(PreHirExpr::Index {
                base: Box::new(base),
                index: Box::new(index),
                elem_ty,
            });
        }
        if (op.opcode == PcodeOpcode::PtrAdd || op.opcode == PcodeOpcode::PtrSub)
            && op.inputs.len() > 1
            && !op.inputs[1].is_constant
        {
            let rhs = self.lower_varnode(&op.inputs[1], visiting)?;
            let output = op
                .output
                .as_ref()
                .ok_or(MlilPreviewError::UnsupportedExprPtrArithmetic)?;
            let arith_op = if op.opcode == PcodeOpcode::PtrAdd {
                PreHirBinaryOp::Add
            } else {
                PreHirBinaryOp::Sub
            };
            return Ok(PreHirExpr::Binary {
                op: arith_op,
                lhs: Box::new(base),
                rhs: Box::new(rhs),
                ty: type_from_size(output.size, false),
            });
        }
        Ok(PreHirExpr::PtrOffset {
            base: Box::new(base),
            offset,
        })
    }

    /// Record the operand metatype `opcode` implies for whatever names its
    /// inputs lowered to.
    ///
    /// Only plain variable references carry evidence: a constant has its own
    /// type, and a compound expression's type comes from its own operator.
    /// Evidence is recorded, never applied here -- `apply_operand_metatypes`
    /// decides whether it beats what the binding already has.
    pub(super) fn note_operand_metatypes(&mut self, opcode: PcodeOpcode, operands: &[&PreHirExpr]) {
        let Some(meta) = pcode_input_metatype(opcode) else {
            return;
        };
        for operand in operands {
            if let PreHirExpr::Var(name) = operand {
                // First writer wins: a name used by two ops with conflicting
                // metatypes is ambiguous, and picking the later one would make
                // the result depend on lowering order.
                self.operand_metatypes.entry(name.clone()).or_insert(meta);
            }
        }
    }

    /// `IntSExt` widens the sign bit of its input. A `Cast` to a wider signed type
    /// extends according to the *source expression's* signedness (C semantics), so
    /// an operand typed unsigned (a 32-bit constant with bit 31 set, a `uint`
    /// local) would be zero-extended once printed or folded. Give the source its
    /// signed view at the p-code input width so the extension the p-code applies
    /// is the one the tree states.
    fn view_sext_source_as_signed(expr: PreHirExpr, in_size: u32, out_size: u32) -> PreHirExpr {
        if !matches!(in_size, 1 | 2 | 4) || in_size >= out_size {
            return expr;
        }
        let signed_ty = type_from_size(in_size, true);
        if let PreHirExpr::Cast { ty, .. } = &expr
            && *ty == signed_ty
        {
            return expr;
        }
        PreHirExpr::Cast {
            ty: signed_ty,
            expr: Box::new(expr),
        }
    }

    /// Preserve the source bit width of a widening INT_ZEXT. Byte/halfword
    /// sources use the explicit mask path above; the remaining ordinary scalar
    /// lanes must also record their unsigned source view, even if the source
    /// is currently typed signed or its type will be inferred later.
    fn view_zext_source_as_unsigned(expr: PreHirExpr, in_size: u32, out_size: u32) -> PreHirExpr {
        if !matches!(in_size, 4 | 8) || in_size >= out_size {
            return expr;
        }
        let unsigned_ty = type_from_size(in_size, false);
        if let PreHirExpr::Cast { ty, .. } = &expr
            && *ty == unsigned_ty
        {
            return expr;
        }
        PreHirExpr::Cast {
            ty: unsigned_ty,
            expr: Box::new(expr),
        }
    }

    fn opaque_globals(&self) -> &[(u64, String)] {
        // Only a 16-byte object qualifies, so every candidate has the same
        // size and "narrowest first" reduces to lowest base, then name.
        const OPAQUE_SIZE: u32 = 16;
        // One index per binary: it reads nothing but the symbol tables, and a
        // builder is made for every function and every callee preview.
        static OPAQUE_GLOBALS: fission_midend_core::ir::DerivedTables<Vec<(u64, String)>> =
            fission_midend_core::ir::DerivedTables::new();
        self.opaque_global_index.get_or_init(|| {
            let options = self.options;
            OPAQUE_GLOBALS.get_or_build(&[&options.global_names, &options.global_sizes], || {
                let mut globals: Vec<(u64, String)> = options
                    .global_names
                    .iter()
                    .filter(|(base, _)| {
                        options.global_sizes.get(base).is_some_and(|&size| {
                            size == u64::from(OPAQUE_SIZE) && base.checked_add(size).is_some()
                        })
                    })
                    .map(|(base, name)| (*base, name.clone()))
                    .collect();
                globals.sort();
                globals
            })
        })
    }

    #[inline]
    fn matches_prefixed_lower_hex(name: &str, prefix: &str, offset: u64) -> bool {
        let Some(hex) = name.strip_prefix(prefix) else {
            return false;
        };
        if hex.is_empty()
            || (hex.len() > 1 && hex.starts_with('0'))
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return false;
        }
        u64::from_str_radix(hex, 16) == Ok(offset)
    }

    /// Give an opaque wide value the scalar view required by an
    /// integer p-code operand. `NirType::Aggregate { fields: [] }` is the
    /// builder's byte-storage fallback; using its variable directly in C
    /// arithmetic would apply an operator to a struct rather than to
    /// the represented bits.
    fn opaque_integer_operand_view(
        &self,
        expr: PreHirExpr,
        input: &Varnode,
        opcode: PcodeOpcode,
    ) -> PreHirExpr {
        let Some(meta) = pcode_input_metatype(opcode) else {
            return expr;
        };
        if matches!(meta, InputMetatype::Float) || input.is_constant {
            return expr;
        }
        let PreHirExpr::Var(expr_name) = &expr else {
            return expr;
        };

        if !self.opaque_globals().is_empty() {
            let contained = if is_register_space_id(input.space_id) {
                self.opaque_global_source_lane(input).and_then(|gl| {
                    self.opaque_global_containing(&gl)
                        .map(|hit| (gl.offset, hit))
                })
            } else {
                self.opaque_global_containing(input)
                    .map(|hit| (input.offset, hit))
            };
            if let Some((lookup_offset, (name, base, size))) = contained
                && (expr_name == name
                    || self
                        .options
                        .global_names
                        .get(&lookup_offset)
                        .is_some_and(|gname| gname == expr_name)
                    || Self::matches_prefixed_lower_hex(expr_name, "DAT_", lookup_offset)
                    || Self::matches_prefixed_lower_hex(expr_name, "tmp_", lookup_offset))
            {
                let view = Self::opaque_integer_scalar_view(
                    PreHirExpr::Var(name.to_string()),
                    lookup_offset.saturating_sub(base),
                    size,
                    input.size,
                    meta,
                    self.options.is_big_endian,
                );
                return view.unwrap_or(expr);
            }
        }

        // Only an opaque aggregate binding gets a scalar view, and reading
        // all of it is the value itself. A narrower read needs a definition
        // as wide as the aggregate, emitted under the same name, around it:
        // the index answers that first, so the walk over every binding below
        // runs for the rare operand that has one instead of for each integer
        // operand of each lowered op.
        if input.size == OPAQUE_AGGREGATE_BYTES {
            return expr;
        }
        let Some(base) = self.opaque_aggregate_binding_base(expr_name, input) else {
            return expr;
        };
        let Some(size) = self.opaque_aggregate_binding_size(expr_name) else {
            return expr;
        };
        let name = expr_name.clone();
        Self::opaque_integer_scalar_view(
            PreHirExpr::Var(name),
            input.offset.saturating_sub(base),
            size,
            input.size,
            meta,
            self.options.is_big_endian,
        )
        .unwrap_or(expr)
    }

    fn opaque_global_containing(&self, input: &Varnode) -> Option<(&str, u64, u32)> {
        // Only a 16-byte object qualifies, so every candidate has the same
        // size and "narrowest first" reduces to lowest base, then name.
        const OPAQUE_SIZE: u32 = 16;
        let input_end = input.offset.checked_add(u64::from(input.size))?;
        let index = self.opaque_globals();
        // A containing object starts at most `OPAQUE_SIZE` before the end of
        // the input and at or before its start.
        let lowest_base = input_end.saturating_sub(u64::from(OPAQUE_SIZE));
        let first = index.partition_point(|(base, _)| *base < lowest_base);
        index[first..]
            .iter()
            .take_while(|(base, _)| *base <= input.offset)
            .find(|(base, _)| input_end <= base + u64::from(OPAQUE_SIZE))
            .map(|(base, name)| (name.as_str(), *base, OPAQUE_SIZE))
    }

    fn opaque_global_source_lane(&self, input: &Varnode) -> Option<Varnode> {
        let (_site, def) = self.lookup_def_site(input)?;
        let output = def.output.as_ref()?;
        if !matches!(
            def.opcode,
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
        ) || output.size < input.size
            || !Self::register_key_covers(&VarnodeKey::from(output), &VarnodeKey::from(input))
        {
            return None;
        }
        let source = def.inputs.first()?;
        if source.is_constant
            || is_register_space_id(source.space_id)
            || (is_unique_space_id(source.space_id)
                && self.opaque_global_containing(source).is_none())
        {
            return None;
        }

        let output_end = output.offset.checked_add(u64::from(output.size))?;
        let input_end = input.offset.checked_add(u64::from(input.size))?;
        let byte_offset = if self.options.is_big_endian {
            output_end.checked_sub(input_end)?
        } else {
            input.offset.checked_sub(output.offset)?
        };
        let input_size = u64::from(input.size);
        let source_size = u64::from(source.size);
        if byte_offset.checked_add(input_size)? > source_size {
            return None;
        }
        let source_offset = if self.options.is_big_endian {
            source_size.checked_sub(byte_offset.checked_add(input_size)?)?
        } else {
            byte_offset
        };
        let address = source.offset.checked_add(source_offset)?;
        Some(Varnode {
            space_id: source.space_id,
            offset: address,
            size: input.size,
            is_constant: false,
            constant_val: 0,
        })
    }

    fn opaque_aggregate_binding_size(&self, name: &str) -> Option<u32> {
        let opaque_size = |ty: &NirType| match ty {
            NirType::Aggregate {
                size: OPAQUE_AGGREGATE_BYTES,
                fields,
            } if fields.is_empty() => Some(OPAQUE_AGGREGATE_BYTES),
            _ => None,
        };
        // Every integer operand of every lowered op comes through here, and
        // most bindings are `tmp_<hex>` names of one length that differ only
        // at the end. Comparing the last byte first turns almost every
        // equal-length miss into one byte compare instead of a `memcmp` call.
        let name_bytes = name.as_bytes();
        let same_name = |candidate: &str| {
            let candidate = candidate.as_bytes();
            candidate.len() == name_bytes.len()
                && candidate.last() == name_bytes.last()
                && candidate == name_bytes
        };
        self.params
            .values()
            .find(|binding| same_name(&binding.name))
            .and_then(|binding| opaque_size(&binding.ty))
            .or_else(|| {
                self.locals
                    .values()
                    .find(|slot| same_name(&slot.name))
                    .and_then(|slot| opaque_size(&slot.ty))
            })
            .or_else(|| {
                self.temps
                    .values()
                    .find(|binding| same_name(&binding.name))
                    .and_then(|binding| opaque_size(&binding.ty))
            })
    }

    /// Where the opaque aggregate emitted as `name` starts, for an `input`
    /// that reads part of it.
    fn opaque_aggregate_binding_base(&self, name: &str, input: &Varnode) -> Option<u64> {
        if input.size == OPAQUE_AGGREGATE_BYTES {
            return Some(input.offset);
        }
        let input_end = input.offset.checked_add(u64::from(input.size))?;
        // The nearest enclosing materialized value is the narrowest known
        // storage owner for this alias.
        self.materialized_vns
            .nearest_wide_cover(name, input.space_id, input.offset, input_end)
    }

    fn opaque_integer_scalar_view(
        base: PreHirExpr,
        byte_offset: u64,
        aggregate_size: u32,
        lane_size: u32,
        meta: InputMetatype,
        is_big_endian: bool,
    ) -> Option<PreHirExpr> {
        let bits = lane_size.checked_mul(8)?;
        if aggregate_size != 16
            || !matches!(lane_size, 1 | 2 | 4 | 8 | 16)
            || byte_offset % u64::from(lane_size) != 0
            || byte_offset.checked_add(u64::from(lane_size))? > u64::from(aggregate_size)
        {
            return None;
        }
        let bit_offset = if is_big_endian {
            u64::from(aggregate_size).checked_sub(byte_offset.checked_add(u64::from(lane_size))?)?
        } else {
            byte_offset
        };
        if lane_size == aggregate_size && bit_offset == 0 {
            return Some(base);
        }
        let scalar = if bit_offset == 0 {
            base
        } else {
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(base),
                rhs: Box::new(PreHirExpr::Const(
                    i64::try_from(bit_offset.checked_mul(8)?).ok()?,
                    type_from_size(4, false),
                )),
                ty: NirType::Int {
                    bits: 128,
                    signed: false,
                },
            }
        };
        let signed = matches!(meta, InputMetatype::Signed);
        Some(PreHirExpr::Cast {
            ty: NirType::Int { bits, signed },
            expr: Box::new(scalar),
        })
    }

    pub(in crate::midend) fn lower_binary_op(
        &mut self,
        op: &PcodeOp,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if op.inputs.len() < 2 {
            return Err(MlilPreviewError::UnsupportedExprVarnodeLowering);
        }
        // Frame arithmetic that lands on a known local is that local's
        // address, not a number computed from a register the output never
        // declares.
        if let Some(address) = self.stack_local_address_expr(op) {
            return Ok(address);
        }
        if binary_op_folds_to_constant_zero(op) {
            let output = op
                .output
                .as_ref()
                .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
            return Ok(PreHirExpr::Const(
                0,
                pcode_output_type_from_size(op.opcode, output.size),
            ));
        }
        // x86 CDQ + IDIV: dividend is Piece(sign_fill(L), L). Use signed L alone.
        if matches!(op.opcode, PcodeOpcode::IntSRem | PcodeOpcode::IntSDiv)
            && let Some((low, read_at)) = self.try_cdq_signed_dividend_low(&op.inputs[0])
        {
            // Read the low half where the dividend read it, not where the
            // quotient or remainder is consumed: `idiv` writes the quotient
            // over it before it takes the remainder.
            let lhs =
                self.with_lowering_site(read_at, |this| this.lower_varnode(&low, visiting))?;
            let rhs = self.lower_varnode(&op.inputs[1], visiting)?;
            let output = op
                .output
                .as_ref()
                .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
            // Remainder/quotient lane is the machine width of the low half (EAX),
            // not the 64-bit piece — match signed C `%` / `/` on that width.
            let bits = low
                .size
                .saturating_mul(8)
                .max(output.size.saturating_mul(8));
            let ty = NirType::Int { bits, signed: true };
            let lhs = PreHirExpr::Cast {
                ty: ty.clone(),
                expr: Box::new(lhs),
            };
            let rhs = PreHirExpr::Cast {
                ty: ty.clone(),
                expr: Box::new(rhs),
            };
            return Ok(PreHirExpr::Binary {
                op: map_binary_op(op.opcode)?,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                ty,
            });
        }
        let mut lhs = self.lower_varnode(&op.inputs[0], visiting)?;
        let mut rhs = self.lower_varnode(&op.inputs[1], visiting)?;
        if let Some(InputMetatype::Float) = pcode_input_metatype(op.opcode) {
            lhs = self.float_operand(lhs, &op.inputs[0]);
            rhs = self.float_operand(rhs, &op.inputs[1]);
        }
        let lhs = self.opaque_integer_operand_view(lhs, &op.inputs[0], op.opcode);
        let rhs = self.opaque_integer_operand_view(rhs, &op.inputs[1], op.opcode);
        self.note_operand_metatypes(op.opcode, &[&lhs, &rhs]);
        let (lhs, rhs) = if matches!(op.opcode, PcodeOpcode::IntLess | PcodeOpcode::IntLessEqual) {
            let bits = op.inputs[0].size.saturating_mul(8);
            (
                self.coerce_unsigned_compare_operand(
                    self.coerce_varnode_storage_view(lhs, &op.inputs[0], false),
                    bits,
                ),
                self.coerce_unsigned_compare_operand(
                    self.coerce_varnode_storage_view(rhs, &op.inputs[1], false),
                    bits,
                ),
            )
        } else if op.opcode == PcodeOpcode::IntSub
            && op
                .output
                .as_ref()
                .is_some_and(|output| output.size < self.options.pointer_size)
        {
            // Narrow word subtraction consumes storage views, even if a
            // shared full-width carrier later acquires a pointer type.
            (
                self.coerce_integer_storage_view(lhs, op.inputs[0].size * 8, false),
                self.coerce_integer_storage_view(rhs, op.inputs[1].size * 8, false),
            )
        } else if matches!(op.opcode, PcodeOpcode::IntRight) {
            (
                self.coerce_signedness_sensitive_operand(lhs, &op.inputs[0], false),
                self.coerce_varnode_storage_view(rhs, &op.inputs[1], false),
            )
        } else if matches!(op.opcode, PcodeOpcode::IntSRight) {
            (
                self.coerce_signedness_sensitive_operand(lhs, &op.inputs[0], true),
                self.coerce_varnode_storage_view(rhs, &op.inputs[1], false),
            )
        } else if matches!(op.opcode, PcodeOpcode::IntDiv | PcodeOpcode::IntRem) {
            (
                self.coerce_signedness_sensitive_operand(lhs, &op.inputs[0], false),
                self.coerce_signedness_sensitive_operand(rhs, &op.inputs[1], false),
            )
        } else if matches!(op.opcode, PcodeOpcode::IntSDiv | PcodeOpcode::IntSRem) {
            (
                self.coerce_signedness_sensitive_operand(lhs, &op.inputs[0], true),
                self.coerce_signedness_sensitive_operand(rhs, &op.inputs[1], true),
            )
        } else if is_comparison(op.opcode)
            && !matches!(
                op.opcode,
                PcodeOpcode::FloatEqual
                    | PcodeOpcode::FloatNotEqual
                    | PcodeOpcode::FloatLess
                    | PcodeOpcode::FloatLessEqual
            )
        {
            let signed = matches!(
                op.opcode,
                PcodeOpcode::IntSLess | PcodeOpcode::IntSLessEqual
            );
            (
                self.coerce_varnode_storage_view(lhs, &op.inputs[0], signed),
                self.coerce_varnode_storage_view(rhs, &op.inputs[1], signed),
            )
        } else {
            (lhs, rhs)
        };
        // A value equals itself unless it is a NaN. Written as `x == x`, the
        // test looks like an integer one, which is constant.
        if let PcodeOpcode::FloatEqual | PcodeOpcode::FloatNotEqual = op.opcode
            && lhs == rhs
            && !expr_has_side_effecting_call(&lhs)
        {
            let is_nan = PreHirExpr::Call {
                origin: None,
                target: "__isnan".to_string(),
                args: vec![lhs],
                ty: NirType::Bool,
            };
            return Ok(if op.opcode == PcodeOpcode::FloatNotEqual {
                is_nan
            } else {
                PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: Box::new(is_nan),
                    ty: NirType::Bool,
                }
            });
        }
        let output = op
            .output
            .as_ref()
            .ok_or(MlilPreviewError::UnsupportedExprVarnodeLowering)?;
        let ty = if is_comparison(op.opcode) {
            NirType::Bool
        } else if matches!(
            op.opcode,
            PcodeOpcode::FloatAdd
                | PcodeOpcode::FloatDiv
                | PcodeOpcode::FloatMult
                | PcodeOpcode::FloatSub
        ) {
            float_type_from_size(output.size)
        } else {
            pcode_output_type_from_size(op.opcode, output.size)
        };
        Ok(PreHirExpr::Binary {
            op: map_binary_op(op.opcode)?,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty,
        })
    }

    /// Hardware carrier names can be widened by later definitions during
    /// building. Preserve a low storage read even when its current binding
    /// type still happens to match the low lane. Register identity comes from
    /// the shared register model, not an ISA-specific name table.
    pub(in crate::midend) fn coerce_varnode_storage_view(
        &self,
        expr: PreHirExpr,
        vn: &Varnode,
        signed: bool,
    ) -> PreHirExpr {
        let expr = self.coerce_integer_storage_view(expr, vn.size * 8, signed);
        if self.reads_low_lane_of_carrier(&expr, vn) {
            return PreHirExpr::Cast {
                ty: type_from_size(vn.size, signed),
                expr: Box::new(expr),
            };
        }
        expr
    }

    /// Whether `expr` is the variable of the pointer-size register whose low
    /// part `vn` reads.
    fn reads_low_lane_of_carrier(&self, expr: &PreHirExpr, vn: &Varnode) -> bool {
        let mut storage = vn.clone();
        // Flag producers often stage the register through a same-width COPY
        // temporary. Peel only those identity views; extending/truncating
        // operations have a different bit-vector domain.
        for _ in 0..6 {
            if is_register_varnode(&storage) {
                break;
            }
            let Some((_, def)) = self.lookup_def_site(&storage) else {
                break;
            };
            if def.opcode != PcodeOpcode::Copy
                || def.inputs.len() != 1
                || def.inputs[0].size != vn.size
            {
                break;
            }
            storage = def.inputs[0].clone();
        }
        vn.size < self.options.pointer_size
            && is_register_varnode(&storage)
            && matches!(expr, PreHirExpr::Var(name)
                if self
                    .sla_hw_name(storage.offset, self.options.pointer_size)
                    .as_ref()
                    == Some(name))
    }

    /// `expr` as the operand `vn` of a floating-point operation, which reads a
    /// number.
    ///
    /// A copy out of the low part of a register takes an integer view of its
    /// variable ([`Self::coerce_varnode_storage_view`]). In p-code that only
    /// says which bytes are read, but in C the variable of a floating-point
    /// register is a `float`, and the view converts the number:
    /// `(uint)fa1 < fa0`. Such an operand is the variable itself.
    pub(super) fn float_operand(&self, expr: PreHirExpr, vn: &Varnode) -> PreHirExpr {
        let bits = vn.size * 8;
        let expr = match expr {
            PreHirExpr::Cast {
                ty:
                    NirType::Int {
                        bits: viewed,
                        signed: false,
                    },
                expr: read,
            } if viewed == bits
                && self.is_float_register_of_width(&read, bits)
                && self.reads_low_lane_of_carrier(&read, vn) =>
            {
                *read
            }
            expr => expr,
        };
        coerce_float_const_operand(expr, vn)
    }

    /// Whether `expr` is the variable of a floating-point register, known to
    /// hold `bits` bits.
    fn is_float_register_of_width(&self, expr: &PreHirExpr, bits: u32) -> bool {
        matches!(
            self.lookup_expr_source_type(expr),
            NirType::Int { bits: known, .. } | NirType::Float { bits: known } if known == bits
        ) && matches!(expr, PreHirExpr::Var(name)
            if self.float_bank_abi().is_float_register(name))
    }

    pub(in crate::midend::builder) fn lookup_expr_source_type(&self, expr: &PreHirExpr) -> NirType {
        if let PreHirExpr::Var(name) = expr {
            self.temps
                .get(name)
                .or_else(|| self.params.values().find(|binding| binding.name == *name))
                .map(|binding| binding.ty.clone())
                .or_else(|| {
                    self.locals
                        .values()
                        .find(|binding| binding.name == *name)
                        .map(|binding| binding.ty.clone())
                })
                .unwrap_or(NirType::Unknown)
        } else {
            expr_type(expr)
        }
    }

    /// Preserve exact operand width and signedness for P-code operations whose
    /// semantics depend on the sign or lane width (`INT_RIGHT`, `INT_SRIGHT`,
    /// `INT_DIV`, `INT_SDIV`, `INT_REM`, `INT_SREM`).
    pub(in crate::midend) fn coerce_signedness_sensitive_operand(
        &self,
        expr: PreHirExpr,
        vn: &Varnode,
        signed: bool,
    ) -> PreHirExpr {
        let expr = self.coerce_varnode_storage_view(expr, vn, signed);
        if signed {
            return expr;
        }
        let bits = vn.size.saturating_mul(8);
        // Constants carry their own type; both bare bindings and signed
        // computed operands of unsigned shift/div/rem ops need an unsigned view
        // so C shifts and divisions preserve their unsigned semantics.
        if bits == 0 || matches!(expr, PreHirExpr::Const(_, _)) {
            return expr;
        }
        let source_type = self.lookup_expr_source_type(&expr);
        if matches!(
            source_type,
            NirType::Int {
                bits: source_bits,
                signed: true,
            } if source_bits == bits
        ) {
            return PreHirExpr::Cast {
                ty: NirType::Int {
                    bits,
                    signed: false,
                },
                expr: Box::new(expr),
            };
        }
        expr
    }

    /// A comparison reads a storage view, not the whole carrier binding.
    /// Keep the declaration wide for other uses and encode truncation/sign
    /// interpretation on this read only. Unknown types provide no evidence.
    pub(in crate::midend) fn coerce_integer_storage_view(
        &self,
        expr: PreHirExpr,
        bits: u32,
        signed: bool,
    ) -> PreHirExpr {
        let source_type = self.lookup_expr_source_type(&expr);
        let needs_view = match source_type {
            NirType::Int {
                bits: source_bits,
                signed: source_signed,
            } => source_bits > bits || (signed && source_bits == bits && !source_signed),
            NirType::Ptr(_) => {
                bits < self.options.pointer_size.saturating_mul(8)
                    || (signed && bits == self.options.pointer_size.saturating_mul(8))
            }
            _ => false,
        };
        if bits == 0 || !needs_view {
            return expr;
        }
        PreHirExpr::Cast {
            ty: NirType::Int { bits, signed },
            expr: Box::new(expr),
        }
    }

    /// Preserve the bit-vector interpretation of a compound signed value when
    /// an x86 flag recovery path reconstructs an unsigned comparison.  Leave
    /// unknown/atomic operands untouched; their eventual ABI/type recovery is
    /// the source of truth and blindly adding `(uint)` to every register pair
    /// changes the established output shape.
    pub(in crate::midend) fn coerce_unsigned_compare_operand(
        &self,
        expr: PreHirExpr,
        bits: u32,
    ) -> PreHirExpr {
        let expr = self.coerce_integer_storage_view(expr, bits, false);
        if matches!(expr, PreHirExpr::Var(_)) {
            return expr;
        }
        let NirType::Int {
            bits: source_bits,
            signed: true,
        } = expr_type(&expr)
        else {
            return expr;
        };
        if source_bits != bits {
            return expr;
        }
        PreHirExpr::Cast {
            ty: NirType::Int {
                bits: bits.max(1),
                signed: false,
            },
            expr: Box::new(expr),
        }
    }

    /// CDQ-class dividend low half for signed rem/div.
    ///
    /// Recognized forms (x86 `cdq; idiv` / SLEIGH):
    /// - `Piece(H, L)` with `H` arithmetic sign-fill of `L`
    /// - direct `IntSExt(L)` as the wide dividend
    /// - `IntOr(IntLeft(H, k), L')` with `k == 8*sizeof(L)`, `L'` zero/copy of `L`,
    ///   and `H` the high half of `IntSExt(L)` (SubPiece) or other CDQ sign-fill
    ///
    /// Returns `L`, so SRem/SDiv lower as C signed `%`/`/` on that half-width,
    /// with the site of the operation that read it.
    fn try_cdq_signed_dividend_low(&self, dividend: &Varnode) -> Option<(Varnode, LoweringSite)> {
        // Peel Copy/Cast wrappers on the dividend itself (some templates stage
        // the wide Or into a unique via Copy before SRem).
        let mut current = dividend.clone();
        for _ in 0..6 {
            let (site, def) = self.lookup_def_site(&current)?;
            match def.opcode {
                PcodeOpcode::Copy | PcodeOpcode::Cast => {
                    current = def.inputs.first()?.clone();
                    continue;
                }
                PcodeOpcode::IntSExt => return Some((def.inputs.first()?.clone(), site)),
                PcodeOpcode::Piece if def.inputs.len() >= 2 => {
                    let high = &def.inputs[0];
                    let low = &def.inputs[1];
                    return if self.varnode_is_sign_fill_of(high, low) {
                        Some((low.clone(), site))
                    } else {
                        None
                    };
                }
                // SLEIGH idiv form: (ZExt(hi) << 32) | ZExt(lo) via IntOr/IntLeft.
                PcodeOpcode::IntOr if def.inputs.len() >= 2 => {
                    return self
                        .try_cdq_low_from_or_shl_dividend(&def.inputs[0], &def.inputs[1], site)
                        .or_else(|| {
                            self.try_cdq_low_from_or_shl_dividend(
                                &def.inputs[1],
                                &def.inputs[0],
                                site,
                            )
                        });
                }
                _ => return None,
            }
        }
        None
    }

    /// Match `shifted_high | low_ext` where `shifted_high` is `IntLeft(H, k)`
    /// (after peeling ZExt/Copy on the left arm) with `k` equal to the low half
    /// width in bits, and `H` is CDQ sign-fill of the core of `low_ext`.
    fn try_cdq_low_from_or_shl_dividend(
        &self,
        shifted_high: &Varnode,
        low_ext: &Varnode,
        combine_site: LoweringSite,
    ) -> Option<(Varnode, LoweringSite)> {
        // High arm may be ZExt/Copy of the IntLeft result in some SLEIGH paths.
        let (left_vn, _) = self.peel_cdq_width_ext(shifted_high, combine_site)?;
        let (_, left_def) = self.lookup_def_site(&left_vn)?;
        if left_def.opcode != PcodeOpcode::IntLeft || left_def.inputs.len() < 2 {
            return None;
        }
        let high = &left_def.inputs[0];
        let shift = &left_def.inputs[1];
        if !shift.is_constant {
            return None;
        }
        let shift_amt = shift.constant_val as u32;
        // Peel ZExt/Copy/Cast on the low side to the machine-width half.
        let (low, read_at) = self.peel_cdq_width_ext(low_ext, combine_site)?;
        let low_bits = u32::from(low.size.saturating_mul(8));
        if shift_amt != low_bits && shift_amt != 32 && shift_amt != 64 {
            return None;
        }
        if !self.varnode_is_sign_fill_of(high, &low) {
            return None;
        }
        Some((low, read_at))
    }

    /// Peel ZExt / Copy / Cast wrappers (width promotion of the low/high half),
    /// returning the peeled value and the site of the operation that reads it.
    ///
    /// Only a temporary is followed to what wrote it. A register is the value
    /// the machine read: what an earlier instruction copied into it from may
    /// have been written again since, a temporary's offset in particular, which
    /// the next instruction's operand load reuses.
    fn peel_cdq_width_ext(
        &self,
        vn: &Varnode,
        reader: LoweringSite,
    ) -> Option<(Varnode, LoweringSite)> {
        let mut current = vn.clone();
        let mut read_at = reader;
        for _ in 0..6 {
            if !is_unique_space_id(current.space_id) {
                break;
            }
            let Some((site, op)) = self.lookup_def_site_at(&current, Some(read_at)) else {
                break;
            };
            match op.opcode {
                PcodeOpcode::IntZExt | PcodeOpcode::Copy | PcodeOpcode::Cast => {
                    current = op.inputs.first()?.clone();
                    read_at = site;
                }
                _ => break,
            }
        }
        Some((current, read_at))
    }

    /// True when `high` is CDQ-class **arithmetic** sign-fill of `low`.
    ///
    /// Accept:
    /// - `IntSRight` of `low` (or short ZExt/SExt/Copy/Cast chain to `low`)
    /// - `IntSExt` of `low` (after peeling Copy/Cast wrappers)
    /// - `SubPiece(IntSExt(low), offset == low.size)` — SLEIGH CDQ high half
    /// - `IntZExt` / `Copy` / `Cast` wrappers **around the above only**
    ///
    /// Reject bare `Copy(low)`, bare `IntZExt(low)`, or logical `IntRight` alone —
    /// peeling wrappers must land on SAR/SExt/SubPiece(SExt), never on `low` itself.
    fn varnode_is_sign_fill_of(&self, high: &Varnode, low: &Varnode) -> bool {
        let low_key = VarnodeKey::from(low);
        let mut current = high.clone();
        for _ in 0..8 {
            // High reduced to exact `low` without an intervening SAR/SExt/
            // SubPiece(SExt) is not sign-fill (e.g. Piece(Copy(L), L)).
            // Use exact key match only — register alias helpers can be broader
            // than "same value" and must not reject SubPiece high halves.
            if VarnodeKey::from(&current) == low_key {
                return false;
            }
            let Some((_, hop)) = self.lookup_def_site(&current) else {
                return false;
            };
            match hop.opcode {
                // Only arithmetic right-shift is CDQ-class sign fill via shift.
                PcodeOpcode::IntSRight => {
                    let Some(base) = hop.inputs.first() else {
                        return false;
                    };
                    if !self.varnode_related_to_cdq_low(base, low) {
                        return false;
                    }
                    let Some(shift) = hop.inputs.get(1) else {
                        return false;
                    };
                    if !shift.is_constant {
                        return false;
                    }
                    let shift_amt = shift.constant_val as i64;
                    // CDQ: SAR L, 31  or SAR (sext L), 32  (word-width shift).
                    let bits = i64::from(low.size.saturating_mul(8));
                    return shift_amt == bits - 1
                        || shift_amt == bits
                        || shift_amt == 31
                        || shift_amt == 63;
                }
                // Full signed widen of low is a valid wide-dividend form.
                PcodeOpcode::IntSExt => {
                    return hop
                        .inputs
                        .first()
                        .is_some_and(|base| self.varnode_related_to_cdq_low(base, low));
                }
                // High half of sign-extend: SubPiece(SExt(L), offset == |L|).
                PcodeOpcode::SubPiece if hop.inputs.len() >= 2 => {
                    let base = &hop.inputs[0];
                    let offset = &hop.inputs[1];
                    if !offset.is_constant {
                        return false;
                    }
                    let off = offset.constant_val as u64;
                    if off != u64::from(low.size) {
                        return false;
                    }
                    // base must be IntSExt(low) (possibly through Copy/Cast).
                    let mut sext_vn = base.clone();
                    for _ in 0..4 {
                        let Some((_, sop)) = self.lookup_def_site(&sext_vn) else {
                            return false;
                        };
                        match sop.opcode {
                            PcodeOpcode::IntSExt => {
                                return sop
                                    .inputs
                                    .first()
                                    .is_some_and(|b| self.varnode_related_to_cdq_low(b, low));
                            }
                            PcodeOpcode::Copy | PcodeOpcode::Cast => {
                                let Some(input) = sop.inputs.first() else {
                                    return false;
                                };
                                sext_vn = input.clone();
                            }
                            _ => return false,
                        }
                    }
                    return false;
                }
                // Peel width/copy wrappers on the high side only — never treat
                // the peeled-to `low` as fill (checked at loop head).
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt => {
                    let Some(input) = hop.inputs.first() else {
                        return false;
                    };
                    current = input.clone();
                }
                // Logical right-shift alone is not sign-fill.
                PcodeOpcode::IntRight => return false,
                _ => return false,
            }
        }
        false
    }

    /// `base` is `low`, an alias, or a short ZExt/SExt/Copy/Cast chain from `low`.
    /// Used only as the *input* of IntSRight / IntSExt / SubPiece(SExt), not as high itself.
    fn varnode_related_to_cdq_low(&self, base: &Varnode, low: &Varnode) -> bool {
        if self.varnode_aliases_value(base, low) || VarnodeKey::from(base) == VarnodeKey::from(low)
        {
            return true;
        }
        let mut current = base.clone();
        for _ in 0..4 {
            let Some((_, op)) = self.lookup_def_site(&current) else {
                return false;
            };
            match op.opcode {
                PcodeOpcode::IntSExt
                | PcodeOpcode::IntZExt
                | PcodeOpcode::Copy
                | PcodeOpcode::Cast => {
                    let Some(input) = op.inputs.first() else {
                        return false;
                    };
                    if self.varnode_aliases_value(input, low)
                        || VarnodeKey::from(input) == VarnodeKey::from(low)
                    {
                        return true;
                    }
                    current = input.clone();
                }
                _ => return false,
            }
        }
        false
    }
}

/// Retype an integer/untyped constant varnode to IEEE float when consumed by a
/// floating-point p-code operation whose operand width is 32 or 64 bits.
fn coerce_float_const_operand(expr: PreHirExpr, vn: &Varnode) -> PreHirExpr {
    if matches!(vn.size, 4 | 8)
        && let PreHirExpr::Const(bits, NirType::Int { .. } | NirType::Unknown) = expr
    {
        return PreHirExpr::Const(bits, float_type_from_size(vn.size));
    }
    expr
}

/// Binary operations whose result is the constant 0 whatever the operand
/// values are: `x ^ x`, `x - x`, `x & 0`, `x * 0`. `lower_binary_op` folds
/// them, and the scalar-SSA plan asks the same predicate so that it never
/// counts an operand of such an operation as read (#1986).
pub(in crate::midend) fn binary_op_folds_to_constant_zero(op: &PcodeOp) -> bool {
    let [lhs, rhs] = match op.inputs.as_slice() {
        [lhs, rhs] => [lhs, rhs],
        _ => return false,
    };
    match op.opcode {
        PcodeOpcode::IntXor | PcodeOpcode::IntSub => VarnodeKey::from(lhs) == VarnodeKey::from(rhs),
        PcodeOpcode::IntAnd | PcodeOpcode::IntMult => lhs.is_zero() || rhs.is_zero(),
        _ => false,
    }
}

#[cfg(test)]
mod opaque_operand_view_tests {
    use super::*;
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode};

    fn opaque_binding(name: &str) -> PreHirBinding {
        PreHirBinding {
            name: name.to_string(),
            ty: NirType::Aggregate {
                size: 16,
                fields: Vec::new(),
            },
            surface_type_name: None,
            origin: None,
            initializer: None,
        }
    }

    fn plain_binding(name: &str) -> PreHirBinding {
        PreHirBinding {
            ty: NirType::Int {
                bits: 32,
                signed: true,
            },
            ..opaque_binding(name)
        }
    }

    /// The name scan skips a candidate on its length and last byte before it
    /// compares bytes. Names that agree on both but differ elsewhere must
    /// still not match, and the first binding with the name decides, as it
    /// did when the scan compared whole strings.
    #[test]
    fn opaque_aggregate_binding_size_matches_exact_names_only() {
        let pcode = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                ops: Vec::new(),
                successors: Vec::new(),
            }],
        };
        let options = MlilPreviewOptions::default();
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.temps.insert("a".into(), opaque_binding("tmp_0a1"));
        // Same length and last byte as the one above, different middle.
        builder.temps.insert("b".into(), opaque_binding("tmp_1a1"));
        // Same length, different last byte.
        builder.temps.insert("c".into(), opaque_binding("tmp_0a2"));
        // Not an opaque aggregate.
        builder.temps.insert("d".into(), plain_binding("tmp_plain"));
        // Two bindings of one name: the first one found decides, so the
        // plain one hides the opaque one behind it.
        builder.temps.insert("e".into(), plain_binding("tmp_dup"));
        builder.temps.insert("f".into(), opaque_binding("tmp_dup"));

        assert_eq!(builder.opaque_aggregate_binding_size("tmp_0a1"), Some(16));
        assert_eq!(builder.opaque_aggregate_binding_size("tmp_1a1"), Some(16));
        assert_eq!(builder.opaque_aggregate_binding_size("tmp_0a2"), Some(16));
        assert_eq!(builder.opaque_aggregate_binding_size("tmp_2a1"), None);
        assert_eq!(builder.opaque_aggregate_binding_size("tmp_0a"), None);
        assert_eq!(builder.opaque_aggregate_binding_size("tmp_0a11"), None);
        assert_eq!(builder.opaque_aggregate_binding_size("tmp_plain"), None);
        assert_eq!(builder.opaque_aggregate_binding_size("tmp_dup"), None);
        assert_eq!(builder.opaque_aggregate_binding_size(""), None);
    }

    fn storage(space_id: u64, offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn empty_function() -> PcodeFunction {
        PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                ops: Vec::new(),
                successors: Vec::new(),
            }],
        }
    }

    /// An operand that reads part of an opaque 16-byte binding is given the
    /// bits it reads. The definition as wide as the aggregate, emitted under
    /// the binding's name, places the read in it. A read of all sixteen
    /// bytes, a read no such definition lies around, and a binding that is
    /// not an opaque aggregate stay as they are.
    #[test]
    fn a_partial_read_of_an_opaque_binding_is_viewed_through_its_wide_definition() {
        const SPACE: u64 = 7;
        let pcode = empty_function();
        let options = MlilPreviewOptions::default();
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.temps.insert("a".into(), opaque_binding("wide"));
        builder.temps.insert("b".into(), plain_binding("narrow"));
        let emitted_as = |builder: &mut PreviewBuilder<'_>, offset: u64, name: &str| {
            builder.materialized_vns.insert(
                MaterializedVarnodeKey {
                    varnode: VarnodeKey::from(&storage(SPACE, offset, 16)),
                    def_addr: 0x1000,
                    def_seq: 0,
                },
                name.to_string(),
            );
        };
        emitted_as(&mut builder, 0x1200, "wide");
        emitted_as(&mut builder, 0x1300, "narrow");

        let var = |name: &str| PreHirExpr::Var(name.to_string());
        let view = |name: &str, offset: u64, size: u32| {
            builder.opaque_integer_operand_view(
                var(name),
                &storage(SPACE, offset, size),
                PcodeOpcode::IntAdd,
            )
        };
        // The bits a view takes: `(shift, width)` of `(uintN)(wide >> shift)`.
        let lane = |view: PreHirExpr| -> (i64, u32) {
            let PreHirExpr::Cast {
                ty: NirType::Int { bits, .. },
                expr,
            } = view
            else {
                panic!("not a scalar view: {view:?}");
            };
            match *expr {
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shr,
                    lhs,
                    rhs,
                    ..
                } => {
                    assert_eq!(*lhs, var("wide"));
                    let PreHirExpr::Const(shift, _) = *rhs else {
                        panic!("the shift is a constant");
                    };
                    (shift, bits)
                }
                base => {
                    assert_eq!(base, var("wide"));
                    (0, bits)
                }
            }
        };
        assert_eq!(lane(view("wide", 0x1200, 4)), (0, 32));
        assert_eq!(lane(view("wide", 0x1204, 4)), (32, 32));
        assert_eq!(lane(view("wide", 0x1208, 8)), (64, 64));
        assert_eq!(lane(view("wide", 0x120f, 1)), (120, 8));

        // All sixteen bytes are the value itself.
        assert_eq!(view("wide", 0x1200, 16), var("wide"));
        // No definition of `wide` lies around these reads.
        assert_eq!(view("wide", 0x1304, 4), var("wide"));
        assert_eq!(view("wide", 0x1210, 4), var("wide"));
        assert_eq!(view("wide", 0x11fc, 8), var("wide"));
        // A definition does, but the binding is no opaque aggregate.
        assert_eq!(view("narrow", 0x1304, 4), var("narrow"));
        // And a name nothing was emitted under.
        assert_eq!(view("other", 0x1204, 4), var("other"));
    }

    /// The opaque-object index is kept per pair of symbol tables. Option
    /// sets that share one table and differ in the other describe different
    /// objects, and each builder has to find its own.
    #[test]
    fn the_opaque_global_index_follows_both_symbol_tables() {
        let pcode = empty_function();
        let mut wide = MlilPreviewOptions::default();
        wide.global_names.insert(0x2000, "first".to_string());
        wide.global_sizes.insert(0x2000, 16);
        let mut narrow = wide.clone();
        narrow.global_sizes = [(0x2000, 8)].into();
        let mut renamed = wide.clone();
        renamed.global_names = [(0x2000, "second".to_string())].into();
        assert!(narrow.global_names.shares_storage_with(&wide.global_names));
        assert!(renamed.global_sizes.shares_storage_with(&wide.global_sizes));

        let lane = storage(3, 0x2004, 4);
        let containing = |options: &MlilPreviewOptions| {
            let builder = PreviewBuilder::new(&pcode, options, None);
            builder
                .opaque_global_containing(&lane)
                .map(|(name, base, size)| (name.to_string(), base, size))
        };
        for round in 0..2 {
            assert_eq!(
                containing(&wide),
                Some(("first".to_string(), 0x2000, 16)),
                "round {round}"
            );
            assert_eq!(containing(&narrow), None, "round {round}");
            assert_eq!(
                containing(&renamed),
                Some(("second".to_string(), 0x2000, 16)),
                "round {round}"
            );
        }
    }

    #[test]
    fn opaque_integer_operand_view_handles_empty_globals_and_prefixed_names() {
        let pcode = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: None,
                    inputs: vec![Varnode::constant(0, 8)],
                    asm_mnemonic: None,
                }],
                successors: Vec::new(),
            }],
        };
        let opts_empty = MlilPreviewOptions::default();
        let builder_empty = PreviewBuilder::new(&pcode, &opts_empty, None);
        let input = Varnode {
            space_id: 3,
            offset: 0x2000,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        assert_eq!(
            builder_empty.opaque_integer_operand_view(
                PreHirExpr::Var("x".to_string()),
                &input,
                PcodeOpcode::IntAdd,
            ),
            PreHirExpr::Var("x".to_string())
        );

        let mut opts_global = MlilPreviewOptions::default();
        opts_global
            .global_names
            .insert(0x2000, "DAT_2000".to_string());
        opts_global.global_sizes.insert(0x2000, 16);
        let builder_global = PreviewBuilder::new(&pcode, &opts_global, None);
        assert!(!PreviewBuilder::matches_prefixed_lower_hex(
            "DAT_02000",
            "DAT_",
            0x2000
        ));
        assert!(PreviewBuilder::matches_prefixed_lower_hex(
            "DAT_2000", "DAT_", 0x2000
        ));
        let view = builder_global.opaque_integer_operand_view(
            PreHirExpr::Var("tmp_2004".to_string()),
            &Varnode {
                space_id: 3,
                offset: 0x2004,
                size: 4,
                is_constant: false,
                constant_val: 0,
            },
            PcodeOpcode::IntAdd,
        );
        assert_ne!(view, PreHirExpr::Var("tmp_2004".to_string()));
    }

    #[test]
    fn float_int2float_preserves_signed_integer_semantics() {
        let pcode = crate::pcode::PcodeFunction { blocks: Vec::new() };
        let opts = MlilPreviewOptions::default();
        let mut builder = PreviewBuilder::new(&pcode, &opts, None);
        let op = crate::pcode::PcodeOp {
            address: 0x1000,
            seq_num: 0,
            opcode: PcodeOpcode::FloatInt2Float,
            output: Some(Varnode {
                space_id: 2,
                offset: 0,
                size: 10,
                is_constant: false,
                constant_val: 0,
            }),
            inputs: vec![Varnode::constant(u32::MAX as i64, 4)],
            asm_mnemonic: None,
        };
        let lowered = builder
            .lower_def_op_inner(&op, &mut HashSet::default())
            .expect("lower FloatInt2Float");
        assert_eq!(
            lowered,
            PreHirExpr::Cast {
                ty: float_type_from_size(10),
                expr: Box::new(PreHirExpr::Cast {
                    ty: type_from_size(4, true),
                    expr: Box::new(PreHirExpr::Const(u32::MAX as i64, type_from_size(4, false))),
                }),
            }
        );

        let pos_op = crate::pcode::PcodeOp {
            inputs: vec![Varnode::constant(42, 4)],
            ..op
        };
        let pos_lowered = builder
            .lower_def_op_inner(&pos_op, &mut HashSet::default())
            .expect("lower positive FloatInt2Float");
        assert_eq!(
            pos_lowered,
            PreHirExpr::Cast {
                ty: float_type_from_size(10),
                expr: Box::new(PreHirExpr::Const(42, type_from_size(4, false))),
            }
        );

        let round_op = crate::pcode::PcodeOp {
            opcode: PcodeOpcode::FloatRound,
            inputs: vec![Varnode::constant(0, 10)],
            ..pos_op
        };
        let round_lowered = builder
            .lower_def_op_inner(&round_op, &mut HashSet::default())
            .expect("lower 80-bit FloatRound");
        assert!(
            matches!(round_lowered, PreHirExpr::Call { ref target, .. } if target == "roundl"),
            "{round_lowered:?}"
        );
    }
}
