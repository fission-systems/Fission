use super::*;

pub(in crate::midend::builder) fn callother_index(input: &Varnode) -> Option<u64> {
    if !input.is_constant {
        return None;
    }
    if input.offset != 0 {
        Some(input.offset)
    } else {
        u64::try_from(input.constant_val).ok()
    }
}

/// Exact packed userops declared in x86 avx.sinc / avx512.sinc.
/// The type describes the value returned by CALLOTHER, not the final
/// destination register after SLEIGH's zero-extension or EVEX masking.
fn packed_fp_result_type(language: Option<&str>, name: &str, op: &PcodeOp) -> Option<NirType> {
    use fission_midend_core::vector::{LaneType, VectorType};

    if !language.is_some_and(|id| id.starts_with("x86:LE:")) || op.opcode != PcodeOpcode::CallOther
    {
        return None;
    }
    let [id, a, b] = op.inputs.as_slice() else {
        return None;
    };
    if !id.is_constant {
        return None;
    }
    let out = op.output.as_ref()?;
    if a.size != out.size || b.size != out.size {
        return None;
    }

    let (lane, zmm_only) = match name {
        "vdivps_avx" | "vsubps_avx" => (LaneType::F32, false),
        "vdivpd_avx" | "vsubpd_avx" => (LaneType::F64, false),
        "vaddps_avx512vl" | "vsubps_avx512vl" | "vmulps_avx512vl" | "vdivps_avx512vl" => {
            (LaneType::F32, false)
        }
        "vaddpd_avx512vl" | "vsubpd_avx512vl" | "vmulpd_avx512vl" | "vdivpd_avx512vl" => {
            (LaneType::F64, false)
        }
        "vaddps_avx512f" | "vsubps_avx512f" | "vmulps_avx512f" | "vdivps_avx512f" => {
            (LaneType::F32, true)
        }
        "vaddpd_avx512f" | "vsubpd_avx512f" | "vmulpd_avx512f" | "vdivpd_avx512f" => {
            (LaneType::F64, true)
        }
        _ => return None,
    };
    if !matches!((zmm_only, out.size), (false, 16 | 32) | (true, 64)) {
        return None;
    }
    let lanes = u8::try_from(out.size as usize / lane.bytes()).ok()?;
    Some(NirType::Vector(VectorType::new(lane, lanes)?))
}

/// Return the exact `(format_arg_index, is_scanf)` for standard C printf/scanf
/// family calls so a literal format string can bound variadic argument count.
fn format_call_spec(target: &str) -> Option<(usize, bool)> {
    match target {
        "printf" => Some((0, false)),
        "fprintf" | "sprintf" | "dprintf" => Some((1, false)),
        "snprintf" => Some((2, false)),
        "scanf" | "__isoc99_scanf" | "__isoc23_scanf" => Some((0, true)),
        "fscanf" | "sscanf" | "__isoc99_fscanf" | "__isoc99_sscanf" | "__isoc23_fscanf"
        | "__isoc23_sscanf" => Some((1, true)),
        "__printf_chk" => Some((1, false)),
        "__fprintf_chk" => Some((2, false)),
        "__sprintf_chk" => Some((3, false)),
        "__snprintf_chk" => Some((4, false)),
        _ => None,
    }
}

fn peel_casts_to_literal<'a>(mut expr: &'a PreHirExpr) -> Option<&'a str> {
    while let PreHirExpr::Cast { expr: inner, .. } = expr {
        expr = inner;
    }
    match expr {
        PreHirExpr::AddressOfGlobal(name) => name.strip_prefix('"')?.strip_suffix('"'),
        _ => None,
    }
}

/// Count variadic arguments consumed by a C printf/scanf format string literal.
/// Returns `None` on positional (`$`) specifiers, unknown conversions, or
/// malformed syntax so callers leave argument lists untouched when uncertain.
fn count_format_variadic_args(fmt: &str, is_scanf: bool) -> Option<usize> {
    let bytes = fmt.as_bytes();
    let mut i = 0usize;
    let mut count = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            return None;
        }
        if bytes[i] == b'%' {
            i += 1;
            continue;
        }

        if is_scanf {
            let suppressed = if bytes[i] == b'*' {
                i += 1;
                true
            } else {
                false
            };
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'$' {
                return None;
            }
            i = skip_format_length_modifier(bytes, i);
            let conv = *bytes.get(i)?;
            i += 1;
            if conv == b'[' {
                if bytes.get(i) == Some(&b'^') {
                    i += 1;
                }
                if bytes.get(i) == Some(&b']') {
                    i += 1;
                }
                let close = bytes[i..].iter().position(|&b| b == b']')?;
                i += close + 1;
            } else if !matches!(
                conv,
                b'd' | b'i'
                    | b'o'
                    | b'u'
                    | b'x'
                    | b'X'
                    | b'a'
                    | b'A'
                    | b'e'
                    | b'E'
                    | b'f'
                    | b'F'
                    | b'g'
                    | b'G'
                    | b'c'
                    | b's'
                    | b'p'
                    | b'n'
            ) {
                return None;
            }
            if !suppressed {
                count += 1;
            }
        } else {
            while i < bytes.len() && matches!(bytes[i], b'-' | b'+' | b' ' | b'#' | b'0' | b'\'') {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'*' {
                i += 1;
                if bytes.get(i).is_some_and(u8::is_ascii_digit) {
                    return None;
                }
                count += 1;
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'$' {
                    return None;
                }
            }
            if i < bytes.len() && bytes[i] == b'.' {
                i += 1;
                if i < bytes.len() && bytes[i] == b'*' {
                    i += 1;
                    if bytes.get(i).is_some_and(u8::is_ascii_digit) {
                        return None;
                    }
                    count += 1;
                } else {
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i < bytes.len() && bytes[i] == b'$' {
                        return None;
                    }
                }
            }
            i = skip_format_length_modifier(bytes, i);
            let conv = *bytes.get(i)?;
            i += 1;
            if !matches!(
                conv,
                b'd' | b'i'
                    | b'o'
                    | b'u'
                    | b'x'
                    | b'X'
                    | b'a'
                    | b'A'
                    | b'e'
                    | b'E'
                    | b'f'
                    | b'F'
                    | b'g'
                    | b'G'
                    | b'c'
                    | b's'
                    | b'p'
                    | b'n'
            ) {
                return None;
            }
            count += 1;
        }
    }

    Some(count)
}

fn skip_format_length_modifier(bytes: &[u8], i: usize) -> usize {
    if bytes[i..].starts_with(b"hh") || bytes[i..].starts_with(b"ll") {
        i + 2
    } else if bytes
        .get(i)
        .is_some_and(|b| matches!(*b, b'h' | b'l' | b'j' | b'z' | b't' | b'L'))
    {
        i + 1
    } else {
        i
    }
}

fn format_call_expected_arity(target: &str, args: &[PreHirExpr]) -> Option<usize> {
    let (fmt_index, is_scanf) = format_call_spec(target)?;
    let fmt = peel_casts_to_literal(args.get(fmt_index)?)?;
    let variadic = count_format_variadic_args(fmt, is_scanf)?;
    Some(fmt_index + 1 + variadic)
}

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder) fn packed_callother_result_type(
        &self,
        op: &PcodeOp,
    ) -> Option<NirType> {
        let index = u32::try_from(callother_index(op.inputs.first()?)?).ok()?;
        let name = self.options.userops.get(&index)?;
        packed_fp_result_type(self.options.language_id.as_deref(), name, op)
    }

    pub(in crate::midend) fn lower_call(
        &mut self,
        op: &PcodeOp,
        recovered_args: Option<Vec<PreHirExpr>>,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        let created_trace = if self.active_trace_id.is_none() {
            let trace_id = self.next_trace_id();
            self.active_trace_id = Some(trace_id);
            self.varnode_lowering_work = 0;
            true
        } else {
            false
        };
        let result = self.lower_call_inner(op, recovered_args, visiting);
        if created_trace {
            self.last_trace_id = self.active_trace_id;
            self.active_trace_id = None;
        }
        result
    }

    fn lower_call_inner(
        &mut self,
        op: &PcodeOp,
        recovered_args: Option<Vec<PreHirExpr>>,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        if matches!(op.opcode, PcodeOpcode::CallOther | PcodeOpcode::ValueUserOp) {
            return self.lower_callother(op, recovered_args, visiting);
        }
        let target = if let Some(target) = op.inputs.first() {
            if let Some(name) = self.resolve_relocation_call_target_name(op) {
                name
            } else if let Some(name) = self.resolve_constant_call_target_name(op, target) {
                name
            } else if let Some(name) = self.resolve_direct_call_target_identity(op, target) {
                name
            } else {
                match self.lower_varnode(target, visiting) {
                    Ok(PreHirExpr::Const(val, _)) => {
                        let addr = val as u64;
                        if let Some(name) = self.resolve_call_target_by_address(addr) {
                            if matches!(op.opcode, PcodeOpcode::CallInd) {
                                self.telemetry
                                    .call_targets
                                    .call_target_indirect_const_resolved_count += 1;
                            }
                            name
                        } else {
                            self.telemetry
                                .call_targets
                                .call_target_unresolved_sub_fallback_count += 1;
                            format!("sub_{addr:x}")
                        }
                    }
                    Ok(PreHirExpr::Var(name)) if matches!(op.opcode, PcodeOpcode::CallInd) => {
                        if let Some(addr) = self.resolve_copy_only_constant_chain(target) {
                            if let Some(name) = self.resolve_call_target_by_address(addr) {
                                self.telemetry
                                    .call_targets
                                    .call_target_indirect_const_resolved_count += 1;
                                name
                            } else {
                                self.telemetry
                                    .call_targets
                                    .call_target_unresolved_sub_fallback_count += 1;
                                format!("sub_{addr:x}")
                            }
                        } else if let Some(name) =
                            self.resolve_indirect_scalar_call_target_name(target)
                        {
                            name
                        } else if let Some(name) = self.resolve_iat_load_call_target(target) {
                            name
                        } else if let Some(name) =
                            self.recover_powerpc64_descriptor_call_target(target)
                        {
                            name
                        } else {
                            // Register/stack function pointer (e.g. `call r8`).
                            // Do not treat the temp/reg name as a C function
                            // symbol — printer special-cases the opaque target
                            // as `(*(fp))(args)`.
                            let _ = name;
                            "__fission_callind_opaque".to_string()
                        }
                    }
                    Ok(PreHirExpr::Var(name)) => self
                        .resolve_address_like_call_target_name(&name)
                        .unwrap_or(name),
                    Ok(other) if matches!(op.opcode, PcodeOpcode::CallInd) => {
                        if let Some(addr) = self.resolve_copy_only_constant_chain(target) {
                            if let Some(name) = self.resolve_call_target_by_address(addr) {
                                self.telemetry
                                    .call_targets
                                    .call_target_indirect_const_resolved_count += 1;
                                name
                            } else {
                                self.telemetry
                                    .call_targets
                                    .call_target_unresolved_sub_fallback_count += 1;
                                format!("sub_{addr:x}")
                            }
                        } else if let Some(name) =
                            self.resolve_indirect_scalar_call_target_name(target)
                        {
                            name
                        } else if matches!(other, PreHirExpr::Load { .. }) {
                            if let Some(name) = self.resolve_iat_load_call_target(target) {
                                name
                            } else if let Some(name) =
                                self.recover_powerpc64_descriptor_call_target(target)
                            {
                                name
                            } else {
                                // Memory-indirect function pointer without IAT
                                // resolution: keep opaque so printer uses
                                // `(*(load))(args)`.
                                let _ = other;
                                "__fission_callind_opaque".to_string()
                            }
                        } else {
                            // Non-var expression target (cast/ptr): opaque call.
                            let _ = other;
                            "__fission_callind_opaque".to_string()
                        }
                    }
                    Ok(other) => print_prehir_expr(&other),
                    Err(MlilPreviewError::UnsupportedPattern("opcode"))
                        if matches!(op.opcode, PcodeOpcode::CallInd) =>
                    {
                        if let Some(target) = self.recover_opaque_callind_target(target) {
                            target
                        } else {
                            let target_expr = self.lower_varnode(target, visiting).ok();
                            self.record_unsupported_inventory_event(
                                "call_target_unsupported",
                                Some(target),
                                Some(op),
                                Some(op.opcode),
                                self.current_lowering_site
                                    .map(|site| self.pcode.blocks[site.block_idx].start_address),
                                Some(u64::from(op.seq_num)),
                                true,
                                "callind_target_recovery_failed",
                            );
                            self.debug_preview_log(&format!(
                                "[mlil-preview] stage=call_target_unsupported asm={} target_space={} target_off=0x{:x} target_size={}\n",
                                op.asm_mnemonic.as_deref().unwrap_or("<none>"),
                                target.space_id,
                                target.offset,
                                target.size
                            ));
                            let _evidence = self.build_unsupported_control_evidence(
                                op.opcode,
                                self.current_lowering_site
                                    .map(|site| self.pcode.blocks[site.block_idx].start_address),
                                target_expr.as_ref(),
                                Vec::new(),
                                UnsupportedControlFamily::CallRegion,
                                IndirectControlSurface::CallInd,
                                24,
                            );
                            "__fission_callind_opaque".to_string()
                        }
                    }
                    Err(err) => {
                        if matches!(err, MlilPreviewError::UnsupportedPattern("opcode")) {
                            self.record_unsupported_inventory_event(
                                "call_target_lowering_error",
                                Some(target),
                                Some(op),
                                Some(op.opcode),
                                self.current_lowering_site
                                    .map(|site| self.pcode.blocks[site.block_idx].start_address),
                                Some(u64::from(op.seq_num)),
                                false,
                                "call_target_lowering_error",
                            );
                            self.debug_preview_log(&format!(
                                "[mlil-preview] stage=call_target_lowering_error opcode={:?} asm={} target_space={} target_off=0x{:x} target_size={}\n",
                                op.opcode,
                                op.asm_mnemonic.as_deref().unwrap_or("<none>"),
                                target.space_id,
                                target.offset,
                                target.size
                            ));
                        }
                        return Err(err);
                    }
                }
            }
        } else {
            "callee".to_string()
        };
        let mut args = if let Some(recovered_args) = recovered_args {
            recovered_args
        } else {
            op.inputs
                .iter()
                .skip(1)
                .map(|input| self.lower_varnode(input, visiting))
                .collect::<Result<Vec<_>, _>>()?
        };
        if target == "__fission_callind_opaque" {
            if let Some(target_vn) = op.inputs.first() {
                if let Ok(target_expr) = self.lower_varnode(target_vn, visiting) {
                    // Drop recovered ABI args that are the call-target carrier
                    // itself (e.g. win64 `call r8` also wrote r8 as param slot 2).
                    args.retain(|arg| !Self::call_arg_is_callind_target_carrier(arg, &target_expr));
                    args.insert(0, target_expr);
                }
            }
        }
        if let Some(exact_arity) = format_call_expected_arity(&target, &args)
            && args.len() > exact_arity
        {
            args.truncate(exact_arity);
        }
        let ty = self
            .current_lowering_site
            .and_then(|site| self.call_result_types.get(&site).cloned())
            .or_else(|| {
                op.output
                    .as_ref()
                    .map(|out| type_from_size(out.size, false))
            })
            .unwrap_or(NirType::Unknown);
        Ok(PreHirExpr::Call {
            origin: Some(fission_midend_core::ir::CallOrigin {
                instruction_address: op.address,
                pcode_sequence: op.seq_num,
            }),
            target,
            args,
            ty,
        })
    }

    /// True when a recovered call argument expression is the same surface as
    /// the CallInd target (function pointer used as both target and "arg").
    fn call_arg_is_callind_target_carrier(arg: &PreHirExpr, target: &PreHirExpr) -> bool {
        match (arg, target) {
            (PreHirExpr::Var(a), PreHirExpr::Var(b)) => a == b,
            (PreHirExpr::Cast { expr: a_inner, .. }, _) => {
                Self::call_arg_is_callind_target_carrier(a_inner, target)
            }
            (_, PreHirExpr::Cast { expr: t_inner, .. }) => {
                Self::call_arg_is_callind_target_carrier(arg, t_inner)
            }
            _ => false,
        }
    }

    fn lower_callother(
        &mut self,
        op: &PcodeOp,
        recovered_args: Option<Vec<PreHirExpr>>,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        let target = op
            .inputs
            .first()
            .and_then(callother_index)
            .map(|index| {
                self.options
                    .userops
                    .get(&(index as u32))
                    .cloned()
                    .unwrap_or_else(|| format!("__pcodeop_{index}"))
            })
            .unwrap_or_else(|| "__pcodeop_unknown".to_string());
        let args = if let Some(recovered_args) = recovered_args {
            recovered_args
        } else {
            op.inputs
                .iter()
                .skip(1)
                .map(|input| self.lower_varnode(input, visiting))
                .collect::<Result<Vec<_>, _>>()?
        };
        // Hexagon's `min`/`minu` are pure two-operand selection instructions
        // declared as p-code userops by the upstream SLEIGH spec. Lower them
        // to a select expression rather than an external call, so they have no
        // machine call site and can be evaluated/verified as arithmetic.
        if self
            .options
            .language_id
            .as_deref()
            .is_some_and(|id| id.starts_with("Hexagon:"))
            && matches!(target.as_str(), "min" | "minu")
            && args.len() == 2
            && let Some(out) = op.output.as_ref()
            && matches!(out.size, 4 | 8)
        {
            let ty = type_from_size(out.size, false);
            let compare = if target == "minu" {
                PreHirBinaryOp::Lt
            } else {
                PreHirBinaryOp::SLt
            };
            let cond = PreHirExpr::Binary {
                op: compare,
                lhs: Box::new(args[0].clone()),
                rhs: Box::new(args[1].clone()),
                ty: NirType::Bool,
            };
            return Ok(PreHirExpr::Select {
                cond: Box::new(cond),
                then_expr: Box::new(args[0].clone()),
                else_expr: Box::new(args[1].clone()),
                ty,
            });
        }
        if matches!(target.as_str(), "NEON_fpmuladd" | "NEON_fpmulsub")
            && args.len() == 3
            && let Some(out) = op.output.as_ref()
            && matches!(out.size, 2 | 4 | 8)
        {
            let mut it = args.into_iter();
            let a = it.next().unwrap();
            let b = it.next().unwrap();
            let c = it.next().unwrap();
            let (a, b, c) = if op.inputs.len() == 4 {
                (
                    super::op_lowering::coerce_float_const_operand(a, &op.inputs[1]),
                    super::op_lowering::coerce_float_const_operand(b, &op.inputs[2]),
                    super::op_lowering::coerce_float_const_operand(c, &op.inputs[3]),
                )
            } else {
                (a, b, c)
            };
            self.note_operand_metatypes(PcodeOpcode::FloatAdd, &[&a, &b, &c]);
            let ty = crate::midend::support::float_type_from_size(out.size);
            let outer_op = if target == "NEON_fpmulsub" {
                PreHirBinaryOp::Sub
            } else {
                PreHirBinaryOp::Add
            };
            let prod = PreHirExpr::Binary {
                op: PreHirBinaryOp::Mul,
                lhs: Box::new(b),
                rhs: Box::new(c),
                ty: ty.clone(),
            };
            return Ok(PreHirExpr::Binary {
                op: outer_op,
                lhs: Box::new(a),
                rhs: Box::new(prod),
                ty,
            });
        }
        let rounds = crate::midend::pure_userops::rounds_to_integral(&target);
        if rounds && let Some(value) = args.first() {
            self.note_operand_metatypes(PcodeOpcode::FloatFloor, &[value]);
        }
        let ty = self
            .packed_callother_result_type(op)
            .filter(|_| args.len() == 2)
            .or_else(|| {
                op.output.as_ref().map(|out| match rounds {
                    true => crate::midend::support::float_type_from_size(out.size),
                    false => type_from_size(out.size, false),
                })
            })
            .unwrap_or(NirType::Unknown);
        Ok(PreHirExpr::Call {
            origin: None,
            target,
            args,
            ty,
        })
    }

    pub(in crate::midend) fn lower_intrinsic_call(
        &mut self,
        op: &PcodeOp,
        visiting: &mut HashSet<VarnodeKey>,
        target: &str,
        ty: NirType,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        let is_float_input = matches!(
            crate::midend::support::pcode_input_metatype(op.opcode),
            Some(crate::midend::support::InputMetatype::Float)
        );
        let args = op
            .inputs
            .iter()
            .map(|input| {
                let expr = self.lower_varnode(input, visiting)?;
                Ok(if is_float_input {
                    super::op_lowering::coerce_float_const_operand(expr, input)
                } else {
                    expr
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        // fabs/sqrt/ceil/floor/round/__isnan reach here rather than the unary
        // arm, and their operand metatype is just as real.
        let refs: Vec<&PreHirExpr> = args.iter().collect();
        self.note_operand_metatypes(op.opcode, &refs);
        Ok(PreHirExpr::Call {
            origin: None,
            target: target.to_string(),
            args,
            ty,
        })
    }
}

#[cfg(test)]
mod packed_fp_tests {
    use super::*;
    use fission_midend_core::vector::{LaneType, VectorType};

    fn callother(bytes: u32) -> PcodeOp {
        let reg = |offset| Varnode {
            space_id: fission_pcode_ir::space::REGISTER_SPACE_ID,
            offset,
            size: bytes,
            is_constant: false,
            constant_val: 0,
        };
        PcodeOp {
            seq_num: 0,
            address: 0x1000,
            opcode: PcodeOpcode::CallOther,
            output: Some(reg(0x100)),
            inputs: vec![Varnode::constant(5, 4), reg(0x200), reg(0x300)],
            // No disassembly text needed to infer the result shape.
            asm_mnemonic: None,
        }
    }

    #[test]
    fn packed_fp_result_uses_spec_identity_and_checked_geometry() {
        let language = Some("x86:LE:64:default");
        for (name, bytes, lane, lanes) in [
            ("vdivps_avx", 16, LaneType::F32, 4),
            ("vsubpd_avx", 32, LaneType::F64, 4),
            ("vaddps_avx512vl", 32, LaneType::F32, 8),
            ("vmulpd_avx512f", 64, LaneType::F64, 8),
        ] {
            assert_eq!(
                packed_fp_result_type(language, name, &callother(bytes)),
                Some(NirType::Vector(VectorType::new(lane, lanes).unwrap()))
            );
        }
        assert!(packed_fp_result_type(language, "vdivps_avx", &callother(64)).is_none());
        assert!(packed_fp_result_type(language, "vaddps_avx512f", &callother(32)).is_none());
        assert!(packed_fp_result_type(language, "vaddss_avx512f", &callother(64)).is_none());
        assert!(packed_fp_result_type(language, "unknown", &callother(16)).is_none());
        assert!(packed_fp_result_type(None, "vdivps_avx", &callother(16)).is_none());
        assert!(
            packed_fp_result_type(Some("AARCH64:LE:64:v8A"), "vdivps_avx", &callother(16))
                .is_none()
        );
        let mut malformed = callother(16);
        malformed.inputs[2].size = 8;
        assert!(packed_fp_result_type(language, "vdivps_avx", &malformed).is_none());
        malformed.inputs.pop();
        assert!(packed_fp_result_type(language, "vdivps_avx", &malformed).is_none());
    }

    #[test]
    fn hexagon_min_and_minu_lower_to_select_arithmetic() {
        for (name, expected_signed) in [("min", true), ("minu", false)] {
            let mut op = callother(4);
            op.inputs.truncate(3); // id + two operands
            let pcode = fission_pcode_ir::pcode::PcodeFunction {
                blocks: vec![fission_pcode_ir::pcode::PcodeBasicBlock {
                    index: 0,
                    start_address: op.address,
                    successors: vec![],
                    ops: vec![op.clone()],
                }],
            };
            let mut options = MlilPreviewOptions {
                language_id: Some("Hexagon:LE:32:default".into()),
                ..Default::default()
            };
            options.userops.insert(5, name.into());
            let mut builder = PreviewBuilder::new(&pcode, &options, None);
            let expr = builder
                .lower_callother(
                    &op,
                    Some(vec![
                        PreHirExpr::Var("a".into()),
                        PreHirExpr::Var("b".into()),
                    ]),
                    &mut HashSet::default(),
                )
                .unwrap();
            let PreHirExpr::Select { cond, .. } = expr else {
                panic!("{name} must lower to select, got {expr:?}");
            };
            let PreHirExpr::Binary { op, .. } = cond.as_ref() else {
                panic!("{name} select condition must be a comparison: {cond:?}");
            };
            assert_eq!(
                *op == PreHirBinaryOp::SLt,
                expected_signed,
                "{name} comparison signedness"
            );
        }
    }

    #[test]
    fn resolved_userop_types_both_call_expression_and_materialized_result() {
        let op = callother(32);
        let pcode = fission_pcode_ir::pcode::PcodeFunction {
            blocks: vec![fission_pcode_ir::pcode::PcodeBasicBlock {
                index: 0,
                start_address: op.address,
                successors: vec![],
                ops: vec![op.clone()],
            }],
        };
        let mut options = MlilPreviewOptions {
            language_id: Some("x86:LE:64:default".into()),
            ..Default::default()
        };
        options.userops.insert(5, "vdivps_avx".into());
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        let expected = NirType::Vector(VectorType::new(LaneType::F32, 8).unwrap());
        let expr = builder
            .lower_callother(
                &op,
                Some(vec![
                    PreHirExpr::Var("a".into()),
                    PreHirExpr::Var("b".into()),
                ]),
                &mut HashSet::default(),
            )
            .unwrap();
        assert!(matches!(expr, PreHirExpr::Call { ty, .. } if ty == expected));
        let binding =
            builder.ensure_temp_binding_for_output(&op, op.output.as_ref().unwrap(), false);
        assert_eq!(binding.ty, expected);
    }

    #[test]
    fn scanf_and_printf_drop_extra_staging_register_arguments() {
        let call_op = PcodeOp {
            seq_num: 1,
            opcode: PcodeOpcode::Call,
            address: 0x1010,
            output: None,
            inputs: vec![Varnode {
                space_id: 3,
                offset: 0x2000,
                size: 8,
                is_constant: false,
                constant_val: 0,
            }],
            asm_mnemonic: None,
        };
        let pcode = PcodeFunction {
            blocks: vec![fission_pcode_ir::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1010,
                successors: vec![],
                ops: vec![call_op.clone()],
            }],
        };
        let mut options = MlilPreviewOptions {
            language_id: Some("x86:LE:64:default".into()),
            ..Default::default()
        };
        options.global_names.insert(0x2000, "scanf".into());
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        let expr = builder
            .lower_call(
                &call_op,
                Some(vec![
                    PreHirExpr::AddressOfGlobal("\"%d\"".into()),
                    PreHirExpr::AddressOfLocal("v1".into()),
                    PreHirExpr::AddressOfGlobal("\"%d\"".into()),
                ]),
                &mut HashSet::default(),
            )
            .unwrap();
        match expr {
            PreHirExpr::Call { args, .. } => {
                assert_eq!(args.len(), 2, "expected scanf(\"%d\", &v1), got {args:?}");
            }
            other => panic!("expected Call, got {other:?}"),
        }
    }

    #[test]
    fn format_specifier_counting_covers_printf_and_scanf_rules() {
        assert_eq!(count_format_variadic_args("%d %s %%", false), Some(2));
        assert_eq!(count_format_variadic_args("%*.*f", false), Some(3));
        assert_eq!(count_format_variadic_args("%08llx", false), Some(1));
        assert_eq!(count_format_variadic_args("%*d %d %[^]]", true), Some(2));
        assert_eq!(count_format_variadic_args("%1$d", false), None);
        assert_eq!(count_format_variadic_args("%1$d", true), None);
        assert_eq!(count_format_variadic_args("bad%", false), None);
        assert_eq!(count_format_variadic_args("%q", false), None);
        assert_eq!(format_call_spec("snprintf"), Some((2, false)));
        assert_eq!(format_call_spec("__isoc99_scanf"), Some((0, true)));
        assert_eq!(format_call_spec("__snprintf_chk"), Some((4, false)));
        assert_eq!(format_call_spec("unrelated"), None);
    }
}
