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
        if let Some(syscall_expr) = self.try_lower_x86_int80_syscall_call(op, visiting)? {
            return Ok(syscall_expr);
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
        } else if target == "syscall" && op.inputs.len() == 1 {
            self.recover_x86_linux_syscall_args(visiting)?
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

    /// Lower i386 Linux `int 0x80` (`tmp = swi(0x80); CallInd tmp`) as a
    /// `syscall(nr, arg0, ...)` call carrying the Linux i386 ABI registers.
    fn try_lower_x86_int80_syscall_call(
        &mut self,
        op: &PcodeOp,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if op.opcode != PcodeOpcode::CallInd || self.options.is_64bit {
            return Ok(None);
        }
        if !self
            .options
            .language_id
            .as_deref()
            .is_some_and(|id| id.starts_with("x86:LE:32:"))
        {
            return Ok(None);
        }
        let Some(target_vn) = op.inputs.first() else {
            return Ok(None);
        };
        let Some((_, producer)) = self.lookup_def_site(target_vn) else {
            return Ok(None);
        };
        if producer.opcode != PcodeOpcode::CallOther {
            return Ok(None);
        }
        let is_swi = producer
            .inputs
            .first()
            .and_then(callother_index)
            .and_then(|idx| self.options.userops.get(&(idx as u32)))
            .is_some_and(|name| name == "swi");
        let is_int80 = producer
            .inputs
            .get(1)
            .is_some_and(|vn| vn.is_constant && (vn.constant_val as u8) == 0x80);
        if !is_swi || !is_int80 {
            return Ok(None);
        }
        let args = self.recover_x86_linux_syscall_args(visiting)?;
        Ok(Some(PreHirExpr::Call {
            origin: Some(fission_midend_core::ir::CallOrigin {
                instruction_address: op.address,
                pcode_sequence: op.seq_num,
            }),
            target: "syscall".to_string(),
            args,
            ty: type_from_size(self.options.pointer_size, false),
        }))
    }

    /// Recover `(syscall_nr, arg0, ...)` from the Linux x86/x86-64 syscall
    /// register convention, stopping at the last register with a reaching
    /// definition before this instruction.
    fn recover_x86_linux_syscall_args(
        &mut self,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Vec<PreHirExpr>, MlilPreviewError> {
        let is_x86_64 = self.options.is_64bit
            && matches!(
                self.options.calling_convention,
                CallingConvention::SystemVAmd64
            );
        let is_x86_32 = !self.options.is_64bit
            && matches!(self.options.calling_convention, CallingConvention::X86_32);
        let slots: &[(u64, u32)] = if is_x86_64 {
            // rax, rdi, rsi, rdx, r10, r8, r9
            &[
                (0x00, 8),
                (0x38, 8),
                (0x30, 8),
                (0x10, 8),
                (0x90, 8),
                (0x80, 8),
                (0x88, 8),
            ]
        } else if is_x86_32 {
            // eax, ebx, ecx, edx, esi, edi, ebp
            &[
                (0x00, 4),
                (0x0c, 4),
                (0x04, 4),
                (0x08, 4),
                (0x18, 4),
                (0x1c, 4),
                (0x14, 4),
            ]
        } else {
            return Ok(Vec::new());
        };
        let reg_space = if self.pcode_uses_runtime_space_numbering() {
            RUST_SLEIGH_REGISTER_SPACE_ID
        } else {
            REGISTER_SPACE_ID
        };
        let varnodes: Vec<Varnode> = slots
            .iter()
            .map(|&(offset, size)| Varnode {
                space_id: reg_space,
                offset,
                size,
                is_constant: false,
                constant_val: 0,
            })
            .collect();
        let Some(last_defined) = varnodes
            .iter()
            .enumerate()
            .rev()
            .find(|(_, vn)| self.lookup_def_site(vn).is_some())
            .map(|(idx, _)| idx)
        else {
            return Ok(Vec::new());
        };
        let mut args = Vec::with_capacity(last_defined + 1);
        for vn in &varnodes[..=last_defined] {
            args.push(self.lower_varnode(vn, visiting)?);
        }
        Ok(args)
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
    fn x86_64_syscall_recovers_number_and_defined_args() {
        let reg = |offset: u64| Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let mk =
            |seq_num: u32, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>| {
                PcodeOp {
                    seq_num,
                    address: 0x1000 + u64::from(seq_num),
                    opcode,
                    output,
                    inputs,
                    asm_mnemonic: None,
                }
            };
        let syscall = mk(
            4,
            PcodeOpcode::CallOther,
            None,
            vec![Varnode::constant(5, 4)],
        );
        let pcode = fission_pcode_ir::pcode::PcodeFunction {
            blocks: vec![fission_pcode_ir::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    mk(
                        0,
                        PcodeOpcode::Copy,
                        Some(reg(0x00)),
                        vec![Varnode::constant(1, 8)],
                    ),
                    mk(
                        1,
                        PcodeOpcode::Copy,
                        Some(reg(0x38)),
                        vec![Varnode::constant(1, 8)],
                    ),
                    mk(
                        2,
                        PcodeOpcode::Copy,
                        Some(reg(0x30)),
                        vec![Varnode::constant(0x2000, 8)],
                    ),
                    mk(
                        3,
                        PcodeOpcode::Copy,
                        Some(reg(0x10)),
                        vec![Varnode::constant(3, 8)],
                    ),
                    syscall.clone(),
                ],
            }],
        };
        let mut options = MlilPreviewOptions {
            is_64bit: true,
            pointer_size: 8,
            calling_convention: CallingConvention::SystemVAmd64,
            language_id: Some("x86:LE:64:default".into()),
            ..Default::default()
        };
        options.userops.insert(5, "syscall".into());
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.current_lowering_site = Some(LoweringSite {
            block_idx: 0,
            op_idx: 4,
        });
        let expr = builder
            .lower_callother(&syscall, None, &mut HashSet::default())
            .expect("lower syscall");
        let PreHirExpr::Call { target, args, .. } = expr else {
            panic!("expected Call, got {expr:?}");
        };
        assert_eq!(target, "syscall");
        assert_eq!(args.len(), 4);
        assert!(matches!(args[0], PreHirExpr::Const(1, _)));
        assert!(matches!(args[1], PreHirExpr::Const(1, _)));
        assert!(matches!(args[2], PreHirExpr::Const(0x2000, _)));
        assert!(matches!(args[3], PreHirExpr::Const(3, _)));
    }

    #[test]
    fn x86_32_int80_callind_lowers_as_syscall_with_abi_args() {
        let reg = |offset: u64| Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let tmp = Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset: 0x100,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let mk =
            |seq_num: u32, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>| {
                PcodeOp {
                    seq_num,
                    address: 0x1000 + u64::from(seq_num),
                    opcode,
                    output,
                    inputs,
                    asm_mnemonic: None,
                }
            };
        let callind = mk(5, PcodeOpcode::CallInd, None, vec![tmp.clone()]);
        let pcode = fission_pcode_ir::pcode::PcodeFunction {
            blocks: vec![fission_pcode_ir::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    mk(
                        0,
                        PcodeOpcode::Copy,
                        Some(reg(0x00)),
                        vec![Varnode::constant(4, 4)],
                    ),
                    mk(
                        1,
                        PcodeOpcode::Copy,
                        Some(reg(0x0c)),
                        vec![Varnode::constant(1, 4)],
                    ),
                    mk(
                        2,
                        PcodeOpcode::Copy,
                        Some(reg(0x04)),
                        vec![Varnode::constant(0x2000, 4)],
                    ),
                    mk(
                        3,
                        PcodeOpcode::Copy,
                        Some(reg(0x08)),
                        vec![Varnode::constant(3, 4)],
                    ),
                    mk(
                        4,
                        PcodeOpcode::CallOther,
                        Some(tmp),
                        vec![Varnode::constant(16, 4), Varnode::constant(-128, 1)],
                    ),
                    callind.clone(),
                ],
            }],
        };
        let mut options = MlilPreviewOptions {
            is_64bit: false,
            pointer_size: 4,
            calling_convention: CallingConvention::X86_32,
            language_id: Some("x86:LE:32:default".into()),
            ..Default::default()
        };
        options.userops.insert(16, "swi".into());
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.current_lowering_site = Some(LoweringSite {
            block_idx: 0,
            op_idx: 5,
        });
        let expr = builder
            .lower_call(&callind, None, &mut HashSet::default())
            .expect("lower int 0x80");
        let PreHirExpr::Call { target, args, .. } = expr else {
            panic!("expected Call, got {expr:?}");
        };
        assert_eq!(target, "syscall");
        assert_eq!(args.len(), 4);
        assert!(matches!(args[0], PreHirExpr::Const(4, _)));
        assert!(matches!(args[1], PreHirExpr::Const(1, _)));
        assert!(matches!(args[2], PreHirExpr::Const(0x2000, _)));
        assert!(matches!(args[3], PreHirExpr::Const(3, _)));
    }
}
