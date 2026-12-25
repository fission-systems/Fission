use super::super::analysis::defuse::{
    apply_wide_dead_assignment_pass, constant_folding_pass, defuse_dead_assignment_pass,
    stabilize_repeated_pure_exprs,
};
use super::super::analysis::preservation::preserved_materialization_names;
use super::super::apply_rule_normalization;
use super::super::arith::{
    apply_conditional_move_pass, apply_double_precision_reconstruction_pass, apply_float_sign_pass,
    apply_ignore_nan_pass, apply_or_compare_pass, apply_subfloat_flow_pass,
    apply_three_way_compare_pass, canonicalize_condition_expr, canonicalize_flag_intrinsics,
    canonicalize_integer_expr, canonicalize_sub_xor_zero_compare,
    canonicalize_unsigned_compare_operands, cleanup_arithmetic_wrappers, collapse_zero_offset_cast,
    merge_consecutive_shifts, normalize_boolean_logic, recognize_compiler_runtime_division,
    recognize_concat_zext_or, recognize_dumpty_hump_cast, recognize_dumpty_hump_late,
    recognize_hi_lo_extract, recognize_humpty_dumpty_or, recognize_mod_div_power_of_two,
    recognize_wide_integer_recombine, recombine_remainder, simplify_collect_mul_terms,
    simplify_distribute_common_factor, simplify_double_add, simplify_factor_common_mul,
    simplify_negated_const, simplify_nested_adds_subs, simplify_subpiece_chain,
};
use super::super::cleanup::single_pred_label_inline;
use super::super::cleanup::{
    apply_condexe_folding_pass, apply_deindirect_pass, apply_expand_load_pass,
    apply_iblock_phi_elimination, apply_subvar_trim_pass, collapse_loop_exit_alias_returns,
    prune_unreachable_after_terminal, recover_guarded_loop_tail_accumulator_returns,
    rewrite_found_path_break_to_return, rewrite_orphan_loop_gotos_to_continue,
};
use super::super::cleanup::{
    apply_switch_norm_pass, canonicalize_minmax_conditional_returns, cast_elision_pass,
    cleanup_redundant_boundary_labels, collapse_adjacent_pure_copy_into_if,
    collapse_common_exit_guard_chain, collapse_redundant_conditional_returns,
    collapse_temp_self_square_assigns, collapse_trivial_assign_returns,
    collapse_trivial_pointer_alias_bindings, conditional_select_pass,
    elide_unused_popcount_assigns, eliminate_dead_local_clobber_assigns,
    eliminate_dead_temp_assigns, eliminate_redundant_var_assigns,
    fuse_single_predecessor_boundaries, inline_loop_condition_trailing_temps,
    inline_single_use_temps_with_bindings, normalize_dowhile_decrement_condition,
    promote_guarded_jump_target_tail, prune_unused_dead_local_bindings, prune_unused_temp_bindings,
    remove_unreferenced_leading_labels, rescue_undeclared_bindings,
    simplify_empty_and_constant_ifs, simplify_empty_and_constant_ifs_recursive,
    simplify_fallthrough_edges, strip_redundant_assign_casts,
};
use super::super::global_opt::{
    apply_bit_consume_dead_code_pass, apply_conditional_const_pass, apply_cse_pass,
    apply_dead_store_elimination, apply_gvn_join_hoist_pass, apply_licm_pass,
    apply_nz_mask_simplification_pass, apply_post_assign_value_representative_pass,
    apply_redundant_load_elimination, apply_sccp_pass,
};
use super::super::idioms::{
    apply_branch_prefix_hoist_pass, apply_split_flow_pass, apply_subflow_pruning,
    remove_callee_save_prologue_epilogue, remove_dead_callee_saved_param_loads,
    remove_entry_stack_scaffold_stores,
};
use super::super::memory::{
    apply_aggregate_alias_access_rewrite_pass, apply_aggregate_fields_pass,
    apply_constant_ptr_recovery_pass, apply_memory_heritage, apply_memory_slot_surfacing,
    apply_memory_slot_surfacing_cheap, apply_ptr_arith_recovery_pass, apply_split_datatype_pass,
    apply_union_resolve_pass, apply_zero_index_deref_pass, normalize_binding_initializers,
};
use super::super::recovery::{
    apply_break_continue_pass, apply_flag_recovery_pass, apply_for_loop_folding,
    apply_iv_recovery_pass, apply_variable_merge_pass, copy_propagation_pass, join_coalescing_pass,
};
use super::super::subvar_flow::apply_subvar_flow_pass;
use super::super::types::{
    apply_callsite_type_prop_pass, apply_entry_param_promotion_pass,
    apply_interproc_callsite_arity_pass, apply_type_constraint_propagation,
    apply_type_inference_pass, apply_use_driven_type_infer_pass, apply_variadic_stack_region_pass,
};
use crate::prelude::*;
use fission_midend_core::ir::FixpointTermination;
use fission_midend_core::wave_stats;
use fission_midend_prehir::action_pipeline::{
    EARLY_CLEANUP_BLOCK_BLOCK_LIMIT, EARLY_CLEANUP_BLOCK_STMT_LIMIT, PassBudget,
    TYPE_SIGNATURE_FIXED_POINT_MAX_ROUNDS,
};
use fission_midend_prehir::vsa::{apply_jump_resolver_pass, jump_resolver_candidate_count};
use std::time::Instant;
use tracing::{debug, debug_span};

#[cfg(test)]
thread_local! {
    static NORMALIZE_EXPR_CALL_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct FunctionFingerprintHasher(u64, u64);

impl FunctionFingerprintHasher {
    #[inline]
    fn new() -> Self {
        Self(0xcbf29ce484222325, 0x9e3779b97f4a7c15)
    }

    #[inline]
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0 ^ v).wrapping_mul(0x100000001b3);
        self.0 ^= self.0 >> 33;
        self.1 = (self.1 ^ v).wrapping_mul(0x517cc1b727220a95);
        self.1 = self.1.rotate_left(17) ^ self.0;
    }

    #[inline]
    fn write_u8(&mut self, v: u8) {
        self.write_u64(u64::from(v));
    }

    #[inline]
    fn write_u32(&mut self, v: u32) {
        self.write_u64(u64::from(v));
    }

    #[inline]
    fn write_usize(&mut self, v: usize) {
        self.write_u64(v as u64);
    }

    #[inline]
    fn write_i64(&mut self, v: i64) {
        self.write_u64(v as u64);
    }

    #[inline]
    fn write_bool(&mut self, v: bool) {
        self.write_u64(u64::from(v));
    }

    #[inline]
    fn write_str(&mut self, s: &str) {
        self.write_usize(s.len());
        let mut chunks = s.as_bytes().chunks_exact(8);
        for chunk in chunks.by_ref() {
            let word = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            self.write_u64(word);
        }
        let mut rem_word = 0u64;
        for (i, &b) in chunks.remainder().iter().enumerate() {
            rem_word |= u64::from(b) << (i * 8);
        }
        if !chunks.remainder().is_empty() {
            self.write_u64(rem_word);
        }
    }

    #[inline]
    fn write_opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(s) => {
                self.write_u8(1);
                self.write_str(s);
            }
            None => self.write_u8(0),
        }
    }

    fn write_nir_type(&mut self, ty: &NirType) {
        match ty {
            NirType::Unknown => self.write_u8(0),
            NirType::Bool => self.write_u8(1),
            NirType::Int { bits, signed } => {
                self.write_u8(2);
                self.write_u32(*bits);
                self.write_bool(*signed);
            }
            NirType::Ptr(pointee) => {
                self.write_u8(3);
                self.write_nir_type(pointee);
            }
            NirType::Aggregate { size, fields } => {
                self.write_u8(4);
                self.write_u32(*size);
                self.write_usize(fields.len());
                for field in fields {
                    self.write_u32(field.offset);
                    self.write_nir_type(&field.ty);
                    self.write_str(&field.name);
                }
            }
            NirType::Vector(shape) => {
                self.write_u8(6);
                self.write_u8(shape.lane().tag());
                self.write_usize(shape.lanes());
            }
            NirType::Float { bits } => {
                self.write_u8(5);
                self.write_u32(*bits);
            }
        }
    }

    fn write_expr(&mut self, expr: &PreHirExpr) {
        match expr {
            PreHirExpr::Var(name) => {
                self.write_u8(0);
                self.write_str(name);
            }
            PreHirExpr::AddressOfGlobal(name) => {
                self.write_u8(1);
                self.write_str(name);
            }
            PreHirExpr::AddressOfLocal(name) => {
                self.write_u8(2);
                self.write_str(name);
            }
            PreHirExpr::Const(val, ty) => {
                self.write_u8(3);
                self.write_i64(*val);
                self.write_nir_type(ty);
            }
            PreHirExpr::Cast { ty, expr } => {
                self.write_u8(4);
                self.write_nir_type(ty);
                self.write_expr(expr);
            }
            PreHirExpr::Unary { op, expr, ty } => {
                self.write_u8(5);
                self.write_u8(match op {
                    PreHirUnaryOp::Neg => 0,
                    PreHirUnaryOp::Not => 1,
                    PreHirUnaryOp::BitNot => 2,
                });
                self.write_expr(expr);
                self.write_nir_type(ty);
            }
            PreHirExpr::Binary { op, lhs, rhs, ty } => {
                self.write_u8(6);
                self.write_u8(match op {
                    PreHirBinaryOp::Add => 0,
                    PreHirBinaryOp::Sub => 1,
                    PreHirBinaryOp::Mul => 2,
                    PreHirBinaryOp::Div => 3,
                    PreHirBinaryOp::Mod => 4,
                    PreHirBinaryOp::LogicalAnd => 5,
                    PreHirBinaryOp::LogicalOr => 6,
                    PreHirBinaryOp::And => 7,
                    PreHirBinaryOp::Or => 8,
                    PreHirBinaryOp::Xor => 9,
                    PreHirBinaryOp::Shl => 10,
                    PreHirBinaryOp::Shr => 11,
                    PreHirBinaryOp::Sar => 12,
                    PreHirBinaryOp::Eq => 13,
                    PreHirBinaryOp::Ne => 14,
                    PreHirBinaryOp::Lt => 15,
                    PreHirBinaryOp::Le => 16,
                    PreHirBinaryOp::Gt => 17,
                    PreHirBinaryOp::Ge => 18,
                    PreHirBinaryOp::SLt => 19,
                    PreHirBinaryOp::SLe => 20,
                    PreHirBinaryOp::SGt => 21,
                    PreHirBinaryOp::SGe => 22,
                });
                self.write_expr(lhs);
                self.write_expr(rhs);
                self.write_nir_type(ty);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ty,
            } => {
                self.write_u8(7);
                self.write_expr(cond);
                self.write_expr(then_expr);
                self.write_expr(else_expr);
                self.write_nir_type(ty);
            }
            // Mirrors `PreHirExpr::PartialEq`: excludes `origin`.
            PreHirExpr::Call {
                origin: _,
                target,
                args,
                ty,
            } => {
                self.write_u8(8);
                self.write_str(target);
                self.write_usize(args.len());
                for arg in args {
                    self.write_expr(arg);
                }
                self.write_nir_type(ty);
            }
            PreHirExpr::Load { ptr, ty } => {
                self.write_u8(9);
                self.write_expr(ptr);
                self.write_nir_type(ty);
            }
            PreHirExpr::PtrOffset { base, offset } => {
                self.write_u8(10);
                self.write_expr(base);
                self.write_i64(*offset);
            }
            PreHirExpr::Index {
                base,
                index,
                elem_ty,
            } => {
                self.write_u8(11);
                self.write_expr(base);
                self.write_expr(index);
                self.write_nir_type(elem_ty);
            }
            PreHirExpr::FieldAccess {
                base,
                field_name,
                offset,
                ty,
            } => {
                self.write_u8(12);
                self.write_expr(base);
                self.write_str(field_name);
                self.write_u32(*offset);
                self.write_nir_type(ty);
            }
            PreHirExpr::AggregateCopy { src, size } => {
                self.write_u8(13);
                self.write_expr(src);
                self.write_u32(*size);
            }
        }
    }

    fn write_lvalue(&mut self, lhs: &PreHirLValue) {
        match lhs {
            PreHirLValue::Var(name) => {
                self.write_u8(0);
                self.write_str(name);
            }
            PreHirLValue::Deref { ptr, ty } => {
                self.write_u8(1);
                self.write_expr(ptr);
                self.write_nir_type(ty);
            }
            PreHirLValue::Index {
                base,
                index,
                elem_ty,
            } => {
                self.write_u8(2);
                self.write_expr(base);
                self.write_expr(index);
                self.write_nir_type(elem_ty);
            }
            PreHirLValue::FieldAccess {
                base,
                field_name,
                offset,
                ty,
            } => {
                self.write_u8(3);
                self.write_expr(base);
                self.write_str(field_name);
                self.write_u32(*offset);
                self.write_nir_type(ty);
            }
        }
    }

    #[inline]
    fn write_origin(&mut self, _origin: StmtOrigin) {
        // Mirrors `StmtOrigin::PartialEq` / `Hash`: provenance never changes equality.
    }

    fn write_stmts(&mut self, stmts: &[PreHirStmt]) {
        self.write_usize(stmts.len());
        for stmt in stmts {
            self.write_stmt(stmt);
        }
    }

    fn write_stmt(&mut self, stmt: &PreHirStmt) {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, origin } => {
                self.write_u8(0);
                self.write_lvalue(lhs);
                self.write_expr(rhs);
                self.write_origin(*origin);
            }
            PreHirStmt::Expr(expr, origin) => {
                self.write_u8(1);
                self.write_expr(expr);
                self.write_origin(*origin);
            }
            PreHirStmt::VaStart {
                va_list,
                last_named_param,
            } => {
                self.write_u8(2);
                self.write_expr(va_list);
                self.write_str(last_named_param);
            }
            PreHirStmt::Block(body) => {
                self.write_u8(3);
                self.write_stmts(body);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                origin,
            } => {
                self.write_u8(4);
                self.write_expr(expr);
                self.write_usize(cases.len());
                for case in cases {
                    self.write_usize(case.values.len());
                    for &v in &case.values {
                        self.write_i64(v);
                    }
                    self.write_stmts(&case.body);
                }
                self.write_stmts(default);
                self.write_origin(*origin);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                origin,
            } => {
                self.write_u8(5);
                self.write_expr(cond);
                self.write_stmts(then_body);
                self.write_stmts(else_body);
                self.write_origin(*origin);
            }
            PreHirStmt::While { cond, body, origin } => {
                self.write_u8(6);
                self.write_expr(cond);
                self.write_stmts(body);
                self.write_origin(*origin);
            }
            PreHirStmt::DoWhile { body, cond, origin } => {
                self.write_u8(7);
                self.write_stmts(body);
                self.write_expr(cond);
                self.write_origin(*origin);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                origin,
            } => {
                self.write_u8(8);
                match init {
                    Some(s) => {
                        self.write_u8(1);
                        self.write_stmt(s);
                    }
                    None => self.write_u8(0),
                }
                match cond {
                    Some(c) => {
                        self.write_u8(1);
                        self.write_expr(c);
                    }
                    None => self.write_u8(0),
                }
                match update {
                    Some(s) => {
                        self.write_u8(1);
                        self.write_stmt(s);
                    }
                    None => self.write_u8(0),
                }
                self.write_stmts(body);
                self.write_origin(*origin);
            }
            PreHirStmt::Label(s) => {
                self.write_u8(9);
                self.write_str(s);
            }
            PreHirStmt::Goto(s) => {
                self.write_u8(10);
                self.write_str(s);
            }
            PreHirStmt::Return(expr, origin) => {
                self.write_u8(11);
                match expr {
                    Some(e) => {
                        self.write_u8(1);
                        self.write_expr(e);
                    }
                    None => self.write_u8(0),
                }
                self.write_origin(*origin);
            }
            PreHirStmt::Break => self.write_u8(12),
            PreHirStmt::Continue => self.write_u8(13),
        }
    }

    fn write_binding(&mut self, binding: &PreHirBinding) {
        self.write_str(&binding.name);
        self.write_nir_type(&binding.ty);
        self.write_opt_str(binding.surface_type_name.as_deref());
        match binding.origin {
            Some(origin) => {
                self.write_u8(1);
                match origin {
                    NirBindingOrigin::ParamIndex(i) => {
                        self.write_u8(0);
                        self.write_usize(i);
                    }
                    NirBindingOrigin::StackOffset(o) => {
                        self.write_u8(1);
                        self.write_i64(o);
                    }
                    NirBindingOrigin::HomeSlot(o) => {
                        self.write_u8(2);
                        self.write_i64(o);
                    }
                    NirBindingOrigin::OutgoingArgSlot(o) => {
                        self.write_u8(3);
                        self.write_i64(o);
                    }
                    NirBindingOrigin::VaRegion => self.write_u8(4),
                    NirBindingOrigin::ReturnScaffold => self.write_u8(5),
                    NirBindingOrigin::DerivedFromStackOffset(o) => {
                        self.write_u8(6);
                        self.write_i64(o);
                    }
                    NirBindingOrigin::Temp => self.write_u8(7),
                    NirBindingOrigin::TempPreserved => self.write_u8(8),
                    NirBindingOrigin::EntryFloatRegister { position, bits } => {
                        self.write_u8(9);
                        self.write_usize(position);
                        self.write_usize(bits as usize);
                    }
                }
            }
            None => self.write_u8(0),
        }
        match &binding.initializer {
            Some(expr) => {
                self.write_u8(1);
                self.write_expr(expr);
            }
            None => self.write_u8(0),
        }
    }

    fn write_call_target(&mut self, target: &CallTargetRef) {
        match target.address {
            Some(addr) => {
                self.write_u8(1);
                self.write_u64(addr);
            }
            None => self.write_u8(0),
        }
        self.write_str(&target.symbol);
        self.write_u8(match target.provenance {
            CallTargetProvenance::Direct => 0,
            CallTargetProvenance::Import => 1,
            CallTargetProvenance::Export => 2,
            CallTargetProvenance::ExportThunkTarget => 3,
            CallTargetProvenance::Fact => 4,
            CallTargetProvenance::Global => 5,
            CallTargetProvenance::Intrinsic => 6,
            CallTargetProvenance::Reference => 7,
            CallTargetProvenance::IndirectCandidate => 8,
        });
        self.write_u8(match target.edge_kind {
            CallEdgeKind::Direct => 0,
            CallEdgeKind::Import => 1,
            CallEdgeKind::Reference => 2,
            CallEdgeKind::IndirectCandidate => 3,
        });
        self.write_u8(target.confidence);
    }

    fn write_call_summary(&mut self, summary: &CallSummary) {
        self.write_call_target(&summary.target);
        self.write_usize(summary.alias_addresses.len());
        for &alias in &summary.alias_addresses {
            self.write_u64(alias);
        }
        let proto = &summary.prototype;
        self.write_usize(proto.min_arity);
        self.write_usize(proto.max_arity);
        match proto.locked_exact_arity {
            Some(v) => {
                self.write_u8(1);
                self.write_usize(v);
            }
            None => self.write_u8(0),
        }
        match proto.variadic_fixed_arity {
            Some(v) => {
                self.write_u8(1);
                self.write_usize(v);
            }
            None => self.write_u8(0),
        }
        self.write_bool(proto.returns_void);
        self.write_nir_type(&proto.return_lattice);
        self.write_usize(proto.param_lattices.len());
        for p in &proto.param_lattices {
            self.write_nir_type(p);
        }
        self.write_usize(proto.param_surface_type_names.len());
        for name in &proto.param_surface_type_names {
            self.write_opt_str(name.as_deref());
        }
        self.write_usize(proto.param_pointer_contracts.len());
        for &b in &proto.param_pointer_contracts {
            self.write_bool(b);
        }
        self.write_u8(match proto.soundness {
            SummarySoundness::Pessimistic => 0,
            SummarySoundness::Optimistic => 1,
        });
        let eff = &summary.effect_summary;
        for opt in [eff.reads_memory, eff.writes_memory, eff.escapes_args] {
            match opt {
                Some(b) => {
                    self.write_u8(1);
                    self.write_bool(b);
                }
                None => self.write_u8(0),
            }
        }
        self.write_usize(eff.regions.len());
        for region in &eff.regions {
            self.write_u8(match region {
                MemoryEffectRegion::Stack => 0,
                MemoryEffectRegion::Aggregate => 1,
                MemoryEffectRegion::HeapLike => 2,
                MemoryEffectRegion::GlobalLike => 3,
                MemoryEffectRegion::Unknown => 4,
            });
        }
        self.write_u8(match eff.wrapper_class {
            WrapperClass::None => 0,
            WrapperClass::TailForwarder => 1,
            WrapperClass::ImportThunk => 2,
            WrapperClass::PureAdapter => 3,
        });
        match &eff.wrapper_of {
            Some(target) => {
                self.write_u8(1);
                self.write_call_target(target);
            }
            None => self.write_u8(0),
        }
        self.write_u8(eff.confidence);
    }

    fn finish(self) -> (u64, u64) {
        (self.0, self.1)
    }
}

fn prehir_function_fingerprint(func: &PreHirFunction) -> (u64, u64) {
    let mut h = FunctionFingerprintHasher::new();
    h.write_str(&func.name);
    h.write_usize(func.params.len());
    for param in &func.params {
        h.write_binding(param);
    }
    match func.variadic_fixed_arity {
        Some(v) => {
            h.write_u8(1);
            h.write_usize(v);
        }
        None => h.write_u8(0),
    }
    h.write_usize(func.locals.len());
    for local in &func.locals {
        h.write_binding(local);
    }
    h.write_nir_type(&func.return_type);
    h.write_opt_str(func.surface_return_type_name.as_deref());
    h.write_stmts(&func.body);
    h.write_u8(match func.calling_convention {
        CallingConvention::WindowsX64 => 0,
        CallingConvention::SystemVAmd64 => 1,
        CallingConvention::AArch64 => 2,
        CallingConvention::Arm32 => 3,
        CallingConvention::PowerPc32 => 4,
        CallingConvention::PowerPc64 => 5,
        CallingConvention::LoongArch32 => 6,
        CallingConvention::LoongArch64 => 7,
        CallingConvention::Mips32 => 8,
        CallingConvention::Mips64 => 9,
        CallingConvention::X86_32 => 10,
        CallingConvention::Generic => 11,
        CallingConvention::RiscV32 => 12,
        CallingConvention::RiscV64 => 13,
    });
    h.write_usize(func.int_param_offsets.len());
    for &off in &func.int_param_offsets {
        h.write_u64(off);
    }
    h.write_usize(func.float_param_offsets.len());
    for &off in &func.float_param_offsets {
        h.write_u64(off);
    }
    h.write_usize(func.float_param_regs.len());
    for slot_regs in &func.float_param_regs {
        h.write_usize(slot_regs.len());
        for reg in slot_regs {
            h.write_str(&reg.name);
            h.write_usize(reg.bits as usize);
        }
    }
    h.write_bool(func.float_shares_int_slots);
    let abi = &func.abi_register_names;
    for list in [
        &abi.preserved,
        &abi.stack_pointer,
        &abi.frame_pointer,
        &abi.return_values,
    ] {
        h.write_usize(list.len());
        for name in list {
            h.write_str(name);
        }
    }
    h.write_bool(func.is_64bit);
    h.write_bool(func.is_big_endian);
    h.write_bool(func.suppress_entry_register_params);
    h.write_usize(func.callee_observed_max_arity.len());
    for (k, &v) in &func.callee_observed_max_arity {
        h.write_str(k);
        h.write_usize(v);
    }
    h.write_usize(func.callee_summaries.len());
    for (k, summary) in func.callee_summaries.iter() {
        h.write_str(k);
        h.write_call_summary(summary);
    }
    h.finish()
}

/// `NirBuildStats::fixpoint_metrics` key of [`apply_type_signature_fixed_point`].
pub const TYPE_SIGNATURE_FIXPOINT_KEY: &str = "type_signature";

pub fn apply_type_signature_fixed_point(func: &mut PreHirFunction, diag: bool, perf: bool) {
    let mut interproc_signature_rounds = 0usize;
    let mut round_start_fp = prehir_function_fingerprint(func);
    let mut rounds = 0usize;
    // Running out of rounds without breaking means the cap stopped the loop.
    let mut termination = FixpointTermination::RoundCapHit;
    for round in 0..TYPE_SIGNATURE_FIXED_POINT_MAX_ROUNDS {
        rounds = round + 1;
        let (before_stmts, before_locals) = if perf { hir_shape(func) } else { (0, 0) };
        let round_start = if perf { Some(Instant::now()) } else { None };

        // The four passes can undo one another inside a round -- one widens a
        // binding, a later one narrows it back -- and then each reports a
        // change although the round ends where it began. On the full benchmark
        // dataset 90% of rounds did, so almost every fixed point ran to its
        // cap. The passes read nothing but `func`, so a round that returns to
        // its starting state would repeat itself identically: stop there.
        let def_changed = run_pass_logged(func, "type_inference", perf, apply_type_inference_pass);
        let callsite_changed = run_pass_logged(
            func,
            "callsite_type_prop",
            perf,
            apply_callsite_type_prop_pass,
        );
        let use_changed = run_pass_logged(
            func,
            "use_driven_type_infer",
            perf,
            apply_use_driven_type_infer_pass,
        );
        let constraint_changed = run_pass_logged(
            func,
            "type_constraint_prop",
            perf,
            apply_type_constraint_propagation,
        );
        let round_changed = def_changed || callsite_changed || use_changed || constraint_changed;

        if callsite_changed {
            interproc_signature_rounds += 1;
        }

        if diag {
            eprintln!(
                "[DIAG] normalize type-fp: {} round={} def_changed={} callsite_changed={} use_changed={} constraint_changed={}",
                func.name,
                round + 1,
                def_changed,
                callsite_changed,
                use_changed,
                constraint_changed,
            );
        }

        if let Some(start) = round_start {
            let (after_stmts, after_locals) = hir_shape(func);
            eprintln!(
                "[PERF] normalize type-fp-round: fn={} round={} changed={} elapsed_ms={:.3} stmts={}=>{} locals={}=>{}",
                func.name,
                round + 1,
                round_changed,
                start.elapsed().as_secs_f64() * 1000.0,
                before_stmts,
                after_stmts,
                before_locals,
                after_locals,
            );
        }

        if !round_changed {
            termination = FixpointTermination::Converged;
            break;
        }
        let next_fp = prehir_function_fingerprint(func);
        if next_fp == round_start_fp {
            termination = FixpointTermination::Cycle;
            break;
        }
        round_start_fp = next_fp;
    }
    wave_stats::add_fixpoint_run(TYPE_SIGNATURE_FIXPOINT_KEY, rounds, termination);

    if interproc_signature_rounds > 0 {
        wave_stats::add_interproc_constraint_rounds(interproc_signature_rounds);
    }
}

pub fn normalize_function_body(body: &mut Vec<PreHirStmt>) {
    cleanup_stmt_list(body, "<body>", 0);
}

/// What a call or a store through a pointer can change with no assignment to
/// its name: the exposed locals, and the file-scope storage when the context
/// asks for it.
fn names_memory_may_change(func: &PreHirFunction) -> HashSet<String> {
    let mut names = crate::analysis::exposure::exposed_locals(func);
    names.extend(super::storage_calls_change(&func.body));
    names
}

pub fn cleanup_func_stmt_list(func: &mut PreHirFunction) {
    let preserved_temps = preserved_materialization_names(&func.locals);
    // Scale round_limit by body size: large bodies (>500 stmts) converge in
    // fewer useful rounds; extra iterations mostly rescan unchanged trees.
    let stmt_count = count_hir_stmts(&func.body);
    let round_limit = if stmt_count > 500 { 6 } else { 16 };
    let mut global_refs = crate::cleanup::utils::collect_referenced_labels(&func.body);
    PROTECTED_LSDA_LABELS.with(|protected| {
        global_refs.extend(protected.borrow().iter().cloned());
    });
    let defined_labels: HashSet<String> = crate::cleanup::utils::collect_defined_labels(&func.body)
        .into_iter()
        .collect();
    let address_taken = names_memory_may_change(func);
    let binding_types = binding_type_map(func);
    cleanup_stmt_list_with_options_and_preserved(
        &mut func.body,
        &func.name,
        0,
        CleanupStmtOptions {
            include_boundary_labels: true,
            round_limit,
            binding_types: Some(&binding_types),
            return_values: &func.abi_register_names.return_values,
        },
        &preserved_temps,
        Some(&global_refs),
        Some(&defined_labels),
        &address_taken,
    );
}

fn contains_call_expr(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { .. } => true,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => contains_call_expr(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => contains_call_expr(lhs) || contains_call_expr(rhs),
        PreHirExpr::Index { base, index, .. } => {
            contains_call_expr(base) || contains_call_expr(index)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            contains_call_expr(cond)
                || contains_call_expr(then_expr)
                || contains_call_expr(else_expr)
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
    }
}

fn contains_call_lvalue(lhs: &PreHirLValue) -> bool {
    match lhs {
        PreHirLValue::Var(_) => false,
        PreHirLValue::Deref { ptr, .. } => contains_call_expr(ptr),
        PreHirLValue::Index { base, index, .. } => {
            contains_call_expr(base) || contains_call_expr(index)
        }
        PreHirLValue::FieldAccess { base, .. } => contains_call_expr(base),
    }
}

fn contains_call_stmt(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => contains_call_lvalue(lhs) || contains_call_expr(rhs),
        PreHirStmt::VaStart { va_list, .. } | PreHirStmt::Expr(va_list, _) => {
            contains_call_expr(va_list)
        }
        PreHirStmt::Block(stmts)
        | PreHirStmt::While { body: stmts, .. }
        | PreHirStmt::DoWhile { body: stmts, .. } => contains_call_stmts(stmts),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            contains_call_expr(cond)
                || contains_call_stmts(then_body)
                || contains_call_stmts(else_body)
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref().is_some_and(contains_call_stmt)
                || cond.as_ref().is_some_and(contains_call_expr)
                || update.as_deref().is_some_and(contains_call_stmt)
                || contains_call_stmts(body)
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            contains_call_expr(expr)
                || cases.iter().any(|case| contains_call_stmts(&case.body))
                || contains_call_stmts(default)
        }
        PreHirStmt::Return(Some(expr), _) => contains_call_expr(expr),
        PreHirStmt::Return(None, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => false,
    }
}

pub fn body_contains_popcount_call(body: &[PreHirStmt]) -> bool {
    body.iter().any(stmt_contains_popcount_call)
}

fn stmt_contains_popcount_call(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            lvalue_contains_popcount_call(lhs) || expr_contains_popcount_call(rhs)
        }
        PreHirStmt::VaStart { va_list, .. } | PreHirStmt::Expr(va_list, _) => {
            expr_contains_popcount_call(va_list)
        }
        PreHirStmt::Block(stmts)
        | PreHirStmt::While { body: stmts, .. }
        | PreHirStmt::DoWhile { body: stmts, .. } => stmts.iter().any(stmt_contains_popcount_call),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_contains_popcount_call(cond)
                || then_body.iter().any(stmt_contains_popcount_call)
                || else_body.iter().any(stmt_contains_popcount_call)
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref().is_some_and(stmt_contains_popcount_call)
                || cond.as_ref().is_some_and(expr_contains_popcount_call)
                || update.as_deref().is_some_and(stmt_contains_popcount_call)
                || body.iter().any(stmt_contains_popcount_call)
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_contains_popcount_call(expr)
                || cases
                    .iter()
                    .any(|case| case.body.iter().any(stmt_contains_popcount_call))
                || default.iter().any(stmt_contains_popcount_call)
        }
        PreHirStmt::Return(Some(expr), _) => expr_contains_popcount_call(expr),
        PreHirStmt::Return(None, _)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => false,
    }
}

fn lvalue_contains_popcount_call(lhs: &PreHirLValue) -> bool {
    match lhs {
        PreHirLValue::Var(_) => false,
        PreHirLValue::Deref { ptr, .. } => expr_contains_popcount_call(ptr),
        PreHirLValue::Index { base, index, .. } => {
            expr_contains_popcount_call(base) || expr_contains_popcount_call(index)
        }
        PreHirLValue::FieldAccess { base, .. } => expr_contains_popcount_call(base),
    }
}

fn expr_contains_popcount_call(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { target, args, .. } => {
            target == "__popcount" || args.iter().any(expr_contains_popcount_call)
        }
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. } => expr_contains_popcount_call(inner),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            expr_contains_popcount_call(lhs) || expr_contains_popcount_call(rhs)
        }
        PreHirExpr::Index { base, index, .. } => {
            expr_contains_popcount_call(base) || expr_contains_popcount_call(index)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_contains_popcount_call(cond)
                || expr_contains_popcount_call(then_expr)
                || expr_contains_popcount_call(else_expr)
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => false,
    }
}

pub fn contains_call_stmts(stmts: &[PreHirStmt]) -> bool {
    stmts.iter().any(contains_call_stmt)
}

use super::context::PROTECTED_LSDA_LABELS;
use crate::HashMap;

pub fn normalize_hir_function(func: &mut PreHirFunction) {
    normalize_hir_function_with_facts(func, None);
}

pub fn normalize_hir_function_with_facts(
    func: &mut PreHirFunction,
    decomp_facts: Option<&mut dyn DecompFacts>,
) {
    super::groups::run_normalize_pipeline(
        func,
        normalize_diag_enabled(),
        normalize_perf_enabled(),
        decomp_facts,
    );
}

pub fn is_large_hir_function(func: &PreHirFunction) -> bool {
    count_hir_stmts(&func.body) > 220 || func.locals.len() > 160
}

fn count_hir_stmts(stmts: &[PreHirStmt]) -> usize {
    fn count_stmt(stmt: &PreHirStmt) -> usize {
        match stmt {
            PreHirStmt::Block(stmts)
            | PreHirStmt::While { body: stmts, .. }
            | PreHirStmt::DoWhile { body: stmts, .. } => 1 + count_hir_stmts(stmts),
            PreHirStmt::Switch { cases, default, .. } => {
                1 + cases
                    .iter()
                    .map(|case| count_hir_stmts(&case.body))
                    .sum::<usize>()
                    + count_hir_stmts(default)
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => 1 + count_hir_stmts(then_body) + count_hir_stmts(else_body),
            _ => 1,
        }
    }

    stmts.iter().map(count_stmt).sum()
}

pub fn hir_shape(func: &PreHirFunction) -> (usize, usize) {
    (count_hir_stmts(&func.body), func.locals.len())
}

fn body_exceeds_early_cleanup_budget(body: &[PreHirStmt]) -> bool {
    count_hir_stmts(body) > EARLY_CLEANUP_BLOCK_STMT_LIMIT
        || count_hir_blocks(body) > EARLY_CLEANUP_BLOCK_BLOCK_LIMIT
}

#[derive(Debug, Clone, Copy)]
pub struct JumpResolverAdmission {
    pub eligible: bool,
    pub candidate_scoped: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct SccpAdmissionSummary {
    pub eligible: bool,
}

pub fn jump_resolver_admission(body: &[PreHirStmt]) -> JumpResolverAdmission {
    if !body_exceeds_early_cleanup_budget(body) {
        return JumpResolverAdmission {
            eligible: true,
            candidate_scoped: false,
        };
    }
    let candidate_count = jump_resolver_candidate_count(body);
    JumpResolverAdmission {
        eligible: candidate_count > 0 && candidate_count <= 16,
        candidate_scoped: candidate_count > 0 && candidate_count <= 16,
    }
}

pub fn sccp_admission_summary(body: &[PreHirStmt]) -> SccpAdmissionSummary {
    let has_control_seed = body_has_sccp_control_seed(body);
    let has_const_seed = body_has_sccp_const_seed(body);
    SccpAdmissionSummary {
        eligible: has_control_seed && has_const_seed,
    }
}

pub fn memory_fact_prefilter_allows_full(func: &PreHirFunction) -> bool {
    func.params
        .iter()
        .chain(func.locals.iter())
        .any(|binding| matches!(binding.ty, NirType::Ptr(_)))
        || body_has_memory_surface_interest(&func.body)
}

fn body_has_sccp_control_seed(body: &[PreHirStmt]) -> bool {
    body.iter().any(stmt_has_sccp_control_seed)
}

fn stmt_has_sccp_control_seed(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::If { .. } | PreHirStmt::Switch { .. } => true,
        PreHirStmt::Block(body) => body_has_sccp_control_seed(body),
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            expr_contains_const(cond) || body_has_sccp_control_seed(body)
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref().is_some_and(stmt_has_sccp_const_seed)
                || cond.as_ref().is_some_and(expr_contains_const)
                || update.as_deref().is_some_and(stmt_has_sccp_const_seed)
                || body_has_sccp_control_seed(body)
        }
        _ => false,
    }
}

fn body_has_sccp_const_seed(body: &[PreHirStmt]) -> bool {
    body.iter().any(stmt_has_sccp_const_seed)
}

fn stmt_has_sccp_const_seed(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign { rhs, .. }
        | PreHirStmt::Expr(rhs, _)
        | PreHirStmt::Return(Some(rhs), _) => expr_contains_const(rhs),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_contains_const(cond)
                || body_has_sccp_const_seed(then_body)
                || body_has_sccp_const_seed(else_body)
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_contains_const(expr)
                || cases
                    .iter()
                    .any(|case| body_has_sccp_const_seed(&case.body))
                || body_has_sccp_const_seed(default)
        }
        PreHirStmt::Block(body) => body_has_sccp_const_seed(body),
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            expr_contains_const(cond) || body_has_sccp_const_seed(body)
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref().is_some_and(stmt_has_sccp_const_seed)
                || cond.as_ref().is_some_and(expr_contains_const)
                || update.as_deref().is_some_and(stmt_has_sccp_const_seed)
                || body_has_sccp_const_seed(body)
        }
        PreHirStmt::VaStart { .. }
        | PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_) => false,
    }
}

fn body_has_memory_surface_interest(body: &[PreHirStmt]) -> bool {
    body.iter().any(stmt_has_memory_surface_interest)
}

fn stmt_has_memory_surface_interest(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            lvalue_has_memory_surface_interest(lhs) || expr_has_memory_surface_interest(rhs)
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
            expr_has_memory_surface_interest(expr)
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            expr_has_memory_surface_interest(cond)
                || body_has_memory_surface_interest(then_body)
                || body_has_memory_surface_interest(else_body)
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            expr_has_memory_surface_interest(expr)
                || cases
                    .iter()
                    .any(|case| body_has_memory_surface_interest(&case.body))
                || body_has_memory_surface_interest(default)
        }
        PreHirStmt::Block(body) => body_has_memory_surface_interest(body),
        PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
            expr_has_memory_surface_interest(cond) || body_has_memory_surface_interest(body)
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_deref()
                .is_some_and(stmt_has_memory_surface_interest)
                || cond.as_ref().is_some_and(expr_has_memory_surface_interest)
                || update
                    .as_deref()
                    .is_some_and(stmt_has_memory_surface_interest)
                || body_has_memory_surface_interest(body)
        }
        PreHirStmt::VaStart { .. }
        | PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_) => false,
    }
}

fn lvalue_has_memory_surface_interest(lhs: &PreHirLValue) -> bool {
    match lhs {
        PreHirLValue::Var(_) => false,
        PreHirLValue::Deref { ptr, .. } => {
            let _ = ptr;
            true
        }
        PreHirLValue::Index { base, index, .. } => {
            let _ = (base, index);
            true
        }
        PreHirLValue::FieldAccess { base, .. } => {
            let _ = base;
            true
        }
    }
}

fn expr_has_memory_surface_interest(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Const(_, _)
        | PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => false,
        PreHirExpr::Load { ptr, .. } => {
            let _ = ptr;
            true
        }
        PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
            let _ = base;
            true
        }
        PreHirExpr::Index { base, index, .. } => {
            let _ = (base, index);
            true
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => expr_has_memory_surface_interest(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            expr_has_memory_surface_interest(lhs) || expr_has_memory_surface_interest(rhs)
        }
        PreHirExpr::Call { args, .. } => args.iter().any(expr_has_memory_surface_interest),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_has_memory_surface_interest(cond)
                || expr_has_memory_surface_interest(then_expr)
                || expr_has_memory_surface_interest(else_expr)
        }
    }
}

fn expr_contains_const(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Const(_, _) => true,
        PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) => {
            false
        }
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => expr_contains_const(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_contains_const(lhs) || expr_contains_const(rhs),
        PreHirExpr::Call { args, .. } => args.iter().any(expr_contains_const),
        PreHirExpr::Index { base, index, .. } => {
            expr_contains_const(base) || expr_contains_const(index)
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_contains_const(cond)
                || expr_contains_const(then_expr)
                || expr_contains_const(else_expr)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // prelude via parent

    fn empty_func() -> PreHirFunction {
        PreHirFunction {
            variadic_fixed_arity: None,
            name: "admission".to_string(),
            params: Vec::new(),
            locals: Vec::new(),
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body: Vec::new(),
            calling_convention: Default::default(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            abi_register_names: Default::default(),
            is_64bit: true,
            is_big_endian: false,
            suppress_entry_register_params: false,
            callee_observed_max_arity: Default::default(),
            callee_summaries: Default::default(),
        }
    }

    #[test]
    fn sccp_admission_rejects_linear_body_without_control_seed() {
        let body = vec![PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("xVar0".to_string()),
            rhs: PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            ),
        }];
        assert!(!sccp_admission_summary(&body).eligible);
    }

    #[test]
    fn sccp_admission_accepts_if_with_const_guard() {
        let body = vec![PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Binary {
                op: PreHirBinaryOp::Eq,
                lhs: Box::new(PreHirExpr::Var("uVar0".to_string())),
                rhs: Box::new(PreHirExpr::Const(
                    1,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                )),
                ty: NirType::Bool,
            },
            then_body: vec![PreHirStmt::Return(None, Default::default())].into(),
            else_body: Vec::new().into(),
        }];
        assert!(sccp_admission_summary(&body).eligible);
    }

    #[test]
    fn memory_fact_prefilter_rejects_non_pointer_function() {
        let mut func = empty_func();
        func.body.push(PreHirStmt::Return(None, Default::default()));
        assert!(!memory_fact_prefilter_allows_full(&func));
    }

    #[test]
    fn memory_fact_prefilter_accepts_pointer_param() {
        let mut func = empty_func();
        func.params.push(PreHirBinding {
            name: "param_1".to_string(),
            ty: NirType::Ptr(Box::new(NirType::Unknown)),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        });
        assert!(memory_fact_prefilter_allows_full(&func));
    }

    #[test]
    fn type_fixed_point_keeps_pointer_add_offset_parameter_scalar() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let ptr_ty = NirType::Ptr(Box::new(u8_ty.clone()));
        let binding = |name: &str, ty: NirType, origin| PreHirBinding {
            name: name.to_string(),
            ty,
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        };
        let mut func = empty_func();
        func.params = vec![
            binding("base", ptr_ty.clone(), NirBindingOrigin::ParamIndex(0)),
            binding("offset", ptr_ty.clone(), NirBindingOrigin::ParamIndex(1)),
        ];
        func.locals = vec![
            binding("end", ptr_ty.clone(), NirBindingOrigin::Temp),
            binding("value", u8_ty.clone(), NirBindingOrigin::Temp),
        ];
        func.body = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("end".into()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("offset".into())),
                    rhs: Box::new(PreHirExpr::Cast {
                        ty: u64_ty.clone(),
                        expr: Box::new(PreHirExpr::Var("base".into())),
                    }),
                    ty: u64_ty,
                },
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("value".into()),
                rhs: PreHirExpr::Load {
                    ptr: Box::new(PreHirExpr::Var("base".into())),
                    ty: u8_ty,
                },
            },
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Ne,
                    lhs: Box::new(PreHirExpr::Var("end".into())),
                    rhs: Box::new(PreHirExpr::Var("base".into())),
                    ty: NirType::Bool,
                },
                then_body: Vec::new().into(),
                else_body: Vec::new().into(),
            },
        ];

        apply_type_signature_fixed_point(&mut func, false, false);

        assert!(matches!(func.params[0].ty, NirType::Ptr(_)));
        assert_eq!(
            func.params[1].ty,
            NirType::Int {
                bits: 64,
                signed: false,
            }
        );
    }

    #[test]
    fn type_fixed_point_keeps_aliased_pointer_add_offset_parameter_scalar() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let ptr_ty = NirType::Ptr(Box::new(u8_ty.clone()));
        let binding = |name: &str, ty: NirType, origin| PreHirBinding {
            name: name.to_string(),
            ty,
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        };
        let mut func = empty_func();
        func.params = vec![
            binding("base", ptr_ty.clone(), NirBindingOrigin::ParamIndex(0)),
            binding("offset", ptr_ty.clone(), NirBindingOrigin::ParamIndex(1)),
        ];
        func.locals = vec![
            binding("cursor", ptr_ty.clone(), NirBindingOrigin::Temp),
            binding("end", ptr_ty.clone(), NirBindingOrigin::Temp),
            binding("value", u8_ty.clone(), NirBindingOrigin::Temp),
        ];
        func.body = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("end".into()),
                rhs: PreHirExpr::Var("offset".into()),
            },
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("offset".into()),
                then_body: vec![
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("cursor".into()),
                        rhs: PreHirExpr::Var("base".into()),
                    },
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("end".into()),
                        rhs: PreHirExpr::Binary {
                            op: PreHirBinaryOp::Add,
                            lhs: Box::new(PreHirExpr::Var("offset".into())),
                            rhs: Box::new(PreHirExpr::Cast {
                                ty: u64_ty.clone(),
                                expr: Box::new(PreHirExpr::Var("cursor".into())),
                            }),
                            ty: u64_ty,
                        },
                    },
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("value".into()),
                        rhs: PreHirExpr::Load {
                            ptr: Box::new(PreHirExpr::Var("cursor".into())),
                            ty: u8_ty,
                        },
                    },
                ]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Ne,
                    lhs: Box::new(PreHirExpr::Var("end".into())),
                    rhs: Box::new(PreHirExpr::Var("cursor".into())),
                    ty: NirType::Bool,
                },
                then_body: Vec::new().into(),
                else_body: Vec::new().into(),
            },
        ];

        apply_type_signature_fixed_point(&mut func, false, false);

        assert!(matches!(func.params[0].ty, NirType::Ptr(_)));
        assert_eq!(
            func.params[1].ty,
            NirType::Int {
                bits: 64,
                signed: false,
            }
        );
    }

    #[test]
    fn cleanup_func_stmt_list_keeps_protected_lsda_landing_pad() {
        let mut func = empty_func();
        func.body = vec![
            PreHirStmt::Return(
                Some(PreHirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                )),
                Default::default(),
            ),
            PreHirStmt::Label("landing_pad".to_string()),
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("cleanup".to_string()),
                rhs: PreHirExpr::Const(
                    1,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                ),
            },
            PreHirStmt::Return(None, Default::default()),
        ];

        PROTECTED_LSDA_LABELS.with(|protected| {
            protected.borrow_mut().insert("landing_pad".to_string());
        });
        cleanup_func_stmt_list(&mut func);
        PROTECTED_LSDA_LABELS.with(|protected| {
            protected.borrow_mut().clear();
        });

        assert!(
            func.body
                .iter()
                .any(|s| matches!(s, PreHirStmt::Label(l) if l == "landing_pad")),
            "protected LSDA landing pad label was dropped by cleanup_func_stmt_list: {:#?}",
            func.body
        );
    }

    /// `p` points at `a` only through a binding initializer, and the loop body
    /// never mentions `&a`. The condexe pass runs on that body before the top
    /// list, so the driver must hand it the function's address-taken set:
    /// `if (a) { *p = 0; h(); g(); }` would skip `g()` after `*p = 0` cleared `a`.
    #[test]
    fn cleanup_func_stmt_list_gives_nested_condexe_the_function_address_taken_set() {
        let u32_ty = || NirType::Int {
            bits: 32,
            signed: false,
        };
        let call = |target: &str| {
            PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: target.to_string(),
                    args: Vec::new(),
                    ty: u32_ty(),
                },
                Default::default(),
            )
        };
        let guard = |body: Vec<PreHirStmt>| PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("a".to_string()),
            then_body: body.into(),
            else_body: Vec::new().into(),
        };
        let mut func = empty_func();
        func.locals = vec![PreHirBinding {
            name: "p".to_string(),
            ty: u32_ty(),
            surface_type_name: None,
            origin: None,
            initializer: Some(PreHirExpr::AddressOfLocal("a".to_string())),
        }];
        func.body = vec![PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Var("c".to_string()),
            body: vec![
                guard(vec![
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Deref {
                            ptr: Box::new(PreHirExpr::Var("p".to_string())),
                            ty: u32_ty(),
                        },
                        rhs: PreHirExpr::Const(0, u32_ty()),
                    },
                    call("h"),
                ]),
                guard(vec![call("g")]),
            ]
            .into(),
        }];

        cleanup_func_stmt_list(&mut func);

        let PreHirStmt::While { body, .. } = &func.body[0] else {
            panic!("loop lost: {:#?}", func.body);
        };
        assert_eq!(body.len(), 2, "the two guards were merged: {body:#?}");
    }

    /// A copy made inside one branch and read again after the branch: the
    /// later read keeps the copy alive, so it must not be folded into the
    /// branch's own condition and deleted.
    #[test]
    fn cleanup_keeps_a_copy_read_after_its_enclosing_branch() {
        let u8_ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let at_least_24 = || PreHirExpr::Binary {
            op: PreHirBinaryOp::Le,
            lhs: Box::new(PreHirExpr::Const(24, u8_ty.clone())),
            rhs: Box::new(PreHirExpr::Var("xVar16".into())),
            ty: NirType::Bool,
        };
        let mut func = empty_func();
        func.body = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("param_1".into()),
                then_body: vec![
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("xVar16".into()),
                        rhs: PreHirExpr::Cast {
                            ty: u8_ty.clone(),
                            expr: Box::new(PreHirExpr::Var("param_2".into())),
                        },
                    },
                    PreHirStmt::If {
                        origin: Default::default(),
                        cond: at_least_24(),
                        then_body: vec![PreHirStmt::Assign {
                            origin: Default::default(),
                            lhs: PreHirLValue::Var("a".into()),
                            rhs: PreHirExpr::Const(1, u32_ty.clone()),
                        }]
                        .into(),
                        else_body: vec![PreHirStmt::Assign {
                            origin: Default::default(),
                            lhs: PreHirLValue::Var("b".into()),
                            rhs: PreHirExpr::Const(2, u32_ty.clone()),
                        }]
                        .into(),
                    },
                ]
                .into(),
                else_body: vec![PreHirStmt::Return(
                    Some(PreHirExpr::Const(0, u32_ty.clone())),
                    Default::default(),
                )]
                .into(),
            },
            PreHirStmt::Return(
                Some(PreHirExpr::Select {
                    cond: Box::new(at_least_24()),
                    then_expr: Box::new(PreHirExpr::Var("a".into())),
                    else_expr: Box::new(PreHirExpr::Var("b".into())),
                    ty: u32_ty,
                }),
                Default::default(),
            ),
        ];

        cleanup_func_stmt_list(&mut func);

        let printed = format!("{:?}", func.body);
        assert!(
            printed.contains("Assign { lhs: Var(\"xVar16\")"),
            "the copy read after its branch was deleted: {printed}"
        );
    }
}

pub fn run_cleanup_block<F>(
    func: &mut PreHirFunction,
    pass_name: &str,
    perf: bool,
    mut block: F,
) -> bool
where
    F: FnMut(&mut PreHirFunction),
{
    if body_exceeds_early_cleanup_budget(&func.body) {
        wave_stats::add_cleanup_budget_skips(1);
        return false;
    }

    run_pass_logged(func, pass_name, perf, |f| {
        let (before_stmts, before_locals) = hir_shape(f);
        block(f);
        let (after_stmts, after_locals) = hir_shape(f);
        before_stmts != after_stmts || before_locals != after_locals
    })
}

pub fn run_cleanup_family_passes(
    func: &mut PreHirFunction,
    stage: &str,
    perf: bool,
    budget: PassBudget,
) -> bool {
    let mut changed = false;
    let body_stmt_count = count_hir_stmts(&func.body);
    let body_block_count = count_hir_blocks(&func.body);
    let within_body_budget = budget.allows_body_cleanup(body_stmt_count, body_block_count);

    if has_binding_initializers(&func.locals) {
        wave_stats::add_cleanup_family_binding_init(1);
        changed |= run_pass_logged(func, &format!("cleanup_binding_init_{stage}"), perf, |f| {
            let before = collect_initializer_fingerprints(&f.locals);
            normalize_binding_initializers(&mut f.locals);
            before != collect_initializer_fingerprints(&f.locals)
        });
        if within_body_budget {
            changed |= run_pass_logged(
                func,
                &format!("cleanup_pointer_alias_binding_{stage}"),
                perf,
                collapse_trivial_pointer_alias_bindings,
            );
        }
    } else {
        wave_stats::add_cleanup_budget_skips(1);
    }

    if !func.body.is_empty() {
        wave_stats::add_cleanup_family_stmt_canonical(1);
        if body_has_conditional_return_shapes(&func.body) {
            changed |= run_pass_logged(
                func,
                &format!("cleanup_stmt_fold_conditional_return_{stage}"),
                perf,
                |f| collapse_redundant_conditional_returns_recursive(&mut f.body),
            );
        }
        if within_body_budget && body_needs_stmt_fold_cleanup(&func.body) {
            wave_stats::add_cleanup_stmt_fold(1);
            changed |= run_pass_logged(func, &format!("cleanup_stmt_fold_{stage}"), perf, |f| {
                let before = hir_shape(f);
                let address_taken = names_memory_may_change(f);
                let binding_types = binding_type_map(f);
                cleanup_stmt_list_with_options(
                    &mut f.body,
                    &f.name,
                    0,
                    CleanupStmtOptions {
                        include_boundary_labels: false,
                        round_limit: budget.round_limit,
                        binding_types: Some(&binding_types),
                        return_values: &f.abi_register_names.return_values,
                    },
                    &address_taken,
                );
                before != hir_shape(f)
            });
        } else if body_needs_stmt_fold_cleanup(&func.body) {
            wave_stats::add_cleanup_budget_skips(1);
        }

        if within_body_budget {
            changed |= run_pass_logged(
                func,
                &format!("strip_redundant_assign_casts_{stage}"),
                perf,
                strip_redundant_assign_casts,
            );
        }

        if body_has_boundary_label_shapes(&func.body) {
            wave_stats::add_cleanup_boundary_label(1);
            changed |= run_pass_logged(
                func,
                &format!("cleanup_boundary_label_{stage}"),
                perf,
                |f| {
                    let mut global_refs = crate::cleanup::utils::collect_referenced_labels(&f.body);
                    PROTECTED_LSDA_LABELS.with(|protected| {
                        global_refs.extend(protected.borrow().iter().cloned());
                    });
                    cleanup_boundary_labels_recursive(&mut f.body, &global_refs)
                },
            );
        } else {
            wave_stats::add_cleanup_budget_skips(1);
        }

        if within_body_budget && body_has_loopish_shapes(&func.body) {
            wave_stats::add_cleanup_loopish_rewrite(1);
            changed |= run_pass_logged(
                func,
                &format!("cleanup_loopish_rewrite_{stage}"),
                perf,
                |f| apply_for_loop_folding(&mut f.body),
            );
        } else if body_has_loopish_shapes(&func.body) {
            wave_stats::add_cleanup_budget_skips(1);
        }
    } else {
        wave_stats::add_cleanup_budget_skips(1);
    }

    if !func.locals.is_empty() && within_body_budget {
        wave_stats::add_cleanup_family_dead_binding(1);
        changed |= run_pass_logged(func, &format!("cleanup_dead_binding_{stage}"), perf, |f| {
            let before = hir_shape(f);
            eliminate_dead_local_clobber_assigns(f);
            apply_wide_dead_assignment_pass(f);
            prune_unused_temp_bindings(f);
            prune_unused_dead_local_bindings(f);
            before != hir_shape(f)
        });
    } else if !func.locals.is_empty() {
        wave_stats::add_cleanup_budget_skips(1);
    }

    changed
}

pub fn run_pass_logged<F>(
    func: &mut PreHirFunction,
    pass_name: &str,
    perf: bool,
    pass_fn: F,
) -> bool
where
    F: FnOnce(&mut PreHirFunction) -> bool,
{
    let _span = debug_span!("normalize_pass", fn_name = %func.name, pass = pass_name).entered();

    let (before_stmts, before_locals) = hir_shape(func);
    let start = Instant::now();
    let changed = pass_fn(func);
    let (after_stmts, after_locals) = hir_shape(func);
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    if fission_midend_prehir::action_pipeline::norm_trace_enabled() {
        // The locals some path reads before a write: a name that first shows
        // up at a pass had its definition dropped there or just before.
        let entry = crate::analysis::entry_values::names_reading_entry_values(&func.body);
        let mut undefined: Vec<&str> = func
            .locals
            .iter()
            .filter(|local| local.initializer.is_none() && entry.contains(&local.name))
            .map(|local| local.name.as_str())
            .collect();
        undefined.sort_unstable();
        eprintln!(
            "[NORM_TRACE] fn={} pass={} changed={} hash={:016x} undefined={undefined:?}",
            func.name,
            pass_name,
            changed,
            fission_midend_prehir::action_pipeline::norm_trace_hash(func)
        );
    }
    fission_midend_core::wave_stats::add_pass_metric(
        pass_name,
        elapsed_ms,
        changed,
        before_stmts,
        after_stmts,
        before_locals,
        after_locals,
    );

    debug!(
        changed,
        elapsed_ms,
        stmts_reduced = (before_stmts as isize - after_stmts as isize),
        locals_reduced = (before_locals as isize - after_locals as isize),
        "pass completed"
    );

    if perf {
        eprintln!(
            "[PERF] normalize pass: fn={} pass={} changed={} elapsed_ms={:.3} stmts={}=>{} locals={}=>{}",
            func.name,
            pass_name,
            changed,
            elapsed_ms,
            before_stmts,
            after_stmts,
            before_locals,
            after_locals,
        );
    }
    changed
}

pub fn run_pass_logged_fn<F>(
    func: &mut PreHirFunction,
    pass_name: &str,
    perf: bool,
    pass_fn: F,
) -> bool
where
    F: FnOnce(&mut PreHirFunction) -> bool,
{
    run_pass_logged(func, pass_name, perf, pass_fn)
}

fn has_binding_initializers(bindings: &[PreHirBinding]) -> bool {
    bindings.iter().any(|binding| binding.initializer.is_some())
}

fn collect_initializer_fingerprints(bindings: &[PreHirBinding]) -> Vec<(String, Option<String>)> {
    bindings
        .iter()
        .map(|binding| {
            (
                binding.name.clone(),
                binding.initializer.as_ref().map(format_expr_key),
            )
        })
        .collect()
}

pub fn body_has_loopish_shapes(stmts: &[PreHirStmt]) -> bool {
    for stmt in stmts {
        match stmt {
            PreHirStmt::While { .. } | PreHirStmt::DoWhile { .. } | PreHirStmt::For { .. } => {
                return true;
            }
            PreHirStmt::Block(body) => {
                if body_has_loopish_shapes(body) {
                    return true;
                }
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                if body_has_loopish_shapes(then_body) || body_has_loopish_shapes(else_body) {
                    return true;
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                if cases.iter().any(|case| body_has_loopish_shapes(&case.body))
                    || body_has_loopish_shapes(default)
                {
                    return true;
                }
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
    false
}

fn body_has_boundary_label_shapes(stmts: &[PreHirStmt]) -> bool {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Label(_) | PreHirStmt::Goto(_) => return true,
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                if body_has_boundary_label_shapes(body) {
                    return true;
                }
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                if body_has_boundary_label_shapes(then_body)
                    || body_has_boundary_label_shapes(else_body)
                {
                    return true;
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                if cases
                    .iter()
                    .any(|case| body_has_boundary_label_shapes(&case.body))
                    || body_has_boundary_label_shapes(default)
                {
                    return true;
                }
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
    false
}

fn body_has_conditional_return_shapes(stmts: &[PreHirStmt]) -> bool {
    for stmt in stmts {
        match stmt {
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                let then_ret = then_body
                    .last()
                    .is_some_and(|stmt| matches!(stmt, PreHirStmt::Return(_, _)));
                let else_ret = else_body
                    .last()
                    .is_some_and(|stmt| matches!(stmt, PreHirStmt::Return(_, _)));
                if (then_ret && else_ret)
                    || body_has_conditional_return_shapes(then_body)
                    || body_has_conditional_return_shapes(else_body)
                {
                    return true;
                }
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                if body_has_conditional_return_shapes(body) {
                    return true;
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                if cases
                    .iter()
                    .any(|case| body_has_conditional_return_shapes(&case.body))
                    || body_has_conditional_return_shapes(default)
                {
                    return true;
                }
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
    false
}

fn body_needs_stmt_fold_cleanup(stmts: &[PreHirStmt]) -> bool {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } if looks_like_trivial_temp_name(name) => return true,
            PreHirStmt::Return(Some(PreHirExpr::Var(name)), _)
                if looks_like_trivial_temp_name(name) =>
            {
                return true;
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                if matches!(cond, PreHirExpr::Const(_, _))
                    || then_body.is_empty()
                    || else_body.is_empty()
                    || body_needs_stmt_fold_cleanup(then_body)
                    || body_needs_stmt_fold_cleanup(else_body)
                {
                    return true;
                }
            }
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                if body_needs_stmt_fold_cleanup(body) {
                    return true;
                }
            }
            PreHirStmt::Switch { cases, default, .. } => {
                if cases
                    .iter()
                    .any(|case| body_needs_stmt_fold_cleanup(&case.body))
                    || body_needs_stmt_fold_cleanup(default)
                {
                    return true;
                }
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
    false
}

fn looks_like_trivial_temp_name(name: &str) -> bool {
    name == "result"
        || name == "retval"
        || name.starts_with("uVar")
        || name.starts_with("iVar")
        || name.starts_with("xVar")
        || name.starts_with("bVar")
}

fn count_hir_blocks(stmts: &[PreHirStmt]) -> usize {
    fn count_stmt(stmt: &PreHirStmt) -> usize {
        match stmt {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => 1 + count_hir_blocks(body),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => 1 + count_hir_blocks(then_body) + count_hir_blocks(else_body),
            PreHirStmt::Switch { cases, default, .. } => {
                1 + cases
                    .iter()
                    .map(|case| count_hir_blocks(&case.body))
                    .sum::<usize>()
                    + count_hir_blocks(default)
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => 0,
        }
    }

    stmts.iter().map(count_stmt).sum()
}

pub fn normalize_stmt(stmt: &mut PreHirStmt) {
    match stmt {
        PreHirStmt::Assign { rhs, .. } => normalize_expr(rhs),
        PreHirStmt::VaStart { va_list, .. } => normalize_expr(va_list),
        PreHirStmt::Expr(expr, _) => normalize_expr(expr),
        PreHirStmt::Block(stmts) => {
            for stmt in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(stmts) {
                normalize_stmt(stmt);
            }
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            normalize_expr(expr);
            for case in cases {
                for stmt in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body) {
                    normalize_stmt(stmt);
                }
            }
            for stmt in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default) {
                normalize_stmt(stmt);
            }
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            normalize_condition_expr(cond);
            for stmt in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body) {
                normalize_stmt(stmt);
            }
            for stmt in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body) {
                normalize_stmt(stmt);
            }
        }
        PreHirStmt::While { cond, body, .. } => {
            normalize_condition_expr(cond);
            for stmt in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body) {
                normalize_stmt(stmt);
            }
        }
        PreHirStmt::DoWhile { body, cond, .. } => {
            for stmt in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body) {
                normalize_stmt(stmt);
            }
            normalize_condition_expr(cond);
        }
        PreHirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            if let Some(i) = init {
                normalize_stmt(i);
            }
            if let Some(c) = cond {
                normalize_condition_expr(c);
            }
            if let Some(u) = update {
                normalize_stmt(u);
            }
            for stmt in std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body) {
                normalize_stmt(stmt);
            }
        }
        PreHirStmt::Label(_) | PreHirStmt::Goto(_) => {}
        PreHirStmt::Return(Some(expr), _) => normalize_expr(expr),
        PreHirStmt::Return(None, _) | PreHirStmt::Break | PreHirStmt::Continue => {}
    }
}

fn normalize_condition_expr(expr: &mut PreHirExpr) {
    normalize_expr(expr);
    normalize_condition_expr_after_value_normalization(expr);
}

/// Apply condition-only rewrites to an expression whose ordinary value
/// normalization has already completed.
///
/// Logical operands are conditions too, but calling `normalize_condition_expr`
/// for every operand would re-walk and re-normalize each nested subtree once
/// per ancestor. Deep guard/select trees turn that repeated work into the
/// dominant cost even though no rewrite occurs. Recurse through the
/// condition-only phase instead; a rewrite still receives ordinary value
/// normalization before it is committed.
fn normalize_condition_expr_after_value_normalization(expr: &mut PreHirExpr) {
    // `&&`/`||`/`!` operands are themselves truthiness tests (that's what
    // makes them valid logical-connective operands), so the same
    // condition-only rewrites this function applies at the top are equally
    // safe recursively on each one -- e.g. `!zf && (x < 0) == 0` needs
    // `(x < 0) == 0 -> !(x < 0)` applied to its *second* AND operand, not
    // just to the AND expression as a whole (which doesn't itself match any
    // `canonicalize_condition_expr` pattern).
    normalize_condition_logical_operands(expr);
    loop {
        let next = normalize_boolean_logic(expr).or_else(|| canonicalize_condition_expr(expr));
        match next {
            Some(next_expr) if next_expr != *expr => {
                *expr = next_expr;
                normalize_expr(expr);
            }
            _ => break,
        }
    }
}

fn normalize_condition_logical_operands(expr: &mut PreHirExpr) {
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd | PreHirBinaryOp::LogicalOr,
            lhs,
            rhs,
            ..
        } => {
            normalize_condition_expr_after_value_normalization(lhs);
            normalize_condition_expr_after_value_normalization(rhs);
        }
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: inner,
            ..
        } => {
            normalize_condition_expr_after_value_normalization(inner);
        }
        _ => {}
    }
}

#[derive(Debug, Clone, Copy)]
struct CleanupStmtOptions<'a> {
    include_boundary_labels: bool,
    round_limit: usize,
    /// The function's parameter and local binding types, when the list is a
    /// function body: inlining keeps the extension a binding held.
    binding_types: Option<&'a HashMap<String, NirType>>,
    /// The convention's return-value registers, when the list is a function
    /// body; empty when unknown.
    return_values: &'a [String],
}

fn binding_type_map(func: &PreHirFunction) -> HashMap<String, NirType> {
    func.params
        .iter()
        .chain(func.locals.iter())
        .map(|binding| (binding.name.clone(), binding.ty.clone()))
        .collect()
}

fn cleanup_stmt_list(stmts: &mut Vec<PreHirStmt>, func_name: &str, depth: usize) {
    let preserved_temps = HashSet::default();
    // Whole-list facts, computed once here: the recursion below hands them to
    // every nested list, which cannot see a `&local` taken outside itself.
    let mut address_taken = HashSet::default();
    crate::global_opt::collect_address_taken_in_stmts(stmts, &mut address_taken);
    address_taken.extend(super::storage_calls_change(stmts));
    let global_refs = if depth == 0 {
        let mut refs = crate::cleanup::utils::collect_referenced_labels(stmts);
        PROTECTED_LSDA_LABELS.with(|protected| {
            refs.extend(protected.borrow().iter().cloned());
        });
        Some(refs)
    } else {
        None
    };
    let defined_labels: Option<HashSet<String>> = (depth == 0).then(|| {
        crate::cleanup::utils::collect_defined_labels(stmts)
            .into_iter()
            .collect()
    });
    cleanup_stmt_list_with_options_and_preserved(
        stmts,
        func_name,
        depth,
        CleanupStmtOptions {
            include_boundary_labels: true,
            round_limit: 16,
            binding_types: None,
            return_values: &[],
        },
        &preserved_temps,
        global_refs.as_ref(),
        defined_labels.as_ref(),
        &address_taken,
    );
}

fn cleanup_stmt_list_with_options(
    stmts: &mut Vec<PreHirStmt>,
    func_name: &str,
    depth: usize,
    options: CleanupStmtOptions,
    address_taken: &HashSet<String>,
) {
    let preserved_temps = HashSet::default();
    let global_refs = if depth == 0 {
        let mut refs = crate::cleanup::utils::collect_referenced_labels(stmts);
        PROTECTED_LSDA_LABELS.with(|protected| {
            refs.extend(protected.borrow().iter().cloned());
        });
        Some(refs)
    } else {
        None
    };
    let defined_labels: Option<HashSet<String>> = (depth == 0).then(|| {
        crate::cleanup::utils::collect_defined_labels(stmts)
            .into_iter()
            .collect()
    });
    cleanup_stmt_list_with_options_and_preserved(
        stmts,
        func_name,
        depth,
        options,
        &preserved_temps,
        global_refs.as_ref(),
        defined_labels.as_ref(),
        &address_taken,
    );
}

fn cleanup_stmt_list_with_options_and_preserved(
    stmts: &mut Vec<PreHirStmt>,
    func_name: &str,
    depth: usize,
    options: CleanupStmtOptions,
    preserved_temps: &HashSet<&str>,
    global_refs: Option<&HashSet<String>>,
    defined_labels: Option<&HashSet<String>>,
    address_taken: &HashSet<String>,
) {
    for stmt in stmts.iter_mut() {
        normalize_stmt(stmt);
        match stmt {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => cleanup_stmt_list_with_options_and_preserved(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                func_name,
                depth + 1,
                options,
                preserved_temps,
                global_refs,
                defined_labels,
                address_taken,
            ),
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(i) = init {
                    if let PreHirStmt::Block(b) = &mut **i {
                        cleanup_stmt_list_with_options_and_preserved(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(b),
                            func_name,
                            depth + 1,
                            options,
                            preserved_temps,
                            global_refs,
                            defined_labels,
                            address_taken,
                        );
                    }
                }
                if let Some(u) = update {
                    if let PreHirStmt::Block(b) = &mut **u {
                        cleanup_stmt_list_with_options_and_preserved(
                            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(b),
                            func_name,
                            depth + 1,
                            options,
                            preserved_temps,
                            global_refs,
                            defined_labels,
                            address_taken,
                        );
                    }
                }
                cleanup_stmt_list_with_options_and_preserved(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    func_name,
                    depth + 1,
                    options,
                    preserved_temps,
                    global_refs,
                    defined_labels,
                    address_taken,
                )
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                cleanup_stmt_list_with_options_and_preserved(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    func_name,
                    depth + 1,
                    options,
                    preserved_temps,
                    global_refs,
                    defined_labels,
                    address_taken,
                );
                cleanup_stmt_list_with_options_and_preserved(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    func_name,
                    depth + 1,
                    options,
                    preserved_temps,
                    global_refs,
                    defined_labels,
                    address_taken,
                );
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    cleanup_stmt_list_with_options_and_preserved(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        func_name,
                        depth + 1,
                        options,
                        preserved_temps,
                        global_refs,
                        defined_labels,
                        address_taken,
                    );
                }
                cleanup_stmt_list_with_options_and_preserved(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    func_name,
                    depth + 1,
                    options,
                    preserved_temps,
                    global_refs,
                    defined_labels,
                    address_taken,
                );
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }

    let diag = normalize_diag_enabled();
    let loop_start = Instant::now();
    let mut iterations = 0usize;
    let mut last_stmt_count = count_hir_stmts(stmts);
    loop {
        iterations += 1;
        let mut changed = false;
        let mut last_changed_pass = None;
        // Run at every nesting depth so Block-wrapped tails and if-arms also
        // fold `reg = C; return reg` (ABI return regs included).
        if collapse_trivial_assign_returns(stmts, preserved_temps, options.return_values) {
            changed = true;
            last_changed_pass = Some("collapse_trivial_assign_returns");
        }
        if collapse_loop_exit_alias_returns(stmts) {
            changed = true;
            last_changed_pass = Some("collapse_loop_exit_alias_returns");
        }
        if rewrite_found_path_break_to_return(stmts) {
            changed = true;
            last_changed_pass = Some("rewrite_found_path_break_to_return");
        }
        let current_defined = if depth == 0 {
            Some(
                crate::cleanup::utils::collect_defined_labels(stmts)
                    .into_iter()
                    .collect::<HashSet<String>>(),
            )
        } else {
            None
        };
        let active_defined = if depth == 0 {
            current_defined.as_ref()
        } else {
            defined_labels
        };
        if rewrite_orphan_loop_gotos_to_continue(stmts, active_defined) {
            changed = true;
            last_changed_pass = Some("rewrite_orphan_loop_gotos_to_continue");
        }
        if recover_guarded_loop_tail_accumulator_returns(stmts) {
            changed = true;
            last_changed_pass = Some("recover_guarded_loop_tail_accumulator_returns");
        }
        if depth == 0
            && inline_single_use_temps_with_bindings(stmts, preserved_temps, options.binding_types)
        {
            changed = true;
            last_changed_pass = Some("inline_single_use_temps");
        }
        if collapse_temp_self_square_assigns(stmts) {
            changed = true;
            last_changed_pass = Some("collapse_temp_self_square_assigns");
        }
        // Like the two passes above, this one counts uses over the list it is
        // given and recurses into nested lists itself. Called on a nested list
        // it cannot see a use after that list -- a join reading a copy made
        // inside one branch -- and would delete a definition still in use.
        if depth == 0 && collapse_adjacent_pure_copy_into_if(stmts) {
            changed = true;
            last_changed_pass = Some("collapse_adjacent_pure_copy_into_if");
        }
        if prune_unreachable_after_terminal(stmts, global_refs) {
            changed = true;
            last_changed_pass = Some("prune_unreachable_after_terminal");
        }
        if depth == 0 && eliminate_dead_temp_assigns(stmts, preserved_temps) {
            changed = true;
            last_changed_pass = Some("eliminate_dead_temp_assigns");
        }
        if eliminate_redundant_var_assigns(stmts) {
            changed = true;
            last_changed_pass = Some("eliminate_redundant_var_assigns");
        }
        if simplify_empty_and_constant_ifs(stmts, global_refs) {
            changed = true;
            last_changed_pass = Some("simplify_empty_and_constant_ifs");
        }
        if canonicalize_minmax_conditional_returns(stmts) {
            changed = true;
            last_changed_pass = Some("canonicalize_minmax_conditional_returns");
        }
        if conditional_select_pass(stmts) {
            changed = true;
            last_changed_pass = Some("conditional_select_pass");
        }
        if apply_condexe_folding_pass(stmts, address_taken) {
            changed = true;
            last_changed_pass = Some("apply_condexe_folding_pass");
        }
        // Recurses into nested lists itself and only drops a diamond whose
        // value dies inside a nested list (overwrite / return); called on a
        // nested list it would take the list's end for the function's end.
        if depth == 0 && apply_iblock_phi_elimination(stmts) {
            changed = true;
            last_changed_pass = Some("apply_iblock_phi_elimination");
        }
        if collapse_redundant_conditional_returns(stmts) {
            changed = true;
            last_changed_pass = Some("collapse_redundant_conditional_returns");
        }
        if simplify_fallthrough_edges(stmts) {
            changed = true;
            last_changed_pass = Some("simplify_fallthrough_edges");
        }
        if fuse_single_predecessor_boundaries(stmts) {
            changed = true;
            last_changed_pass = Some("fuse_single_predecessor_boundaries");
        }
        if collapse_common_exit_guard_chain(stmts) {
            changed = true;
            last_changed_pass = Some("collapse_common_exit_guard_chain");
        }
        if promote_guarded_jump_target_tail(stmts) {
            changed = true;
            last_changed_pass = Some("promote_guarded_jump_target_tail");
        }
        let current_refs = if depth == 0 {
            let mut refs = crate::cleanup::utils::collect_referenced_labels(stmts);
            PROTECTED_LSDA_LABELS.with(|protected| {
                refs.extend(protected.borrow().iter().cloned());
            });
            Some(refs)
        } else {
            None
        };
        let active_refs = if depth == 0 {
            current_refs.as_ref()
        } else {
            global_refs
        };

        if options.include_boundary_labels && cleanup_redundant_boundary_labels(stmts, active_refs)
        {
            changed = true;
            last_changed_pass = Some("cleanup_redundant_boundary_labels");
        }
        if remove_unreferenced_leading_labels(stmts, active_refs) {
            changed = true;
            last_changed_pass = Some("remove_unreferenced_leading_labels");
        }
        if !changed {
            break;
        }
        if iterations >= options.round_limit {
            break;
        }
        let current_count = count_hir_stmts(stmts);
        // Diminishing-returns early exit: after 3+ rounds, if the stmt-count
        // reduction in this round is less than 1% of the starting count,
        // further rounds are unlikely to produce meaningful simplifications.
        if iterations >= 3 {
            if last_stmt_count > 100 {
                let diff = if last_stmt_count >= current_count {
                    last_stmt_count - current_count
                } else {
                    current_count - last_stmt_count
                };
                if diff * 100 < last_stmt_count {
                    if diag {
                        eprintln!(
                            "[DIAG] normalize loop early exit: {} depth={} iterations={} diff={} (< 1%)",
                            func_name, depth, iterations, diff
                        );
                    }
                    break;
                }
            }
            last_stmt_count = current_count;
        }
        if diag {
            eprintln!(
                "[DIAG] normalize loop: {} depth={} iterations={} elapsed={:.3}s stmt_count={} last_changed_pass={}",
                func_name,
                depth,
                iterations,
                loop_start.elapsed().as_secs_f64(),
                current_count,
                last_changed_pass.unwrap_or("<none>")
            );
        }
        for stmt in stmts.iter_mut() {
            normalize_stmt(stmt);
        }
        if iterations < 3 {
            last_stmt_count = count_hir_stmts(stmts);
        }
    }
    if diag && (iterations > 1 || loop_start.elapsed().as_millis() > 100) {
        eprintln!(
            "[DIAG] normalize loop done: {} depth={} iterations={} elapsed={:.3}s",
            func_name,
            depth,
            iterations,
            loop_start.elapsed().as_secs_f64()
        );
    }
}

fn cleanup_boundary_labels_recursive(
    stmts: &mut Vec<PreHirStmt>,
    global_refs: &HashSet<String>,
) -> bool {
    let mut changed = cleanup_redundant_boundary_labels(stmts, Some(global_refs))
        || remove_unreferenced_leading_labels(stmts, Some(global_refs));
    for stmt in stmts.iter_mut() {
        match stmt {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                changed |= cleanup_boundary_labels_recursive(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    global_refs,
                );
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= cleanup_boundary_labels_recursive(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    global_refs,
                );
                changed |= cleanup_boundary_labels_recursive(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    global_refs,
                );
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= cleanup_boundary_labels_recursive(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        global_refs,
                    );
                }
                changed |= cleanup_boundary_labels_recursive(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    global_refs,
                );
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
    changed
}

fn collapse_redundant_conditional_returns_recursive(stmts: &mut Vec<PreHirStmt>) -> bool {
    let mut changed = collapse_redundant_conditional_returns(stmts);
    for stmt in stmts.iter_mut() {
        match stmt {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                changed |=
                    collapse_redundant_conditional_returns_recursive(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    );
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |=
                    collapse_redundant_conditional_returns_recursive(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    );
                changed |=
                    collapse_redundant_conditional_returns_recursive(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    );
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= collapse_redundant_conditional_returns_recursive(std::rc::Rc::<
                        Vec<PreHirStmt>,
                    >::make_mut(
                        &mut case.body
                    ));
                }
                changed |=
                    collapse_redundant_conditional_returns_recursive(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    );
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(_, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(_, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
    changed
}

/// The source of `expr` when it is the unsigned view of a computed value
/// that already has that type.
///
/// Under `/` and `%` such a cast is not an identity to drop: the domain of a
/// division lives only in its operand views, and C types a computed operand
/// by its own operands, not by its node (`a | b` of two `long long` is one).
fn unsigned_operand_view(expr: &mut PreHirExpr) -> Option<&mut PreHirExpr> {
    let PreHirExpr::Cast {
        ty: ty @ NirType::Int { signed: false, .. },
        expr: source,
    } = expr
    else {
        return None;
    };
    let computed = !matches!(**source, PreHirExpr::Const(..) | PreHirExpr::Cast { .. });
    (computed && expr_type(source) == *ty).then_some(&mut **source)
}

pub fn normalize_expr(expr: &mut PreHirExpr) {
    #[cfg(test)]
    NORMALIZE_EXPR_CALL_COUNT.with(|count| count.set(count.get() + 1));

    // Pre-pass: merge consecutive shifts top-down before child recursion so that
    // Shr(Shr(x, K1), K2) → Shr(x, K1+K2) is visible before any child Shr gets
    // converted to a division by recognize_mod_div_power_of_two.
    if let Some(merged) = merge_consecutive_shifts(expr) {
        *expr = merged;
    }
    // Recognize a wide integer reassembly before child casts are canonicalized.
    // The two casts are semantic piece boundaries: removing a redundant-looking
    // widening cast from either lane can hide the high/low shape from the
    // recombination rule. This is the same top-down ordering requirement as the
    // shift pre-pass above, and keeps cast cleanup conservative without losing
    // the structural cancellation.
    if let Some(recombined) = recognize_wide_integer_recombine(expr) {
        *expr = recombined;
    }
    match expr {
        PreHirExpr::Cast { expr: inner, .. } => normalize_expr(inner),
        PreHirExpr::Unary { expr: inner, .. } => normalize_expr(inner),
        PreHirExpr::Binary { op, lhs, rhs, .. } => {
            let divides = matches!(op, PreHirBinaryOp::Div | PreHirBinaryOp::Mod);
            for operand in [lhs, rhs] {
                match unsigned_operand_view(operand) {
                    Some(source) if divides => normalize_expr(source),
                    _ => normalize_expr(operand),
                }
            }
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                normalize_expr(arg);
            }
        }
        PreHirExpr::Load { ptr, .. }
        | PreHirExpr::PtrOffset { base: ptr, .. }
        | PreHirExpr::FieldAccess { base: ptr, .. } => normalize_expr(ptr),
        PreHirExpr::Index { base, index, .. } => {
            normalize_expr(base);
            normalize_expr(index);
        }
        PreHirExpr::AggregateCopy { src, .. } => normalize_expr(src),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            // `cond` is a truthiness test exactly like an `if`/`while`
            // condition (nonzero => then, zero => else), so it gets the same
            // condition-only canonicalizations (e.g. `x == 0` -> `!x`) that
            // aren't safe on a plain value position.
            normalize_condition_expr(cond);
            normalize_expr(then_expr);
            normalize_expr(else_expr);
        }
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
    }

    loop {
        let next = canonicalize_unsigned_compare_operands(expr)
            .or_else(|| canonicalize_integer_expr(expr))
            .or_else(|| recognize_dumpty_hump_cast(expr))
            .or_else(|| recognize_humpty_dumpty_or(expr))
            .or_else(|| recognize_concat_zext_or(expr))
            .or_else(|| recognize_dumpty_hump_late(expr))
            .or_else(|| simplify_negated_const(expr))
            .or_else(|| simplify_double_add(expr))
            .or_else(|| simplify_factor_common_mul(expr))
            .or_else(|| simplify_distribute_common_factor(expr))
            .or_else(|| simplify_nested_adds_subs(expr))
            .or_else(|| simplify_collect_mul_terms(expr))
            .or_else(|| recognize_compiler_runtime_division(expr))
            .or_else(|| recognize_mod_div_power_of_two(expr))
            .or_else(|| recombine_remainder(expr))
            .or_else(|| recognize_hi_lo_extract(expr))
            .or_else(|| simplify_subpiece_chain(expr))
            .or_else(|| merge_consecutive_shifts(expr))
            .or_else(|| recognize_wide_integer_recombine(expr))
            .or_else(|| canonicalize_flag_intrinsics(expr))
            .or_else(|| canonicalize_sub_xor_zero_compare(expr))
            .or_else(|| normalize_boolean_logic(expr))
            .or_else(|| cleanup_arithmetic_wrappers(expr))
            .or_else(|| collapse_zero_offset_cast(expr));
        match next {
            Some(next_expr) if next_expr != *expr => *expr = next_expr,
            _ => break,
        }
    }
}

fn normalize_diag_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("FISSION_PREVIEW_DIAG").is_some())
}

fn normalize_perf_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("FISSION_PREVIEW_PERF").is_some())
}

#[cfg(test)]
mod condition_normalization_work_tests {
    use super::*;

    #[test]
    fn nested_logical_conditions_are_value_normalized_once() {
        const DEPTH: usize = 128;
        let mut expr = PreHirExpr::Var("guard_0".into());
        for index in 1..=DEPTH {
            expr = PreHirExpr::Binary {
                op: PreHirBinaryOp::LogicalAnd,
                lhs: Box::new(expr),
                rhs: Box::new(PreHirExpr::Var(format!("guard_{index}"))),
                ty: NirType::Bool,
            };
        }

        NORMALIZE_EXPR_CALL_COUNT.with(|count| count.set(0));
        normalize_condition_expr(&mut expr);
        let calls = NORMALIZE_EXPR_CALL_COUNT.with(|count| count.get());

        let expr_nodes = DEPTH * 2 + 1;
        assert!(
            calls <= expr_nodes + 1,
            "value normalization revisited nested condition subtrees: calls={calls}, nodes={expr_nodes}"
        );
    }

    #[test]
    fn prehir_function_fingerprint_tracks_type_and_ignores_call_origin() {
        let mut func = PreHirFunction {
            name: "sample_fn".to_string(),
            params: vec![PreHirBinding {
                name: "a1".to_string(),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![PreHirBinding {
                name: "x".to_string(),
                ty: NirType::Unknown,
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            }],
            body: vec![PreHirStmt::Assign {
                lhs: PreHirLValue::Var("x".to_string()),
                rhs: PreHirExpr::Call {
                    origin: Some(CallOrigin {
                        instruction_address: 0x1000,
                        pcode_sequence: 1,
                    }),
                    target: "helper".to_string(),
                    args: vec![PreHirExpr::Var("a1".to_string())],
                    ty: NirType::Unknown,
                },
                origin: StmtOrigin::at(0x1000),
            }],
            ..Default::default()
        };

        let fp0 = prehir_function_fingerprint(&func);

        // Changing a local type changes the fingerprint; reverting restores it.
        func.locals[0].ty = NirType::Ptr(Box::new(NirType::Int {
            bits: 8,
            signed: true,
        }));
        assert_ne!(prehir_function_fingerprint(&func), fp0);
        func.locals[0].ty = NirType::Unknown;
        assert_eq!(prehir_function_fingerprint(&func), fp0);

        // `Call.origin` and `StmtOrigin` are excluded from `PartialEq` and from the fingerprint.
        if let PreHirStmt::Assign {
            rhs: PreHirExpr::Call { origin, .. },
            origin: stmt_origin,
            ..
        } = &mut func.body[0]
        {
            *origin = None;
            *stmt_origin = StmtOrigin::NONE;
        }
        assert_eq!(prehir_function_fingerprint(&func), fp0);
    }
}
