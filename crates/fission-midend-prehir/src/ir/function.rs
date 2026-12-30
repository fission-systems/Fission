use fission_core::CallingConvention;
use fission_midend_core::ir::{
    CallSummary, HirFunction, HirStmt, NirBinding, NirBindingOrigin, NirType,
};
use indexmap::IndexMap;
use std::sync::Arc;

use crate::ir::{PreHirExpr, PreHirStmt, prehir_expr_to_hir_expr};

/// The PreHIR-side counterpart to [`NirBinding`] -- identical except
/// `initializer`, which embeds a real AST expression and therefore must be
/// `PreHirExpr`-typed on the pre-structuring side. Everything else
/// (`name`/`ty`/`surface_type_name`/`origin`) is genuinely shared,
/// type-agnostic metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreHirBinding {
    pub name: String,
    pub ty: NirType,
    pub surface_type_name: Option<String>,
    pub origin: Option<NirBindingOrigin>,
    pub initializer: Option<PreHirExpr>,
}

impl PreHirBinding {
    pub fn is_temp_like(&self) -> bool {
        self.origin.is_some_and(NirBindingOrigin::is_temp_like)
    }

    pub fn preserves_materialization(&self) -> bool {
        self.origin
            .is_some_and(NirBindingOrigin::preserves_materialization)
    }
}

/// The function-level container `fission-pcode`'s builder produces directly
/// from p-code, and that normalize/structuring's own internal passes read
/// and mutate `body` on (via `&mut` in place, across many incremental
/// passes) until structuring's CFG-to-AST rewrite is done. Field-for-field
/// identical to [`HirFunction`] except `body`'s statement grammar -- see
/// this module's doc comment on [`HirFunction`] for the rationale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreHirFunction {
    pub name: String,
    pub params: Vec<PreHirBinding>,
    /// Number of named parameters before a declaration-level variadic tail.
    pub variadic_fixed_arity: Option<usize>,
    pub locals: Vec<PreHirBinding>,
    pub return_type: NirType,
    pub surface_return_type_name: Option<String>,
    pub body: Vec<PreHirStmt>,
    pub calling_convention: CallingConvention,
    pub int_param_offsets: Vec<u64>,
    pub float_param_offsets: Vec<u64>,
    /// `.cspec`/`.sla`-resolved register aliases and bit widths per float/vector
    /// parameter slot, parallel to `float_param_offsets`.
    pub float_param_regs: Vec<Vec<fission_midend_core::FloatParamReg>>,
    pub float_shares_int_slots: bool,
    /// The convention's register roles (preserved, stack and frame pointer,
    /// return values) by name, for normalize passes that read names.
    pub abi_register_names: fission_midend_core::AbiRegisterNames,
    pub is_64bit: bool,
    /// Byte order of the target's memory; word-order-sensitive rewrites need it.
    pub is_big_endian: bool,
    pub suppress_entry_register_params: bool,
    pub callee_observed_max_arity: IndexMap<String, usize>,
    /// Shared with every copy of this function; see
    /// [`HirFunction::callee_summaries`](fission_midend_core::ir::HirFunction).
    pub callee_summaries: Arc<IndexMap<String, CallSummary>>,
}

impl Default for PreHirFunction {
    fn default() -> Self {
        Self {
            name: String::new(),
            params: Vec::new(),
            variadic_fixed_arity: None,
            locals: Vec::new(),
            return_type: NirType::Unknown,
            surface_return_type_name: None,
            body: Vec::new(),
            calling_convention: CallingConvention::default(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            abi_register_names: fission_midend_core::AbiRegisterNames::default(),
            is_64bit: true,
            is_big_endian: false,
            suppress_entry_register_params: false,
            callee_observed_max_arity: IndexMap::new(),
            callee_summaries: Arc::default(),
        }
    }
}

impl PreHirFunction {
    /// Convert to the final [`HirFunction`] via structuring's real
    /// `PreHirFunction -> HirFunction` boundary (`prehir_stmts_to_hir_stmts`,
    /// `dir_binding_to_nir_binding`) -- ABI metadata carries over unchanged;
    /// `body`/`params`/`locals` are actually converted (the latter two only
    /// need converting because `PreHirBinding::initializer` is `PreHirExpr`-typed).
    pub fn into_hir_function(self, body: Vec<HirStmt>) -> HirFunction {
        HirFunction {
            name: self.name,
            params: self
                .params
                .into_iter()
                .map(dir_binding_to_nir_binding)
                .collect(),
            has_unknown_arity_prototype: false,
            variadic_fixed_arity: self.variadic_fixed_arity,
            locals: self
                .locals
                .into_iter()
                .map(dir_binding_to_nir_binding)
                .collect(),
            return_type: self.return_type,
            surface_return_type_name: self.surface_return_type_name,
            body,
            calling_convention: self.calling_convention,
            int_param_offsets: self.int_param_offsets,
            float_param_offsets: self.float_param_offsets,
            float_shares_int_slots: self.float_shares_int_slots,
            is_64bit: self.is_64bit,
            is_big_endian: self.is_big_endian,
            suppress_entry_register_params: self.suppress_entry_register_params,
            callee_observed_max_arity: self.callee_observed_max_arity,
            callee_summaries: self.callee_summaries,
            protected_labels: Vec::new(),
        }
    }
}

fn dir_binding_to_nir_binding(binding: PreHirBinding) -> NirBinding {
    NirBinding {
        name: binding.name,
        ty: binding.ty,
        surface_type_name: binding.surface_type_name,
        origin: binding.origin,
        initializer: binding.initializer.map(prehir_expr_to_hir_expr),
    }
}
