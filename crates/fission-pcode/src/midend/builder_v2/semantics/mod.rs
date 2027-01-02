//! Extensible P-code & SLEIGH user-operation semantics registry.
//!
//! ## How to extend for a new SLEIGH specification or P-code operation
//!
//! 1. **Universal operations** (apply across every ISA):
//!    - Standard ADR 0036 extended ops (`lane_*`, `carryless_multiply`) are
//!      picked up automatically via [`fission_pcode_ir::ExtendedOp::from_name`]
//!      in `universal.rs`.
//!    - Rounding ops are picked up automatically via
//!      [`fission_midend_core::rounds_to_integral`].
//!    - Architectural-state writers (`ValueUserOp` that mutates a control
//!      register such as `vsetvl`) belong in
//!      `universal::is_arch_state_write_userop`.
//! 2. **Processor-family userops** (specific to one SLEIGH family):
//!    - Add a `match` arm in `families.rs` keyed on
//!      [`fission_pcode_ir::language_family`]. Return `UseropOutcome::Expr` for
//!      pure algebraic/select rewrites, or `UseropOutcome::TypedCall` when the
//!      operation stays an intrinsic call with a known vector/scalar return type.
//! 3. **Side-effect classification** (`Value` vs `Ordered` vs call):
//!    - Declare it once next to the `.sla` tables in `fission-sleigh`'s
//!      `userop_classes` table; [`classify_userop_effect`] honors it here
//!      automatically across liveness, folding, and lowering.

mod families;
mod universal;

use fission_midend_core::ir::{MlilPreviewOptions, NirType};
use fission_midend_core::rounds_to_integral;
use fission_midend_prehir::PreHirExpr;
use fission_pcode_ir::{
    ExtendedOp, PcodeOp, PcodeOpcode, UseropClass, language_family, userop_class, userop_index,
};

/// Effect category of a `CallOther` or `ValueUserOp` instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UseropEffectKind {
    /// Pure value computation: demand-driven in liveness and non-barrier in folding.
    PureValue,
    /// Writes architectural configuration state without clobbering ABI registers
    /// (e.g., RISC-V `vsetvl` / `vsetvl_vtype`); always seeded observable.
    ArchStateWrite,
    /// Ordered barrier (may observe/order memory or system state) that preserves
    /// all non-output registers.
    Ordered,
    /// Unclassed user operation treated conservatively like an opaque call.
    OpaqueCall,
}

/// Inputs passed to universal and family-specific userop lowering rules.
pub(super) struct UseropLowerCtx<'a> {
    pub language_id: Option<&'a str>,
    pub language_family: &'a str,
    pub target: &'a str,
    pub op: &'a PcodeOp,
    pub args: &'a [PreHirExpr],
    pub pointer_size: u32,
}

impl<'a> UseropLowerCtx<'a> {
    pub(super) fn new(
        options: &'a MlilPreviewOptions,
        target: &'a str,
        op: &'a PcodeOp,
        args: &'a [PreHirExpr],
    ) -> Self {
        let language_id = options.language_id.as_deref();
        Self {
            language_id,
            language_family: language_id.map_or("", language_family),
            target,
            op,
            args,
            pointer_size: options.pointer_size,
        }
    }
}

/// Outcome of consulting the extensible userop semantics registry.
#[derive(Debug, Clone)]
pub(super) enum UseropOutcome {
    /// Direct PreHIR expression rewrite (no external call emitted).
    Expr(PreHirExpr),
    /// Typed pure or family intrinsic call.
    TypedCall {
        target: String,
        args: Vec<PreHirExpr>,
        ty: NirType,
    },
    /// Not handled here; fall through to the next layer / default lowering.
    Pass,
}

fn resolve_userop_name<'a>(op: &PcodeOp, options: &'a MlilPreviewOptions) -> Option<&'a str> {
    let idx = userop_index(op)?;
    options.userops.get(&idx).map(String::as_str)
}

/// Classify the side-effect contract of a `CallOther` or `ValueUserOp`.
pub(super) fn classify_userop_effect(
    op: &PcodeOp,
    options: &MlilPreviewOptions,
) -> UseropEffectKind {
    let name = resolve_userop_name(op, options);
    if let Some(n) = name
        && universal::is_arch_state_write_userop(n)
    {
        return UseropEffectKind::ArchStateWrite;
    }
    if op.opcode == PcodeOpcode::ValueUserOp {
        return UseropEffectKind::PureValue;
    }
    if let Some(n) = name
        && (ExtendedOp::from_name(n).is_some()
            || rounds_to_integral(n)
            || options
                .language_id
                .as_deref()
                .is_some_and(|id| families::is_pure_family_userop(language_family(id), n)))
    {
        return UseropEffectKind::PureValue;
    }
    match userop_class(op, &options.userop_classes) {
        Some(UseropClass::Value) => UseropEffectKind::PureValue,
        Some(UseropClass::Ordered) => UseropEffectKind::Ordered,
        None => UseropEffectKind::OpaqueCall,
    }
}

/// Returns `true` when `target` is a pure intrinsic, ADR 0036 extended op,
/// integral rounding op, or a `UseropClass::Value` userop in `options`.
pub(super) fn is_pure_call_target(target: &str, options: Option<&MlilPreviewOptions>) -> bool {
    if matches!(
        target,
        "__carry" | "__scarry" | "__sborrow" | "__popcount" | "__lzcnt" | "__isnan" | "__segment"
    ) || ExtendedOp::from_name(target).is_some()
        || rounds_to_integral(target)
    {
        return true;
    }
    let Some(opts) = options else {
        return false;
    };
    if let Some(id) = opts.language_id.as_deref()
        && families::is_pure_family_userop(language_family(id), target)
    {
        return true;
    }
    opts.userops.iter().any(|(idx, name)| {
        name == target && opts.userop_classes.get(idx) == Some(&UseropClass::Value)
    })
}

/// Returns `true` when a `CallOther` or `ValueUserOp` produces an IEEE float value.
pub(super) fn userop_produces_float(op: &PcodeOp, options: &MlilPreviewOptions) -> bool {
    if !matches!(op.opcode, PcodeOpcode::CallOther | PcodeOpcode::ValueUserOp) {
        return false;
    }
    let Some(name) = resolve_userop_name(op, options) else {
        return false;
    };
    rounds_to_integral(name)
        || options
            .language_id
            .as_deref()
            .is_some_and(|id| families::family_userop_produces_float(language_family(id), name))
}

/// Try processor-family semantics first, then universal `ExtendedOp` / rounding rules.
pub(super) fn lower_userop(ctx: &UseropLowerCtx<'_>) -> UseropOutcome {
    match families::lower_family_userop(ctx) {
        UseropOutcome::Pass => universal::lower_universal_userop(ctx),
        handled => handled,
    }
}
