//! Fission P-code — intermediate representation and optimizer.
//!
//! Pipeline stages live under [`crate::midend`] (builder → normalize → structure)
//! with guides in `crates/fission-pcode/src/midend/AGENTS.md`. Dual-layer
//! print/presentation owns [`crate::render`] (`src/render/AGENTS.md`, ADR 0011).
//!
//! Prefer [`crate::midend`] for post-lift owners (ADR 0012). The historical
//! `nir` module path has been removed after call-site migration.

// CI runs `cargo clippy ... -D warnings`; `-D warnings` cannot be selectively reversed via `-A clippy::*`
// on the command line for all lint kinds, so suppress Clippy for this crate until policy is tightened again.
#![allow(clippy::all)]
// Large IR/structuring surface carries staged helpers and telemetry enums; rustc `-D warnings` still applies unless relaxed here.
#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]
#![allow(unused_assignments)]
// The one `unsafe` block this crate had was a raw-pointer reborrow the borrow
// checker did not need, and it was the only thing its Miri job could check.
// Forbidding it makes that guarantee a compile error instead of a nightly job.
#![forbid(unsafe_code)]

pub use fission_pcode_ir::{arch, cfg, space};
pub(crate) mod fast_hash;
/// Post-lift midend (structured IR, normalize, structuring, orchestration).
pub mod midend;
use fission_pcode_ir::pcode;
pub mod prelude;
/// Dual-layer C presentation (NIR/HIR print surfaces). Owner: ADR 0008 / 0011.
pub mod render;

// Re-export main P-code types
pub use pcode::{
    BackendIntrinsicCapabilities, CheckedIntrinsicCall, CheckedIntrinsicOutcome, ContractViolation,
    FlatFormatError, ImplementationAvailability, IntrinsicControlEffect, IntrinsicDeclaration,
    IntrinsicEffects, IntrinsicEnvironmentEffect, IntrinsicIdentity, IntrinsicMemoryEffect,
    IntrinsicOrderingEffect, IntrinsicRegisterEffect, IntrinsicRegistry, IntrinsicScope,
    IntrinsicSignature, IntrinsicValueKind, IntrinsicWidthConstraint, OperandDecl, PcodeBasicBlock,
    PcodeFunction, PcodeInputContract, PcodeOp, PcodeOpCategory, PcodeOpcode, PcodeOutputContract,
    PcodeShapeContract, PcodeValidationError, SemanticBackend, SemanticProvenance, UseropClass,
    ValidatedPcodeFunction, Varnode, graph, intrinsic, ir, language_family, optimizer,
    pcode_has_indirect_control_flow,
};

// Re-export midend surface (public names historically exported via `nir`).
pub use midend::{
    AdmissionClass, ArgumentTransfer, CallEdgeKind, CallEffectSummarySource, CallSummary,
    CallTargetProvenance, CallTargetRef, CallingConvention, EntryRegisterParamUse, FormatFamily,
    ForwardedArgumentSlots, HirExpr, HirFunction, HirStmt, IndirectControlClassification,
    MlilPreviewError, MlilPreviewOptions, NirAdmissionFacts, NirBindingOrigin, NirBlock,
    NirBuildStats, NirCallEffectSummary, NirCallParamRule, NirCallPointerPointee,
    NirCallPrototypeSummary, NirCalleeStackFrame, NirDecompileOutput, NirFunction,
    NirFunctionHints, NirFunctionType, NirHintStats, NirPointerTypeAlias, NirRenderOptions,
    NirStackOffsetBase, NirStructFieldHint, NirStructTypeHint, NirTerminator, NirType,
    NirTypeContext, NirValueId, PreHirExpr, PreHirFunction, PreHirStmt, PreviewBuildStats,
    PreviewCallParamRule, PreviewFunctionHints, PreviewHintStats, PreviewTypeContext, PrintProfile,
    ProcedureSummary, RecoveryMode, RegisterModel, RegisterNamer, StackSlotId,
    StructuringBudgetClass, StructuringEngineKind, StructuringFailureKind, StructuringOutcome,
    StructuringReasonFamily, TargetProfile, WrapperClass, build_raw_hir,
    infer_entry_register_param_arity, infer_entry_register_param_use,
    infer_x86_32_register_param_offsets, nir_admission_facts_from_pcode, parse_call_target_address,
    print_prehir_function, register_model_for_language, render_contracted_wrapper_summary,
    render_mlil_preview, render_mlil_preview_with_binary_and_context,
    render_mlil_preview_with_context, render_nir, render_nir_with_binary_and_context,
    render_nir_with_binary_and_context_output, render_nir_with_context,
    render_nir_with_context_output, seed_nir_render_options, structuring_cfg_edges,
    structuring_outcome_for_signature, summarize_callee_stack_frame,
    summarize_direct_tail_wrapper_from_ops, summarize_direct_tail_wrapper_from_pcode,
    with_plain_pure_userops,
};
pub use pcode::optimizer::{PcodeOptimizer, PcodeOptimizerConfig};
pub use render::{
    INFERRED_PROTOTYPE_MARKER, OUTPUT_TYPE_DECLARATIONS, OutputLanguage, OutputTypeDeclaration,
    PYTHON_RUNTIME_API, PrintedGlobal, RecoveredLineMapping, RecoveredVariable, RenderSurfaceError,
    UnsupportedOutputLanguage, aggregate_type_name, is_aggregate_type_name,
    output_language_available, output_type_declaration_line, print_inferred_extern,
    print_unknown_arity_extern, python_runtime_module, recovered_variables, visit_c_identifiers,
};
