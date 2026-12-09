//! Fission Decompiler — orchestration layer (`fission-decompiler`) over canonical IR (`fission-pcode`).
//!
//! Downstream crates should prefer **`fission_decompiler::`** for IR types and pipelines; this crate
//! re-exports the [`fission_pcode`] surface explicitly alongside routing, workers, and Rust-Sleigh glue.
//!
//! # Module hierarchy
//!
//! The crate is organized into four submodule groups:
//!
//! - [`orchestration`] — engine modes, routing decisions, worker dispatch, taxonomy, request/response types
//! - [`pipeline`] — Rust-Sleigh decode/lift pipeline, adapter traits
//! - [`facts`] — type-context assembly from static analysis facts (call targets, DWARF, signatures)
//! - [`rendering`] — NIR pseudocode rendering, structuring recovery strategies

#![allow(clippy::all)]

// Explicit re-exports from `fission_pcode` (replacing `pub use fission_pcode::*;`;
// `fission_pcode::render` is intentionally omitted because `rendering::render` is
// exported below).
pub use fission_pcode::{arch, cfg, graph, intrinsic, ir, midend, optimizer, prelude};
pub use fission_pcode::{
    BackendIntrinsicCapabilities, CheckedIntrinsicCall, CheckedIntrinsicOutcome, ContractViolation,
    ImplementationAvailability, IntrinsicControlEffect, IntrinsicDeclaration, IntrinsicEffects,
    IntrinsicEnvironmentEffect, IntrinsicIdentity, IntrinsicMemoryEffect, IntrinsicOrderingEffect,
    IntrinsicRegisterEffect, IntrinsicRegistry, IntrinsicScope, IntrinsicSignature,
    IntrinsicValueKind, IntrinsicWidthConstraint, OperandDecl, SemanticProvenance, language_family,
};
pub use fission_pcode::{
    FlatFormatError, PcodeBasicBlock, PcodeFunction, PcodeInputContract, PcodeOp, PcodeOpCategory,
    PcodeOpcode, PcodeOptimizer, PcodeOptimizerConfig, PcodeOutputContract, PcodeShapeContract,
    PcodeValidationError, ValidatedPcodeFunction, Varnode, pcode_has_indirect_control_flow,
};
pub use fission_pcode::{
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
    ProcedureSummary, RecoveryMode, RegisterNamer, StackSlotId, StructuringBudgetClass,
    StructuringEngineKind, StructuringFailureKind, StructuringOutcome, StructuringReasonFamily,
    TargetProfile, WrapperClass, build_raw_hir, infer_entry_register_param_arity,
    infer_entry_register_param_use, nir_admission_facts_from_pcode, parse_call_target_address,
    print_prehir_function, render_contracted_wrapper_summary, render_mlil_preview,
    render_mlil_preview_with_binary_and_context, render_mlil_preview_with_context, render_nir,
    render_nir_with_binary_and_context, render_nir_with_binary_and_context_output,
    render_nir_with_context, render_nir_with_context_output, seed_nir_render_options,
    structuring_cfg_edges, structuring_outcome_for_signature, summarize_callee_stack_frame,
    summarize_direct_tail_wrapper_from_ops, summarize_direct_tail_wrapper_from_pcode,
};
pub use fission_pcode::{
    INFERRED_PROTOTYPE_MARKER, OutputLanguage, PrintedGlobal, RecoveredLineMapping,
    RecoveredVariable, UnsupportedOutputLanguage, aggregate_type_name, is_aggregate_type_name,
    output_language_available, print_inferred_extern, print_unknown_arity_extern,
    recovered_variables,
};

/// Prefer midend facades for shared IR and owner entrypoints (ADR 0012).
pub use fission_midend_core as midend_core;
pub use fission_midend_normalize as midend_normalize;
pub use fission_midend_structuring as midend_structuring;

// ─── Submodule hierarchy ────────────────────────────────────────────────────

pub mod context;
pub mod disasm;
pub mod facts;
pub mod fid;
pub mod orchestration;
pub mod pipeline;
pub mod rendering;
pub mod similarity;

// ─── Internal backward-compat module aliases ────────────────────────────────
//
// These `use` statements restore the old flat module paths (`crate::engine`,
// `crate::routing`, etc.) so that the moved source files do not need their
// `use crate::…` imports rewritten. The aliases are `pub(crate)` only —
// downstream crates access types exclusively through the public re-exports below.

pub use orchestration::engine;
pub use orchestration::request;
pub use orchestration::routing;
pub use orchestration::taxonomy;
pub use orchestration::types;
pub use orchestration::worker;

pub use pipeline::adapters;
pub use pipeline::rust_sleigh;

pub use rendering::recovery;
pub use rendering::render;

// ─── Public API re-exports (backward compatibility for downstream crates) ───

pub use fission_static::utils;
pub use pipeline::adapters::{NativeDecompilerBackend, NativeDecompilerSource};

pub use context::DecompContext;
pub use orchestration::engine::{
    NirEngineMode, NirRoutingDecision, NirRoutingResolver, NirSelection, NirSource, NirSurfaceKind,
    NirWorkerRequest, NirWorkerResponse, PreviewEngineMode, PreviewRoutingDecision,
    PreviewRoutingResolver, PreviewSelection, PreviewSource, PreviewSurfaceKind,
    PreviewWorkerRequest, PreviewWorkerResponse, auto_nir_admission_eligible, auto_nir_eligible,
    classified_nir_error, classify_native_failure_kind, classify_nir_failure,
    classify_nir_failure_refined, execute_nir_worker, execute_preview_worker,
    fallback_reason_with_kind, native_failure_routing_decision, nir_fallback_reason_with_kind,
    rescue_nir_output, rescue_nir_output_with_facts, select_nir_output,
    select_nir_output_from_pcode, select_nir_output_from_pcode_with_facts,
    select_nir_output_with_facts,
};
pub use orchestration::request::{DecompileRequest, DecompileResult, decompile_prebuilt_pcode};

pub(crate) use pipeline::rust_sleigh::decode_rust_sleigh_pcode;
pub use pipeline::rust_sleigh::{
    LiftedFunction, RustSleighDecompileConfig, RustSleighDecompileResult,
    RustSleighPipelineEvidence, decompile_with_rust_sleigh, decompile_with_rust_sleigh_with_facts,
    lift_function_pcode, select_nir_output_from_prebuilt_pcode,
    select_nir_output_from_prebuilt_pcode_with_facts,
};

pub type DecompileEngineMode = NirEngineMode;
pub type DecompileSelection = NirSelection;
pub type DecompileRoutingDecision = NirRoutingDecision;
pub type WorkerRequest = NirWorkerRequest;
pub type WorkerResponse = NirWorkerResponse;

#[cfg(test)]
mod orchestration_tests {
    use super::*;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};

    #[test]
    fn prebuilt_pcode_roundtrip_selection() {
        let binary = LoadedBinaryBuilder::new("sample.exe".to_string(), DataBuffer::Heap(vec![]))
            .format("PE")
            .is_64bit(true)
            .build()
            .expect("build test binary");
        let pcode = PcodeFunction { blocks: vec![] };
        let request = DecompileRequest {
            binary: &binary,
            fact_store: None,
            function_address: 0x401000,
            function_name: Some("sub_401000"),
            engine_mode: NirEngineMode::Legacy,
            timeout_ms: None,
            render_options: Some(crate::seed_nir_render_options(&binary)),
        };
        let result = decompile_prebuilt_pcode(&pcode, &request).expect("prebuilt");
        assert!(result.code.is_none());
    }

    #[test]
    fn prebuilt_pcode_legacy_mode_is_passthrough() {
        let binary = LoadedBinaryBuilder::new("sample.exe".to_string(), DataBuffer::Heap(vec![]))
            .format("PE")
            .is_64bit(true)
            .build()
            .expect("build test binary");
        let pcode = PcodeFunction { blocks: vec![] };

        let selection = select_nir_output_from_prebuilt_pcode(
            &pcode,
            &binary,
            0x401000,
            "sub_401000",
            NirEngineMode::Legacy,
            None,
            crate::seed_nir_render_options(&binary),
        )
        .expect("legacy mode selection");

        assert_eq!(selection.engine_used, NirEngineMode::Legacy);
        assert!(!selection.fell_back);
        assert!(selection.nir_code.is_none());
    }
}
