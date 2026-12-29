//! Fission Decompiler — orchestration layer (`fission-decompiler`) over canonical IR (`fission-pcode`).
//!
//! Downstream crates should prefer **`fission_decompiler::`** for IR types and pipelines; this crate
//! re-exports the full [`fission_pcode`] surface alongside routing, workers, and Rust-Sleigh glue.
//!
//! # Module hierarchy
//!
//! The crate is organized into four submodule groups:
//!
//! - [`orchestration`] — engine modes, routing decisions, worker dispatch, taxonomy, request/response types
//! - [`pipeline`] — Rust-Sleigh decode/lift pipeline, adapter traits
//! - [`facts`] — type-context assembly from static analysis facts (call targets, DWARF, signatures)
//! - [`rendering`] — NIR pseudocode rendering, structuring recovery strategies
//! - [`vm`] — experimental VM handler semantic extraction and CFG-bytecode devirtualization

#![allow(clippy::all)]

pub use fission_pcode::{
    AdmissionClass, ArgumentTransfer, BackendIntrinsicCapabilities, CallEdgeKind,
    CallEffectSummarySource, CallSummary, CallTargetProvenance, CallTargetRef, CallingConvention,
    CheckedIntrinsicCall, CheckedIntrinsicOutcome, ContractViolation, EntryRegisterParamUse,
    FlatFormatError, FormatFamily, ForwardedArgumentSlots, HirExpr, HirFunction, HirStmt,
    INFERRED_PROTOTYPE_MARKER, ImplementationAvailability, IndirectControlClassification,
    IntrinsicControlEffect, IntrinsicDeclaration, IntrinsicEffects, IntrinsicEnvironmentEffect,
    IntrinsicIdentity, IntrinsicMemoryEffect, IntrinsicOrderingEffect, IntrinsicRegisterEffect,
    IntrinsicRegistry, IntrinsicScope, IntrinsicSignature, IntrinsicValueKind,
    IntrinsicWidthConstraint, MlilPreviewError, MlilPreviewOptions, NirAdmissionFacts,
    NirBindingOrigin, NirBlock, NirBuildStats, NirCallEffectSummary, NirCallParamRule,
    NirCallPointerPointee, NirCallPrototypeSummary, NirCalleeStackFrame, NirDecompileOutput,
    NirFunction, NirFunctionHints, NirFunctionType, NirHintStats, NirPointerTypeAlias,
    NirRenderOptions, NirStackOffsetBase, NirStructFieldHint, NirStructTypeHint, NirTerminator,
    NirType, NirTypeContext, NirValueId, OUTPUT_TYPE_DECLARATIONS, OperandDecl, OutputLanguage,
    OutputTypeDeclaration, PYTHON_RUNTIME_API, PcodeBasicBlock, PcodeFunction, PcodeInputContract,
    PcodeOp, PcodeOpCategory, PcodeOpcode, PcodeOptimizer, PcodeOptimizerConfig,
    PcodeOutputContract, PcodeShapeContract, PcodeValidationError, PreHirExpr, PreHirFunction,
    PreHirStmt, PreviewBuildStats, PreviewCallParamRule, PreviewFunctionHints, PreviewHintStats,
    PreviewTypeContext, PrintProfile, PrintedGlobal, ProcedureSummary, RecoveredLineMapping,
    RecoveredVariable, RecoveryMode, RegisterModel, RegisterNamer, RenderSurfaceError,
    SemanticProvenance, StackSlotId, StructuringBudgetClass, StructuringEngineKind,
    StructuringFailureKind, StructuringOutcome, StructuringReasonFamily, TargetProfile,
    UnsupportedOutputLanguage, ValidatedPcodeFunction, Varnode, WrapperClass, aggregate_type_name,
    arch, build_raw_hir, cfg, graph, infer_entry_register_param_arity,
    infer_entry_register_param_use, intrinsic, ir, is_aggregate_type_name, language_family, midend,
    nir_admission_facts_from_pcode, optimizer, output_language_available,
    output_type_declaration_line, parse_call_target_address, pcode_has_indirect_control_flow,
    prelude, print_inferred_extern, print_prehir_function, print_unknown_arity_extern,
    python_runtime_module, recovered_variables, register_model_for_language,
    render_contracted_wrapper_summary, render_mlil_preview,
    render_mlil_preview_with_binary_and_context, render_mlil_preview_with_context, render_nir,
    render_nir_with_binary_and_context, render_nir_with_binary_and_context_output,
    render_nir_with_context, render_nir_with_context_output, seed_nir_render_options,
    structuring_cfg_edges, structuring_outcome_for_signature, summarize_callee_stack_frame,
    summarize_direct_tail_wrapper_from_ops, summarize_direct_tail_wrapper_from_pcode,
    visit_c_identifiers,
};

/// Prefer midend facades for shared IR and owner entrypoints (ADR 0012).
pub use fission_midend_core as midend_core;
pub use fission_midend_normalize as midend_normalize;
pub use fission_midend_structuring as midend_structuring;

// ─── Submodule hierarchy ────────────────────────────────────────────────────

pub mod context;
pub mod disasm;
pub mod facts;
pub mod functiondb;
pub mod knowledge;
pub mod orchestration;
pub mod pipeline;
pub mod rendering;
pub mod similarity;
pub mod typedb;
pub mod vm;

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
pub use fission_knowledge::{
    KnowledgeApplicationSite, KnowledgeClaimProvenance, KnowledgeKind, KnowledgeProvenance,
    KnowledgeRecord, KnowledgeStatus,
};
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
    IncompleteLift, IncompleteLiftCause, LiftedFunction, RustSleighDecompileConfig,
    RustSleighDecompileResult, RustSleighPipelineEvidence, decompile_with_rust_sleigh,
    decompile_with_rust_sleigh_with_facts, forget_thumb_call_targets, lift_function_pcode,
    select_nir_output_from_prebuilt_pcode, select_nir_output_from_prebuilt_pcode_with_facts,
};

pub type DecompileEngineMode = NirEngineMode;
pub type DecompileSelection = NirSelection;
pub type DecompileRoutingDecision = NirRoutingDecision;
pub type WorkerRequest = NirWorkerRequest;
pub type WorkerResponse = NirWorkerResponse;

/// Size the pool that whole-program analysis runs on, for a process that
/// bounds its own parallelism. A process that already built the pool keeps it.
pub fn size_analysis_pool(threads: usize) {
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build_global();
}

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
