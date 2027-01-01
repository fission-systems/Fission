//! Preview/NIR orchestration: builder → normalize → structuring → render.
//!
//! Owns the top-level `render_mlil_preview*` / `render_nir*` entrypoints that
//! wire owner layers together. **Semantic ownership (ADR 0012):**
//! - builder / PreviewBuilder: `fission-pcode` (p-code → HIR materialize)
//! - normalize: `fission-midend-normalize` (called directly below)
//! - structuring: `fission-midend-structuring` free-fns + PreviewBuilder host
//! - print: [`crate::render`] (NIR/HIR dual layer)
//!
//! This module must not re-implement owner logic; it only sequences stages.

use super::builder::apply_pre_hir_debug_array_hints_with_pointer_size;
use super::type_overlay::apply_type_hints;
use super::{
    DecompFacts, GhidraActionConcept, MlilPreviewError, MlilPreviewOptions, NirRenderOptions,
    NirTypeContext, PreviewBuildStats, PreviewBuilder, PreviewHintStats, PreviewTypeContext,
    discover_guarded_tail_candidates_for_stats, record_ghidra_action_stage,
    record_ghidra_clean_room_pipeline_complete, recover_global_symbol_accesses, structuring,
};
use crate::pcode::PcodeFunction;
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_midend_structuring::StructuringHost;
// Owner crate (not pcode re-export path) — keeps orchestrate boundary explicit.
use fission_midend_normalize::{
    GlobalSymbolContext, NormalizeContext, apply_callsite_type_prop_pass,
    normalize_hir_function_with_context_and_facts, take_normalize_wave_stats,
};
use std::time::Instant;

#[cfg(test)]
thread_local! {
    /// The mechanical (un-presented) print of the last render on this thread.
    /// The pipeline emits one surface; tests of builder/structuring shape need
    /// the form before presentation, so it is recorded here rather than added
    /// to the public result.
    static MECHANICAL_PRINT: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };

    /// The last render's output surface before positional naming.
    static BUILDER_NAMED_PRINT: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// Test-only: the public renderers, printing the builder's variable names.
/// Builder and structuring tests assert on those names (`uVar1`, `param_2`,
/// `local_8`), so they import these in place of the public functions, whose
/// positional names (ADR 0011 §8) say nothing about where a value came from.
#[cfg(test)]
pub(crate) mod builder_names {
    use super::*;

    fn builder_named(
        rendered: Result<String, MlilPreviewError>,
    ) -> Result<String, MlilPreviewError> {
        rendered.map(|_| {
            BUILDER_NAMED_PRINT
                .with(|slot| slot.borrow_mut().take())
                .expect("a successful render records its builder-named print")
        })
    }

    pub(crate) fn render_mlil_preview(
        pcode: &PcodeFunction,
        name: &str,
        address: u64,
        options: &MlilPreviewOptions,
    ) -> Result<String, MlilPreviewError> {
        builder_named(super::render_mlil_preview(pcode, name, address, options))
    }

    pub(crate) fn render_mlil_preview_with_context(
        pcode: &PcodeFunction,
        name: &str,
        address: u64,
        options: &MlilPreviewOptions,
        type_context: Option<&PreviewTypeContext>,
    ) -> Result<String, MlilPreviewError> {
        builder_named(super::render_mlil_preview_with_context(
            pcode,
            name,
            address,
            options,
            type_context,
        ))
    }

    pub(crate) fn render_mlil_preview_with_binary_and_context(
        pcode: &PcodeFunction,
        name: &str,
        address: u64,
        options: &MlilPreviewOptions,
        binary: Option<&LoadedBinary>,
        type_context: Option<&PreviewTypeContext>,
        decomp_facts: Option<&mut dyn DecompFacts>,
    ) -> Result<String, MlilPreviewError> {
        builder_named(super::render_mlil_preview_with_binary_and_context(
            pcode,
            name,
            address,
            options,
            binary,
            type_context,
            decomp_facts,
        ))
    }

    pub(crate) fn render_nir_with_context(
        pcode: &PcodeFunction,
        name: &str,
        address: u64,
        options: &NirRenderOptions,
        type_context: Option<&NirTypeContext>,
        decomp_facts: Option<&mut dyn DecompFacts>,
    ) -> Result<String, MlilPreviewError> {
        builder_named(super::render_nir_with_context(
            pcode,
            name,
            address,
            options,
            type_context,
            decomp_facts,
        ))
    }
}

/// Test-only: render `pcode` and return the mechanical print of the structured
/// tree, before HIR presentation.
#[cfg(test)]
pub(crate) fn render_mechanical_preview(
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
    options: &MlilPreviewOptions,
) -> Result<String, MlilPreviewError> {
    render_mechanical_preview_with_context(pcode, name, address, options, None)
}

/// As [`render_mechanical_preview`], with a type context.
#[cfg(test)]
pub(crate) fn render_mechanical_preview_with_context(
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> Result<String, MlilPreviewError> {
    MECHANICAL_PRINT.with(|slot| *slot.borrow_mut() = None);
    render_mlil_preview_with_context(pcode, name, address, options, type_context)?;
    Ok(MECHANICAL_PRINT
        .with(|slot| slot.borrow_mut().take())
        .expect("a successful render records its mechanical print"))
}

/// Typed result for one successful NIR/MLIL render.
///
/// The legacy render functions still return only their primary code for API
/// compatibility. New orchestration code should use this result so snapshots
/// and telemetry travel with the render that produced them instead of being
/// consumed from separate observation calls.
#[derive(Debug, Clone, PartialEq)]
pub struct NirDecompileOutput {
    pub code: String,
    /// Provenance for the lines of `code`.
    pub line_mappings: Vec<crate::render::RecoveredLineMapping>,
    pub raw_hir: Option<super::PreHirFunction>,
    pub prehir: Option<super::PreHirFunction>,
    pub hir_function: Option<super::HirFunction>,
    /// The tree `code` was printed from: the final HIR after presentation,
    /// under the builder's variable names (`surface_names` gives the printed
    /// spelling). `hir_function` is captured before type hints, global
    /// recovery and presentation, all of which change what the printed code
    /// computes.
    pub printed_hir: Option<super::HirFunction>,
    /// The name `code` spells for each variable and stack slot that has
    /// another name in `prehir`, `printed_hir` or `stack_slot_cfa_offsets`.
    /// `recovered_variables` and `line_mappings` already use it.
    pub surface_names: std::collections::BTreeMap<String, String>,
    /// The file-scope objects `code` declares, with their types and
    /// addresses.
    pub printed_globals: Vec<crate::render::PrintedGlobal>,
    /// Each stack slot's offset from the canonical frame address (the stack
    /// pointer before the call that entered the function), by the name the
    /// builder gave it. A slot whose relation to the frame is not proven is
    /// absent.
    pub stack_slot_cfa_offsets: std::collections::BTreeMap<String, i64>,
    /// The callees `code` calls with a declared, not recovered, prototype.
    pub declared_callees: std::collections::BTreeSet<String>,
    pub recovered_variables: Option<Vec<crate::render::RecoveredVariable>>,
    /// The return type as the printed signature spells it, read from
    /// `printed_hir`. `None` when the output was produced without the tree
    /// (the out-of-process worker returns text only).
    pub recovered_return_type: Option<String>,
    /// Isolated metrics for the HIR presentation stage (excluding type overlay
    /// and global symbol recovery). Present whenever the tree was printed.
    pub presentation_metrics: Option<fission_midend_core::ir::PresentationStageMetrics>,
    pub build_stats: Option<PreviewBuildStats>,
    pub hint_stats: Option<PreviewHintStats>,
}

/// Per-stage structural metrics across the snapshots captured on [`NirDecompileOutput`].
///
/// All four stages share [`fission_midend_core::ir::IrStructuralMetrics`] so
/// counts are directly comparable across stages.
///
/// **Important baseline caveat:** at the current execution boundary,
/// `raw_hir` is captured after `PreviewBuilder::build_hir`, which still embeds
/// control-flow structuring (`CollapseDriver::run`). It is **not** a pure
/// Builder baseline until BA-04/BA-05 separate Builder from Structuring.
/// Likewise, `prehir` is captured after `normalize_hir_function_with_context_and_facts`,
/// `hir_function` after post-layout cleanup and HIR conversion, and
/// `printed_hir` after type overlay, global recovery, and presentation. Use
/// [`NirDecompileOutput::presentation_metrics`] for isolated presentation impact.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PipelineStageMetrics {
    pub raw_hir: Option<fission_midend_core::ir::IrStructuralMetrics>,
    pub prehir: Option<fission_midend_core::ir::IrStructuralMetrics>,
    pub hir_function: Option<fission_midend_core::ir::IrStructuralMetrics>,
    pub printed_hir: Option<fission_midend_core::ir::IrStructuralMetrics>,
}

impl NirDecompileOutput {
    /// Compute deterministic structural metrics for each snapshot present on this output.
    pub fn stage_snapshot_metrics(&self) -> PipelineStageMetrics {
        PipelineStageMetrics {
            raw_hir: self.raw_hir.as_ref().map(measure_prehir_snapshot),
            prehir: self.prehir.as_ref().map(measure_prehir_snapshot),
            hir_function: self
                .hir_function
                .as_ref()
                .map(fission_midend_core::ir::IrStructuralMetrics::of_hir),
            printed_hir: self
                .printed_hir
                .as_ref()
                .map(fission_midend_core::ir::IrStructuralMetrics::of_hir),
        }
    }
}

fn measure_prehir_snapshot(
    func: &super::PreHirFunction,
) -> fission_midend_core::ir::IrStructuralMetrics {
    let body = fission_midend_prehir::ir::prehir_stmts_to_hir_stmts(func.body.clone());
    let hir = func.clone().into_hir_function(body);
    fission_midend_core::ir::IrStructuralMetrics::of_hir(&hir)
}

/// Decode `pcode` into a raw `PreHirFunction` only -- no normalize,
/// structuring, or render. A deliberately independent, lighter-weight path
/// from `render_mlil_preview_with_binary_and_context`'s own inline
/// `build_hir` call (not extracted from it): that call site's error path
/// also does telemetry/stats attribution and an unsupported-opcode
/// inventory event that a whole-program pre-pass calling this for every
/// function in a binary has no use for and shouldn't pay for, and keeping
/// the two independent means this can't change that path's own tested
/// behavior at all.
///
/// Used by `fission-decompiler`'s whole-program call-arity pre-pass: real
/// argument recovery (`call_recovery.rs`) with no normalize-stage pruning,
/// for every function in a binary, without the cost of a full render.
pub fn build_raw_hir(
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
    options: &MlilPreviewOptions,
    binary: Option<&LoadedBinary>,
    type_context: Option<&PreviewTypeContext>,
) -> Result<super::PreHirFunction, MlilPreviewError> {
    let plain = super::pure_userops::with_plain_pure_userops(pcode, &options.userops);
    let pcode = plain.as_ref().unwrap_or(pcode);
    let without_noops = super::cfg::without_callother_noops(pcode, options);
    let pcode = without_noops.as_ref().unwrap_or(pcode);
    let casts = super::cfg::with_unsigned_float_truncs(pcode, options);
    let pcode = casts.as_ref().unwrap_or(pcode);
    let folded = super::cfg::fold_abi_proven_local_branches(pcode, binary, options);
    let pcode = folded.as_ref().unwrap_or(pcode);
    let cond_noreturn = super::cfg::truncate_blocks_at_proven_conditional_noreturn_calls(
        pcode,
        options,
        binary,
        type_context,
    );
    let pcode = cond_noreturn.as_ref().unwrap_or(pcode);
    let prepared = super::cfg::with_landing_pad_entry_definitions(pcode, binary, options);
    let (pcode, options) = match &prepared {
        Some((pcode, options)) => (pcode, options),
        None => (pcode, options),
    };
    let split = super::cfg::split_complex_instruction_local_cfg(pcode);
    let pcode = split.as_ref().unwrap_or(pcode);
    let external_exits =
        super::cfg::split_external_conditional_branches(pcode, binary, type_context);
    let pcode = external_exits.as_ref().unwrap_or(pcode);
    let thunk_returns =
        super::cfg::with_return_thunk_jumps(pcode, address, binary, type_context, options);
    let pcode = thunk_returns.as_ref().unwrap_or(pcode);
    let popped_returns = super::cfg::with_popped_returns(pcode, options)?;
    let (pcode, options) = match &popped_returns {
        Some((pcode, options)) => (pcode, options),
        None => (pcode, options),
    };
    let wide_result = match popped_returns {
        Some(_) => None,
        None => super::cfg::with_wide_result_register(pcode, options),
    };
    let options = wide_result.as_ref().unwrap_or(options);
    let mut builder = PreviewBuilder::new_with_binary(pcode, options, binary, type_context);
    // Only call arities and parameter types are read from this build.
    builder.disable_join_web_repair();
    builder.build_hir(name, address)
}

pub fn render_mlil_preview(
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
    options: &MlilPreviewOptions,
) -> Result<String, MlilPreviewError> {
    render_mlil_preview_with_binary_and_context(pcode, name, address, options, None, None, None)
}

pub fn render_nir(
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
    options: &NirRenderOptions,
) -> Result<String, MlilPreviewError> {
    render_mlil_preview(pcode, name, address, options)
}

pub fn render_mlil_preview_with_context(
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> Result<String, MlilPreviewError> {
    render_mlil_preview_with_binary_and_context(
        pcode,
        name,
        address,
        options,
        None,
        type_context,
        None,
    )
}

/// A stage-boundary structural violation fails the function only under
/// `FISSION_VERIFY_IR=each` (development/CI). In every other mode the output
/// is kept and the violation is counted in `NirBuildStats`, so a validator
/// finding never costs a decompile its output.
fn boundary_violation(
    mode: fission_midend_core::ir::ValidationMode,
    report: &fission_midend_core::ir::StructuralValidationReport,
) -> Result<(), MlilPreviewError> {
    if mode == fission_midend_core::ir::ValidationMode::VerifyEach {
        return Err(MlilPreviewError::IrInvariantViolation);
    }
    fission_midend_core::ir::note_boundary_violations(report.violations.len().max(1));
    Ok(())
}

// Test seam: when set, the HIR-boundary stage sees one structural finding.
#[cfg(test)]
thread_local! {
    pub(crate) static INJECT_HIR_BOUNDARY_FINDING: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

fn reborrow_decomp_facts<'borrow, 'facts>(
    decomp_facts: &'borrow mut Option<&'facts mut (dyn DecompFacts + 'facts)>,
) -> Option<&'borrow mut (dyn DecompFacts + 'borrow)>
where
    'facts: 'borrow,
{
    match decomp_facts {
        Some(facts) => Some(&mut **facts),
        None => None,
    }
}

pub fn render_mlil_preview_with_binary_and_context(
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
    options: &MlilPreviewOptions,
    binary: Option<&LoadedBinary>,
    type_context: Option<&PreviewTypeContext>,
    decomp_facts: Option<&mut dyn DecompFacts>,
) -> Result<String, MlilPreviewError> {
    render_mlil_preview_with_binary_and_context_output(
        pcode,
        name,
        address,
        options,
        binary,
        type_context,
        decomp_facts,
    )
    .map(|output| output.code)
}

fn effective_pointer_size(options: &NirRenderOptions) -> u32 {
    if options.pointer_size != 0 {
        options.pointer_size
    } else if options.is_64bit {
        8
    } else {
        4
    }
}

struct BuiltPreHir {
    hir: super::PreHirFunction,
    build_stats: PreviewBuildStats,
    debug_cfa_stack_offset_bias: Option<i64>,
    string_literal_alternates: std::collections::HashMap<String, String>,
    string_literal_addresses: crate::midend::HashMap<String, Option<u64>>,
    lsda_landing_pad_labels: crate::midend::HashSet<String>,
    block_layout: fission_midend_structuring::cleanup::BlockLayout,
    refined_operand_metatype_names: crate::midend::HashSet<String>,
    register_namer: crate::midend::cspec::RegisterNamer,
    register_origins: crate::midend::HashMap<String, (u64, u32)>,
    variable_instruction_addresses: crate::midend::HashMap<String, Vec<u64>>,
    single_definition_addresses: std::collections::HashMap<String, u64>,
    stack_slot_offsets: Vec<(String, i64)>,
    stack_slot_cfa_offsets: std::collections::BTreeMap<String, i64>,
}

fn render_mlil_preview_with_binary_and_context_output(
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
    options: &MlilPreviewOptions,
    binary: Option<&LoadedBinary>,
    type_context: Option<&PreviewTypeContext>,
    decomp_facts: Option<&mut dyn DecompFacts>,
) -> Result<NirDecompileOutput, MlilPreviewError> {
    // Type-context facts are computed alongside the builder input, while the
    // renderer receives the stable render-options contract. Copy the
    // structured callable aliases into that contract once so both NIR and HIR
    // project rendering see the same DWARF evidence without making the printer
    // depend on the loader.
    let mut effective_options = options.clone();
    if let Some(type_context) = type_context {
        effective_options.function_type_aliases = type_context.function_type_aliases.clone();
    }
    let plain = super::pure_userops::with_plain_pure_userops(pcode, &effective_options.userops);
    let pcode = plain.as_ref().unwrap_or(pcode);
    let without_noops = super::cfg::without_callother_noops(pcode, &effective_options);
    let pcode = without_noops.as_ref().unwrap_or(pcode);
    let casts = super::cfg::with_unsigned_float_truncs(pcode, &effective_options);
    let pcode = casts.as_ref().unwrap_or(pcode);
    let folded = super::cfg::fold_abi_proven_local_branches(pcode, binary, &effective_options);
    let pcode = folded.as_ref().unwrap_or(pcode);
    let cond_noreturn = super::cfg::truncate_blocks_at_proven_conditional_noreturn_calls(
        pcode,
        &effective_options,
        binary,
        type_context,
    );
    let pcode = cond_noreturn.as_ref().unwrap_or(pcode);
    let noreturn_call_sites = super::cfg::proven_conditional_noreturn_call_sites(
        pcode,
        &effective_options,
        binary,
        type_context,
    );
    let landing_pads =
        super::cfg::with_landing_pad_entry_definitions(pcode, binary, &effective_options);
    let (pcode, options) = match &landing_pads {
        Some((pcode, options)) => (pcode, options),
        None => (pcode, &effective_options),
    };
    let split = super::cfg::split_complex_instruction_local_cfg(pcode);
    let pcode = split.as_ref().unwrap_or(pcode);
    let external_exits =
        super::cfg::split_external_conditional_branches(pcode, binary, type_context);
    let pcode = external_exits.as_ref().unwrap_or(pcode);
    let thunk_returns =
        super::cfg::with_return_thunk_jumps(pcode, address, binary, type_context, options);
    let pcode = thunk_returns.as_ref().unwrap_or(pcode);
    let popped_returns = super::cfg::with_popped_returns(pcode, options)?;
    let (pcode, options) = match &popped_returns {
        Some((pcode, options)) => (pcode, options),
        None => (pcode, options),
    };
    let wide_result = match popped_returns {
        Some(_) => None,
        None => super::cfg::with_wide_result_register(pcode, options),
    };
    let options = wide_result.as_ref().unwrap_or(options);
    let debug = RenderDebugFlags::from_env();
    let debug_log = |stage: &str| {
        if debug.preview_debug {
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(format!("/tmp/fission_preview_{address:x}.log"))
                .and_then(|mut f| {
                    std::io::Write::write_all(
                        &mut f,
                        format!("[mlil-preview] stage={stage}\n").as_bytes(),
                    )
                });
        }
    };
    if debug.preview_debug {
        let _ = std::fs::remove_file(format!("/tmp/fission_preview_{address:x}_unsupported.json"));
    }
    let target_profile = options.target_profile();
    if !target_profile.preview_eligible {
        return Err(MlilPreviewError::UnsupportedArchitectureDetailed);
    }

    let validation_mode = fission_midend_core::ir::ValidationMode::from_env();
    fission_midend_prehir::action_pipeline::clear_last_pipeline_validation_error();
    let _ = fission_midend_core::ir::take_boundary_violation_count();

    if let Err(err) = pcode.validate() {
        if debug.diag || debug.preview_debug {
            eprintln!("[mlil-preview] invalid pcode shape fn=0x{address:x} err={err}");
        }
        return Err(MlilPreviewError::UnsupportedPattern("invalid pcode shape"));
    }

    let mut wave_guard = fission_midend_core::wave_stats::WaveStatsGuard::new();
    let build_start = Instant::now();
    if debug.preview_debug {
        eprintln!("[mlil-preview] stage=build_hir start fn=0x{address:x}");
    }
    debug_log("build_hir_start");
    let built = if super::builder_v2::is_builder_v2_enabled() {
        let flat = super::builder_v2::build_flat_prehir(
            pcode,
            name,
            address,
            options,
            binary,
            type_context,
        )
        .map_err(|err| {
            if debug.preview_debug {
                eprintln!(
                    "[mlil-preview] stage=build_flat_prehir error fn=0x{address:x} err={err}"
                );
            }
            debug_log("build_hir_error");
            err
        })?;
        MlilPreviewError::work_budget_checkpoint()?;
        if validation_mode != fission_midend_core::ir::ValidationMode::Off
            && let Err(report) = fission_midend_prehir::validate_flat_prehir(&flat)
        {
            if debug.diag || debug.preview_debug {
                eprintln!("[mlil-preview] flat invariant violation fn=0x{address:x}: {report}");
            }
            let structural = report.into_structural_report("stage:build_flat_prehir", 0);
            boundary_violation(validation_mode, &structural)?;
        }
        let outcome =
            fission_midend_structuring::fcs::flat_adapter::structure_flat_prehir_by_fcs_detailed(
                &flat,
                &fission_midend_structuring::fcs::flat_adapter::FlatFcsConfig::default(),
            );
        let hir = match outcome {
            fission_midend_structuring::fcs::flat_adapter::FlatFcsOutcome::Emitted {
                function,
                ..
            } => function,
            fission_midend_structuring::fcs::flat_adapter::FlatFcsOutcome::Declined(reason) => {
                if debug.diag || debug.preview_debug {
                    eprintln!(
                        "[mlil-preview] builder_v2 fcs declined fn=0x{address:x}: {reason:?}"
                    );
                }
                return Err(MlilPreviewError::UnsupportedPattern(
                    "builder_v2_fcs_declined",
                ));
            }
            fission_midend_structuring::fcs::flat_adapter::FlatFcsOutcome::Rejected {
                error,
                ..
            } => {
                if debug.diag || debug.preview_debug {
                    eprintln!("[mlil-preview] builder_v2 fcs rejected fn=0x{address:x}: {error:?}");
                }
                return Err(MlilPreviewError::UnsupportedPattern(
                    "builder_v2_fcs_rejected",
                ));
            }
        };
        let lsda_landing_pad_labels = flat
            .landing_pads
            .iter()
            .filter_map(|pad| {
                let key = flat.block(*pad)?.target_key;
                Some(fission_midend_structuring::helpers::block_label(key))
            })
            .collect();
        let register_origins = flat.register_origins().into_iter().collect();
        let variable_instruction_addresses =
            flat.variable_instruction_addresses().into_iter().collect();
        let stack_slot_offsets = flat.stack_slot_offsets();
        let stack_slot_cfa_offsets = flat.stack_slot_cfa_offsets();
        let string_literal_addresses = flat
            .metadata
            .string_literal_addresses
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        let string_literal_alternates = flat
            .metadata
            .string_literal_alternates
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let refined_operand_metatype_names = flat
            .metadata
            .refined_operand_metatype_names
            .iter()
            .cloned()
            .collect();
        BuiltPreHir {
            hir,
            build_stats: flat.stats,
            debug_cfa_stack_offset_bias: flat.abi.debug_cfa_stack_offset_bias,
            string_literal_alternates,
            string_literal_addresses,
            lsda_landing_pad_labels,
            block_layout: fission_midend_structuring::cleanup::BlockLayout::Decided,
            refined_operand_metatype_names,
            register_namer: crate::midend::cspec::RegisterNamer::from_options(options),
            register_origins,
            variable_instruction_addresses,
            single_definition_addresses: std::collections::HashMap::new(),
            stack_slot_offsets,
            stack_slot_cfa_offsets,
        }
    } else {
        let mut builder = PreviewBuilder::new_with_binary(pcode, options, binary, type_context);
        let hir = builder.build_hir(name, address).map_err(|err| {
            if debug.preview_debug {
                eprintln!("[mlil-preview] stage=build_hir error fn=0x{address:x} err={err}");
            }
            if matches!(err, MlilPreviewError::UnsupportedPattern("opcode")) {
                builder.record_unsupported_inventory_event(
                    "build_hir_error",
                    None,
                    None,
                    None,
                    Some(address),
                    None,
                    true,
                    "render_mlil_preview_with_context",
                );
            }
            debug_log("build_hir_error");
            err
        })?;
        MlilPreviewError::work_budget_checkpoint()?;
        let build_stats = builder.preview_build_stats();
        let debug_cfa_stack_offset_bias = builder.debug_cfa_stack_offset_bias();
        let string_literal_alternates = builder.string_literal_alternates();
        let string_literal_addresses = builder.string_literal_addresses.clone();
        let lsda_landing_pad_labels = builder.lsda_landing_pad_labels();
        let block_layout = builder.structuring.block_layout;
        let refined_operand_metatype_names =
            std::mem::take(&mut builder.refined_operand_metatype_names);
        let register_namer = builder.register_namer().clone();
        // Always drain the register-origin side channel on the legacy path even
        // when `type_context` is `None`, so leftover entries cannot leak across
        // unrelated functions compiled on the same thread.
        let register_origins = builder.take_register_origins();
        let variable_instruction_addresses = builder.recovered_variable_instruction_addresses();
        let single_definition_addresses = builder
            .recovered_single_definition_addresses()
            .into_iter()
            .collect();
        let stack_slot_offsets = builder.stack_slot_offsets();
        let stack_slot_cfa_offsets = builder.stack_slot_cfa_offsets();
        BuiltPreHir {
            hir,
            build_stats,
            debug_cfa_stack_offset_bias,
            string_literal_alternates,
            string_literal_addresses,
            lsda_landing_pad_labels,
            block_layout,
            refined_operand_metatype_names,
            register_namer,
            register_origins,
            variable_instruction_addresses,
            single_definition_addresses,
            stack_slot_offsets,
            stack_slot_cfa_offsets,
        }
    };
    let BuiltPreHir {
        mut hir,
        mut build_stats,
        debug_cfa_stack_offset_bias,
        string_literal_alternates,
        string_literal_addresses,
        lsda_landing_pad_labels,
        block_layout,
        refined_operand_metatype_names,
        register_namer,
        register_origins,
        variable_instruction_addresses,
        single_definition_addresses: definitions,
        stack_slot_offsets,
        stack_slot_cfa_offsets,
    } = built;
    let pointer_size = effective_pointer_size(options);
    if let Some(context) = type_context {
        let _ = apply_pre_hir_debug_array_hints_with_pointer_size(
            &mut hir,
            context,
            debug_cfa_stack_offset_bias,
            pointer_size,
        );
    }
    if validation_mode != fission_midend_core::ir::ValidationMode::Off
        && let Err(report) = fission_midend_prehir::ir::validate_prehir_function(
            &hir,
            fission_midend_core::ir::IrInvariantSet::PREHIR_BUILD_STAGE,
            "stage:build_hir",
            0,
        )
    {
        if debug.diag || debug.preview_debug {
            eprintln!(
                "[mlil-preview] invariant violation after build_hir fn=0x{address:x}: {report}"
            );
        }
        boundary_violation(validation_mode, &report)?;
    }
    // Returned raw observation, captured for the typed output for the same
    // reason the legacy compatibility snapshot exists below
    // below, but captured *before* `normalize_hir_function` runs rather than
    // after: `apply_callsite_type_prop_pass` (an early pass inside
    // `normalize_hir_function`'s type-signature fixed point) truncates each
    // call's `args` down to the callee's own body-inferred arity via
    // `prune_known_api_call_args_stmts`, and only afterwards does
    // `apply_interproc_callsite_arity_pass` (a later cleanup-stage pass)
    // observe `args.len()` per call site into
    // `PreHirFunction::callee_observed_max_arity` -- so by construction that
    // field can never see more args than the callee's own preview-inferred
    // arity already implied, making it useless for the one thing it was
    // meant for (recovering a caller-observed arity *wider* than what the
    // callee's own body reveals). This snapshot captures `hir` right after
    // the builder's raw argument recovery (`call_recovery.rs`, which reads
    // real register writes at each call site with no arity cap at all) and
    // before any pruning touches it.
    let raw_hir = hir.clone();
    record_ghidra_action_stage(&mut build_stats, GhidraActionConcept::FuncdataBuild);
    record_ghidra_action_stage(&mut build_stats, GhidraActionConcept::HeritageValueRecovery);
    if pcode.blocks.len() > 1 || build_stats.structuring_duration_ms > 0 {
        record_ghidra_action_stage(&mut build_stats, GhidraActionConcept::BlockGraphStructuring);
    }
    if debug.diag {
        eprintln!(
            "[DIAG] build_hir done: fn=0x{address:x} elapsed={:.3}s body_stmts={} locals={}",
            build_start.elapsed().as_secs_f64(),
            hir.body.len(),
            hir.locals.len()
        );
    }
    if debug.preview_debug {
        eprintln!("[mlil-preview] stage=normalize start fn=0x{address:x}");
    }
    debug_log("normalize_start");
    let normalize_start = Instant::now();
    let mut normalize_context = NormalizeContext::new(
        GlobalSymbolContext {
            names: options.global_names.clone(),
            sizes: options.global_sizes.clone(),
            storage_names: crate::render::file_scope_storage_names(
                hir.params.iter().map(|binding| binding.name.as_str()),
                hir.locals.iter().map(|binding| binding.name.as_str()),
                options,
            ),
            string_literal_alternates,
        },
        lsda_landing_pad_labels.clone(),
    );
    // A body FCS nested can put two tests of one global into one nest, and the
    // only read of an argument into a loop or a `switch`.
    let nested_by_fcs = block_layout == fission_midend_structuring::cleanup::BlockLayout::Decided;
    normalize_context.calls_change_storage = nested_by_fcs;
    normalize_context.entry_reads_in_loops = nested_by_fcs;
    normalize_context.operand_metatype_names = refined_operand_metatype_names;
    // Stage: midend-normalize (owner crate). `hir` is a real `PreHirFunction`
    // here (builder's native output) -- kept named `hir` through this
    // function for minimal diff, but its type is PreHIR until the explicit
    // conversion below.
    let mut decomp_facts = decomp_facts;
    fission_midend_prehir::action_pipeline::clear_last_pipeline_validation_error();
    normalize_hir_function_with_context_and_facts(
        &mut hir,
        &normalize_context,
        reborrow_decomp_facts(&mut decomp_facts),
    );
    // Normalization stops between passes once a budget runs out; a
    // half-normalized body is never printed.
    MlilPreviewError::work_budget_checkpoint()?;
    if let Some(report) =
        fission_midend_prehir::action_pipeline::take_last_pipeline_validation_error()
    {
        if debug.diag || debug.preview_debug {
            eprintln!("[mlil-preview] pipeline verify-each violation fn=0x{address:x}: {report}");
        }
        return Err(MlilPreviewError::IrInvariantViolation);
    }
    if validation_mode != fission_midend_core::ir::ValidationMode::Off
        && let Err(report) = fission_midend_prehir::ir::validate_prehir_function(
            &hir,
            fission_midend_core::ir::IrInvariantSet::PREHIR_STAGE,
            "stage:normalize",
            1,
        )
    {
        if debug.diag || debug.preview_debug {
            eprintln!(
                "[mlil-preview] invariant violation after normalize fn=0x{address:x}: {report}"
            );
        }
        boundary_violation(validation_mode, &report)?;
    }
    // Returned observation (the typed output owns this snapshot)
    // below): the real `PreHirFunction` structuring is about to consume,
    // captured before any structuring rewrite touches it. Zero effect on
    // `hir` itself -- purely a clone for whoever reads it back via
    // `NirDecompileOutput::prehir`.
    let prehir = hir.clone();
    // Stage: post-structure cleanup pass shim (host residual still in pcode).
    // Provides PassTrace extension point for future per-CollapseRule migration.
    structuring::passes::pipeline::run_structuring_pipeline_with_facts(
        &mut hir,
        debug.diag,
        std::env::var_os("FISSION_PREVIEW_PERF").is_some(),
        reborrow_decomp_facts(&mut decomp_facts),
    );
    // Structuring may wrap/rearrange after normalize; drop pure identity
    // assigns that only become adjacent post-layout.
    let _ = fission_midend_normalize::eliminate_redundant_var_assigns(&mut hir.body);
    // A register-named local holds every value the builder could not give an
    // SSA identity of its own -- typically every call's result in the return
    // register. Give each value web its own variable; only the web that
    // carries the register's entry value keeps the register's name. Runs on
    // the structured body, before the scratch and copy cleanups below, which
    // then see one definition per variable where one value flows.
    //
    // The machine-control registers stay as they are: the stack pointer
    // (`.cspec` `<stackpointer>`), the return target (link register) and the
    // program counter (`.pspec` `<programcounter>`). A write to one of them
    // is machine state, not a value of the source program, and renaming it
    // to a temporary would let the scratch cleanup erase it from the output.
    //
    // An LSDA landing pad is entered from any call in its try range, an edge
    // no `goto` spells: the split adds it from every call to every pad label.
    {
        let split_sets = register_web_split_names_cached(&register_namer, options);
        let (register_names, callee_saved) = &*split_sets;
        let landing_pads = &lsda_landing_pad_labels;
        let split = fission_midend_normalize::split_register_named_variable_webs(
            &mut hir,
            &|name| register_names.contains(name),
            &|name| callee_saved.contains(name),
            &|label| landing_pads.contains(label),
        );
        build_stats.variable_split_candidate_count += split.candidates;
        build_stats.variable_split_name_count += split.split_names;
        build_stats.variable_split_new_variable_count += split.new_variables;
        build_stats.variable_split_declined_count += usize::from(split.declined);
    }
    // Scratch values that cannot reach anything the function observes. This
    // runs here rather than inside normalize because a whole-function
    // definition count -- all normalize has before structuring -- cannot
    // retire a closed dataflow cycle such as `a = b; ... b = a + 1`, where
    // every name has a reader but the graph only feeds itself. Reachability
    // backwards from conditions, stores, calls, returns, and writes to named
    // bindings can. See docs/proposals/2026-08-17-ast-stage-copy-propagation.md.
    let _ = fission_midend_normalize::prune_unobservable_scratch(&mut hir);
    // Fold the copies that survive. A structured statement list is a
    // straight-line run, so a copy carried only inside one list -- dropped at
    // every nested construct, label, goto, and call -- needs no dataflow proof.
    // That is the argument the pre-structuring pass cannot make, which is why
    // it needs a whole-function definition count and a TempPreserved veto.
    // Fold, propagate, fold again. Constant folding turns `x = 200 + 100` into
    // `x = 300`, which only then is a pure copyable the run-scoped pass can
    // carry; and moving an expression to its consumer can in turn put two
    // constants next to each other that were separated when folding last ran
    // before structuring. Two folds bracket the propagation for that reason.
    let propagate_copies = |hir: &mut _| {
        // The pass asks the context which names are global storage.
        let _context = fission_midend_normalize::NormalizeContextGuard::install(&normalize_context);
        fission_midend_normalize::propagate_copies_in_runs(hir)
    };
    let _ = fission_midend_normalize::constant_folding_pass(&mut hir.body);
    let mut structured_copies_changed = propagate_copies(&mut hir);
    let _ = fission_midend_normalize::constant_folding_pass(&mut hir.body);
    // Folding can turn a computed definition into a constant one, which is only
    // then a pure copyable the run-scoped pass can carry. Propagate once more so
    // the group reaches a fixpoint instead of stopping one step short.
    structured_copies_changed |= propagate_copies(&mut hir);
    let _ = fission_midend_normalize::prune_unobservable_scratch(&mut hir);
    // Run-scoped propagation can expose the stable source binding at an API
    // call only after CFG structuring, e.g. `stream_alias = param_1;
    // fputs(text, stream_alias)` becoming `fputs(text, param_1)`.  Re-run the
    // existing call-site contract on that simpler, equivalent body so the
    // exact API parameter type reaches the source binding. Deliberately do not
    // re-run the whole type fixed point here: doing so would reconsider
    // unrelated return, signedness, aggregate, and pointer-depth facts after
    // layout. This ordering avoids unsound backward typing through a reused
    // PreHIR name with multiple definitions while keeping the late scope local
    // to bindings newly exposed at calls.
    if structured_copies_changed {
        let _ = apply_callsite_type_prop_pass(&mut hir);
    }
    // The dead/identity cleanup above can expose an alias-only block that did
    // not exist at structuring time. Retarget its function-scoped predecessors
    // before crossing the canonical PreHIR -> HIR boundary.
    let protected = lsda_landing_pad_labels;
    let body = std::mem::take(&mut hir.body);
    // Shared terminal tails (bare epilogues, abort handlers, cleanup-and-return
    // blocks) are emitted once with every other predecessor reaching them by
    // `goto`. Copying a *terminal* tail into its jump sites is behaviour-
    // preserving and removes the jump -- the AST-level analog of Ghidra's
    // `ActionReturnSplit` / angr SAILR's `ReturnDuplicatorHigh`. Runs after the
    // alias pass so aliased labels are already canonicalized to one target.
    // A forward `if (cond) { goto L; } SPAN; L:` says "run SPAN when cond is
    // false". Inverting the guard states that directly and drops the jump.
    // A join block can be lexically adjacent to only one predecessor, so
    // `sum(P - 1)` jumps are structural -- but a block every predecessor
    // *jumps* to is paying one more than that. Relocating it after one of them
    // claims that free adjacency, the same ordering-before-goto-marking
    // principle as Ghidra's `orderBlocks` in `ActionFinalStructure`.
    // The layout rewrites above run after normalize and can create new
    // structured fallthroughs. In particular, guard inversion may wrap a span
    // ending in `goto L` inside an `if` immediately followed by `L`. Re-run the
    // idempotent structuring finalizer so its parent-successor-aware goto rule
    // sees the final layout, then prune labels made unreferenced by any of the
    // post-layout rewrites.
    // Finalization can expose another bounded terminal tail: for example, the
    // first duplication may retire an inner shared return label, making its
    // predecessor a complete return tail only after the surrounding residual
    // labels and fallthroughs are finalized. Give the existing proof one more
    // chance, then remove labels made dead by that second rewrite. This stays
    // builder-free and uses the same terminality, loop-control, label, and
    // growth admission as the first invocation.
    // What the binary's own no-return fixpoint proved, so the `else` unwrap
    // can recognize a `sub_XXXX` wrapper around `exit` for what it is. Only a
    // proof: a callee preview's `may_exit` is "might not return", and the
    // unwrap runs the lifted arm after the call whenever the call returns.
    let proven_no_return = |target: &str| {
        type_context.is_some_and(|ctx| {
            ctx.call_effect_summaries
                .get(target)
                .is_some_and(fission_midend_core::ir::NirCallEffectSummary::proves_no_return)
        })
    };
    let body = fission_midend_structuring::cleanup::finalize_post_layout_body_with(
        &protected,
        body,
        block_layout,
        fission_midend_structuring::cleanup::ProvenNoReturn {
            callee: &proven_no_return,
            call_site: &|address| noreturn_call_sites.contains(&address),
        },
    );
    // Layout cleanup copies a join's tail into each arm of the branch above
    // it; a value the join merged per path is a select on that branch, which
    // every copy now sits under. Fold it to the arm's own value.
    hir.body = body;
    fission_midend_normalize::fold_branch_decided_selects(&mut hir);
    // Last, once every guard sits with its comparison and no rule that moves
    // a `!` into a comparison runs again: restate float predicates without
    // `__isnan` where an operator has the same NaN behaviour.
    fission_midend_normalize::fold_unordered_predicates(&mut hir);
    // Normalize states each widening cast's extension against the binding
    // types it ends with. The copy propagation and call-site typing above run
    // after that and can leave a variable of the other signedness under such
    // a cast (`return (ulong)local_18` with `local_18: int` sign-extends a
    // value `INT_ZEXT` zero-extended). Restate it for variable operands at the
    // last point binding types change.
    let _ = fission_midend_normalize::canonicalize_extension_binding_casts_over_variables(&mut hir);
    // The real PreHirFunction -> HirFunction boundary: structuring's CFG-to-AST
    // rewrite is done, so `hir.body` (still `Vec<PreHirStmt>`) is converted to
    // the genuinely separate `HirStmt` grammar and `hir` is rebound to a
    // real `HirFunction` from here on -- not a type pun, an actual
    // structural conversion (`prehir_stmts_to_hir_stmts`).
    let hir_body = fission_midend_prehir::ir::prehir_stmts_to_hir_stmts(hir.body.clone());
    let mut hir = hir.into_hir_function(hir_body);
    let mut protected_labels: Vec<String> = protected.into_iter().collect();
    protected_labels.sort();
    hir.protected_labels = protected_labels;
    hir.has_unknown_arity_prototype = binary
        .and_then(|binary| binary.function_at_exact(address))
        .is_some_and(is_unknown_arity_thunk);
    #[cfg(test)]
    if INJECT_HIR_BOUNDARY_FINDING.with(|flag| flag.get()) {
        // A stray `break` outside any loop: a real `StructuredControlExits`
        // finding, so tests can drive the default-mode path end to end.
        hir.body.push(fission_midend_core::ir::HirStmt::Break);
    }
    if validation_mode != fission_midend_core::ir::ValidationMode::Off
        && let Err(report) = fission_midend_core::ir::validate_hir_function(
            &hir,
            fission_midend_core::ir::IrInvariantSet::HIR_STAGE,
            "stage:hir_boundary",
            2,
        )
    {
        if debug.diag || debug.preview_debug {
            eprintln!(
                "[mlil-preview] invariant violation at HIR boundary fn=0x{address:x}: {report}"
            );
        }
        boundary_violation(validation_mode, &report)?;
    }
    // Returned structured observation, captured for the typed output for the
    // same reason the legacy compatibility snapshot exists below
    // above: the fully-finalized `HirFunction` (structured body, plus the
    // `params`/`locals` an interpreter needs) as of the point a real caller
    // would consider structuring's semantic output done -- any remaining
    // steps below this point are printer-facing, not semantic (see
    // `midend/AGENTS.md`: "Do not fix structuring bugs only in `render/printer/`").
    let hir_function = hir.clone();
    record_ghidra_action_stage(&mut build_stats, GhidraActionConcept::Normalize);
    record_ghidra_action_stage(&mut build_stats, GhidraActionConcept::PrototypeTypes);
    build_stats.merge_assign(&wave_guard.take());
    build_stats.ir_invariant_violation_count +=
        fission_midend_core::ir::take_boundary_violation_count();
    // `discover_guarded_tail_candidates_for_stats` is a structuring-side stats
    // pass (re-runs guarded-tail promotion discovery for telemetry, doesn't
    // mutate `hir`) defined for `PreHirStmt` input -- convert back via
    // `hir_stmts_to_prehir_stmts` rather than duplicating the pass for `HirStmt`.
    let normalized_discovery_stats = discover_guarded_tail_candidates_for_stats(
        &fission_midend_prehir::ir::hir_stmts_to_prehir_stmts(hir.body.clone()),
    );
    build_stats.merge_guarded_tail_discovery_assign(&normalized_discovery_stats);
    build_stats.refresh_structuring_reason_families();
    build_stats.build_duration_ms = build_start.elapsed().as_millis() as usize;
    build_stats.normalize_duration_ms = normalize_start.elapsed().as_millis() as usize;
    if debug.diag {
        eprintln!(
            "[DIAG] normalize stage done: fn=0x{address:x} elapsed={:.3}s body_stmts={} locals={}",
            normalize_start.elapsed().as_secs_f64(),
            hir.body.len(),
            hir.locals.len()
        );
    }
    debug_log("normalize_done");
    let mut hint_stats = None;
    let mut type_overlay = None;
    if let Some(context) = type_context {
        if debug.preview_debug {
            eprintln!("[mlil-preview] stage=type_hints start fn=0x{address:x}");
        }
        debug_log("type_hints_start");
        let type_hints_start = Instant::now();
        let (stats, overlay) = apply_type_hints(
            &mut hir,
            context,
            options,
            &register_origins,
            debug_cfa_stack_offset_bias,
            pointer_size,
        );
        hint_stats = Some(stats);
        type_overlay = overlay;
        if debug.diag {
            eprintln!(
                "[DIAG] type_hints done: fn=0x{address:x} elapsed={:.3}s",
                type_hints_start.elapsed().as_secs_f64()
            );
        }
        debug_log("type_hints_done");
    }
    let (options, type_context) = match &type_overlay {
        Some(overlay) => (&overlay.options, Some(&overlay.context)),
        None => (options, type_context),
    };
    recover_global_symbol_accesses(&mut hir, options);
    // Collect the recovered variables here rather than from the snapshot
    // above: this is after the DWARF/signature overlay has put real names and
    // real type names on the bindings, which is what the printed declarations
    // will carry and what a consumer comparing against debug info needs.
    if debug.preview_debug {
        eprintln!("[mlil-preview] stage=print start fn=0x{address:x}");
    }
    debug_log("print_start");
    let print_start = Instant::now();
    // One surface: the structured tree after HIR presentation. `render_nir`
    // and the other string-returning entry points return it too.
    let (printed_hir, presentation_report) =
        crate::render::printed_hir_tree_with_report(&hir, options);
    build_stats
        .fixpoint_metrics
        .entry("presentation".to_string())
        .or_default()
        .record_run(presentation_report.rounds, presentation_report.termination);
    build_stats.presentation_rollback_count += usize::from(presentation_report.rolled_back);
    for code in &presentation_report.violation_codes {
        *build_stats
            .presentation_violation_counts
            .entry((*code).to_string())
            .or_default() += 1;
    }
    let presentation_metrics = presentation_report.metrics;
    let delta = presentation_metrics
        .after
        .delta_from(&presentation_metrics.before);
    build_stats.presentation_stmts_delta += delta.stmts;
    build_stats.presentation_gotos_delta += delta.gotos;
    build_stats.presentation_labels_delta += delta.labels;
    build_stats.presentation_locals_delta += delta.locals;
    build_stats.presentation_casts_delta += delta.casts;
    build_stats.presentation_calls_delta += delta.calls;
    build_stats.presentation_loads_delta += delta.loads;
    let semantic_names = presentation_report.renames;
    // Prepared once for every reader of this print: the code, the types
    // reported beside it and the globals it declares.
    let mut prepared_print = crate::render::prepare_print(&printed_hir, options);
    // Positional names come last, after every pass that reads a name. The
    // code, its variables and its line mappings spell them; `printed_hir`
    // keeps the builder's names for verification.
    let surface = crate::render::positional_surface(
        &crate::render::SurfaceInput {
            hir: &hir,
            printed: &printed_hir,
            semantic: &semantic_names,
            slots: &stack_slot_offsets,
            type_context,
        },
        &mut prepared_print,
        options,
    );
    // The types reported beside the code are spelled the way the code spells
    // them: a function's same-sized layouts that cannot share a definition
    // are named by the printed tree.
    let recovered_return_type = prepared_print
        .with_aggregate_names(|names| crate::render::recovered_return_type(&surface.tree, names));
    let recovered_variables = prepared_print.with_aggregate_names(|names| {
        let mut variables = crate::render::recovered_variables_with_instruction_addresses(
            &hir,
            &variable_instruction_addresses,
            names,
        );
        attach_definition_type_evidence(&hir, &mut variables);
        for variable in &mut variables {
            if let Some(spelled) = surface.names.get(&variable.name) {
                variable.name.clone_from(spelled);
            }
        }
        variables
    });
    #[cfg(test)]
    BUILDER_NAMED_PRINT.with(|slot| {
        *slot.borrow_mut() = crate::render::render_final_surface(
            crate::render::prepare_print(&printed_hir, options),
            &printed_hir,
            options,
            type_context,
            &definitions,
        )
        .ok()
        .map(|(code, _)| code);
    });
    // Read off the preparation before the printer takes it.
    let declared_globals =
        prepared_print.with_aggregate_names(|names| prepared_print.globals(options, names));
    // The same tree in the requested syntax; C is the scored surface and the
    // default. A language this build cannot print is an error, not C.
    let (rendered, line_mappings) = crate::render::render_final_surface(
        prepared_print,
        &surface.tree,
        options,
        type_context,
        &surface_definitions(&definitions, &surface.names),
    )
    .map_err(crate::render::RenderSurfaceError::into_preview_error)?;
    #[cfg(test)]
    MECHANICAL_PRINT.with(|slot| {
        *slot.borrow_mut() = Some(
            crate::render::render_layered_pseudocode_with_provenance(&hir, options, &definitions)
                .nir,
        );
    });
    record_ghidra_action_stage(&mut build_stats, GhidraActionConcept::PrintC);
    record_ghidra_clean_room_pipeline_complete(&mut build_stats);
    build_stats.render_duration_ms = print_start.elapsed().as_millis() as usize;
    build_stats.rendered_code_len = rendered.len();
    fission_core::work_budget::charge(
        fission_core::work_budget::WorkStage::Render,
        rendered.len() as u64,
    );
    if let Some(meter) = fission_core::work_budget::current_work_meter() {
        let usage = meter.usage();
        build_stats.resource_nir_build_work_peak = usage.nir_build;
        build_stats.resource_normalize_work_peak = usage.normalize;
        build_stats.resource_render_work_peak = usage.render;
    }
    MlilPreviewError::work_budget_checkpoint()?;
    if debug.diag {
        eprintln!(
            "[DIAG] print done: fn=0x{address:x} elapsed={:.3}s",
            print_start.elapsed().as_secs_f64()
        );
    }
    if debug.preview_debug {
        eprintln!("[mlil-preview] stage=print done fn=0x{address:x}");
    }
    debug_log("print_done");
    Ok(NirDecompileOutput {
        code: rendered,
        line_mappings,
        raw_hir: Some(raw_hir),
        prehir: Some(prehir),
        hir_function: Some(hir_function),
        printed_globals: {
            let mut globals = declared_globals;
            // A literal normalize re-spelled for its callee's character width
            // names the bytes its first spelling was read from.
            let mut literals = string_literal_addresses.clone();
            let mut printed_names = crate::midend::HashSet::default();
            crate::render::for_each_expr_in_function(&surface.tree, &mut |expr| {
                if let crate::midend::ir::HirExpr::AddressOfGlobal(name) = expr {
                    printed_names.insert(name.clone());
                }
            });
            for (read, alternate) in &normalize_context
                .global_symbols
                .as_ref()
                .map(|symbols| symbols.string_literal_alternates.clone())
                .unwrap_or_default()
            {
                if printed_names.contains(alternate)
                    && let Some(address) = string_literal_addresses.get(read)
                {
                    literals.insert(alternate.clone(), *address);
                }
            }
            globals.extend(crate::render::printed_string_literals(&literals));
            globals
        },
        stack_slot_cfa_offsets,
        declared_callees: crate::render::printed_declared_callees(&surface.tree, options),
        printed_hir: Some(printed_hir),
        surface_names: surface.names,
        recovered_variables: Some(recovered_variables),
        recovered_return_type: Some(recovered_return_type),
        presentation_metrics: Some(presentation_metrics),
        build_stats: Some(build_stats),
        hint_stats,
    })
}

fn is_unknown_arity_thunk(function: &FunctionInfo) -> bool {
    function.kind.as_deref() == Some("import_thunk")
        || (function.is_thunk_like && !function.is_export)
}

#[derive(Debug, Clone, Copy)]
struct RenderDebugFlags {
    diag: bool,
    preview_debug: bool,
}

impl RenderDebugFlags {
    fn from_env() -> Self {
        Self {
            diag: std::env::var_os("FISSION_PREVIEW_DIAG").is_some(),
            preview_debug: std::env::var_os("FISSION_PREVIEW_DEBUG").is_some(),
        }
    }
}

pub fn render_nir_with_context(
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
    options: &NirRenderOptions,
    type_context: Option<&NirTypeContext>,
    decomp_facts: Option<&mut dyn DecompFacts>,
) -> Result<String, MlilPreviewError> {
    render_mlil_preview_with_binary_and_context(
        pcode,
        name,
        address,
        options,
        None,
        type_context,
        decomp_facts,
    )
}

pub fn render_nir_with_binary_and_context(
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
    options: &NirRenderOptions,
    binary: Option<&LoadedBinary>,
    type_context: Option<&NirTypeContext>,
    decomp_facts: Option<&mut dyn DecompFacts>,
) -> Result<String, MlilPreviewError> {
    render_mlil_preview_with_binary_and_context(
        pcode,
        name,
        address,
        options,
        binary,
        type_context,
        decomp_facts,
    )
}

/// Render NIR and return the primary code together with all observations from
/// that same render. This is the typed successor for orchestration callers;
/// the legacy `render_nir_*` functions remain string-returning wrappers.
pub fn render_nir_with_context_output(
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
    options: &NirRenderOptions,
    type_context: Option<&NirTypeContext>,
    decomp_facts: Option<&mut dyn DecompFacts>,
) -> Result<NirDecompileOutput, MlilPreviewError> {
    render_nir_with_binary_and_context_output(
        pcode,
        name,
        address,
        options,
        None,
        type_context,
        decomp_facts,
    )
}

/// Binary-aware typed NIR render result. This calls the canonical pipeline
/// directly and returns every observation owned by that render; legacy string
/// wrappers only project the primary code from this value.
pub fn render_nir_with_binary_and_context_output(
    pcode: &PcodeFunction,
    name: &str,
    address: u64,
    options: &NirRenderOptions,
    binary: Option<&LoadedBinary>,
    type_context: Option<&NirTypeContext>,
    decomp_facts: Option<&mut dyn DecompFacts>,
) -> Result<NirDecompileOutput, MlilPreviewError> {
    render_mlil_preview_with_binary_and_context_output(
        pcode,
        name,
        address,
        options,
        binary,
        type_context,
        decomp_facts,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_non_export_thunk_metadata_marks_unknown_arity() {
        let import_thunk = FunctionInfo {
            kind: Some("import_thunk".to_string()),
            is_thunk_like: true,
            ..FunctionInfo::default()
        };
        let hidden_thunk = FunctionInfo {
            is_thunk_like: true,
            ..FunctionInfo::default()
        };
        let export_thunk = FunctionInfo {
            kind: Some("export_thunk".to_string()),
            is_export: true,
            is_thunk_like: true,
            ..FunctionInfo::default()
        };

        assert!(is_unknown_arity_thunk(&import_thunk));
        assert!(is_unknown_arity_thunk(&hidden_thunk));
        assert!(!is_unknown_arity_thunk(&export_thunk));
        assert!(!is_unknown_arity_thunk(&FunctionInfo::default()));
    }

    #[test]
    fn boundary_violation_fails_only_under_verify_each() {
        use fission_midend_core::ir::{
            IrInvariantSet, IrStage, StructuralValidationReport, ValidationMode,
            take_boundary_violation_count,
        };
        let report = StructuralValidationReport::new(
            IrStage::Hir,
            "test",
            0,
            IrInvariantSet::HIR_STAGE,
            vec![],
        );
        let _ = take_boundary_violation_count();
        assert!(boundary_violation(ValidationMode::StageBoundary, &report).is_ok());
        assert_eq!(take_boundary_violation_count(), 1);
        assert!(boundary_violation(ValidationMode::VerifyEach, &report).is_err());
        assert_eq!(take_boundary_violation_count(), 0);
    }

    #[test]
    fn wave_stats_guard_cleans_up_on_drop() {
        use fission_midend_core::wave_stats::{
            WaveStatsGuard, add_entry_param_promotions, take_normalize_wave_stats,
        };

        // Pollute state inside a scope that aborts/drops without taking
        {
            let _guard = WaveStatsGuard::new();
            add_entry_param_promotions(42);
        }

        // Must be reset on drop
        let leftover = take_normalize_wave_stats();
        assert_eq!(leftover.entry_param_promotion_spill_rename_count, 0);

        // When taken, stats are retained
        {
            let mut guard = WaveStatsGuard::new();
            add_entry_param_promotions(7);
            let stats = guard.take();
            assert_eq!(stats.entry_param_promotion_spill_rename_count, 7);
        }
        let leftover2 = take_normalize_wave_stats();
        assert_eq!(leftover2.entry_param_promotion_spill_rename_count, 0);
    }
}

/// `definitions`, keyed by builder names, under the printed names. An entry
/// for a name the output gives to another variable is dropped.
fn surface_definitions(
    definitions: &std::collections::HashMap<String, u64>,
    surface_names: &std::collections::BTreeMap<String, String>,
) -> std::collections::HashMap<String, u64> {
    let spelled: std::collections::HashSet<&String> = surface_names.values().collect();
    definitions
        .iter()
        .filter_map(|(name, address)| match surface_names.get(name) {
            Some(new) => Some((new.clone(), *address)),
            None => (!spelled.contains(name)).then(|| (name.clone(), *address)),
        })
        .collect()
}

/// Attach definition-scoped type evidence (#1503) to the recovered
/// variables: whether each variable's assignments in the final body agree on
/// a type, and why not when they conflict. Normalize owns the analysis; this
/// only carries its answer onto the variables an agent reads.
fn attach_definition_type_evidence(
    hir: &fission_midend_core::ir::HirFunction,
    variables: &mut [crate::render::RecoveredVariable],
) {
    let body = fission_midend_prehir::ir::hir_stmts_to_prehir_stmts(hir.body.clone());
    let declared: Vec<(String, fission_midend_core::ir::NirType)> = hir
        .params
        .iter()
        .chain(hir.locals.iter())
        .map(|binding| (binding.name.clone(), binding.ty.clone()))
        .collect();
    let evidence = fission_midend_normalize::binding_type_evidence(&body, hir.is_64bit, &declared);
    for variable in variables {
        if let Some(found) = evidence.get(&variable.name) {
            variable.type_evidence = Some(crate::render::RecoveredTypeEvidence::new(
                found.definitions,
                found.agreement,
                found.joined_type.as_ref(),
                found.conflict,
            ));
        }
    }
}

/// The names the register-web split may rename, and among them the ones the
/// caller sees after the return.
///
/// Every register name of the language except those of the machine-control
/// registers: the stack pointer (`.cspec` `<stackpointer>`), the return
/// target (link register) and the program counter (`.pspec`
/// `<programcounter>`). A write to one of them is machine state, not a value
/// of the source program, and renaming it to a temporary would let the
/// scratch cleanup erase it from the output. The second set holds the
/// Calling-convention register names and callee-saved subset cached across
/// functions sharing the same register map and ABI control configuration.
pub(crate) fn register_web_split_names(
    namer: &crate::midend::cspec::RegisterNamer,
    options: &MlilPreviewOptions,
) -> (
    crate::midend::HashSet<String>,
    crate::midend::HashSet<String>,
) {
    let Some(map) = namer.sla_map.as_deref() else {
        return Default::default();
    };
    let word = namer.pointer_size.max(1);
    let overlaps = |offset: u64, size: u32, base: u64, width: u32| {
        offset < base.saturating_add(u64::from(width.max(1)))
            && base < offset.saturating_add(u64::from(size.max(1)))
    };
    let program_counter = options.pspec_programcounter.as_deref().and_then(|pc| {
        map.iter()
            .filter(|(_, name)| name.eq_ignore_ascii_case(pc))
            .map(|(&storage, _)| storage)
            .max_by_key(|&(_, size)| size)
    });
    let control: Vec<(u64, u32)> = [
        namer.stack_pointer_offset.map(|offset| (offset, word)),
        namer.return_target,
        program_counter,
    ]
    .into_iter()
    .flatten()
    .collect();
    let mut names = crate::midend::HashSet::default();
    let mut callee_saved = crate::midend::HashSet::default();
    names.reserve(map.len());
    for (&(offset, size), name) in map {
        if control
            .iter()
            .any(|&(base, width)| overlaps(offset, size, base, width))
        {
            continue;
        }
        names.insert(name.clone());
        if options
            .cspec_unaffected_offsets
            .iter()
            .any(|&base| overlaps(offset, size, base, word))
        {
            callee_saved.insert(name.clone());
        }
    }
    (names, callee_saved)
}

#[derive(Clone, PartialEq, Eq)]
struct RegisterWebSplitKey {
    sla_map_ptr: usize,
    sla_map_len: usize,
    pointer_size: u32,
    stack_pointer_offset: Option<u64>,
    return_target: Option<(u64, u32)>,
    pspec_programcounter: Option<String>,
    cspec_unaffected_offsets: Vec<u64>,
}

type RegisterWebSplitSets = (
    crate::midend::HashSet<String>,
    crate::midend::HashSet<String>,
);

struct RegisterWebSplitEntry {
    weak_sla: std::sync::Weak<rustc_hash::FxHashMap<(u64, u32), String>>,
    key: RegisterWebSplitKey,
    sets: std::sync::Arc<RegisterWebSplitSets>,
}

fn register_web_split_names_cached(
    namer: &crate::midend::cspec::RegisterNamer,
    options: &MlilPreviewOptions,
) -> std::sync::Arc<RegisterWebSplitSets> {
    static CACHE: std::sync::LazyLock<std::sync::Mutex<Vec<RegisterWebSplitEntry>>> =
        std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

    let Some(sla_arc) = namer.sla_map.as_ref() else {
        return std::sync::Arc::new(Default::default());
    };
    let key = RegisterWebSplitKey {
        sla_map_ptr: std::sync::Arc::as_ptr(sla_arc) as usize,
        sla_map_len: sla_arc.len(),
        pointer_size: namer.pointer_size,
        stack_pointer_offset: namer.stack_pointer_offset,
        return_target: namer.return_target,
        pspec_programcounter: options.pspec_programcounter.clone(),
        cspec_unaffected_offsets: options.cspec_unaffected_offsets.clone(),
    };

    if let Ok(guard) = CACHE.lock()
        && let Some(entry) = guard
            .iter()
            .find(|entry| entry.key == key && entry.weak_sla.strong_count() > 0)
    {
        return std::sync::Arc::clone(&entry.sets);
    }

    let sets = std::sync::Arc::new(register_web_split_names(namer, options));
    if let Ok(mut guard) = CACHE.lock() {
        guard.retain(|entry| entry.weak_sla.strong_count() > 0);
        if let Some(entry) = guard.iter().find(|entry| entry.key == key) {
            return std::sync::Arc::clone(&entry.sets);
        }
        if guard.len() >= 8 {
            guard.remove(0);
        }
        guard.push(RegisterWebSplitEntry {
            weak_sla: std::sync::Arc::downgrade(sla_arc),
            key,
            sets: std::sync::Arc::clone(&sets),
        });
    }
    sets
}

#[cfg(test)]
mod stage_metrics_tests {
    use super::*;
    use fission_midend_core::ir::{HirExpr, HirFunction, HirLValue, HirStmt, NirType};
    use fission_midend_prehir::{PreHirExpr, PreHirFunction, PreHirStmt};

    #[test]
    fn stage_snapshot_metrics_counts_present_snapshots() {
        let output = NirDecompileOutput {
            code: String::new(),
            line_mappings: Vec::new(),
            raw_hir: Some(PreHirFunction {
                body: vec![
                    PreHirStmt::Goto("L1".into()),
                    PreHirStmt::Label("L1".into()),
                    PreHirStmt::Return(
                        Some(PreHirExpr::Const(
                            1,
                            NirType::Int {
                                bits: 32,
                                signed: true,
                            },
                        )),
                        Default::default(),
                    ),
                ],
                ..PreHirFunction::default()
            }),
            prehir: None,
            hir_function: Some(HirFunction {
                body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: HirExpr::Cast {
                        ty: NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                        expr: Box::new(HirExpr::Load {
                            ptr: Box::new(HirExpr::Call {
                                origin: None,
                                target: "get_ptr".into(),
                                args: vec![],
                                ty: NirType::Ptr(Box::new(NirType::Int {
                                    bits: 32,
                                    signed: false,
                                })),
                            }),
                            ty: NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        }),
                    },
                }],
                ..HirFunction::default()
            }),
            printed_hir: None,
            surface_names: std::collections::BTreeMap::new(),
            printed_globals: Vec::new(),
            stack_slot_cfa_offsets: std::collections::BTreeMap::new(),
            declared_callees: std::collections::BTreeSet::new(),
            recovered_variables: None,
            recovered_return_type: None,
            presentation_metrics: None,
            build_stats: None,
            hint_stats: None,
        };

        let metrics = output.stage_snapshot_metrics();
        let raw = metrics.raw_hir.expect("raw_hir snapshot");
        assert_eq!(raw.stmts, 3);
        assert_eq!(raw.gotos, 1);
        assert_eq!(raw.labels, 1);
        assert_eq!(metrics.prehir, None);
        assert_eq!(metrics.printed_hir, None);

        let hir = metrics.hir_function.expect("hir_function snapshot");
        assert_eq!(hir.stmts, 1);
        assert_eq!(hir.casts, 1);
        assert_eq!(hir.loads, 1);
        assert_eq!(hir.calls, 1);
    }
}
