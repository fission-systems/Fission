//! Rust-only decompilation CLI path (the only decompiler pipeline Fission ships).

mod debug_bundle;
mod fallback;
pub(crate) mod hooks;
mod output;
mod record;
mod row_cache;
mod selection;
mod serialize;
mod strip;
mod unit;
mod workers;

pub(crate) use selection::collect_target_functions;
pub(super) use workers::{resolve_decomp_stack_size_bytes, resolve_resource_limits};

use crate::cli::args::OneShotArgs;
use crate::cli::oneshot::function_select::{BatchSelectionAccounting, NonExecutableAddress};
use debug_bundle::debug_bundle_for_record;
use fission_core::FissionError;
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use hooks::{FunctionCounts, Hooks, Phase, say};
use output::{build_benchmark_envelope, capture_process_cpu_snapshot, round_six};
use record::{CliRustDecompileRecord, CliRustOutcome, RenderConfig};
use serialize::{PrettyRowsWriter, StreamingRecordJson, record_plain_output_in, record_to_json};
use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RenderOutcomeKind {
    /// The render ran to an analysis outcome (success, assembly fallback or
    /// a reported analysis error).
    Analysis,
    /// The render ran and the analysis panicked or exhausted a work budget.
    AnalysisAborted,
    /// The batch runner failed around the render.
    Infrastructure(record::InfrastructureFailureKind),
}

pub(crate) struct FunctionRenderResult {
    /// Which batch task this result was rendered for, stamped where the
    /// task's function was handed to the renderer. `None` outside a batch.
    pub provenance: Option<workers::TaskProvenance>,
    pub outcome_kind: RenderOutcomeKind,
    pub address: u64,
    pub decomp_sec: f64,
    pub postprocess_sec: f64,
    pub record: CliRustDecompileRecord,
    pub debug_bundle: Option<serde_json::Value>,
}

#[cfg(test)]
impl FunctionRenderResult {
    pub(crate) fn json_entry(&self) -> serde_json::Value {
        record_to_json(&self.record, false, false)
    }

    pub(crate) fn plain_output(&self) -> String {
        serialize::record_plain_output(&self.record).into_owned()
    }
}

struct RustSleighRender {
    code: String,
    /// The flattened, goto/label-based PreHIR snapshot structuring received
    /// as input. It is only captured when requested (`decomp --prehir`).
    code_prehir: Option<String>,
    fell_back: bool,
    fallback_reason: Option<String>,
    build_stats: Option<fission_decompiler::NirBuildStats>,
    hint_stats: Option<fission_decompiler::NirHintStats>,
    knowledge_provenance: Vec<fission_decompiler::KnowledgeRecord>,
    evidence: fission_decompiler::RustSleighPipelineEvidence,
    /// The variables this decompilation recovered, for a consumer that wants
    /// them as data rather than as printed declarations.
    variables: Vec<fission_decompiler::RecoveredVariable>,
    /// The return type as the printed signature spells it.
    return_type: Option<String>,
    line_mappings: Vec<fission_decompiler::RecoveredLineMapping>,
    globals: Vec<record::DecompiledGlobal>,
    frame: Vec<record::FrameSlot>,
    declared_callees: Vec<String>,
    incomplete_lift: Option<fission_decompiler::IncompleteLift>,
}

fn render_with_rust_sleigh(
    binary: &LoadedBinary,
    facts: &fission_static::analysis::decomp::facts::FactStore,
    func: &FunctionInfo,
    timeout_ms: Option<u64>,
    resource_limits: fission_decompiler::midend_core::ir::ResourceLimits,
    want_prehir: bool,
    output_language: fission_decompiler::OutputLanguage,
    shared_translation_unit: bool,
) -> Result<RustSleighRender, FissionError> {
    let mut config = fission_decompiler::RustSleighDecompileConfig::cli_defaults();
    config.resource_limits = resource_limits;
    config.output_language = output_language;
    config.shared_translation_unit = shared_translation_unit;
    // `0` means "no timeout" (the flag's help, and the worker layer, which
    // filters it out). The renderer reads `Some(0)` as a deadline that has
    // already passed, so it must not see it.
    config.nir_timeout_ms = timeout_ms.filter(|ms| *ms > 0);
    let result = fission_decompiler::decompile_with_rust_sleigh_with_facts(
        binary,
        facts,
        func.address,
        &func.name,
        &config,
        None,
        None,
    )
    .map_err(FissionError::decompiler)?;

    // Consume the typed artifacts carried by this exact decompile result. The
    // older thread-local accessors remain only for compatibility with callers
    // that have not migrated yet.
    let code_prehir = if want_prehir {
        result
            .render_output
            .as_ref()
            .and_then(|output| output.prehir.as_ref())
            .map(fission_decompiler::print_prehir_function)
    } else {
        None
    };
    let variables = result
        .render_output
        .as_ref()
        .and_then(|output| output.recovered_variables.clone())
        .unwrap_or_default();

    let return_type = result
        .render_output
        .as_ref()
        .and_then(|output| output.recovered_return_type.clone());

    let line_mappings = result
        .render_output
        .as_ref()
        .map(|output| output.line_mappings.clone())
        .unwrap_or_default();
    let (globals, frame, declared_callees) = result
        .render_output
        .as_ref()
        .map(recovered_layout)
        .unwrap_or_default();
    Ok(RustSleighRender {
        globals,
        frame,
        declared_callees,
        code: result.code,
        code_prehir,
        fell_back: result.fell_back,
        fallback_reason: result.fallback_reason,
        build_stats: result.build_stats,
        hint_stats: result.hint_stats,
        knowledge_provenance: result.knowledge_provenance,
        evidence: result.evidence,
        variables,
        return_type,
        line_mappings,
        incomplete_lift: result.incomplete_lift,
    })
}

/// What the decompiled code declares and where its locals live, as data:
/// the globals it names (with their types and addresses), the stack slots
/// whose frame offset is proven, and the callees it calls through a declared
/// prototype. All three are computed by every render; this only carries them
/// out.
fn recovered_layout(
    output: &fission_decompiler::NirDecompileOutput,
) -> (
    Vec<record::DecompiledGlobal>,
    Vec<record::FrameSlot>,
    Vec<String>,
) {
    let globals = output
        .printed_globals
        .iter()
        .map(|global| record::DecompiledGlobal {
            name: global.name.clone(),
            type_name: global.type_name(),
            address: global.address.map(|address| format!("0x{address:x}")),
        })
        .collect();
    let frame = frame_slots(&output.stack_slot_cfa_offsets, &output.surface_names);
    let declared_callees = output.declared_callees.iter().cloned().collect();
    (globals, frame, declared_callees)
}

/// The stack slots by frame offset, under the names the code spells. Slots
/// that share an offset keep the order of the builder's names, so the printed
/// spelling never reorders the list.
fn frame_slots(
    cfa_offsets: &std::collections::BTreeMap<String, i64>,
    surface_names: &std::collections::BTreeMap<String, String>,
) -> Vec<record::FrameSlot> {
    let mut slots: Vec<(&String, &i64)> = cfa_offsets.iter().collect();
    slots.sort_by_key(|(_, offset)| **offset);
    slots
        .into_iter()
        .map(|(name, offset)| record::FrameSlot {
            name: surface_names.get(name).unwrap_or(name).clone(),
            cfa_offset: *offset,
        })
        .collect()
}

#[cfg(test)]
mod frame_tests {
    use super::frame_slots;
    use std::collections::BTreeMap;

    #[test]
    fn renaming_slots_does_not_reorder_the_frame() {
        let offsets = BTreeMap::from([
            ("local_4_3".to_string(), -12),
            ("local_8".to_string(), -12),
            ("local_0".to_string(), -4),
        ]);
        let names = BTreeMap::from([
            ("local_4_3".to_string(), "v5".to_string()),
            ("local_8".to_string(), "v4".to_string()),
        ]);
        let listed: Vec<String> = frame_slots(&offsets, &names)
            .into_iter()
            .map(|slot| slot.name)
            .collect();
        assert_eq!(listed, ["v5", "v4", "local_0"]);
    }
}

fn apply_output_filters(code: &str, config: RenderConfig) -> String {
    filter_output_lines(code, config).0
}

/// The filtered output and, for each of its lines, the 1-based line of
/// `code` it is. The filters only drop whole lines, so a kept line's place in
/// the original is known exactly; mappings follow it by position, never by
/// comparing text.
fn filter_output_lines(code: &str, config: RenderConfig) -> (String, Vec<usize>) {
    let mut filtered = code.to_string();
    let mut origin_lines: Vec<usize> = (1..=code.lines().count()).collect();
    if config.effective_no_warnings {
        let lines: Vec<&str> = filtered.lines().collect();
        let kept = strip::kept_warning_free_lines(&lines);
        let text = kept
            .iter()
            .map(|&index| lines[index])
            .collect::<Vec<_>>()
            .join("\n");
        origin_lines = kept.iter().map(|&index| origin_lines[index]).collect();
        filtered = text;
    }
    if config.ghidra_compat {
        let lines: Vec<&str> = filtered.lines().collect();
        let kept = strip::kept_non_struct_lines(&lines);
        let mut text = String::new();
        for &index in &kept {
            text.push_str(lines[index]);
            text.push('\n');
        }
        origin_lines = kept.iter().map(|&index| origin_lines[index]).collect();
        filtered = text;
    }
    (filtered, origin_lines)
}

/// `mappings` (numbered against the unfiltered output) renumbered against
/// the filtered one; a mapping whose line was dropped goes with it.
fn remap_retained_lines(
    origin_lines: &[usize],
    mappings: &[fission_decompiler::RecoveredLineMapping],
) -> Vec<fission_decompiler::RecoveredLineMapping> {
    let retained: std::collections::BTreeMap<usize, usize> = origin_lines
        .iter()
        .enumerate()
        .map(|(new_index, &original)| (original, new_index + 1))
        .collect();
    mappings
        .iter()
        .filter_map(|mapping| {
            let line_number = *retained.get(&mapping.line_number)?;
            Some(fission_decompiler::RecoveredLineMapping {
                line_number,
                ..mapping.clone()
            })
        })
        .collect()
}

#[cfg(test)]
mod line_mapping_tests {
    use super::*;

    fn mapping(line_number: usize) -> fission_decompiler::RecoveredLineMapping {
        fission_decompiler::RecoveredLineMapping {
            line_number,
            addresses: vec![0x1000 + line_number as u64],
            defined_variables: Vec::new(),
            call_site: None,
        }
    }

    #[test]
    fn filters_renumber_kept_lines_by_position() {
        let original = "WARNING: detail\n{\nvalue = 3;\n}";
        let kept = strip::kept_warning_free_lines(&original.lines().collect::<Vec<_>>());
        let origin_lines: Vec<usize> = kept.iter().map(|index| index + 1).collect();
        let remapped = remap_retained_lines(&origin_lines, &[mapping(1), mapping(3)]);
        // The dropped warning line takes its mapping with it; `value = 3;`
        // moves from line 3 to line 2 with its address.
        assert_eq!(remapped.len(), 1);
        assert_eq!(remapped[0].line_number, 2);
        assert_eq!(remapped[0].addresses, vec![0x1003]);
    }

    #[test]
    fn repeated_line_text_keeps_every_mapping() {
        // Two identical statements are two instructions. Matching lines by
        // text could not tell them apart and dropped both.
        let original = "WARNING: detail\n{\nreturn x;\nreturn x;\n}";
        let kept = strip::kept_warning_free_lines(&original.lines().collect::<Vec<_>>());
        let origin_lines: Vec<usize> = kept.iter().map(|index| index + 1).collect();
        let remapped = remap_retained_lines(&origin_lines, &[mapping(3), mapping(4)]);
        assert_eq!(
            remapped
                .iter()
                .map(|m| (m.line_number, m.addresses[0]))
                .collect::<Vec<_>>(),
            vec![(2, 0x1003), (3, 0x1004)]
        );
    }
}

pub(super) fn shared_fact_store(
    binary: &LoadedBinary,
    scan_signature_matches: bool,
    seed_project_call_arities: bool,
) -> fission_static::analysis::decomp::facts::FactStore {
    let mut facts = if scan_signature_matches {
        fission_static::analysis::decomp::facts::FactStore::from_binary(binary)
    } else {
        fission_static::analysis::decomp::facts::FactStore::from_binary_without_signature_matches(
            binary,
        )
    };

    if seed_project_call_arities {
        fission_decompiler::facts::seed_whole_program_call_arity_facts(binary, &mut facts);
    }

    facts
}

fn filter_optional(code: Option<String>, config: RenderConfig) -> Option<String> {
    code.map(|c| apply_output_filters(&c, config))
}

fn record_into_function_render_result(
    record: CliRustDecompileRecord,
    debug_bundle: Option<serde_json::Value>,
    _benchmark: bool,
) -> FunctionRenderResult {
    let address = record.func.address;
    let outcome_kind = match &record.outcome {
        CliRustOutcome::Success { .. }
        | CliRustOutcome::AssemblyFallback { .. }
        | CliRustOutcome::HardError { .. } => RenderOutcomeKind::Analysis,
        CliRustOutcome::WorkerInternalError { kind, .. } => match kind {
            record::AbortedRenderKind::AnalysisPanicked
            | record::AbortedRenderKind::BudgetExhausted(_) => RenderOutcomeKind::AnalysisAborted,
            record::AbortedRenderKind::Infrastructure(kind) => {
                RenderOutcomeKind::Infrastructure(*kind)
            }
        },
    };
    let decomp_sec = match &record.outcome {
        CliRustOutcome::Success { decomp_sec, .. } => *decomp_sec,
        CliRustOutcome::AssemblyFallback { decomp_sec, .. } => *decomp_sec,
        CliRustOutcome::HardError { decomp_sec, .. } => *decomp_sec,
        CliRustOutcome::WorkerInternalError { .. } => 0.0,
    };
    FunctionRenderResult {
        provenance: None,
        outcome_kind,
        address,
        decomp_sec,
        postprocess_sec: 0.0,
        record,
        debug_bundle,
    }
}

/// A result for a render that produced no analysis output of its own.
pub(crate) fn make_aborted_render_result(
    binary: &LoadedBinary,
    func: &FunctionInfo,
    kind: record::AbortedRenderKind,
    message: String,
    config: RenderConfig,
) -> FunctionRenderResult {
    let fallback = match kind {
        // Typed: the listing is always attached, whatever the message says.
        record::AbortedRenderKind::BudgetExhausted(_) => {
            fallback::assembly_listing(binary, binary.inner().data.as_slice(), func, &message)
        }
        record::AbortedRenderKind::AnalysisPanicked
        | record::AbortedRenderKind::Infrastructure(
            record::InfrastructureFailureKind::WorkerInternalError
            | record::InfrastructureFailureKind::TimedOut,
        ) => {
            fallback::make_assembly_fallback(binary, binary.inner().data.as_slice(), func, &message)
        }
        record::AbortedRenderKind::Infrastructure(
            record::InfrastructureFailureKind::WorkerUnavailable
            | record::InfrastructureFailureKind::NotStarted
            | record::InfrastructureFailureKind::Cancelled,
        ) => None,
    };
    let asm_fallback = fallback.is_some();
    let record = CliRustDecompileRecord {
        func: func.clone(),
        requested_address: None,
        outcome: CliRustOutcome::WorkerInternalError {
            kind,
            message,
            assembly_fallback_code: fallback,
        },
    };
    let debug_bundle = debug_bundle_for_record(
        binary,
        func,
        config,
        None,
        None,
        None,
        !asm_fallback,
        asm_fallback,
    );
    record_into_function_render_result(record, debug_bundle, config.benchmark)
}

pub(crate) fn make_infrastructure_error_result(
    binary: &LoadedBinary,
    func: &FunctionInfo,
    kind: record::InfrastructureFailureKind,
    message: String,
    config: RenderConfig,
) -> FunctionRenderResult {
    make_aborted_render_result(
        binary,
        func,
        record::AbortedRenderKind::Infrastructure(kind),
        message,
        config,
    )
}

pub(crate) fn make_internal_error_result(
    binary: &LoadedBinary,
    func: &FunctionInfo,
    message: String,
    config: RenderConfig,
) -> FunctionRenderResult {
    make_infrastructure_error_result(
        binary,
        func,
        record::InfrastructureFailureKind::WorkerInternalError,
        message,
        config,
    )
}

/// Use the same identifier as list and disasm before decompiling HIR.
pub(super) fn with_render_name(func: &FunctionInfo) -> Cow<'_, FunctionInfo> {
    if func.name.trim().is_empty() {
        Cow::Owned(FunctionInfo {
            name: func.display_name().into_owned(),
            ..func.clone()
        })
    } else {
        Cow::Borrowed(func)
    }
}

pub(crate) fn render_one_function_inner(
    binary: &LoadedBinary,
    facts: &fission_static::analysis::decomp::facts::FactStore,
    func: &FunctionInfo,
    config: RenderConfig,
) -> FunctionRenderResult {
    let start = std::time::Instant::now();
    let named_func = match facts.chosen_name_fact(func.address) {
        Some(fact)
            if fact.provenance
                == fission_static::analysis::decomp::facts::FactProvenance::StrongFunctionDb
                && func.name_is_generic() =>
        {
            Cow::Owned(FunctionInfo {
                name: fact.name.clone(),
                ..func.clone()
            })
        }
        _ => with_render_name(func),
    };
    let func = named_func.as_ref();

    // One meter per function: every stage, retry and recovery attempt of
    // this render charges it, and it is read back below to classify the row.
    let meter = fission_core::work_budget::WorkMeter::new(config.resource_limits.stage_limits());
    let rendered = fission_core::work_budget::with_work_scope(meter.clone(), || {
        render_with_rust_sleigh(
            binary,
            facts,
            func,
            config.timeout_ms,
            config.resource_limits,
            config.prehir,
            config.output_language,
            config.shared_translation_unit,
        )
    });
    // A budget that ran out decides the row before the watchdog does: it is
    // a property of the input, the same on any machine, while the watchdog
    // depends on how loaded this one is.
    if let Some(exhausted) = meter.exhausted() {
        return make_aborted_render_result(
            binary,
            func,
            record::AbortedRenderKind::BudgetExhausted(exhausted),
            exhausted.to_string(),
            config,
        );
    }
    match rendered {
        Ok(rendered) => {
            if let Err(reason) = fission_core::cancellation::check_current_cancellation() {
                return match reason {
                    fission_core::cancellation::CancellationReason::TimedOut => {
                        let message = match config.timeout_ms.filter(|ms| *ms > 0) {
                            Some(ms) => {
                                format!(
                                    "preview_timeout: Rust-Sleigh render timed out after {ms}ms"
                                )
                            }
                            None => "preview_timeout: Rust-Sleigh render timed out".to_string(),
                        };
                        make_aborted_render_result(
                            binary,
                            func,
                            record::AbortedRenderKind::Infrastructure(
                                record::InfrastructureFailureKind::TimedOut,
                            ),
                            message,
                            config,
                        )
                    }
                    fission_core::cancellation::CancellationReason::Cancelled => {
                        make_infrastructure_error_result(
                            binary,
                            func,
                            record::InfrastructureFailureKind::Cancelled,
                            "decompilation cancelled before publishing result".to_string(),
                            config,
                        )
                    }
                };
            }
            let decomp_sec = start.elapsed().as_secs_f64();
            let (code, origin_lines) = filter_output_lines(&rendered.code, config);
            let line_mappings = remap_retained_lines(&origin_lines, &rendered.line_mappings);
            // No fallback for DIR -- absent means "not requested" or "not
            // captured" (e.g. decompile fell back before structuring ran),
            // not "same as the output".
            let code_prehir = filter_optional(rendered.code_prehir, config);

            let record = CliRustDecompileRecord {
                func: func.clone(),
                requested_address: None,
                outcome: CliRustOutcome::Success {
                    code,
                    code_prehir,
                    fell_back: rendered.fell_back,
                    fallback_reason: rendered.fallback_reason,
                    build_stats: rendered.build_stats.clone(),
                    hint_stats: rendered.hint_stats.clone(),
                    knowledge_provenance: rendered.knowledge_provenance,
                    decomp_sec,
                    variables: rendered.variables,
                    return_type: rendered.return_type,
                    line_mappings,
                    globals: rendered.globals,
                    frame: rendered.frame,
                    declared_callees: rendered.declared_callees,
                    code_language: config.output_language,
                    incomplete_lift: rendered.incomplete_lift,
                },
            };

            let debug_bundle = debug_bundle_for_record(
                binary,
                func,
                config,
                rendered.build_stats.as_ref(),
                rendered.hint_stats.as_ref(),
                Some(&rendered.evidence),
                false,
                rendered.build_stats.is_none() && rendered.fell_back,
            );

            record_into_function_render_result(record, debug_bundle, config.benchmark)
        }
        Err(err) => {
            let error_text = err.to_string();
            match fission_core::cancellation::check_current_cancellation() {
                Err(fission_core::cancellation::CancellationReason::Cancelled) => {
                    return make_infrastructure_error_result(
                        binary,
                        func,
                        record::InfrastructureFailureKind::Cancelled,
                        error_text,
                        config,
                    );
                }
                Err(fission_core::cancellation::CancellationReason::TimedOut) => {
                    return make_aborted_render_result(
                        binary,
                        func,
                        record::AbortedRenderKind::Infrastructure(
                            record::InfrastructureFailureKind::TimedOut,
                        ),
                        error_text,
                        config,
                    );
                }
                Ok(()) => {
                    if error_text.contains("nir_timeout:")
                        || error_text.contains("preview_timeout:")
                    {
                        return make_aborted_render_result(
                            binary,
                            func,
                            record::AbortedRenderKind::Infrastructure(
                                record::InfrastructureFailureKind::TimedOut,
                            ),
                            error_text,
                            config,
                        );
                    }
                    if error_text.contains("nir_cancelled:")
                        || error_text.contains("preview_cancelled:")
                    {
                        return make_infrastructure_error_result(
                            binary,
                            func,
                            record::InfrastructureFailureKind::Cancelled,
                            error_text,
                            config,
                        );
                    }
                }
            }
            let decomp_sec = start.elapsed().as_secs_f64();

            if let Some(fallback_code) = fallback::make_assembly_fallback(
                binary,
                binary.inner().data.as_slice(),
                func,
                &error_text,
            ) {
                let record = CliRustDecompileRecord {
                    func: func.clone(),
                    requested_address: None,
                    outcome: CliRustOutcome::AssemblyFallback {
                        fallback_code,
                        original_error: error_text.clone(),
                        decomp_sec,
                    },
                };

                let debug_bundle =
                    debug_bundle_for_record(binary, func, config, None, None, None, false, true);

                record_into_function_render_result(record, debug_bundle, config.benchmark)
            } else {
                let record = CliRustDecompileRecord {
                    func: func.clone(),
                    requested_address: None,
                    outcome: CliRustOutcome::HardError {
                        error_text,
                        decomp_sec,
                    },
                };

                let debug_bundle =
                    debug_bundle_for_record(binary, func, config, None, None, None, true, false);

                record_into_function_render_result(record, debug_bundle, config.benchmark)
            }
        }
    }
}

fn render_config(cli: &OneShotArgs) -> RenderConfig {
    RenderConfig {
        benchmark: cli.benchmark,
        ghidra_compat: cli.ghidra_compat,
        effective_no_warnings: cli.no_warnings || cli.ghidra_compat,
        debug_decomp: cli.debug_decomp,
        debug_decomp_bundle: cli.debug_decomp_bundle.is_some(),
        requested_address: cli.address,
        timeout_ms: workers::resolve_render_timeout_ms(cli.timeout_ms),
        resource_limits: workers::resolve_resource_limits(&cli.work_limits),
        prehir: cli.prehir,
        output_language: cli.output_language,
        shared_translation_unit: cli.project,
    }
}

/// The functions `decomp` renders for `cli`, read against the binary it
/// renders them from (scan-inferred functions left out). An `--addr` that
/// names no known function renders a synthetic `sub_<addr>` from there.
/// Also returns each function's requested address (aligned with `functions`)
/// and the requested addresses that lie outside every executable section,
/// which the caller reports.
fn functions_to_render(
    cli: &OneShotArgs,
    binary: &LoadedBinary,
) -> io::Result<(
    LoadedBinary,
    Vec<FunctionInfo>,
    Vec<Option<u64>>,
    BatchSelectionAccounting,
    Vec<NonExecutableAddress>,
)> {
    let selected_functions = collect_target_functions(cli, binary)?;
    let selection_accounting = selected_functions.accounting;
    let non_executable = selected_functions.non_executable;
    let mut functions = selected_functions.functions;
    let mut requested_addresses = selected_functions.requested_addresses;
    debug_assert_eq!(requested_addresses.len(), functions.len());
    // Selection above reads the whole inventory; decompilation reads only the
    // functions something other than a scan vouches for.
    let binary = binary.without_scan_inferred_functions();
    if functions.is_empty() {
        if let Some(addr) = cli.address {
            functions = vec![FunctionInfo {
                name: FunctionInfo::generic_name(addr),
                address: addr,
                size: 0,
                is_export: false,
                is_import: false,
                ..Default::default()
            }];
            requested_addresses.push(Some(addr));
        }
    }
    Ok((
        binary,
        functions,
        requested_addresses,
        selection_accounting,
        non_executable,
    ))
}

/// Say that each address in `non_executable` was decompiled from bytes no
/// executable section holds (#2133): one `warning:` line on stderr, and,
/// under `--contract v1`, an entry in the envelope's `warnings`. The output
/// itself is unchanged; `--no-warnings` governs the printer's diagnostics in
/// the code, not this.
fn report_non_executable_addresses(non_executable: &[NonExecutableAddress], hooks: &Hooks) {
    for entry in non_executable {
        let message = entry.message();
        say(hooks, &format!("warning: {message}"));
        crate::cli::contract::emit_child_warning(NonExecutableAddress::CODE, &message);
    }
}

/// Say on stderr that a row's code leaves part of the function out. The row
/// itself carries `incomplete_lift`, from which `--contract v1` derives the
/// envelope's warning; `--no-warnings` only strips the comment in the code.
fn report_incomplete_lift(record: &CliRustDecompileRecord, hooks: &Hooks) {
    if let CliRustOutcome::Success {
        incomplete_lift: Some(incomplete),
        ..
    } = &record.outcome
    {
        say(
            hooks,
            &format!(
                "warning: 0x{:x}: incomplete function: {}",
                record.response_address(),
                incomplete.message
            ),
        );
    }
}

/// The `decomp --addr <address> --json` payload, rendered on the calling
/// thread. The CLI renders on a large-stack worker thread under a wall-clock
/// watchdog; an embedder without threads (wasm32-wasip1) has neither, so the
/// deterministic work limits are the only bound here. The rows are the ones
/// the CLI prints for the same binary and address.
pub(crate) fn decomp_address_value(
    binary: &LoadedBinary,
    address: u64,
) -> io::Result<serde_json::Value> {
    let cli = OneShotArgs {
        address: Some(address),
        json: true,
        ..OneShotArgs::default()
    };
    let (binary, functions, requested_addresses, _, _) = functions_to_render(&cli, binary)?;
    let config = render_config(&cli);
    let facts = shared_fact_store(&binary, functions.len() > 1, false);
    Ok(serde_json::Value::Array(
        functions
            .iter()
            .zip(requested_addresses)
            .map(|(func, requested_address)| {
                let mut res = render_one_function_inner(&binary, &facts, func, config);
                res.record.requested_address = requested_address;
                record_to_json(&res.record, false, false)
            })
            .collect(),
    ))
}

pub(crate) fn run_decompilation_rust_sleigh(
    cli: &OneShotArgs,
    binary: &LoadedBinary,
    _binary_data: &[u8],
    hooks: Hooks,
) -> io::Result<()> {
    if cli.verbose {
        say(&hooks, "[*] Using Rust-Sleigh pipeline");
    }

    let init_start = std::time::Instant::now();
    let program = binary;
    let (binary, functions, requested_addresses, selection_accounting, non_executable) =
        functions_to_render(cli, program)?;
    report_non_executable_addresses(&non_executable, &hooks);
    // Counted before a host leaves any out: what the shared facts cover, and
    // so every other function's output, must not depend on what was left out.
    let asked = functions.len();
    let (functions, requested_addresses): (Vec<_>, Vec<_>) = match &hooks {
        Some(hooks) => functions
            .into_iter()
            .zip(requested_addresses)
            .filter(|(func, _)| hooks.includes(func.address))
            .unzip(),
        None => (functions, requested_addresses),
    };
    run_with_functions(
        cli,
        program,
        &binary,
        &functions,
        &requested_addresses,
        asked,
        selection_accounting,
        init_start,
        hooks,
    )
}

/// A row of the output: rendered by this run, or kept from an earlier one.
enum Row {
    Fresh(FunctionRenderResult),
    Stored(row_cache::StoredRow),
}

/// Render `functions` and print them. `program` is the binary `decomp` was
/// given and `binary` the view of it the functions are rendered from. `asked`
/// is how many functions the request selected, before `hooks` left any out.
#[allow(clippy::too_many_arguments)]
fn run_with_functions(
    cli: &OneShotArgs,
    program: &LoadedBinary,
    binary: &LoadedBinary,
    functions: &[FunctionInfo],
    requested_addresses: &[Option<u64>],
    asked: usize,
    selection_accounting: BatchSelectionAccounting,
    init_start: std::time::Instant,
    hooks: Hooks,
) -> io::Result<()> {
    let cpu_start = capture_process_cpu_snapshot();
    let effective_no_header = cli.no_header || cli.ghidra_compat;
    let effective_json = cli.json || cli.benchmark;
    // A language this build cannot print, or one the project assembler cannot
    // merge, is refused before any function is decompiled: printing C under
    // another language's name would be worse than no output.
    if !fission_decompiler::output_language_available(cli.output_language) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            fission_decompiler::UnsupportedOutputLanguage(cli.output_language).to_string(),
        ));
    }
    if cli.project && cli.output_language != fission_decompiler::OutputLanguage::C {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "--project assembles a C translation unit; it cannot be combined with --lang {}",
                cli.output_language.as_str()
            ),
        ));
    }
    let config = render_config(cli);
    let stack_size_bytes = workers::resolve_decomp_stack_size_bytes();
    let available_parallelism = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let worker_env_requested = std::env::var("FISSION_RUST_DECOMP_WORKERS").ok();

    debug_assert_eq!(requested_addresses.len(), functions.len());

    // What the shared facts cover is decided by what was asked for, never by
    // how much of it is left to render: a row must not depend on which other
    // rows an earlier run kept.
    //
    // A project unit renders functions independently (and may do so in
    // parallel), so call-site arity must be known before workers start. The
    // existing whole-program analysis is intentionally limited to project
    // assembly; ordinary one-function and batch renders keep their current
    // cost profile.
    let scan_signature_matches = cli.decomp_all || asked > 1;
    let seed_project_call_arities = cli.project && asked > 1;

    // Rows an earlier run of the same request rendered are printed from the
    // text it kept; only the rest are rendered (`docs/ANALYSIS_CACHE.md`).
    let cache = match &hooks {
        Some(hooks) if !hooks.keeps_rows() => None,
        _ => fission_core::analysis_cache::active(),
    };
    let mut kept_rows = row_cache::RowCache::open(
        cache,
        &row_cache::RowRequest {
            program,
            scan_signature_matches,
            seed_project_call_arities,
            config,
            form: if effective_json {
                row_cache::RowForm::Json {
                    no_stats: cli.no_stats,
                }
            } else {
                row_cache::RowForm::Plain
            },
            rows: functions.len(),
        },
    );
    let mut stored: Vec<Option<row_cache::StoredRow>> = functions
        .iter()
        .zip(requested_addresses)
        .map(|(func, requested)| kept_rows.as_mut()?.load(func, *requested))
        .collect();
    // Ascending, so a task of the batch below maps back to its function.
    let pending: Vec<usize> = (0..functions.len())
        .filter(|&idx| stored[idx].is_none())
        .collect();
    if cli.verbose && kept_rows.is_some() {
        say(
            &hooks,
            &format!(
                "[*] Rows kept from an earlier run: {} of {}",
                functions.len() - pending.len(),
                functions.len()
            ),
        );
    }

    let use_worker_fanout = cli.decomp_all && pending.len() > 1;
    let worker_count = if use_worker_fanout {
        workers::resolve_worker_count(pending.len(), cli.decomp_jobs)
    } else {
        1
    };
    let batch_report = if pending.is_empty() {
        // Nothing is rendered, so the shared facts are not built either.
        workers::BatchFanoutReport {
            results: Vec::new(),
            accounting: Default::default(),
        }
    } else {
        // Built once per binary and shared across every function: FactStore
        // construction runs signature matching against every function in
        // the binary, so rebuilding it per function (as `decompile_with_rust_
        // sleigh`'s convenience wrapper does) turned a `--all` batch of N
        // functions into N redundant whole-binary analyses.
        let facts = {
            let _building = hooks.as_ref().map(|hooks| hooks.phase(Phase::Facts));
            Arc::new(shared_fact_store(
                binary,
                scan_signature_matches,
                seed_project_call_arities,
            ))
        };
        if kept_rows
            .as_ref()
            .is_some_and(|rows| !rows.is_keyed_for(&facts))
        {
            kept_rows = None;
        }
        let to_render: Cow<'_, [FunctionInfo]> = if pending.len() == functions.len() {
            Cow::Borrowed(functions)
        } else {
            Cow::Owned(pending.iter().map(|&idx| functions[idx].clone()).collect())
        };
        // Each row is kept as soon as it is rendered, so a run that is
        // interrupted leaves what it finished to the next one.
        let keep = |task: workers::BatchTaskId, result: &FunctionRenderResult| {
            if let (Some(rows), Some(&idx)) = (kept_rows.as_mut(), pending.get(task.0)) {
                rows.keep(&functions[idx], requested_addresses[idx], result);
            }
            Ok(())
        };
        if use_worker_fanout {
            if cli.verbose {
                say(
                    &hooks,
                    &format!(
                        "[*] Rust-only decomp-all worker fan-out/fan-in: workers={}, functions={}, stack_mb={}",
                        worker_count,
                        to_render.len(),
                        stack_size_bytes / (1024 * 1024)
                    ),
                );
            }
            workers::run_worker_fanout_fanin(
                Arc::new(binary.clone()),
                Arc::clone(&facts),
                &to_render,
                config,
                worker_count,
                stack_size_bytes,
                keep,
                hooks.clone(),
            )
        } else {
            workers::run_sequential_batch(
                Arc::new(binary.clone()),
                Arc::clone(&facts),
                &to_render,
                config,
                stack_size_bytes,
                keep,
                hooks.clone(),
            )
        }
    };
    if let Some(rows) = kept_rows {
        rows.finish();
    }
    debug_assert!(batch_report.accounting.reconciles());
    debug_assert_eq!(batch_report.results.len(), batch_report.accounting.accepted);
    if batch_report.accounting.has_infrastructure_anomalies() {
        let acct = &batch_report.accounting;
        tracing::warn!(
            accepted = acct.accepted,
            analysis_completed = acct.analysis_completed,
            infrastructure_failed = acct.infrastructure_failed,
            not_started = acct.not_started,
            cancelled = acct.cancelled,
            timed_out = acct.timed_out,
            synthesized_rows = acct.synthesized_rows,
            join_errors = acct.join_errors,
            spawn_errors = acct.spawn_errors,
            send_errors = acct.send_errors,
            duplicate_completions = acct.duplicate_completions,
            stale_completions = acct.stale_completions,
            unexpected_completions = acct.unexpected_completions,
            identity_mismatches = acct.identity_mismatches,
            rejected_transitions = acct.rejected_transitions,
            consumer_errors = acct.consumer_errors,
            "batch worker ledger reconciled infrastructure anomalies"
        );
    }
    let batch_accounting = batch_report.accounting;
    if cli.decomp_all && !effective_json && batch_accounting.timed_out > 0 {
        say(
            &hooks,
            &format!(
                "[*] decomp --all completed with {} of {} functions timed out",
                batch_accounting.timed_out, batch_accounting.accepted
            ),
        );
    }
    let mut results = batch_report.results;
    // Results are ordered for presentation by canonical address, but each row
    // keeps the task id of the request that produced it. Stamp the caller's
    // requested address onto that row so JSON answers the identity that was
    // asked for, including for duplicate/interior/Thumb requests.
    for entry in &mut results {
        let Some(task_id) = entry.task_id() else {
            continue;
        };
        let Some(requested_address) = pending
            .get(task_id.0)
            .and_then(|&idx| requested_addresses.get(idx).copied().flatten())
        else {
            continue;
        };
        entry.record.requested_address = Some(requested_address);
        if let Some(bundle) = entry.debug_bundle.as_mut()
            && let Some(function) = bundle.get_mut("function").and_then(|v| v.as_object_mut())
        {
            function.insert(
                "requested_address".to_string(),
                serde_json::Value::String(format!("0x{requested_address:x}")),
            );
        }
    }

    // Kept and rendered rows in one presentation order: by canonical address,
    // then by position in the request. The batch reports its own rows in that
    // order, so they are taken as they come.
    let mut order: Vec<usize> = (0..functions.len()).collect();
    order.sort_by_key(|&idx| (functions[idx].address, idx));
    let mut rendered = results.into_iter();
    let mut rows: Vec<Row> = Vec::with_capacity(functions.len());
    for idx in order {
        rows.push(match stored[idx].take() {
            Some(row) => Row::Stored(row),
            None => {
                let entry = rendered.next().ok_or_else(|| {
                    io::Error::other("the batch reported fewer rows than it was given functions")
                })?;
                debug_assert_eq!(
                    entry
                        .task_id()
                        .and_then(|task| pending.get(task.0).copied()),
                    Some(idx)
                );
                Row::Fresh(entry)
            }
        });
    }
    debug_assert!(rendered.next().is_none());
    let rendered_rows = || {
        rows.iter().filter_map(|row| match row {
            Row::Fresh(entry) => Some(entry),
            Row::Stored(_) => None,
        })
    };

    // A partial function is never cached, so every one is a fresh row.
    for entry in rendered_rows() {
        report_incomplete_lift(&entry.record, &hooks);
    }

    // Match the contract's row-error policy, but let the supervisor consume
    // its own child's complete JSON and classify all_items_failed itself.
    // Benchmark mode retains its diagnostic envelope even on failed batches.
    let failed = |row: &Row| match row {
        Row::Fresh(entry) => matches!(
            &entry.record.outcome,
            CliRustOutcome::HardError { .. } | CliRustOutcome::WorkerInternalError { .. }
        ),
        Row::Stored(row) => row.failed(),
    };
    let all_failed = !rows.is_empty() && rows.iter().all(failed);
    if let Some(hooks) = &hooks {
        // A timeout is also a failed row; report it once.
        let failing = rows.iter().filter(|row| failed(row)).count() as u64;
        let timed_out = batch_accounting.timed_out as u64;
        hooks.counts(FunctionCounts {
            total: rows.len() as u64,
            failed: failing.saturating_sub(timed_out),
            timed_out,
        });
    }
    let _assembling = hooks.as_ref().map(|hooks| hooks.phase(Phase::Assemble));

    let mut all_output = String::new();
    let mut debug_bundle_rows = cli.debug_decomp_bundle.as_ref().map(|_| Vec::new());
    // Only what this run rendered took time in it.
    let total_decomp_secs: f64 = rendered_rows().map(|entry| entry.decomp_sec).sum();
    let total_postprocess_secs: f64 = rendered_rows().map(|entry| entry.postprocess_sec).sum();

    let mut project_renders: Vec<String> = Vec::new();
    let mut project_diagnostics = Vec::new();
    let result_count = rows.len();
    let wall_clock_sec = round_six(init_start.elapsed().as_secs_f64());

    if effective_json {
        let streaming = |entry| {
            let entry: &FunctionRenderResult = entry;
            StreamingRecordJson {
                record: &entry.record,
                requested_address: None,
                benchmark: cli.benchmark,
                no_stats: cli.no_stats,
                debug_decomp: cli
                    .debug_decomp
                    .then_some(entry.debug_bundle.as_ref())
                    .flatten(),
            }
        };

        let write_json = |writer: &mut dyn Write| -> io::Result<()> {
            if cli.benchmark {
                // A run that measures the analysis keeps and reads no rows:
                // every row here was rendered by it.
                let streaming_rows: Vec<StreamingRecordJson<'_>> =
                    rendered_rows().map(streaming).collect();
                let envelope = build_benchmark_envelope(
                    &streaming_rows,
                    result_count,
                    worker_count,
                    use_worker_fanout,
                    available_parallelism,
                    &worker_env_requested,
                    stack_size_bytes,
                    &selection_accounting,
                    &batch_accounting,
                    total_decomp_secs,
                    total_postprocess_secs,
                    wall_clock_sec,
                    cpu_start,
                );
                serde_json::to_writer_pretty(&mut *writer, &envelope)
                    .map_err(|e| io::Error::other(format!("JSON serialization failed: {e}")))?;
            } else {
                // The array `serde_json::to_writer_pretty` prints for the
                // rows, written a row at a time: a kept row is its text.
                let mut list = PrettyRowsWriter::new(&mut *writer)?;
                for row in &rows {
                    match row {
                        Row::Fresh(entry) => list.row(&streaming(entry))?,
                        Row::Stored(row) => list.text(row.text())?,
                    }
                }
                list.finish()?;
            }
            writer.flush()
        };

        if let Some(ref output_path) = cli.output {
            let mut writer = BufWriter::new(File::create(output_path)?);
            write_json(&mut writer)?;
            if cli.verbose {
                say(
                    &hooks,
                    &format!("[✓] Output written to: {}", output_path.display()),
                );
            }
        } else {
            let stdout = io::stdout();
            let mut writer = BufWriter::new(stdout.lock());
            write_json(&mut writer)?;
        }

        if let Some(bundles) = debug_bundle_rows.as_mut() {
            for row in rows {
                if let Row::Fresh(entry) = row
                    && let Some(bundle) = entry.debug_bundle
                {
                    bundles.push(bundle);
                }
            }
        }
    } else {
        // A comment in the language printed, so the text stays valid.
        let comment = match cli.output_language {
            fission_decompiler::OutputLanguage::Python => "#",
            fission_decompiler::OutputLanguage::LlvmIr => ";",
            _ => "//",
        };
        let rule = format!("{comment} ============================================\n");
        // Each row's text goes from where it is (the rendered record, or the
        // entry it was kept in) into the output it belongs to.
        let mut print = |name: &str, address: u64, text: Cow<'_, str>| {
            if !effective_no_header {
                all_output.push_str(&rule);
                all_output.push_str(&format!("{comment} Function: {name} @ 0x{address:x}\n"));
                all_output.push_str(&rule);
                all_output.push('\n');
            }
            if cli.project {
                project_renders.push(text.into_owned());
            } else {
                all_output.push_str(&text);
                all_output.push_str("\n\n");
            }
        };
        for row in rows {
            match row {
                Row::Fresh(entry) => {
                    print(
                        &entry.record.func.name,
                        entry.address,
                        record_plain_output_in(&entry.record, cli.output_language),
                    );
                    if let Some(bundles) = debug_bundle_rows.as_mut()
                        && let Some(bundle) = entry.debug_bundle
                    {
                        bundles.push(bundle);
                    }
                }
                Row::Stored(row) => {
                    print(row.name(), row.address(), Cow::Borrowed(row.plain_text()))
                }
            }
        }

        if cli.project {
            let assembly = unit::assemble(&project_renders);
            all_output = assembly.code;
            project_diagnostics = assembly.diagnostics;
        }

        // Project assembly diagnostics describe unresolved declaration evidence,
        // not optional printer warnings. Keep them available even with
        // `--no-warnings`, and use one JSON object per line so agents can consume
        // them without mixing metadata into the emitted C translation unit.
        if let Some(hooks) = &hooks {
            for diagnostic in &project_diagnostics {
                hooks.diagnostic_object(serde_json::to_value(diagnostic).map_err(|error| {
                    io::Error::other(format!("serialize project diagnostic: {error}"))
                })?);
            }
        } else if !project_diagnostics.is_empty() {
            let stderr = io::stderr();
            let mut stderr = stderr.lock();
            for diagnostic in &project_diagnostics {
                serde_json::to_writer(&mut stderr, diagnostic).map_err(|error| {
                    io::Error::other(format!("serialize project diagnostic: {error}"))
                })?;
                writeln!(stderr)?;
            }
        }

        if let Some(ref output_path) = cli.output {
            fs::write(output_path, all_output.as_bytes())?;
            if cli.verbose {
                say(
                    &hooks,
                    &format!("[✓] Output written to: {}", output_path.display()),
                );
            }
        } else {
            let mut stdout = io::stdout().lock();
            stdout.write_all(all_output.as_bytes())?;
        }
    }

    if let Some(ref path) = cli.debug_decomp_bundle {
        if let Some(rows) = debug_bundle_rows.as_ref() {
            crate::cli::oneshot::debug_decomp::write_debug_decomp_bundle_file(path, rows)?;
        }
    }

    if all_failed && !cli.benchmark && !crate::cli::contract::is_child() {
        return Err(io::Error::other(
            "every requested function failed to decompile",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod project_call_arity_tests {
    use super::shared_fact_store;
    use fission_loader::loader::{
        BinaryLoadSpec, DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo,
    };

    fn function(name: &str, address: u64, size: u64) -> FunctionInfo {
        FunctionInfo {
            name: name.to_string(),
            address,
            size,
            is_export: false,
            is_import: false,
            ..Default::default()
        }
    }

    fn binary_with_three_argument_internal_call(
        callee_name: &str,
    ) -> fission_loader::loader::LoadedBinary {
        let mut code = vec![0x90; 0x21];
        code[..21].copy_from_slice(&[
            0xbf, 1, 0, 0, 0, // mov edi, 1
            0xbe, 2, 0, 0, 0, // mov esi, 2
            0xba, 3, 0, 0, 0, // mov edx, 3
            0xe8, 0x0c, 0, 0, 0,    // call 0x1020
            0xc3, // ret
        ]);
        code[0x20] = 0xc3;

        LoadedBinaryBuilder::new(
            "synthetic-call-arity.elf".to_string(),
            DataBuffer::Heap(code),
        )
        .format("ELF")
        .load_spec(BinaryLoadSpec::new(
            "ELF",
            0x1000,
            "x86:LE:64:default",
            "gcc",
            "synthetic-test",
        ))
        .entry_point(0x1000)
        .image_base(0x1000)
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x21,
            file_offset: 0,
            file_size: 0x21,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_functions([
            function("caller", 0x1000, 0x15),
            function(callee_name, 0x1020, 1),
        ])
        .build()
        .expect("synthetic x86-64 binary builds")
    }

    #[test]
    fn project_fact_store_seeds_arity_before_parallel_function_renders() {
        let binary = binary_with_three_argument_internal_call("target_fn");
        let facts = shared_fact_store(&binary, false, true);

        let hints = facts
            .structuring_hints(0x1020)
            .expect("resolved internal call seeds a callee hint");
        assert_eq!(hints.param_names, ["param_1", "param_2", "param_3"]);

        let target = binary
            .function_at_exact(0x1020)
            .expect("synthetic callee exists");
        let rendered = super::render_with_rust_sleigh(
            &binary,
            &facts,
            target,
            None,
            Default::default(),
            false,
            Default::default(),
            false,
        )
        .expect("synthetic callee decompiles with the seeded facts");
        let signature = rendered
            .code
            .lines()
            .find(|line| line.contains("target_fn(") && !line.starts_with("extern "))
            .expect("rendered callee signature exists");
        assert!(
            (1..=3).all(|index| signature.contains(&format!(" a{index}"))),
            "the project render should include all three call-site parameters: {signature}"
        );
    }

    #[test]
    fn project_fact_store_does_not_learn_fixed_arity_for_variadic_api_names() {
        let binary = binary_with_three_argument_internal_call("fprintf");
        let facts = shared_fact_store(&binary, false, true);

        assert!(facts.structuring_hints(0x1020).is_none());
    }

    #[test]
    fn non_project_fact_store_does_not_run_whole_program_arity_scan() {
        let binary = binary_with_three_argument_internal_call("target_fn");
        let facts = shared_fact_store(&binary, false, false);

        assert!(facts.structuring_hints(0x1020).is_none());
    }

    #[test]
    fn project_main_call_keeps_runtime_prototype() {
        let binary = binary_with_three_argument_internal_call("main");
        let facts = shared_fact_store(&binary, false, true);

        let hints = facts
            .structuring_hints(0x1020)
            .expect("observed runtime call seeds the C entry prototype");
        assert_eq!(hints.param_names, ["argc", "argv", "envp"]);
        assert_eq!(hints.param_type_names[&0], "int");
        assert_eq!(hints.param_type_names[&1], "char **");
        assert_eq!(hints.param_type_names[&2], "char **");
        assert_eq!(hints.return_type_name.as_deref(), Some("int"));

        let entry = binary
            .function_at_exact(0x1020)
            .expect("synthetic C entry exists");
        let rendered_entry = super::render_with_rust_sleigh(
            &binary,
            &facts,
            entry,
            None,
            Default::default(),
            false,
            Default::default(),
            false,
        )
        .expect("entry decompiles with the recovered runtime prototype");
        let signature = rendered_entry
            .code
            .lines()
            .find(|line| line.contains("main(") && !line.starts_with("extern "))
            .expect("rendered entry signature exists");
        assert!(signature.contains("int argc"), "{signature}");
        assert!(signature.contains("char **"), "{signature}");
        assert!(signature.contains("envp"), "{signature}");

        let caller = binary
            .function_at_exact(0x1000)
            .expect("synthetic caller exists");
        let rendered_caller = super::render_with_rust_sleigh(
            &binary,
            &facts,
            caller,
            None,
            Default::default(),
            false,
            Default::default(),
            false,
        )
        .expect("startup call site decompiles");
        assert!(
            rendered_caller.code.contains("main("),
            "{}",
            rendered_caller.code
        );
        assert!(
            rendered_caller.code.contains("(void *)"),
            "typed pointer parameters should convert scalar-shaped ABI actuals at the call only. code:\n{}",
            rendered_caller.code
        );

        let project =
            super::unit::assemble(&[rendered_caller.code.clone(), rendered_entry.code.clone()]);
        assert!(
            project
                .code
                .contains("int main(int argc, char ** argv, char ** envp);"),
            "the project prototype should come from the typed definition:\n{}",
            project.code
        );
        assert!(
            !project.code.contains("extern unsigned long long main();"),
            "the stale inferred declaration must not shadow the project definition:\n{}",
            project.code
        );
    }
}
