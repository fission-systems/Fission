use crate::facts::{build_nir_type_context, refine_nir_type_context_with_callee_effect_summaries};
use crate::routing::auto_nir_admission_eligible;
use crate::types::NirWorkerRequest;
use crate::worker::{execute_nir_worker_request, nir_worker_timeout_ms};
use crate::{
    NirBuildStats, NirHintStats, NirRenderOptions, NirTypeContext, PcodeFunction, PcodeOptimizer,
    PcodeOptimizerConfig, render_nir_with_binary_and_context_output,
    render_nir_with_context_output,
};
use fission_loader::loader::LoadedBinary;
use fission_pcode::{BackendIntrinsicCapabilities, PcodeOpcode, SemanticBackend};
use fission_static::analysis::decomp::facts::FactStore;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;
use tracing::trace_span;

fn panic_payload_to_string(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<String>() {
        return message.clone();
    }
    if let Some(message) = payload.downcast_ref::<&'static str>() {
        return (*message).to_string();
    }
    "panic payload unavailable".to_string()
}

fn surface_render_panic(address: u64, payload: &(dyn std::any::Any + Send)) -> String {
    let detail = panic_payload_to_string(payload);
    nir_diag_event(address, "render_preview_panic", format!("detail={detail}"));
    format!("nir_structuring_failure[unsupported_cfg_region_shape]: render panicked: {detail}")
}

fn check_render_cancellation(
    address: u64,
    render_start: Instant,
    timeout_ms: Option<u64>,
    stage: &str,
) -> Result<(), String> {
    match fission_core::cancellation::check_current_cancellation() {
        Ok(()) => {}
        Err(fission_core::cancellation::CancellationReason::Cancelled) => {
            nir_diag_stage(address, "render_preview_cancelled", render_start);
            return Err(format!(
                "nir_cancelled: Fission NIR render cancelled ({stage})"
            ));
        }
        Err(fission_core::cancellation::CancellationReason::TimedOut) => {
            nir_diag_stage(address, "render_preview_timeout", render_start);
            return Err(match timeout_ms {
                Some(timeout) => {
                    format!(
                        "nir_timeout: Fission NIR direct render timed out after {timeout}ms ({stage})"
                    )
                }
                None => format!("nir_timeout: Fission NIR direct render timed out ({stage})"),
            });
        }
    }
    if let Some(timeout) = timeout_ms {
        if render_start.elapsed() >= std::time::Duration::from_millis(timeout) {
            nir_diag_stage(address, "render_preview_timeout", render_start);
            return Err(format!(
                "nir_timeout: Fission NIR direct render timed out after {timeout}ms ({stage})"
            ));
        }
    }
    Ok(())
}

fn optimize_pcode_with_backup(
    pcode: &mut PcodeFunction,
    run_optimize: impl FnOnce(&mut PcodeFunction),
) -> Result<(), ()> {
    let raw_pcode_backup = pcode.clone();
    if catch_unwind(AssertUnwindSafe(|| run_optimize(pcode))).is_err() {
        *pcode = raw_pcode_backup;
        return Err(());
    }
    Ok(())
}

pub(super) fn parse_nir_worker_pcode(pcode_json: &str) -> Result<PcodeFunction, String> {
    let pcode = match serde_json::from_str::<PcodeFunction>(pcode_json) {
        Ok(native) => native,
        Err(native_err) => PcodeFunction::from_json(pcode_json).map_err(|legacy_err| {
            format!("mlil-preview pcode parse failed: native ({native_err}); legacy ({legacy_err})")
        })?,
    };
    pcode
        .validate()
        .map_err(|err| format!("mlil-preview pcode validation failed: {err}"))?;
    Ok(pcode)
}

/// Userop implementations this build can vouch for with verification evidence.
///
/// None yet: the emulator models some userops' effects, but nothing here proves a *pure* userop's
/// value semantics, and absence of evidence cannot upgrade assurance. Until a backend registers
/// `Verified` entries, [`optimizer_for_request`] never lets dead-code elimination remove a
/// `CallOther`, which is the behaviour before the contracts existed.
pub(crate) fn production_intrinsic_capabilities() -> BackendIntrinsicCapabilities {
    BackendIntrinsicCapabilities::new()
}

/// Build the optimizer for one request, seeding ABI return-register live-outs from `options` and
/// attaching the version-scoped userop contracts of the language the p-code was lifted under (the
/// one real consumer of `fission-pcode-ir`'s `IntrinsicRegistry`: dead-code elimination of unused,
/// verified-pure `CallOther` ops).
///
/// The registry is skipped when it cannot change the result -- no language id, no `CallOther` in
/// the function, or no backend-verified userop -- because building it parses the language's
/// `.sla`.
pub(crate) fn optimizer_for_request(
    pcode: &PcodeFunction,
    language_id: Option<&str>,
    options: &NirRenderOptions,
    capabilities: &BackendIntrinsicCapabilities,
) -> PcodeOptimizer {
    let optimizer = PcodeOptimizer::new(PcodeOptimizerConfig::default());
    let optimizer = if let Some(registers) = &options.cspec_return_live_outs {
        optimizer.with_register_live_out_ranges(registers)
    } else {
        optimizer.with_live_out_varnodes(
            fission_pcode::RegisterNamer::from_options(options).return_registers(),
        )
    };
    let Some(language_id) = language_id else {
        return optimizer;
    };
    if !capabilities.any_verified_on(SemanticBackend::PcodeOptimizer)
        || !pcode
            .blocks
            .iter()
            .flat_map(|block| &block.ops)
            .any(|op| op.opcode == PcodeOpcode::CallOther)
    {
        return optimizer;
    }
    match fission_sleigh::runtime::intrinsic_registry_for_language(
        language_id,
        SemanticBackend::PcodeOptimizer,
        capabilities,
    ) {
        Some(registry) => optimizer.with_intrinsics(registry),
        None => optimizer,
    }
}

pub(crate) fn nir_diag_stage(address: u64, stage: &str, start: Instant) {
    if std::env::var_os("FISSION_PREVIEW_DIAG").is_some() {
        eprintln!(
            "[PREVIEW-DIAG] fn=0x{address:x} stage={stage} elapsed_ms={:.1}",
            start.elapsed().as_secs_f64() * 1000.0
        );
    }
}

pub(crate) fn nir_diag_event(address: u64, stage: &str, detail: impl AsRef<str>) {
    if std::env::var_os("FISSION_PREVIEW_DIAG").is_some() {
        eprintln!(
            "[PREVIEW-DIAG] fn=0x{address:x} stage={stage} {}",
            detail.as_ref()
        );
    }
}

pub(crate) fn build_nir_type_context_from_facts(
    binary: &LoadedBinary,
    fact_store: &FactStore,
    address: u64,
) -> NirTypeContext {
    build_nir_type_context(binary, fact_store, address)
}

pub(crate) fn make_nir_request(
    pcode_json: &str,
    address: u64,
    name: &str,
    options: NirRenderOptions,
    type_context: NirTypeContext,
) -> NirWorkerRequest {
    NirWorkerRequest {
        request_id: None,
        pcode_json: pcode_json.to_string(),
        address,
        name: name.to_string(),
        options,
        type_context,
        language_id: None,
    }
}

pub(crate) fn nir_options_with_recovery(
    binary: &LoadedBinary,
    region_linearize_structuring: bool,
    force_linear_structuring: bool,
) -> NirRenderOptions {
    let mut options = crate::seed_nir_render_options(binary);
    crate::rust_sleigh::apply_spec_overrides(binary, &mut options);
    apply_nir_recovery_flags(
        options,
        region_linearize_structuring,
        force_linear_structuring,
    )
}

fn apply_nir_recovery_flags(
    mut options: NirRenderOptions,
    region_linearize_structuring: bool,
    force_linear_structuring: bool,
) -> NirRenderOptions {
    options.region_linearize_structuring = region_linearize_structuring;
    options.force_linear_structuring = force_linear_structuring;
    options.conservative_irreducible_fallback = options.conservative_irreducible_fallback
        || std::env::var_os("FISSION_NIR_CONSERVATIVE_IRREDUCIBLE_FALLBACK").is_some();
    options
}

pub(crate) fn render_nir_from_pcode_with_decomp_context<'bin>(
    pcode: &PcodeFunction,
    binary: &'bin LoadedBinary,
    address: u64,
    name: &str,
    enforce_auto_gate: bool,
    timeout_ms: Option<u64>,
    decomp_ctx: crate::context::DecompContext<'bin>,
    base_options: NirRenderOptions,
    region_linearize_structuring: bool,
    force_linear_structuring: bool,
) -> Result<Option<(crate::NirDecompileOutput, FactStore)>, String> {
    render_nir_from_pcode_with_decomp_context_preserving_options(
        pcode,
        binary,
        address,
        name,
        enforce_auto_gate,
        timeout_ms,
        decomp_ctx,
        base_options,
        region_linearize_structuring,
        force_linear_structuring,
    )
    .map_err(|(_options, err)| err)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_nir_from_pcode_with_decomp_context_preserving_options<'bin>(
    pcode: &PcodeFunction,
    binary: &'bin LoadedBinary,
    address: u64,
    name: &str,
    enforce_auto_gate: bool,
    timeout_ms: Option<u64>,
    decomp_ctx: crate::context::DecompContext<'bin>,
    base_options: NirRenderOptions,
    region_linearize_structuring: bool,
    force_linear_structuring: bool,
) -> Result<Option<(crate::NirDecompileOutput, FactStore)>, (NirRenderOptions, String)> {
    render_nir_from_pcode_with_decomp_context_and_isolation(
        pcode,
        binary,
        address,
        name,
        enforce_auto_gate,
        timeout_ms,
        decomp_ctx,
        base_options,
        region_linearize_structuring,
        force_linear_structuring,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_nir_from_pcode_with_decomp_context_and_isolation<'bin>(
    pcode: &PcodeFunction,
    binary: &'bin LoadedBinary,
    address: u64,
    name: &str,
    enforce_auto_gate: bool,
    timeout_ms: Option<u64>,
    mut decomp_ctx: crate::context::DecompContext<'bin>,
    base_options: NirRenderOptions,
    region_linearize_structuring: bool,
    force_linear_structuring: bool,
    subprocess_isolation: bool,
) -> Result<Option<(crate::NirDecompileOutput, FactStore)>, (NirRenderOptions, String)> {
    if enforce_auto_gate && !auto_nir_admission_eligible(binary, pcode) {
        return Ok(None);
    }

    let options = apply_nir_recovery_flags(
        base_options,
        region_linearize_structuring,
        force_linear_structuring,
    );
    if std::env::var_os("FISSION_PREVIEW_DEBUG").is_some() {
        let _ = serde_json::to_string_pretty(pcode).map(|json| {
            std::fs::write(
                format!("/tmp/fission_preview_{address:x}_direct_pcode.json"),
                json,
            )
        });
    }

    let render_start = Instant::now();
    if subprocess_isolation && std::env::var_os("FISSION_FORCE_IN_PROCESS").is_none() {
        if let Err(err) =
            check_render_cancellation(address, render_start, timeout_ms, "before worker")
        {
            return Err((options, err));
        }
        decomp_ctx.begin_round();
        decomp_ctx.refine_type_context(pcode);
        if let Err(err) =
            check_render_cancellation(address, render_start, timeout_ms, "before worker serialize")
        {
            return Err((options, err));
        }
        let pcode_json = match serde_json::to_string(pcode) {
            Ok(json) => json,
            Err(err) => {
                return Err((
                    options,
                    format!("mlil-preview pcode serialize failed: {err}"),
                ));
            }
        };
        let mut request_options = options.clone();
        request_options.function_type_aliases =
            decomp_ctx.type_context().function_type_aliases.clone();
        let mut request = make_nir_request(
            &pcode_json,
            address,
            name,
            request_options,
            decomp_ctx.type_context().clone(),
        );
        request.language_id = binary
            .load_spec()
            .map(|spec| spec.pair.language_id.as_str().to_string());
        let remaining_ms = fission_core::cancellation::current_remaining_timeout()
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1))
            .or(timeout_ms);
        let worker_timeout_ms = nir_worker_timeout_ms(remaining_ms);
        match execute_nir_worker_request(&request, worker_timeout_ms) {
            Ok((code, build_stats, hint_stats)) => {
                if let Err(err) =
                    check_render_cancellation(address, render_start, timeout_ms, "after worker")
                {
                    return Err((options, err));
                }
                nir_diag_stage(address, "render_preview_worker_done", render_start);
                let output = crate::NirDecompileOutput {
                    code,
                    line_mappings: Vec::new(),
                    raw_hir: None,
                    prehir: None,
                    hir_function: None,
                    printed_globals: Vec::new(),
                    stack_slot_cfa_offsets: Default::default(),
                    declared_callees: Default::default(),
                    printed_hir: None,
                    surface_names: Default::default(),
                    recovered_variables: None,
                    recovered_return_type: None,
                    presentation_metrics: None,
                    build_stats,
                    hint_stats,
                };
                return Ok(Some((output, decomp_ctx.into_facts())));
            }
            Err(err) if err == "nir worker unavailable" => {
                nir_diag_event(address, "worker_unavailable", "falling back to in-process");
            }
            // A timed-out, cancelled, or crashed worker is isolated in the subprocess;
            // never re-run the same workload in-process.
            Err(err) => {
                nir_diag_stage(address, "render_preview_worker_error", render_start);
                return Err((options, err));
            }
        }
    }

    let max_rounds = 3;

    for round in 0..max_rounds {
        if let Err(err) = check_render_cancellation(
            address,
            render_start,
            timeout_ms,
            &format!("at round {}", round + 1),
        ) {
            return Err((options, err));
        }
        decomp_ctx.begin_round();
        decomp_ctx.refine_type_context(pcode);
        if let Err(err) = check_render_cancellation(
            address,
            render_start,
            timeout_ms,
            &format!("after refine round {}", round + 1),
        ) {
            return Err((options, err));
        }

        let type_context_cloned = decomp_ctx.type_context().clone();
        match catch_unwind(AssertUnwindSafe(|| {
            render_nir_with_binary_and_context_output(
                pcode,
                name,
                address,
                &options,
                Some(binary),
                Some(&type_context_cloned),
                Some(&mut decomp_ctx as &mut dyn fission_pcode::midend::DecompFacts),
            )
        })) {
            Ok(Ok(output)) => {
                if let Err(err) = check_render_cancellation(
                    address,
                    render_start,
                    timeout_ms,
                    &format!("after render round {}", round + 1),
                ) {
                    return Err((options, err));
                }
                if decomp_ctx.hints_changed() && round < max_rounds - 1 {
                    if let Err(err) = check_render_cancellation(
                        address,
                        render_start,
                        timeout_ms,
                        &format!("before feedback round {}", round + 2),
                    ) {
                        return Err((options, err));
                    }
                    if std::env::var_os("FISSION_PREVIEW_DIAG").is_some() {
                        eprintln!(
                            "[PREVIEW-DIAG] fn=0x{address:x} round={} hints_changed, triggering feedback loop",
                            round + 1
                        );
                    }
                    continue;
                }
                if let Some(raw_hir) = output.raw_hir.as_ref() {
                    decomp_ctx.record_interprocedural_arity_facts(raw_hir, address);
                }
                nir_diag_stage(address, "render_preview_done", render_start);
                return Ok(Some((output, decomp_ctx.into_facts())));
            }
            Ok(Err(err)) => {
                if let Err(cancel_err) = check_render_cancellation(
                    address,
                    render_start,
                    timeout_ms,
                    &format!("after aborted round {}", round + 1),
                ) {
                    return Err((options, cancel_err));
                }
                let surfaced_error = err
                    .structuring_failure_kind()
                    .map(|kind| {
                        format!(
                            "nir_structuring_failure[{}]: {err}",
                            kind.preview_block_signature()
                        )
                    })
                    .unwrap_or_else(|| format!("Fission NIR unavailable: {err}"));
                nir_diag_stage(address, "render_preview_error", render_start);
                return Err((options, surfaced_error));
            }
            Err(payload) => {
                if let Err(cancel_err) = check_render_cancellation(
                    address,
                    render_start,
                    timeout_ms,
                    &format!("after panic round {}", round + 1),
                ) {
                    return Err((options, cancel_err));
                }
                nir_diag_stage(address, "render_preview_error", render_start);
                return Err((options, surface_render_panic(address, payload.as_ref())));
            }
        }
    }
    unreachable!("Feedback loop should always return from within");
}

pub(crate) fn render_nir_request(
    request: &NirWorkerRequest,
) -> Result<(String, Option<NirBuildStats>, Option<NirHintStats>), String> {
    // In process this charges the caller's meter; in the `fission_nir_worker`
    // subprocess there is none, so the request's own limits bound the child.
    let _work_guard = fission_core::work_budget::current_work_meter()
        .is_none()
        .then(|| {
            fission_core::work_budget::enter_work_scope(fission_core::work_budget::WorkMeter::new(
                request.options.resource_limits.stage_limits(),
            ))
        });
    let parse_start = Instant::now();
    if std::env::var_os("FISSION_PREVIEW_DEBUG").is_some() {
        let _ = std::fs::write(
            format!("/tmp/fission_preview_{:x}.json", request.address),
            &request.pcode_json,
        );
    }
    let mut pcode = parse_nir_worker_pcode(&request.pcode_json)?;
    nir_diag_stage(request.address, "parse_pcode_done", parse_start);
    if std::env::var_os("FISSION_PREVIEW_DEBUG").is_some() {
        let mut debug_dump = String::new();
        debug_dump.push_str(&format!(
            "[mlil-preview] function=0x{:x} blocks={} ops={}\n",
            request.address,
            pcode.blocks.len(),
            pcode.blocks.iter().map(|b| b.ops.len()).sum::<usize>()
        ));
        eprintln!(
            "[mlil-preview] function=0x{:x} blocks={} ops={}",
            request.address,
            pcode.blocks.len(),
            pcode.blocks.iter().map(|b| b.ops.len()).sum::<usize>()
        );
        for block in &pcode.blocks {
            let term = block
                .ops
                .last()
                .map(|op| format!("{:?}@0x{:x}", op.opcode, op.address))
                .unwrap_or_else(|| "<none>".to_string());
            debug_dump.push_str(&format!(
                "[mlil-preview] block 0x{:x} ops={} term={}\n",
                block.start_address,
                block.ops.len(),
                term
            ));
            eprintln!(
                "[mlil-preview] block 0x{:x} ops={} term={}",
                block.start_address,
                block.ops.len(),
                term
            );
        }
        let _ = std::fs::write(
            format!("/tmp/fission_preview_{:x}.log", request.address),
            debug_dump,
        );
    }
    if std::env::var_os("FISSION_PREVIEW_DEBUG").is_some() {
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(format!("/tmp/fission_preview_{:x}.log", request.address))
            .and_then(|mut f| {
                std::io::Write::write_all(&mut f, b"[mlil-preview] stage=before_optimize\n")
            });
    }
    let mut optimizer = optimizer_for_request(
        &pcode,
        request.language_id.as_deref(),
        &request.options,
        &production_intrinsic_capabilities(),
    );
    let optimize_start = Instant::now();
    let optimize_result = optimize_pcode_with_backup(&mut pcode, |fn_ir| {
        optimizer.optimize(fn_ir);
    });
    nir_diag_stage(request.address, "optimize_pcode_done", optimize_start);
    if optimize_result.is_err() && std::env::var_os("FISSION_PREVIEW_DEBUG").is_some() {
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(format!("/tmp/fission_preview_{:x}.log", request.address))
            .and_then(|mut f| {
                std::io::Write::write_all(
                    &mut f,
                    b"[mlil-preview] stage=optimize_panicked_using_raw_pcode\n",
                )
            });
    }
    if std::env::var_os("FISSION_PREVIEW_DEBUG").is_some() {
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(format!("/tmp/fission_preview_{:x}.log", request.address))
            .and_then(|mut f| {
                std::io::Write::write_all(&mut f, b"[mlil-preview] stage=after_optimize\n")
            });
    }
    if std::env::var_os("FISSION_PREVIEW_DEBUG").is_some() {
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(format!("/tmp/fission_preview_{:x}.log", request.address))
            .and_then(|mut f| {
                std::io::Write::write_all(&mut f, b"[mlil-preview] stage=before_render\n")
            });
    }
    let render_start = Instant::now();
    match catch_unwind(AssertUnwindSafe(|| {
        render_nir_with_context_output(
            &pcode,
            &request.name,
            request.address,
            &request.options,
            Some(&request.type_context),
            None,
        )
    })) {
        Ok(Ok(output)) => {
            nir_diag_stage(request.address, "render_preview_done", render_start);
            if std::env::var_os("FISSION_PREVIEW_DEBUG").is_some() {
                let _ = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(format!("/tmp/fission_preview_{:x}.log", request.address))
                    .and_then(|mut f| {
                        std::io::Write::write_all(&mut f, b"[mlil-preview] stage=render_ok\n")
                    });
            }
            Ok((output.code, output.build_stats, output.hint_stats))
        }
        Ok(Err(err)) => {
            let surfaced_error = err
                .structuring_failure_kind()
                .map(|kind| {
                    format!(
                        "nir_structuring_failure[{}]: {err}",
                        kind.preview_block_signature()
                    )
                })
                .unwrap_or_else(|| format!("Fission NIR unavailable: {err}"));
            nir_diag_stage(request.address, "render_preview_error", render_start);
            if std::env::var_os("FISSION_PREVIEW_DEBUG").is_some() {
                let _ = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(format!("/tmp/fission_preview_{:x}.log", request.address))
                    .and_then(|mut f| {
                        std::io::Write::write_all(
                            &mut f,
                            format!("[mlil-preview] stage=render_error err={surfaced_error}\n")
                                .as_bytes(),
                        )
                    });
            }
            Err(surfaced_error)
        }
        Err(payload) => {
            nir_diag_stage(request.address, "render_preview_error", render_start);
            let surfaced_error = surface_render_panic(request.address, payload.as_ref());
            if std::env::var_os("FISSION_PREVIEW_DEBUG").is_some() {
                let _ = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(format!("/tmp/fission_preview_{:x}.log", request.address))
                    .and_then(|mut f| {
                        std::io::Write::write_all(
                            &mut f,
                            format!("[mlil-preview] stage=render_panic err={surfaced_error}\n")
                                .as_bytes(),
                        )
                    });
            }
            Err(surfaced_error)
        }
    }
}

pub(crate) fn render_nir_from_json_with_type_context(
    pcode_json: &str,
    binary: &LoadedBinary,
    address: u64,
    name: &str,
    enforce_auto_gate: bool,
    timeout_ms: Option<u64>,
    mut type_context: NirTypeContext,
    region_linearize_structuring: bool,
    force_linear_structuring: bool,
) -> Result<Option<(String, Option<NirBuildStats>, Option<NirHintStats>)>, String> {
    let _render = trace_span!("nir_render_json", address = address, fn_name = name).entered();
    let parse_start = Instant::now();
    let pcode = parse_nir_worker_pcode(pcode_json)?;
    nir_diag_stage(address, "parse_pcode_done", parse_start);
    let auto_gate_eligible = auto_nir_admission_eligible(binary, &pcode);
    if enforce_auto_gate && !auto_gate_eligible {
        return Ok(None);
    }

    let options = nir_options_with_recovery(
        binary,
        region_linearize_structuring,
        force_linear_structuring,
    );
    refine_nir_type_context_with_callee_effect_summaries(binary, &pcode, &mut type_context);
    let should_use_worker = options.target_profile().worker_eligible
        && !enforce_auto_gate
        && !auto_gate_eligible
        && std::env::var_os("FISSION_FORCE_IN_PROCESS").is_none();
    let mut request = make_nir_request(pcode_json, address, name, options, type_context);
    request.language_id = binary
        .load_spec()
        .map(|spec| spec.pair.language_id.as_str().to_string());

    if should_use_worker {
        let worker_timeout_ms = nir_worker_timeout_ms(timeout_ms);
        match execute_nir_worker_request(&request, worker_timeout_ms) {
            Ok((code, build_stats, hint_stats)) => {
                nir_diag_event(
                    address,
                    "worker_render_done",
                    format!("budget_ms={worker_timeout_ms}"),
                );
                return Ok(Some((code, build_stats, hint_stats)));
            }
            Err(err) if err == "nir worker unavailable" => {
                nir_diag_event(address, "worker_unavailable", "falling back to in-process");
            }
            // A timed-out or crashed worker is exactly the case the worker
            // isolates; re-running the same request in-process would hang or
            // crash the host instead.
            Err(err) => return Err(err),
        }
    }

    check_render_cancellation(address, parse_start, timeout_ms, "before in-process render")?;

    match render_nir_request(&request) {
        Ok(result) => {
            check_render_cancellation(address, parse_start, timeout_ms, "after in-process render")?;
            Ok(Some(result))
        }
        Err(err) => {
            check_render_cancellation(address, parse_start, timeout_ms, "after in-process error")?;
            Err(err)
        }
    }
}

#[cfg(test)]
mod worker_abi_tests;

#[cfg(test)]
mod tests {
    use super::*;

    mod neon_tests;
    mod thumb_it_tests;
    use fission_core::architecture::{
        BinaryLoadSpec, CompilerSpecId, GhidraLanguageId, LanguageCompilerSpecPair,
    };
    use fission_loader::loader::types::{DataBuffer, LoadedBinaryBuilder};

    #[test]
    fn optimizer_preserves_a_lifted_global_write_without_a_reload() {
        let frontend =
            fission_sleigh::runtime::RuntimeSleighFrontend::new_for_language("x86:LE:64:default")
                .expect("load x86-64 SLEIGH");
        let entry = 0x1000;
        // mov [rip + 0x402ffa], eax; ret
        let mut pcode = frontend
            .lift_raw_pcode_function(&[0x89, 0x05, 0xfa, 0x2f, 0x40, 0, 0xc3], entry)
            .expect("lift global write");
        let write = pcode.blocks[0].ops[0].clone();
        assert_eq!(write.opcode, PcodeOpcode::Copy);
        assert_eq!(write.output.as_ref().unwrap().offset, 0x404000);
        assert!(pcode.blocks[0].ops.iter().all(|op| {
            op.inputs
                .iter()
                .all(|input| Some(input) != write.output.as_ref())
        }));

        let options = NirRenderOptions {
            format: "ELF".into(),
            is_64bit: true,
            pointer_size: 8,
            calling_convention: fission_pcode::CallingConvention::SystemVAmd64,
            sections: vec![(0x404000, 0x404004)],
            global_names: [(0x404000, "counter".into())].into(),
            ..NirRenderOptions::default()
        };

        let mut optimizer = optimizer_for_request(
            &pcode,
            Some("x86:LE:64:default"),
            &options,
            &production_intrinsic_capabilities(),
        );
        optimizer.optimize(&mut pcode);
        assert!(pcode.blocks[0].ops.contains(&write));

        let rendered = fission_pcode::render_nir(&pcode, "store_global", entry, &options)
            .expect("render optimized p-code");
        assert!(
            rendered
                .lines()
                .any(|line| line.trim_start().starts_with("counter = ")),
            "{rendered}"
        );
    }

    #[test]
    fn render_nir_from_pcode_with_decomp_context_enforces_timeout() {
        let load_spec = BinaryLoadSpec {
            format: "ELF".to_string(),
            image_base: 0x1000,
            pair: LanguageCompilerSpecPair {
                language_id: GhidraLanguageId("x86:LE:64:default".to_string()),
                compiler_spec_id: CompilerSpecId("default".to_string()),
            },
            preferred: true,
            source: "test".to_string(),
        };
        let binary =
            LoadedBinaryBuilder::new("test_bin".to_string(), DataBuffer::Heap(vec![0u8; 0x1000]))
                .load_spec(load_spec)
                .build()
                .expect("build");
        let fact_store = FactStore::default();
        let decomp_ctx = crate::context::DecompContext::from_facts(&binary, fact_store, 0x1000);
        let pcode = PcodeFunction { blocks: Vec::new() };

        let result = render_nir_from_pcode_with_decomp_context(
            &pcode,
            &binary,
            0x1000,
            "test_fn",
            false,
            Some(0),
            decomp_ctx,
            NirRenderOptions::default(),
            false,
            false,
        );

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("nir_timeout"), "{err}");
    }

    #[test]
    fn nir_options_with_recovery_applies_spec_overrides() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-emulator/fixtures/win_x64_exit.exe");
        let binary = LoadedBinary::from_file(fixture).expect("load Win64 PE fixture");
        let options = nir_options_with_recovery(&binary, true, false);
        assert!(options.region_linearize_structuring);
        assert!(!options.force_linear_structuring);
        assert!(
            options
                .cspec_alloca_probe_targets
                .iter()
                .any(|target| target
                    .trim_start_matches('_')
                    .eq_ignore_ascii_case("chkstk_ms")),
            "expected nir_options_with_recovery to apply cspec overrides: {:?}",
            options.cspec_alloca_probe_targets
        );
    }

    /// A function called `main` receives `argc`/`argv` in the argument
    /// registers like any other function; only the binary's own entry stub is
    /// entered without arguments. Printed, the body read `rdi`/`rsi` as
    /// uninitialized locals while the signature declared `argc`/`argv`.
    #[test]
    fn a_function_named_main_reads_its_register_arguments_as_parameters() {
        let frontend =
            fission_sleigh::runtime::RuntimeSleighFrontend::new_for_language("x86:LE:64:default")
                .expect("load x86-64 SLEIGH");
        // A free address: the lifted bytes stand in for a function there.
        let entry = 0x2000_0000;
        // lea eax, [rdi + rsi]; ret
        let pcode = frontend
            .lift_raw_pcode_function(&[0x8d, 0x04, 0x37, 0xc3], entry)
            .expect("lift sum");
        let binary = LoadedBinary::from_file(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../fission-emulator/fixtures/x64_binary_stdin_sys.elf"),
        )
        .expect("load x86-64 ELF fixture");
        let mut options = nir_options_with_recovery(&binary, false, false);
        options.pe_x64_only = false;
        let render = |name: &str| {
            let decomp_ctx =
                crate::context::DecompContext::from_facts(&binary, FactStore::default(), entry);
            let (output, _) = render_nir_from_pcode_with_decomp_context(
                &pcode,
                &binary,
                entry,
                name,
                false,
                None,
                decomp_ctx,
                options.clone(),
                false,
                false,
            )
            .expect("render")
            .expect("output");
            output.code
        };
        for name in ["f", "main"] {
            let code = render(name);
            assert!(
                code.contains(" a1") && code.contains(" a2"),
                "{name} must read its register arguments as parameters:\n{code}"
            );
            // An argument register read as a local would be declared as one.
            assert!(
                !code.contains(" v1"),
                "{name} must not read an argument register as a local:\n{code}"
            );
        }
    }

    #[test]
    fn preserving_options_returns_caller_userops_and_flags_on_error() {
        let load_spec = BinaryLoadSpec {
            format: "ELF".to_string(),
            image_base: 0x1000,
            pair: LanguageCompilerSpecPair {
                language_id: GhidraLanguageId("x86:LE:64:default".to_string()),
                compiler_spec_id: CompilerSpecId("default".to_string()),
            },
            preferred: true,
            source: "test".to_string(),
        };
        let binary =
            LoadedBinaryBuilder::new("test_bin".to_string(), DataBuffer::Heap(vec![0u8; 0x1000]))
                .load_spec(load_spec)
                .build()
                .expect("build");
        let decomp_ctx =
            crate::context::DecompContext::from_facts(&binary, FactStore::default(), 0x1000);
        let pcode = PcodeFunction { blocks: Vec::new() };
        let mut custom = NirRenderOptions::default();
        custom.userops.insert(42, "custom_barrier".to_string());
        custom.cspec_param_offsets = Some(vec![0x99]);
        let (returned_opts, err) = render_nir_from_pcode_with_decomp_context_preserving_options(
            &pcode,
            &binary,
            0x1000,
            "test_fn",
            false,
            Some(0),
            decomp_ctx,
            custom,
            false,
            false,
        )
        .expect_err("zero timeout should fail before render");
        assert!(err.contains("nir_timeout"), "{err}");
        assert_eq!(
            returned_opts.userops.get(&42).map(String::as_str),
            Some("custom_barrier")
        );
        assert_eq!(returned_opts.cspec_param_offsets, Some(vec![0x99]));
    }

    #[test]
    fn optimize_pcode_with_backup_restores_raw_pcode_on_panic() {
        let orig_op = fission_pcode::PcodeOp {
            seq_num: 0,
            opcode: fission_pcode::PcodeOpcode::Copy,
            address: 0x1000,
            output: Some(fission_pcode::Varnode {
                space_id: 4,
                offset: 0,
                size: 8,
                is_constant: false,
                constant_val: 0,
            }),
            inputs: vec![fission_pcode::Varnode::constant(42, 8)],
            asm_mnemonic: None,
        };
        let mut pcode = PcodeFunction {
            blocks: vec![fission_pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![orig_op.clone()],
            }],
        };

        let result = optimize_pcode_with_backup(&mut pcode, |fn_ir| {
            fn_ir.blocks[0].ops.clear();
            panic!("simulated optimizer panic");
        });

        assert!(result.is_err());
        assert_eq!(pcode.blocks[0].ops, vec![orig_op]);
    }

    #[test]
    fn cancelled_scope_prevents_publishing_success_or_learned_facts() {
        let load_spec = BinaryLoadSpec {
            format: "ELF".to_string(),
            image_base: 0x1000,
            pair: LanguageCompilerSpecPair {
                language_id: GhidraLanguageId("x86:LE:64:default".to_string()),
                compiler_spec_id: CompilerSpecId("default".to_string()),
            },
            preferred: true,
            source: "test".to_string(),
        };
        let binary =
            LoadedBinaryBuilder::new("test_bin".to_string(), DataBuffer::Heap(vec![0xc3; 0x100]))
                .format("ELF")
                .image_base(0x1000)
                .entry_point(0x1000)
                .is_64bit(true)
                .load_spec(load_spec)
                .build()
                .expect("build");
        let fact_store = FactStore::default();
        let pcode = PcodeFunction {
            blocks: vec![fission_pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![fission_pcode::PcodeOp {
                    seq_num: 0,
                    opcode: fission_pcode::PcodeOpcode::Return,
                    address: 0x1000,
                    output: None,
                    inputs: Vec::new(),
                    asm_mnemonic: Some("RET".to_string()),
                }],
            }],
        };

        let cancelled = fission_core::CancellationToken::new();
        cancelled.cancel();

        let (selection, learned_facts) =
            fission_core::cancellation::with_cancellation_scope(cancelled.clone(), || {
                crate::routing::select_nir_output_from_pcode_with_learned_facts(
                    &pcode,
                    &binary,
                    &fact_store,
                    0x1000,
                    "ret_fn",
                    crate::engine::NirEngineMode::Nir,
                    None,
                    NirRenderOptions::default(),
                )
            })
            .expect("selection call should convert cancellation into non-success");

        assert!(selection.nir_code.is_none());
        assert_eq!(selection.fallback_kind, Some("nir_cancelled"));
        assert_eq!(selection.fallback_kind_refined, Some("nir_cancelled"));
        assert!(learned_facts.is_none());

        let isolated_err = fission_core::cancellation::with_cancellation_scope(cancelled, || {
            let decomp_ctx =
                crate::context::DecompContext::from_facts(&binary, FactStore::default(), 0x1000);
            render_nir_from_pcode_with_decomp_context_and_isolation(
                &pcode,
                &binary,
                0x1000,
                "ret_fn",
                false,
                None,
                decomp_ctx,
                NirRenderOptions::default(),
                false,
                false,
                true,
            )
        })
        .expect_err("cancelled isolated render must fail closed");
        assert!(
            isolated_err.1.contains("nir_cancelled"),
            "{}",
            isolated_err.1
        );
    }

    fn crc32_dead_function(userop_id: u32) -> PcodeFunction {
        use fission_pcode::{PcodeBasicBlock, PcodeOp, PcodeOpcode, Varnode};
        let unique = |offset: u64, size: u32| Varnode {
            space_id: 2,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::CallOther,
                        address: 0x1000,
                        output: Some(unique(0, 4)),
                        inputs: vec![
                            Varnode::constant(i64::from(userop_id), 4),
                            unique(8, 4),
                            unique(16, 4),
                        ],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Return,
                        address: 0x1004,
                        output: None,
                        inputs: vec![],
                        asm_mnemonic: None,
                    },
                ],
            }],
        }
    }

    fn x86_crc32_userop_id() -> u32 {
        let spec = BinaryLoadSpec::new("ELF", 0, "x86:LE:64:default", "gcc", "unit-test");
        fission_sleigh::runtime::userop_map_for_load_spec(&spec)
            .expect("x86-64 userop table")
            .into_iter()
            .find(|(_, name)| name == "crc32")
            .map(|(id, _)| id)
            .expect("x86 crc32 userop")
    }

    fn verify_x86_crc32_on(caps: &mut BackendIntrinsicCapabilities, backend: SemanticBackend) {
        caps.register(
            backend,
            "x86",
            "crc32",
            fission_pcode::ImplementationAvailability::Verified { backend },
        )
        .expect("register capability");
    }

    fn verified_x86_crc32() -> BackendIntrinsicCapabilities {
        let mut caps = BackendIntrinsicCapabilities::new();
        verify_x86_crc32_on(&mut caps, SemanticBackend::PcodeOptimizer);
        caps
    }

    /// The request path's optimizer removes an unused `crc32` CallOther only when the lifting
    /// language is known AND the backend verifies the userop; every other combination keeps it.
    #[test]
    fn optimizer_for_request_removes_dead_verified_callother_only_with_evidence() {
        let id = x86_crc32_userop_id();
        let language = Some("x86:LE:64:default");
        let run = |language: Option<&str>, caps: &BackendIntrinsicCapabilities| {
            let mut pcode = crc32_dead_function(id);
            let options = NirRenderOptions::default();
            let mut optimizer = optimizer_for_request(&pcode, language, &options, caps);
            optimizer.optimize(&mut pcode);
            pcode.blocks[0].ops.len()
        };

        assert_eq!(run(language, &verified_x86_crc32()), 1, "verified: removed");
        assert_eq!(
            run(language, &production_intrinsic_capabilities()),
            2,
            "production backend verifies nothing: kept"
        );
        assert_eq!(
            run(None, &verified_x86_crc32()),
            2,
            "unknown language: kept"
        );
        // The same numeric id means something else (or nothing) under another language.
        assert_eq!(
            run(Some("AARCH64:LE:64:v8A"), &verified_x86_crc32()),
            2,
            "other language: kept"
        );
    }

    #[test]
    fn production_backend_verifies_no_userop() {
        for backend in SemanticBackend::ALL {
            assert!(!production_intrinsic_capabilities().any_verified_on(backend));
        }
    }

    /// Evidence for one backend is not evidence for the optimizer: `Verified` on the concrete
    /// interpreter or the symbolic shadow must leave dead-code elimination keeping the `CallOther`.
    #[test]
    fn optimizer_ignores_verification_recorded_for_other_backends() {
        let id = x86_crc32_userop_id();
        for backend in SemanticBackend::ALL {
            if backend == SemanticBackend::PcodeOptimizer {
                continue;
            }
            let mut caps = BackendIntrinsicCapabilities::new();
            verify_x86_crc32_on(&mut caps, backend);
            let mut pcode = crc32_dead_function(id);
            let options = NirRenderOptions::default();
            let mut optimizer =
                optimizer_for_request(&pcode, Some("x86:LE:64:default"), &options, &caps);
            optimizer.optimize(&mut pcode);
            assert_eq!(
                pcode.blocks[0].ops.len(),
                2,
                "Verified on {backend} must not let the optimizer drop the CallOther"
            );
        }
    }

    fn test_binary_with_code(name: &str, lang: &str, code: Vec<u8>) -> LoadedBinary {
        use fission_core::architecture::ArchitectureDescriptor;
        use fission_loader::loader::SectionInfo;
        let architecture = if lang.starts_with("AARCH64") {
            ArchitectureDescriptor {
                processor: "AARCH64".into(),
                endian: "little".into(),
                bitness: 64,
                variant: "v8A".into(),
                abi: None,
                raw_machine: "aarch64".into(),
            }
        } else {
            ArchitectureDescriptor {
                processor: "x86".into(),
                endian: "little".into(),
                bitness: 64,
                variant: "default".into(),
                abi: None,
                raw_machine: "x86-64".into(),
            }
        };
        let load_spec = BinaryLoadSpec {
            format: "ELF".to_string(),
            image_base: 0x1000,
            pair: LanguageCompilerSpecPair {
                language_id: GhidraLanguageId(lang.to_string()),
                compiler_spec_id: CompilerSpecId("default".to_string()),
            },
            preferred: true,
            source: "test".to_string(),
        };
        let code_len = code.len() as u64;
        LoadedBinaryBuilder::new(name.to_string(), DataBuffer::Heap(code))
            .format("ELF")
            .architecture(architecture)
            .image_base(0x1000)
            .entry_point(0x1000)
            .is_64bit(true)
            .load_spec(load_spec)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x1000,
                virtual_size: code_len,
                file_offset: 0,
                file_size: code_len,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("build test binary")
    }

    #[test]
    fn native_worker_round_trip_on_real_x86_64_lift_preserves_return_value() {
        for (name, machine_code, expected_literal) in [
            (
                "ret_5",
                // mov eax, 5; ret
                vec![0xb8, 0x05, 0x00, 0x00, 0x00, 0xc3],
                "return 5;",
            ),
            (
                "ret_neg1",
                // mov eax, 0xffffffff; ret
                vec![0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3],
                "return",
            ),
        ] {
            let binary = test_binary_with_code("ret_x64.elf", "x86:LE:64:default", machine_code);
            let lifted = crate::lift_function_pcode(&binary, 0x1000).expect("lift x86-64 snippet");

            // Confirm the real lift's RETURN ops do not list the return-value register explicitly.
            for op in lifted
                .pcode
                .blocks
                .iter()
                .flat_map(|b| &b.ops)
                .filter(|o| o.opcode == PcodeOpcode::Return)
            {
                assert!(
                    op.inputs.iter().all(|vn| vn.is_constant || vn.offset != 0),
                    "real x86-64 lift should not carry RAX as explicit RETURN input: {:?}",
                    op.inputs
                );
            }

            let pcode_json =
                serde_json::to_string(&lifted.pcode).expect("native PcodeFunction serde JSON");
            let mut options = nir_options_with_recovery(&binary, false, false);
            options.pe_x64_only = false;
            let mut request = make_nir_request(
                &pcode_json,
                0x1000,
                name,
                options,
                NirTypeContext::default(),
            );
            request.language_id = Some("x86:LE:64:default".to_string());

            let (code, _, _) =
                render_nir_request(&request).expect("native worker JSON should parse and render");
            assert!(
                code.contains(expected_literal),
                "expected `{expected_literal}` for {name}, got:\n{code}"
            );
            assert!(
                !code.contains("return;"),
                "return value was dropped for {name}:\n{code}"
            );
            if name == "ret_neg1" {
                assert!(
                    code.contains("return -1;")
                        || code.contains("return 0xffffffff;")
                        || code.contains("return 4294967295;"),
                    "expected -1/0xffffffff return value for {name}, got:\n{code}"
                );
            }
        }
    }

    #[test]
    fn production_optimizer_keeps_mask_on_lifted_aarch64_call_result() {
        const LANGUAGE: &str = "AARCH64:LE:64:v8A";
        const ENTRY: u64 = 0x1000;
        // Save LR, set x0 to zero, call a leaf, mask its result, and store it.
        let machine_code = [
            0xfd, 0x7b, 0xbf, 0xa9, 0xfd, 0x03, 0x00, 0x91, 0x00, 0x00, 0x80, 0xd2, 0x05, 0x00,
            0x00, 0x94, 0x01, 0x1c, 0x40, 0x92, 0x41, 0x00, 0x00, 0xf9, 0xfd, 0x7b, 0xc1, 0xa8,
            0xc0, 0x03, 0x5f, 0xd6,
        ];
        let mut pcode = fission_sleigh::runtime::RuntimeSleighFrontend::new_for_language(LANGUAGE)
            .expect("AArch64 runtime frontend")
            .lift_raw_pcode_function(&machine_code, ENTRY)
            .expect("lift AArch64 call");
        let reads_call_result = |function: &PcodeFunction| {
            function
                .blocks
                .iter()
                .flat_map(|block| &block.ops)
                .any(|op| op.address == ENTRY + 16 && op.opcode == PcodeOpcode::IntAnd)
        };
        assert!(reads_call_result(&pcode));
        let binary = test_binary_with_code("call_result_a64.elf", LANGUAGE, machine_code.to_vec());
        let options = nir_options_with_recovery(&binary, false, false);
        optimizer_for_request(
            &pcode,
            Some(LANGUAGE),
            &options,
            &production_intrinsic_capabilities(),
        )
        .optimize(&mut pcode);
        assert!(reads_call_result(&pcode), "{pcode:#?}");
    }

    #[test]
    fn native_worker_round_trip_on_real_aarch64_lift_preserves_return_value() {
        // mov w0, #5; ret
        let machine_code = vec![0xa0, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6];
        let binary = test_binary_with_code("ret_a64.elf", "AARCH64:LE:64:v8A", machine_code);
        let lifted = crate::lift_function_pcode(&binary, 0x1000).expect("lift AArch64 snippet");

        for op in lifted
            .pcode
            .blocks
            .iter()
            .flat_map(|b| &b.ops)
            .filter(|o| o.opcode == PcodeOpcode::Return)
        {
            assert!(
                op.inputs
                    .iter()
                    .all(|vn| vn.is_constant || vn.offset != 0x4000),
                "real AArch64 lift should not carry X0 as explicit RETURN input: {:?}",
                op.inputs
            );
        }

        let pcode_json =
            serde_json::to_string(&lifted.pcode).expect("native PcodeFunction serde JSON");
        let mut options = nir_options_with_recovery(&binary, false, false);
        options.pe_x64_only = false;
        let mut request = make_nir_request(
            &pcode_json,
            0x1000,
            "ret_a64",
            options,
            NirTypeContext::default(),
        );
        request.language_id = Some("AARCH64:LE:64:v8A".to_string());

        let (code, _, _) =
            render_nir_request(&request).expect("native AArch64 worker JSON should render");
        assert!(
            code.contains("return 5;"),
            "expected `return 5;` for AArch64 snippet, got:\n{code}"
        );
    }

    #[test]
    fn render_nir_request_still_accepts_legacy_pcode_json_and_rejects_invalid_native_pcode() {
        let legacy_json = r#"{
            "blocks": [{
                "index": 0,
                "start_addr": "0x1000",
                "successors": [],
                "ops": [
                    {
                        "seq": 0,
                        "opcode": "COPY",
                        "addr": "0x1000",
                        "output": {"space": 1, "offset": "0x0", "size": 4, "const_val": null},
                        "inputs": [{"space": 0, "offset": "0x0", "size": 4, "const_val": 5}],
                        "asm": "mov eax, 5"
                    },
                    {
                        "seq": 1,
                        "opcode": "RETURN",
                        "addr": "0x1005",
                        "output": null,
                        "inputs": [],
                        "asm": "ret"
                    }
                ]
            }]
        }"#;
        let binary = test_binary_with_code("legacy_x64.elf", "x86:LE:64:default", vec![0xc3]);
        let mut options = nir_options_with_recovery(&binary, false, false);
        options.pe_x64_only = false;
        let legacy_req = make_nir_request(
            legacy_json,
            0x1000,
            "legacy_ret",
            options.clone(),
            NirTypeContext::default(),
        );
        let (code, _, _) = render_nir_request(&legacy_req)
            .expect("legacy worker JSON should continue to parse and render");
        assert!(
            code.contains("return 5;"),
            "legacy route must also keep ABI return register, got:\n{code}"
        );

        // Structurally invalid native P-code (zero-sized varnode) must fail validation BEFORE optimize_pcode_with_backup.
        let invalid_native = PcodeFunction {
            blocks: vec![fission_pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![fission_pcode::PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(fission_pcode::Varnode {
                        space_id: 4,
                        offset: 0,
                        size: 0,
                        is_constant: false,
                        constant_val: 0,
                    }),
                    inputs: vec![fission_pcode::Varnode::constant(5, 4)],
                    asm_mnemonic: None,
                }],
            }],
        };
        let invalid_json = serde_json::to_string(&invalid_native).expect("serialize invalid");
        let invalid_req = make_nir_request(
            &invalid_json,
            0x1000,
            "invalid_native",
            options,
            NirTypeContext::default(),
        );
        let err = render_nir_request(&invalid_req)
            .expect_err("structurally invalid native P-code must be rejected before optimization");
        assert!(
            err.contains("pcode validation failed"),
            "expected pre-optimization validation error, got: {err}"
        );
    }
}
