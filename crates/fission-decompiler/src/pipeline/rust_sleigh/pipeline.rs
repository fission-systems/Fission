use crate::rust_sleigh::bounds::{clamp_to_available_execution, next_function_distance};
use crate::rust_sleigh::decode::{
    DecodeDiag, decode_rust_sleigh_pcode, decode_rust_sleigh_pcode_without_userops, pcode_op_count,
    window_cuts_instruction,
};
use crate::rust_sleigh::probe::probe_wrapper_contraction;
use crate::rust_sleigh::render_finish::{
    finish_rust_sleigh_render, should_retry_with_strict_indirect_stop,
};
use crate::rust_sleigh::{
    IncompleteLift, IncompleteLiftCause, RustSleighDecompileConfig, RustSleighDecompileResult,
    RustSleighPipelineEvidence,
};
use fission_core::cancellation::{
    CancellationReason, CancellationToken, check_current_cancellation, current_cancellation_token,
    enter_cancellation_scope, is_current_cancelled,
};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::decomp::facts::FactStore;
use std::time::{Duration, Instant};

pub(crate) fn format_cancellation_error(
    reason: CancellationReason,
    stage: &str,
    timeout_ms: Option<u64>,
) -> String {
    match reason {
        CancellationReason::TimedOut => match timeout_ms.filter(|ms| *ms > 0) {
            Some(ms) => {
                format!("nir_timeout: Fission NIR pipeline timed out after {ms}ms ({stage})")
            }
            None => format!("nir_timeout: Fission NIR pipeline timed out ({stage})"),
        },
        CancellationReason::Cancelled => {
            format!("nir_cancelled: Fission NIR pipeline cancelled ({stage})")
        }
    }
}

/// Fail the call once a stage work budget has run out. A render that ran out
/// may still have produced a degraded fallback; it is never published.
fn check_work_budget() -> Result<(), String> {
    match fission_core::work_budget::current_exhaustion() {
        Some(exhausted) => Err(exhausted.to_string()),
        None => Ok(()),
    }
}

fn check_pipeline_cancellation(stage: &str, timeout_ms: Option<u64>) -> Result<(), String> {
    check_current_cancellation()
        .map_err(|reason| format_cancellation_error(reason, stage, timeout_ms))
}

/// Head the output with what it leaves out, and record it on the result.
fn mark_incomplete(
    result: &mut RustSleighDecompileResult,
    incomplete: IncompleteLift,
    config: &RustSleighDecompileConfig,
) {
    let warning = incomplete.warning_comment(config.output_language);
    result.code.insert_str(0, &warning);
    if let Some(output) = result.render_output.as_mut() {
        output.code.insert_str(0, &warning);
        for mapping in &mut output.line_mappings {
            mapping.line_number += 1;
        }
    }
    result.evidence.incomplete_lift = Some(incomplete.clone());
    result.incomplete_lift = Some(incomplete);
}

/// Whether `first` holds an instruction `second` does not.
fn drops_instructions(first: &crate::PcodeFunction, second: &crate::PcodeFunction) -> bool {
    let addresses = |pcode: &crate::PcodeFunction| {
        pcode
            .blocks
            .iter()
            .flat_map(|block| block.ops.iter().map(|op| op.address))
            .collect::<std::collections::BTreeSet<_>>()
    };
    !addresses(first).is_subset(&addresses(second))
}

/// How much of the function to decode, and what that window is.
struct DecodeBounds {
    max_bytes: usize,
    instruction_limit: usize,
    /// What the byte limit leaves out of a function of known size.
    cut: Option<IncompleteLift>,
    /// The window ends where a limit put it, not where the function or the
    /// next one does.
    limited: bool,
}

/// What the decode of `bounds` at `entry_address` leaves out, given `diag`.
fn window_record(
    binary: &LoadedBinary,
    entry_address: u64,
    bounds: &DecodeBounds,
    diag: &DecodeDiag,
) -> Option<IncompleteLift> {
    let recorded = diag.incomplete.clone();
    if !bounds.limited {
        return recorded.or_else(|| bounds.cut.clone());
    }
    let limit = || {
        bounds
            .cut
            .clone()
            .unwrap_or_else(|| IncompleteLift::window_limit(bounds.max_bytes))
    };
    let start = crate::rust_sleigh::bounds::execution_extent_start(binary, entry_address);
    let end = start.saturating_add(bounds.max_bytes as u64);
    match recorded {
        // A decode error at an instruction the window cut in two is the
        // window's doing.
        Some(record)
            if record.cause == IncompleteLiftCause::DecodeError
                && record.address.is_some_and(|address| {
                    window_cuts_instruction(binary, entry_address, address, end)
                }) =>
        {
            Some(limit())
        }
        Some(record) => Some(record),
        None => bounds
            .cut
            .clone()
            .or_else(|| diag.runs_past_window.then(limit)),
    }
}

/// How many bytes and instructions to decode for the function at
/// `entry_address`, and what a byte limit leaves out of it.
fn decode_bounds(
    binary: &LoadedBinary,
    entry_address: u64,
    function_size: usize,
    config: &RustSleighDecompileConfig,
    max_function_size: Option<u32>,
    max_instructions: Option<u32>,
) -> DecodeBounds {
    // Absent a caller-supplied limit the limit is the *cap*, not the default
    // size. `default_decode_bytes` answers "how much to read when the
    // function's size is unknown" (that is `fallback_default_bytes`, below);
    // using it here answered "how much to read at most", which is a different
    // question with a 4x smaller answer. Every function over 16 KB was
    // silently cut to 16 KB -- `openssh` `process_config_line_depth` is
    // 19,586 bytes, and its jump table's first target lands at 0x1dae6, past
    // a window that ended at 0x1cf1d, so the table was read, believed, and
    // then rejected entry by entry.
    let max_bytes_limit = max_function_size
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(config.decode_max_bytes_cap)
        .max(1)
        .min(config.decode_max_bytes_cap.max(1));
    let fallback_default_bytes = config.default_decode_bytes.max(1).min(max_bytes_limit);

    let (window, limited) = if function_size > 0 {
        let effective = if config.continue_past_indirect_branch
            && config.use_next_function_distance_if_unknown
        {
            // Loader function extents stop at `ret`/`jmp reg` when junk bytes
            // separate an obfuscated `push target; ret` or constant `jmp reg`
            // from its target block in the gap before the next function.
            next_function_distance(binary, entry_address)
                .filter(|&dist| dist > function_size)
                .unwrap_or(function_size)
        } else {
            function_size
        };
        (
            effective.min(max_bytes_limit),
            function_size > max_bytes_limit,
        )
    } else {
        let next = config
            .use_next_function_distance_if_unknown
            .then(|| next_function_distance(binary, entry_address))
            .flatten();
        match next {
            Some(dist) => (dist.min(max_bytes_limit), dist > max_bytes_limit),
            None => (fallback_default_bytes, true),
        }
    };
    let window = window.max(1);
    let max_bytes = clamp_to_available_execution(binary, entry_address, window);
    // Where the image ends, no limit does.
    let limited = limited && max_bytes == window;
    let cut = (function_size > max_bytes_limit)
        .then(|| IncompleteLift::byte_limit(function_size, max_bytes_limit));

    let default_instruction_limit = if config.continue_past_indirect_branch {
        config
            .instruction_budget_default
            .max(max_bytes.min(config.instruction_budget_cap.max(1)))
    } else {
        config.instruction_budget_default
    };
    let instruction_limit = max_instructions
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(default_instruction_limit)
        .max(1)
        .min(config.instruction_budget_cap.max(1));

    DecodeBounds {
        max_bytes,
        instruction_limit,
        cut,
        limited,
    }
}

/// A function as the decompiler lifts it, before any normalization.
#[derive(Debug, Clone)]
pub struct LiftedFunction {
    pub entry_address: u64,
    pub pcode: crate::PcodeFunction,
    /// Decoder context at the entry; `None` is the language's default.
    pub context_override: Option<fission_sleigh::runtime::PackedContextOverride>,
    /// What `pcode` leaves out of the function.
    pub incomplete: Option<IncompleteLift>,
}

/// Lift the function containing `address` exactly as a default decompile would,
/// and stop there. For read-only views that must agree with the decompiler
/// about which instructions the function has.
pub fn lift_function_pcode(binary: &LoadedBinary, address: u64) -> Result<LiftedFunction, String> {
    let config = RustSleighDecompileConfig::cli_defaults();
    let function = binary.function_at(address);
    let entry_address = function.map(|f| f.address).unwrap_or(address);
    let function_size = binary
        .function_at(entry_address)
        .map(|f| usize::try_from(f.size).unwrap_or(0))
        .unwrap_or(0);
    let bounds = decode_bounds(binary, entry_address, function_size, &config, None, None);
    let DecodeBounds {
        max_bytes,
        instruction_limit,
        ..
    } = bounds;
    let (pcode, diag) = decode_rust_sleigh_pcode_without_userops(
        binary,
        "lifted_function",
        entry_address,
        max_bytes,
        instruction_limit,
        config.continue_past_indirect_branch,
        config.retry_on_decode_error,
        None,
    )
    .map_err(|failure| failure.message)?;
    let incomplete = window_record(binary, entry_address, &bounds, &diag);
    Ok(LiftedFunction {
        entry_address,
        pcode,
        context_override: crate::rust_sleigh::decode::entry_context_override(binary, entry_address),
        incomplete,
    })
}

pub fn decompile_with_rust_sleigh(
    binary: &LoadedBinary,
    address: u64,
    name: &str,
    config: &RustSleighDecompileConfig,
    max_function_size: Option<u32>,
    max_instructions: Option<u32>,
) -> Result<RustSleighDecompileResult, String> {
    let facts = FactStore::from_binary_without_signature_matches(binary);
    decompile_with_rust_sleigh_with_facts(
        binary,
        &facts,
        address,
        name,
        config,
        max_function_size,
        max_instructions,
    )
}

pub fn decompile_with_rust_sleigh_with_facts(
    binary: &LoadedBinary,
    facts: &FactStore,
    address: u64,
    name: &str,
    config: &RustSleighDecompileConfig,
    max_function_size: Option<u32>,
    max_instructions: Option<u32>,
) -> Result<RustSleighDecompileResult, String> {
    let start = Instant::now();
    let stage_timeout = config.nir_timeout_ms.filter(|&ms| ms > 0);
    let timeout_duration = stage_timeout.map(Duration::from_millis);
    let request_token = match current_cancellation_token() {
        Some(parent) => parent.child(timeout_duration),
        None => CancellationToken::with_deadline(timeout_duration.map(|d| start + d)),
    };
    let _cancel_guard = enter_cancellation_scope(request_token);
    // Stage work budgets: a caller that wants to read the outcome binds its
    // own meter; otherwise this call gets one with the configured limits.
    let _work_guard = fission_core::work_budget::current_work_meter()
        .is_none()
        .then(|| {
            fission_core::work_budget::enter_work_scope(fission_core::work_budget::WorkMeter::new(
                config.resource_limits.stage_limits(),
            ))
        });
    check_pipeline_cancellation("before_setup", stage_timeout)?;
    if let Some(refusal) = crate::rust_sleigh::language_support::refusal_for(binary) {
        return Err(refusal);
    }

    let entry_address = binary
        .function_at(address)
        .map(|f| f.address)
        .unwrap_or(address);
    let function_size = binary
        .function_at(entry_address)
        .map(|f| usize::try_from(f.size).unwrap_or(0))
        .unwrap_or(0);

    let bounds = decode_bounds(
        binary,
        entry_address,
        function_size,
        config,
        max_function_size,
        max_instructions,
    );
    let DecodeBounds {
        max_bytes,
        instruction_limit,
        ..
    } = bounds;

    let mut evidence = RustSleighPipelineEvidence::new(entry_address, max_bytes, instruction_limit);
    evidence.wrapper_probe_attempted = config.enable_wrapper_contraction_probe;

    check_pipeline_cancellation("before_wrapper_probe", stage_timeout)?;
    if let Some(mut summary_result) =
        probe_wrapper_contraction(binary, entry_address, name, function_size, config, start)?
    {
        check_pipeline_cancellation("after_wrapper_probe", stage_timeout)?;
        evidence.wrapper_probe_matched = true;
        evidence
            .pipeline_stage_status
            .insert("wrapper_probe".into(), "matched_contracted_summary".into());
        summary_result.evidence = evidence;
        return Ok(summary_result);
    }

    // Only offered when our own contract kind will match
    // (`continue_past_indirect_branch` => `DecodeContract::decomp_function`,
    // same as the fact store's own decodes use) -- see `FactStore::get_cached_decoded_
    // function`'s doc comment for why a `strict_function` request must not
    // reuse this cache.
    check_pipeline_cancellation("before_decode", stage_timeout)?;
    let cached_decoded = config
        .continue_past_indirect_branch
        .then(|| facts.get_cached_decoded_function(entry_address))
        .flatten();
    let (pcode, diag, userops) = match decode_rust_sleigh_pcode(
        binary,
        name,
        entry_address,
        max_bytes,
        instruction_limit,
        config.continue_past_indirect_branch,
        config.retry_on_decode_error,
        cached_decoded,
    ) {
        Ok(ok) => ok,
        Err(fail) => {
            evidence.decode_attempt_count = fail.diag.attempts;
            evidence.decode_stop_reason = fail.diag.stop_reason.clone();
            evidence
                .pipeline_stage_status
                .insert("decode".into(), "failed".into());
            return Err(fail.message);
        }
    };
    check_pipeline_cancellation("after_decode", stage_timeout)?;

    evidence.decode_attempt_count = diag.attempts;
    evidence.decode_stop_reason = diag.stop_reason.clone();
    evidence.template_source_counts = diag.template_source_counts.clone();
    evidence.raw_pcode_op_count = Some(pcode_op_count(&pcode));
    evidence.observe_pcode(&pcode);
    evidence
        .pipeline_stage_status
        .insert("decode".into(), "ok".into());

    let incomplete = window_record(binary, entry_address, &bounds, &diag);

    match finish_rust_sleigh_render(
        binary,
        facts,
        entry_address,
        name,
        config,
        &pcode,
        userops.clone(),
        &mut evidence,
    ) {
        Ok(mut result) => {
            check_pipeline_cancellation("after_nir_render", stage_timeout)?;
            check_work_budget()?;
            if let Some(incomplete) = incomplete {
                mark_incomplete(&mut result, incomplete, config);
            }
            Ok(result)
        }
        Err(err)
            if config.continue_past_indirect_branch
                && !is_current_cancelled()
                && !fission_core::work_budget::is_exhausted()
                && !err.contains("nir_timeout")
                && !err.contains("nir_cancelled")
                && should_retry_with_strict_indirect_stop(&err) =>
        {
            check_pipeline_cancellation("before_strict_retry", stage_timeout)?;
            evidence.strict_indirect_retry_attempted = true;
            evidence
                .pipeline_stage_status
                .insert("nir_render".into(), "retry_strict_decode".into());

            let (strict_pcode, diag2, strict_userops) = match decode_rust_sleigh_pcode(
                binary,
                name,
                entry_address,
                max_bytes,
                config
                    .instruction_budget_default
                    .max(1)
                    .min(config.instruction_budget_cap.max(1)),
                false,
                config.retry_on_decode_error,
                None,
            ) {
                Ok(ok) => ok,
                Err(fail) => {
                    evidence.decode_attempt_count =
                        diag.attempts.saturating_add(fail.diag.attempts);
                    evidence.decode_stop_reason = fail.diag.stop_reason.clone();
                    evidence
                        .pipeline_stage_status
                        .insert("decode_strict_retry".into(), "failed".into());
                    return Err(fail.message);
                }
            };

            evidence.decode_attempt_count = diag.attempts.saturating_add(diag2.attempts);
            evidence.decode_stop_reason = diag2.stop_reason.clone();
            evidence.template_source_counts = diag2.template_source_counts.clone();
            evidence.raw_pcode_op_count = Some(pcode_op_count(&strict_pcode));
            evidence.observe_pcode(&strict_pcode);
            evidence
                .pipeline_stage_status
                .insert("decode_strict_retry".into(), "ok".into());

            let incomplete = window_record(binary, entry_address, &bounds, &diag2)
                .or(incomplete)
                .or_else(|| {
                    drops_instructions(&pcode, &strict_pcode)
                        .then(IncompleteLift::indirect_branches_not_followed)
                });
            let mut retried = finish_rust_sleigh_render(
                binary,
                facts,
                entry_address,
                name,
                config,
                &strict_pcode,
                strict_userops,
                &mut evidence,
            );
            check_work_budget()?;
            if let (Ok(result), Some(incomplete)) = (retried.as_mut(), incomplete) {
                mark_incomplete(result, incomplete, config);
            }
            retried
        }
        Err(err) => {
            check_work_budget()?;
            Err(err)
        }
    }
}
