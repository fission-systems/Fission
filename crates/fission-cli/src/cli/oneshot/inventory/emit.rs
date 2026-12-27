use super::provenance::{
    InventoryCandidateEntry, detect_pdb_source_present, to_inventory_row, update_inventory_summary,
};
use super::schema::{
    FunctionFactsInventoryRow, FunctionFactsInventorySummary, write_inventory_summary,
};
use crate::cli::args::{OneShotArgs, parse_hex_address};
use crate::cli::oneshot::function_select::{
    BatchFunctionSelection, select_batch_functions, select_explicit_functions,
    select_function_by_address, select_functions_from_addresses_file,
};
use fission_decompiler::{NirEngineMode, NirSurfaceKind, auto_nir_eligible};
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_static::analysis::decode_context_for_address;
use fission_static::analysis::decomp::FactStore;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use crate::cli::oneshot::assessment::canonical_indirect_classification;

use fission_decompiler::rust_sleigh::bounds::{
    clamp_to_available_execution, next_function_distance,
};
use fission_decompiler::{
    IndirectControlClassification, NirBuildStats, NirHintStats, PcodeFunction,
};
use fission_decompiler::{RustSleighDecompileConfig, select_nir_output_from_prebuilt_pcode};
use fission_sleigh::runtime::{
    DecodeContract, DecodeMemoryContext, DecodeStopReason, DecodedPcodeFunction,
    RuntimeSleighFrontend,
};

fn select_inventory_functions<'a>(
    cli: &OneShotArgs,
    binary: &'a LoadedBinary,
) -> io::Result<BatchFunctionSelection> {
    if let Some(address_file) = &cli.addresses_file {
        let functions = select_functions_from_addresses_file(binary, address_file)?;
        return Ok(select_explicit_functions(
            functions,
            cli.include_nonuser_functions,
        ));
    }

    if let Some(address) = cli.address {
        let functions = select_function_by_address(binary, address)
            .into_iter()
            .cloned()
            .collect();
        return Ok(select_explicit_functions(
            functions,
            cli.include_nonuser_functions,
        ));
    }

    Ok(select_batch_functions(
        binary,
        cli.include_nonuser_functions,
        cli.functions_limit,
    ))
}

fn fact_density(
    has_dwarf_function: bool,
    dwarf_param_count: usize,
    dwarf_local_count: usize,
    has_dwarf_return_type: bool,
    loader_type_count: usize,
) -> i32 {
    let mut score = 0;
    if has_dwarf_function {
        score += 3;
    }
    score += dwarf_param_count as i32;
    score += dwarf_local_count as i32;
    if has_dwarf_return_type {
        score += 2;
    }
    if loader_type_count > 0 {
        score += 1;
    }
    score
}

fn preview_goto_count(code: &str) -> usize {
    code.matches("goto ").count()
}

fn explicit_hint_surface_count(stats: Option<&NirHintStats>) -> usize {
    stats.map_or(0, |stats| {
        stats.explicit_param_name_hits
            + stats.explicit_local_name_hits
            + stats.explicit_param_type_hits
            + stats.explicit_local_type_hits
            + stats.explicit_return_type_hit
    })
}

fn preview_surface_kind_str(kind: Option<NirSurfaceKind>) -> Option<String> {
    match kind {
        Some(NirSurfaceKind::Structured) => Some("structured".to_string()),
        Some(NirSurfaceKind::Unstructured) => Some("unstructured".to_string()),
        None => None,
    }
}

fn classify_nir_output_class(
    direct_success: bool,
    surface_kind: Option<NirSurfaceKind>,
    goto_count: Option<usize>,
    build_stats: Option<&NirBuildStats>,
) -> Option<String> {
    if !direct_success {
        return None;
    }
    let goto_count = goto_count.unwrap_or(0);
    let build_stats = build_stats.cloned().unwrap_or_default();
    if build_stats.forced_linear_structuring_count > 0 {
        return Some("linear_fallback".to_string());
    }
    if surface_kind == Some(NirSurfaceKind::Structured) && goto_count == 0 {
        return Some("structured".to_string());
    }
    Some("partially_structured".to_string())
}

fn build_quality_tags_and_score(
    dwarf_param_count: usize,
    dwarf_local_count: usize,
    has_dwarf_return_type: bool,
    loader_type_count: usize,
    preview_direct_success: bool,
    preview_surface_kind: Option<NirSurfaceKind>,
    pcode_block_count: usize,
    pcode_op_count: usize,
    indirect_classification: &IndirectControlClassification,
    preview_code: Option<&str>,
    preview_hint_stats: Option<NirHintStats>,
) -> (i32, Vec<String>) {
    let mut score = 0;
    let mut tags = Vec::new();

    if dwarf_param_count > 0 {
        score += 2;
        tags.push("dwarf_params".to_string());
    }
    if dwarf_local_count > 0 {
        score += 2;
        tags.push("dwarf_locals".to_string());
    }
    if has_dwarf_return_type {
        score += 1;
        tags.push("return_type".to_string());
    }
    if loader_type_count > 0 {
        score += 1;
        tags.push("loader_types".to_string());
    }
    if preview_direct_success {
        score += 2;
        tags.push("preview_direct_success".to_string());
    }
    if !indirect_classification.has_indirect_control
        && pcode_block_count <= 12
        && pcode_op_count <= 600
    {
        tags.push("low_cfg_risk".to_string());
    }
    let _ = preview_code;
    if preview_surface_kind == Some(NirSurfaceKind::Unstructured) {
        score -= 1;
        tags.push("unstructured_heavy".to_string());
    }
    if pcode_op_count > 800 {
        score -= 2;
        tags.push("large_pcode".to_string());
    }
    if let Some(stats) = preview_hint_stats {
        if stats.explicit_param_name_hits > 0 || stats.explicit_local_name_hits > 0 {
            tags.push("explicit_name_hints".to_string());
        }
        if stats.explicit_param_type_hits > 0
            || stats.explicit_local_type_hits > 0
            || stats.explicit_return_type_hit > 0
        {
            tags.push("explicit_type_hints".to_string());
        }
        if stats.pointer_alias_hits > 0 {
            tags.push("pointer_alias".to_string());
        }
        if stats.local_surface_hits > 0 {
            tags.push("local_surface".to_string());
        }
        if stats.derived_origin_type_hits > 0 {
            tags.push("derived_origin_type".to_string());
        }
    }

    tags.sort();
    tags.dedup();
    (score, tags)
}

fn preview_block_signature(
    row_error_kind: Option<&str>,
    row_error_message: Option<&str>,
    indirect_classification: &IndirectControlClassification,
    pcode_block_count: usize,
    pcode_op_count: usize,
) -> Option<String> {
    let kind = row_error_kind?;
    let message = row_error_message.unwrap_or_default().to_ascii_lowercase();
    let signature = match kind {
        "preview_frontend_reject" => {
            if message.contains("failed to load pcode")
                || message.contains("could not find op at target address")
            {
                "frontend_missing_pcode_op"
            } else {
                "frontend_reject"
            }
        }
        "preview_architecture_unsupported" => "unsupported_architecture",
        "preview_format_unsupported" => "unsupported_format",
        "preview_timeout" => "preview_timeout",
        "preview_worker_failure" => "worker_internal_error",
        "preview_structuring_failure" => {
            if message.contains("unsupported_cfg_region_shape")
                || message.contains("unsupported region shape")
            {
                "unsupported_cfg_region_shape"
            } else if message.contains("unsupported_cfg_phi_join")
                || message.contains("unsupported phi join")
            {
                "unsupported_cfg_phi_join"
            } else if message.contains("unsupported_cfg_indirect_call_region")
                || message.contains("unsupported indirect call region")
            {
                "unsupported_cfg_indirect_call_region"
            } else {
                "structuring_failure"
            }
        }
        "preview_parse_or_lowering_failure" => {
            if message.contains("unsupported op") {
                "lowering_unsupported_op"
            } else if message.contains("unsupported address materialization") {
                "lowering_address_materialization"
            } else {
                "lowering_failure"
            }
        }
        "preview_unsupported_cfg" => {
            if message.contains("unsupported branch target") {
                if indirect_classification.has_indirect_control {
                    "unsupported_indirect_branch_target"
                } else {
                    "unsupported_branch_target"
                }
            } else if message.contains("unsupported indirect call region") {
                "unsupported_indirect_call_region"
            } else if message.contains("unsupported phi join") {
                "unsupported_phi_join"
            } else if message.contains("unsupported region shape") {
                "unsupported_region_shape"
            } else if indirect_classification.has_indirect_control {
                "unsupported_indirect_control_flow"
            } else {
                "unsupported_cfg"
            }
        }
        "preview_non_success_unknown" => {
            if pcode_block_count == 0 && pcode_op_count == 0 {
                "preview_no_pcode"
            } else {
                "preview_no_result"
            }
        }
        _ => return Some(kind.to_string()),
    };
    Some(signature.to_string())
}

fn preview_block_detail(
    row_error_message: Option<&str>,
    preview_fallback_reason: Option<&str>,
) -> Option<String> {
    row_error_message
        .or(preview_fallback_reason)
        .map(|detail| detail.trim().to_string())
        .filter(|detail| !detail.is_empty())
}

fn pcode_metrics(pcode: &PcodeFunction) -> (usize, usize) {
    let total_ops = pcode.blocks.iter().map(|block| block.ops.len()).sum();
    (pcode.blocks.len(), total_ops)
}

fn extract_safe_bytes_from_decode_error(err: &str, func_addr: u64) -> Option<usize> {
    let marker = "decode failed at 0x";
    let idx = err.find(marker)?;
    let hex_start = idx + marker.len();
    let hex_end = err[hex_start..]
        .find(|c: char| !c.is_ascii_hexdigit())
        .map(|i| hex_start + i)
        .unwrap_or(err.len());
    let fail_addr = u64::from_str_radix(&err[hex_start..hex_end], 16).ok()?;
    let safe = fail_addr.checked_sub(func_addr)? as usize;
    if safe == 0 { None } else { Some(safe) }
}

fn decode_rust_sleigh_pcode(
    binary: &LoadedBinary,
    name: &str,
    entry_address: u64,
    max_bytes: usize,
    instruction_limit: usize,
    continue_past_indirect_branch: bool,
    retry_on_decode_error: bool,
) -> Result<(PcodeFunction, Option<String>), String> {
    let load_spec = binary.load_spec().ok_or_else(|| {
        format!(
            "rust_sleigh: missing Ghidra load spec for '{}'",
            binary.path
        )
    })?;

    let lifter = RuntimeSleighFrontend::new_for_load_spec(load_spec)
        .map_err(|e| format!("rust_sleigh: {e:#}"))?;
    // Same decode-mode fact every other lift path consults: an even address
    // in a Thumb-only image is still Thumb. `_with_decode_contract` carries
    // no context at all, so this path had no way to say so.
    let address_state = lifter.normalize_low_bit_code_address(entry_address);
    let decode_address = address_state.address;
    let context_override = decode_context_for_address(
        binary,
        &lifter,
        entry_address,
        address_state.context_override,
    );
    let bytes = binary
        .view_bytes(decode_address, max_bytes)
        .ok_or_else(|| {
            format!("rust_sleigh: unable to read bytes at 0x{decode_address:x} for {name}")
        })?;
    let memory_context = DecodeMemoryContext::default();
    let lift_contract = if continue_past_indirect_branch {
        DecodeContract::decomp_function(instruction_limit)
    } else {
        DecodeContract::strict_function(instruction_limit)
    };
    let result = lifter.lift_raw_pcode_function_with_context_and_memory_context(
        &bytes,
        decode_address,
        lift_contract,
        &memory_context,
        context_override,
    );
    // What the returned p-code leaves out of the function, in words.
    let limit_reached = |lifted: &DecodedPcodeFunction| {
        (lifted.stop_reason == DecodeStopReason::InstructionLimit)
            .then(|| format!("the decode stopped at the {instruction_limit}-instruction limit"))
    };
    match result {
        Ok(lifted) => {
            let missing = limit_reached(&lifted);
            Ok((lifted.function, missing))
        }
        Err(first_err) => {
            if retry_on_decode_error {
                let err_str = format!("{first_err:#}");
                if let Some(safe) = extract_safe_bytes_from_decode_error(&err_str, decode_address) {
                    if safe > 0 && safe < bytes.len() {
                        if let Ok(retry) = lifter
                            .lift_raw_pcode_function_with_context_and_memory_context(
                                &bytes[..safe],
                                decode_address,
                                lift_contract,
                                &memory_context,
                                context_override,
                            )
                        {
                            let missing = format!(
                                "only the code below 0x{:x} is lifted: {err_str}",
                                decode_address + safe as u64
                            );
                            return Ok((retry.function, Some(missing)));
                        }
                    }
                }
            }
            Err(format!(
                "rust_sleigh: function lift failed for {name} at 0x{entry_address:x}: {first_err:#}"
            ))
        }
    }
}

fn decode_inventory_pcode(
    binary: &LoadedBinary,
    func: &FunctionInfo,
    config: &RustSleighDecompileConfig,
) -> Result<(PcodeFunction, Option<String>), String> {
    let entry_address = func.address;
    let function_size = usize::try_from(func.size).unwrap_or(0);
    let max_bytes_limit = config
        .default_decode_bytes
        .max(1)
        .min(config.decode_max_bytes_cap.max(1));
    let fallback_default_bytes = config.default_decode_bytes.max(1).min(max_bytes_limit);
    let max_bytes = if function_size > 0 {
        function_size.min(max_bytes_limit)
    } else if config.use_next_function_distance_if_unknown {
        next_function_distance(binary, entry_address)
            .map(|dist| dist.min(max_bytes_limit))
            .unwrap_or(fallback_default_bytes)
    } else {
        fallback_default_bytes
    }
    .max(1);
    let max_bytes = clamp_to_available_execution(binary, entry_address, max_bytes);
    let default_instruction_limit = if config.continue_past_indirect_branch {
        config
            .instruction_budget_default
            .max(max_bytes.min(config.instruction_budget_cap.max(1)))
    } else {
        config.instruction_budget_default
    };
    let instruction_limit = default_instruction_limit
        .max(1)
        .min(config.instruction_budget_cap.max(1));

    let (pcode, missing) = decode_rust_sleigh_pcode(
        binary,
        &func.name,
        entry_address,
        max_bytes,
        instruction_limit,
        config.continue_past_indirect_branch,
        config.retry_on_decode_error,
    )?;
    let missing = missing.or_else(|| {
        (function_size > max_bytes_limit).then(|| {
            format!(
                "the function is {function_size} bytes and the decode limit is {max_bytes_limit}"
            )
        })
    });
    Ok((pcode, missing))
}

fn classify_decode_error(err: &str) -> (&'static str, &'static str) {
    let lower = err.to_ascii_lowercase();
    if lower.contains("unsupported arch_spec") || lower.contains("missing ghidra load spec") {
        return ("preview_unsupported", "preview_architecture_unsupported");
    }
    if lower.contains("unsupported format") {
        return ("preview_unsupported", "preview_format_unsupported");
    }
    ("preview_unsupported", "preview_frontend_reject")
}

fn build_inventory_fallback_entry(
    fact_store: &FactStore,
    binary_name: &str,
    func: &FunctionInfo,
    row_status: &str,
    row_error_kind: &str,
    reason: String,
) -> InventoryCandidateEntry {
    let dwarf = fact_store.dwarf_function(func.address);
    let has_dwarf_function = dwarf.is_some();
    let dwarf_param_count = dwarf.map(|info| info.params.len()).unwrap_or(0);
    let dwarf_local_count = dwarf.map(|info| info.local_vars.len()).unwrap_or(0);
    let has_dwarf_return_type = dwarf
        .and_then(|info| info.return_type.as_deref())
        .is_some_and(|name| !name.trim().is_empty());
    let loader_type_count = fact_store.merged_inferred_types(func.address).len();
    let fact_density_score = fact_density(
        has_dwarf_function,
        dwarf_param_count,
        dwarf_local_count,
        has_dwarf_return_type,
        loader_type_count,
    );
    let indirect_classification = canonical_indirect_classification(None);
    let (_, reason_tags) = build_quality_tags_and_score(
        dwarf_param_count,
        dwarf_local_count,
        has_dwarf_return_type,
        loader_type_count,
        false,
        None,
        0,
        0,
        &indirect_classification,
        None,
        None,
    );

    InventoryCandidateEntry {
        binary: binary_name.to_string(),
        address: format!("0x{:x}", func.address),
        name: func.name.clone(),
        row_status: row_status.to_string(),
        row_error_kind: Some(row_error_kind.to_string()),
        row_error_message: Some(reason.clone()),
        has_dwarf_function,
        dwarf_param_count,
        dwarf_local_count,
        has_dwarf_return_type,
        loader_type_count,
        fact_density_score,
        preview_direct_success: false,
        nir_direct_success: false,
        nir_fallback_kind: Some("internal_error".to_string()),
        nir_fallback_kind_refined: Some(row_error_kind.to_string()),
        nir_fallback_reason: Some(reason.clone()),
        nir_block_signature: preview_block_signature(
            Some(row_error_kind),
            Some(reason.as_str()),
            &indirect_classification,
            0,
            0,
        ),
        nir_block_detail: Some(reason.clone()),
        preview_fallback_kind: Some("internal_error".to_string()),
        preview_fallback_kind_refined: Some(row_error_kind.to_string()),
        preview_fallback_reason: Some(reason.clone()),
        preview_block_signature: preview_block_signature(
            Some(row_error_kind),
            Some(reason.as_str()),
            &indirect_classification,
            0,
            0,
        ),
        preview_block_detail: Some(reason),
        recovery_strategy_attempted: None,
        recovery_strategy_applied: None,
        recovery_outcome: None,
        recovery_source_signature: None,
        recovery_structuring_mode: None,
        recovery_goto_count_before: None,
        recovery_goto_count_after: None,
        recovery_hint_surface_before: None,
        recovery_hint_surface_after: None,
        recovery_quality_flags: Vec::new(),
        nir_surface_kind: None,
        preview_surface_kind: None,
        pcode_block_count: 0,
        pcode_op_count: 0,
        has_indirect_control_flow: false,
        has_preserved_indirect_surface: false,
        has_unresolved_unsupported_indirect: false,
        has_dispatcher_recovery: false,
        auto_eligible: false,
        nir_goto_count: None,
        nir_output_class: None,
        nir_build_stats: None,
        reason_tags,
    }
}

fn build_inventory_candidate_entry_rust(
    cli: &OneShotArgs,
    binary: &LoadedBinary,
    fact_store: &FactStore,
    binary_name: &str,
    func: &FunctionInfo,
) -> InventoryCandidateEntry {
    let dwarf = fact_store.dwarf_function(func.address);
    let has_dwarf_function = dwarf.is_some();
    let dwarf_param_count = dwarf.map(|info| info.params.len()).unwrap_or(0);
    let dwarf_local_count = dwarf.map(|info| info.local_vars.len()).unwrap_or(0);
    let has_dwarf_return_type = dwarf
        .and_then(|info| info.return_type.as_deref())
        .is_some_and(|name| !name.trim().is_empty());
    let loader_type_count = fact_store.merged_inferred_types(func.address).len();
    let fact_density_score = fact_density(
        has_dwarf_function,
        dwarf_param_count,
        dwarf_local_count,
        has_dwarf_return_type,
        loader_type_count,
    );

    let config = RustSleighDecompileConfig {
        nir_timeout_ms: cli.timeout_ms,
        ..RustSleighDecompileConfig::cli_defaults()
    };

    let mut pcode_block_count = 0usize;
    let mut pcode_op_count = 0usize;
    let mut auto_eligible = false;
    let mut preview_direct_success = false;
    let mut preview_fallback_kind = None;
    let mut preview_fallback_kind_refined = None;
    let mut preview_fallback_reason = None;
    let mut preview_surface_kind = None;
    let mut preview_hint_stats = None;
    let mut nir_build_stats = None;
    let mut preview_code = None;
    let mut recovery_strategy_attempted = None;
    let mut recovery_strategy_applied = None;
    let mut recovery_outcome = None;
    let mut recovery_source_signature = None;
    let mut recovery_structuring_mode = Some("normal".to_string());
    let mut recovery_goto_count_before = None;
    let mut recovery_goto_count_after = None;
    let mut recovery_hint_surface_before = None;
    let mut recovery_hint_surface_after = None;

    let mut incomplete_lift = None;

    match decode_inventory_pcode(binary, func, &config) {
        Ok((pcode, missing)) => {
            incomplete_lift = missing;
            let metrics = pcode_metrics(&pcode);
            pcode_block_count = metrics.0;
            pcode_op_count = metrics.1;
            auto_eligible = auto_nir_eligible(binary, &pcode);

            let mut options = fission_decompiler::seed_nir_render_options(binary);
            options.pe_x64_only = config.pe_x64_only;
            options.conservative_irreducible_fallback = config.conservative_irreducible_fallback;

            match select_nir_output_from_prebuilt_pcode(
                &pcode,
                binary,
                func.address,
                &func.name,
                NirEngineMode::Nir,
                cli.timeout_ms,
                options,
            ) {
                Ok(selection) => {
                    preview_direct_success = selection.nir_code.is_some()
                        && !selection.fell_back
                        && selection.engine_used == NirEngineMode::Nir;
                    preview_fallback_kind = selection.fallback_kind.map(str::to_string);
                    preview_fallback_kind_refined =
                        selection.fallback_kind_refined.map(str::to_string);
                    preview_fallback_reason = selection.fallback_reason.clone();
                    preview_surface_kind = selection.nir_surface;
                    preview_hint_stats = selection.hint_stats;
                    nir_build_stats = selection.build_stats;
                    preview_code = selection.nir_code;
                    recovery_strategy_attempted =
                        selection.recovery_strategy_attempted.map(str::to_string);
                    recovery_strategy_applied =
                        selection.recovery_strategy_applied.map(str::to_string);
                    recovery_outcome = selection.recovery_outcome.map(str::to_string);
                    recovery_source_signature = selection.recovery_source_signature;
                    recovery_structuring_mode = selection
                        .recovery_structuring_mode
                        .map(str::to_string)
                        .or(recovery_structuring_mode);
                    if recovery_strategy_attempted.is_some() {
                        recovery_goto_count_before =
                            nir_build_stats.as_ref().map(|s| s.fas_virtual_goto_count);
                        recovery_goto_count_after = preview_code.as_deref().map(preview_goto_count);
                        let baseline_hints = fact_store
                            .function_facts_snapshot(func.address)
                            .structuring_hints
                            .map(|h| {
                                h.param_names.len()
                                    + h.param_type_names.len()
                                    + h.stack_local_names.len()
                                    + h.stack_local_type_names.len()
                                    + if h.return_type_name.is_some() { 1 } else { 0 }
                            })
                            .unwrap_or(0);
                        recovery_hint_surface_before = Some(baseline_hints);
                        recovery_hint_surface_after =
                            Some(explicit_hint_surface_count(preview_hint_stats.as_ref()));
                    }
                }
                Err(err) => {
                    preview_fallback_kind = Some("preview_unsupported".to_string());
                    preview_fallback_kind_refined = Some("preview_frontend_reject".to_string());
                    preview_fallback_reason = Some(err);
                }
            }
        }
        Err(err) => {
            let (kind, refined) = classify_decode_error(&err);
            preview_fallback_kind = Some(kind.to_string());
            preview_fallback_kind_refined = Some(refined.to_string());
            preview_fallback_reason = Some(err);
        }
    }

    // A preview of part of a function is not a direct preview of it, however
    // well the part rendered.
    if let Some(missing) = incomplete_lift {
        preview_direct_success = false;
        preview_fallback_kind = Some("lift_incomplete".to_string());
        preview_fallback_kind_refined = Some("lift_incomplete".to_string());
        preview_fallback_reason = Some(format!("incomplete function: {missing}"));
    }

    let indirect_classification = canonical_indirect_classification(nir_build_stats.as_ref());

    let (_, reason_tags) = build_quality_tags_and_score(
        dwarf_param_count,
        dwarf_local_count,
        has_dwarf_return_type,
        loader_type_count,
        preview_direct_success,
        preview_surface_kind,
        pcode_block_count,
        pcode_op_count,
        &indirect_classification,
        preview_code.as_deref(),
        preview_hint_stats,
    );

    let (row_status, row_error_kind, row_error_message) = if preview_direct_success {
        ("ok".to_string(), None, None)
    } else {
        let error_kind = preview_fallback_kind_refined
            .clone()
            .or(preview_fallback_kind.clone())
            .or_else(|| Some("preview_non_success_unknown".to_string()));
        let error_message = preview_fallback_reason
            .clone()
            .or_else(|| Some("preview candidate did not produce direct preview".to_string()));
        ("preview_failure".to_string(), error_kind, error_message)
    };

    let nir_block_signature = preview_block_signature(
        row_error_kind.as_deref(),
        row_error_message.as_deref(),
        &indirect_classification,
        pcode_block_count,
        pcode_op_count,
    );
    let nir_block_detail = preview_block_detail(
        row_error_message.as_deref(),
        preview_fallback_reason.as_deref(),
    );
    let nir_goto_count = preview_code.as_deref().map(preview_goto_count);
    let nir_output_class = classify_nir_output_class(
        preview_direct_success,
        preview_surface_kind,
        nir_goto_count,
        nir_build_stats.as_ref(),
    );
    let mut recovery_quality_flags = Vec::new();
    if recovery_strategy_attempted.is_some() {
        if let Some(after) = recovery_goto_count_after {
            if recovery_goto_count_before.is_some_and(|before| after > before) {
                recovery_quality_flags.push("goto_increased".to_string());
            }
            if after > 0 && after.saturating_mul(2) >= pcode_block_count.max(1) {
                recovery_quality_flags.push("high_goto_density".to_string());
            }
        }
        if recovery_structuring_mode.as_deref() == Some("forced_linear")
            && preview_surface_kind == Some(NirSurfaceKind::Unstructured)
        {
            recovery_quality_flags.push("shape_linearized".to_string());
        }
        if recovery_structuring_mode.as_deref() == Some("region_linearized") {
            recovery_quality_flags.push("localized_linearization".to_string());
            if preview_surface_kind == Some(NirSurfaceKind::Unstructured) {
                recovery_quality_flags.push("shape_partially_linearized".to_string());
            }
        }
        if recovery_hint_surface_before
            .zip(recovery_hint_surface_after)
            .is_some_and(|(before, after)| after < before)
        {
            recovery_quality_flags.push("surface_regressed".to_string());
        }
        if recovery_hint_surface_after.unwrap_or(0) > 0 {
            recovery_quality_flags.push("explicit_hints_preserved".to_string());
        }
    }

    InventoryCandidateEntry {
        binary: binary_name.to_string(),
        address: format!("0x{:x}", func.address),
        name: func.name.clone(),
        row_status,
        row_error_kind,
        row_error_message,
        has_dwarf_function,
        dwarf_param_count,
        dwarf_local_count,
        has_dwarf_return_type,
        loader_type_count,
        fact_density_score,
        preview_direct_success,
        nir_direct_success: preview_direct_success,
        nir_fallback_kind: preview_fallback_kind.clone(),
        nir_fallback_kind_refined: preview_fallback_kind_refined.clone(),
        nir_fallback_reason: preview_fallback_reason.clone(),
        nir_block_signature: nir_block_signature.clone(),
        nir_block_detail: nir_block_detail.clone(),
        preview_fallback_kind,
        preview_fallback_kind_refined,
        preview_fallback_reason,
        preview_block_signature: nir_block_signature,
        preview_block_detail: nir_block_detail,
        recovery_strategy_attempted,
        recovery_strategy_applied,
        recovery_outcome,
        recovery_source_signature,
        recovery_structuring_mode,
        recovery_goto_count_before,
        recovery_goto_count_after,
        recovery_hint_surface_before,
        recovery_hint_surface_after,
        recovery_quality_flags,
        nir_surface_kind: preview_surface_kind_str(preview_surface_kind),
        preview_surface_kind: preview_surface_kind_str(preview_surface_kind),
        pcode_block_count,
        pcode_op_count,
        has_indirect_control_flow: indirect_classification.has_indirect_control,
        has_preserved_indirect_surface: indirect_classification.has_preserved_indirect_surface,
        has_unresolved_unsupported_indirect: indirect_classification
            .has_unresolved_unsupported_indirect,
        has_dispatcher_recovery: indirect_classification.has_dispatcher_recovery,
        auto_eligible,
        nir_goto_count,
        nir_output_class,
        nir_build_stats,
        reason_tags,
    }
}

fn rust_candidate_entry_with_recovery(
    cli: &OneShotArgs,
    binary: &LoadedBinary,
    fact_store: &FactStore,
    binary_name: &str,
    func: &FunctionInfo,
) -> InventoryCandidateEntry {
    match catch_unwind(AssertUnwindSafe(|| {
        build_inventory_candidate_entry_rust(cli, binary, fact_store, binary_name, func)
    })) {
        Ok(entry) => entry,
        Err(_) => build_inventory_fallback_entry(
            fact_store,
            binary_name,
            func,
            "panic_recovered",
            "panic",
            "rust-only inventory scan panicked".to_string(),
        ),
    }
}

fn ensure_parent_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    fs::canonicalize(a)
        .ok()
        .zip(fs::canonicalize(b).ok())
        .is_some_and(|(ca, cb)| ca == cb)
}

fn file_needs_trailing_newline(path: &Path) -> io::Result<bool> {
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(false);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut byte = [0u8; 1];
    file.read_exact(&mut byte)?;
    Ok(byte[0] != b'\n')
}

fn load_resumed_inventory(
    path: &Path,
    summary: &mut FunctionFactsInventorySummary,
) -> io::Result<(Vec<String>, HashSet<u64>)> {
    let file = fs::File::open(path)?;
    let reader = io::BufReader::new(file);
    let mut lines = Vec::new();
    let mut seen_addresses = HashSet::new();

    for (line_idx, line) in reader.lines().enumerate() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let row: FunctionFactsInventoryRow = serde_json::from_str(trimmed).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid resume JSONL row at {}:{}: {e}",
                    path.display(),
                    line_idx + 1
                ),
            )
        })?;
        let address = parse_hex_address(&row.address).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid row address `{}` at {}:{}: {e}",
                    row.address,
                    path.display(),
                    line_idx + 1
                ),
            )
        })?;
        update_inventory_summary(summary, &row);
        seen_addresses.insert(address);
        lines.push(trimmed.to_string());
    }

    Ok((lines, seen_addresses))
}

pub(crate) fn emit_function_facts_inventory(
    cli: &OneShotArgs,
    binary: &LoadedBinary,
    _binary_data: &[u8],
) -> io::Result<()> {
    let output_jsonl = cli.output_jsonl.as_ref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "--output-jsonl is required for `inventory function-facts`",
        )
    })?;
    let summary_json = cli.summary_json.as_ref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "--summary-json is required for `inventory function-facts`",
        )
    })?;
    let chunk_size = cli.chunk_size.unwrap_or(100).max(1);
    let fact_store = FactStore::from_binary(binary);
    let pdb_source_present = detect_pdb_source_present(binary);
    let binary_name = cli
        .binary
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();
    let functions = select_inventory_functions(cli, binary)?;
    let selection_accounting = functions.accounting;
    let functions = functions.functions;

    ensure_parent_dir(output_jsonl)?;
    ensure_parent_dir(summary_json)?;

    let mut summary = FunctionFactsInventorySummary {
        binary: binary_name.clone(),
        binary_path: cli.binary.display().to_string(),
        format: binary.format.clone(),
        arch_spec: binary.arch_spec.clone(),
        functions_total: functions.len(),
        functions_discovered_total: selection_accounting.functions_discovered_total,
        functions_selected_total: selection_accounting.functions_selected_total,
        functions_excluded_import_count: selection_accounting.functions_excluded_import_count,
        functions_excluded_runtime_wrapper_count: selection_accounting
            .functions_excluded_runtime_wrapper_count,
        functions_excluded_provenance_count: selection_accounting
            .functions_excluded_provenance_count,
        include_nonuser_functions: selection_accounting.include_nonuser_functions,
        chunk_size,
        ..Default::default()
    };

    let (mut writer, remaining_functions) = if let Some(resume_path) = &cli.resume_from {
        let (resumed_lines, seen_addresses) = load_resumed_inventory(resume_path, &mut summary)?;
        let same_output = paths_refer_to_same_file(resume_path, output_jsonl);
        let mut writer = if same_output {
            let needs_newline = file_needs_trailing_newline(output_jsonl)?;
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(output_jsonl)?;
            if needs_newline {
                file.write_all(b"\n")?;
            }
            io::BufWriter::new(file)
        } else {
            let mut bw = io::BufWriter::new(fs::File::create(output_jsonl)?);
            for line in &resumed_lines {
                bw.write_all(line.as_bytes())?;
                bw.write_all(b"\n")?;
            }
            bw
        };
        writer.flush()?;
        let remaining: Vec<FunctionInfo> = functions
            .into_iter()
            .filter(|func| !seen_addresses.contains(&func.address))
            .collect();
        (writer, remaining)
    } else {
        (
            io::BufWriter::new(fs::File::create(output_jsonl)?),
            functions,
        )
    };

    for chunk in remaining_functions.chunks(chunk_size) {
        for func in chunk {
            let candidate =
                rust_candidate_entry_with_recovery(cli, binary, &fact_store, &binary_name, func);
            let row = to_inventory_row(&cli.binary, pdb_source_present, &fact_store, candidate);
            serde_json::to_writer(&mut writer, &row)
                .map_err(|e| io::Error::other(format!("JSON serialization failed: {e}")))?;
            writer.write_all(b"\n")?;
            update_inventory_summary(&mut summary, &row);
            if summary.rows_emitted % 10 == 0 {
                writer.flush()?;
                write_inventory_summary(summary_json, &summary)?;
            }
        }
        writer.flush()?;
        summary.chunks_completed += 1;
        write_inventory_summary(summary_json, &summary)?;
    }

    writer.flush()?;
    write_inventory_summary(summary_json, &summary)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::{BinaryLoadSpec, DataBuffer, LoadedBinaryBuilder, SectionInfo};
    use std::path::PathBuf;

    fn two_function_binary() -> LoadedBinary {
        // func_a at 0x1000: mov eax, 1; ret
        two_function_binary_with(&[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3])
    }

    fn two_function_binary_with(func_a: &[u8]) -> LoadedBinary {
        let mut code = vec![0x90; 0x30];
        code[..func_a.len()].copy_from_slice(func_a);
        // func_b at 0x1020: mov eax, 2; ret
        code[0x20..0x26].copy_from_slice(&[0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3]);

        LoadedBinaryBuilder::new("sample.elf".into(), DataBuffer::Heap(code))
            .format("ELF")
            .image_base(0x1000)
            .entry_point(0x1000)
            .is_64bit(true)
            .load_spec(BinaryLoadSpec::new(
                "ELF",
                0x1000,
                "x86:LE:64:default",
                "gcc",
                "synthetic-test",
            ))
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: 0x30,
                file_offset: 0,
                file_size: 0x30,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_functions([
                FunctionInfo {
                    name: "func_a".into(),
                    address: 0x1000,
                    size: func_a.len() as u64,
                    ..Default::default()
                },
                FunctionInfo {
                    name: "func_b".into(),
                    address: 0x1020,
                    size: 6,
                    ..Default::default()
                },
            ])
            .build()
            .expect("build synthetic binary")
    }

    #[test]
    fn resume_from_same_file_preserves_existing_rows_and_appends_remaining() {
        let binary = two_function_binary();
        let dir = fission_util::tempdir::tempdir().expect("tempdir");
        let rows_path = dir.path().join("rows.jsonl");
        let summary_path = dir.path().join("summary.json");

        // First run limited to 1 function (`func_a`).
        let first_cli = OneShotArgs {
            binary: PathBuf::from("sample.elf"),
            emit_function_facts_inventory: true,
            functions_limit: Some(1),
            output_jsonl: Some(rows_path.clone()),
            summary_json: Some(summary_path.clone()),
            ..OneShotArgs::default()
        };
        emit_function_facts_inventory(&first_cli, &binary, binary.data.as_slice())
            .expect("first inventory run");
        let first_contents = fs::read_to_string(&rows_path).expect("read initial jsonl");
        let first_lines: Vec<&str> = first_contents.lines().collect();
        assert_eq!(first_lines.len(), 1);
        assert!(first_lines[0].contains("0x1000"));

        // Resume in-place for all functions.
        let resume_cli = OneShotArgs {
            binary: PathBuf::from("sample.elf"),
            emit_function_facts_inventory: true,
            output_jsonl: Some(rows_path.clone()),
            summary_json: Some(summary_path.clone()),
            resume_from: Some(rows_path.clone()),
            ..OneShotArgs::default()
        };
        emit_function_facts_inventory(&resume_cli, &binary, binary.data.as_slice())
            .expect("resumed inventory run");

        let final_contents = fs::read_to_string(&rows_path).expect("read resumed jsonl");
        let final_lines: Vec<&str> = final_contents.lines().collect();
        assert_eq!(final_lines.len(), 2, "{final_contents}");
        assert_eq!(final_lines[0], first_lines[0]);
        assert!(final_lines[1].contains("0x1020"));

        let summary: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&summary_path).expect("read summary"))
                .expect("parse summary");
        assert_eq!(summary["functions_total"], 2);
        assert_eq!(summary["rows_emitted"], 2);
    }

    #[test]
    fn resume_from_separate_file_copies_prior_rows_and_emits_remaining() {
        let binary = two_function_binary();
        let dir = fission_util::tempdir::tempdir().expect("tempdir");
        let partial_path = dir.path().join("partial.jsonl");
        let partial_summary = dir.path().join("partial-summary.json");
        let full_path = dir.path().join("full.jsonl");
        let full_summary = dir.path().join("full-summary.json");

        let first_cli = OneShotArgs {
            binary: PathBuf::from("sample.elf"),
            emit_function_facts_inventory: true,
            functions_limit: Some(1),
            output_jsonl: Some(partial_path.clone()),
            summary_json: Some(partial_summary),
            ..OneShotArgs::default()
        };
        emit_function_facts_inventory(&first_cli, &binary, binary.data.as_slice())
            .expect("partial run");

        let resume_cli = OneShotArgs {
            binary: PathBuf::from("sample.elf"),
            emit_function_facts_inventory: true,
            output_jsonl: Some(full_path.clone()),
            summary_json: Some(full_summary.clone()),
            resume_from: Some(partial_path.clone()),
            ..OneShotArgs::default()
        };
        emit_function_facts_inventory(&resume_cli, &binary, binary.data.as_slice())
            .expect("resumed separate run");

        assert_eq!(
            fs::read_to_string(&partial_path).unwrap().lines().count(),
            1
        );
        let full_contents = fs::read_to_string(&full_path).unwrap();
        let full_lines: Vec<&str> = full_contents.lines().collect();
        assert_eq!(full_lines.len(), 2);
        assert!(full_lines[0].contains("0x1000"));
        assert!(full_lines[1].contains("0x1020"));
    }

    #[test]
    fn missing_resume_file_fails_without_truncating_output() {
        let binary = two_function_binary();
        let dir = fission_util::tempdir::tempdir().expect("tempdir");
        let output_path = dir.path().join("existing.jsonl");
        let summary_path = dir.path().join("summary.json");
        fs::write(&output_path, "keep-me\n").expect("seed output");

        let cli = OneShotArgs {
            binary: PathBuf::from("sample.elf"),
            emit_function_facts_inventory: true,
            output_jsonl: Some(output_path.clone()),
            summary_json: Some(summary_path),
            resume_from: Some(dir.path().join("missing.jsonl")),
            ..OneShotArgs::default()
        };

        let err = emit_function_facts_inventory(&cli, &binary, binary.data.as_slice()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read_to_string(&output_path).unwrap(), "keep-me\n");
    }

    #[test]
    fn a_partly_lifted_function_is_not_a_direct_preview() {
        // func_a: mov eax, 1; (no instruction in 64-bit mode); ret
        let binary = two_function_binary_with(&[0xb8, 0x01, 0x00, 0x00, 0x00, 0x06, 0xc3]);
        let facts = FactStore::from_binary(&binary);
        let row = |index: usize| {
            build_inventory_candidate_entry_rust(
                &OneShotArgs::default(),
                &binary,
                &facts,
                "sample.elf",
                &binary.functions[index],
            )
        };

        let partial = row(0);
        assert!(!partial.preview_direct_success);
        assert_eq!(partial.row_status, "preview_failure");
        assert_eq!(partial.row_error_kind.as_deref(), Some("lift_incomplete"));
        assert!(
            partial
                .row_error_message
                .as_deref()
                .is_some_and(|message| message.contains("below 0x1005")),
            "{:?}",
            partial.row_error_message
        );

        let whole = row(1);
        assert!(whole.preview_direct_success);
        assert_eq!(whole.row_status, "ok");
    }

    #[test]
    fn bare_filename_parent_dir_check_succeeds() {
        assert!(ensure_parent_dir(Path::new("rows.jsonl")).is_ok());
    }
}
