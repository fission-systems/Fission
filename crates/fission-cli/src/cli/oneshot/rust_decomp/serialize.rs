use super::record::{
    AbortedRenderKind, CliRustDecompileRecord, CliRustOutcome, InfrastructureFailureKind,
};

pub(crate) fn record_to_json(entry: &CliRustDecompileRecord, benchmark: bool) -> serde_json::Value {
    let addr_str = format!("0x{:x}", entry.func.address);
    match &entry.outcome {
        CliRustOutcome::Success {
            code,
            code_prehir,
            fell_back,
            fallback_reason,
            build_stats,
            hint_stats,
            decomp_sec,
            variables,
            line_mappings,
            globals,
            frame,
            declared_callees,
            code_language,
        } => {
            let mut obj = serde_json::json!({
                "address": addr_str,
                "name": entry.func.name,
                "size": entry.func.size,
                "code": code,
                "engine_used": "rust_sleigh",
                "fell_back": fell_back,
                "fallback_reason": fallback_reason,
                "variables": variables,
                "line_mappings": line_mappings,
                "globals": globals,
                "frame": frame,
                "declared_callees": declared_callees,
                "line_mapping_source": "fission_statement_origin",
            "call_mapping_source": "fission_pcode_call_operation",
            });
            // Absent for C, so a default run's JSON is unchanged; present
            // whenever `code` is in another language.
            if *code_language != fission_decompiler::OutputLanguage::C {
                obj["code_language"] = serde_json::json!(code_language.as_str());
            }
            // Only present when `decomp --prehir` was passed -- absence means
            // "not requested", not "structuring produced nothing".
            if let Some(prehir) = code_prehir {
                obj["code_prehir"] = serde_json::json!(prehir);
            }
            if let Some(stats) = build_stats {
                obj["preview_build_stats"] = serde_json::json!(stats);
            }
            if let Some(stats) = hint_stats {
                obj["preview_hint_stats"] = serde_json::json!(stats);
            }
            if benchmark {
                obj["decomp_sec"] =
                    serde_json::json!((decomp_sec * 1_000_000.0).round() / 1_000_000.0);
                obj["postprocess_sec"] = serde_json::json!(0.0);
            }
            obj
        }
        CliRustOutcome::AssemblyFallback {
            fallback_code,
            original_error,
            decomp_sec,
        } => {
            let mut obj = serde_json::json!({
                "address": addr_str,
                "name": entry.func.name,
                "size": entry.func.size,
                "code": fallback_code,
                "engine_used": "rust_sleigh",
                "fell_back": true,
                "fallback": "assembly",
                "fallback_reason": format!("assembly_fallback: {}", original_error),
            });
            if benchmark {
                obj["decomp_sec"] =
                    serde_json::json!((decomp_sec * 1_000_000.0).round() / 1_000_000.0);
                obj["postprocess_sec"] = serde_json::json!(0.0);
            }
            obj
        }
        CliRustOutcome::HardError {
            error_text,
            decomp_sec,
        } => {
            let mut obj = serde_json::json!({
                "address": addr_str,
                "name": entry.func.name,
                "size": entry.func.size,
                "engine_used": "rust_sleigh",
                "fell_back": true,
                "fallback_reason": format!("rust_sleigh: {}", error_text),
                "error": error_text,
            });
            if benchmark {
                obj["decomp_sec"] =
                    serde_json::json!((decomp_sec * 1_000_000.0).round() / 1_000_000.0);
                obj["postprocess_sec"] = serde_json::json!(0.0);
            }
            obj
        }
        CliRustOutcome::WorkerInternalError {
            kind,
            message,
            assembly_fallback_code,
        } => {
            let plain_fallback = assembly_fallback_code.clone().unwrap_or_else(|| {
                format!(
                    "// Error decompiling {} (0x{:x}): {}",
                    entry.func.name, entry.func.address, message
                )
            });
            let mut obj = serde_json::json!({
                "address": addr_str,
                "name": entry.func.name,
                "size": entry.func.size,
                "engine_used": "rust_sleigh",
                "fell_back": true,
                "fallback_reason": kind.fallback_reason(),
                "error": message,
            });
            match kind {
                AbortedRenderKind::AnalysisPanicked => {
                    obj["failure_domain"] = serde_json::json!("analysis");
                    obj["analysis_status"] = serde_json::json!("panicked");
                }
                AbortedRenderKind::BudgetExhausted(exhausted) => {
                    obj["failure_domain"] = serde_json::json!("analysis");
                    obj["analysis_status"] = serde_json::json!("budget_exhausted");
                    obj["budget_exhausted"] = serde_json::json!({
                        "stage": exhausted.stage.as_str(),
                        "limit": exhausted.limit,
                    });
                }
                AbortedRenderKind::Infrastructure(kind) => {
                    obj["failure_domain"] = serde_json::json!("job_infrastructure");
                    obj["job_status"] = serde_json::json!(kind.job_status());
                    if *kind == InfrastructureFailureKind::TimedOut {
                        // The structured signal a harness reads to tell its
                        // own time limit from the tool's answer.
                        obj["timed_out"] = serde_json::json!(true);
                    }
                }
            }
            if let Some(code) = assembly_fallback_code {
                obj["code"] = serde_json::json!(code);
                obj["fallback"] = serde_json::json!("assembly");
            } else {
                obj["code"] = serde_json::json!(plain_fallback.clone());
            }
            if benchmark {
                obj["decomp_sec"] = serde_json::json!(0.0);
                obj["postprocess_sec"] = serde_json::json!(0.0);
            }
            obj
        }
    }
}

pub(crate) fn record_plain_output(entry: &CliRustDecompileRecord) -> String {
    match &entry.outcome {
        CliRustOutcome::Success {
            code, code_prehir, ..
        } => {
            let mut out = code.clone();
            // Only present when `decomp --prehir` was passed. Appended as its
            // own section since PreHIR is a diagnostic view, not a second
            // output surface.
            if let Some(prehir) = code_prehir {
                out.push_str("\n\n// ===== PreHIR (pre-structuring) =====\n");
                out.push_str(prehir);
            }
            out
        }
        CliRustOutcome::AssemblyFallback { fallback_code, .. } => fallback_code.clone(),
        CliRustOutcome::HardError { error_text, .. } => format!(
            "// Error decompiling {} (0x{:x}): {}",
            entry.func.name, entry.func.address, error_text
        ),
        CliRustOutcome::WorkerInternalError {
            message,
            assembly_fallback_code,
            ..
        } => assembly_fallback_code.clone().unwrap_or_else(|| {
            format!(
                "// Error decompiling {} (0x{:x}): {}",
                entry.func.name, entry.func.address, message
            )
        }),
    }
}
