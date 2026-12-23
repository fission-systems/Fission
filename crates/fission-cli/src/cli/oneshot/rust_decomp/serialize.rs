use super::record::{
    AbortedRenderKind, CliRustDecompileRecord, CliRustOutcome, InfrastructureFailureKind,
};
use serde::Serialize;
use serde::ser::{SerializeMap, Serializer};

struct StreamingBudgetExhausted(fission_core::work_budget::BudgetExhausted);

impl Serialize for StreamingBudgetExhausted {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("limit", &self.0.limit)?;
        map.serialize_entry("stage", self.0.stage.as_str())?;
        map.end()
    }
}

/// Typed streaming serializer for a single decompile record, matching
/// [`record_to_json`] (plus optional `debug_decomp`) without allocating
/// intermediate `serde_json::Value` DOM trees.
pub(crate) struct StreamingRecordJson<'a> {
    pub record: &'a CliRustDecompileRecord,
    pub benchmark: bool,
    pub no_stats: bool,
    pub debug_decomp: Option<&'a serde_json::Value>,
}

impl Serialize for StreamingRecordJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let entry = self.record;
        let response_address = entry.response_address();
        let canonical_address =
            (response_address != entry.func.address).then(|| format!("0x{:x}", entry.func.address));
        let addr_args = format_args!("0x{response_address:x}");
        let mut map = serializer.serialize_map(None)?;
        match &entry.outcome {
            CliRustOutcome::Success {
                code,
                code_prehir,
                fell_back,
                fallback_reason,
                build_stats,
                hint_stats,
                knowledge_provenance,
                decomp_sec,
                variables,
                return_type,
                line_mappings,
                globals,
                frame,
                declared_callees,
                code_language,
            } => {
                map.serialize_entry("address", &addr_args)?;
                if let Some(canonical) = canonical_address.as_deref() {
                    map.serialize_entry("canonical_address", canonical)?;
                }
                map.serialize_entry("call_mapping_source", "fission_pcode_call_operation")?;
                map.serialize_entry("code", code)?;
                if *code_language != fission_decompiler::OutputLanguage::C {
                    map.serialize_entry("code_language", code_language.as_str())?;
                }
                if let Some(prehir) = code_prehir {
                    map.serialize_entry("code_prehir", prehir)?;
                }
                if let Some(debug_decomp) = self.debug_decomp {
                    map.serialize_entry("debug_decomp", debug_decomp)?;
                }
                map.serialize_entry("declared_callees", declared_callees)?;
                if self.benchmark {
                    let rounded = (decomp_sec * 1_000_000.0).round() / 1_000_000.0;
                    map.serialize_entry("decomp_sec", &rounded)?;
                }
                map.serialize_entry("engine_used", "rust_sleigh")?;
                map.serialize_entry("fallback_reason", fallback_reason)?;
                map.serialize_entry("fell_back", fell_back)?;
                map.serialize_entry("frame", frame)?;
                map.serialize_entry("globals", globals)?;
                map.serialize_entry("line_mapping_source", "fission_statement_origin")?;
                map.serialize_entry("line_mappings", line_mappings)?;
                map.serialize_entry("name", &entry.func.name)?;
                if !knowledge_provenance.is_empty() {
                    map.serialize_entry("knowledge_provenance", knowledge_provenance)?;
                }
                if self.benchmark {
                    map.serialize_entry("postprocess_sec", &0.0f64)?;
                }
                if !self.no_stats {
                    if let Some(stats) = build_stats {
                        map.serialize_entry("preview_build_stats", stats)?;
                    }
                    if let Some(stats) = hint_stats {
                        map.serialize_entry("preview_hint_stats", stats)?;
                    }
                }
                if let Some(return_type) = return_type {
                    map.serialize_entry("return_type", return_type)?;
                }
                map.serialize_entry("size", &entry.func.size)?;
                map.serialize_entry("variables", variables)?;
            }
            CliRustOutcome::AssemblyFallback {
                fallback_code,
                original_error,
                decomp_sec,
            } => {
                map.serialize_entry("address", &addr_args)?;
                if let Some(canonical) = canonical_address.as_deref() {
                    map.serialize_entry("canonical_address", canonical)?;
                }
                map.serialize_entry("code", fallback_code)?;
                if let Some(debug_decomp) = self.debug_decomp {
                    map.serialize_entry("debug_decomp", debug_decomp)?;
                }
                if self.benchmark {
                    let rounded = (decomp_sec * 1_000_000.0).round() / 1_000_000.0;
                    map.serialize_entry("decomp_sec", &rounded)?;
                }
                map.serialize_entry("engine_used", "rust_sleigh")?;
                map.serialize_entry("fallback", "assembly")?;
                map.serialize_entry(
                    "fallback_reason",
                    &format_args!("assembly_fallback: {}", original_error),
                )?;
                map.serialize_entry("fell_back", &true)?;
                map.serialize_entry("name", &entry.func.name)?;
                if self.benchmark {
                    map.serialize_entry("postprocess_sec", &0.0f64)?;
                }
                map.serialize_entry("size", &entry.func.size)?;
            }
            CliRustOutcome::HardError {
                error_text,
                decomp_sec,
            } => {
                map.serialize_entry("address", &addr_args)?;
                if let Some(canonical) = canonical_address.as_deref() {
                    map.serialize_entry("canonical_address", canonical)?;
                }
                if let Some(debug_decomp) = self.debug_decomp {
                    map.serialize_entry("debug_decomp", debug_decomp)?;
                }
                if self.benchmark {
                    let rounded = (decomp_sec * 1_000_000.0).round() / 1_000_000.0;
                    map.serialize_entry("decomp_sec", &rounded)?;
                }
                map.serialize_entry("engine_used", "rust_sleigh")?;
                map.serialize_entry("error", error_text)?;
                map.serialize_entry(
                    "fallback_reason",
                    &format_args!("rust_sleigh: {}", error_text),
                )?;
                map.serialize_entry("fell_back", &true)?;
                map.serialize_entry("name", &entry.func.name)?;
                if self.benchmark {
                    map.serialize_entry("postprocess_sec", &0.0f64)?;
                }
                map.serialize_entry("size", &entry.func.size)?;
            }
            CliRustOutcome::WorkerInternalError {
                kind,
                message,
                assembly_fallback_code,
            } => {
                map.serialize_entry("address", &addr_args)?;
                if let Some(canonical) = canonical_address.as_deref() {
                    map.serialize_entry("canonical_address", canonical)?;
                }
                match kind {
                    AbortedRenderKind::AnalysisPanicked => {
                        map.serialize_entry("analysis_status", "panicked")?;
                    }
                    AbortedRenderKind::BudgetExhausted(exhausted) => {
                        map.serialize_entry("analysis_status", "budget_exhausted")?;
                        map.serialize_entry(
                            "budget_exhausted",
                            &StreamingBudgetExhausted(*exhausted),
                        )?;
                    }
                    AbortedRenderKind::Infrastructure(_) => {}
                }
                if let Some(code) = assembly_fallback_code {
                    map.serialize_entry("code", code)?;
                } else {
                    map.serialize_entry(
                        "code",
                        &format_args!(
                            "// Error decompiling {} (0x{:x}): {}",
                            entry.func.name, entry.func.address, message
                        ),
                    )?;
                }
                if let Some(debug_decomp) = self.debug_decomp {
                    map.serialize_entry("debug_decomp", debug_decomp)?;
                }
                if self.benchmark {
                    map.serialize_entry("decomp_sec", &0.0f64)?;
                }
                map.serialize_entry("engine_used", "rust_sleigh")?;
                map.serialize_entry("error", message)?;
                match kind {
                    AbortedRenderKind::AnalysisPanicked | AbortedRenderKind::BudgetExhausted(_) => {
                        map.serialize_entry("failure_domain", "analysis")?;
                    }
                    AbortedRenderKind::Infrastructure(_) => {
                        map.serialize_entry("failure_domain", "job_infrastructure")?;
                    }
                }
                if assembly_fallback_code.is_some() {
                    map.serialize_entry("fallback", "assembly")?;
                }
                map.serialize_entry("fallback_reason", kind.fallback_reason())?;
                map.serialize_entry("fell_back", &true)?;
                if let AbortedRenderKind::Infrastructure(infra) = kind {
                    map.serialize_entry("job_status", infra.job_status())?;
                }
                map.serialize_entry("name", &entry.func.name)?;
                if self.benchmark {
                    map.serialize_entry("postprocess_sec", &0.0f64)?;
                }
                map.serialize_entry("size", &entry.func.size)?;
                if matches!(
                    kind,
                    AbortedRenderKind::Infrastructure(InfrastructureFailureKind::TimedOut)
                ) {
                    map.serialize_entry("timed_out", &true)?;
                }
            }
        }
        map.end()
    }
}

pub(crate) fn record_to_json(
    entry: &CliRustDecompileRecord,
    benchmark: bool,
    no_stats: bool,
) -> serde_json::Value {
    let response_address = entry.response_address();
    let canonical_address =
        (response_address != entry.func.address).then(|| format!("0x{:x}", entry.func.address));
    let addr_str = format!("0x{response_address:x}");
    let mut obj = match &entry.outcome {
        CliRustOutcome::Success {
            code,
            code_prehir,
            fell_back,
            fallback_reason,
            build_stats,
            hint_stats,
            knowledge_provenance,
            decomp_sec,
            variables,
            return_type,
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
            if let Some(return_type) = return_type {
                obj["return_type"] = serde_json::json!(return_type);
            }
            if !knowledge_provenance.is_empty() {
                obj["knowledge_provenance"] = serde_json::json!(knowledge_provenance);
            }
            if *code_language != fission_decompiler::OutputLanguage::C {
                obj["code_language"] = serde_json::json!(code_language.as_str());
            }
            // Only present when `decomp --prehir` was passed -- absence means
            // "not requested", not "structuring produced nothing".
            if let Some(prehir) = code_prehir {
                obj["code_prehir"] = serde_json::json!(prehir);
            }
            if !no_stats {
                if let Some(stats) = build_stats {
                    obj["preview_build_stats"] = serde_json::json!(stats);
                }
                if let Some(stats) = hint_stats {
                    obj["preview_hint_stats"] = serde_json::json!(stats);
                }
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
    };
    if let Some(canonical) = canonical_address {
        obj["canonical_address"] = serde_json::json!(canonical);
    }
    obj
}

#[cfg(test)]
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

/// The text-mode output of one row, in `language`.
pub(crate) fn record_into_plain_output_in(
    entry: CliRustDecompileRecord,
    language: fission_decompiler::OutputLanguage,
) -> String {
    if !matches!(
        language,
        fission_decompiler::OutputLanguage::Python | fission_decompiler::OutputLanguage::LlvmIr
    ) {
        return record_into_plain_output(entry);
    }
    // Only the printed function is in the target language; everything else
    // (an error, an assembly fallback, the `--prehir` section) is a comment
    // in that language's syntax.
    let marker = match language {
        fission_decompiler::OutputLanguage::Python => "#",
        fission_decompiler::OutputLanguage::LlvmIr => ";",
        _ => "//",
    };
    let comment = |text: &str| {
        text.lines()
            .map(|line| format!("{marker} {}", line.strip_prefix("// ").unwrap_or(line)))
            .collect::<Vec<_>>()
            .join("\n")
    };
    match entry.outcome {
        CliRustOutcome::Success {
            mut code,
            code_prehir,
            ..
        } => {
            if let Some(prehir) = code_prehir {
                code.push_str(&format!(
                    "\n\n{marker} ===== PreHIR (pre-structuring) =====\n"
                ));
                code.push_str(&comment(&prehir));
            }
            code
        }
        _ => comment(&record_into_plain_output(entry)),
    }
}

pub(crate) fn record_into_plain_output(entry: CliRustDecompileRecord) -> String {
    match entry.outcome {
        CliRustOutcome::Success {
            mut code,
            code_prehir,
            ..
        } => {
            if let Some(prehir) = code_prehir {
                code.push_str("\n\n// ===== PreHIR (pre-structuring) =====\n");
                code.push_str(&prehir);
            }
            code
        }
        CliRustOutcome::AssemblyFallback { fallback_code, .. } => fallback_code,
        CliRustOutcome::HardError { error_text, .. } => format!(
            "// Error decompiling {} (0x{:x}): {}",
            entry.func.name, entry.func.address, error_text
        ),
        CliRustOutcome::WorkerInternalError {
            message,
            assembly_fallback_code,
            ..
        } => assembly_fallback_code.unwrap_or_else(|| {
            format!(
                "// Error decompiling {} (0x{:x}): {}",
                entry.func.name, entry.func.address, message
            )
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_core::work_budget::{BudgetExhausted, WorkStage};
    use fission_loader::loader::FunctionInfo;

    fn sample_func() -> FunctionInfo {
        FunctionInfo {
            name: "sample_fn".to_string(),
            address: 0x401234,
            size: 64,
            ..Default::default()
        }
    }

    fn assert_streaming_matches_dom(
        record: &CliRustDecompileRecord,
        benchmark: bool,
        no_stats: bool,
        debug_decomp: Option<&serde_json::Value>,
    ) {
        let mut expected = record_to_json(record, benchmark, no_stats);
        if let Some(debug) = debug_decomp {
            expected["debug_decomp"] = debug.clone();
        }
        let streaming = StreamingRecordJson {
            record,
            benchmark,
            no_stats,
            debug_decomp,
        };
        let encoded = serde_json::to_string_pretty(&streaming).expect("stream serialize");
        let parsed: serde_json::Value = serde_json::from_str(&encoded).expect("valid json");
        assert_eq!(parsed, expected);
    }

    /// With `--lang python`, everything in a row's text that is not the
    /// printed function (an error, an assembly fallback, the `--prehir`
    /// section) is a `#` comment, so the text stays valid Python.
    #[test]
    fn python_text_rows_keep_everything_else_in_comments() {
        use fission_decompiler::OutputLanguage;
        let record = |outcome| CliRustDecompileRecord {
            func: sample_func(),
            requested_address: None,
            outcome,
        };
        let failed = || {
            record(CliRustOutcome::HardError {
                error_text: "bad opcode".to_string(),
                decomp_sec: 0.5,
            })
        };
        assert_eq!(
            record_into_plain_output_in(failed(), OutputLanguage::Python),
            "# Error decompiling sample_fn (0x401234): bad opcode"
        );
        assert_eq!(
            record_into_plain_output_in(failed(), OutputLanguage::C),
            "// Error decompiling sample_fn (0x401234): bad opcode"
        );
        let fallback = record(CliRustOutcome::AssemblyFallback {
            fallback_code: "// asm\nmov eax, 1".to_string(),
            original_error: "failed".to_string(),
            decomp_sec: 0.25,
        });
        assert_eq!(
            record_into_plain_output_in(fallback, OutputLanguage::Python),
            "# asm\n# mov eax, 1"
        );
        let with_prehir = record(CliRustOutcome::Success {
            code: "def f() -> s32:\n    return 0\n".to_string(),
            code_prehir: Some("return 0;".to_string()),
            fell_back: false,
            fallback_reason: None,
            build_stats: None,
            hint_stats: None,
            knowledge_provenance: Vec::new(),
            decomp_sec: 0.0,
            variables: Vec::new(),
            return_type: None,
            line_mappings: Vec::new(),
            globals: Vec::new(),
            frame: Vec::new(),
            declared_callees: Vec::new(),
            code_language: OutputLanguage::Python,
        });
        assert_eq!(
            record_into_plain_output_in(with_prehir, OutputLanguage::Python),
            "def f() -> s32:\n    return 0\n\n\n# ===== PreHIR (pre-structuring) =====\n# return 0;"
        );
    }

    /// With `--lang llvm-ir`, non-module text in a row is a `;` comment.
    #[test]
    fn llvm_ir_text_rows_keep_everything_else_in_comments() {
        use fission_decompiler::OutputLanguage;
        let record = |outcome| CliRustDecompileRecord {
            func: sample_func(),
            requested_address: None,
            outcome,
        };
        let failed = || {
            record(CliRustOutcome::HardError {
                error_text: "bad opcode".to_string(),
                decomp_sec: 0.5,
            })
        };
        assert_eq!(
            record_into_plain_output_in(failed(), OutputLanguage::LlvmIr),
            "; Error decompiling sample_fn (0x401234): bad opcode"
        );
        let fallback = record(CliRustOutcome::AssemblyFallback {
            fallback_code: "// asm\nmov eax, 1".to_string(),
            original_error: "failed".to_string(),
            decomp_sec: 0.25,
        });
        assert_eq!(
            record_into_plain_output_in(fallback, OutputLanguage::LlvmIr),
            "; asm\n; mov eax, 1"
        );
        let with_prehir = record(CliRustOutcome::Success {
            code: "define i32 @f() { ret i32 0 }\n".to_string(),
            code_prehir: Some("return 0;".to_string()),
            fell_back: false,
            fallback_reason: None,
            build_stats: None,
            hint_stats: None,
            knowledge_provenance: Vec::new(),
            decomp_sec: 0.0,
            variables: Vec::new(),
            return_type: None,
            line_mappings: Vec::new(),
            globals: Vec::new(),
            frame: Vec::new(),
            declared_callees: Vec::new(),
            code_language: OutputLanguage::LlvmIr,
        });
        assert_eq!(
            record_into_plain_output_in(with_prehir, OutputLanguage::LlvmIr),
            "define i32 @f() { ret i32 0 }\n\n\n; ===== PreHIR (pre-structuring) =====\n; return 0;"
        );
    }

    #[test]
    fn streaming_record_json_matches_record_to_json_across_all_variants() {
        let debug_val = serde_json::json!({"ok": true, "stage": "nir"});
        let cases = vec![
            CliRustDecompileRecord {
                func: sample_func(),
                requested_address: None,
                outcome: CliRustOutcome::Success {
                    code: "int sample_fn(void) { return 0; }".to_string(),
                    code_prehir: Some("return 0;".to_string()),
                    fell_back: false,
                    fallback_reason: None,
                    build_stats: Some(Default::default()),
                    hint_stats: Some(Default::default()),
                    knowledge_provenance: Vec::new(),
                    decomp_sec: 0.1234567,
                    variables: Vec::new(),
                    return_type: Some("int".to_string()),
                    line_mappings: Vec::new(),
                    globals: Vec::new(),
                    frame: Vec::new(),
                    declared_callees: vec!["puts".to_string()],
                    code_language: fission_decompiler::OutputLanguage::Rust,
                },
            },
            CliRustDecompileRecord {
                func: sample_func(),
                requested_address: None,
                outcome: CliRustOutcome::AssemblyFallback {
                    fallback_code: "// asm".to_string(),
                    original_error: "failed".to_string(),
                    decomp_sec: 0.25,
                },
            },
            CliRustDecompileRecord {
                func: sample_func(),
                requested_address: None,
                outcome: CliRustOutcome::HardError {
                    error_text: "bad opcode".to_string(),
                    decomp_sec: 0.5,
                },
            },
            CliRustDecompileRecord {
                func: sample_func(),
                requested_address: None,
                outcome: CliRustOutcome::WorkerInternalError {
                    kind: AbortedRenderKind::AnalysisPanicked,
                    message: "panic".to_string(),
                    assembly_fallback_code: None,
                },
            },
            CliRustDecompileRecord {
                func: sample_func(),
                requested_address: None,
                outcome: CliRustOutcome::WorkerInternalError {
                    kind: AbortedRenderKind::BudgetExhausted(BudgetExhausted {
                        stage: WorkStage::Normalize,
                        limit: 99,
                    }),
                    message: "budget".to_string(),
                    assembly_fallback_code: Some("// budget asm".to_string()),
                },
            },
            CliRustDecompileRecord {
                func: sample_func(),
                requested_address: None,
                outcome: CliRustOutcome::WorkerInternalError {
                    kind: AbortedRenderKind::Infrastructure(InfrastructureFailureKind::TimedOut),
                    message: "timeout".to_string(),
                    assembly_fallback_code: Some("// timeout asm".to_string()),
                },
            },
        ];

        for record in &cases {
            for benchmark in [false, true] {
                for no_stats in [false, true] {
                    assert_streaming_matches_dom(record, benchmark, no_stats, None);
                    assert_streaming_matches_dom(record, benchmark, no_stats, Some(&debug_val));
                }
            }
        }
    }

    #[test]
    fn requested_address_is_the_row_address_and_canonical_is_added_only_when_distinct() {
        let outcome = || CliRustOutcome::HardError {
            error_text: "bad opcode".to_string(),
            decomp_sec: 0.5,
        };
        let mut record = CliRustDecompileRecord {
            func: sample_func(),
            requested_address: Some(0x401236),
            outcome: outcome(),
        };
        let json = record_to_json(&record, false, false);
        assert_eq!(json["address"], "0x401236", "{json}");
        assert_eq!(json["canonical_address"], "0x401234", "{json}");
        assert_streaming_matches_dom(&record, false, false, None);

        // An exact entry request keeps the old row shape: no extra address key.
        record.requested_address = Some(0x401234);
        let exact = record_to_json(&record, false, false);
        assert_eq!(exact["address"], "0x401234", "{exact}");
        assert!(exact.get("canonical_address").is_none(), "{exact}");
        assert_streaming_matches_dom(&record, false, false, None);

        // Discovery selections (`--all`) have no externally requested address.
        record.requested_address = None;
        let discovered = record_to_json(&record, false, false);
        assert_eq!(discovered["address"], "0x401234", "{discovered}");
        assert!(
            discovered.get("canonical_address").is_none(),
            "{discovered}"
        );
        assert_streaming_matches_dom(&record, false, false, None);

        // Every outcome variant carries the requested identity.
        let success = CliRustDecompileRecord {
            func: sample_func(),
            requested_address: Some(0x401236),
            outcome: CliRustOutcome::Success {
                code: "int f(void) { return 0; }".to_string(),
                code_prehir: None,
                fell_back: false,
                fallback_reason: None,
                build_stats: None,
                hint_stats: None,
                knowledge_provenance: Vec::new(),
                decomp_sec: 0.0,
                variables: Vec::new(),
                line_mappings: Vec::new(),
                globals: Vec::new(),
                frame: Vec::new(),
                declared_callees: Vec::new(),
                return_type: None,
                code_language: fission_decompiler::OutputLanguage::C,
            },
        };
        let success_json = record_to_json(&success, false, false);
        assert_eq!(success_json["address"], "0x401236", "{success_json}");
        assert_eq!(
            success_json["canonical_address"], "0x401234",
            "{success_json}"
        );
        assert_streaming_matches_dom(&success, false, false, None);
    }
}
