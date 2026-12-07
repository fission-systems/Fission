use crate::taxonomy::{
    classified_nir_error, classify_native_failure_kind, extract_fallback_kind,
    extract_refined_fallback_kind, fallback_reason_with_kind,
};
use crate::{NirBuildStats, NirDecompileOutput, NirHintStats, NirRenderOptions, NirTypeContext};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NirEngineMode {
    Legacy,
    Nir,
    Auto,
}

impl NirEngineMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            NirEngineMode::Legacy => "legacy",
            NirEngineMode::Nir => "nir",
            NirEngineMode::Auto => "auto",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct NirSelection {
    pub nir_code: Option<String>,
    /// Typed artifacts from an in-process p-code render. Worker and legacy
    /// routes do not materialize these snapshots and leave this unset.
    pub render_output: Option<NirDecompileOutput>,
    pub build_stats: Option<NirBuildStats>,
    pub hint_stats: Option<NirHintStats>,
    pub engine_used: NirEngineMode,
    pub fell_back: bool,
    pub fallback_reason: Option<String>,
    pub fallback_kind: Option<&'static str>,
    pub fallback_kind_refined: Option<&'static str>,
    pub nir_surface: Option<NirSurfaceKind>,
    pub recovery_strategy_attempted: Option<&'static str>,
    pub recovery_strategy_applied: Option<&'static str>,
    pub recovery_outcome: Option<&'static str>,
    pub recovery_source_signature: Option<String>,
    pub recovery_structuring_mode: Option<&'static str>,
    pub recovery_reason_family: Option<&'static str>,
    pub recovery_retryable: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NirRoutingDecision {
    pub engine_used: NirEngineMode,
    pub fell_back: bool,
    pub fallback_reason: Option<String>,
    pub fallback_kind: Option<&'static str>,
    pub fallback_kind_refined: Option<&'static str>,
    pub nir_surface: Option<NirSurfaceKind>,
    pub recovery_strategy_attempted: Option<&'static str>,
    pub recovery_strategy_applied: Option<&'static str>,
    pub recovery_outcome: Option<&'static str>,
    pub recovery_source_signature: Option<String>,
    pub recovery_structuring_mode: Option<&'static str>,
    pub recovery_reason_family: Option<&'static str>,
    pub recovery_retryable: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NirSurfaceKind {
    Structured,
    Unstructured,
}

pub struct NirRoutingResolver;

impl NirRoutingResolver {
    pub fn from_selection(selection: &NirSelection) -> NirRoutingDecision {
        NirRoutingDecision {
            engine_used: selection.engine_used,
            fell_back: selection.fell_back,
            fallback_reason: selection.fallback_reason.clone(),
            fallback_kind: selection.fallback_kind,
            fallback_kind_refined: selection.fallback_kind_refined,
            nir_surface: selection.nir_surface,
            recovery_strategy_attempted: selection.recovery_strategy_attempted,
            recovery_strategy_applied: selection.recovery_strategy_applied,
            recovery_outcome: selection.recovery_outcome,
            recovery_source_signature: selection.recovery_source_signature.clone(),
            recovery_structuring_mode: selection.recovery_structuring_mode,
            recovery_reason_family: selection.recovery_reason_family,
            recovery_retryable: selection.recovery_retryable,
        }
    }

    pub fn legacy_mode() -> NirSelection {
        NirSelection {
            nir_code: None,
            render_output: None,
            build_stats: None,
            hint_stats: None,
            engine_used: NirEngineMode::Legacy,
            fell_back: false,
            fallback_reason: None,
            fallback_kind: None,
            fallback_kind_refined: None,
            nir_surface: None,
            recovery_strategy_attempted: None,
            recovery_strategy_applied: None,
            recovery_outcome: None,
            recovery_source_signature: None,
            recovery_structuring_mode: None,
            recovery_reason_family: None,
            recovery_retryable: None,
        }
    }

    pub fn nir_success(
        code: String,
        build_stats: Option<NirBuildStats>,
        hint_stats: Option<NirHintStats>,
        fell_back: bool,
        fallback_reason: Option<String>,
    ) -> NirSelection {
        NirSelection {
            nir_surface: Some(classify_nir_surface(&code)),
            nir_code: Some(code),
            render_output: None,
            build_stats,
            hint_stats,
            engine_used: NirEngineMode::Nir,
            fell_back,
            fallback_kind: extract_fallback_kind(fallback_reason.as_deref()),
            fallback_kind_refined: extract_refined_fallback_kind(fallback_reason.as_deref()),
            fallback_reason,
            recovery_strategy_attempted: None,
            recovery_strategy_applied: None,
            recovery_outcome: None,
            recovery_source_signature: None,
            recovery_structuring_mode: None,
            recovery_reason_family: None,
            recovery_retryable: None,
        }
    }

    pub fn nir_success_with_recovery(
        code: String,
        build_stats: Option<NirBuildStats>,
        hint_stats: Option<NirHintStats>,
        attempted: &'static str,
        applied: &'static str,
        outcome: &'static str,
        source_signature: Option<String>,
        structuring_mode: &'static str,
        reason_family: &'static str,
        retryable: bool,
    ) -> NirSelection {
        NirSelection {
            nir_surface: Some(classify_nir_surface(&code)),
            nir_code: Some(code),
            render_output: None,
            build_stats,
            hint_stats,
            engine_used: NirEngineMode::Nir,
            fell_back: false,
            fallback_reason: None,
            fallback_kind: None,
            fallback_kind_refined: None,
            recovery_strategy_attempted: Some(attempted),
            recovery_strategy_applied: Some(applied),
            recovery_outcome: Some(outcome),
            recovery_source_signature: source_signature,
            recovery_structuring_mode: Some(structuring_mode),
            recovery_reason_family: Some(reason_family),
            recovery_retryable: Some(retryable),
        }
    }

    pub fn nir_fallback(reason: impl AsRef<str>) -> NirSelection {
        let fallback_reason = classified_nir_error(reason.as_ref());
        NirSelection {
            nir_code: None,
            render_output: None,
            build_stats: None,
            hint_stats: None,
            engine_used: NirEngineMode::Legacy,
            fell_back: true,
            fallback_kind: extract_fallback_kind(Some(fallback_reason.as_str())),
            fallback_kind_refined: extract_refined_fallback_kind(Some(fallback_reason.as_str())),
            fallback_reason: Some(fallback_reason),
            nir_surface: None,
            recovery_strategy_attempted: None,
            recovery_strategy_applied: None,
            recovery_outcome: None,
            recovery_source_signature: None,
            recovery_structuring_mode: None,
            recovery_reason_family: None,
            recovery_retryable: None,
        }
    }

    pub fn nir_skipped(reason: impl AsRef<str>) -> NirSelection {
        let fallback_reason = classified_nir_error(reason.as_ref());
        NirSelection {
            nir_code: None,
            render_output: None,
            build_stats: None,
            hint_stats: None,
            engine_used: NirEngineMode::Nir,
            fell_back: false,
            fallback_kind: extract_fallback_kind(Some(fallback_reason.as_str())),
            fallback_kind_refined: extract_refined_fallback_kind(Some(fallback_reason.as_str())),
            fallback_reason: Some(fallback_reason),
            nir_surface: None,
            recovery_strategy_attempted: None,
            recovery_strategy_applied: None,
            recovery_outcome: None,
            recovery_source_signature: None,
            recovery_structuring_mode: None,
            recovery_reason_family: None,
            recovery_retryable: None,
        }
    }

    pub fn nir_fallback_with_recovery(
        reason: impl AsRef<str>,
        attempted: &'static str,
        applied: Option<&'static str>,
        outcome: &'static str,
        source_signature: Option<String>,
        structuring_mode: Option<&'static str>,
        reason_family: Option<&'static str>,
        retryable: Option<bool>,
    ) -> NirSelection {
        let fallback_reason = classified_nir_error(reason.as_ref());
        NirSelection {
            nir_code: None,
            render_output: None,
            build_stats: None,
            hint_stats: None,
            engine_used: NirEngineMode::Legacy,
            fell_back: true,
            fallback_kind: extract_fallback_kind(Some(fallback_reason.as_str())),
            fallback_kind_refined: extract_refined_fallback_kind(Some(fallback_reason.as_str())),
            fallback_reason: Some(fallback_reason),
            nir_surface: None,
            recovery_strategy_attempted: Some(attempted),
            recovery_strategy_applied: applied,
            recovery_outcome: Some(outcome),
            recovery_source_signature: source_signature,
            recovery_structuring_mode: structuring_mode,
            recovery_reason_family: reason_family,
            recovery_retryable: retryable,
        }
    }

    pub fn native_failure(error: &str) -> NirRoutingDecision {
        let kind = classify_native_failure_kind(error);
        NirRoutingDecision {
            engine_used: NirEngineMode::Legacy,
            fell_back: true,
            fallback_reason: Some(fallback_reason_with_kind(kind, error)),
            fallback_kind: Some(kind),
            fallback_kind_refined: None,
            nir_surface: None,
            recovery_strategy_attempted: None,
            recovery_strategy_applied: None,
            recovery_outcome: None,
            recovery_source_signature: None,
            recovery_structuring_mode: None,
            recovery_reason_family: None,
            recovery_retryable: None,
        }
    }
}

impl NirSelection {
    pub(crate) fn with_render_output(mut self, output: NirDecompileOutput) -> Self {
        self.nir_code = Some(output.code.clone());
        self.build_stats = output.build_stats.clone();
        self.hint_stats = output.hint_stats.clone();
        self.nir_surface = Some(classify_nir_surface(&output.code));
        self.render_output = Some(output);
        self
    }

    pub fn routing_decision(&self) -> NirRoutingDecision {
        NirRoutingResolver::from_selection(self)
    }
}

pub(crate) fn classify_nir_surface(code: &str) -> NirSurfaceKind {
    let has_goto = code.contains("goto ");
    let has_label = code.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.ends_with(':') && !trimmed.starts_with("case ") && !trimmed.starts_with("default:")
    });
    if has_goto || has_label {
        NirSurfaceKind::Unstructured
    } else {
        NirSurfaceKind::Structured
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NirWorkerRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<u64>,
    pub pcode_json: String,
    pub address: u64,
    pub name: String,
    pub options: NirRenderOptions,
    pub type_context: NirTypeContext,
    /// Ghidra language id the p-code was lifted under. Scopes the userop contracts the optimizer
    /// may consult; absent means every `CallOther` stays a barrier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language_id: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NirWorkerResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
    pub success: bool,
    pub code: Option<String>,
    pub build_stats: Option<NirBuildStats>,
    pub hint_stats: Option<NirHintStats>,
    pub error: Option<String>,
    /// Set when this worker process recorded a SLEIGH runtime artifact decode
    /// failure (`fission_sleigh::runtime::runtime_artifact_failure`): the
    /// supervisor records it in its own process so the command fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_artifact_failure: Option<String>,
}

pub trait NirSource {
    fn get_pcode_json(&mut self, address: u64) -> fission_core::Result<String>;
}

pub type PreviewEngineMode = NirEngineMode;
pub type PreviewSelection = NirSelection;
pub type PreviewRoutingDecision = NirRoutingDecision;
pub type PreviewRoutingResolver = NirRoutingResolver;
pub type PreviewSurfaceKind = NirSurfaceKind;
pub type PreviewWorkerRequest = NirWorkerRequest;
pub type PreviewWorkerResponse = NirWorkerResponse;
pub use NirSource as PreviewSource;

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn sanitize_preview_symbol_name(name: &str) -> String {
    let mut sanitized = name.trim().to_string();
    if let Some((_, tail)) = sanitized.rsplit_once('!') {
        sanitized = tail.trim().to_string();
    }
    if let Some(stripped) = sanitized.strip_prefix("__imp_") {
        sanitized = stripped.trim().to_string();
    }
    for suffix in [" [import]", " [export]"] {
        if let Some(stripped) = sanitized.strip_suffix(suffix) {
            sanitized = stripped.trim_end().to_string();
        }
    }
    sanitized
}
