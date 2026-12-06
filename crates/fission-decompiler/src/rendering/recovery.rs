use crate::render::{
    render_nir_from_json_with_type_context, render_nir_from_pcode_with_decomp_context,
};
use crate::taxonomy::{classify_nir_failure_refined, structuring_failure_signature};
use crate::types::{NirRoutingResolver, NirSelection};
use crate::{
    NirBuildStats, NirRenderOptions, NirTypeContext, PcodeFunction, RecoveryMode,
    structuring_outcome_for_signature,
};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::decomp::facts::FactStore;

const RECOVERY_STRATEGY_LINEAR_STRUCTURING_RETRY: &str = "linearized_structuring_retry";

fn merge_optional_build_stats(
    primary: Option<NirBuildStats>,
    secondary: Option<NirBuildStats>,
) -> Option<NirBuildStats> {
    match (primary, secondary) {
        (Some(mut primary), Some(secondary)) => {
            primary.merge_assign(&secondary);
            Some(primary)
        }
        (None, Some(secondary)) => Some(secondary),
        (primary, None) => primary,
    }
}

pub(crate) fn is_type_failure_for_nir_rescue(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("duplicate variablepiece")
        || lower.contains("ptrsub")
        || lower.contains("non structured pointer type")
        || lower.contains("struct")
}

pub(crate) fn try_structuring_recovery(
    pcode_json: &str,
    binary: &LoadedBinary,
    address: u64,
    name: &str,
    timeout_ms: Option<u64>,
    type_context: NirTypeContext,
    error: &str,
) -> Result<Option<NirSelection>, String> {
    if fission_core::cancellation::is_current_cancelled()
        || fission_core::work_budget::is_exhausted()
        || classify_nir_failure_refined(error) != "nir_structuring_failure"
    {
        return Ok(None);
    }
    let Some(signature) = structuring_failure_signature(error) else {
        return Ok(None);
    };
    let Some(outcome) = structuring_outcome_for_signature(signature) else {
        return Ok(None);
    };

    let region_retry = render_nir_from_json_with_type_context(
        pcode_json,
        binary,
        address,
        name,
        false,
        timeout_ms,
        type_context.clone(),
        true,
        false,
    );
    let region_retry_build_stats = match region_retry {
        Ok(Some((code, build_stats, hint_stats))) => {
            return Ok(Some(NirRoutingResolver::nir_success_with_recovery(
                code,
                build_stats,
                hint_stats,
                RECOVERY_STRATEGY_LINEAR_STRUCTURING_RETRY,
                RECOVERY_STRATEGY_LINEAR_STRUCTURING_RETRY,
                "recovered",
                Some(signature.to_string()),
                "region_linearized",
                outcome.reason_family.as_str(),
                outcome.retryable,
            )));
        }
        Ok(None) | Err(_) => None,
    };

    match render_nir_from_json_with_type_context(
        pcode_json,
        binary,
        address,
        name,
        false,
        timeout_ms,
        type_context,
        false,
        true,
    ) {
        Ok(Some((code, build_stats, hint_stats))) => {
            if fission_core::cancellation::is_current_cancelled() {
                return Ok(None);
            }
            let merged_build_stats =
                merge_optional_build_stats(build_stats, region_retry_build_stats);
            let mode = match outcome.mode {
                RecoveryMode::Structured => "structured",
                RecoveryMode::RegionLinearized => "region_linearized",
                RecoveryMode::ForcedLinear => "forced_linear",
            };
            Ok(Some(NirRoutingResolver::nir_success_with_recovery(
                code,
                merged_build_stats,
                hint_stats,
                RECOVERY_STRATEGY_LINEAR_STRUCTURING_RETRY,
                RECOVERY_STRATEGY_LINEAR_STRUCTURING_RETRY,
                "recovered",
                Some(signature.to_string()),
                mode,
                outcome.reason_family.as_str(),
                outcome.retryable,
            )))
        }
        Ok(None) => Ok(Some(NirRoutingResolver::nir_fallback_with_recovery(
            error,
            RECOVERY_STRATEGY_LINEAR_STRUCTURING_RETRY,
            None,
            "retry_skipped",
            Some(signature.to_string()),
            Some("forced_linear"),
            Some(outcome.reason_family.as_str()),
            Some(outcome.retryable),
        ))),
        Err(retry_err) => Ok(Some(NirRoutingResolver::nir_fallback_with_recovery(
            format!("{error}; recovery failed: {retry_err}"),
            RECOVERY_STRATEGY_LINEAR_STRUCTURING_RETRY,
            None,
            "retry_failed",
            Some(signature.to_string()),
            Some("forced_linear"),
            Some(outcome.reason_family.as_str()),
            Some(outcome.retryable),
        ))),
    }
}

pub(crate) fn try_structuring_recovery_from_pcode<'bin>(
    pcode: &PcodeFunction,
    binary: &LoadedBinary,
    address: u64,
    name: &str,
    timeout_ms: Option<u64>,
    decomp_ctx: crate::context::DecompContext<'bin>,
    base_options: NirRenderOptions,
    error: &str,
) -> Result<Option<(NirSelection, Option<FactStore>)>, String> {
    if fission_core::cancellation::is_current_cancelled()
        || fission_core::work_budget::is_exhausted()
        || classify_nir_failure_refined(error) != "nir_structuring_failure"
    {
        return Ok(None);
    }
    let Some(signature) = structuring_failure_signature(error) else {
        return Ok(None);
    };
    let Some(outcome) = structuring_outcome_for_signature(signature) else {
        return Ok(None);
    };

    let region_retry = render_nir_from_pcode_with_decomp_context(
        pcode,
        binary,
        address,
        name,
        false,
        timeout_ms,
        decomp_ctx.clone(),
        base_options.clone(),
        true,
        false,
    );
    let region_retry_build_stats = match region_retry {
        Ok(Some((output, learned_facts))) => {
            if fission_core::cancellation::is_current_cancelled() {
                return Ok(None);
            }
            let selection = NirRoutingResolver::nir_success_with_recovery(
                output.code.clone(),
                output.build_stats.clone(),
                output.hint_stats.clone(),
                RECOVERY_STRATEGY_LINEAR_STRUCTURING_RETRY,
                RECOVERY_STRATEGY_LINEAR_STRUCTURING_RETRY,
                "recovered",
                Some(signature.to_string()),
                "region_linearized",
                outcome.reason_family.as_str(),
                outcome.retryable,
            )
            .with_render_output(output);
            return Ok(Some((selection, Some(learned_facts))));
        }
        Ok(None) | Err(_) => {
            if fission_core::cancellation::is_current_cancelled() {
                return Ok(None);
            }
            None
        }
    };

    match render_nir_from_pcode_with_decomp_context(
        pcode,
        binary,
        address,
        name,
        false,
        timeout_ms,
        decomp_ctx,
        base_options,
        false,
        true,
    ) {
        Ok(Some((mut output, learned_facts))) => {
            if fission_core::cancellation::is_current_cancelled() {
                return Ok(None);
            }
            let merged_build_stats =
                merge_optional_build_stats(output.build_stats.clone(), region_retry_build_stats);
            output.build_stats = merged_build_stats.clone();
            let mode = match outcome.mode {
                RecoveryMode::Structured => "structured",
                RecoveryMode::RegionLinearized => "region_linearized",
                RecoveryMode::ForcedLinear => "forced_linear",
            };
            Ok(Some((
                NirRoutingResolver::nir_success_with_recovery(
                    output.code.clone(),
                    merged_build_stats,
                    output.hint_stats.clone(),
                    RECOVERY_STRATEGY_LINEAR_STRUCTURING_RETRY,
                    RECOVERY_STRATEGY_LINEAR_STRUCTURING_RETRY,
                    "recovered",
                    Some(signature.to_string()),
                    mode,
                    outcome.reason_family.as_str(),
                    outcome.retryable,
                )
                .with_render_output(output),
                Some(learned_facts),
            )))
        }
        Ok(None) => Ok(Some((
            NirRoutingResolver::nir_fallback_with_recovery(
                error,
                RECOVERY_STRATEGY_LINEAR_STRUCTURING_RETRY,
                None,
                "retry_skipped",
                Some(signature.to_string()),
                Some("forced_linear"),
                Some(outcome.reason_family.as_str()),
                Some(outcome.retryable),
            ),
            None,
        ))),
        Err(retry_err) => Ok(Some((
            NirRoutingResolver::nir_fallback_with_recovery(
                format!("{error}; recovery failed: {retry_err}"),
                RECOVERY_STRATEGY_LINEAR_STRUCTURING_RETRY,
                None,
                "retry_failed",
                Some(signature.to_string()),
                Some("forced_linear"),
                Some(outcome.reason_family.as_str()),
                Some(outcome.retryable),
            ),
            None,
        ))),
    }
}

pub use crate::types::{PreviewRoutingDecision, PreviewSelection};
