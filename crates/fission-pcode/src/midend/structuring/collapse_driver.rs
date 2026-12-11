//! Explicit CollapseDriver rule engine (Ghidra ActionStructureTransform analog).

use super::driver::collapse::{ACTIVE_COLLAPSE_RULES, CollapseRule};
use super::*;
use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

/// Ghidra-style collapse rule driver: dispatches [`CollapseRule`] reducers on a block index.
pub(crate) struct CollapseDriver;

impl CollapseDriver {
    pub(crate) const IDEAL_RULES: &'static [CollapseRule] = &[
        CollapseRule::Switch,
        CollapseRule::ForLoop,
        CollapseRule::DoWhile,
        CollapseRule::WhileDo,
        CollapseRule::InfLoopBreak,
        CollapseRule::InfLoop,
        CollapseRule::Conditional,
    ];

    pub(crate) fn active_rules() -> &'static [CollapseRule; 9] {
        &ACTIVE_COLLAPSE_RULES
    }

    pub(crate) fn apply_rule<'a>(
        builder: &mut PreviewBuilder<'a>,
        rule: CollapseRule,
        idx: usize,
        follow: Option<usize>,
    ) -> Result<Option<(PreHirStmt, usize)>, MlilPreviewError> {
        // CollapseRule is already the midend-structuring type (re-export).
        fission_midend_structuring::apply_collapse_rule(builder, rule, idx, follow)
    }

    pub(crate) fn run(
        builder: &mut PreviewBuilder<'_>,
    ) -> Result<Vec<PreHirStmt>, MlilPreviewError> {
        use crate::midend::pass::{
            AnalysisStore, EarlyReturnPass, IrreducibleReductionPass, NirFunc,
            OrphanGotoRepairPass, PassManager, PassRunError, RepeatMode, SeseStructuringPass,
        };

        builder.structuring_start = Some(std::time::Instant::now());
        builder.reset_sese_region_proof_budget();
        builder.reset_structuring_total_work_counter();

        let mut ir = NirFunc::new(builder);
        let mut store = AnalysisStore::new();

        let mut pm = PassManager::new(RepeatMode::Once, 1);
        pm.add_pass(Box::new(EarlyReturnPass));
        pm.add_pass(Box::new(IrreducibleReductionPass));
        pm.add_pass(Box::new(SeseStructuringPass));
        pm.add_pass(Box::new(OrphanGotoRepairPass));

        match pm.run_checked(&mut ir, &mut store) {
            Ok(_) => {
                if let Some(body) = ir.structured_body() {
                    Ok(body.to_vec())
                } else {
                    Err(MlilPreviewError::UnsupportedCfgRegionShape)
                }
            }
            Err(PassRunError::InvariantViolation(report)) => {
                if fission_midend_structuring::structuring_diag_enabled() {
                    eprintln!("[DIAG] structuring invariant violation: {report}");
                }
                Err(MlilPreviewError::IrInvariantViolation)
            }
            Err(PassRunError::PassFailed(err_str)) => Err(parse_preview_error(&err_str)),
        }
    }
}

fn parse_preview_error(s: &str) -> MlilPreviewError {
    if s.contains("supports PE x64 only") {
        MlilPreviewError::UnsupportedArchitecture
    } else if s.contains("unsupported architecture") {
        MlilPreviewError::UnsupportedArchitectureDetailed
    } else if s.contains("unsupported control flow") {
        MlilPreviewError::UnsupportedControlFlow
    } else if s.contains("unsupported branch target") {
        MlilPreviewError::UnsupportedCfgBranchTarget
    } else if s.contains("unsupported region shape") {
        MlilPreviewError::UnsupportedCfgRegionShape
    } else if s.contains("unsupported phi join") {
        MlilPreviewError::UnsupportedCfgPhiJoin
    } else if s.contains("unsupported indirect call region") {
        MlilPreviewError::UnsupportedCfgIndirectCallRegion
    } else if s.contains("value lowering failed") {
        MlilPreviewError::LoweringFailed
    } else if s.contains("not a function") {
        MlilPreviewError::NotAFunctionOrphanBlock
    } else if s.starts_with("unsupported pcode pattern:") {
        let pat = s.trim_start_matches("unsupported pcode pattern:").trim();
        MlilPreviewError::UnsupportedPattern(intern_pattern(pat))
    } else {
        MlilPreviewError::UnsupportedCfgRegionShape
    }
}

/// Most distinct pattern texts [`intern_pattern`] keeps for the process.
const MAX_INTERNED_PATTERNS: usize = 256;

/// The pattern reported once [`MAX_INTERNED_PATTERNS`] texts are kept.
const PATTERN_NOT_RETAINED: &str = "pattern text not retained";

/// One `&'static` copy of a pattern text parsed back from a pass error.
///
/// [`MlilPreviewError::UnsupportedPattern`] holds a `&'static str`, but a pass
/// error reaches this driver only as its `Display` text, so the pattern has to
/// be made `'static` again. Leaking a fresh copy per error lost one string for
/// every function whose structuring failed this way, for instance each
/// discarded join-web rebuild (LeakSanitizer in `fuzz_decompile_raw`, #2163).
/// Passes return `&'static str` literals, so the table holds at most that set;
/// a text past [`MAX_INTERNED_PATTERNS`] (run-time text in a pass message) is
/// reported as [`PATTERN_NOT_RETAINED`] instead of growing the table.
fn intern_pattern(pat: &str) -> &'static str {
    static PATTERNS: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut patterns = PATTERNS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(&kept) = patterns.get(pat) {
        return kept;
    }
    if patterns.len() >= MAX_INTERNED_PATTERNS {
        return PATTERN_NOT_RETAINED;
    }
    let kept: &'static str = Box::leak(pat.to_owned().into_boxed_str());
    patterns.insert(kept);
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collapse_driver_exposes_ghidra_rule_order() {
        let names: Vec<_> = CollapseDriver::active_rules()
            .iter()
            .map(|rule| rule.name())
            .collect();
        assert_eq!(
            names,
            vec![
                "switch",
                "for",
                "do-while",
                "while",
                "infloop-break",
                "infloop",
                "conditional",
                "sequence",
                "unstructured",
            ]
        );
    }

    /// #2163: every failed structuring run that parsed an `unsupported pcode
    /// pattern` error back leaked a new copy of the pattern text. The same
    /// text must come back as the same kept string, not a new allocation.
    #[test]
    fn a_repeated_pattern_error_reuses_one_kept_string() {
        let text = "unsupported pcode pattern: join web rebuild discarded";
        let MlilPreviewError::UnsupportedPattern(first) = parse_preview_error(text) else {
            panic!("not parsed as an unsupported pattern");
        };
        let MlilPreviewError::UnsupportedPattern(second) = parse_preview_error(text) else {
            panic!("not parsed as an unsupported pattern");
        };
        assert_eq!(first, "join web rebuild discarded");
        assert!(
            std::ptr::eq(first, second),
            "a second parse of the same error allocated a new string"
        );
    }
}
