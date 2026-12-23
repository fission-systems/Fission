//! Regressions in the substrate's typed contracts.

use fission_midend_core::ir::{CallEffectSummarySource, NirCallEffectSummary};

fn may_exit_from(source: Option<CallEffectSummarySource>) -> NirCallEffectSummary {
    NirCallEffectSummary {
        may_exit: Some(true),
        source,
        ..Default::default()
    }
}

/// `may_exit` proves a callee never returns only when a no-return analysis
/// set it. A callee preview sets it for any operation it cannot see through,
/// which means "might not return"; treating that as a proof let the `else`
/// unwrap run an arm's tail after a call that returns.
#[test]
fn only_a_no_return_source_proves_a_callee_never_returns() {
    use CallEffectSummarySource::*;
    for source in [GhidraNoReturnData, TransitiveNoReturnAnalysis] {
        assert!(may_exit_from(Some(source)).proves_no_return(), "{source:?}");
    }
    for source in [
        CallTargetRef,
        ImportSignature,
        FactStore,
        PreviewCalleeAnalysis,
    ] {
        assert!(
            !may_exit_from(Some(source)).proves_no_return(),
            "{source:?}"
        );
    }
    assert!(!may_exit_from(None).proves_no_return(), "no source");
    let returns = NirCallEffectSummary {
        may_exit: Some(false),
        source: Some(TransitiveNoReturnAnalysis),
        ..Default::default()
    };
    assert!(!returns.proves_no_return(), "may_exit = false");
}
