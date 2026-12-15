// SPDX-License-Identifier: Apache-2.0
//! A start that only a scan names is not evidence about the code (#1549).
//!
//! `x64_static_printf_malloc.elf` has a dozen "functions" discovery inferred
//! from a scan alone that sit inside another function: entered mid-way, they
//! read the enclosing function's frame as hundreds of parameters, and every
//! difference there is the start's. `verify` reports those as suspects, so a
//! divergence is only ever claimed for code whose entry something proves.
//!
//! `either` in `return_width_x64_o2.elf` is a real divergence (its `_Bool`
//! return is printed as `int`, #2073); it stands in for any differing body.

use super::ground_truth_return_width::{RUNS, check_grounded};
use fission_dir::report::VerifyOutcome;
use fission_dir::{GroundTruthReport, WitnessKind};

const FIXTURE: &str = "return_width_x64_o2.elf";

fn either(unproven: bool) -> GroundTruthReport {
    check_grounded(
        FIXTURE,
        "either",
        RUNS,
        |_| {},
        |g| g.with_entry_unproven(unproven),
    )
}

#[test]
fn a_difference_at_a_start_nothing_proves_is_a_suspect() {
    let report = either(true);
    match &report.outcome {
        VerifyOutcome::Suspect(suspects) => {
            assert!(!suspects.is_empty());
            assert!(
                suspects.iter().all(|s| s
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.contains("entry not proven"))),
                "{suspects:?}"
            );
        }
        other => panic!("expected a suspect, got {other:?}"),
    }
    assert!(
        report
            .witnesses
            .iter()
            .all(|w| w.kind != WitnessKind::Divergence),
        "no witness may still claim a divergence"
    );
    assert!(
        report
            .witnesses
            .iter()
            .any(|w| w.kind == WitnessKind::Suspect),
        "the differing runs stay visible as suspects"
    );
}

#[test]
fn the_same_difference_at_a_proven_start_is_a_divergence() {
    match either(false).outcome {
        VerifyOutcome::Diverged(_) => {}
        other => panic!("expected a divergence, got {other:?}"),
    }
}
