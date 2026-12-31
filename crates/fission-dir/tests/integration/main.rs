//! The crate's integration tests, one module per former test binary.
//!
//! Every `tests/*.rs` file used to be its own test binary, each linked
//! against the whole dependency graph. Linking them one by one was most of a
//! test build's time and disk (docs/BUILD_PERFORMANCE.md). A test's name is
//! now `<file>::<test>` in the binary `integration`; nextest still runs each
//! test in a process of its own.
//!
//! A new file here must be declared below; `every_file_is_a_module` fails
//! when one is not, so a test cannot be silently left out.

mod ground_truth_admissibility;
mod ground_truth_calls;
mod ground_truth_fixture_regressions;
mod ground_truth_initial_state;
mod ground_truth_memory;
mod ground_truth_pie;
mod ground_truth_return_address_thunk;
mod ground_truth_return_pair;
mod ground_truth_return_width;
mod ground_truth_stub_arity;
mod ground_truth_undefined;
mod ground_truth_unhandled_userop;
mod incomplete_lift;
mod metamorphic_relations;
mod mutation_kill_rate;
mod oracle_calibration;
mod oracle_cross_check;
mod phase0_decompile;
mod phase1_diff;
mod phase2_corpus_ground_truth;
mod phase2_ground_truth;
mod phase3_symbolic;
mod subword_zext_identity;
mod symbolic_calls;
mod symbolic_intrinsics;
mod symbolic_memory;
mod symbolic_path_coverage;
mod unanswered_result;

#[test]
fn every_file_is_a_module() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    let declared = include_str!("main.rs");
    let mut missing = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("read tests/integration") {
        let path = entry.expect("directory entry").path();
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if path.extension().is_some_and(|e| e == "rs")
            && stem != "main"
            && !declared.contains(&format!("\nmod {stem};\n"))
        {
            missing.push(stem.to_string());
        }
    }
    assert!(
        missing.is_empty(),
        "tests/integration files not declared in main.rs: {missing:?}"
    );
}
