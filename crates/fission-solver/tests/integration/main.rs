//! The crate's integration tests, one module per former test binary.
//!
//! Every `tests/*.rs` file used to be its own test binary, each linked
//! against the whole dependency graph. Linking them one by one was most of a
//! test build's time and disk (docs/BUILD_PERFORMANCE.md). A test's name is
//! now `<file>::<test>` in the binary `integration`; nextest still runs each
//! test in a process of its own.
//!
//! Kept as binaries of their own: `differential` (the z3 oracle) and
//! `roundtrip` (`FISSION_SOLVER_RECORD`).
//! Each is run by name (`--test`), installs a global allocator, or changes
//! the process environment in a way other tests must not share.
//!
//! A new file here must be declared below; `every_file_is_a_module` fails
//! when one is not, so a test cannot be silently left out.

mod adaptive_lowering;
mod affine_lowering_equivalence;
mod aig_cnf;
mod arith;
mod arith_uninterpreted_functions;
mod array_element_sorts;
mod array_sort_contract;
mod assertion_store_consistency;
mod bit_width_contract;
mod command_gaps;
mod conflict_budget;
mod constructor_folds;
mod dag_lowering_bounds;
mod dag_lowering_review_fixes;
mod drat_checker_contract;
mod equation_solving;
mod folding_agrees_with_lowering;
mod fp_const_folding_semantics;
mod fp_extended80;
mod fp_extended_formats;
mod fp_min_max_round_to_integral;
mod fp_real_literals;
mod fp_rem;
mod fp_symbolic_arithmetic;
mod fp_symbolic_predicates;
mod fp_to_ieee_bv;
mod incremental;
mod issue_regressions;
mod known_bits;
mod oracle_scope_identity;
mod output_commands;
mod preprocess_equivalence;
mod range;
mod real_terms;
mod sat_against_brute_force;
mod sat_core_bruteforce;
mod sat_refutation_proof;
mod simd_symbolic;
mod smtlib_compat;
mod smtlib_parametric_sorts;
mod smtlib_rejection;
mod smtlib_round_trip;
mod solver_queries;
mod sort_identity_validation;
mod soundness_probe;
mod theory_lemma_regressions;
mod uninterpreted_array_functions;
mod uninterpreted_functions;
mod uninterpreted_sorts;
mod unsat_cores;
mod validation_budget_follows_lowering_budget;
mod validation_reference_model;
mod wide_bitvectors;
mod word_simplify;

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
