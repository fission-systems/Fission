//! The MVP's acceptance tests, on a fixture built from source in this crate
//! (`testdata/src/planted.c`, rebuilt by `testdata/src/build.sh`).
//!
//! The fixture hides a write to an unmapped address behind a four-byte
//! magic checked one byte at a time. Every number below is an execution or
//! instruction budget; none is wall-clock time.

use fission_fuzz::{ArgSpec, CrashKind, Feedback, FuzzConfig, HarnessSpec, ProgramInput, fuzz};
use std::path::PathBuf;

/// `parse` and the faulting store in it (`movl $0xdead,(%rax)`), from the
/// fixture's symbol table and disassembly.
const PARSE: u64 = 0x401000;
const PLANTED_STORE: u64 = 0x401041;
/// Search executions both harnesses get. The coverage-guided runs below
/// find the bug in a small fraction of this; a random input matches the
/// magic with probability 2^-32 per try.
const BUDGET: u64 = 20_000;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/planted_x64.elf")
}

fn config(feedback: Feedback) -> FuzzConfig {
    FuzzConfig {
        seed: 1,
        max_execs: BUDGET,
        max_inst_per_exec: 10_000,
        max_input_len: 64,
        feedback,
        stop_on_crash: true,
        minimize_execs: 512,
        ..FuzzConfig::default()
    }
}

fn function_harness() -> HarnessSpec {
    HarnessSpec::Function {
        address: PARSE,
        args: vec![ArgSpec::InputPtr, ArgSpec::InputLen],
    }
}

fn program_harness() -> HarnessSpec {
    HarnessSpec::Program {
        input: ProgramInput::Stdin,
        args: Vec::new(),
    }
}

fn assert_found_the_planted_bug(report: &fission_fuzz::FuzzReport) {
    let crash = report
        .crashes
        .first()
        .unwrap_or_else(|| panic!("no crash in {} execs: {report:#?}", report.execs));
    assert_eq!(crash.kind, CrashKind::MemoryFault);
    assert_eq!(crash.pc, format!("0x{PLANTED_STORE:x}"));
    assert!(crash.reproduced, "the minimized input crashes on replay");
    assert_eq!(crash.fault.address.as_deref(), Some("0x10"));
    assert_eq!(crash.fault.access, Some("write"));
    // Minimization strips everything but the magic.
    assert_eq!(
        crash.minimized.hex, "465a217f",
        "minimized: {:?}",
        crash.minimized
    );
    assert!(crash.pc_trace.last().is_some());
}

#[test]
fn the_function_harness_finds_the_planted_bug() {
    let report = fuzz(
        &fixture(),
        function_harness(),
        &config(Feedback::Coverage),
        None,
    )
    .expect("fuzz run");
    assert_found_the_planted_bug(&report);
}

#[test]
fn the_program_harness_finds_the_planted_bug_through_stdin() {
    let report = fuzz(
        &fixture(),
        program_harness(),
        &config(Feedback::Coverage),
        None,
    )
    .expect("fuzz run");
    assert_found_the_planted_bug(&report);
}

#[test]
fn the_same_seed_gives_the_same_corpus_and_crashes() {
    let run = |seed: u64| {
        let dir = std::env::temp_dir().join(format!(
            "fission-fuzz-determinism-{}-{seed}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = FuzzConfig {
            seed,
            max_execs: 3_000,
            stop_on_crash: false,
            ..config(Feedback::Coverage)
        };
        let report = fuzz(&fixture(), function_harness(), &cfg, Some(&dir)).expect("fuzz run");
        let mut corpus: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir.join("corpus"))
            .expect("corpus dir")
            .map(|e| {
                let e = e.expect("entry");
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read(e.path()).expect("read"),
                )
            })
            .collect();
        corpus.sort();
        let _ = std::fs::remove_dir_all(&dir);
        let mut value = serde_json::to_value(&report).expect("json");
        // The one field that is measured rather than decided.
        value.as_object_mut().expect("object").remove("timing");
        for crash in value["crashes"].as_array_mut().expect("crashes") {
            crash.as_object_mut().expect("crash").remove("input");
            crash.as_object_mut().expect("crash").remove("minimized");
        }
        (value, corpus, report)
    };
    let (a, corpus_a, report_a) = run(7);
    let (b, corpus_b, report_b) = run(7);
    assert_eq!(a, b, "same seed, same report");
    assert_eq!(corpus_a, corpus_b, "same seed, same corpus");
    let crashes = |r: &fission_fuzz::FuzzReport| {
        r.crashes
            .iter()
            .map(|c| (c.input.hex.clone(), c.minimized.hex.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(crashes(&report_a), crashes(&report_b), "same crash inputs");
    assert!(corpus_a.len() > 1, "the run grew a corpus");
}

/// Coverage feedback is what finds the bug: the same budget without it --
/// mutating the seeds only (with the cmp-log stage still on), or uniform
/// random inputs -- finds nothing. The magic is four bytes compared one at a
/// time; cmp-log on the seed supplies the first, and only an input admitted
/// for reaching the next comparison can supply the rest.
#[test]
fn without_coverage_feedback_the_same_budget_finds_nothing() {
    let guided = fuzz(
        &fixture(),
        function_harness(),
        &config(Feedback::Coverage),
        None,
    )
    .expect("guided run");
    assert_found_the_planted_bug(&guided);
    for baseline in [Feedback::None, Feedback::Random] {
        let report =
            fuzz(&fixture(), function_harness(), &config(baseline), None).expect("baseline run");
        assert_eq!(
            report.execs,
            BUDGET + 1,
            "{baseline:?} spent the whole budget"
        );
        assert!(
            report.crashes.is_empty(),
            "{baseline:?} found {:?}",
            report.crashes
        );
        assert!(report.coverage.edges < guided.coverage.edges);
    }
}

/// And at this budget, edge feedback alone does not get through the magic
/// either: each byte is a 1-in-256 guess at one of its positions. The
/// cmp-log stage reads the expected byte off the comparison.
#[test]
fn coverage_without_cmplog_does_not_find_the_magic_at_this_budget() {
    let cfg = FuzzConfig {
        cmplog: false,
        ..config(Feedback::Coverage)
    };
    let report = fuzz(&fixture(), function_harness(), &cfg, None).expect("fuzz run");
    assert!(report.crashes.is_empty(), "found {:?}", report.crashes);
    assert_eq!(report.cmplog_execs, 0);
    let guided = fuzz(
        &fixture(),
        function_harness(),
        &config(Feedback::Coverage),
        None,
    )
    .expect("guided run");
    assert!(guided.cmplog_execs > 0);
}
