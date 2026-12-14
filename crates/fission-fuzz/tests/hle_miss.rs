//! An execution that called a function the emulator does not model is not
//! evidence about the target. The HLE answers such a call with a synthetic
//! 0, and whatever follows -- a crash, a hang, an exit -- may be that
//! answer's doing. The fixture (`testdata/src/hle_miss.S`) calls an import
//! no HLE models and stores through the 0 it gets back: on hardware, with
//! the real library, it would not fault. Every number below is an
//! execution or instruction budget, not time.

use fission_fuzz::harness::{ExecStatus, FuzzTarget, Harness, HarnessOptions};
use fission_fuzz::{Feedback, FuzzConfig, HarnessSpec, ProgramInput, fuzz};
use std::path::PathBuf;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/hle_miss_x64.elf")
}

fn config() -> FuzzConfig {
    FuzzConfig {
        seed: 1,
        max_execs: 50,
        max_inst_per_exec: 10_000,
        max_input_len: 16,
        feedback: Feedback::Coverage,
        stop_on_crash: true,
        ..FuzzConfig::default()
    }
}

#[test]
fn a_crash_after_an_unmodelled_call_is_an_emulator_stop_not_a_finding() {
    let report = fuzz(
        &fixture(),
        HarnessSpec::Program {
            input: ProgramInput::Stdin,
            args: Vec::new(),
        },
        &config(),
        None,
    )
    .expect("fuzz run");
    assert!(report.crashes.is_empty(), "found {:?}", report.crashes);
    assert_eq!(
        report.emulator_stops.len(),
        1,
        "{:?}",
        report.emulator_stops
    );
    let (reason, count) = report.emulator_stops.iter().next().expect("one stop");
    assert!(
        reason.contains("fission_fuzz_unmodelled"),
        "names the call: {reason}"
    );
    // Every execution made the call: none is a crash or a timeout, and the
    // stops account for the search (the cmp-log stage's recording run is
    // counted in `execs` but not recorded).
    assert_eq!(report.timeouts, 0);
    assert!(
        *count >= report.execs - report.cmplog_execs,
        "{count} of {}",
        report.execs
    );
}

/// The classification is per execution: the status a single run gets.
#[test]
fn the_status_names_the_unmodelled_call() {
    let spec = HarnessSpec::Program {
        input: ProgramInput::Stdin,
        args: Vec::new(),
    };
    let mut harness =
        Harness::build(&fixture(), spec, &HarnessOptions::default()).expect("harness");
    match harness.exec(b"x").expect("exec") {
        ExecStatus::EmulatorStop(reason) => {
            assert!(reason.contains("fission_fuzz_unmodelled"), "{reason}");
        }
        other => panic!("expected an emulator stop, got {other:?}"),
    }
}
