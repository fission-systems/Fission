//! `fuzz --file` on a PE: the input reaches the guest as the contents of a
//! file it opens with `CreateFileA` and reads with `ReadFile`, through the
//! Windows HLE's VFS-backed file handles.
//!
//! The fixture is `planted.c` built with `FISSION_FUZZ_INPUT_FILE` set to
//! `input.bin` (`testdata/src/build.sh`): the same planted bug as
//! `planted_x64.exe`, at the same addresses, read from that file instead of
//! standard input. Every number below is an execution or instruction
//! budget; none is wall-clock time.

use fission_fuzz::{CrashKind, Feedback, FuzzConfig, HarnessSpec, ProgramInput, fuzz};
use std::path::PathBuf;

const FIXTURE: &str = "planted_file_x64.exe";
/// The file the fixture opens.
const INPUT_FILE: &str = "input.bin";
/// `movl $0xdead,(%rax)` in `parse`, from the disassembly.
const PLANTED_STORE: &str = "0x14000103a";
const BUDGET: u64 = 20_000;

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(FIXTURE)
}

fn config() -> FuzzConfig {
    FuzzConfig {
        seed: 1,
        max_execs: BUDGET,
        max_inst_per_exec: 10_000,
        max_input_len: 64,
        feedback: Feedback::Coverage,
        stop_on_crash: true,
        minimize_execs: 512,
        ..FuzzConfig::default()
    }
}

fn program(input: ProgramInput) -> HarnessSpec {
    HarnessSpec::Program {
        input,
        args: Vec::new(),
    }
}

#[test]
fn the_program_harness_finds_the_planted_bug_through_a_file() {
    let report = fuzz(
        &path(),
        program(ProgramInput::File(INPUT_FILE.into())),
        &config(),
        None,
    )
    .expect("fuzz run");
    let crash = report
        .crashes
        .first()
        .unwrap_or_else(|| panic!("no crash in {} execs: {report:#?}", report.execs));
    assert_eq!(crash.kind, CrashKind::MemoryFault);
    assert_eq!(crash.pc, PLANTED_STORE);
    assert!(crash.reproduced, "the minimized input crashes on replay");
    assert_eq!(crash.fault.address.as_deref(), Some("0x10"));
    assert_eq!(crash.fault.access, Some("write"));
    assert_eq!(crash.minimized.hex, "465a217f");
    assert!(report.emulator_stops.is_empty(), "{report:#?}");
}

/// Negative controls: the input has to reach the guest through the file it
/// opens. On standard input, or under another name, `CreateFileA` fails,
/// the fixture parses an empty buffer every time, and the same budget finds
/// nothing and no new edge.
#[test]
fn the_input_elsewhere_reaches_nothing() {
    for input in [ProgramInput::Stdin, ProgramInput::File("other.bin".into())] {
        let report = fuzz(&path(), program(input.clone()), &config(), None).expect("fuzz run");
        assert!(report.crashes.is_empty(), "{input:?}: {report:#?}");
        // The whole budget, plus the seed run.
        assert_eq!(report.execs, BUDGET + 1, "{input:?}");
        assert_eq!(report.timeouts, 0, "{input:?}");
        assert!(report.emulator_stops.is_empty(), "{input:?}: {report:#?}");
        assert_eq!(report.corpus.entries, 1, "{input:?}: {report:#?}");
    }
}
