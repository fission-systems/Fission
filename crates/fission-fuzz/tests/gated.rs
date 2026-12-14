//! The harder fixture (`testdata/src/gated.c`): two 32-bit magics compared
//! as whole words and a checksum over the input's body, also one word. No
//! partial match opens an edge, so edge coverage alone has nothing to climb;
//! these tests measure the input-to-state (cmp-log) stage apart from havoc.
//! Every number below is an execution or instruction budget, not time.

use fission_fuzz::{
    ArgSpec, CrashKind, Feedback, FuzzConfig, FuzzReport, HarnessSpec, ProgramInput, fuzz,
};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug)]
struct Fixture {
    file: &'static str,
    parse: u64,
    planted_store: u64,
}

const X86_64: Fixture = Fixture {
    file: "gated_x64.elf",
    parse: 0x401000,
    // movl $0xdead,(%rax)
    planted_store: 0x40105c,
};

const AARCH64: Fixture = Fixture {
    file: "gated_aarch64.elf",
    parse: 0x210158,
    // str w9, [x8]
    planted_store: 0x2101cc,
};

const FIXTURES: [Fixture; 2] = [X86_64, AARCH64];
const BUDGET: u64 = 20_000;

/// What `parse` checks bytes 4..8 against.
fn body_checksum(body: &[u8]) -> u32 {
    body.iter().fold(0u32, |sum, &b| {
        sum.wrapping_mul(31).wrapping_add(u32::from(b))
    })
}

fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The three gates, checked on the bytes themselves.
fn passes_every_gate(input: &[u8]) -> bool {
    input.len() >= 12
        && input[..4] == *b"FZ!\x7f"
        && input[8..12] == *b"BUG!"
        && input[4..8] == body_checksum(&input[8..]).to_le_bytes()
}

fn path(fixture: Fixture) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(fixture.file)
}

fn config(feedback: Feedback, cmplog: bool) -> FuzzConfig {
    FuzzConfig {
        seed: 1,
        max_execs: BUDGET,
        max_inst_per_exec: 10_000,
        max_input_len: 64,
        feedback,
        cmplog,
        stop_on_crash: true,
        minimize_execs: 512,
        ..FuzzConfig::default()
    }
}

fn function_harness(fixture: Fixture) -> HarnessSpec {
    HarnessSpec::Function {
        address: fixture.parse,
        args: vec![ArgSpec::InputPtr, ArgSpec::InputLen],
    }
}

fn run(fixture: Fixture, harness: HarnessSpec, feedback: Feedback, cmplog: bool) -> FuzzReport {
    fuzz(&path(fixture), harness, &config(feedback, cmplog), None).expect("fuzz run")
}

fn assert_found_the_planted_bug(fixture: Fixture, report: &FuzzReport) {
    let crash = report.crashes.first().unwrap_or_else(|| {
        panic!(
            "{}: no crash in {} execs: {report:#?}",
            fixture.file, report.execs
        )
    });
    assert_eq!(crash.kind, CrashKind::MemoryFault, "{}", fixture.file);
    assert_eq!(
        crash.pc,
        format!("0x{:x}", fixture.planted_store),
        "{}",
        fixture.file
    );
    assert!(crash.reproduced, "the minimized input crashes on replay");
    assert_eq!(crash.fault.address.as_deref(), Some("0x10"));
    assert_eq!(crash.fault.access, Some("write"));
    let minimized = decode_hex(&crash.minimized.hex);
    assert!(
        passes_every_gate(&minimized),
        "minimized: {:?}",
        crash.minimized
    );
    // The minimizer keeps whatever removal still crashes; the checksum ties
    // the body's length to bytes 4..8, so no single removal keeps it and the
    // result can stop above the 12-byte minimum.
    assert!(minimized.len() <= decode_hex(&crash.input.hex).len());
}

#[test]
fn the_checksum_the_tests_check_is_the_one_the_fixture_computes() {
    // "FZ!\x7f", sum("BUG!") = 0x001f484d little-endian, "BUG!": the 12-byte
    // input, from the fixture's disassembly (`sum * 31 + byte`).
    assert_eq!(body_checksum(b"BUG!"), 0x001f_484d);
    assert!(passes_every_gate(&decode_hex("465a217f4d481f0042554721")));
    assert!(!passes_every_gate(&decode_hex("465a217f4d481f0042554722")));
}

/// Coverage with the input-to-state stage gets through all three gates --
/// through the function harness and through the whole program's stdin.
#[test]
fn coverage_with_cmplog_gets_through_word_magics_and_a_checksum() {
    for fixture in FIXTURES {
        let report = run(fixture, function_harness(fixture), Feedback::Coverage, true);
        assert_found_the_planted_bug(fixture, &report);
        let report = run(
            fixture,
            HarnessSpec::Program {
                input: ProgramInput::Stdin,
                args: Vec::new(),
            },
            Feedback::Coverage,
            true,
        );
        assert_found_the_planted_bug(fixture, &report);
    }
}

/// Without that stage nothing gets past the first word: coverage feedback
/// with havoc alone, the seeds mutated without feedback, and uniform random
/// inputs all spend the whole budget at the first gate. On planted.c, whose
/// magic is checked a byte at a time, coverage without cmp-log at least
/// climbs the bytes; here there are no bytes to climb.
#[test]
fn without_cmplog_nothing_passes_the_first_word() {
    for fixture in FIXTURES {
        let guided = run(fixture, function_harness(fixture), Feedback::Coverage, true);
        for (feedback, cmplog) in [
            (Feedback::Coverage, false),
            (Feedback::None, false),
            (Feedback::Random, false),
        ] {
            let report = run(fixture, function_harness(fixture), feedback, cmplog);
            assert_eq!(
                report.execs,
                BUDGET + 1,
                "{feedback:?} spent the whole budget"
            );
            assert!(
                report.crashes.is_empty(),
                "{feedback:?} found {:?}",
                report.crashes
            );
            assert_eq!(report.cmplog_execs, 0);
            assert!(report.coverage.edges < guided.coverage.edges);
        }
    }
}

/// And the stage needs coverage feedback to chain: with cmp-log on but no
/// feedback, it runs on the seeds only, and the input that passes the first
/// word is never admitted for the stage to read the second off.
#[test]
fn cmplog_without_coverage_feedback_stops_at_the_first_gate() {
    for fixture in FIXTURES {
        let report = run(fixture, function_harness(fixture), Feedback::None, true);
        assert_eq!(report.execs, BUDGET + 1, "spent the whole budget");
        assert!(report.crashes.is_empty(), "found {:?}", report.crashes);
        assert!(report.cmplog_execs > 0, "the stage ran on the seeds");
    }
}
