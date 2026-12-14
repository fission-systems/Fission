//! The embedder's `verify` (`embed::Program::verify`, which the wasm module's
//! `verify` op calls) prints what `fission_cli verify --addr ... --json`
//! prints, field for field: both build the object with the same function
//! from a binary loaded the same way, and the ground-truth runs draw their
//! states from the same seed.
use fission_cli::cli::oneshot::embed::Program;
use serde_json::Value;
use std::process::Command;

const GROUND_TRUTH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-dir/testdata/ground_truth_fixture.elf"
);

/// `sum_bytes(buf, n)`: a loop over a buffer (see `ground_truth_fixture.c`).
const SUM_BYTES: u64 = 0x201470;
/// `pick(b, x)`: one branch.
const PICK: u64 = 0x2014e0;

fn cli(flags: &[&str]) -> Value {
    cli_at(SUM_BYTES, flags)
}

fn cli_at(function: u64, flags: &[&str]) -> Value {
    let address = format!("0x{function:x}");
    let mut argv = vec!["verify", GROUND_TRUTH, "--addr", address.as_str(), "--json"];
    argv.extend(flags);
    let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(&argv)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli");
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice(&out.stdout).expect("json")
}

#[test]
fn the_embedded_verify_reports_what_the_command_prints() {
    let bytes = std::fs::read(GROUND_TRUTH).expect("read fixture");
    let program = Program::load(bytes, GROUND_TRUTH).expect("load fixture");
    let flags = ["--name", "sum_bytes", "--runs", "16"];
    let embedded = program
        .verify(
            SUM_BYTES,
            &flags.iter().map(|f| f.to_string()).collect::<Vec<_>>(),
        )
        .expect("verify");
    let printed = cli(&flags);
    assert_eq!(embedded, printed);
    // Not two empty objects agreeing: the ground-truth tier ran.
    let ground_truth = &embedded["tiers"]["ground_truth"];
    assert!(ground_truth["category"].is_string(), "{embedded}");
    assert_eq!(embedded["seed"], printed["seed"]);
}

/// `Program` keeps the parsed binary, its facts and the emulator harness
/// between `verify` calls. Kept state must not show: every call, in any
/// order and after a call with another `--max-inst`, still prints what a
/// fresh `fission_cli verify` prints for that function.
#[test]
fn repeated_verifies_through_one_program_match_fresh_commands() {
    let bytes = std::fs::read(GROUND_TRUTH).expect("read fixture");
    let program = Program::load(bytes, GROUND_TRUTH).expect("load fixture");
    // `--max-inst 30` cuts sum_bytes's loop short: 4 runs checked, not 14,
    // so a harness kept from the call before must not answer for it.
    let calls: [(u64, &str, &str); 5] = [
        (PICK, "pick", "40000"),
        (SUM_BYTES, "sum_bytes", "40000"),
        (SUM_BYTES, "sum_bytes", "30"),
        (SUM_BYTES, "sum_bytes", "40000"),
        (PICK, "pick", "40000"),
    ];
    for (address, name, max_inst) in calls {
        let flags = [
            "--name",
            name,
            "--runs",
            "16",
            "--seed",
            "99",
            "--max-inst",
            max_inst,
        ];
        let embedded = program
            .verify(
                address,
                &flags.iter().map(|f| f.to_string()).collect::<Vec<_>>(),
            )
            .expect("verify");
        let printed = cli_at(address, &flags);
        assert_eq!(embedded, printed, "{name} --max-inst {max_inst}");
        let ground_truth = &embedded["tiers"]["ground_truth"];
        assert!(
            ground_truth["checked"].as_u64().is_some_and(|n| n > 0),
            "{name}: the ground-truth tier checked no run: {embedded}"
        );
    }
}

#[test]
fn a_batch_flag_is_refused_by_the_command_line_parser() {
    let bytes = std::fs::read(GROUND_TRUTH).expect("read fixture");
    let program = Program::load(bytes, GROUND_TRUTH).expect("load fixture");
    let err = program
        .verify(SUM_BYTES, &["--all".to_string()])
        .expect_err("--all conflicts with --addr");
    assert!(err.to_string().contains("--all"), "{err}");
}
