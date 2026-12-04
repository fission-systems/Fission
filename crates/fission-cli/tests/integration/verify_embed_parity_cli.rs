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

fn cli(flags: &[&str]) -> Value {
    let address = format!("0x{SUM_BYTES:x}");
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

#[test]
fn a_batch_flag_is_refused_by_the_command_line_parser() {
    let bytes = std::fs::read(GROUND_TRUTH).expect("read fixture");
    let program = Program::load(bytes, GROUND_TRUTH).expect("load fixture");
    let err = program
        .verify(SUM_BYTES, &["--all".to_string()])
        .expect_err("--all conflicts with --addr");
    assert!(err.to_string().contains("--all"), "{err}");
}
