//! The embedder's `verify` is the CLI's `verify`: for the same function and
//! the same `--runs`/`--seed`/`--max-inst`, `Program::verify_ground_truth`
//! (what the `fission-wasm` module answers a `verify` request with) returns
//! exactly the object `fission_cli verify --tier ground-truth --json`
//! prints, run accounting included. Runs the checked-in fixture only.
use fission_cli::cli::oneshot::embed::{Program, VerifyOptions};
use serde_json::Value;
use std::process::Command;

const GROUND_TRUTH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-dir/testdata/ground_truth_fixture.elf"
);

/// `pick(b, x)` and `sum_bytes(buf, n)` (see `ground_truth_fixture.c`): a
/// two-path leaf and a loop over a pointer argument.
const FUNCTIONS: &[(u64, &str)] = &[(0x2014e0, "pick"), (0x201470, "sum_bytes")];

const OPTIONS: VerifyOptions = VerifyOptions {
    runs: 24,
    seed: 7,
    max_inst: 200_000,
};

fn cli_verify(address: u64, name: &str) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args([
            "verify",
            GROUND_TRUTH,
            "--addr",
            &format!("0x{address:x}"),
            "--name",
            name,
            "--tier",
            "ground-truth",
            "--runs",
            &OPTIONS.runs.to_string(),
            "--seed",
            &OPTIONS.seed.to_string(),
            "--max-inst",
            &OPTIONS.max_inst.to_string(),
            "--json",
        ])
        .output()
        .expect("run fission_cli");
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice(&out.stdout).expect("json")
}

#[test]
fn embedded_verify_answers_what_the_cli_prints() {
    let bytes = std::fs::read(GROUND_TRUTH).expect("fixture");
    let mut program = Program::load(bytes, GROUND_TRUTH).expect("load");
    // Twice through one `Program`: the second call reuses the emulator the
    // first one built, and must still match a fresh CLI process.
    for _ in 0..2 {
        for &(address, name) in FUNCTIONS {
            let embedded = program
                .verify_ground_truth(address, Some(name), OPTIONS)
                .expect("embedded verify");
            let printed = cli_verify(address, name);
            assert_eq!(embedded, printed, "{name}");
            let tier = &embedded["tiers"]["ground_truth"];
            assert_eq!(
                tier["denominators"]["planned_runs"], OPTIONS.runs as u64,
                "{tier}"
            );
            assert!(tier["denominators"]["checked_runs"].is_u64(), "{tier}");
        }
    }
}
