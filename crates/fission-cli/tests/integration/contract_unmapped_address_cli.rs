//! One condition, one documented code: an address with no stored bytes.
//!
//! `docs/schemas/cli-error-codes.v1.json` (generated from `ERROR_CODES`)
//! documents `address_unmapped`, kind `input`, exit 3, for "the requested
//! address has no stored bytes in any mapped section". Two commands that take
//! an address do not agree on it (#2354):
//!
//! * `hex` raises the typed `AddressUnmapped` marker in process and reports
//!   the documented code;
//! * `disasm` runs its work in a worker child, so the same failure arrives as
//!   the child's message and is classified `unclassified` -- the classifier's
//!   fallback, which is not a registered code -- with kind `failed`, exit 1.
//!
//! This file states the matrix. The `hex` row runs today and is the control:
//! if it ever stops returning the documented code, the table is wrong rather
//! than the `disasm` row being right. The `disasm` row is `#[ignore]`d with
//! the issue number until the marker crosses the child boundary.
//!
//! `decomp` is deliberately absent: it is a batch command whose `data` lists
//! per-item errors, and whether a one-item batch should surface the item's
//! code or `all_items_failed` is a decision for #2354, not something to pin
//! here.

use serde_json::Value;
use std::process::{Command, Output};

/// The ELF fixture the other CLI contract tests use: small, committed, and
/// with a known map, so an address far outside it is unmapped in every build.
const ELF: &str = "crates/fission-dir/testdata/ground_truth_fixture.elf";

/// An address no fixture maps.
const UNMAPPED: &str = "0xffffffffff000000";

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli")
}

fn envelope(output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("stdout is not one JSON value ({error}): {stdout}"))
}

/// The documented outcome: code, kind and exit status together, because a
/// caller branching on the code assumes the kind and the exit status follow.
fn assert_address_unmapped(command: &str, extra: &[&str]) {
    let mut args = vec!["--contract", "v1", command, ELF, "--addr", UNMAPPED];
    args.extend_from_slice(extra);
    args.push("--json");
    let output = cli(&args);
    let body = envelope(&output);
    assert_eq!(
        body["error"]["code"],
        "address_unmapped",
        "{command}: {body} stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(body["error"]["kind"], "input", "{command}: {body}");
    assert_eq!(body["error"]["retryable"], false, "{command}: {body}");
    assert_eq!(body["ok"], false, "{command}: {body}");
    assert_eq!(output.status.code(), Some(3), "{command}: {body}");
}

/// The control: the in-process path already reports the registry's code.
#[test]
fn hex_reports_an_unmapped_address_as_a_documented_input_error() {
    assert_address_unmapped("hex", &["--count", "16"]);
}

/// #2354: the worker-child path must report the same code. It reports the
/// classifier's `unclassified` fallback today, so this fails until the marker
/// crosses the child boundary.
#[test]
#[ignore = "#2354: disasm reports 'unclassified' (exit 1) where the registry documents address_unmapped (exit 3)"]
fn disasm_reports_an_unmapped_address_as_a_documented_input_error() {
    assert_address_unmapped("disasm", &[]);
}
