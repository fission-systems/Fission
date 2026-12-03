//! What `fission-plugin-api` reads from this CLI, pinned from this side.
//!
//! <https://github.com/fission-systems/fission-plugin-api> runs IDA / Binary
//! Ninja / Ghidra / angr scripts over Fission by calling
//! `fission_cli --contract v1 list|hex ... --json` and reading the fields
//! below. Its own CI checks them against a pinned Fission release; this test
//! fails first, on the Fission change that would break it. A failure here
//! means: keep the field, or change fission-plugin-api's host
//! (`crates/fission-plugin-host/src/main.rs` there) in step and bump its pin.

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

const A64: &str = "crates/fission-sleigh/testdata/a64_csel_select.so";

fn repo_root() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn contract(args: &[&str]) -> (Option<i32>, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .current_dir(repo_root())
        .args(["--contract", "v1", "--no-db"])
        .args(args)
        .arg("--json")
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let body = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("stdout is not one JSON value ({error}): {stdout}"));
    (output.status.code(), body)
}

/// The envelope fields the host checks before it trusts `data`.
fn assert_envelope(body: &Value, ok: bool) {
    assert_eq!(body["contract"], "fission-cli/1", "{body}");
    assert_eq!(body["ok"], ok, "{body}");
    if ok {
        assert_eq!(body["schema_version"], 1, "{body}");
    }
}

/// A canonical address: lowercase hex, `0x` prefix, no leading zeros. The
/// host round-trips it through `u64` and rejects any other spelling.
fn assert_canonical_address(text: &Value) -> u64 {
    let text = text.as_str().expect("address is a string");
    let digits = text.strip_prefix("0x").expect("0x prefix");
    let value = u64::from_str_radix(digits, 16).expect("hex u64");
    assert_eq!(format!("0x{value:x}"), text, "not canonical");
    value
}

#[test]
fn functions_list_reads_address_name_and_size_from_a_row_array() {
    let (status, body) = contract(&["list", A64]);
    assert_eq!(status, Some(0), "{body}");
    assert_envelope(&body, true);
    let rows = body["data"].as_array().expect("`data` is an array of rows");
    assert!(!rows.is_empty(), "{body}");
    for row in rows {
        assert_canonical_address(&row["address"]);
        assert!(row["name"].is_string(), "{row}");
        assert!(row["size"].is_u64(), "{row}");
    }
}

#[test]
fn memory_read_decodes_bytes_and_checks_length_against_requested() {
    let (status, body) = contract(&["hex", A64, "--addr", "0x10414", "--count", "16"]);
    assert_eq!(status, Some(0), "{body}");
    assert_envelope(&body, true);
    let data = &body["data"];
    assert_eq!(assert_canonical_address(&data["address"]), 0x10414);
    assert_eq!(data["requested"], 16);
    assert_eq!(data["length"], 16);
    let bytes = data["bytes"].as_str().expect("bytes is a hex string");
    assert_eq!(bytes.len(), 32, "two hex digits per byte: {bytes}");
    assert!(
        bytes
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
}

/// The host maps a short read to its `unmapped` error, so a short read must
/// be visible as `length < requested`, never padded.
#[test]
fn a_read_past_the_section_end_is_short_not_padded() {
    let (status, body) = contract(&["hex", A64, "--addr", "0x10414", "--count", "1048576"]);
    assert_eq!(status, Some(0), "{body}");
    let data = &body["data"];
    let length = data["length"].as_u64().expect("length");
    assert!(length < 1_048_576, "{data}");
    assert_eq!(
        data["bytes"].as_str().expect("bytes").len() as u64,
        length * 2
    );
    assert_eq!(body["warnings"][0]["code"], "truncated_at_section_end");
}

#[test]
fn an_unmapped_address_fails_with_a_stable_code() {
    let (status, body) = contract(&["hex", A64, "--addr", "0xffffffffff000000"]);
    assert_eq!(status, Some(3), "{body}");
    assert_envelope(&body, false);
    assert_eq!(body["error"]["code"], "address_unmapped", "{body}");
}
