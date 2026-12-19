//! `decomp` JSON answers the address the caller requested.
//!
//! A request can name an address that resolves to a function entry at a
//! different address: an ARM Thumb symbol carries bit 0 in its caller-facing
//! address, and an interior address belongs to the function covering it. The
//! row's `address` must stay the requested identity (so batch callers such as
//! FreshBench can match answers to requests), while `canonical_address`
//! reports the resolved function entry when the two differ. Exact entry
//! requests keep their existing row shape.
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-loader/fixtures/arm_mixed_mode.elf")
        .to_string_lossy()
        .into_owned()
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .env("FISSION_BENCHMARK_NO_CACHE", "1")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli")
}

fn decomp_rows(args: &[&str]) -> Vec<Value> {
    let output = run(args);
    assert!(
        output.status.success(),
        "decomp failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("decomp --json is a JSON array")
}

fn row<'a>(rows: &'a [Value], address: &str) -> &'a Value {
    rows.iter()
        .find(|row| row["address"] == address)
        .unwrap_or_else(|| panic!("no row for requested address {address}: {rows:?}"))
}

#[test]
fn mixed_batch_preserves_each_requested_address_and_reports_the_canonical_entry() {
    let fixture = fixture();
    let dir = fission_util::tempdir::tempdir().expect("temp dir");
    let list = dir.path().join("addresses.txt");
    std::fs::write(&list, "0x20140\n0x20189\n0x20188\n0x201d1\n0x201f5\n")
        .expect("write addresses");
    let rows = decomp_rows(&[
        "--no-db",
        "decomp",
        &fixture,
        "--addresses-file",
        list.to_str().expect("utf-8 path"),
        "--json",
        "--no-warnings",
    ]);
    assert_eq!(rows.len(), 5, "{rows:?}");
    let mut addresses: Vec<&str> = rows
        .iter()
        .map(|row| row["address"].as_str().expect("address"))
        .collect();
    addresses.sort_unstable();
    assert_eq!(
        addresses,
        ["0x20140", "0x20188", "0x20189", "0x201d1", "0x201f5"]
    );

    let arm = row(&rows, "0x20140");
    assert_eq!(arm["name"], "arm_a");
    assert!(arm.get("canonical_address").is_none(), "{arm}");

    let thumb_odd = row(&rows, "0x20189");
    let thumb_even = row(&rows, "0x20188");
    assert_eq!(thumb_odd["name"], "thumb_a");
    assert_eq!(thumb_odd["canonical_address"], "0x20188");
    assert_eq!(thumb_even["name"], "thumb_a");
    assert!(
        thumb_even.get("canonical_address").is_none(),
        "{thumb_even}"
    );
    assert_eq!(thumb_odd["code"], thumb_even["code"]);
    assert!(
        thumb_odd["code"]
            .as_str()
            .is_some_and(|code| !code.is_empty())
    );

    let thumb_b = row(&rows, "0x201d1");
    assert_eq!(thumb_b["name"], "thumb_b");
    assert_eq!(thumb_b["canonical_address"], "0x201d0");

    let thumb_c = row(&rows, "0x201f5");
    assert_eq!(thumb_c["name"], "thumb_c");
    assert_eq!(thumb_c["canonical_address"], "0x201f4");
}

#[test]
fn single_address_json_preserves_a_thumb_request_address() {
    let fixture = fixture();
    let rows = decomp_rows(&[
        "--no-db",
        "decomp",
        &fixture,
        "--addr",
        "0x201f5",
        "--json",
        "--no-warnings",
    ]);
    assert_eq!(rows.len(), 1, "{rows:?}");
    let thumb = &rows[0];
    assert_eq!(thumb["address"], "0x201f5");
    assert_eq!(thumb["canonical_address"], "0x201f4");
    assert_eq!(thumb["name"], "thumb_c");
    assert!(thumb.get("error").is_none(), "{thumb}");

    // An exact entry request keeps the historical row shape unchanged.
    let exact = decomp_rows(&[
        "--no-db",
        "decomp",
        &fixture,
        "--addr",
        "0x20140",
        "--json",
        "--no-warnings",
    ]);
    assert_eq!(exact.len(), 1, "{exact:?}");
    assert_eq!(exact[0]["address"], "0x20140");
    assert!(exact[0].get("canonical_address").is_none(), "{exact:?}");
}

#[test]
fn duplicate_batch_requests_keep_one_row_per_requested_address() {
    let fixture = fixture();
    let dir = fission_util::tempdir::tempdir().expect("temp dir");
    let list = dir.path().join("addresses.txt");
    std::fs::write(&list, "0x20189\n0x20189\n").expect("write addresses");
    let rows = decomp_rows(&[
        "--no-db",
        "decomp",
        &fixture,
        "--addresses-file",
        list.to_str().expect("utf-8 path"),
        "--json",
        "--no-warnings",
    ]);
    assert_eq!(rows.len(), 2, "{rows:?}");
    for row in &rows {
        assert_eq!(row["address"], "0x20189");
        assert_eq!(row["canonical_address"], "0x20188");
        assert_eq!(row["name"], "thumb_a");
    }
}
