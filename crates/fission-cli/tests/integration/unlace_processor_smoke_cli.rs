//! Unlace's processor smoke rows through `fission_cli`
//! (`crates/fission-sleigh/fixtures/unlace_processors/rows.json`; check (a),
//! decode and lift, is `fission-sleigh`'s `unlace_processor_smoke_tests`).
//!
//! (b) `decomp` of each row's raw image at its address, as a user runs it:
//! `fission_cli --contract v1 --language <id> --base <base> --no-db decomp
//! <image> --addr <address> --json`. For an `executable_candidate` entry the
//! envelope must be `ok` with code. That is all `ok` means: where the lift
//! stops at a word that does not decode, decomp returns the function up to
//! that word by design, so (b) can pass on a row (a) fails. For a
//! `registered_compile_only` entry `--language` must refuse the id as not
//! lift-ready (no oracle runs that language, so its output would be output
//! nobody has checked). Nothing is compared with Unlace's own C: its `expect`
//! strings were not imported.
//!
//! (c) For the few rows whose upstream source listing states what a function
//! computes, `fission_cli call` runs it in Fission's emulator and the return
//! value must match that documented intent. Mechanical evidence only: the
//! intent is the listing's author's, not a manual's or a CPU's.
//!
//! `"xfail": {"decomp": "<why>"}` / `{"emulate": "<why>"}` mark a known
//! failure, which must keep failing until the marker is dropped.

use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const SHARDS: u64 = 4;

fn write_caqp_row_results(check: &str, shard: Option<u64>, rows: &[(String, &str, String)]) {
    let Some(dir) = std::env::var_os("FISSION_CAQP_ROW_RESULTS_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let shard_part = shard
        .map(|value| format!("_shard_{value}"))
        .unwrap_or_default();
    let name = format!("{check}{shard_part}_{}.jsonl", std::process::id());
    let mut out = String::new();
    for (row_id, outcome, detail) in rows {
        let record = serde_json::json!({
            "check": check,
            "row_id": row_id,
            "outcome": outcome,
            "detail": detail,
        });
        out.push_str(&serde_json::to_string(&record).expect("serialize CAQP row result"));
        out.push('\n');
    }
    let _ = std::fs::write(dir.join(name), out);
}

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fission-sleigh/fixtures/unlace_processors")
}

fn table() -> Value {
    let text = std::fs::read_to_string(testdata().join("rows.json")).expect("read rows.json");
    serde_json::from_str(&text).expect("rows.json parses")
}

fn field<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key]
        .as_str()
        .unwrap_or_else(|| panic!("row {} lacks `{key}`", row["id"]))
}

fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex byte"))
        .collect()
}

/// The file a row's image is in: the copied fixture, or its hex image
/// written once per process under the temp dir.
fn image_path(table: &Value, row: &Value) -> PathBuf {
    if let Some(key) = row["image"].as_str() {
        let dir = std::env::temp_dir().join(format!("fission-unlace-smoke-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{key}.bin"));
        if !path.exists() {
            let hex = table["images"][key]["hex"].as_str().expect("image hex");
            let tmp = dir.join(format!("{key}.{:?}.tmp", std::thread::current().id()));
            std::fs::write(&tmp, decode_hex(hex)).unwrap();
            std::fs::rename(&tmp, &path).unwrap();
        }
        path
    } else {
        testdata().join("fixtures").join(field(row, "fixture"))
    }
}

fn fission(args: &[&str]) -> (Option<i32>, Value, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let body = serde_json::from_str(stdout.trim()).unwrap_or(Value::Null);
    (
        output.status.code(),
        body,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn shard_of(entry: &str) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in entry.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash % SHARDS
}

/// Check (b) for one row; `Err` says what was wrong.
fn decomp_row(table: &Value, row: &Value) -> Result<String, String> {
    let image = image_path(table, row);
    let (code, body, stderr) = fission(&[
        "--contract",
        "v1",
        "--language",
        field(row, "language"),
        "--base",
        field(row, "base"),
        "--no-db",
        "decomp",
        image.to_str().unwrap(),
        "--addr",
        field(row, "address"),
        "--json",
    ]);
    match field(row, "runtime_status") {
        "executable_candidate" => {
            let item = &body["data"][0];
            let text = item["code"].as_str().unwrap_or("");
            if body["ok"] == true && code == Some(0) && !text.trim().is_empty() {
                let fell_back = match item["fallback_reason"].as_str() {
                    Some(reason) if item["fell_back"] == true => format!(" (fell back: {reason})"),
                    _ => String::new(),
                };
                Ok(format!(
                    "ok, {} lines, size {}{fell_back}",
                    text.lines().count(),
                    item["size"]
                ))
            } else {
                Err(format!(
                    "exit {code:?}, error {} {}",
                    body["error"],
                    stderr.lines().last().unwrap_or("")
                ))
            }
        }
        _ => {
            // The CLI's `--language` takes only lift-ready ids, so a
            // compile-only entry's id is refused before anything is decoded.
            let message = body["error"]["message"].as_str().unwrap_or("");
            let id = field(row, "language");
            if body["ok"] == false
                && message.contains(&format!("unknown --language `{id}` (not a lift-ready"))
            {
                Ok("refused, not lift-ready".into())
            } else if body["ok"] == true {
                Err("a compile-only entry was decompiled: the runtime gate let it through".into())
            } else {
                Err(format!(
                    "refused, but not as compile-only: exit {code:?}, {message}"
                ))
            }
        }
    }
}

fn run_shard(shard: u64) {
    let table = table();
    let mut by_entry: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    for row in table["rows"].as_array().expect("rows") {
        if row["language"].is_string() && shard_of(field(row, "entry")) == shard {
            by_entry.entry(field(row, "entry")).or_default().push(row);
        }
    }
    let mut problems = Vec::new();
    let mut tally: BTreeMap<String, usize> = BTreeMap::new();
    let mut row_results: Vec<(String, &str, String)> = Vec::new();
    for (entry, rows) in by_entry {
        for row in rows {
            let id = field(row, "id");
            match (decomp_row(&table, row), row["xfail"]["decomp"].as_str()) {
                (Ok(what), None) => {
                    let kind = if what.starts_with("ok") {
                        "decompiled"
                    } else {
                        "refused"
                    };
                    *tally.entry(kind.to_string()).or_default() += 1;
                    eprintln!("pass  {id} [{entry}]: {what}");
                    row_results.push((id.to_string(), "pass", what));
                }
                (Err(err), Some(why)) => {
                    *tally.entry("xfail".into()).or_default() += 1;
                    let detail = format!("{why} (now: {err})");
                    eprintln!("xfail {id} [{entry}]: {detail}");
                    row_results.push((id.to_string(), "xfail", detail));
                }
                (Ok(_), Some(why)) => {
                    let detail = format!("passes now; drop its decomp xfail ({why})");
                    problems.push(format!("{id} [{entry}]: {detail}"));
                    row_results.push((id.to_string(), "fail", detail));
                }
                (Err(err), None) => {
                    let detail = err.to_string();
                    problems.push(format!("{id} [{entry}]: {detail}"));
                    row_results.push((id.to_string(), "fail", detail));
                }
            }
        }
    }
    write_caqp_row_results("check_b", Some(shard), &row_results);
    eprintln!("shard {shard}: {tally:?}");
    assert!(
        problems.is_empty(),
        "{} unexpected (b) outcomes:\n{}",
        problems.len(),
        problems.join("\n")
    );
}

#[test]
fn decomp_shard_0() {
    run_shard(0);
}

#[test]
fn decomp_shard_1() {
    run_shard(1);
}

#[test]
fn decomp_shard_2() {
    run_shard(2);
}

#[test]
fn decomp_shard_3() {
    run_shard(3);
}

/// (c): each `emulate` case of a row, run with `call`.
#[test]
fn emulated_rows_match_their_documented_intent() {
    let table = table();
    let mut problems = Vec::new();
    let mut checked = 0;
    let mut row_results: Vec<(String, &str, String)> = Vec::new();
    for row in table["rows"].as_array().expect("rows") {
        let Some(cases) = row["emulate"].as_array() else {
            continue;
        };
        let id = field(row, "id");
        assert_eq!(
            field(row, "runtime_status"),
            "executable_candidate",
            "{id}: only an executable entry can be emulated"
        );
        let image = image_path(&table, row);
        let mut row_failed = false;
        let mut row_xfailed = false;
        let mut row_detail = String::new();
        for case in cases {
            let mut args = vec![
                "--language".to_string(),
                field(row, "language").to_string(),
                "--base".to_string(),
                field(row, "base").to_string(),
                "call".to_string(),
                image.to_str().unwrap().to_string(),
                "--addr".to_string(),
                field(row, "address").to_string(),
                "--json".to_string(),
            ];
            for arg in case["args"].as_array().expect("args") {
                args.push("--arg".into());
                args.push(arg.as_str().expect("arg is a string").to_string());
            }
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            let (code, body, stderr) = fission(&argv);
            let expected = case["returns"].as_str().expect("returns");
            let got = (body["outcome"].as_str(), body["return_value"].as_str());
            let ok = code == Some(0) && got == (Some("returned"), Some(expected));
            match (ok, case["xfail"].as_str()) {
                (true, None) => checked += 1,
                (false, Some(why)) => {
                    row_xfailed = true;
                    row_detail
                        .push_str(&format!("xfail {:?}: {why} (now: {got:?}); ", case["args"]));
                    eprintln!("xfail {id} {:?}: {why} (now: {got:?})", case["args"])
                }
                (true, Some(why)) => {
                    row_failed = true;
                    let detail = format!("passes now; drop its xfail ({why})");
                    row_detail.push_str(&detail);
                    problems.push(format!(
                        "{id} {:?}: passes now; drop its xfail ({why})",
                        case["args"]
                    ));
                }
                (false, None) => {
                    row_failed = true;
                    let detail = format!(
                        "expected {expected}, got {got:?}, exit {code:?} {}",
                        stderr.lines().last().unwrap_or("")
                    );
                    row_detail.push_str(&detail);
                    problems.push(format!(
                        "{id} {:?} ({}): {detail}",
                        case["args"], case["intent"],
                    ));
                }
            }
        }
        let outcome = if row_failed {
            "fail"
        } else if row_xfailed {
            "xfail"
        } else {
            "pass"
        };
        row_results.push((
            id.to_string(),
            outcome,
            row_detail.trim_end_matches("; ").to_string(),
        ));
    }
    write_caqp_row_results("check_c", None, &row_results);
    eprintln!("(c): {checked} cases match the documented intent");
    assert!(checked > 0, "no emulate case ran");
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
