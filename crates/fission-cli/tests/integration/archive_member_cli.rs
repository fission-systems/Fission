//! `ar` archives: `info` lists the members, `--member` loads one of them for
//! every command, and nothing else guesses. Fixtures are built by
//! `crates/fission-loader/testdata/build_archives.sh`.
use serde_json::Value;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli")
}

const GNU: &str = "crates/fission-loader/testdata/archive_gnu_elf.a";
const IMPORT_LIB: &str = "crates/fission-loader/testdata/archive_import.lib";

/// stderr with the error report's line wrapping undone.
fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr)
        .replace('│', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn json(out: &Output) -> Value {
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice(&out.stdout).expect("JSON on stdout")
}

#[test]
fn info_on_an_archive_lists_its_members() {
    let info = json(&run(&["info", GNU, "--json", "--no-db"]));
    assert_eq!(info["format"], "ar archive");
    assert_eq!(info["symbol_index"], true);
    assert_eq!(info["member_counts"]["object"], 2);
    let names: Vec<&str> = info["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["archive_member_first_elf.o", "second.o"]);
    assert_eq!(info["members"][0]["format"], "Elf");
}

#[test]
fn member_loads_for_info_and_list() {
    let info = json(&run(&[
        "info", GNU, "--member", "second.o", "--json", "--no-db",
    ]));
    assert_eq!(info["archive_member"], "second.o");
    assert_eq!(info["arch"], "x86_64");

    let list = json(&run(&[
        "list", GNU, "--member", "second.o", "--json", "--no-db",
    ]));
    let names: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["name"].as_str())
        .collect();
    assert!(names.contains(&"second_member_twice"), "{names:?}");
}

#[test]
fn other_commands_refuse_an_archive_without_a_member() {
    let out = run(&["list", GNU, "--no-db"]);
    assert!(!out.status.success());
    let stderr = stderr(&out);
    assert!(stderr.contains("--member"), "{stderr}");
}

#[test]
fn member_errors_name_the_way_out() {
    let missing = run(&["info", GNU, "--member", "nope.o", "--no-db"]);
    assert!(!missing.status.success());
    assert!(stderr(&missing).contains("no member named `nope.o`"));

    let ambiguous = run(&["info", IMPORT_LIB, "--member", "fixture.dll", "--no-db"]);
    assert!(!ambiguous.status.success());
    assert!(stderr(&ambiguous).contains("fixture.dll@4"));

    let not_archive = run(&[
        "info",
        "crates/fission-loader/testdata/x64_reloc_object.o",
        "--member",
        "a.o",
        "--no-db",
    ]);
    assert!(!not_archive.status.success());
    assert!(stderr(&not_archive).contains("not an ar archive"));
}

#[test]
fn patch_refuses_an_archive_member() {
    let dir = std::env::temp_dir().join(format!("fission_ar_patch_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let output = dir.join("patched.o");
    let out = run(&[
        "patch",
        GNU,
        "--member",
        "second.o",
        "--addr",
        "0x0",
        "--nop",
        "1",
        "--output",
        output.to_str().unwrap(),
        "--no-db",
    ]);
    assert!(!out.status.success(), "{out:?}");
    assert!(stderr(&out).contains("taken out of an archive"), "{out:?}");
    assert!(
        !output.exists(),
        "a lone member may not replace the archive"
    );
}
