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

const ZIP: &str = "crates/fission-loader/tests/fixtures/containers/members.zip";
const GZIP: &str = "crates/fission-loader/tests/fixtures/containers/named.obj.gz";

#[test]
fn info_on_a_zip_lists_its_members_like_an_archive() {
    let info = json(&run(&["info", ZIP, "--json", "--no-db"]));
    assert_eq!(info["format"], "ZIP archive");
    assert_eq!(info["member_counts"]["object"], 3);
    assert_eq!(info["member_counts"]["other"], 1);
    let names: Vec<&str> = info["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["a.obj", "notes.txt", "b.obj", "sub/r.so"]);
    assert_eq!(info["members"][3]["format"], "Elf");
    assert_eq!(info["members"][3]["size"], 3040);
}

#[test]
fn member_loads_a_zip_entry_and_a_gzip_payload() {
    let from_zip = json(&run(&[
        "info", ZIP, "--member", "sub/r.so", "--json", "--no-db",
    ]));
    assert_eq!(from_zip["archive_member"], "sub/r.so");
    assert_eq!(from_zip["format"], "ELF64");
    // A gzip file has one payload and needs no `--member`.
    let from_gzip = json(&run(&["info", GZIP, "--json", "--no-db"]));
    assert_eq!(from_gzip["archive_member"], "n.obj");
    assert_eq!(from_gzip["format"], "COFF Object");
}

#[test]
fn a_zip_without_a_member_or_with_a_text_member_is_refused_by_name() {
    let out = run(&["list", ZIP, "--no-db"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("ZIP archive of files; pick one with --member"),
        "{}",
        stderr(&out)
    );
    let out = run(&["info", ZIP, "--member", "notes.txt", "--no-db"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("notes.txt"), "{}", stderr(&out));
}

const COMPONENT: &str = "crates/fission-loader/tests/fixtures/wasm_component/comp.wasm";

#[test]
fn a_wasm_component_lists_and_loads_its_modules() {
    let info = json(&run(&["info", COMPONENT, "--json", "--no-db"]));
    assert_eq!(info["format"], "WebAssembly component");
    assert_eq!(info["member_counts"]["object"], 3);
    let names: Vec<&str> = info["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["module0", "module1", "component0/module0"]);
    let nested = json(&run(&[
        "info",
        COMPONENT,
        "--member",
        "component0/module0",
        "--json",
        "--no-db",
    ]));
    assert_eq!(nested["archive_member"], "component0/module0");
    assert_eq!(nested["format"], "Wasm");
    let out = run(&["list", COMPONENT, "--no-db"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("WebAssembly component of files; pick one with --member"),
        "{}",
        stderr(&out)
    );
}

const CAB: &str = "crates/fission-loader/tests/fixtures/cab/mszip_gcab.cab";

#[test]
fn a_cabinet_lists_and_loads_its_files() {
    let info = json(&run(&["info", CAB, "--json", "--no-db"]));
    assert_eq!(info["format"], "cabinet");
    assert_eq!(info["member_counts"]["object"], 3);
    assert_eq!(info["members"][3]["name"], "sub/r.so");
    let loaded = json(&run(&[
        "info", CAB, "--member", "sub/r.so", "--json", "--no-db",
    ]));
    assert_eq!(loaded["archive_member"], "sub/r.so");
    assert_eq!(loaded["format"], "ELF64");
    let out = run(&["info", CAB, "--member", "notes.txt", "--no-db"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("notes.txt"), "{}", stderr(&out));
}

const MSI: &str = "crates/fission-loader/tests/fixtures/cfb/t.msi";

#[test]
fn a_compound_file_lists_its_streams_and_loads_an_object_stream() {
    let info = json(&run(&["info", MSI, "--json", "--no-db"]));
    assert_eq!(info["format"], "compound file");
    assert_eq!(info["member_counts"]["object"], 2);
    let big = info["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["size"] == 21176)
        .expect("the 21176-byte ELF stream");
    let name = big["name"].as_str().unwrap();
    let loaded = json(&run(&["info", MSI, "--member", name, "--json", "--no-db"]));
    assert_eq!(loaded["format"], "ELF64");
}

const XZ: &str = "crates/fission-loader/tests/fixtures/xz/riscv_crc64.xz";

#[test]
fn an_xz_file_loads_its_payload_without_a_member_name() {
    let loaded = json(&run(&["info", XZ, "--json", "--no-db"]));
    assert_eq!(loaded["archive_member"], "riscv_crc64");
    assert_eq!(loaded["format"], "ELF64");
}

const SEVENZ: &str = "crates/fission-loader/tests/fixtures/sevenz/bcj.7z";

#[test]
fn a_7z_lists_and_loads_its_files_including_a_bcj_filtered_executable() {
    let info = json(&run(&["info", SEVENZ, "--json", "--no-db"]));
    assert_eq!(info["format"], "7z archive");
    assert_eq!(info["member_counts"]["object"], 2);
    let loaded = json(&run(&[
        "info", SEVENZ, "--member", "x.elf", "--json", "--no-db",
    ]));
    assert_eq!(loaded["archive_member"], "x.elf");
    assert_eq!(loaded["format"], "ELF64");
}
