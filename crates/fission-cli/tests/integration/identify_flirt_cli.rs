//! `identify` and IDA FLIRT `.sig` files (ADR 0033).
//!
//! `identify` reports what the FID databases name. A `.sig` file the user
//! supplies with `--signature-path` adds a separate `flirt` block that says
//! what FLIRT would name, for the functions nothing else has named. Without a
//! `.sig` file the output keeps its earlier shape.
//!
//! The fixture is a stripped x86-64 ELF whose function at `0x201160` has only
//! the loader's address-made name. The `.sig` is built here from the format
//! description: one module of 32 bytes (the whole FLIRT prelude), no CRC.
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The 32 bytes of the function at `0x201160` in `fid_program_stripped.elf`.
const FUNCTION: [u8; 32] = [
    0x85, 0xff, 0x7e, 0x1c, 0x31, 0xc9, 0x31, 0xc0, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x89, 0xca, 0x0f, 0xaf, 0xd1, 0x31, 0xfa, 0x01, 0xd0, 0xff, 0xc1, 0x39, 0xcf, 0x75, 0xf1, 0xc3,
];

fn fixture() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-decompiler/fixtures/fid_program_stripped.elf")
        .to_string_lossy()
        .into_owned()
}

/// A version-9 x86 `.sig` with one module: `FUNCTION` as the prefix pattern,
/// no CRC, length 32, public name `name`.
fn sig_file(library: &str, name: &str) -> Vec<u8> {
    let mut out = b"IDASGN".to_vec();
    out.extend([9, 0]); // version, arch: x86 family
    out.extend(7u32.to_le_bytes()); // file types
    out.extend(1u16.to_le_bytes()); // os types
    out.extend(0u16.to_le_bytes()); // app types
    out.extend(0u16.to_le_bytes()); // features: not compressed
    out.extend(1u16.to_le_bytes()); // old function count
    out.extend(0u16.to_le_bytes()); // tree crc
    out.extend([0u8; 12]);
    out.push(library.len() as u8);
    out.extend(0u16.to_le_bytes());
    out.extend(1u32.to_le_bytes()); // functions
    out.extend(32u16.to_le_bytes()); // pattern size
    out.extend(library.as_bytes());
    // tree: one node of 32 bytes, no wildcards, then a leaf holding one module
    out.extend([1, 32, 0]);
    out.extend(FUNCTION);
    out.extend([0, 0]); // leaf; crc length 0
    out.extend(0u16.to_be_bytes()); // crc
    out.extend([32, 0]); // module length, first name offset
    out.extend(name.as_bytes());
    out.push(0); // last name, no tail bytes, no references
    out
}

fn run(args: &[&str], signature_dir: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fission_cli"));
    if let Some(dir) = signature_dir {
        command.arg("--signature-path").arg(dir);
    }
    command
        .args(["--no-db"])
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .env_remove("FISSION_SIGNATURE_PATH")
        .output()
        .expect("run fission_cli")
}

fn json(output: &Output) -> Value {
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "not json ({e}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn signature_dir(test: &str, sig: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fission-identify-flirt-{}-{test}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(dir.join("fixture.sig"), sig).expect("write sig");
    dir
}

#[test]
fn without_a_sig_file_the_output_has_no_flirt_block() {
    let fixture = fixture();
    let whole = json(&run(&["identify", &fixture, "--json"], None));
    assert!(whole.get("flirt").is_none(), "{whole}");
    let one = json(&run(
        &["identify", &fixture, "--function", "0x201160", "--json"],
        None,
    ));
    assert!(one.get("flirt").is_none(), "{one}");
}

#[test]
fn a_sig_file_names_an_unnamed_function_in_a_flirt_block() {
    let dir = signature_dir("names", &sig_file("idtest", "_flirt_loop"));
    let fixture = fixture();

    let whole_output = run(&["identify", &fixture, "--json"], Some(&dir));
    let whole = json(&whole_output);
    let flirt = &whole["flirt"];
    assert_eq!(flirt["signature_files"], 1, "{whole}");
    assert_eq!(flirt["functions_matched"], 1, "{whole}");
    let row = &flirt["matches"][0];
    assert_eq!(row["address"], "0x201160");
    assert_eq!(row["fission_name"], "sub_201160");
    assert_eq!(row["name"], "_flirt_loop");
    assert_eq!(row["library"], "idtest");
    assert_eq!(row["module_length"], 32);
    assert_eq!(row["module_offset"], 0);
    // FLIRT is its own block: the FID counters keep meaning FID.
    assert_eq!(whole["functions_matched"], 0, "{whole}");

    let one = json(&run(
        &["identify", &fixture, "--function", "0x201160", "--json"],
        Some(&dir),
    ));
    assert_eq!(one["flirt"]["matched"], true, "{one}");
    assert_eq!(one["flirt"]["name"], "_flirt_loop");
    assert_eq!(
        one["matched"], false,
        "FID still reports its own answer: {one}"
    );

    // A function the module does not describe has none.
    let other = json(&run(
        &["identify", &fixture, "--function", "0x2011e0", "--json"],
        Some(&dir),
    ));
    assert_eq!(other["flirt"]["matched"], false, "{other}");

    let text = run(&["identify", &fixture], Some(&dir));
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(
        stdout.contains("flirt: signature_files=1 functions_matched=1"),
        "{stdout}"
    );
    assert!(stdout.contains("_flirt_loop"), "{stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `.sig` search is not an FID one: with no FID database to find (a fresh
/// `HOME` and an empty resource root, so nothing installed is picked up) the
/// warning stays, and says the FLIRT files were searched separately.
#[test]
fn a_sig_search_does_not_silence_the_missing_fid_database_warning() {
    let dir = signature_dir("warning", &sig_file("idtest", "_flirt_loop"));
    let home = fission_util::tempdir::tempdir().expect("temp home");
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .arg("--signature-path")
        .arg(&dir)
        .args(["--no-db", "--resource-root"])
        .arg(home.path())
        .args(["identify", &fixture(), "--json"])
        .current_dir(home.path())
        .env("HOME", home.path())
        .env("XDG_DATA_HOME", home.path().join("data"))
        .env("XDG_CACHE_HOME", home.path().join("cache"))
        .env_remove("FISSION_CONTRACT")
        .env_remove("FISSION_RESOURCE_ROOT")
        .env_remove("FISSION_ROOT")
        .env_remove("FISSION_GHIDRA_DATA_DIR")
        .env_remove("FISSION_SIGNATURE_PATH")
        .env("FISSION_BENCHMARK_NO_CACHE", "1")
        .output()
        .expect("run fission_cli");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no usable FID database was found"),
        "{stderr}"
    );
    assert!(stderr.contains("searched separately"), "{stderr}");
    let whole = json(&output);
    assert_eq!(whole["flirt"]["signature_files"], 1, "{whole}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unreadable_sig_file_does_not_claim_a_flirt_search() {
    // An unreadable `.sig` is skipped, so nothing was searched by FLIRT either:
    // the output keeps its earlier shape instead of claiming a search.
    let dir = signature_dir("unreadable", b"not a signature file");
    let whole = json(&run(&["identify", &fixture(), "--json"], Some(&dir)));
    assert!(whole.get("flirt").is_none(), "{whole}");
    let _ = std::fs::remove_dir_all(&dir);
}
