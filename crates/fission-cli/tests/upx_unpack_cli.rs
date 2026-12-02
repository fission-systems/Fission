//! A UPX-packed input is analysed as the program it carries, the CLI says
//! so, and `--no-unpack` analyses the packed bytes. Fixtures live in
//! `fission-loader`; they are only read, never executed.
use serde_json::Value;
use std::process::{Command, Output};

const FIXTURES: &str = "crates/fission-loader/tests/fixtures/upx";

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli")
}

fn info_json(file: &str, extra: &[&str]) -> (Value, String) {
    let path = format!("{FIXTURES}/{file}");
    let mut args = vec!["info", path.as_str(), "--json", "--no-db"];
    args.extend_from_slice(extra);
    let out = run(&args);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        serde_json::from_slice(&out.stdout).expect("info JSON"),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn packed_file_is_analysed_as_the_unpacked_original() {
    let (orig, _) = info_json("pe64.exe", &[]);
    let (packed, stderr) = info_json("pe64.lzma.upx.exe", &[]);
    assert!(stderr.contains("packed with UPX"), "{stderr}");
    assert_eq!(packed["unpacked_from"]["packer"], "UPX");
    assert_eq!(packed["unpacked_from"]["method"], "lzma");
    assert!(
        packed.get("packing").is_none(),
        "the derived image is not packed"
    );
    for key in ["entry", "image_base", "imports", "functions"] {
        assert_eq!(packed[key], orig[key], "{key}");
    }
    // A plain file carries neither field.
    assert!(orig.get("unpacked_from").is_none());
    assert!(orig.get("packing").is_none());
}

#[test]
fn no_unpack_reports_the_packing_fact_on_the_stub() {
    let (stub, stderr) = info_json("elf64_static.nrv2b.upx", &["--no-unpack"]);
    assert!(stub.get("unpacked_from").is_none());
    assert_eq!(stub["packing"]["verdict"], "packed");
    assert_eq!(stub["packing"]["packer"]["name"], "UPX");
    assert_eq!(stub["packing"]["packer"]["unpack_support"], "static");
    assert!(stderr.contains("without --no-unpack"), "{stderr}");
    let (orig, _) = info_json("elf64_static", &[]);
    assert_ne!(
        stub["entry"], orig["entry"],
        "stub entry is not the program's"
    );
}

#[test]
fn input_file_is_not_modified() {
    let path = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .join(FIXTURES)
        .join("elf32_static.nrv2e.upx");
    let before = std::fs::read(&path).unwrap();
    let _ = info_json("elf32_static.nrv2e.upx", &[]);
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// `--unpack emulate` runs the stub in the emulator (never on the host) and
/// analyses the memory it left at the transfer into code it wrote: the same
/// entry and imports as the original program.
#[test]
fn emulated_unpack_is_opt_in_and_reaches_the_original_entry() {
    for (packed, original) in [
        ("pe64.nrv2e.upx.exe", "pe64.exe"),
        ("elf64_static.lzma.upx", "elf64_static"),
    ] {
        let (orig, _) = info_json(original, &[]);
        let (emulated, stderr) = info_json(packed, &["--unpack", "emulate"]);
        assert!(
            stderr.contains("in the emulator (not on the host)"),
            "{stderr}"
        );
        assert_eq!(emulated["unpacked_from"]["packer"], "emulated", "{packed}");
        assert_eq!(
            emulated["unpacked_from"]["emulation"]["oep"], orig["entry"],
            "{packed}"
        );
        assert_eq!(emulated["entry"], orig["entry"], "{packed}");
        if packed.ends_with(".exe") {
            // The program's imports, plus the stub's own import table, whose
            // slots the dump still holds.
            assert!(
                emulated["imports"].as_u64() >= orig["imports"].as_u64(),
                "{packed}: {} < {}",
                emulated["imports"],
                orig["imports"]
            );
        }
        // The default is still the static unpacker.
        let (default, _) = info_json(packed, &[]);
        assert_eq!(default["unpacked_from"]["packer"], "UPX");
    }
}

#[test]
fn emulate_and_no_unpack_conflict() {
    let path = format!("{FIXTURES}/elf64_static.nrv2e.upx");
    let out = run(&[
        "info",
        path.as_str(),
        "--json",
        "--no-db",
        "--no-unpack",
        "--unpack",
        "emulate",
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot be used with"), "{stderr}");
}
