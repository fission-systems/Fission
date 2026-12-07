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

/// `db` and the one-shot commands read the same image: an address `info`
/// reports for the unpacked program can be named, and the name shows up in
/// `list` and `decomp` afterwards (the project is keyed by the same hash).
#[test]
fn db_names_an_address_of_the_unpacked_program() {
    let dir = std::env::temp_dir().join(format!("fission-upx-db-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let copy = dir.join("packed.upx");
    let src = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .join(FIXTURES)
        .join("elf64_static.lzma.upx");
    std::fs::copy(&src, &copy).unwrap();
    let copy_str = copy.to_str().unwrap();

    let out = run(&["info", copy_str, "--json", "--no-db"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let info: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(info.get("unpacked_from").is_some());
    let entry = info["entry"].as_str().unwrap().to_string();

    let out = run(&["db", copy_str, "name", &entry, "unpacked_entry"]);
    assert!(
        out.status.success(),
        "db refused an address of the unpacked program: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run(&["list", copy_str]);
    let listing = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(listing.contains("unpacked_entry"), "{listing}");

    let out = run(&["decomp", copy_str, "--addr", &entry]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("unpacked_entry"));
    let _ = std::fs::remove_dir_all(&dir);
}
