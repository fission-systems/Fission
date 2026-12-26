//! What `fission-plugin-api` reads from this CLI, pinned from this side.
//!
//! <https://github.com/fission-systems/fission-plugin-api> runs IDA / Binary
//! Ninja / Ghidra / angr / radare2 scripts over Fission by calling
//! `fission_cli --contract v1 list|hex|info|strings|disasm|decomp|xrefs ...
//! --json` and reading the fields below. Its own CI checks them against a pinned Fission release; this test
//! fails first, on the Fission change that would break it. A failure here
//! means: keep the field, or change fission-plugin-api's host
//! (`crates/fission-plugin-host/src/main.rs` there) in step and bump its pin.

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

const A64: &str = "crates/fission-sleigh/fixtures/a64_csel_select.so";
/// A dynamic x86-64 executable: imports, unresolved relocations, and a
/// string in the ELF header outside every section.
const X64: &str = "crates/fission-emulator/fixtures/x64_dyn_printf_malloc.elf";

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
        assert!(row["name_is_generic"].is_boolean(), "{row}");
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

fn ok_data(args: &[&str]) -> Value {
    let (status, body) = contract(args);
    assert_eq!(status, Some(0), "{body}");
    assert_envelope(&body, true);
    body["data"].clone()
}

fn rows(data: &Value) -> &Vec<Value> {
    data.as_array()
        .unwrap_or_else(|| panic!("`data` is an array: {data}"))
}

/// `binary.info`: an undeclared entry point is `entry_declared: false`, and
/// the host reports it as absent rather than as address 0.
#[test]
fn binary_info_has_format_arch_bits_entry_and_base() {
    let shared = ok_data(&["info", A64]);
    for field in ["format", "arch"] {
        assert!(shared[field].is_string(), "{shared}");
    }
    assert_eq!(shared["arch"], "arm64");
    assert_eq!(shared["bits"], 64);
    assert_canonical_address(&shared["entry"]);
    assert_canonical_address(&shared["image_base"]);
    assert_eq!(shared["entry_declared"], false, "{shared}");

    let executable = ok_data(&["info", X64]);
    assert_eq!(executable["arch"], "x86_64");
    assert!(executable.get("entry_declared").is_none(), "{executable}");
    assert_ne!(assert_canonical_address(&executable["entry"]), 0);
}

#[test]
fn section_rows_have_address_sizes_and_permissions() {
    let data = ok_data(&["info", A64, "--sections"]);
    let sections = rows(&data);
    assert!(sections.iter().any(|s| s["name"] == ".text"), "{data}");
    for section in sections {
        assert!(section["name"].is_string(), "{section}");
        assert_canonical_address(&section["virtual_address"]);
        assert_canonical_address(&section["file_offset"]);
        assert!(
            section["virtual_size"].is_u64() && section["file_size"].is_u64(),
            "{section}"
        );
        for flag in ["readable", "writable", "executable"] {
            assert!(section[flag].is_boolean(), "{section}");
        }
    }
}

#[test]
fn import_and_export_rows_have_address_name_kind_and_library() {
    let exports = ok_data(&["info", A64, "--exports"]);
    let imports = ok_data(&["info", X64, "--imports"]);
    assert!(!rows(&exports).is_empty() && !rows(&imports).is_empty());
    for row in rows(&exports).iter().chain(rows(&imports)) {
        assert_canonical_address(&row["address"]);
        assert!(row["name"].is_string() && row["kind"].is_string(), "{row}");
        let library = row.get("external_library").expect("external_library key");
        assert!(library.is_null() || library.is_string(), "{row}");
    }
}

/// The schema requires `section`; a string outside every section (here, in
/// the ELF header) carries `null`, not a missing key.
#[test]
fn every_string_row_names_its_section_or_null() {
    let data = ok_data(&["strings", X64]);
    let strings = rows(&data);
    let mut unsectioned = 0;
    for row in strings {
        assert!(row["string"].is_string(), "{row}");
        assert_canonical_address(&row["file_offset"]);
        let section = row
            .get("section")
            .unwrap_or_else(|| panic!("no section key: {row}"));
        match section {
            Value::String(_) => {}
            Value::Null => unsectioned += 1,
            other => panic!("section is {other}"),
        }
        if let Some(address) = row.get("address").filter(|a| !a.is_null()) {
            assert_canonical_address(address);
        }
    }
    assert!(unsectioned > 0, "the fixture has a header string: {data}");
}

/// `disasm --function` resolves the function containing the address; the
/// host compares `function.address` with its own function list.
#[test]
fn function_disassembly_names_its_function_and_spaced_byte_pairs() {
    let data = ok_data(&["disasm", A64, "--function", "--addr", "0x103e0"]);
    assert_eq!(data["function"]["address"], "0x103dc", "{data}");
    assert!(data["function"]["name"].is_string(), "{data}");
    assert_eq!(data["function"]["name_is_generic"], false, "{data}");
    // `size_bytes` is the typed extent; `size` stays the v1 decimal string.
    assert_eq!(data["function"]["size_bytes"], 12, "{data}");
    assert!(data["function"]["size_unknown_reason"].is_null(), "{data}");
    assert_eq!(data["function"]["size"], "12", "{data}");
    let instructions = rows(&data["instructions"]);
    assert_eq!(instructions.len(), 3, "{data}");
    for row in instructions {
        assert_canonical_address(&row["address"]);
        assert!(row["instruction"].is_string(), "{row}");
        let bytes = row["bytes"].as_str().expect("bytes");
        for pair in bytes.split(' ') {
            assert!(
                pair.len() == 2
                    && pair
                        .chars()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "{bytes}"
            );
        }
    }

    let window = ok_data(&["disasm", A64, "--addr", "0x103dc", "-n", "3"]);
    let window = rows(&window);
    assert_eq!(window.len(), 3);
    assert_eq!(window[0]["address"], "0x103dc");
}

#[test]
fn decomp_by_address_returns_one_row_with_code() {
    let data = ok_data(&["decomp", A64, "--addr", "0x103dc"]);
    let functions = rows(&data);
    assert_eq!(functions.len(), 1, "{data}");
    let row = &functions[0];
    assert_eq!(row["address"], "0x103dc");
    assert!(row["name"].is_string(), "{row}");
    assert!(
        row["code"].as_str().is_some_and(|code| !code.is_empty()),
        "{row}"
    );
    assert!(
        row.get("code_language").is_none(),
        "C output names no language: {row}"
    );
}

#[test]
fn decomp_lang_python_names_its_language_and_the_runtime() {
    let data = ok_data(&["decomp", A64, "--addr", "0x103dc", "--lang", "python"]);
    let functions = rows(&data);
    assert_eq!(functions.len(), 1, "{data}");
    let row = &functions[0];
    assert_eq!(row["code_language"], "python", "{row}");
    let code = row["code"].as_str().expect("code");
    assert!(
        code.starts_with(
            "# Python rendering (fission). Requires fission_rt api 1: fission_cli runtime python --out .\nfrom fission_rt import *\n"
        ),
        "{code}"
    );
    assert!(code.contains("\ndef "), "{code}");
}

/// The plain-text banner above each function is a comment in the language
/// printed, so `decomp --lang python` text is still Python.
#[test]
fn decomp_lang_python_text_banners_are_python_comments() {
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .current_dir(repo_root())
        .args([
            "--no-db", "decomp", A64, "--addr", "0x103dc", "--lang", "python",
        ])
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli");
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.starts_with("# ============================================\n# Function: "),
        "{text}"
    );
    assert!(!text.contains("//"), "{text}");
}

/// Every xref target carries `address`: `null` for a relocation known only by
/// symbol, which the schema allows but does not let the key go missing.
/// Unlike every other payload, xref addresses are JSON integers.
#[test]
fn every_xref_target_has_an_address_key() {
    let data = ok_data(&["xrefs", X64]);
    let refs = data["refs"].as_array().expect("refs");
    let mut symbol_only = 0;
    for row in refs {
        assert!(row["kind"].is_string(), "{row}");
        assert!(row["source"]["address"].is_u64(), "{row}");
        if let Some(instruction) = row["source"]["category"].get("instruction") {
            let enclosing = &instruction["enclosing_function"];
            assert!(enclosing.is_null() || enclosing.is_u64(), "{row}");
        }
        let target = row["target"]
            .get("address")
            .unwrap_or_else(|| panic!("no target address key: {row}"));
        match target {
            Value::Null => symbol_only += 1,
            other => assert!(other.is_u64(), "{row}"),
        }
    }
    assert!(
        symbol_only > 0,
        "the fixture has symbol-only relocations: {data}"
    );
}

/// A function known only from `.eh_frame` has no symbol. `list` printed its
/// name as `""` while `decomp` named it `sub_<addr>`, so the host could not
/// match the two; every surface now gives it the same name, and `--name`
/// takes that name back.
#[test]
fn an_unnamed_function_has_one_name_on_every_surface() {
    const EH_FRAME_ONLY: &str = "0x1001550";
    let listed = ok_data(&["list", X64]);
    for row in rows(&listed) {
        assert!(
            row["name"].as_str().is_some_and(|name| !name.is_empty()),
            "every listed function has a name: {row}"
        );
    }
    let row = rows(&listed)
        .iter()
        .find(|row| row["address"] == EH_FRAME_ONLY)
        .unwrap_or_else(|| panic!("{EH_FRAME_ONLY} is listed: {listed}"));
    assert_eq!(row["kind"], "eh_frame", "{row}");
    assert_eq!(row["name"], "sub_1001550", "{row}");
    // The host gives a generated name its own tool's placeholder
    // (`FUN_...`, `fcn....`) and keeps a symbol as it is, so it must be told
    // which one this is.
    assert_eq!(row["name_is_generic"], true, "{row}");
    let start = rows(&listed)
        .iter()
        .find(|row| row["name"] == "_start")
        .unwrap_or_else(|| panic!("_start is listed: {listed}"));
    assert_eq!(start["name_is_generic"], false, "{start}");

    let disasm = ok_data(&["disasm", X64, "--function", "--addr", EH_FRAME_ONLY]);
    assert_eq!(disasm["function"]["name"], "sub_1001550", "{disasm}");
    assert_eq!(disasm["function"]["name_is_generic"], true, "{disasm}");

    let decomp = ok_data(&["decomp", X64, "--addr", EH_FRAME_ONLY]);
    assert_eq!(rows(&decomp)[0]["name"], "sub_1001550", "{decomp}");

    let by_name = ok_data(&["decomp", X64, "--name", "sub_1001550"]);
    assert_eq!(rows(&by_name)[0]["address"], EH_FRAME_ONLY, "{by_name}");
}

/// An address no function covers is a missing function, not a missing input
/// path: `disasm --function` reported `input_not_found` here, whose documented
/// meaning is "the input path does not exist".
#[test]
fn disassembling_a_function_where_there_is_none_is_function_not_found() {
    let (status, body) = contract(&["disasm", A64, "--function", "--addr", "0x500000"]);
    assert_eq!(status, Some(3), "{body}");
    assert_envelope(&body, false);
    assert_eq!(body["error"]["code"], "function_not_found", "{body}");
    assert_eq!(
        body["error"]["message"], "No function found at address 0x500000",
        "{body}"
    );
}

/// With no recorded extent, the size is `null` with a reason code, not prose
/// in a field a reader parses as a number.
#[test]
fn a_function_without_a_recorded_size_has_a_null_size_and_a_reason() {
    // `_start` has no size in the file, and discovery gives it one from the
    // `jmp` it ends on. With `nop`s over that jump and the padding after it,
    // `_start` runs into the next function, so no end is proven.
    const JUMP_OFFSET: usize = 0x548;
    let mut bytes = std::fs::read(repo_root().join(X64)).expect("fixture");
    let jump = &mut bytes[JUMP_OFFSET..JUMP_OFFSET + 8];
    assert_eq!(jump, [0xe9, 0xa3, 0, 0, 0, 0xcc, 0xcc, 0xcc], "`jmp; int3`");
    jump.copy_from_slice(&[0x0f, 0x1f, 0x84, 0, 0, 0, 0, 0]);
    let path = std::env::temp_dir().join(format!("fission-unsized-{}.elf", std::process::id()));
    std::fs::write(&path, bytes).expect("write the patched fixture");
    let path_text = path.to_str().expect("UTF-8 temp path");

    let data = ok_data(&["disasm", path_text, "--function", "--addr", "0x1001514"]);
    std::fs::remove_file(&path).expect("remove the patched fixture");
    let function = &data["function"];
    assert_eq!(function["name"], "_start", "{data}");
    assert!(function["size_bytes"].is_null(), "{data}");
    assert_eq!(function["size_unknown_reason"], "not_recorded", "{data}");
    assert!(!rows(&data["instructions"]).is_empty(), "{data}");
}
