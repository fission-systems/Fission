//! `search --crypto`: the constants of well-known ciphers and hashes, found by
//! name. The image is built here, byte by byte, so what is in it is known.
//!
//! What each table *is* (its bytes) is the business of `fission-crypto`'s own
//! tests, which pin them to the standards. These tests are about the command:
//! that it scans the image, reports addresses and sections, names the
//! algorithm, and that a constant inside code is attributed to its function.

use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

const BASE: u64 = 0x40_0000;
const TEXT: usize = 0x100;
const RODATA: usize = 0x200;
const RODATA_SIZE: usize = 0x800;
const SHSTRTAB: usize = 0xA00;
const SHDRS: usize = 0xA80;
const TOTAL: usize = 0xC00;

/// Where each constant is placed in `.rodata`.
const SBOX_AT: usize = RODATA + 0x10;
const MD5_STATE_AT: usize = RODATA + 0x400;
const SHA1_STATE_AT: usize = RODATA + 0x500;
const SIGMA_AT: usize = RODATA + 0x600;
/// A table inside the executable section, after the function.
const TABLE_IN_CODE_AT: usize = TEXT + 0x40;
/// `mov eax, 0x9E3779B9; ret`: the TEA delta is the operand, one byte in.
const TEA_OPERAND_AT: usize = TEXT + 1;

fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
    buf[at..at + bytes.len()].copy_from_slice(bytes);
}

fn section_header(buf: &mut [u8], index: usize, name: u32, flags: u64, offset: usize, size: usize) {
    let at = SHDRS + index * 64;
    put(buf, at, &name.to_le_bytes());
    put(buf, at + 4, &1u32.to_le_bytes()); // SHT_PROGBITS
    put(buf, at + 8, &flags.to_le_bytes());
    put(buf, at + 16, &(BASE + offset as u64).to_le_bytes());
    put(buf, at + 24, &(offset as u64).to_le_bytes());
    put(buf, at + 32, &(size as u64).to_le_bytes());
    put(buf, at + 48, &16u64.to_le_bytes());
}

/// A minimal x86-64 ELF: `.text` with one function, `.rodata` holding the
/// constants under test.
fn image() -> Vec<u8> {
    let mut buf = vec![0u8; TOTAL];
    put(&mut buf, 0, &[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    put(&mut buf, 16, &2u16.to_le_bytes()); // ET_EXEC
    put(&mut buf, 18, &0x3eu16.to_le_bytes()); // EM_X86_64
    put(&mut buf, 20, &1u32.to_le_bytes());
    put(&mut buf, 24, &(BASE + TEXT as u64).to_le_bytes()); // entry
    put(&mut buf, 32, &64u64.to_le_bytes()); // e_phoff
    put(&mut buf, 40, &(SHDRS as u64).to_le_bytes()); // e_shoff
    put(&mut buf, 52, &64u16.to_le_bytes()); // e_ehsize
    put(&mut buf, 54, &56u16.to_le_bytes()); // e_phentsize
    put(&mut buf, 56, &1u16.to_le_bytes()); // e_phnum
    put(&mut buf, 58, &64u16.to_le_bytes()); // e_shentsize
    put(&mut buf, 60, &4u16.to_le_bytes()); // e_shnum
    put(&mut buf, 62, &3u16.to_le_bytes()); // e_shstrndx

    // One PT_LOAD over the whole file.
    put(&mut buf, 64, &1u32.to_le_bytes());
    put(&mut buf, 68, &5u32.to_le_bytes()); // R + X
    put(&mut buf, 72, &0u64.to_le_bytes());
    put(&mut buf, 80, &BASE.to_le_bytes());
    put(&mut buf, 88, &BASE.to_le_bytes());
    put(&mut buf, 96, &(TOTAL as u64).to_le_bytes());
    put(&mut buf, 104, &(TOTAL as u64).to_le_bytes());
    put(&mut buf, 112, &0x1000u64.to_le_bytes());

    put(&mut buf, TEXT, &[0xb8, 0xb9, 0x79, 0x37, 0x9e, 0xc3]);

    // The S-box comes from the crate's own table; the other two are written
    // out so that one of them is independent of it.
    let patterns = fission_crypto::patterns(false);
    let sbox = patterns
        .iter()
        .find(|p| p.constant == "forward S-box")
        .expect("an AES S-box pattern");
    put(&mut buf, SBOX_AT, &sbox.bytes);
    let md5_state = [0x6745_2301u32, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];
    for (i, word) in md5_state.iter().enumerate() {
        put(&mut buf, MD5_STATE_AT + 4 * i, &word.to_le_bytes());
    }
    // Five words, the last of which (0xC3D2E1F0) is a constant of its own.
    let sha1_state = [
        0x6745_2301u32,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    for (i, word) in sha1_state.iter().enumerate() {
        put(&mut buf, SHA1_STATE_AT + 4 * i, &word.to_le_bytes());
    }
    put(&mut buf, SIGMA_AT, b"expand 32-byte k");
    // The SHA-256 initial state, written out: eight words.
    let sha256_state = [
        0x6a09_e667u32,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    for (i, word) in sha256_state.iter().enumerate() {
        put(&mut buf, TABLE_IN_CODE_AT + 4 * i, &word.to_le_bytes());
    }

    let names = b"\0.text\0.rodata\0.shstrtab\0";
    put(&mut buf, SHSTRTAB, names);
    section_header(&mut buf, 1, 1, 6, TEXT, RODATA - TEXT); // ALLOC | EXECINSTR
    section_header(&mut buf, 2, 7, 2, RODATA, RODATA_SIZE); // ALLOC
    let at = SHDRS + 3 * 64;
    put(&mut buf, at, &15u32.to_le_bytes());
    put(&mut buf, at + 4, &3u32.to_le_bytes()); // SHT_STRTAB
    put(&mut buf, at + 24, &(SHSTRTAB as u64).to_le_bytes());
    put(&mut buf, at + 32, &(names.len() as u64).to_le_bytes());
    buf
}

struct Fixture {
    path: PathBuf,
    _dir: fission_util::tempdir::TempDir,
}

fn fixture() -> Fixture {
    let dir = fission_util::tempdir::tempdir().expect("temp dir");
    let path = dir.path().join("crypto_image.elf");
    std::fs::write(&path, image()).expect("write image");
    Fixture { path, _dir: dir }
}

fn run(args: &[&str], binary: &Fixture) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .arg("search")
        .arg(&binary.path)
        .args(args)
        .arg("--no-db")
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli")
}

fn rows(args: &[&str]) -> Vec<Value> {
    let binary = fixture();
    let mut full = vec!["--json"];
    full.extend_from_slice(args);
    let output = run(&full, &binary);
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice::<Value>(&output.stdout)
        .expect("json")
        .as_array()
        .expect("an array of rows")
        .clone()
}

fn address(offset: usize) -> String {
    format!("0x{:x}", BASE + offset as u64)
}

#[test]
fn crypto_names_each_constant_where_it_is() {
    let found = rows(&["--crypto"]);
    let summary: Vec<(String, String, String)> = found
        .iter()
        .map(|row| {
            (
                row["address"].as_str().expect("address").to_string(),
                row["section"].as_str().expect("section").to_string(),
                row["algorithm"].as_str().expect("algorithm").to_string(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (
                address(TEA_OPERAND_AT),
                ".text".to_string(),
                "TEA / XTEA / XXTEA".to_string()
            ),
            (
                address(TABLE_IN_CODE_AT),
                ".text".to_string(),
                "SHA-256".to_string()
            ),
            (address(SBOX_AT), ".rodata".to_string(), "AES".to_string()),
            (
                address(MD5_STATE_AT),
                ".rodata".to_string(),
                "MD5".to_string()
            ),
            (
                address(SHA1_STATE_AT),
                ".rodata".to_string(),
                "SHA-1".to_string()
            ),
            (
                address(SIGMA_AT),
                ".rodata".to_string(),
                "ChaCha / Salsa20".to_string()
            ),
        ],
        "{found:?}"
    );
}

#[test]
fn a_crypto_row_says_what_and_how_big() {
    let found = rows(&["--crypto"]);
    let sbox = found
        .iter()
        .find(|row| row["address"] == address(SBOX_AT).as_str())
        .expect("the S-box row");
    assert_eq!(sbox["constant"], "forward S-box");
    assert_eq!(sbox["encoding"], "bytes");
    assert_eq!(sbox["size"], 256);
    assert_eq!(sbox["matched"], "AES: forward S-box");

    // The four words are one initial state, not four finds, and the first of
    // them is not reported again as a word of its own. The same holds inside
    // the five-word SHA-1 state: its last word is not a second find, and the
    // MD5 state that its first four words spell is not one either.
    let md5 = found
        .iter()
        .find(|row| row["address"] == address(MD5_STATE_AT).as_str())
        .expect("the MD5 row");
    assert_eq!(md5["size"], 16);
    assert_eq!(md5["encoding"], "le32");
    assert_eq!(found.len(), 6, "{found:?}");
}

#[test]
fn a_constant_in_code_is_attributed_to_the_function_that_holds_it() {
    let found = rows(&["--crypto", "--xrefs"]);
    let tea = found
        .iter()
        .find(|row| row["section"] == ".text")
        .expect("the constant in code");
    let referrers = tea["referrers"].as_array().expect("referrers");
    assert_eq!(referrers.len(), 1, "{tea}");
    assert_eq!(referrers[0]["address"], address(TEXT).as_str());
}

#[test]
fn a_table_inside_code_is_not_attributed_to_the_function_before_it() {
    // `_start` records no size, so the function nearest before the table is a
    // guess; for a single operand that is the holder, for a 32-byte table it
    // is only a neighbour. Only real references may name a reader of a table.
    let found = rows(&["--crypto", "--xrefs"]);
    let table = found
        .iter()
        .find(|row| row["address"] == address(TABLE_IN_CODE_AT).as_str())
        .expect("the table in the code section");
    assert_eq!(table["size"], 32, "{table}");
    assert_eq!(table["referrers"], serde_json::json!([]), "{table}");
}

#[test]
fn section_restricts_where_crypto_looks() {
    let found = rows(&["--crypto", "--section", ".rodata"]);
    assert!(
        found.iter().all(|row| row["section"] == ".rodata"),
        "{found:?}"
    );
    assert_eq!(found.len(), 4, "{found:?}");
}

#[test]
fn limit_keeps_the_first_crypto_rows_in_address_order() {
    let found = rows(&["--crypto", "--limit", "2"]);
    let addresses: Vec<&str> = found
        .iter()
        .map(|row| row["address"].as_str().expect("address"))
        .collect();
    assert_eq!(
        addresses,
        [
            address(TEA_OPERAND_AT).as_str(),
            address(TABLE_IN_CODE_AT).as_str()
        ]
    );
}

#[test]
fn an_image_without_known_constants_has_no_crypto_rows() {
    let dwarf5 = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-loader/testdata/x64_dwarf5_strx.elf"
    );
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["search", dwarf5, "--crypto", "--json", "--no-db"])
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli");
    assert!(output.status.success(), "{output:?}");
    let body: Value = serde_json::from_slice(&output.stdout).expect("json");
    assert_eq!(body, serde_json::json!([]));
}

#[test]
fn search_with_nothing_to_look_for_names_crypto_among_the_options() {
    let output = run(&[], &fixture());
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--crypto"), "{stderr}");
}

/// The same eight bytes, with the TEA delta once as a big-endian word and once
/// as a little-endian one, loaded as a raw image of each byte order.
fn raw_image(language: &str) -> Vec<Value> {
    let dir = fission_util::tempdir::tempdir().expect("temp dir");
    let path = dir.path().join("raw.bin");
    let mut bytes = vec![0x60, 0, 0, 0, 0x60, 0, 0, 0];
    bytes.extend_from_slice(&0x9E37_79B9u32.to_be_bytes()); // offset 8
    bytes.extend_from_slice(&[0x60, 0, 0, 0]);
    bytes.extend_from_slice(&0x9E37_79B9u32.to_le_bytes()); // offset 16
    bytes.extend_from_slice(&[0x60, 0, 0, 0]);
    std::fs::write(&path, bytes).expect("write raw image");
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .arg("search")
        .arg(&path)
        .args([
            "--base",
            "0x10000",
            "--language",
            language,
            "--crypto",
            "--json",
            "--no-db",
        ])
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli");
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let start = text.find('[').expect("a JSON array");
    serde_json::from_str::<Value>(&text[start..])
        .expect("json")
        .as_array()
        .expect("an array of rows")
        .clone()
}

#[test]
fn a_single_word_is_searched_in_the_byte_order_of_the_binary() {
    let big = raw_image("PowerPC:BE:32:default");
    assert_eq!(big.len(), 1, "{big:?}");
    assert_eq!(big[0]["address"], "0x10008");
    assert_eq!(big[0]["encoding"], "be32");

    let little = raw_image("x86:LE:32:default");
    assert_eq!(little.len(), 1, "{little:?}");
    assert_eq!(little[0]["address"], "0x10010");
    assert_eq!(little[0]["encoding"], "le32");
}
