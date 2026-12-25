//! FunctionDB FPK kind 20 consumed by `identify` from a resource bundle.

use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::{Command, Output};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .env_remove("FISSION_SIGNATURE_PATH")
        .output()
        .expect("run fission_cli")
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "not json ({error}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// A resource root whose one FunctionDB table names `sum_bytes` of
/// `ground_truth_fixture.elf`: at 0x201470 (size 34), with `.text` mapped at
/// 0x201470 from file offset 0x470.
pub(crate) fn resource_root_with_sum_bytes() -> fission_util::tempdir::TempDir {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-dir/fixtures/ground_truth_fixture.elf");
    let image = std::fs::read(&fixture).expect("read fixture");
    let code = &image[0x470..0x470 + 34];
    let hash = hex(&fission_util::sha256::sha256(code));
    let record = json!({
        "schema_version": 1,
        "dataset": "functions/test/1/linux-x86_64-gcc-13.3.0/O2",
        "library": {"name": "testlib", "version": "1", "license": "MIT"},
        "target": {
            "architecture": "x86_64",
            "os": "linux",
            "abi": "sysv",
            "endianness": "little",
            "pointer_bits": 64
        },
        "build": {
            "compiler": "gcc",
            "compiler_version": "13.3.0",
            "optimization": "O2",
            "flags": ["-g", "-O2"]
        },
        "object": "sum.o",
        "symbol": "sum_bytes",
        "binding": "global",
        "address": 0,
        "size": 34,
        "source": {"file": "fixture.c", "line": 7},
        "code_sha256": hash,
        "normalized_code_sha256": hash,
        "relocation_count": 0,
        "relocations": []
    });
    let pack = fission_signatures::fpk::pack_with(
        &[format!("sum_bytes|{record}")],
        fission_signatures::functiondb::FUNCTION_FPK_KIND,
        fission_signatures::fpk::CODEC_ZLIB,
        0,
        64 * 1024,
    );
    let root = fission_util::tempdir::tempdir().expect("temp root");
    let dir = root
        .path()
        .join("databases/functions/test/1/linux-x86_64-gcc-13.3.0/O2");
    std::fs::create_dir_all(&dir).expect("create FunctionDB dir");
    std::fs::write(dir.join("functions.fpk"), pack).expect("write FunctionDB FPK");
    root
}

#[test]
fn identify_consumes_a_functiondb_fpk_from_the_resource_root() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-dir/fixtures/ground_truth_fixture.elf");
    let root = resource_root_with_sum_bytes();
    let root_arg = root.path().to_string_lossy().into_owned();
    let fixture_arg = fixture.to_string_lossy().into_owned();

    let bulk = cli(&[
        "--resource-root",
        &root_arg,
        "--no-db",
        "identify",
        &fixture_arg,
        "--json",
    ]);
    assert_eq!(bulk.status.code(), Some(0), "{bulk:?}");
    let body = json(&bulk);
    assert_eq!(body["functiondb_databases"], 1, "{body}");
    assert_eq!(body["functiondb_functions"], 1, "{body}");
    let matches = body["functiondb_matches"].as_array().expect("matches");
    let hit = matches
        .iter()
        .find(|item| item["name"] == "sum_bytes")
        .unwrap_or_else(|| panic!("no sum_bytes match in {body}"));
    assert_eq!(hit["address"], "0x201470");
    assert_eq!(hit["library_family"], "testlib");
    assert_eq!(hit["source_file"], "fixture.c");

    let single = cli(&[
        "--resource-root",
        &root_arg,
        "--no-db",
        "identify",
        &fixture_arg,
        "--function",
        "0x201470",
        "--json",
    ]);
    assert_eq!(single.status.code(), Some(0), "{single:?}");
    let hit = json(&single);
    assert_eq!(hit["functiondb_matched"], true, "{hit}");
    assert_eq!(hit["functiondb_matches"][0]["name"], "sum_bytes");
}
