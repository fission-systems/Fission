//! DEX files load as a Dalvik program. The fixtures are D8 output
//! (`tests/fixtures/dex/README.md`); the sizes and the named items below are
//! what `dexdump -d` prints for them, not what the loader reports.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/dex")
            .join(name),
    )
    .expect("read fixture")
}

fn load(name: &str) -> LoadedBinary {
    LoadedBinary::from_bytes(fixture(name), name.into()).expect("load dex")
}

#[test]
fn methods_are_functions_sized_like_dexdumps_insns() {
    for (file, wide, language) in [
        ("hello_038.dex", 38, "Dalvik:LE:32:DEX_Oreo"),
        ("hello_035.dex", 40, "Dalvik:LE:32:DEX_Base"),
    ] {
        let binary = load(file);
        assert_eq!(binary.format, "DEX");
        assert_eq!(binary.arch_spec, language, "{file}");
        let got: Vec<(&str, u64)> = binary
            .functions
            .iter()
            .map(|f| (f.name.as_str(), f.size))
            .collect();
        // `dexdump -d`: `insns size` in 16-bit units, times two.
        assert_eq!(
            got,
            vec![
                ("Hello.<init>", 8),
                ("Hello.add", 4),
                ("Hello.loop", 28),
                ("Hello.main", 54),
                ("Sw.<init>", 8),
                ("Sw.after", 44),
                ("Sw.dense", 52),
                ("Sw.sparse", 40),
                ("Sw.text", 42),
                ("Sw.wide", wide),
            ],
            "{file}"
        );
        assert!(binary.functions.iter().all(|f| f.address % 16 == 0));
    }
}

#[test]
fn a_method_body_is_the_instruction_stream_dexdump_shows() {
    let binary = load("hello_038.dex");
    let add = binary
        .functions
        .iter()
        .find(|f| f.name == "Hello.add")
        .unwrap();
    let at = (add.address - binary.sections[0].virtual_address) as usize;
    // dexdump: 0000: add-int/2addr v0, v1 = b010   0001: return v0 = 0f00
    assert_eq!(
        &binary.data.as_slice()[at..at + 4],
        &[0xb0, 0x10, 0x0f, 0x00]
    );
}

#[test]
fn an_instruction_with_an_index_names_the_item_dexdump_names() {
    let binary = load("hello_038.dex");
    let at = |name: &str, unit: u64| {
        let f = binary.functions.iter().find(|f| f.name == name).unwrap();
        binary
            .relocation_symbols
            .get(&(f.address + unit * 2))
            .map(String::as_str)
    };
    // dexdump: 0005: invoke-static {v0, v2}, LHello;.add:(II)I // method@0001
    assert_eq!(at("Hello.loop", 5), Some("LHello;.add:(II)I"));
    // 0000: sget-object v2, Ljava/lang/System;.out:Ljava/io/PrintStream; // field@0000
    assert_eq!(
        at("Hello.main", 0),
        Some("Ljava/lang/System;.out:Ljava/io/PrintStream;")
    );
    // 0002: new-instance v0, Ljava/lang/StringBuilder; // type@0007
    assert_eq!(at("Hello.main", 2), Some("Ljava/lang/StringBuilder;"));
    // 0004: const-string v1, "sum=" // string@001e
    assert_eq!(at("Hello.main", 4), Some("\"sum=\""));
    // After a packed-switch payload nothing is lost: Sw.after 0011: invoke-static String.valueOf
    assert_eq!(
        at("Sw.after", 0x11),
        Some("Ljava/lang/String;.valueOf:(I)Ljava/lang/String;")
    );
}

#[test]
fn damaged_headers_are_refused_not_followed() {
    let bytes = fixture("hello_038.dex");
    for cut in 0..bytes.len().min(400) {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "t.dex".into());
    }
    let mut swapped = bytes.clone();
    swapped[0x28..0x2c].copy_from_slice(&0x7856_3412u32.to_le_bytes());
    let err = LoadedBinary::from_bytes(swapped, "t.dex".into())
        .unwrap_err()
        .to_string();
    assert!(err.contains("byte-swapped"), "{err}");
    let mut v41 = bytes;
    v41[4..7].copy_from_slice(b"041");
    let err = LoadedBinary::from_bytes(v41, "t.dex".into())
        .unwrap_err()
        .to_string();
    assert!(err.contains("041"), "{err}");
}
