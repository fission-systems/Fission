//! Java class files load as a `JVM:BE:32:default` program. The fixtures are
//! `javac` output; every expectation below is read off `javap -c -p`
//! (`tests/fixtures/java/README.md`), not off the loader.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/java")
            .join(name),
    )
    .expect("read fixture")
}

fn load(name: &str) -> LoadedBinary {
    LoadedBinary::from_bytes(fixture(name), name.into()).expect("load class")
}

#[test]
fn methods_are_functions_with_javap_sizes_and_the_jvm_language() {
    let binary = load("Hello.class");
    assert_eq!(binary.format, "Java class");
    assert_eq!(binary.arch_spec, "JVM:BE:32:default");
    let got: Vec<(&str, u64)> = binary
        .functions
        .iter()
        .map(|f| (f.name.as_str(), f.size))
        .collect();
    // javap: <init> ends at 4 (return), add at 3, loop at 24, main at 29.
    assert_eq!(
        got,
        vec![
            ("Hello.<init>", 5),
            ("Hello.add", 4),
            ("Hello.loop", 25),
            ("Hello.main", 30)
        ]
    );
    // `main([Ljava/lang/String;)V` is the entry; every method is 16-byte aligned.
    let main = binary
        .functions
        .iter()
        .find(|f| f.name == "Hello.main")
        .unwrap();
    assert_eq!(binary.entry_point, main.address);
    assert!(binary.functions.iter().all(|f| f.address % 16 == 0));
}

#[test]
fn a_method_body_is_the_bytecode_javap_shows() {
    let binary = load("Hello.class");
    let add = binary
        .functions
        .iter()
        .find(|f| f.name == "Hello.add")
        .unwrap();
    // javap: 0: iload_0  1: iload_1  2: iadd  3: ireturn
    let section = &binary.sections[0];
    let at = (add.address - section.virtual_address) as usize;
    assert_eq!(
        &binary.data.as_slice()[at..at + 4],
        &[0x1a, 0x1b, 0x60, 0xac]
    );
    let loop_ = binary
        .functions
        .iter()
        .find(|f| f.name == "Hello.loop")
        .unwrap();
    let at = (loop_.address - section.virtual_address) as usize;
    // javap: iconst_0, istore_1, iconst_0, istore_2, iload_2, iload_0, if_icmpge 23, ...
    assert_eq!(
        &binary.data.as_slice()[at..at + 25],
        &[
            0x03, 0x3c, 0x03, 0x3d, 0x1c, 0x1a, 0xa2, 0x00, 0x11, 0x1b, 0x1c, 0x05, 0xb8, 0x00,
            0x07, 0x60, 0x3c, 0x84, 0x02, 0x01, 0xa7, 0xff, 0xf0, 0x1b, 0xac
        ]
    );
}

#[test]
fn an_instruction_with_a_pool_index_is_named_where_it_is() {
    let binary = load("Hello.class");
    let loop_ = binary
        .functions
        .iter()
        .find(|f| f.name == "Hello.loop")
        .unwrap();
    // javap: 12: invokestatic #7 // Method add:(II)I
    assert_eq!(
        binary
            .relocation_symbols
            .get(&(loop_.address + 12))
            .map(String::as_str),
        Some("Hello.add:(II)I")
    );
    let main = binary
        .functions
        .iter()
        .find(|f| f.name == "Hello.main")
        .unwrap();
    assert_eq!(
        binary
            .relocation_symbols
            .get(&main.address)
            .map(String::as_str),
        Some("java.lang.System.out:Ljava/io/PrintStream;")
    );
    // javap lists 11 instructions with a `//` comment in this class.
    assert_eq!(binary.relocation_symbols.len(), 11);
}

#[test]
fn switches_and_wide_constants_do_not_lose_the_instructions_after_them() {
    let binary = load("Sw.class");
    let after = binary
        .functions
        .iter()
        .find(|f| f.name == "Sw.after")
        .unwrap();
    // javap: 1: tableswitch (padded to 4, three cases), ... 43: invokestatic String.valueOf
    assert_eq!(after.size, 47);
    assert_eq!(
        binary
            .relocation_symbols
            .get(&(after.address + 43))
            .map(String::as_str),
        Some("java.lang.String.valueOf:(I)Ljava/lang/String;")
    );
    let wide = binary
        .functions
        .iter()
        .find(|f| f.name == "Sw.wide")
        .unwrap();
    assert_eq!(
        binary
            .relocation_symbols
            .get(&(wide.address + 1))
            .map(String::as_str),
        Some("81985529216486895L")
    );
    assert_eq!(
        binary
            .relocation_symbols
            .get(&(wide.address + 6))
            .map(String::as_str),
        Some("3.5")
    );
}

#[test]
fn a_truncated_class_is_malformed_never_a_panic() {
    let bytes = fixture("Hello.class");
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "t.class".into());
    }
    assert!(
        LoadedBinary::from_bytes(bytes[..bytes.len() - 10].to_vec(), "t.class".into()).is_err()
    );
}
