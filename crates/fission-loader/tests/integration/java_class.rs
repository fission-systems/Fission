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

use fission_loader::loader::{PoolConstant, PoolKind, PoolRecord, PoolSpace};

fn member(r: &PoolRecord) -> (u32, PoolKind, &str, &str, &str) {
    (
        r.token,
        r.kind,
        r.owner.as_deref().unwrap_or(""),
        r.name.as_deref().unwrap_or(""),
        r.descriptor.as_deref().unwrap_or(""),
    )
}

#[test]
fn pool_records_are_the_entries_javap_lists_in_the_files_own_spelling() {
    use PoolKind::{Class, Field, Method};
    let binary = load("Hello.class");
    assert!(
        binary
            .pool_records
            .iter()
            .all(|r| r.space == PoolSpace::ClassFilePool)
    );
    // `javap -v -p Hello.class`, the entries an instruction refers to (#22 is a
    // String, checked below). The same 11 instructions as `relocation_symbols`.
    let expected: Vec<(u32, PoolKind, &str, &str, &str)> = vec![
        (1, Method, "java/lang/Object", "<init>", "()V"),
        (7, Method, "Hello", "add", "(II)I"),
        (
            13,
            Field,
            "java/lang/System",
            "out",
            "Ljava/io/PrintStream;",
        ),
        (19, Class, "", "java/lang/StringBuilder", ""),
        (21, Method, "java/lang/StringBuilder", "<init>", "()V"),
        (
            24,
            Method,
            "java/lang/StringBuilder",
            "append",
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
        ),
        (28, Method, "Hello", "loop", "(I)I"),
        (
            32,
            Method,
            "java/lang/StringBuilder",
            "append",
            "(I)Ljava/lang/StringBuilder;",
        ),
        (
            35,
            Method,
            "java/lang/StringBuilder",
            "toString",
            "()Ljava/lang/String;",
        ),
        (
            39,
            Method,
            "java/io/PrintStream",
            "println",
            "(Ljava/lang/String;)V",
        ),
    ];
    let got: Vec<_> = binary
        .pool_records
        .iter()
        .filter(|r| r.kind != PoolKind::String)
        .map(member)
        .collect();
    assert_eq!(got, expected);
    let strings: Vec<_> = binary
        .pool_records
        .iter()
        .filter(|r| r.kind == PoolKind::String)
        .map(|r| (r.token, r.value.clone()))
        .collect();
    assert_eq!(strings, [(22, Some(PoolConstant::String("sum=".into())))]);
}

#[test]
fn numeric_and_string_constants_keep_their_values() {
    // `javap -v -p Sw.class`: #7 = Long 81985529216486895l, #9 = Double 3.5d,
    // #11 = String "zero", #16 = String "n".
    let binary = load("Sw.class");
    let value = |token: u32| {
        binary
            .pool_records
            .iter()
            .find(|r| r.token == token)
            .and_then(|r| r.value.clone())
    };
    assert_eq!(value(7), Some(PoolConstant::Long(0x0123_4567_89ab_cdef)));
    assert_eq!(value(9), Some(PoolConstant::Double(3.5f64.to_bits())));
    assert_eq!(value(11), Some(PoolConstant::String("zero".into())));
    assert_eq!(value(16), Some(PoolConstant::String("n".into())));
    assert_eq!(
        binary
            .pool_records
            .iter()
            .find(|r| r.token == 7)
            .map(|r| r.kind),
        Some(PoolKind::Long)
    );
}

/// A one-method class whose pool is `pool` (entry `#1` first) and whose code
/// is `code`. Entries are raw bytes so a test can write what `javac` would not.
fn class_with(pool: &[Vec<u8>], code: &[u8]) -> Vec<u8> {
    let utf8 = |s: &str| {
        let mut v = vec![1u8];
        v.extend((s.len() as u16).to_be_bytes());
        v.extend(s.as_bytes());
        v
    };
    let mut entries: Vec<Vec<u8>> = pool.to_vec();
    let base = entries.len() as u16;
    let this_name = base + 1;
    let this_class = base + 2;
    let m_name = base + 3;
    let m_desc = base + 4;
    let code_attr = base + 5;
    entries.push(utf8("T"));
    entries.push(vec![7, (this_name >> 8) as u8, this_name as u8]);
    entries.push(utf8("m"));
    entries.push(utf8("()V"));
    entries.push(utf8("Code"));
    let mut out = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52];
    out.extend((entries.len() as u16 + 1).to_be_bytes());
    for e in &entries {
        out.extend(e);
    }
    out.extend([0, 0x21]); // access
    out.extend(this_class.to_be_bytes());
    out.extend([0, 0]); // super
    out.extend([0, 0]); // interfaces
    out.extend([0, 0]); // fields
    out.extend([0, 1]); // methods
    out.extend([0, 9]);
    out.extend(m_name.to_be_bytes());
    out.extend(m_desc.to_be_bytes());
    out.extend([0, 1]);
    out.extend(code_attr.to_be_bytes());
    let mut body = vec![0, 1, 0, 1];
    body.extend((code.len() as u32).to_be_bytes());
    body.extend(code);
    body.extend([0, 0, 0, 0]); // exception table, attributes
    out.extend((body.len() as u32).to_be_bytes());
    out.extend(body);
    out.extend([0, 0]); // class attributes
    out
}

#[test]
fn a_long_string_is_kept_whole_where_the_display_text_truncates() {
    let long = "x".repeat(200);
    let mut utf8 = vec![1u8];
    utf8.extend((long.len() as u16).to_be_bytes());
    utf8.extend(long.as_bytes());
    // #1 Utf8, #2 String #1; code: ldc_w #2; return
    let class = class_with(&[utf8, vec![8, 0, 1]], &[0x13, 0, 2, 0xb1]);
    let binary = LoadedBinary::from_bytes(class, "t.class".into()).expect("load");
    let record = binary.pool_records.iter().find(|r| r.token == 2).unwrap();
    assert_eq!(record.value, Some(PoolConstant::String(long.clone())));
    let shown = binary.relocation_symbols.values().next().unwrap();
    assert!(shown.ends_with("...\""), "display text truncates: {shown}");
}

#[test]
fn a_method_handle_that_names_itself_is_unresolved_not_followed() {
    // #1 MethodHandle kind 6 -> #1 (itself); code: ldc_w #1; return
    let class = class_with(&[vec![15, 6, 0, 1]], &[0x13, 0, 1, 0xb1]);
    let binary = LoadedBinary::from_bytes(class, "t.class".into()).expect("load");
    assert!(binary.pool_records.is_empty());
    assert!(binary.relocation_symbols.is_empty());
}
