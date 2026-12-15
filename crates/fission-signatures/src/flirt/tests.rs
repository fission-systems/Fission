//! Tests build `.sig` bytes with a small encoder written from the format
//! description, so no Hex-Rays file is needed (and none is committed).

use super::*;
use flate2::Compression;
use flate2::write::{DeflateEncoder, ZlibEncoder};
use std::io::Write;

fn multiple(n: u32) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else if n < 0x4000 {
        vec![0x80 | (n >> 8) as u8, n as u8]
    } else if n < 0x2000_0000 {
        vec![
            0xc0 | (n >> 24) as u8,
            (n >> 16) as u8,
            (n >> 8) as u8,
            n as u8,
        ]
    } else {
        let mut v = vec![0xe0];
        v.extend(n.to_be_bytes());
        v
    }
}

fn max2(n: u32) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        vec![0x80 | (n >> 8) as u8, n as u8]
    }
}

struct Mod {
    crc_len: u8,
    crc: u16,
    length: u32,
    names: Vec<(u32, u8, &'static str)>, // (delta offset, flag byte or 0xff for none, name)
    tails: Vec<(u32, u8)>,
    refs: Vec<(u32, &'static str)>,
}

fn module(crc_len: u8, crc: u16, name: &'static str) -> Mod {
    Mod {
        crc_len,
        crc,
        length: 40,
        names: vec![(0, 0xff, name)],
        tails: vec![],
        refs: vec![],
    }
}

/// A leaf holding `mods`, each with its own CRC block.
fn leaf(version: u8, mods: &[Mod]) -> Vec<u8> {
    let off = |n| if version >= 9 { multiple(n) } else { max2(n) };
    let cnt = |n| match version {
        ..=7 => vec![],
        8 | 9 => max2(n),
        _ => multiple(n),
    };
    let mut out = multiple(0);
    for (i, m) in mods.iter().enumerate() {
        out.push(m.crc_len);
        out.extend(m.crc.to_be_bytes());
        out.extend(off(m.length));
        for (j, (delta, flag, name)) in m.names.iter().enumerate() {
            out.extend(off(*delta));
            if *flag != 0xff {
                out.push(*flag);
            }
            out.extend(name.as_bytes());
            let mut f = 0u8;
            if j + 1 < m.names.len() {
                f |= PARSE_MORE_PUBLIC_NAMES;
            } else {
                if !m.tails.is_empty() {
                    f |= PARSE_READ_TAIL_BYTES;
                }
                if !m.refs.is_empty() {
                    f |= PARSE_READ_REFERENCED;
                }
                if i + 1 < mods.len() {
                    f |= PARSE_MORE_MODULES;
                }
            }
            out.push(f);
        }
        if !m.tails.is_empty() {
            out.extend(cnt(m.tails.len() as u32));
            for (o, v) in &m.tails {
                out.extend(off(*o));
                out.push(*v);
            }
        }
        if !m.refs.is_empty() {
            out.extend(cnt(m.refs.len() as u32));
            for (o, n) in &m.refs {
                out.extend(off(*o));
                out.push(n.len() as u8);
                out.extend(n.as_bytes());
            }
        }
    }
    out
}

/// `pattern`: `Some(b)` fixed byte, `None` variable. One node, then `sub`.
fn node(pattern: &[Option<u8>], sub: Vec<u8>) -> Vec<u8> {
    let len = pattern.len();
    let mut mask: u64 = 0;
    for (i, b) in pattern.iter().enumerate() {
        if b.is_none() {
            mask |= 1 << (len - 1 - i);
        }
    }
    let mut out = vec![len as u8];
    if len < 0x10 {
        out.extend(max2(mask as u32));
    } else if len <= 0x20 {
        out.extend(multiple(mask as u32));
    } else {
        out.extend(multiple((mask >> 32) as u32));
        out.extend(multiple(mask as u32));
    }
    out.extend(pattern.iter().flatten());
    out.extend(sub);
    out
}

fn tree(children: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = multiple(children.len() as u32);
    for c in children {
        out.extend(c);
    }
    out
}

fn file(version: u8, compress: bool, lib: &str, body: Vec<u8>) -> Vec<u8> {
    let mut out = b"IDASGN".to_vec();
    out.push(version);
    out.push(0); // arch: x86
    out.extend(0x0000_0007u32.to_le_bytes());
    out.extend(1u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend((if compress { FEATURE_COMPRESSED } else { 0 }).to_le_bytes());
    out.extend(1u16.to_le_bytes()); // old_n_functions
    out.extend(0u16.to_le_bytes()); // tree crc
    out.extend([0u8; 12]);
    out.push(lib.len() as u8);
    out.extend(0u16.to_le_bytes());
    if version >= 6 {
        out.extend(1u32.to_le_bytes());
    }
    if version >= 8 {
        out.extend(32u16.to_le_bytes());
    }
    if version >= 10 {
        out.extend(0u16.to_le_bytes());
    }
    out.extend(lib.as_bytes());
    if compress {
        if version < 7 {
            let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
            e.write_all(&body).unwrap();
            out.extend(e.finish().unwrap());
        } else {
            let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
            e.write_all(&body).unwrap();
            out.extend(e.finish().unwrap());
        }
    } else {
        out.extend(body);
    }
    out
}

const PROLOGUE: [Option<u8>; 4] = [Some(0x55), Some(0x89), Some(0xe5), None];

/// 32-byte prelude after the 4 pattern bytes are padded, then `tail` after it.
fn image(prefix: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut v = prefix.to_vec();
    v.resize(32, 0x90);
    v.extend(tail);
    v
}

fn simple(version: u8, compress: bool) -> Vec<u8> {
    let crc = flirt_crc16(&[1, 2, 3, 4]);
    let body = tree(vec![node(
        &PROLOGUE,
        leaf(version, &[module(4, crc, "_strlen")]),
    )]);
    file(version, compress, "libc test", body)
}

fn names(matches: &[FlirtMatch<'_>]) -> Vec<String> {
    matches
        .iter()
        .flat_map(|m| m.module.names.iter().map(|n| n.name.clone()))
        .collect()
}

#[test]
fn crc16_standard_check_value() {
    // CRC-16/X-25 of "123456789" is 0x906e; FLIRT stores it byte-swapped.
    assert_eq!(flirt_crc16(b"123456789"), 0x6e90);
    assert_eq!(flirt_crc16(b""), 0);
}

#[test]
fn variable_width_integers_decode_at_every_boundary() {
    for n in [
        0,
        1,
        0x7f,
        0x80,
        0x3fff,
        0x4000,
        0x1fff_ffff,
        0x2000_0000,
        u32::MAX,
    ] {
        let bytes = multiple(n);
        let mut r = Reader::new(&bytes);
        assert_eq!(r.multiple_bytes().unwrap(), n, "multiple_bytes({n:#x})");
        assert_eq!(r.remaining(), 0);
    }
    for n in [0, 0x7f, 0x80, 0x7fff] {
        let bytes = max2(n);
        let mut r = Reader::new(&bytes);
        assert_eq!(r.max_2_bytes().unwrap(), n);
        assert_eq!(r.remaining(), 0);
    }
}

#[test]
fn parses_header_and_matches_across_versions_and_compression() {
    for version in 5..=10 {
        for compress in [false, true] {
            let bytes = simple(version, compress);
            let db = FlirtDatabase::parse(&bytes)
                .unwrap_or_else(|e| panic!("v{version} compress={compress}: {e}"));
            assert_eq!(db.header().version, version);
            assert_eq!(db.header().library_name, "libc test");
            assert_eq!(db.module_count(), 1);
            // v5 has no pattern_size field; the default prelude applies.
            let code = image(&[0x55, 0x89, 0xe5, 0x99], &[1, 2, 3, 4]);
            assert_eq!(
                names(&db.identify_unreferenced(&code)),
                ["_strlen"],
                "v{version} compress={compress}"
            );
        }
    }
}

#[test]
fn fixed_bytes_must_match_and_variable_bytes_are_wildcards() {
    let db = FlirtDatabase::parse(&simple(9, false)).unwrap();
    assert!(
        db.identify_unreferenced(&image(&[0x55, 0x89, 0xe5, 0x00], &[1, 2, 3, 4]))
            .len()
            == 1
    );
    assert!(
        db.identify_unreferenced(&image(&[0x55, 0x89, 0xe4, 0x00], &[1, 2, 3, 4]))
            .is_empty()
    );
    // Shorter than the pattern.
    assert!(db.identify_unreferenced(&[0x55, 0x89]).is_empty());
}

#[test]
fn crc_mismatch_or_missing_bytes_reject_the_module() {
    let db = FlirtDatabase::parse(&simple(9, false)).unwrap();
    assert!(
        db.identify_unreferenced(&image(&[0x55, 0x89, 0xe5, 0], &[1, 2, 3, 5]))
            .is_empty()
    );
    // CRC span not fully present.
    assert!(
        db.identify_unreferenced(&image(&[0x55, 0x89, 0xe5, 0], &[1, 2, 3]))
            .is_empty()
    );
}

#[test]
fn zero_crc_length_needs_no_bytes_after_the_prelude() {
    let body = tree(vec![node(&PROLOGUE, leaf(9, &[module(0, 0, "_tiny")]))]);
    let db = FlirtDatabase::parse(&file(9, false, "t", body)).unwrap();
    assert_eq!(
        names(&db.identify_unreferenced(&[0x55, 0x89, 0xe5, 0x00])),
        ["_tiny"]
    );
}

#[test]
fn siblings_with_one_prefix_are_told_apart_by_crc() {
    let a = flirt_crc16(&[1, 1]);
    let b = flirt_crc16(&[2, 2]);
    let body = tree(vec![node(
        &PROLOGUE,
        leaf(9, &[module(2, a, "_a"), module(2, b, "_b")]),
    )]);
    let db = FlirtDatabase::parse(&file(9, false, "t", body)).unwrap();
    assert_eq!(db.module_count(), 2);
    assert_eq!(
        names(&db.identify_unreferenced(&image(&[0x55, 0x89, 0xe5, 0], &[2, 2]))),
        ["_b"]
    );
    assert_eq!(
        names(&db.identify_unreferenced(&image(&[0x55, 0x89, 0xe5, 0], &[1, 1]))),
        ["_a"]
    );
}

#[test]
fn several_public_names_use_cumulative_offsets_and_flags() {
    let mut m = module(0, 0, "_first");
    m.names = vec![
        (0, 0xff, "_first"),
        (0x10, FUNCTION_LOCAL, "_second"),
        (0x90, 0xff, "_third"),
    ];
    let body = tree(vec![node(&PROLOGUE, leaf(9, &[m]))]);
    let db = FlirtDatabase::parse(&file(9, false, "t", body)).unwrap();
    let found = db.identify_unreferenced(&[0x55, 0x89, 0xe5, 0]);
    let got: Vec<_> = found[0]
        .module
        .names
        .iter()
        .map(|n| (n.offset, n.name.as_str(), n.local))
        .collect();
    assert_eq!(
        got,
        [
            (0, "_first", false),
            (0x10, "_second", true),
            (0xa0, "_third", false)
        ]
    );
}

#[test]
fn tail_bytes_must_match_after_the_crc_span() {
    let crc = flirt_crc16(&[7]);
    let mut m = module(1, crc, "_t");
    m.tails = vec![(2, 0xab)];
    let body = tree(vec![node(&PROLOGUE, leaf(9, &[m]))]);
    let db = FlirtDatabase::parse(&file(9, false, "t", body)).unwrap();
    // crc_end = 32 + 1; tail at crc_end + 2.
    let good = image(&[0x55, 0x89, 0xe5, 0], &[7, 0, 0, 0xab]);
    let bad = image(&[0x55, 0x89, 0xe5, 0], &[7, 0, 0, 0xac]);
    let short = image(&[0x55, 0x89, 0xe5, 0], &[7]);
    assert_eq!(names(&db.identify_unreferenced(&good)), ["_t"]);
    assert!(db.identify_unreferenced(&bad).is_empty());
    assert!(
        db.identify_unreferenced(&short).is_empty(),
        "out of range is a miss, not a pass"
    );
}

#[test]
fn referenced_functions_need_the_resolver_to_agree() {
    let mut m = module(0, 0, "_caller");
    m.refs = vec![(5, "_callee")];
    let body = tree(vec![node(&PROLOGUE, leaf(9, &[m]))]);
    let db = FlirtDatabase::parse(&file(9, false, "t", body)).unwrap();
    let code = [0x55, 0x89, 0xe5, 0];
    assert!(db.identify_unreferenced(&code).is_empty());
    assert_eq!(
        names(&db.identify(&code, &|r| r.name == "_callee")),
        ["_caller"]
    );
    assert!(db.identify(&code, &|r| r.name == "_other").is_empty());
}

#[test]
fn long_patterns_use_the_wide_variant_mask() {
    // 20 and 40 byte nodes exercise the 32-bit and 64-bit mask branches.
    for len in [0x10usize, 0x20, 0x21, 40] {
        let mut pattern: Vec<Option<u8>> = (0..len).map(|i| Some(i as u8 + 1)).collect();
        pattern[0] = None;
        pattern[len - 1] = None;
        let body = tree(vec![node(&pattern, leaf(9, &[module(0, 0, "_wide")]))]);
        let db = FlirtDatabase::parse(&file(9, false, "t", body)).unwrap();
        let mut code: Vec<u8> = (0..len).map(|i| i as u8 + 1).collect();
        code[0] = 0xee;
        code[len - 1] = 0xdd;
        assert_eq!(
            names(&db.identify_unreferenced(&code)),
            ["_wide"],
            "len {len}"
        );
        code[len / 2] ^= 0xff;
        assert!(db.identify_unreferenced(&code).is_empty(), "len {len}");
    }
}

#[test]
fn nested_nodes_walk_the_prefix_in_order() {
    let inner = node(&[Some(0x89), Some(0xe5)], leaf(9, &[module(0, 0, "_deep")]));
    let outer = node(&[Some(0x55)], tree(vec![inner]));
    let db = FlirtDatabase::parse(&file(9, false, "t", tree(vec![outer]))).unwrap();
    assert_eq!(
        names(&db.identify_unreferenced(&[0x55, 0x89, 0xe5])),
        ["_deep"]
    );
    assert!(db.identify_unreferenced(&[0x55, 0x89, 0xe6]).is_empty());
}

#[test]
fn refuses_files_that_are_not_signatures() {
    assert!(matches!(
        FlirtDatabase::parse(b""),
        Err(FlirtError::BadMagic)
    ));
    assert!(matches!(
        FlirtDatabase::parse(b"NOTASIG....."),
        Err(FlirtError::BadMagic)
    ));
    for v in [0u8, 4, 11, 255] {
        let mut f = simple(9, false);
        f[6] = v;
        assert!(
            matches!(FlirtDatabase::parse(&f), Err(FlirtError::UnsupportedVersion(x)) if x == v),
            "version {v}"
        );
    }
}

#[test]
fn every_truncation_and_single_byte_corruption_is_an_error_or_a_parse_never_a_panic() {
    let mut m = module(2, 0x1234, "_x");
    m.names.push((3, FUNCTION_LOCAL, "_y"));
    m.tails = vec![(1, 9)];
    m.refs = vec![(2, "_r")];
    let good = file(
        9,
        false,
        "lib",
        tree(vec![node(&PROLOGUE, leaf(9, &[m, module(0, 0, "_z")]))]),
    );
    for cut in 0..good.len() {
        let _ = FlirtDatabase::parse(&good[..cut]);
    }
    for i in 0..good.len() {
        for v in [0x00u8, 0x7f, 0x80, 0xc0, 0xe0, 0xff] {
            let mut bad = good.clone();
            bad[i] = v;
            let _ = FlirtDatabase::parse(&bad);
        }
    }
    assert!(FlirtDatabase::parse(&good[..good.len() - 1]).is_err());
}

#[test]
fn a_child_count_larger_than_the_file_is_rejected_before_allocating() {
    let body = multiple(0x1fff_ffff);
    let err = FlirtDatabase::parse(&file(9, false, "t", body)).unwrap_err();
    assert!(matches!(err, FlirtError::Malformed(_)), "{err}");
}

#[test]
fn a_tree_deeper_than_any_prelude_is_rejected() {
    let mut sub = leaf(9, &[module(0, 0, "_d")]);
    for _ in 0..(MAX_DEPTH + 2) {
        sub = tree(vec![node(&[Some(1)], sub)]);
    }
    let err = FlirtDatabase::parse(&file(9, false, "t", sub)).unwrap_err();
    assert!(
        matches!(err, FlirtError::Malformed(m) if m.contains("deep")),
        "{err}"
    );
}

#[test]
fn corrupt_compressed_body_is_a_decompress_error() {
    let mut f = simple(9, true);
    let n = f.len();
    for b in &mut f[n - 6..] {
        *b ^= 0xff;
    }
    assert!(matches!(
        FlirtDatabase::parse(&f),
        Err(FlirtError::Decompress | FlirtError::Truncated | FlirtError::Malformed(_))
    ));
}

fn set_of(files: Vec<Vec<u8>>) -> FlirtDatabaseSet {
    FlirtDatabaseSet {
        databases: files
            .iter()
            .map(|f| FlirtDatabase::parse(f).unwrap())
            .collect(),
        errors: Vec::new(),
    }
}

fn one_module_file(name: &'static str, length: u32) -> Vec<u8> {
    let mut m = module(0, 0, name);
    m.length = length;
    file(9, false, "lib", tree(vec![node(&PROLOGUE, leaf(9, &[m]))]))
}

#[test]
fn naming_requires_the_module_to_fit_the_function() {
    let set = set_of(vec![one_module_file("_f", 158)]);
    let code = [0x55, 0x89, 0xe5, 0];
    // A 158-byte module cannot be a function that ends 112 bytes on.
    assert_eq!(set.name_function(&code, 112), None);
    let got = set.name_function(&code, 158).unwrap();
    assert_eq!(
        (got.name.as_str(), got.library.as_str(), got.module_length),
        ("_f", "lib", 158)
    );
}

#[test]
fn naming_is_refused_when_modules_disagree_and_kept_when_they_agree() {
    let code = [0x55, 0x89, 0xe5, 0];
    let two = set_of(vec![one_module_file("_a", 10), one_module_file("_b", 10)]);
    assert_eq!(two.name_function(&code, 100), None);
    let same = set_of(vec![one_module_file("_a", 10), one_module_file("_a", 12)]);
    assert_eq!(same.name_function(&code, 100).unwrap().name, "_a");
    // The module that does not fit is not a competitor.
    let one_fits = set_of(vec![one_module_file("_a", 10), one_module_file("_b", 500)]);
    assert_eq!(one_fits.name_function(&code, 100).unwrap().name, "_a");
}

#[test]
fn naming_ignores_placeholders_collisions_and_names_not_at_offset_zero() {
    let code = [0x55, 0x89, 0xe5, 0];
    assert_eq!(
        set_of(vec![one_module_file("?", 10)]).name_function(&code, 100),
        None
    );

    let mut m = module(0, 0, "_c");
    m.names = vec![(0, FUNCTION_COLLISION, "_c")];
    let f = file(9, false, "lib", tree(vec![node(&PROLOGUE, leaf(9, &[m]))]));
    assert_eq!(set_of(vec![f]).name_function(&code, 100), None);

    let mut m = module(0, 0, "_inner");
    m.names = vec![(4, 0xff, "_inner")];
    let f = file(9, false, "lib", tree(vec![node(&PROLOGUE, leaf(9, &[m]))]));
    assert_eq!(set_of(vec![f]).name_function(&code, 100), None);
}

#[test]
fn naming_reports_the_other_names_of_the_module() {
    let mut m = module(0, 0, "_main");
    m.length = 64;
    m.names = vec![(0, 0xff, "_main"), (0x20, 0xff, "_helper")];
    let f = file(9, false, "lib", tree(vec![node(&PROLOGUE, leaf(9, &[m]))]));
    let got = set_of(vec![f])
        .name_function(&[0x55, 0x89, 0xe5, 0], 64)
        .unwrap();
    assert_eq!(got.also, [(0x20, "_helper".to_string())]);
}

#[test]
fn open_all_filters_by_processor_and_reports_unreadable_files() {
    let dir = fission_util::tempdir::tempdir().unwrap();
    let x86 = dir.path().join("x86.sig");
    let arm = dir.path().join("arm.sig");
    let bad = dir.path().join("bad.sig");
    std::fs::write(&x86, one_module_file("_a", 10)).unwrap();
    let mut other = one_module_file("_a", 10);
    other[7] = 13; // processor field
    std::fs::write(&arm, other).unwrap();
    std::fs::write(&bad, b"garbage").unwrap();
    let paths = vec![x86, arm, bad.clone()];

    let for_x86 = FlirtDatabaseSet::open_all(&paths, true);
    assert_eq!(for_x86.databases.len(), 1);
    assert_eq!(for_x86.errors.len(), 1);
    assert_eq!(for_x86.errors[0].0, bad);
    assert!(FlirtDatabaseSet::open_all(&paths, false).databases.len() == 1);
}

#[test]
fn rel32_target_follows_call_and_jmp_and_nothing_else() {
    // call +0x10 at offset 4 (opcode), operand at 5: target = start + 5 + 4 + 0x10.
    let mut code = vec![0x90; 4];
    code.push(0xe8);
    code.extend(0x10i32.to_le_bytes());
    assert_eq!(x86_rel32_target(&code, 0x1000, 5), Some(0x1000 + 9 + 0x10));
    // A backwards jmp.
    let mut code = vec![0xe9];
    code.extend((-0x20i32).to_le_bytes());
    assert_eq!(x86_rel32_target(&code, 0x2000, 1), Some(0x2000 + 5 - 0x20));
    // Not a call or jmp before the operand.
    let mut code = vec![0x8b];
    code.extend(0x10i32.to_le_bytes());
    assert_eq!(x86_rel32_target(&code, 0x1000, 1), None);
    // Operand cut short, offset 0 (no opcode byte), offset past the end.
    assert_eq!(x86_rel32_target(&[0xe8, 1, 2, 3], 0, 1), None);
    assert_eq!(x86_rel32_target(&[0xe8, 1, 2, 3, 4], 0, 0), None);
    assert_eq!(x86_rel32_target(&[0xe8], 0, u32::MAX), None);
}

#[test]
fn naming_with_references_asks_the_resolver_and_without_one_refuses() {
    let mut m = module(0, 0, "_caller");
    m.length = 10;
    m.refs = vec![(5, "_callee")];
    let f = file(9, false, "lib", tree(vec![node(&PROLOGUE, leaf(9, &[m]))]));
    let set = set_of(vec![f]);
    let code = [0x55, 0x89, 0xe5, 0];
    assert_eq!(set.name_function(&code, 100), None);
    assert_eq!(
        set.name_function_with(&code, 100, &|r| r.name == "_callee")
            .unwrap()
            .name,
        "_caller"
    );
    assert_eq!(
        set.name_function_with(&code, 100, &|r| r.name == "_other"),
        None
    );
}

#[test]
fn x86_indirect_slot_reads_call_and_jmp_through_memory() {
    // 64-bit: `call [rip+0x10]` at 0x1000, operand at offset 2, next ip 0x1006.
    let call64 = [0xff, 0x15, 0x10, 0x00, 0x00, 0x00];
    assert_eq!(x86_indirect_slot(&call64, 0x1000, 2, true), Some(0x1016));
    // `jmp [rip-0x20]`.
    let jmp64 = [0xff, 0x25, 0xe0, 0xff, 0xff, 0xff];
    assert_eq!(
        x86_indirect_slot(&jmp64, 0x2000, 2, true),
        Some(0x2006 - 0x20)
    );
    // 32-bit: the operand is the slot's address.
    let call32 = [0xff, 0x15, 0x08, 0x20, 0x40, 0x00];
    assert_eq!(x86_indirect_slot(&call32, 0x1000, 2, false), Some(0x402008));
    // Another ModRM (`call [rax]`, `call [rip]` with a register form), a
    // `call rel32`, an operand past the end, and an offset before the opcode.
    assert_eq!(
        x86_indirect_slot(&[0xff, 0x10, 0, 0, 0, 0], 0, 2, true),
        None
    );
    assert_eq!(x86_indirect_slot(&[0xe8, 0, 0, 0, 0, 0], 0, 2, true), None);
    assert_eq!(x86_indirect_slot(&call64, 0, 4, true), None);
    assert_eq!(x86_indirect_slot(&call64, 0, 1, true), None);
    assert_eq!(x86_indirect_slot(&call64, 0, u32::MAX, true), None);
}

#[test]
fn an_import_name_matches_plain_or_with_the_imp_prefix_and_only_whole() {
    assert!(flirt_import_name_matches(
        "GetLastError",
        "KERNEL32.dll!GetLastError"
    ));
    assert!(flirt_import_name_matches(
        "__imp_GetLastError",
        "KERNEL32.dll!GetLastError"
    ));
    assert!(flirt_import_name_matches("Sleep", "Sleep"));
    assert!(!flirt_import_name_matches(
        "GetLastErrorEx",
        "KERNEL32.dll!GetLastError"
    ));
    assert!(!flirt_import_name_matches(
        "__imp_GetLast",
        "KERNEL32.dll!GetLastError"
    ));
    assert!(!flirt_import_name_matches("", "KERNEL32.dll!"));
    assert!(!flirt_import_name_matches("", ""));
}

/// One file holding a module with a reference and one without, both matching
/// the same bytes: `_plain` needs nothing, `_rival` needs a global `_g`.
fn plain_and_rival(rival_name: &'static str, rival_length: u32) -> FlirtDatabaseSet {
    let mut rival = module(0, 0, rival_name);
    rival.length = rival_length;
    rival.refs = vec![(4, "_g")];
    let mut plain = module(0, 0, "_plain");
    plain.length = 10;
    set_of(vec![file(
        9,
        false,
        "lib",
        tree(vec![node(&PROLOGUE, leaf(9, &[plain, rival]))]),
    )])
}

#[test]
fn a_rival_that_cannot_be_checked_vetoes_the_name_of_a_sibling_without_references() {
    let code = [0x55, 0x89, 0xe5, 0, 0, 0, 0, 0, 0, 0];
    let set = plain_and_rival("_rival", 10);
    let check = |result: ReferenceCheck| move |_: &FlirtReference| result;
    // The reference is a global nobody can name: the sibling might be the real one.
    assert_eq!(
        set.name_function_checked(&code, 100, &check(ReferenceCheck::Unverifiable)),
        None
    );
    // The reference was checked and does not hold: only `_plain` can match.
    assert_eq!(
        set.name_function_checked(&code, 100, &check(ReferenceCheck::Fails))
            .unwrap()
            .name,
        "_plain"
    );
    // Both confirmed with different names is the old disagreement rule.
    assert_eq!(
        set.name_function_checked(&code, 100, &check(ReferenceCheck::Holds)),
        None
    );
    // The boolean form keeps its meaning: an unconfirmed reference fails.
    assert_eq!(set.name_function(&code, 100).unwrap().name, "_plain");
}

#[test]
fn a_rival_with_the_same_name_or_one_that_does_not_fit_is_no_veto() {
    let code = [0x55, 0x89, 0xe5, 0, 0, 0, 0, 0, 0, 0];
    let unverifiable = |_: &FlirtReference| ReferenceCheck::Unverifiable;
    // Same name: the global does not change the answer.
    let same = plain_and_rival("_plain", 10);
    assert_eq!(
        same.name_function_checked(&code, 100, &unverifiable)
            .unwrap()
            .name,
        "_plain"
    );
    // A rival longer than the function is not a candidate either.
    let long = plain_and_rival("_rival", 500);
    assert_eq!(
        long.name_function_checked(&code, 100, &unverifiable)
            .unwrap()
            .name,
        "_plain"
    );
    // A rival that is a placeholder or a collision is not a candidate.
    let placeholder = plain_and_rival("?", 10);
    assert_eq!(
        placeholder
            .name_function_checked(&code, 100, &unverifiable)
            .unwrap()
            .name,
        "_plain"
    );
}

#[test]
fn a_module_that_only_unverifiable_references_could_name_is_not_accepted() {
    let code = [0x55, 0x89, 0xe5, 0, 0, 0, 0, 0, 0, 0];
    let mut only = module(0, 0, "_rival");
    only.length = 10;
    only.refs = vec![(4, "_g")];
    let set = set_of(vec![file(
        9,
        false,
        "lib",
        tree(vec![node(&PROLOGUE, leaf(9, &[only]))]),
    )]);
    assert_eq!(
        set.name_function_checked(&code, 100, &|_| ReferenceCheck::Unverifiable),
        None
    );
}

#[test]
fn x86_data_operand_reads_an_address_or_a_rip_relative_displacement() {
    // 32-bit `mov eax, [0x00403010]`: the operand is the address.
    let mov32 = [0x8b, 0x05, 0x10, 0x30, 0x40, 0x00, 0xc3];
    assert_eq!(x86_data_operand(&mov32, 0x1000, 2, false), Some(0x403010));
    // 64-bit `mov rax, [rip+0x20]` (48 8b 05 20 00 00 00) at 0x1000: next ip 0x1007.
    let mov64 = [0x48, 0x8b, 0x05, 0x20, 0x00, 0x00, 0x00, 0xc3];
    assert_eq!(
        x86_data_operand(&mov64, 0x1000, 3, true),
        Some(0x1007 + 0x20)
    );
    // `lea rcx, [rip-0x10]`: ModRM 0d.
    let lea = [0x48, 0x8d, 0x0d, 0xf0, 0xff, 0xff, 0xff];
    assert_eq!(x86_data_operand(&lea, 0x2000, 3, true), Some(0x2007 - 0x10));
    // 64-bit code with another ModRM (`mov rax, [rax+0x20]` has mod 10) is not read.
    let based = [0x48, 0x8b, 0x80, 0x20, 0x00, 0x00, 0x00];
    assert_eq!(x86_data_operand(&based, 0x1000, 3, true), None);
    // The operand must lie inside the code, and the byte before it exist.
    assert_eq!(x86_data_operand(&mov64, 0, 6, true), None);
    assert_eq!(x86_data_operand(&mov64, 0, 0, true), None);
    assert_eq!(x86_data_operand(&mov32, 0, u32::MAX, false), None);
}

#[test]
fn a_file_or_body_over_the_limit_is_refused_before_it_is_parsed() {
    // The same valid file passes with room and is refused when it does not fit,
    // whether it is compressed or not.
    for compress in [false, true] {
        let bytes = file(
            9,
            compress,
            "lib",
            tree(vec![node(&PROLOGUE, leaf(9, &[module(0, 0, "_f")]))]),
        );
        assert!(FlirtDatabase::parse_limited(&bytes, 1 << 20).is_ok());
        assert!(matches!(
            FlirtDatabase::parse_limited(&bytes, bytes.len() as u64 - 1),
            Err(FlirtError::TooLarge)
        ));
    }
}

#[test]
fn a_body_that_inflates_past_the_limit_is_refused_though_the_file_is_small() {
    // 100 kB of zeros deflate to a few hundred bytes.
    let zeros = vec![0u8; 100_000];
    for version in [6u8, 9] {
        let packed = if version < 7 {
            let mut e = DeflateEncoder::new(Vec::new(), Compression::best());
            e.write_all(&zeros).unwrap();
            e.finish().unwrap()
        } else {
            let mut e = ZlibEncoder::new(Vec::new(), Compression::best());
            e.write_all(&zeros).unwrap();
            e.finish().unwrap()
        };
        assert!(packed.len() < 1_000, "the input must be a small file");
        assert_eq!(inflate(version, &packed, 100_000).unwrap().len(), 100_000);
        assert!(matches!(
            inflate(version, &packed, 99_999),
            Err(FlirtError::TooLarge)
        ));
    }
}

#[test]
fn open_refuses_a_file_over_the_limit_without_reading_it_all() {
    let dir = std::env::temp_dir().join(format!("fission-flirt-limit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("big.sig");
    let bytes = one_module_file("_f", 10);
    std::fs::write(&path, &bytes).unwrap();
    assert!(FlirtDatabase::open_limited(&path, 1 << 20).is_ok());
    assert!(matches!(
        FlirtDatabase::open_limited(&path, bytes.len() as u64 - 1),
        Err(FlirtError::TooLarge)
    ));
    // A sparse file claims far more than it holds: refused on its length.
    let sparse = dir.join("sparse.sig");
    let handle = std::fs::File::create(&sparse).unwrap();
    handle.set_len(1 << 40).unwrap();
    assert!(matches!(
        FlirtDatabase::open_limited(&sparse, 1 << 20),
        Err(FlirtError::TooLarge)
    ));
    let _ = std::fs::remove_dir_all(dir);
}

fn named_module(length: u32, names: Vec<(u32, &'static str)>) -> Mod {
    let mut m = module(0, 0, "_unused");
    m.length = length;
    m.names = names
        .into_iter()
        .map(|(delta, n)| (delta, 0xff, n))
        .collect();
    m
}

fn set_with(mods: &[Mod]) -> FlirtDatabaseSet {
    set_of(vec![file(
        9,
        false,
        "lib",
        tree(vec![node(&PROLOGUE, leaf(9, mods))]),
    )])
}

const CODE: [u8; 4] = [0x55, 0x89, 0xe5, 0];

#[test]
fn a_module_that_names_its_entry_two_ways_is_no_answer() {
    let two = set_with(&[named_module(10, vec![(0, "_a"), (0, "_b")])]);
    assert_eq!(two.name_function(&CODE, 100), None);
    // The same name twice, or beside a placeholder, is one answer.
    let same = set_with(&[named_module(10, vec![(0, "_a"), (0, "_a")])]);
    assert_eq!(same.name_function(&CODE, 100).unwrap().name, "_a");
    let beside_placeholder = set_with(&[named_module(10, vec![(0, "?"), (0, "_a")])]);
    assert_eq!(
        beside_placeholder.name_function(&CODE, 100).unwrap().name,
        "_a"
    );
    // As a rival it disagrees with whatever else answers.
    let plain = set_with(&[named_module(10, vec![(0, "_a")])]);
    let both = set_of(vec![
        file(
            9,
            false,
            "lib",
            tree(vec![node(
                &PROLOGUE,
                leaf(9, &[named_module(10, vec![(0, "_x"), (0, "_y")])]),
            )]),
        ),
        file(
            9,
            false,
            "lib",
            tree(vec![node(
                &PROLOGUE,
                leaf(9, &[named_module(10, vec![(0, "_x")])]),
            )]),
        ),
    ]);
    assert!(plain.name_function(&CODE, 100).is_some());
    assert_eq!(both.name_function(&CODE, 100), None);
}

#[test]
fn inner_names_are_kept_only_where_every_module_agrees_and_they_are_usable() {
    let got = set_with(&[
        // offset 4 agreed, offset 8 disputed, offset 12 beyond the module, 6 a placeholder
        named_module(10, vec![(0, "_entry"), (4, "_in4"), (2, "?"), (2, "_in8")]),
        named_module(
            10,
            vec![(0, "_entry"), (4, "_in4"), (4, "_other8"), (4, "_far")],
        ),
    ])
    .name_function(&CODE, 100)
    .unwrap();
    assert_eq!(got.name, "_entry");
    assert_eq!(got.also, vec![(4, "_in4".to_string())]);
}

#[test]
fn a_name_inside_the_module_is_kept_when_the_other_modules_do_not_name_it() {
    let got = set_with(&[
        named_module(20, vec![(0, "_entry"), (8, "_inner")]),
        named_module(20, vec![(0, "_entry")]),
    ])
    .name_function(&CODE, 100)
    .unwrap();
    assert_eq!(got.also, vec![(8, "_inner".to_string())]);
}
