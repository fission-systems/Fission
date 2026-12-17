//! The packed `.fpk` tables must answer exactly what the `.fidbf` they were
//! built from answers.
//!
//! Written while FID was matching nothing on any binary. A packing that
//! dropped or mangled records would produce that symptom no matter how the
//! hashes are computed, so it had to be ruled out before blaming the hashing
//! side -- and this keeps it ruled out.
//!
//! Opt-in (`--ignored`): the source databases live in the gitignored
//! `utils/source/fid/`, and only the packed tables are committed. It used to
//! skip when they were absent -- in every checkout including CI -- and report
//! itself passed.
use fission_signatures::fidbf::fpk_store::LazyFidDatabase;
use fission_signatures::fidbf::parse_fidbf;
use std::path::PathBuf;

fn utils_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../utils")
}

#[test]
#[ignore = "needs the gitignored utils/source/fid/ databases; run with --ignored"]
fn packed_tables_answer_what_the_source_database_answers() {
    let root = utils_root();
    let mut checked = 0usize;
    for db in [
        "gcc-x86.LE.64.default",
        "libc-x86.LE.64.default",
        "libc-ARM.LE.32.v8",
        "gcc-ARM.LE.32.v8",
    ] {
        let source = root.join(format!("source/fid/{db}.fidbf"));
        assert!(
            source.exists(),
            "source database absent: {}",
            source.display()
        );
        let eager = parse_fidbf(&source).expect("source database parses");
        // `LazyFidDatabase::open` derives `<stem>.fn.fpk` itself, so it takes
        // the stem-bearing path the resource provider hands it rather than a
        // table path.
        let lazy = LazyFidDatabase::open(&root.join(format!("signatures/fid/{db}.fidbf")))
            .unwrap_or_else(|| panic!("{db}: packed tables open"));

        // Sampled across the whole table rather than off the front, so a
        // truncation and a corruption do not look alike.
        let step = (eager.functions.len() / 200).max(1);
        for f in eager.functions.iter().step_by(step).take(200) {
            let from_source = eager.identify_by_hashes(f.full_hash, f.specific_hash);
            let from_packed = lazy.identify_by_hashes(f.full_hash, f.specific_hash);
            assert_eq!(
                from_source.is_empty(),
                from_packed.is_empty(),
                "{db}: {} answered by one form and not the other",
                f.name
            );
            if from_source.is_empty() {
                continue;
            }
            let source_names: Vec<&str> = from_source.iter().map(|m| m.name.as_str()).collect();
            let packed_names: Vec<&str> = from_packed.iter().map(|m| m.name.as_str()).collect();
            assert!(
                packed_names.contains(&f.name.as_str()),
                "{db}: packed lost {}; got {packed_names:?} against {source_names:?}",
                f.name
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 4);
}

// ---------------------------------------------------------------------------
// Shipped-pack round-trip gate (ADR 0022 step 4).
//
// Every `.fpk` compiled into the binary must be reproducible from its own
// records with the settings written down here. A new pack without a row fails
// the gate rather than being skipped, so nothing ships that the Rust writers
// cannot regenerate.
// ---------------------------------------------------------------------------

use fission_signatures::fpk::{self, FpkReader, RecordKey, content_matches, pack_keyed};
use fission_signatures::regen;

/// What "reproduced" means for a pack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// The repacked image is identical, byte for byte.
    Bytes,
    /// Same kind, codec, records, blocks and block keys; compressed bytes may
    /// differ. Used where the shipped pack came from another compressor build
    /// (Python's zlib; a different libzstd).
    Content,
}

/// File name, class, key, block target, keep key runs.
type Setting = (&'static str, Class, RecordKey, usize, bool);

const P0: RecordKey = RecordKey::PipeField(0);
/// The block targets are the modules' own constants, so a drift in a regen
/// writer breaks this gate instead of passing against a stale literal.
const BLOCK: usize = fpk::BLOCK_TARGET_DEFAULT;
const EXPORTS_BLOCK: usize = regen::exports::PACK_BLOCK;
const ORDINALS_BLOCK: usize = regen::ordinals::PACK_BLOCK;
const SHIPPED: &[Setting] = &[
    // zstd
    (
        "ghidra_exports.fpk",
        Class::Content,
        P0,
        EXPORTS_BLOCK,
        false,
    ),
    ("ordinals.fpk", Class::Content, P0, ORDINALS_BLOCK, false),
    ("go.fn.fpk", Class::Content, P0, BLOCK, true),
    ("go.ty.fpk", Class::Content, P0, BLOCK, true),
    // zlib. `die_signatures` holds JSON records but is packed as pipe text
    // (kind 1), keyed by everything before the first `|`.
    ("die_signatures.fpk", Class::Bytes, P0, BLOCK, false),
    (
        "generic_clib_64_signatures.fpk",
        Class::Bytes,
        P0,
        BLOCK,
        false,
    ),
    (
        "generic_clib_signatures.fpk",
        Class::Bytes,
        P0,
        BLOCK,
        false,
    ),
    ("mac_osx_signatures.fpk", Class::Content, P0, BLOCK, false),
    ("ntoskrnl_signatures.fpk", Class::Content, P0, BLOCK, false),
    ("structures.bysize.fpk", Class::Content, P0, BLOCK, false),
    (
        "structures.fpk",
        Class::Content,
        RecordKey::JsonName,
        BLOCK,
        false,
    ),
    ("wdk_signatures.fpk", Class::Content, P0, BLOCK, false),
    ("win_api_signatures.fpk", Class::Content, P0, BLOCK, false),
];

/// Repack every `(path, bytes)` pack from its own records and compare.
/// Errors name the pack and the first difference.
fn check_packs(table: &[Setting], packs: &[(&str, &[u8])]) -> Result<(), String> {
    let mut seen = vec![false; table.len()];
    for (path, bytes) in packs {
        let name = path.rsplit('/').next().unwrap_or(path);
        let Some(row) = table.iter().position(|s| s.0 == name) else {
            return Err(format!(
                "{path}: no entry in SHIPPED; add its class and settings"
            ));
        };
        seen[row] = true;
        let (_, class, key, block, runs) = table[row];
        let original = FpkReader::from_bytes(bytes.to_vec()).map_err(|e| format!("{path}: {e}"))?;
        let records = original.read_all().map_err(|e| format!("{path}: {e}"))?;
        let codec = u16::from_le_bytes([bytes[6], bytes[7]]);
        let image = pack_keyed(&records, original.kind(), codec, key, block, runs);
        match class {
            Class::Bytes if image != *bytes => {
                return Err(format!("{path}: repacked bytes differ"));
            }
            Class::Bytes => {}
            Class::Content => {
                let again = FpkReader::from_bytes(image).map_err(|e| format!("{path}: {e}"))?;
                content_matches(&original, &again).map_err(|e| format!("{path}: {e}"))?;
            }
        }
    }
    if let Some(row) = seen.iter().position(|s| !s) {
        return Err(format!("{}: in SHIPPED but not embedded", table[row].0));
    }
    Ok(())
}

#[test]
fn every_shipped_pack_repacks_from_its_own_records() {
    let files: Vec<_> = fission_core::resources::embedded_files()
        .filter_map(|f| match f {
            fission_core::resources::ResourceFile::Embedded { path, bytes }
                if path.ends_with(".fpk") =>
            {
                Some((path, bytes))
            }
            _ => None,
        })
        .collect();
    if let Err(e) = check_packs(SHIPPED, &files) {
        panic!("{e}");
    }
}

fn embedded_pack(name: &str) -> (&'static str, &'static [u8]) {
    fission_core::resources::embedded_files()
        .find_map(|f| match f {
            fission_core::resources::ResourceFile::Embedded { path, bytes }
                if path.rsplit('/').next() == Some(name) =>
            {
                Some((path, bytes))
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("{name} is embedded"))
}

/// The module writers, fed the shipped records, must reproduce the pack. This
/// covers the pipe-text packs `regen::text_pack::pack_text` writes. Not
/// covered (inputs not in the repo, other settings): `ghidra_exports`,
/// `ordinals` and `go.*` (zstd; their writers take upstream tables, not
/// records).
#[test]
fn text_pack_reproduces_the_shipped_pipe_text_packs() {
    for name in [
        "die_signatures.fpk",
        "generic_clib_64_signatures.fpk",
        "generic_clib_signatures.fpk",
        "mac_osx_signatures.fpk",
        "ntoskrnl_signatures.fpk",
        "wdk_signatures.fpk",
        "win_api_signatures.fpk",
    ] {
        let (path, bytes) = embedded_pack(name);
        let original = FpkReader::from_bytes(bytes.to_vec()).expect("opens");
        let text = original.read_all().expect("reads").join("\n");
        let again = FpkReader::from_bytes(regen::text_pack::pack_text(&text, original.kind()))
            .expect("repacked opens");
        if let Err(e) = content_matches(&original, &again) {
            panic!("{path}: {e}");
        }
    }
}

/// `structures.fpk` and `structures.bysize.fpk` from the shipped struct
/// records, through the module's own merge and pack path. (The corpus files
/// that produced them are not in the repo, so the merge input is the pack.)
#[test]
fn structures_pack_reproduces_the_shipped_structures_packs() {
    let (path, bytes) = embedded_pack("structures.fpk");
    let original = FpkReader::from_bytes(bytes.to_vec()).expect("opens");
    let items: Vec<serde_json::Value> = original
        .read_all()
        .expect("reads")
        .iter()
        .map(|r| serde_json::from_str(r).expect("record is JSON"))
        .collect();
    let (merged, _) =
        regen::structures::merge(&[("shipped".to_owned(), true, items)]).expect("merges");
    let (names, sizes) = regen::structures::pack_merged(&merged).expect("packs");
    let again = FpkReader::from_bytes(names).expect("repacked opens");
    if let Err(e) = content_matches(&original, &again) {
        panic!("{path}: {e}");
    }
    let (path, bytes) = embedded_pack("structures.bysize.fpk");
    let original = FpkReader::from_bytes(bytes.to_vec()).expect("opens");
    let again = FpkReader::from_bytes(sizes).expect("repacked opens");
    if let Err(e) = content_matches(&original, &again) {
        panic!("{path}: {e}");
    }
}

#[test]
fn a_pack_without_a_class_fails_the_gate() {
    let image = pack_keyed(
        &["a|1".to_string()],
        1,
        fission_signatures::fpk::CODEC_ZLIB,
        P0,
        BLOCK,
        false,
    );
    let err = check_packs(SHIPPED, &[("x/new_pack.fpk", &image)]).unwrap_err();
    assert!(err.contains("new_pack.fpk"), "{err}");
    // And a row whose pack is gone fails too.
    let err = check_packs(&SHIPPED[..1], &[]).unwrap_err();
    assert!(err.contains("not embedded"), "{err}");
}

#[test]
fn the_gate_detects_a_wrong_key() {
    let (path, bytes) = fission_core::resources::embedded_files()
        .find_map(|f| match f {
            fission_core::resources::ResourceFile::Embedded { path, bytes }
                if path.ends_with("/structures.fpk") =>
            {
                Some((path, bytes))
            }
            _ => None,
        })
        .expect("structures.fpk is embedded");
    let wrong: &[Setting] = &[("structures.fpk", Class::Content, P0, BLOCK, false)];
    let err = check_packs(wrong, &[(path, bytes)]).unwrap_err();
    assert!(
        err.contains("structures.fpk") && err.contains("block count"),
        "{err}"
    );
}

// ---------------------------------------------------------------------------
// Shipped JSON round-trip: `enum_groups.json` was written by Python's
// `json.dump(table, fh, indent=1, sort_keys=True)`, and `regen::py_json` must
// reproduce it from its own parsed value. `serde_json` keeps every member
// value (they fit `i64`/`u64`) and key order is irrelevant under `sort_keys`.
// ---------------------------------------------------------------------------

#[test]
fn enum_groups_json_reserializes_to_the_shipped_bytes() {
    use fission_signatures::regen::py_json;
    let (path, bytes) = fission_core::resources::embedded_files()
        .find_map(|f| match f {
            fission_core::resources::ResourceFile::Embedded { path, bytes }
                if path.ends_with("/enum_groups.json") =>
            {
                Some((path, bytes))
            }
            _ => None,
        })
        .expect("enum_groups.json is embedded");
    let text = std::str::from_utf8(bytes).expect("enum_groups.json is UTF-8");
    let value: serde_json::Value = serde_json::from_str(text).expect("enum_groups.json parses");
    let again = py_json::to_string(&value, Some(1), true);
    assert!(again == text, "{path}: re-serialized bytes differ");
}
