//! RetDec `.ord` tables to `x86_ordinals.json` / `arm_ordinals.json`, and
//! those to `ordinals.fpk`: the Rust counterpart of
//! `retdec_ordinals_extract.py` and `pack_ordinals.py`.
//!
//! Sources are RetDec's `support/ordinals/{x86,arm}/*.ord`, one file per DLL,
//! lines of `<ordinal> <export_name>`.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

use super::py_json::{self, Separators};
use super::text_pack::records_from_text;
use crate::fpk::{CODEC_ZSTD_ROW, RecordKey, pack_keyed};

/// Block target of the shipped `ordinals.fpk`.
pub const PACK_BLOCK: usize = 262_144;
/// Pipe text: `<dll>|<ordinal>:<name>,...`.
const KIND_PIPE_TEXT: u16 = 1;

/// DLL name to (ordinal text to export name). Both levels sort by code point,
/// which is `json.dumps(sort_keys=True)` order.
pub type Tables = BTreeMap<String, BTreeMap<String, String>>;

/// Python `str.strip()` whitespace: Unicode `White_Space` plus U+001C..U+001F.
fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// One `.ord` file. Lines end at `\n`, `\r\n` or `\r` (Python text mode);
/// invalid UTF-8 becomes U+FFFD (`errors="replace"`). A line counts when it
/// is `<digits> <name>` with a non-empty name after stripping; a repeated
/// ordinal keeps its last name.
pub fn parse_ord_bytes(bytes: &[u8]) -> BTreeMap<String, String> {
    parse_ord(&String::from_utf8_lossy(bytes))
}

/// [`parse_ord_bytes`] over text already decoded.
pub fn parse_ord(text: &str) -> BTreeMap<String, String> {
    let mut entries = BTreeMap::new();
    for line in text.replace("\r\n", "\n").split(['\n', '\r']) {
        let Some((ordinal, name)) = line.split_once(' ') else {
            continue;
        };
        // ASCII digits only; Python's `isdigit` also accepts other Unicode
        // digits, which no RetDec table uses.
        if ordinal.is_empty() || !ordinal.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let name = name.trim_matches(is_py_space);
        if name.is_empty() {
            continue;
        }
        entries.insert(ordinal.to_owned(), name.to_owned());
    }
    entries
}

/// Merge `(file name, contents)` pairs into one table per DLL, as
/// `retdec_ordinals_extract.py` does: only `*.ord` names count, the DLL is
/// the lowercased stem plus `.dll`, files are taken in name order, and a file
/// with no entries is skipped. Returns the tables, the file count and the
/// entry count.
pub fn extract(files: &[(String, Vec<u8>)]) -> (Tables, usize, usize) {
    let mut sorted: Vec<&(String, Vec<u8>)> = files.iter().collect();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut tables = Tables::new();
    let (mut n_files, mut n_entries) = (0, 0);
    for (name, bytes) in sorted {
        let Some(stem) = name.strip_suffix(".ord") else {
            continue;
        };
        // `os.path.splitext(".ord")` is `(".ord", "")`: a leading dot is not an extension.
        let stem = if stem.is_empty() { name.as_str() } else { stem };
        let entries = parse_ord_bytes(bytes);
        if entries.is_empty() {
            continue;
        }
        n_files += 1;
        n_entries += entries.len();
        tables.insert(format!("{}.dll", stem.to_lowercase()), entries);
    }
    (tables, n_files, n_entries)
}

/// [`extract`] over a directory of `.ord` files.
pub fn extract_dir(dir: &Path) -> std::io::Result<(Tables, usize, usize)> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(".ord")
        {
            files.push((name.to_owned(), std::fs::read(&path)?));
        }
    }
    Ok(extract(&files))
}

/// The `*_ordinals.json` text: sorted keys, compact separators, ASCII only,
/// no trailing newline (`json.dumps(.., sort_keys=True, separators=(",", ":"))`).
pub fn tables_to_json(tables: &Tables) -> String {
    py_json::to_string_with(&tables_to_value(tables), None, true, Separators::Compact)
}

fn tables_to_value(tables: &Tables) -> Value {
    Value::Object(
        tables
            .iter()
            .map(|(dll, entries)| {
                (
                    dll.clone(),
                    Value::Object(
                        entries
                            .iter()
                            .map(|(o, n)| (o.clone(), Value::String(n.clone())))
                            .collect(),
                    ),
                )
            })
            .collect(),
    )
}

/// Read an `*_ordinals.json` back into tables.
pub fn tables_from_json(text: &str) -> Result<Tables, String> {
    let value: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let bad = || "expected {dll: {ordinal: name}}".to_string();
    let mut tables = Tables::new();
    for (dll, entries) in value.as_object().ok_or_else(bad)? {
        let target = tables.entry(dll.clone()).or_default();
        for (ordinal, name) in entries.as_object().ok_or_else(bad)? {
            target.insert(ordinal.clone(), name.as_str().ok_or_else(bad)?.to_owned());
        }
    }
    Ok(tables)
}

/// Merge the source tables in order. The first source to define an ordinal
/// of a DLL wins, as `OrdinalDatabase::load` resolves it.
pub fn merge_sources(sources: &[Tables]) -> Tables {
    let mut merged = Tables::new();
    for source in sources {
        for (dll, entries) in source {
            let target = merged.entry(dll.clone()).or_default();
            for (ordinal, name) in entries {
                target
                    .entry(ordinal.clone())
                    .or_insert_with(|| name.clone());
            }
        }
    }
    merged
}

/// Compare two decimal strings as integers, however long.
fn cmp_decimal(a: &str, b: &str) -> std::cmp::Ordering {
    let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// One `<dll>|<ordinal>:<name>,...` record per DLL, ordinals in numeric order.
pub fn records(merged: &Tables) -> Vec<String> {
    merged
        .iter()
        .map(|(dll, entries)| {
            let mut ordered: Vec<(&String, &String)> = entries.iter().collect();
            // Stable, so equal numbers (`01`, `1`) keep string order.
            ordered.sort_by(|a, b| cmp_decimal(a.0, b.0));
            let body: Vec<String> = ordered.iter().map(|(o, n)| format!("{o}:{n}")).collect();
            format!("{dll}|{}", body.join(","))
        })
        .collect()
}

/// The shipped `ordinals.fpk`: zstd row blocks of [`PACK_BLOCK`], keyed by
/// the DLL name. Records pass through the same line filter as the retired `fpk_pack.py`'s
/// text input.
pub fn pack(merged: &Tables) -> Vec<u8> {
    let text = records(merged).join("\n");
    pack_keyed(
        &records_from_text(&text),
        KIND_PIPE_TEXT,
        CODEC_ZSTD_ROW,
        RecordKey::PipeField(0),
        PACK_BLOCK,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_keeps_digit_lines_with_names() {
        let t = parse_ord("1 Foo\n2  Bar \n3\nx Baz\n4 \n\n 5 Q\n6 A B\n");
        let got: Vec<_> = t.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        // "3" has no name; "x" is not a number; "4 " strips to empty; " 5 Q"
        // has an empty ordinal field; "6 A B" keeps the rest of the line.
        assert_eq!(got, vec![("1", "Foo"), ("2", "Bar"), ("6", "A B")]);
    }

    #[test]
    fn parse_universal_newlines_and_last_duplicate_wins() {
        let t = parse_ord("1 A\r\n2 B\r1 C\n");
        assert_eq!(t["1"], "C");
        assert_eq!(t["2"], "B");
    }

    #[test]
    fn parse_replaces_invalid_utf8() {
        let t = parse_ord_bytes(b"1 a\xffb\n");
        assert_eq!(t["1"], "a\u{fffd}b");
    }

    #[test]
    fn strip_uses_python_whitespace() {
        // Python `str.strip()` also strips U+001C..U+001F.
        let t = parse_ord("1 \u{1c}x\u{1f}\n");
        assert_eq!(t["1"], "x");
    }

    #[test]
    fn extract_lowercases_names_skips_empty_and_non_ord() {
        let files = vec![
            ("B.ORD".to_string(), b"1 X\n".to_vec()), // not ".ord": skipped
            (
                "Kernel32.ord".to_string(),
                "10 Zed\n2 Alpha é\n".as_bytes().to_vec(),
            ),
            ("empty.ord".to_string(), b"junk\n".to_vec()),
            ("a.b.ord".to_string(), b"7 Q\n".to_vec()),
        ];
        let (tables, files_n, entries_n) = extract(&files);
        assert_eq!((files_n, entries_n), (2, 3));
        let json = tables_to_json(&tables);
        assert_eq!(
            json,
            r#"{"a.b.dll":{"7":"Q"},"kernel32.dll":{"10":"Zed","2":"Alpha \u00e9"}}"#
        );
    }

    fn table(pairs: &[(&str, &[(&str, &str)])]) -> Tables {
        pairs
            .iter()
            .map(|(d, es)| {
                (
                    d.to_string(),
                    es.iter()
                        .map(|(o, n)| (o.to_string(), n.to_string()))
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn merge_first_source_wins_per_ordinal() {
        let x86 = table(&[("c.dll", &[("1", "A"), ("2", "B")])]);
        let arm = table(&[
            ("c.dll", &[("2", "Z"), ("3", "C")]),
            ("d.dll", &[("1", "D")]),
        ]);
        let merged = merge_sources(&[x86, arm]);
        assert_eq!(merged["c.dll"]["2"], "B");
        assert_eq!(merged["c.dll"]["3"], "C");
        assert!(merged.contains_key("d.dll"));
    }

    #[test]
    fn records_sort_ordinals_numerically() {
        let merged = table(&[("c.dll", &[("10", "T"), ("2", "S"), ("1", "O")])]);
        assert_eq!(records(&merged), vec!["c.dll|1:O,2:S,10:T"]);
    }

    #[test]
    fn pack_is_zstd_row_one_record_per_dll() {
        use crate::fpk::{CODEC_ZSTD_ROW, FpkReader, RecordKey, content_matches, pack_keyed};
        let merged = table(&[("b.dll", &[("1", "B")]), ("a.dll", &[("1", "A")])]);
        let got = FpkReader::from_bytes(pack(&merged)).unwrap();
        assert_eq!(got.read_all().unwrap(), vec!["a.dll|1:A", "b.dll|1:B"]);
        // `content_matches` compares the codec, so this pins zstd row blocks.
        let want = pack_keyed(
            &["b.dll|1:B".to_string(), "a.dll|1:A".to_string()],
            1,
            CODEC_ZSTD_ROW,
            RecordKey::PipeField(0),
            PACK_BLOCK,
            false,
        );
        content_matches(&got, &FpkReader::from_bytes(want).unwrap()).unwrap();
    }
}
