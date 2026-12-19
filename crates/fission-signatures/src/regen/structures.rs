//! The merged struct corpus as two `.fpk` packs.
//!
//! Port of the retired `scripts/pack_structures.py`. `WindowsStructures::load`
//! used to read six JSON files and merge them into one map; the merge is
//! deterministic, so it happens here and only the result ships:
//!
//! ```text
//! win32/structures.json                 base (overwrite)
//! rust/rust_structures.json             overwrite: a Rust layout wins
//! win32/phnt_structures.json            additive
//! win32/windows_vs12_structures.json    additive
//! generic/generic_clib_structures.json  additive
//! mac_10.9/mac_osx_structures.json      additive
//! ```
//!
//! Two tables come out, one per access pattern:
//!
//! * `structures.fpk`: one compact JSON object per struct
//!   (`separators=(",", ":")`, `sort_keys=True`, ASCII), keyed by `"name"`.
//! * `structures.bysize.fpk`: `<width>:<size, 10 digits zero-padded>|<names>`
//!   with the names sorted and comma-joined, for the reverse lookup from a
//!   size to the structs of that size. A size of 0 (or a missing one) means
//!   unknown and is not indexed.
//!
//! Both are zlib, 64 KiB blocks, as `fpk_pack.py` wrote them.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;

use super::py_json::{Separators, to_string_with};
use super::text_pack::{KIND_JSON_LINES, KIND_PIPE_TEXT};
use crate::fpk::{BLOCK_TARGET_DEFAULT, CODEC_ZLIB, RecordKey, pack_keyed};

/// `(path under the corpus root, overwrite?)`, in the order `load` merged them.
pub const SOURCES: [(&str, bool); 6] = [
    ("win32/structures.json", true),
    ("rust/rust_structures.json", true),
    ("win32/phnt_structures.json", false),
    ("win32/windows_vs12_structures.json", false),
    ("generic/generic_clib_structures.json", false),
    ("mac_10.9/mac_osx_structures.json", false),
];

/// Why a corpus could not be packed.
#[derive(Debug, thiserror::Error)]
pub enum StructuresError {
    #[error("{path}: {message}")]
    Source { path: String, message: String },
}

/// What one source contributed (the script's per-file progress line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceReport {
    pub path: String,
    /// `None` when the file is absent and was skipped.
    pub counts: Option<(usize, usize, usize)>,
}

impl SourceReport {
    /// The line `pack_structures.py` printed for this source.
    pub fn line(&self) -> String {
        match self.counts {
            None => format!("  skip (absent): {}", self.path),
            Some((entries, added, kept)) => format!(
                "  {}: {entries} entries, {added} written, {kept} kept from earlier",
                self.path
            ),
        }
    }
}

/// The merged corpus, by struct name.
pub type Merged = BTreeMap<String, Value>;

fn source_error(path: &str, message: impl Into<String>) -> StructuresError {
    StructuresError::Source {
        path: path.to_owned(),
        message: message.into(),
    }
}

/// Merge parsed sources in order. Each is `(path, overwrite, items)`.
///
/// An item without a (non-empty) `"name"` is skipped and counted nowhere. A
/// name already merged is kept by an additive source and replaced by an
/// overwriting one, within a file too: the first of a repeated name wins in an
/// additive file, the last in an overwriting one.
pub fn merge(
    parts: &[(String, bool, Vec<Value>)],
) -> Result<(Merged, Vec<SourceReport>), StructuresError> {
    let mut merged = Merged::new();
    let mut reports = Vec::new();
    for (path, overwrite, items) in parts {
        let (mut added, mut kept) = (0, 0);
        for item in items {
            let object = item
                .as_object()
                .ok_or_else(|| source_error(path, "entry is not a JSON object"))?;
            let name = match object.get("name") {
                None | Some(Value::Null) | Some(Value::Bool(false)) => continue,
                Some(Value::String(name)) if name.is_empty() => continue,
                Some(Value::String(name)) => name,
                Some(_) => return Err(source_error(path, "entry name is not a string")),
            };
            if !overwrite && merged.contains_key(name) {
                kept += 1;
                continue;
            }
            merged.insert(name.clone(), item.clone());
            added += 1;
        }
        reports.push(SourceReport {
            path: path.clone(),
            counts: Some((items.len(), added, kept)),
        });
    }
    Ok((merged, reports))
}

/// Read and merge the corpus under `corpus_dir`; an absent source is skipped,
/// except the base (`win32/structures.json`), whose absence is an error unless
/// `allow_missing_base`: without it the pack silently loses about 70% of the
/// shipped structs, because that base cannot be rebuilt from committed tools.
pub fn load(
    corpus_dir: &Path,
    allow_missing_base: bool,
) -> Result<(Merged, Vec<SourceReport>), StructuresError> {
    let mut parts = Vec::new();
    let mut absent = Vec::new();
    for (index, (rel, overwrite)) in SOURCES.iter().enumerate() {
        let path = corpus_dir.join(rel);
        if !path.exists() {
            if index == 0 && !allow_missing_base {
                return Err(source_error(
                    rel,
                    "the base source is missing; pass --allow-missing-base to pack without it",
                ));
            }
            absent.push(index);
            continue;
        }
        let text = std::fs::read_to_string(&path).map_err(|e| source_error(rel, e.to_string()))?;
        let value: Value =
            serde_json::from_str(&text).map_err(|e| source_error(rel, e.to_string()))?;
        let Value::Array(items) = value else {
            return Err(source_error(rel, "not a JSON array"));
        };
        parts.push((index, (rel.to_string(), *overwrite, items)));
    }
    let only: Vec<_> = parts.iter().map(|(_, p)| p.clone()).collect();
    let (merged, present) = merge(&only)?;
    // Interleave the skip lines back at their source positions.
    let mut present = present.into_iter();
    let reports = (0..SOURCES.len())
        .map(|i| {
            if absent.contains(&i) {
                SourceReport {
                    path: SOURCES[i].0.to_owned(),
                    counts: None,
                }
            } else {
                present.next().expect("one report per present source")
            }
        })
        .collect();
    Ok((merged, reports))
}

/// The `structures.fpk` records: one JSON line per struct, in name order.
pub fn name_records(merged: &Merged) -> Vec<String> {
    merged
        .values()
        .map(|item| to_string_with(item, None, true, Separators::Compact))
        .collect()
}

/// The `structures.bysize.fpk` records, in key order.
pub fn size_records(merged: &Merged) -> Result<Vec<String>, StructuresError> {
    let mut by_size: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for (name, item) in merged {
        for (width, field) in [("32", "size_32"), ("64", "size_64")] {
            let size = match item.get(field) {
                None | Some(Value::Null) | Some(Value::Bool(false)) => 0,
                Some(Value::Number(n)) => match n.as_i64() {
                    Some(size) => size,
                    None if n.as_u64().is_some() => i64::MAX,
                    None => return Err(source_error(name, format!("{field} is not an integer"))),
                },
                Some(_) => return Err(source_error(name, format!("{field} is not an integer"))),
            };
            if size <= 0 {
                continue; // 0 means "unknown"
            }
            by_size
                .entry(format!("{width}:{size:010}"))
                .or_default()
                .push(name);
        }
    }
    Ok(by_size
        .into_iter()
        .map(|(key, mut names)| {
            names.sort_unstable();
            format!("{key}|{}", names.join(","))
        })
        .collect())
}

/// Pack a merged corpus: `(structures.fpk, structures.bysize.fpk)`.
pub fn pack_merged(merged: &Merged) -> Result<(Vec<u8>, Vec<u8>), StructuresError> {
    let names = pack_keyed(
        &name_records(merged),
        KIND_JSON_LINES,
        CODEC_ZLIB,
        RecordKey::JsonName,
        BLOCK_TARGET_DEFAULT,
        false,
    );
    let sizes = pack_keyed(
        &size_records(merged)?,
        KIND_PIPE_TEXT,
        CODEC_ZLIB,
        RecordKey::PipeField(0),
        BLOCK_TARGET_DEFAULT,
        false,
    );
    Ok((names, sizes))
}

/// Merge the corpus under `corpus_dir` and pack it.
pub fn pack(
    corpus_dir: &Path,
    allow_missing_base: bool,
) -> Result<(Vec<u8>, Vec<u8>), StructuresError> {
    let (merged, _) = load(corpus_dir, allow_missing_base)?;
    pack_merged(&merged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fpk::FpkReader;
    use serde_json::json;

    fn part(path: &str, overwrite: bool, items: Vec<Value>) -> (String, bool, Vec<Value>) {
        (path.to_owned(), overwrite, items)
    }

    #[test]
    fn record_spelling_is_compact_sorted_ascii() {
        let merged: Merged = [(
            "S".to_owned(),
            json!({"size_64": 8, "name": "S", "fields": [{"type": "caf\u{e9}", "name": "a"}]}),
        )]
        .into();
        assert_eq!(
            name_records(&merged),
            vec![
                r#"{"fields":[{"name":"a","type":"caf\u00e9"}],"name":"S","size_64":8}"#.to_owned()
            ]
        );
    }

    #[test]
    fn by_size_key_is_width_colon_zero_padded_size_with_sorted_names() {
        let merged: Merged = [
            (
                "b".to_owned(),
                json!({"name": "b", "size_32": 8, "size_64": 16}),
            ),
            (
                "a".to_owned(),
                json!({"name": "a", "size_32": 8, "size_64": 0}),
            ),
            ("z".to_owned(), json!({"name": "z"})),
            (
                "n".to_owned(),
                json!({"name": "n", "size_32": null, "size_64": -4}),
            ),
        ]
        .into();
        assert_eq!(
            size_records(&merged).unwrap(),
            vec!["32:0000000008|a,b".to_owned(), "64:0000000016|b".to_owned()]
        );
    }

    #[test]
    fn by_size_keys_sort_as_text_across_widths() {
        let merged: Merged = [(
            "a".to_owned(),
            json!({"name": "a", "size_32": 100, "size_64": 9}),
        )]
        .into();
        assert_eq!(
            size_records(&merged).unwrap(),
            vec!["32:0000000100|a".to_owned(), "64:0000000009|a".to_owned()]
        );
    }

    #[test]
    fn overwrite_replaces_and_additive_keeps_the_earlier_entry() {
        let (merged, reports) = merge(&[
            part(
                "base",
                true,
                vec![json!({"name": "A", "v": 1}), json!({"name": "B", "v": 1})],
            ),
            part("over", true, vec![json!({"name": "A", "v": 2})]),
            part(
                "add",
                false,
                vec![json!({"name": "A", "v": 3}), json!({"name": "C", "v": 3})],
            ),
        ])
        .unwrap();
        assert_eq!(merged["A"]["v"], 2);
        assert_eq!(merged["B"]["v"], 1);
        assert_eq!(merged["C"]["v"], 3);
        assert_eq!(reports[0].counts, Some((2, 2, 0)));
        assert_eq!(reports[1].counts, Some((1, 1, 0)));
        assert_eq!(reports[2].counts, Some((2, 1, 1)));
    }

    #[test]
    fn additive_keeps_the_first_of_a_name_repeated_in_one_file_and_overwrite_the_last() {
        let (merged, _) = merge(&[
            part(
                "add",
                false,
                vec![json!({"name": "A", "v": 1}), json!({"name": "A", "v": 2})],
            ),
            part(
                "over",
                true,
                vec![json!({"name": "B", "v": 1}), json!({"name": "B", "v": 2})],
            ),
        ])
        .unwrap();
        assert_eq!(merged["A"]["v"], 1);
        assert_eq!(merged["B"]["v"], 2);
    }

    #[test]
    fn nameless_entries_are_not_counted_as_written_or_kept() {
        let (merged, reports) = merge(&[part(
            "p",
            true,
            vec![
                json!({"v": 1}),
                json!({"name": "", "v": 2}),
                json!({"name": "A"}),
            ],
        )])
        .unwrap();
        assert_eq!(merged.len(), 1);
        assert_eq!(reports[0].counts, Some((3, 1, 0)));
    }

    #[test]
    fn absent_sources_are_skipped_with_the_scripts_message() {
        let dir = std::env::temp_dir().join(format!("fission-structures-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("rust")).unwrap();
        std::fs::write(
            dir.join("rust/rust_structures.json"),
            r#"[{"name":"R","size_32":4}]"#,
        )
        .unwrap();
        let (merged, reports) = load(&dir, true).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(merged.keys().collect::<Vec<_>>(), ["R"]);
        assert_eq!(reports.len(), 6);
        assert_eq!(reports[0].line(), "  skip (absent): win32/structures.json");
        assert_eq!(
            reports[1].line(),
            "  rust/rust_structures.json: 1 entries, 1 written, 0 kept from earlier"
        );
    }

    #[test]
    fn a_missing_base_is_an_error_unless_explicitly_allowed() {
        let dir =
            std::env::temp_dir().join(format!("fission-structures-base-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("rust")).unwrap();
        std::fs::write(
            dir.join("rust/rust_structures.json"),
            r#"[{"name":"R","size_32":4}]"#,
        )
        .unwrap();
        let strict = load(&dir, false);
        let allowed = load(&dir, true);
        // The base present: strict mode loads.
        std::fs::create_dir_all(dir.join("win32")).unwrap();
        std::fs::write(
            dir.join("win32/structures.json"),
            r#"[{"name":"B","size_32":8}]"#,
        )
        .unwrap();
        let with_base = load(&dir, false);
        std::fs::remove_dir_all(&dir).unwrap();
        let err = strict.unwrap_err().to_string();
        assert!(
            err.contains("win32/structures.json") && err.contains("--allow-missing-base"),
            "{err}"
        );
        assert_eq!(allowed.unwrap().0.keys().collect::<Vec<_>>(), ["R"]);
        assert_eq!(with_base.unwrap().0.keys().collect::<Vec<_>>(), ["B", "R"]);
    }

    #[test]
    fn packs_are_zlib_json_lines_and_pipe_text_sorted_by_key() {
        let merged: Merged = [
            ("b".to_owned(), json!({"name": "b", "size_32": 4})),
            ("a".to_owned(), json!({"name": "a", "size_32": 4})),
        ]
        .into();
        let (names, sizes) = pack_merged(&merged).unwrap();
        let names = FpkReader::from_bytes(names).unwrap();
        let sizes = FpkReader::from_bytes(sizes).unwrap();
        assert_eq!(names.kind(), KIND_JSON_LINES);
        assert_eq!(sizes.kind(), KIND_PIPE_TEXT);
        assert_eq!(
            names.read_all().unwrap(),
            vec![r#"{"name":"a","size_32":4}"#, r#"{"name":"b","size_32":4}"#]
        );
        assert_eq!(sizes.read_all().unwrap(), vec!["32:0000000004|a,b"]);
    }
}
