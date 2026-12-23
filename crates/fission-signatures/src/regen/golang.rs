//! Go API snapshots (`go1.X.json`) to per-release `go1.X.{fn,ty}.fpk`.
//!
//! The snapshots are Ghidra's go-api-parser output: a map from build tag to
//! `{Funcs, Types}`. Each function and type becomes one pipe-text record, so a
//! lookup decodes one block instead of a whole 4-10 MB JSON document. The
//! build tag leads the key (`<tag>\x1f<symbol>`) because the tag overlay
//! (`all`, goarch, goos, `unix`, goos-goarch; first definition wins) happens at
//! lookup time. Only the fields the runtime reads are kept: `Params` and
//! `Results` for functions, `Kind`, `Target` and `Fields` for types.
//!
//! ```text
//! <tag>\x1f<symbol>|<params>|<results>          funcs
//! <tag>\x1f<symbol>|<kind>|<target>|<fields>    types
//! ```
//!
//! The per-release packs are inputs to `repack_signatures go-merge`, which
//! produces the shipped `go.fn.fpk` / `go.ty.fpk`.

use std::path::Path;

use serde_json::Value;

use super::text_pack::{KIND_PIPE_TEXT, pack_text};

/// Separates the build tag from the symbol in a record key.
pub const TAG_SEP: char = '\u{1f}';

/// Escape a text field: `|` and `;` separate fields and `\x1f` separates the
/// tag from the symbol.
pub fn esc(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('|', "\\p")
        .replace(';', "\\s")
        .replace(TAG_SEP, "\\u")
        .replace('\n', "\\n")
}

/// Records of one snapshot, in pipe-text form, before sorting.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Records {
    pub funcs: Vec<String>,
    pub types: Vec<String>,
}

/// A string member, `""` when absent or `null` (Python `text or ""`).
fn text<'a>(object: &'a Value, member: &str) -> Result<&'a str, String> {
    match object.get(member) {
        None | Some(Value::Null) => Ok(""),
        Some(Value::String(s)) => Ok(s),
        Some(other) => Err(format!("{member}: expected a string, found {other}")),
    }
}

/// `name:type;name:type` over a `Params`, `Results` or `Fields` list.
fn pairs(owner: &Value, member: &str) -> Result<String, String> {
    let items = match owner.get(member) {
        None | Some(Value::Null) => return Ok(String::new()),
        Some(Value::Array(items)) => items,
        Some(other) => return Err(format!("{member}: expected a list, found {other}")),
    };
    let mut parts = Vec::with_capacity(items.len());
    for item in items {
        parts.push(format!(
            "{}:{}",
            esc(text(item, "Name")?),
            esc(text(item, "DataType")?)
        ));
    }
    Ok(parts.join(";"))
}

/// A `Funcs` or `Types` table: `null` or absent is empty.
fn table<'a>(
    entry: &'a Value,
    member: &str,
) -> Result<impl Iterator<Item = (&'a String, &'a Value)>, String> {
    match entry.get(member) {
        None | Some(Value::Null) => Ok(None.into_iter().flatten()),
        Some(Value::Object(map)) => Ok(Some(map.iter()).into_iter().flatten()),
        Some(other) => Err(format!("{member}: expected an object, found {other}")),
    }
}

/// The function and type records of one parsed snapshot.
pub fn records_from_snapshot(raw: &Value) -> Result<Records, String> {
    let tags = raw
        .as_object()
        .ok_or_else(|| "snapshot is not a JSON object".to_owned())?;
    let mut out = Records::default();
    for (tag, entry) in tags {
        for (name, sig) in table(entry, "Funcs")? {
            out.funcs.push(format!(
                "{tag}{TAG_SEP}{}|{}|{}",
                esc(name),
                pairs(sig, "Params")?,
                pairs(sig, "Results")?
            ));
        }
        for (name, ty) in table(entry, "Types")? {
            out.types.push(format!(
                "{tag}{TAG_SEP}{}|{}|{}|{}",
                esc(name),
                esc(text(ty, "Kind")?),
                esc(text(ty, "Target")?),
                pairs(ty, "Fields")?
            ));
        }
    }
    Ok(out)
}

/// Pack records as a pipe-text `.fpk` (zlib, 64 KiB blocks, sorted by key).
pub fn pack_records(records: &[String]) -> Vec<u8> {
    pack_text(&records.join("\n"), KIND_PIPE_TEXT)
}

/// What one snapshot produced.
#[derive(Debug, PartialEq, Eq)]
pub struct Packed {
    pub stem: String,
    pub funcs: usize,
    pub types: usize,
}

/// Pack every `go1.*.json` in `dir` into `out_dir/<stem>.{fn,ty}.fpk`,
/// in file-name order.
pub fn pack_dir(dir: &Path, out_dir: &Path) -> Result<Vec<Packed>, String> {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("go1.") && n.ends_with(".json"))
        })
        .collect();
    paths.sort();
    std::fs::create_dir_all(out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
    let mut done = Vec::new();
    for path in paths {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let stem = name.trim_end_matches(".json").to_owned();
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let raw: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        let records =
            records_from_snapshot(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
        for (kind, list) in [("fn", &records.funcs), ("ty", &records.types)] {
            let target = out_dir.join(format!("{stem}.{kind}.fpk"));
            std::fs::write(&target, pack_records(list))
                .map_err(|e| format!("{}: {e}", target.display()))?;
        }
        done.push(Packed {
            stem,
            funcs: records.funcs.len(),
            types: records.types.len(),
        });
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fpk::FpkReader;
    use serde_json::json;

    #[test]
    fn esc_matches_the_script_order() {
        assert_eq!(esc("a|b;c\\d\x1fe\nf"), "a\\pb\\sc\\\\d\\ue\\nf");
        assert_eq!(esc("\\p"), "\\\\p");
        assert_eq!(esc("plain"), "plain");
    }

    #[test]
    fn func_records_carry_tag_and_params() {
        let raw = json!({"linux": {"Funcs": {
            "pkg.F": {
                "Params": [{"Name": "a", "DataType": "int"}, {"DataType": "[]byte"}],
                "Results": [{"Name": "", "DataType": "error"}],
                "Position": "ignored"
            },
            "pkg.G": {}
        }}});
        let mut funcs = records_from_snapshot(&raw).unwrap().funcs;
        funcs.sort();
        assert_eq!(
            funcs,
            vec![
                "linux\x1fpkg.F|a:int;:[]byte|:error".to_owned(),
                "linux\x1fpkg.G||".to_owned(),
            ]
        );
    }

    #[test]
    fn type_records_keep_kind_target_fields() {
        let raw = json!({"all": {"Types": {
            "pkg.T": {"Kind": "struct", "Fields": [{"Name": "x|y", "DataType": "a;b"}]},
            "pkg.A": {"Kind": "alias", "Target": "pkg.T", "TypeParams": [1]},
            "pkg.N": {"Kind": null, "Fields": null}
        }}});
        let mut types = records_from_snapshot(&raw).unwrap().types;
        types.sort();
        assert_eq!(
            types,
            vec![
                "all\x1fpkg.A|alias|pkg.T|".to_owned(),
                "all\x1fpkg.N|||".to_owned(),
                "all\x1fpkg.T|struct||x\\py:a\\sb".to_owned(),
            ]
        );
    }

    #[test]
    fn null_or_missing_tables_are_empty() {
        let raw = json!({"a": {"Funcs": null, "Types": null}, "b": {}});
        assert_eq!(records_from_snapshot(&raw).unwrap(), Records::default());
    }

    #[test]
    fn malformed_shapes_are_errors() {
        assert!(records_from_snapshot(&json!([1])).is_err());
        assert!(records_from_snapshot(&json!({"a": {"Funcs": {"f": {"Params": 3}}}})).is_err());
        assert!(
            records_from_snapshot(&json!({"a": {"Funcs": {"f": {"Params": [{"Name": 1}]}}}}))
                .is_err()
        );
    }

    #[test]
    fn packed_records_are_sorted_by_tag_then_symbol_and_empty_is_valid() {
        let records = vec![
            "unix\x1fb|x|y".to_owned(),
            "all\x1fz|x|y".to_owned(),
            "all\x1fa|x|y".to_owned(),
        ];
        let r = FpkReader::from_bytes(pack_records(&records)).unwrap();
        assert_eq!(
            r.read_all().unwrap(),
            vec!["all\x1fa|x|y", "all\x1fz|x|y", "unix\x1fb|x|y"]
        );
        let empty = FpkReader::from_bytes(pack_records(&[])).unwrap();
        assert_eq!((empty.record_count(), empty.block_count()), (0, 0));
    }

    #[test]
    fn pack_dir_writes_only_go1_snapshots_in_name_order() {
        let tmp = std::env::temp_dir().join(format!("golang-pack-{}", std::process::id()));
        let (src, out) = (tmp.join("src"), tmp.join("out"));
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("go1.20.0.json"),
            r#"{"all":{"Funcs":{"f":{}},"Types":{"t":{"Kind":"k"}}}}"#,
        )
        .unwrap();
        std::fs::write(src.join("go1.9.0.json"), "{}").unwrap();
        std::fs::write(src.join("notes.json"), "not json").unwrap();
        let done = pack_dir(&src, &out).unwrap();
        assert_eq!(
            done,
            vec![
                Packed {
                    stem: "go1.20.0".into(),
                    funcs: 1,
                    types: 1
                },
                Packed {
                    stem: "go1.9.0".into(),
                    funcs: 0,
                    types: 0
                },
            ]
        );
        let fns = FpkReader::open(&out.join("go1.20.0.fn.fpk")).unwrap();
        assert_eq!(fns.read_all().unwrap(), vec!["all\x1ff||"]);
        assert!(!out.join("notes.fn.fpk").exists());
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}
