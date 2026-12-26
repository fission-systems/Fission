//! Native TypeDB reader.
//!
//! TypeDB tables are FPK1 packs with header kind [`TYPE_FPK_KIND`] (`21`).
//! Each record is `type_id|<json>` matching the `schemas/type.schema.json`
//! record from `fission-systems/fission-data`. Named struct/union records
//! provide aggregate field hints and prototype records provide function
//! signatures keyed by symbol.

use crate::fpk::{FpkError, FpkReader};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// FPK header kind used by fission-data native TypeDB tables.
pub const TYPE_FPK_KIND: u16 = 21;

#[derive(Debug, Clone, Deserialize)]
pub struct TypeDbLibrary {
    pub name: String,
    pub version: String,
    pub license: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TypeDbLayout {
    pub size: u64,
    pub alignment: u64,
    #[serde(default)]
    pub alignment_source: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TypeDbField {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    #[serde(default)]
    pub canonical_type: String,
    pub offset: u64,
    pub size: u64,
    #[serde(default)]
    pub bit_size: Option<u32>,
    #[serde(default)]
    pub bit_offset: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TypeDbEnumerator {
    pub name: String,
    pub value: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TypeDbParameter {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    #[serde(default)]
    pub canonical_type: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TypeDbSource {
    pub file: String,
    pub line: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TypeDbRecord {
    pub schema_version: u32,
    pub dataset: String,
    pub type_id: String,
    pub library: TypeDbLibrary,
    pub kind: String,
    pub qualified_name: String,
    pub layout: TypeDbLayout,
    #[serde(default)]
    pub fields: Vec<TypeDbField>,
    #[serde(default)]
    pub enumerators: Vec<TypeDbEnumerator>,
    #[serde(default)]
    pub underlying_type: Option<String>,
    #[serde(default)]
    pub underlying_type_canonical: Option<String>,
    #[serde(default)]
    pub return_type: Option<String>,
    #[serde(default)]
    pub return_type_canonical: Option<String>,
    #[serde(default)]
    pub parameters: Vec<TypeDbParameter>,
    #[serde(default)]
    pub variadic: bool,
    #[serde(default)]
    pub associated_function_ids: Vec<String>,
    #[serde(default)]
    pub objects: Vec<String>,
    pub source: TypeDbSource,
}

#[derive(Debug, thiserror::Error)]
pub enum TypeDbError {
    #[error("fpk: {0}")]
    Fpk(#[from] FpkError),
    #[error("not a TypeDB table: header kind {0}, expected {TYPE_FPK_KIND}")]
    WrongKind(u16),
    #[error("malformed TypeDB record at line {line}: {reason}")]
    Malformed { line: usize, reason: String },
    #[error("TypeDB JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// One loaded TypeDB FPK table with lookup indexes.
pub struct TypeDatabase {
    source_path: String,
    records: Vec<TypeDbRecord>,
    by_id: HashMap<String, usize>,
    prototypes_by_symbol: HashMap<String, Vec<usize>>,
    aggregates_by_name: HashMap<String, Vec<usize>>,
    typedefs_by_name: HashMap<String, Vec<usize>>,
    by_function_id: HashMap<String, Vec<usize>>,
}

impl TypeDatabase {
    pub fn open(path: &Path) -> Result<Self, TypeDbError> {
        let reader = FpkReader::open(path)?;
        Self::from_reader(reader, path.display().to_string())
    }

    pub fn from_bytes(
        bytes: impl Into<Box<[u8]>>,
        source_path: impl Into<String>,
    ) -> Result<Self, TypeDbError> {
        let reader = FpkReader::from_bytes(bytes)?;
        Self::from_reader(reader, source_path.into())
    }

    fn from_reader(reader: FpkReader, source_path: String) -> Result<Self, TypeDbError> {
        if reader.kind() != TYPE_FPK_KIND {
            return Err(TypeDbError::WrongKind(reader.kind()));
        }
        let lines = reader.read_all()?;
        let mut records = Vec::with_capacity(lines.len());
        for (index, line) in lines.iter().enumerate() {
            let line_no = index + 1;
            let (key, json) = line.split_once('|').ok_or_else(|| TypeDbError::Malformed {
                line: line_no,
                reason: "record is not type_id|json".to_string(),
            })?;
            let record: TypeDbRecord = serde_json::from_str(json)?;
            if record.schema_version != 1 {
                return Err(TypeDbError::Malformed {
                    line: line_no,
                    reason: format!("unsupported schema_version {}", record.schema_version),
                });
            }
            if record.type_id != key {
                return Err(TypeDbError::Malformed {
                    line: line_no,
                    reason: format!(
                        "record key {key:?} does not match type_id {:?}",
                        record.type_id
                    ),
                });
            }
            records.push(record);
        }
        let mut by_id = HashMap::new();
        let mut prototypes_by_symbol: HashMap<String, Vec<usize>> = HashMap::new();
        let mut aggregates_by_name: HashMap<String, Vec<usize>> = HashMap::new();
        let mut typedefs_by_name: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_function_id: HashMap<String, Vec<usize>> = HashMap::new();
        for (index, record) in records.iter().enumerate() {
            by_id.insert(record.type_id.clone(), index);
            if record.kind == "prototype" {
                prototypes_by_symbol
                    .entry(record.qualified_name.clone())
                    .or_default()
                    .push(index);
            }
            if matches!(record.kind.as_str(), "struct" | "union" | "enum") {
                aggregates_by_name
                    .entry(record.qualified_name.clone())
                    .or_default()
                    .push(index);
            }
            if record.kind == "typedef" {
                typedefs_by_name
                    .entry(record.qualified_name.clone())
                    .or_default()
                    .push(index);
            }
            for function_id in &record.associated_function_ids {
                by_function_id
                    .entry(function_id.clone())
                    .or_default()
                    .push(index);
            }
        }
        Ok(Self {
            source_path,
            records,
            by_id,
            prototypes_by_symbol,
            aggregates_by_name,
            typedefs_by_name,
            by_function_id,
        })
    }

    pub fn source_path(&self) -> &str {
        &self.source_path
    }

    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    pub fn records(&self) -> &[TypeDbRecord] {
        &self.records
    }

    pub fn find_by_id(&self, type_id: &str) -> Option<&TypeDbRecord> {
        self.by_id.get(type_id).map(|&index| &self.records[index])
    }

    pub fn find_prototype(&self, symbol: &str) -> Option<&TypeDbRecord> {
        self.prototypes_by_symbol
            .get(symbol)
            .and_then(|ids| ids.first())
            .map(|&index| &self.records[index])
    }

    pub fn find_aggregate(&self, name: &str) -> Vec<&TypeDbRecord> {
        self.aggregates_by_name
            .get(name)
            .map(|ids| ids.iter().map(|&index| &self.records[index]).collect())
            .unwrap_or_default()
    }

    pub fn find_typedef(&self, name: &str) -> Vec<&TypeDbRecord> {
        self.typedefs_by_name
            .get(name)
            .map(|ids| ids.iter().map(|&index| &self.records[index]).collect())
            .unwrap_or_default()
    }

    pub fn typedefs(&self) -> impl Iterator<Item = &TypeDbRecord> {
        self.records
            .iter()
            .filter(|record| record.kind == "typedef")
    }

    pub fn types_for_function(&self, function_id: &str) -> Vec<&TypeDbRecord> {
        self.by_function_id
            .get(function_id)
            .map(|ids| ids.iter().map(|&index| &self.records[index]).collect())
            .unwrap_or_default()
    }
}

pub fn discover_type_databases(
    paths: &[PathBuf],
) -> (Vec<TypeDatabase>, Vec<(PathBuf, TypeDbError)>) {
    let mut databases = Vec::new();
    let mut errors = Vec::new();
    for path in paths {
        match TypeDatabase::open(path) {
            Ok(database) => databases.push(database),
            Err(error) => errors.push((path.clone(), error)),
        }
    }
    (databases, errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fpk::{CODEC_ZLIB, pack_with};

    fn record_json(kind: &str, name: &str) -> String {
        let prefix = match kind {
            "struct" => "type:test:1:linux-x86_64:struct:",
            "prototype" => "type:test:1:linux-x86_64:prototype:",
            _ => "type:test:1:linux-x86_64:typedef:",
        };
        serde_json::json!({
            "schema_version": 1,
            "dataset": "types/test/1/linux-x86_64-gcc-13.3.0/O2",
            "type_id": format!("{prefix}{name}"),
            "library": {"name": "test", "version": "1", "license": "MIT"},
            "kind": kind,
            "qualified_name": name,
            "layout": {"size": 16, "alignment": 8, "alignment_source": "inferred"},
            "fields": [{"name": "x", "type": "int", "canonical_type": "i32", "offset": 0, "size": 4}],
            "enumerators": [],
            "underlying_type": null,
            "underlying_type_canonical": null,
            "return_type": if kind == "prototype" { Some("int" ) } else { None },
            "return_type_canonical": if kind == "prototype" { Some("i32" ) } else { None },
            "parameters": if kind == "prototype" {
                vec![serde_json::json!({"name": "a", "type": "int", "canonical_type": "i32"})]
            } else { vec![] },
            "variadic": false,
            "associated_function_ids": if kind == "prototype" {
                vec!["function:test:1:linux-x86_64:test.o:foo".to_string()]
            } else { vec![] },
            "objects": ["test.o"],
            "source": {"file": "test.h", "line": 1},
            "structural_sha256": "0".repeat(64),
            "layout_sha256": "0".repeat(64)
        })
        .to_string()
    }

    #[test]
    fn reads_struct_and_prototype_tables() {
        let records = vec![
            format!(
                "type:test:1:linux-x86_64:prototype:foo|{}",
                record_json("prototype", "foo")
            ),
            format!(
                "type:test:1:linux-x86_64:struct:item|{}",
                record_json("struct", "item")
            ),
        ];
        let pack = pack_with(&records, TYPE_FPK_KIND, CODEC_ZLIB, 0, 64 * 1024);
        let db = TypeDatabase::from_bytes(pack, "types.fpk").expect("TypeDB pack");
        assert_eq!(db.record_count(), 2);
        let proto = db.find_prototype("foo").expect("prototype");
        assert_eq!(proto.return_type.as_deref(), Some("int"));
        assert_eq!(proto.parameters[0].name, "a");
        assert_eq!(db.find_aggregate("item").len(), 1);
        assert_eq!(
            db.types_for_function("function:test:1:linux-x86_64:test.o:foo")
                .len(),
            1
        );
    }

    #[test]
    fn rejects_wrong_kind() {
        let records = vec![format!(
            "type:test:1:linux-x86_64:struct:item|{}",
            record_json("struct", "item")
        )];
        let pack = pack_with(&records, 1, CODEC_ZLIB, 0, 64 * 1024);
        assert!(matches!(
            TypeDatabase::from_bytes(pack, "bad.fpk"),
            Err(TypeDbError::WrongKind(1))
        ));
    }

    #[test]
    fn indexes_typedef_records() {
        let mut td: serde_json::Value =
            serde_json::from_str(&record_json("typedef", "Bytef")).expect("parse typedef json");
        td["fields"] = serde_json::json!([]);
        td["underlying_type"] = serde_json::json!("unsigned char");
        td["underlying_type_canonical"] = serde_json::json!("u8");
        let records = vec![
            format!(
                "type:test:1:linux-x86_64:prototype:foo|{}",
                record_json("prototype", "foo")
            ),
            format!(
                "type:test:1:linux-x86_64:struct:item|{}",
                record_json("struct", "item")
            ),
            format!("type:test:1:linux-x86_64:typedef:Bytef|{td}"),
        ];
        let pack = pack_with(&records, TYPE_FPK_KIND, CODEC_ZLIB, 0, 64 * 1024);
        let db = TypeDatabase::from_bytes(pack, "types.fpk").expect("TypeDB pack");
        let found = db.find_typedef("Bytef");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].underlying_type.as_deref(), Some("unsigned char"));
        assert!(db.find_typedef("foo").is_empty());
        assert!(db.find_typedef("item").is_empty());
        assert_eq!(db.typedefs().count(), 1);
    }
}
