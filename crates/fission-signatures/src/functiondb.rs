//! Native FunctionDB reader and byte-fingerprint matcher.
//!
//! FunctionDB tables are FPK1 packs with header kind [`FUNCTION_FPK_KIND`]
//! (`20`). Each record is `symbol|<json>` where the JSON matches the
//! `schemas/function.schema.json` record from `fission-systems/fission-data`.
//! The payload stores function code hashes plus the relocation offsets/widths
//! needed to normalize a linked function's bytes before hashing.

use crate::fpk::{FpkError, FpkReader};
use fission_util::sha256::sha256;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// FPK header kind used by fission-data native FunctionDB tables.
pub const FUNCTION_FPK_KIND: u16 = 20;

#[derive(Debug, Clone, Deserialize)]
pub struct FunctionDbLibrary {
    pub name: String,
    pub version: String,
    pub license: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FunctionDbTarget {
    pub architecture: String,
    pub os: String,
    pub abi: String,
    pub endianness: String,
    pub pointer_bits: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FunctionDbBuild {
    pub compiler: String,
    pub compiler_version: String,
    pub optimization: String,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FunctionDbSource {
    pub file: String,
    pub line: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FunctionDbRelocation {
    pub offset: u64,
    #[serde(rename = "type")]
    pub relocation_type: u64,
    pub width: u8,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FunctionDbRecord {
    pub schema_version: u32,
    pub dataset: String,
    pub library: FunctionDbLibrary,
    pub target: FunctionDbTarget,
    pub build: FunctionDbBuild,
    pub object: String,
    pub symbol: String,
    pub binding: String,
    pub address: u64,
    pub size: u64,
    pub source: FunctionDbSource,
    pub code_sha256: String,
    pub normalized_code_sha256: String,
    pub relocation_count: usize,
    #[serde(default)]
    pub relocations: Vec<FunctionDbRelocation>,
}

#[derive(Debug, thiserror::Error)]
pub enum FunctionDbError {
    #[error("fpk: {0}")]
    Fpk(#[from] FpkError),
    #[error("not a FunctionDB table: header kind {0}, expected {FUNCTION_FPK_KIND}")]
    WrongKind(u16),
    #[error("malformed FunctionDB record at line {line}: {reason}")]
    Malformed { line: usize, reason: String },
    #[error("FunctionDB JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Bytes outside its relocation fields that a record needs before a byte match
/// says which function it is.
///
/// Shorter code is shared by unrelated functions: an empty body, `return 0`, a
/// call handed on to one other function. In a set of open-source x86-64
/// programs, all 41 bodies under 32 bytes that two projects shared had
/// different names there. (`fission-kb` asks as much of code with
/// relocations; without any it takes 8 bytes, which `return 0` at -O0 has.)
const MIN_IDENTIFYING_BYTES: u64 = 32;

/// One loaded FunctionDB FPK table with lookup indexes.
pub struct FunctionDatabase {
    source_path: String,
    records: Vec<FunctionDbRecord>,
    by_code: HashMap<String, Vec<usize>>,
    by_normalized: HashMap<String, Vec<usize>>,
    by_size: HashMap<u64, Vec<usize>>,
    by_symbol: HashMap<String, Vec<usize>>,
}

impl FunctionDbRecord {
    /// Whether the record's bytes tell its function apart from unrelated ones.
    fn identifies_by_bytes(&self) -> bool {
        let masked: u64 = self
            .relocations
            .iter()
            .map(|relocation| u64::from(relocation.width))
            .sum();
        self.size.saturating_sub(masked) >= MIN_IDENTIFYING_BYTES
    }
}

impl FunctionDatabase {
    pub fn open(path: &Path) -> Result<Self, FunctionDbError> {
        let reader = FpkReader::open(path)?;
        Self::from_reader(reader, path.display().to_string())
    }

    pub fn from_bytes(
        bytes: impl Into<Box<[u8]>>,
        source_path: impl Into<String>,
    ) -> Result<Self, FunctionDbError> {
        let reader = FpkReader::from_bytes(bytes)?;
        Self::from_reader(reader, source_path.into())
    }

    fn from_reader(reader: FpkReader, source_path: String) -> Result<Self, FunctionDbError> {
        if reader.kind() != FUNCTION_FPK_KIND {
            return Err(FunctionDbError::WrongKind(reader.kind()));
        }
        let lines = reader.read_all()?;
        let mut records = Vec::with_capacity(lines.len());
        for (index, line) in lines.iter().enumerate() {
            let line_no = index + 1;
            let (key, json) = line
                .split_once('|')
                .ok_or_else(|| FunctionDbError::Malformed {
                    line: line_no,
                    reason: "record is not symbol|json".to_string(),
                })?;
            let record: FunctionDbRecord = serde_json::from_str(json)?;
            if record.schema_version != 1 {
                return Err(FunctionDbError::Malformed {
                    line: line_no,
                    reason: format!("unsupported schema_version {}", record.schema_version),
                });
            }
            if record.symbol != key {
                return Err(FunctionDbError::Malformed {
                    line: line_no,
                    reason: format!(
                        "record key {key:?} does not match symbol {:?}",
                        record.symbol
                    ),
                });
            }
            if record.relocations.len() != record.relocation_count {
                return Err(FunctionDbError::Malformed {
                    line: line_no,
                    reason: format!(
                        "relocation_count {} does not match {} relocations",
                        record.relocation_count,
                        record.relocations.len()
                    ),
                });
            }
            for relocation in &record.relocations {
                if relocation.width == 0
                    || relocation.offset.saturating_add(relocation.width as u64) > record.size
                {
                    return Err(FunctionDbError::Malformed {
                        line: line_no,
                        reason: format!(
                            "relocation {}..{} outside function size {}",
                            relocation.offset,
                            relocation.offset + relocation.width as u64,
                            record.size
                        ),
                    });
                }
            }
            records.push(record);
        }
        let mut by_code: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_normalized: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_size: HashMap<u64, Vec<usize>> = HashMap::new();
        let mut by_symbol: HashMap<String, Vec<usize>> = HashMap::new();
        for (index, record) in records.iter().enumerate() {
            by_code
                .entry(record.code_sha256.clone())
                .or_default()
                .push(index);
            by_normalized
                .entry(record.normalized_code_sha256.clone())
                .or_default()
                .push(index);
            by_size.entry(record.size).or_default().push(index);
            by_symbol
                .entry(record.symbol.clone())
                .or_default()
                .push(index);
        }
        Ok(Self {
            source_path,
            records,
            by_code,
            by_normalized,
            by_size,
            by_symbol,
        })
    }

    pub fn source_path(&self) -> &str {
        &self.source_path
    }

    pub fn function_count(&self) -> usize {
        self.records.len()
    }

    pub fn records(&self) -> &[FunctionDbRecord] {
        &self.records
    }

    pub fn find_by_symbol(&self, symbol: &str) -> Vec<&FunctionDbRecord> {
        self.by_symbol
            .get(symbol)
            .map(|ids| ids.iter().map(|&id| &self.records[id]).collect())
            .unwrap_or_default()
    }

    pub fn find_by_normalized_hash(&self, hash: &str) -> Vec<&FunctionDbRecord> {
        self.by_normalized
            .get(hash)
            .map(|ids| ids.iter().map(|&id| &self.records[id]).collect())
            .unwrap_or_default()
    }

    /// Match function bytes from a loaded binary against this database.
    ///
    /// Raw bytes are tried first; otherwise every same-size record's relocation
    /// mask is applied to the supplied bytes and the normalized SHA-256 is
    /// compared. This covers a linked copy of an object-file function whose
    /// relocation fields were resolved by the linker. Code too short to tell
    /// functions apart matches nothing.
    pub fn identify_bytes(&self, bytes: &[u8]) -> Vec<&FunctionDbRecord> {
        let mut hits: Vec<usize> = Vec::new();
        let raw_hash = hex_bytes(&sha256(bytes));
        if let Some(ids) = self.by_code.get(&raw_hash) {
            hits.extend(ids.iter().copied());
        }
        if let Some(ids) = self.by_size.get(&(bytes.len() as u64)) {
            for &index in ids {
                if hits.contains(&index) {
                    continue;
                }
                let record = &self.records[index];
                let normalized = normalized_hash_hex(bytes, &record.relocations);
                if normalized == record.normalized_code_sha256 {
                    hits.push(index);
                }
            }
        }
        hits.sort_unstable();
        hits.dedup();
        hits.into_iter()
            .map(|index| &self.records[index])
            .filter(|record| record.identifies_by_bytes())
            .collect()
    }
}

pub fn discover_function_databases(
    paths: &[PathBuf],
) -> (Vec<FunctionDatabase>, Vec<(PathBuf, FunctionDbError)>) {
    let mut databases = Vec::new();
    let mut errors = Vec::new();
    for path in paths {
        match FunctionDatabase::open(path) {
            Ok(database) => databases.push(database),
            Err(error) => errors.push((path.clone(), error)),
        }
    }
    (databases, errors)
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn normalized_hash_hex(bytes: &[u8], relocations: &[FunctionDbRelocation]) -> String {
    let mut normalized = bytes.to_vec();
    for relocation in relocations {
        let start = relocation.offset as usize;
        if start >= normalized.len() {
            continue;
        }
        let end = (start + relocation.width as usize).min(normalized.len());
        normalized[start..end].fill(0);
    }
    hex_bytes(&sha256(&normalized))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fpk::{CODEC_ZLIB, pack_with};

    fn record_json(code: &[u8], normalized_input: &[u8], relocations: &str) -> String {
        let code_hash = hex_bytes(&sha256(code));
        let normalized_hash = hex_bytes(&sha256(normalized_input));
        format!(
            concat!(
                "{{\"schema_version\":1,\"dataset\":\"functions/test/1/linux-x86_64-gcc-13.3.0/O2\",",
                "\"library\":{{\"name\":\"test\",\"version\":\"1\",\"license\":\"MIT\"}},",
                "\"target\":{{\"architecture\":\"x86_64\",\"os\":\"linux\",\"abi\":\"sysv\",",
                "\"endianness\":\"little\",\"pointer_bits\":64}},",
                "\"build\":{{\"compiler\":\"gcc\",\"compiler_version\":\"13.3.0\",",
                "\"optimization\":\"O2\",\"flags\":[\"-g\",\"-O2\"]}},",
                "\"object\":\"test.o\",\"symbol\":\"sample\",\"binding\":\"global\",",
                "\"address\":16,\"size\":{},\"source\":{{\"file\":\"test.c\",\"line\":42}},",
                "\"code_sha256\":\"{}\",\"normalized_code_sha256\":\"{}\",",
                "\"relocation_count\":{},\"relocations\":{}}}"
            ),
            code.len(),
            code_hash,
            normalized_hash,
            relocations.matches("\"offset\"").count(),
            relocations
        )
    }

    fn pack_one(json: &str, kind: u16) -> Vec<u8> {
        pack_with(&[format!("sample|{json}")], kind, CODEC_ZLIB, 0, 64 * 1024)
    }

    #[test]
    fn identifies_raw_and_relocation_normalized_function_bytes() {
        let raw = b"abcdefgh0123456789ABCDEFGHIJKLMNOPQR";
        let mut normalized = *raw;
        normalized[2..6].fill(0);
        let json = record_json(raw, &normalized, "[{\"offset\":2,\"type\":4,\"width\":4}]");
        let db = FunctionDatabase::from_bytes(pack_one(&json, FUNCTION_FPK_KIND), "test.fpk")
            .expect("open FunctionDB pack");
        assert_eq!(db.function_count(), 1);
        assert_eq!(db.find_by_symbol("sample").len(), 1);
        assert_eq!(db.identify_bytes(raw).len(), 1);
        // Linked bytes: call displacement changed in the relocation field.
        let mut linked = *raw;
        linked[2..6].copy_from_slice(b"XYZ!");
        assert_eq!(db.identify_bytes(&linked).len(), 1);
        assert_eq!(
            db.find_by_normalized_hash(&hex_bytes(&sha256(&normalized)))
                .len(),
            1
        );
        assert!(db.identify_bytes(&raw[..32]).is_empty());
        linked[7] = b'X';
        assert!(db.identify_bytes(&linked).is_empty());
    }

    /// Whether a table holding `code`, its first `masked` bytes in a
    /// relocation field, names a function with the same bytes.
    fn names_itself(code: &[u8], masked: usize) -> bool {
        let mut normalized = code.to_vec();
        normalized[..masked].fill(0);
        let relocations = match masked {
            0 => "[]".to_string(),
            width => format!("[{{\"offset\":0,\"type\":4,\"width\":{width}}}]"),
        };
        let json = record_json(code, &normalized, &relocations);
        let db = FunctionDatabase::from_bytes(pack_one(&json, FUNCTION_FPK_KIND), "test.fpk")
            .expect("open FunctionDB pack");
        !db.identify_bytes(code).is_empty()
    }

    /// An empty -O0 body (`push rbp; mov rbp,rsp; nop; pop rbp; ret`) and one
    /// that returns 0 are the same bytes in every program, whatever they are
    /// called there.
    #[test]
    fn code_too_short_to_tell_functions_apart_names_none() {
        assert!(!names_itself(
            &[0x55, 0x48, 0x89, 0xe5, 0x90, 0x5d, 0xc3],
            0
        ));
        assert!(!names_itself(
            &[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3],
            0
        ));
        let code: Vec<u8> = (1..=36).collect();
        assert!(!names_itself(&code[..31], 0));
        assert!(names_itself(&code[..32], 0));
        // A relocation field is not compared, so it tells nothing apart.
        assert!(!names_itself(&code[..35], 4));
        assert!(names_itself(&code, 4));
    }

    #[test]
    fn rejects_wrong_fpk_kind_and_inconsistent_relocations() {
        let raw = b"abcdefgh";
        let mut normalized = *b"abcdefgh";
        normalized[2..6].fill(0);
        let json = record_json(raw, &normalized, "[{\"offset\":2,\"type\":4,\"width\":4}]");
        let wrong_kind = FunctionDatabase::from_bytes(pack_one(&json, 1), "wrong.fpk");
        assert!(matches!(wrong_kind, Err(FunctionDbError::WrongKind(1))));

        let bad_json = record_json(raw, &normalized, "[]")
            .replace("\"relocation_count\":0", "\"relocation_count\":1");
        let db = FunctionDatabase::from_bytes(pack_one(&bad_json, FUNCTION_FPK_KIND), "bad.fpk");
        assert!(matches!(db, Err(FunctionDbError::Malformed { .. })));
    }
}
