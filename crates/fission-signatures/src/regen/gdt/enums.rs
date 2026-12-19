//! Enum constants from a Ghidra `.gdt` archive.
//!
//! Port of the retired `scripts/gdt_extract_enums.py`. The archive's own
//! `windows_vs12_*.gdt.types.json` `enum_values` list is wrong (`PAGE_NOACCESS`
//! and `FILE_SHARE_READ` share a value), so the constants are read from the
//! database instead (Ghidra 11.4.2 `EnumDBAdapterV1` / `EnumValueDBAdapterV1`;
//! `DBRecord.write` lays fields out in schema order with no record header):
//!
//! ```text
//! Enum        String Name | String Comment | Long CategoryID | Byte Size | Long x4
//! Enum value  String Name | Long Value | Long EnumID | String Comment
//! ```
//!
//! An enum definition is keyed by a Data Type ID of kind ENUM (8); a value
//! points back through `EnumID`, and requiring that pointer to be an ENUM-kind
//! ID is what separates real value records from every other variable-length
//! record in the archive.
//!
//! Python semantics kept exactly: values are the signed `i64` the record holds
//! (never masked; only the self-test compares the low 32 bits); a later
//! definition with the same key replaces an earlier one; a group's members keep
//! leaf order; groups are ordered by the first value that names them, and
//! [`Groups::flatten`] lets the first definition of a duplicate constant name
//! win in that order. Output is `json.dump(.., indent=1, sort_keys=True)`:
//! non-ASCII escaped, no trailing newline.

use std::collections::{BTreeMap, HashMap};

use serde_json::{Map, Number, Value};

use super::buffer_file::{BufferFile, i64_at, read_string};
use super::{KIND_ENUM, keyint, split_kind};
use crate::regen::py_json;

/// Values documented by the Windows SDK; a mis-read field will not match them.
pub const KNOWN_VALUES: &[(&str, i64)] = &[
    ("PAGE_EXECUTE_READWRITE", 0x40),
    ("PAGE_NOACCESS", 0x01),
    ("WAIT_TIMEOUT", 0x102),
    ("WAIT_ABANDONED", 0x80),
    ("FILE_SHARE_READ", 0x01),
    ("MEM_COMMIT", 0x1000),
    ("ERROR_ACCESS_DENIED", 5),
    ("ERROR_SUCCESS", 0),
    ("KEY_READ", 0x20019),
];

/// An enum definition record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumDef {
    pub name: String,
    /// Width in bytes: 1, 2, 4 or 8.
    pub size: i8,
    pub category: i64,
}

/// An enum value record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumValue {
    pub name: String,
    pub value: i64,
    pub enum_id: i64,
}

/// One constant of an enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub name: String,
    pub value: i64,
}

/// Enum group name to members, in order of first appearance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Groups {
    groups: Vec<(String, Vec<Member>)>,
}

impl Groups {
    /// Number of enums.
    pub fn len(&self) -> usize {
        self.groups.len()
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// Groups with more than one member.
    pub fn multi_member(&self) -> usize {
        self.groups.iter().filter(|(_, m)| m.len() > 1).count()
    }

    /// `(group name, members)` in order of first appearance.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &[Member])> {
        self.groups.iter().map(|(n, m)| (n.as_str(), m.as_slice()))
    }

    /// Constant name to value; the first definition wins a duplicate name.
    pub fn flatten(&self) -> BTreeMap<String, i64> {
        let mut flat = BTreeMap::new();
        for (_, members) in &self.groups {
            for member in members {
                flat.entry(member.name.clone()).or_insert(member.value);
            }
        }
        flat
    }

    /// `{group: [{name, value}]}`.
    pub fn to_value(&self) -> Value {
        let mut out = Map::new();
        for (name, members) in &self.groups {
            let list = members
                .iter()
                .map(|m| {
                    let mut o = Map::new();
                    o.insert("name".into(), Value::String(m.name.clone()));
                    o.insert("value".into(), Value::Number(Number::from(m.value)));
                    Value::Object(o)
                })
                .collect();
            out.insert(name.clone(), Value::Array(list));
        }
        Value::Object(out)
    }

    /// The `--groups-output` file: `json.dump(groups, indent=1, sort_keys=True)`.
    pub fn render(&self) -> String {
        py_json::to_string(&self.to_value(), Some(1), true)
    }
}

/// The `--output` file: `json.dump(flat, indent=1, sort_keys=True)`.
pub fn render_flat(flat: &BTreeMap<String, i64>) -> String {
    let map = flat
        .iter()
        .map(|(k, v)| (k.clone(), Value::Number(Number::from(*v))))
        .collect();
    py_json::to_string(&Value::Object(map), Some(1), true)
}

/// `String Name | String Comment | Long CategoryID | Byte Size | ...`
pub fn parse_enum_def(rec: &[u8]) -> Option<EnumDef> {
    let (name, pos) = read_string(rec, 0);
    let name = name.filter(|n| !n.is_empty())?;
    let (_comment, pos) = read_string(rec, pos);
    if pos + 9 > rec.len() {
        return None;
    }
    let size = rec[pos + 8] as i8;
    // An enum is 1, 2, 4 or 8 bytes wide; anything else means this record is
    // not an enum definition and was matched by coincidence.
    if !matches!(size, 1 | 2 | 4 | 8) {
        return None;
    }
    Some(EnumDef {
        name,
        size,
        category: i64_at(rec, pos)?,
    })
}

/// `String Name | Long Value | Long EnumID | String Comment`
pub fn parse_enum_value(rec: &[u8]) -> Option<EnumValue> {
    let (name, pos) = read_string(rec, 0);
    let name = name.filter(|n| !n.is_empty())?;
    if pos + 16 > rec.len() {
        return None;
    }
    Some(EnumValue {
        name,
        value: i64_at(rec, pos)?,
        enum_id: i64_at(rec, pos + 8)?,
    })
}

/// Enum group name to members, for every enum in the archive.
pub fn extract_enums(bf: &BufferFile) -> Groups {
    let mut definitions: HashMap<i128, EnumDef> = HashMap::new();
    let mut values: Vec<EnumValue> = Vec::new();
    for leaf in bf.leaves() {
        let key = keyint(leaf.key_bytes);
        if split_kind(key).0 == KIND_ENUM {
            if let Some(def) = parse_enum_def(leaf.bytes) {
                // A key wider than a long that wrapped negative is a huge
                // unsigned number in Python and can match no 64-bit ID.
                if leaf.key_bytes.len() == 8 || key >= 0 {
                    definitions.insert(key, def);
                }
            }
            continue;
        }
        if let Some(value) = parse_enum_value(leaf.bytes) {
            if split_kind(i128::from(value.enum_id)).0 == KIND_ENUM {
                values.push(value);
            }
        }
    }

    let mut index: HashMap<String, usize> = HashMap::new();
    let mut groups = Groups::default();
    for value in values {
        let Some(definition) = definitions.get(&i128::from(value.enum_id)) else {
            continue;
        };
        let slot = *index.entry(definition.name.clone()).or_insert_with(|| {
            groups.groups.push((definition.name.clone(), Vec::new()));
            groups.groups.len() - 1
        });
        groups.groups[slot].1.push(Member {
            name: value.name,
            value: value.value,
        });
    }
    groups
}

/// Python's `{n:#x}`: a sign, then `0x`, then the magnitude.
fn py_hex(n: i64) -> String {
    if n < 0 {
        format!("-{:#x}", n.unsigned_abs())
    } else {
        format!("{n:#x}")
    }
}

/// Compares `flat` with [`KNOWN_VALUES`] on the low 32 bits. Returns the
/// number of failures and the report lines (the oracle prints them to stderr).
pub fn self_test(flat: &BTreeMap<String, i64>) -> (usize, Vec<String>) {
    let mut failures = 0;
    let mut lines = Vec::new();
    for &(name, expected) in KNOWN_VALUES {
        match flat.get(name) {
            None => {
                lines.push(format!("  {name:<26} ABSENT"));
                failures += 1;
            }
            Some(&got) if (got as u64 & 0xFFFF_FFFF) != (expected as u64 & 0xFFFF_FFFF) => {
                lines.push(format!(
                    "  {name:<26} {} != {}",
                    py_hex(got),
                    py_hex(expected)
                ));
                failures += 1;
            }
            Some(&got) => lines.push(format!("  {name:<26} {} ok", py_hex(got))),
        }
    }
    (failures, lines)
}

#[cfg(test)]
mod tests {
    use super::super::buffer_file::tests::{buffer_file, leaf_buffer, string};
    use super::*;

    fn kind_key(kind: u8, n: i64) -> [u8; 8] {
        ((i64::from(kind) << 56) | n).to_be_bytes()
    }

    fn enum_id(n: i64) -> i64 {
        (i64::from(KIND_ENUM) << 56) | n
    }

    /// `Name | Comment(null) | Long CategoryID | Byte Size | Long`.
    fn def_rec(name: &str, size: u8) -> Vec<u8> {
        let mut r = string(name);
        r.extend_from_slice(&(-1i32).to_be_bytes());
        r.extend_from_slice(&7i64.to_be_bytes());
        r.push(size);
        r.extend_from_slice(&0i64.to_be_bytes());
        r
    }

    /// `Name | Long Value | Long EnumID | Comment(null)`.
    fn value_rec(name: &str, value: i64, enum_id: i64) -> Vec<u8> {
        let mut r = string(name);
        r.extend_from_slice(&value.to_be_bytes());
        r.extend_from_slice(&enum_id.to_be_bytes());
        r.extend_from_slice(&(-1i32).to_be_bytes());
        r
    }

    fn archive(entries: &[([u8; 8], Vec<u8>)]) -> BufferFile {
        let borrowed: Vec<(&[u8], &[u8])> = entries
            .iter()
            .map(|(k, r)| (&k[..], r.as_slice()))
            .collect();
        BufferFile::parse(&buffer_file(&[(0, leaf_buffer(1, 8, &borrowed))])).unwrap()
    }

    fn members(groups: &Groups, name: &str) -> Vec<(String, i64)> {
        groups
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, m)| m.iter().map(|m| (m.name.clone(), m.value)).collect())
            .unwrap_or_default()
    }

    #[test]
    fn enum_def_needs_a_name_and_a_width_of_1_2_4_or_8() {
        for size in [1u8, 2, 4, 8] {
            let def = parse_enum_def(&def_rec("E", size)).unwrap();
            assert_eq!(
                (def.name.as_str(), def.size, def.category),
                ("E", size as i8, 7)
            );
        }
        for size in [0u8, 3, 5, 16, 0x80, 0xFF] {
            assert_eq!(parse_enum_def(&def_rec("E", size)), None, "size {size}");
        }
        assert_eq!(parse_enum_def(&def_rec("", 4)), None);
        assert_eq!(parse_enum_def(&[0xFF; 3]), None);
        // The size byte (pos + 8) must be inside the record.
        let mut short = string("E");
        short.extend_from_slice(&(-1i32).to_be_bytes());
        short.extend_from_slice(&[0; 8]);
        assert_eq!(parse_enum_def(&short), None);
        short.push(4);
        assert!(parse_enum_def(&short).is_some());
    }

    #[test]
    fn enum_value_needs_a_name_and_sixteen_bytes() {
        let v = parse_enum_value(&value_rec("V", -2, 99)).unwrap();
        assert_eq!((v.name.as_str(), v.value, v.enum_id), ("V", -2, 99));
        assert_eq!(parse_enum_value(&value_rec("", 1, 1)), None);
        let full = value_rec("V", 1, 2);
        let name_end = 4 + 1;
        assert!(parse_enum_value(&full[..name_end + 16]).is_some());
        assert_eq!(parse_enum_value(&full[..name_end + 15]), None);
    }

    #[test]
    fn values_group_under_their_enum_in_leaf_order() {
        let id_a = enum_id(1);
        let id_b = enum_id(2);
        let bf = archive(&[
            (kind_key(KIND_ENUM, 1), def_rec("A", 4)),
            (kind_key(KIND_ENUM, 2), def_rec("B", 4)),
            (kind_key(0, 10), value_rec("A_ONE", 1, id_a)),
            (kind_key(0, 11), value_rec("B_ONE", 1, id_b)),
            (kind_key(0, 12), value_rec("A_TWO", 2, id_a)),
        ]);
        let groups = extract_enums(&bf);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups.multi_member(), 1);
        assert_eq!(
            members(&groups, "A"),
            [("A_ONE".to_string(), 1), ("A_TWO".to_string(), 2)]
        );
        assert_eq!(members(&groups, "B"), [("B_ONE".to_string(), 1)]);
        let names: Vec<_> = groups.iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["A", "B"]);
    }

    #[test]
    fn a_value_must_point_at_an_enum_kind_id_with_a_definition() {
        let bf = archive(&[
            (kind_key(KIND_ENUM, 1), def_rec("A", 4)),
            // Pointer kind (4), not ENUM: dropped even though kind 4 key 1 exists.
            (
                kind_key(0, 10),
                value_rec("WRONG_KIND", 1, (4i64 << 56) | 1),
            ),
            // ENUM kind but no definition for it.
            (kind_key(0, 11), value_rec("ORPHAN", 1, enum_id(77))),
            (kind_key(0, 12), value_rec("OK", 1, enum_id(1))),
        ]);
        let groups = extract_enums(&bf);
        assert_eq!(groups.len(), 1);
        assert_eq!(members(&groups, "A"), [("OK".to_string(), 1)]);
    }

    #[test]
    fn a_definition_with_a_bad_size_leaves_its_values_unplaced() {
        let bf = archive(&[
            (kind_key(KIND_ENUM, 1), def_rec("A", 3)),
            (kind_key(0, 10), value_rec("V", 1, enum_id(1))),
        ]);
        assert!(extract_enums(&bf).is_empty());
    }

    #[test]
    fn an_enum_kind_key_is_never_read_as_a_value() {
        // Value-shaped record under an ENUM-kind key: the definition parse
        // fails and the record is not retried as a value.
        let bf = archive(&[
            (kind_key(KIND_ENUM, 1), def_rec("A", 4)),
            (kind_key(KIND_ENUM, 2), value_rec("SNEAKY", 1, enum_id(1))),
        ]);
        assert!(extract_enums(&bf).is_empty());
    }

    #[test]
    fn a_later_definition_with_the_same_key_replaces_the_earlier() {
        let bf = archive(&[
            (kind_key(KIND_ENUM, 1), def_rec("OLD", 4)),
            (kind_key(KIND_ENUM, 1), def_rec("NEW", 4)),
            (kind_key(0, 10), value_rec("V", 1, enum_id(1))),
        ]);
        let groups = extract_enums(&bf);
        assert_eq!(members(&groups, "NEW"), [("V".to_string(), 1)]);
        assert!(members(&groups, "OLD").is_empty());
    }

    #[test]
    fn two_enums_with_one_name_share_a_group() {
        let bf = archive(&[
            (kind_key(KIND_ENUM, 1), def_rec("SAME", 4)),
            (kind_key(KIND_ENUM, 2), def_rec("SAME", 4)),
            (kind_key(0, 10), value_rec("X", 1, enum_id(1))),
            (kind_key(0, 11), value_rec("Y", 2, enum_id(2))),
        ]);
        let groups = extract_enums(&bf);
        assert_eq!(groups.len(), 1);
        assert_eq!(
            members(&groups, "SAME"),
            [("X".to_string(), 1), ("Y".to_string(), 2)]
        );
    }

    #[test]
    fn flatten_lets_the_first_group_win_a_duplicate_constant() {
        // Group "B" is first named by the earlier value, so its DUP wins even
        // though "A" sorts first and is defined first.
        let bf = archive(&[
            (kind_key(KIND_ENUM, 1), def_rec("A", 4)),
            (kind_key(KIND_ENUM, 2), def_rec("B", 4)),
            (kind_key(0, 10), value_rec("DUP", 22, enum_id(2))),
            (kind_key(0, 11), value_rec("DUP", 11, enum_id(1))),
            (kind_key(0, 12), value_rec("DUP", 33, enum_id(1))),
        ]);
        let groups = extract_enums(&bf);
        let flat = groups.flatten();
        assert_eq!(flat.len(), 1);
        assert_eq!(flat["DUP"], 22);
        // Within a group the earlier member wins too.
        let bf = archive(&[
            (kind_key(KIND_ENUM, 1), def_rec("A", 4)),
            (kind_key(0, 10), value_rec("DUP", 1, enum_id(1))),
            (kind_key(0, 11), value_rec("DUP", 2, enum_id(1))),
        ]);
        assert_eq!(extract_enums(&bf).flatten()["DUP"], 1);
    }

    #[test]
    fn values_are_signed_longs_and_never_masked() {
        let bf = archive(&[
            (kind_key(KIND_ENUM, 1), def_rec("A", 4)),
            (kind_key(0, 10), value_rec("MINUS_TWO", -2, enum_id(1))),
            (
                kind_key(0, 11),
                value_rec("U32_MAX", 0xFFFF_FFFF, enum_id(1)),
            ),
            (kind_key(0, 12), value_rec("I64_MIN", i64::MIN, enum_id(1))),
            (kind_key(0, 13), value_rec("I64_MAX", i64::MAX, enum_id(1))),
        ]);
        let flat = extract_enums(&bf).flatten();
        assert_eq!(flat["MINUS_TWO"], -2);
        assert_eq!(flat["U32_MAX"], 4_294_967_295);
        assert_eq!(flat["I64_MIN"], i64::MIN);
        assert_eq!(flat["I64_MAX"], i64::MAX);
        assert_eq!(
            render_flat(&flat),
            "{\n \"I64_MAX\": 9223372036854775807,\n \"I64_MIN\": -9223372036854775808,\n \
             \"MINUS_TWO\": -2,\n \"U32_MAX\": 4294967295\n}"
        );
    }

    #[test]
    fn a_sixteen_byte_fixed_key_counts_when_it_fits_a_long() {
        let mut key = [0u8; 16];
        key[8..].copy_from_slice(&kind_key(KIND_ENUM, 5));
        let def = def_rec("WIDE", 4);
        let val = value_rec("W", 3, enum_id(5));
        let leaf = leaf_buffer(6, 16, &[(&key, &def)]);
        let leaf2 = leaf_buffer(1, 8, &[(&kind_key(0, 1), &val)]);
        let bf = BufferFile::parse(&buffer_file(&[(0, leaf), (0, leaf2)])).unwrap();
        assert_eq!(members(&extract_enums(&bf), "WIDE"), [("W".to_string(), 3)]);
    }

    #[test]
    fn a_sixteen_byte_key_above_a_long_matches_no_enum_id() {
        // Python reads this key as 2^128 - 2^64 + 0x08.. : no i64 equals it.
        let mut key = [0xFFu8; 16];
        key[8..].copy_from_slice(&kind_key(KIND_ENUM, 5));
        let def = def_rec("HUGE", 4);
        let val = value_rec("H", 3, enum_id(5));
        let leaf = leaf_buffer(6, 16, &[(&key, &def)]);
        let leaf2 = leaf_buffer(1, 8, &[(&kind_key(0, 1), &val)]);
        let bf = BufferFile::parse(&buffer_file(&[(0, leaf), (0, leaf2)])).unwrap();
        assert!(extract_enums(&bf).is_empty());
    }

    #[test]
    fn groups_render_as_indent_one_sorted_json_without_a_newline() {
        let bf = archive(&[
            (kind_key(KIND_ENUM, 1), def_rec("Zeta", 4)),
            (kind_key(KIND_ENUM, 2), def_rec("Alpha", 4)),
            (kind_key(0, 10), value_rec("Z1", 1, enum_id(1))),
            (kind_key(0, 11), value_rec("caf\u{e9}", -1, enum_id(2))),
            (kind_key(0, 12), value_rec("Z2", 2, enum_id(1))),
        ]);
        let groups = extract_enums(&bf);
        assert_eq!(
            groups.render(),
            "{\n \"Alpha\": [\n  {\n   \"name\": \"caf\\u00e9\",\n   \"value\": -1\n  }\n ],\n \
             \"Zeta\": [\n  {\n   \"name\": \"Z1\",\n   \"value\": 1\n  },\n  {\n   \
             \"name\": \"Z2\",\n   \"value\": 2\n  }\n ]\n}"
        );
        assert_eq!(render_flat(&BTreeMap::new()), "{}");
    }

    #[test]
    fn self_test_compares_the_low_32_bits() {
        let mut flat: BTreeMap<String, i64> = KNOWN_VALUES
            .iter()
            .map(|&(n, v)| (n.to_string(), v))
            .collect();
        let (failures, lines) = self_test(&flat);
        assert_eq!(failures, 0);
        assert_eq!(lines.len(), 9);
        assert_eq!(lines[0], "  PAGE_EXECUTE_READWRITE     0x40 ok");

        flat.insert("PAGE_EXECUTE_READWRITE".into(), 0x1_0000_0040);
        assert_eq!(self_test(&flat).0, 0);

        flat.insert("PAGE_NOACCESS".into(), 2);
        flat.remove("KEY_READ");
        let (failures, lines) = self_test(&flat);
        assert_eq!(failures, 2);
        assert!(lines.contains(&"  PAGE_NOACCESS              0x2 != 0x1".to_string()));
        assert!(lines.contains(&"  KEY_READ                   ABSENT".to_string()));
    }

    #[test]
    fn self_test_prints_a_negative_value_like_python() {
        let mut flat: BTreeMap<String, i64> = KNOWN_VALUES
            .iter()
            .map(|&(n, v)| (n.to_string(), v))
            .collect();
        flat.insert("ERROR_SUCCESS".into(), -1);
        let (failures, lines) = self_test(&flat);
        assert_eq!(failures, 1);
        assert!(lines.contains(&"  ERROR_SUCCESS              -0x1 != 0x0".to_string()));
        // -0x100000000 has a zero low word: it matches 0.
        flat.insert("ERROR_SUCCESS".into(), -0x1_0000_0000);
        assert_eq!(self_test(&flat).0, 0);
    }
}
