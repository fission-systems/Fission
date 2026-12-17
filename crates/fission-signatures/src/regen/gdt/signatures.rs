//! Function signatures from a Ghidra `.gdt` archive, as pipe text.
//!
//! This restores the retired `scripts/gdt_extract_signatures.py` (no longer
//! tracked). It is NOT the extractor behind the shipped `generic_clib`,
//! `generic_clib_64`, `mac_osx` and `win_api` signature packs: those came from a
//! later, untracked extractor (PR #2631 records the evidence: level 2 is
//! identical on the same input, but the shipped packs hold about 6,000 records
//! per generic pack with resolved types where this scan prints `int`, eight
//! hand-added contracts, and for `mac_osx` a curated 3,801-record subset of
//! 46,781). Do not regenerate those packs with this scan until the owner
//! decides how they are produced. Each output record is `name|return_type|param:type,...`;
//! a function with no parameter record is `name|return_type|void`.
//!
//! The extractor is a heuristic scan, kept exactly as it was: it does not
//! follow the database's B-tree, it classifies every variable-length leaf
//! record by trying to parse it.
//!
//! 1. A built-in type map: every `LONGKEY_VAR_REC` buffer with at most 200
//!    keys whose records are `Name | ClassName` with a class containing
//!    `DataType`, accepted when any name is a primitive type name.
//! 2. Each leaf record that parses as a function definition
//!    (`Name | Comment | CategoryID | ReturnTypeID | Flags | CallConv`, the name
//!    an identifier) is a function. Any other record whose first string looks
//!    like a type name and whose key is positive names that key's type.
//! 3. Each record that parses as a parameter
//!    (`ParentID | DataTypeID | Name | Comment | Ordinal | Length`, parent
//!    non-zero, name an identifier) joins its parent's list, ordered by ordinal.
//! 4. A type id resolves through the built-in map and the type names, else
//!    `void` for 0 and `int` for anything unknown.
//!
//! Behaviour kept as the script has it, including its quirks:
//!
//! * a name matching `^...$` also accepts one trailing newline (Python's `$`);
//!   parameter names are then sanitized (`[^A-Za-z0-9_]` becomes `_`), function
//!   names are not;
//! * the first function with a given name wins;
//! * the result is sorted and de-duplicated; when it is empty,
//!   [`fallback_string_scan`] supplies `name|int|void` lines from a plain scan
//!   for length-prefixed identifiers.
//!
//! Provenance note: the scan itself is unchanged from the retired script; the
//! shipped packs differ from its output because of the later extractor above,
//! not because of Ghidra archive versions.

use std::collections::{BTreeSet, HashMap};

use super::buffer_file::{BufferFile, NodeType, i32_at, i64_at, read_string};
use super::keyint;

const HEADER: usize = 13;
/// Built-in table entry: key(8) + data offset(4) + indirect flag(1).
const BUILTIN_ENTRY: usize = 13;
/// A built-in table is small (14 entries typical).
const MAX_BUILTIN_KEYS: i32 = 200;
const MAX_NAME_LEN: usize = 256;

const PRIMITIVE: &[&str] = &[
    "void",
    "char",
    "uchar",
    "short",
    "ushort",
    "int",
    "uint",
    "long",
    "ulong",
    "longlong",
    "ulonglong",
    "float",
    "double",
    "wchar_t",
    "bool",
    "byte",
    "sbyte",
    "word",
    "dword",
    "qword",
    "undefined",
    "unicode",
    "string",
    "unicode32",
    "pointer",
];

const EXCLUDE: &[&str] = &[
    "NULL", "TRUE", "FALSE", "true", "false", "void", "int", "char", "long", "short", "double",
    "float", "unsigned", "signed", "const", "struct", "union", "enum", "typedef", "extern",
    "static", "inline", "register", "volatile", "auto", "Base", "Name", "Key", "Value", "Type",
    "Data", "Flag", "Index", "List", "Map", "Set", "Node", "Entry", "Handle", "Buffer", "File",
    "Path", "Error", "Status", "Result", "Info", "Desc", "Attr", "Size", "Count", "Offset",
    "Length",
];

/// `re.match(r"^<first><rest>*$", s)` where Python's `$` also matches before
/// one trailing newline.
fn ident_match(s: &str, first: fn(char) -> bool, rest: fn(char) -> bool) -> bool {
    let body = s.strip_suffix('\n').unwrap_or(s);
    let mut chars = body.chars();
    matches!(chars.next(), Some(c) if first(c)) && chars.all(rest)
}

fn is_alpha_(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

/// `^[A-Za-z_][A-Za-z0-9_@$?]*$`.
fn is_func_name(s: &str) -> bool {
    ident_match(s, is_alpha_, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '$' | '?')
    })
}

/// `^[A-Za-z_][A-Za-z0-9_]*$`.
fn is_param_name(s: &str) -> bool {
    ident_match(s, is_alpha_, |c| c.is_ascii_alphanumeric() || c == '_')
}

/// `^[A-Za-z_][A-Za-z0-9_* ]*$`.
fn is_type_name(s: &str) -> bool {
    ident_match(s, is_alpha_, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '*' | ' ')
    })
}

/// A leaf key as the script reads it: signed for eight bytes, unsigned
/// otherwise. A key at or above 2^127 equals no 64-bit id, so it saturates.
fn key_int(key: &[u8]) -> i128 {
    let v = keyint(key);
    if v < 0 && key.len() != 8 {
        i128::MAX
    } else {
        v
    }
}

/// The built-in type table: `{type id: name}` (`extract_builtin_type_map`).
fn builtin_type_map(bf: &BufferFile) -> HashMap<i64, String> {
    let mut type_map = HashMap::new();
    for index in 0..bf.num_user_buffers() {
        let Some(buf) = bf.buffer(index) else {
            continue;
        };
        if buf.len() < HEADER || buf[0] != NodeType::LongKeyVarRec as u8 {
            continue;
        }
        let Some(count) = i32_at(buf, 1).filter(|n| (1..=MAX_BUILTIN_KEYS).contains(n)) else {
            continue;
        };
        let mut local: HashMap<i64, String> = HashMap::new();
        for i in 0..count as usize {
            let base = HEADER + i * BUILTIN_ENTRY;
            if base + BUILTIN_ENTRY > buf.len() {
                break;
            }
            let (Some(key), Some(data_off)) = (i64_at(buf, base), i32_at(buf, base + 8)) else {
                break;
            };
            if buf[base + 12] != 0 || !(0..buf.len() as i64).contains(&i64::from(data_off)) {
                continue;
            }
            let rec_end = if i == 0 {
                buf.len() as i64
            } else {
                match i32_at(buf, HEADER + (i - 1) * BUILTIN_ENTRY + 8) {
                    Some(prev) => i64::from(prev),
                    None => continue,
                }
            };
            if i64::from(data_off) >= rec_end {
                continue;
            }
            let end = usize::try_from(rec_end).map_or(buf.len(), |e| e.min(buf.len()));
            let rec = &buf[data_off as usize..end];
            let (name, pos) = read_string(rec, 0);
            let Some(name) = name.filter(|n| !n.is_empty()) else {
                continue;
            };
            let (class, _) = read_string(rec, pos);
            if class.is_some_and(|c| c.contains("DataType")) {
                local.insert(key, name);
            }
        }
        if local.values().any(|v| PRIMITIVE.contains(&v.as_str())) {
            type_map.extend(local);
        }
    }
    type_map
}

struct FuncDef {
    key: i128,
    name: String,
    ret_id: i64,
}

/// `try_parse_func_def`: only the name and the return type id are used. A
/// record too short for the later fields still counts as a function, with a
/// return type id of 0.
fn parse_func_def(rec: &[u8]) -> Option<(String, i64)> {
    let (name, pos) = read_string(rec, 0);
    let name = name.filter(|n| !n.is_empty() && is_func_name(n))?;
    if name.chars().count() > MAX_NAME_LEN {
        return None;
    }
    let (_comment, pos) = read_string(rec, pos);
    // category_id(8) must fit, then ret_id(8); a shorter record has none.
    let ret_id = match (i64_at(rec, pos), i64_at(rec, pos + 8)) {
        (Some(_), Some(ret)) => ret,
        _ => 0,
    };
    Some((name, ret_id))
}

struct Param {
    parent_id: i64,
    dt_id: i64,
    name: String,
    ordinal: i32,
}

/// `try_parse_func_param`, with the caller's acceptance test folded in: the
/// parent must be non-zero and the name an identifier.
fn parse_param(rec: &[u8]) -> Option<Param> {
    let parent_id = i64_at(rec, 0)?;
    let dt_id = i64_at(rec, 8)?;
    let (name, pos) = read_string(rec, 16);
    let (_comment, pos) = read_string(rec, pos);
    let ordinal = i32_at(rec, pos).unwrap_or(0);
    let name = name
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| format!("param{ordinal}"));
    (parent_id != 0 && is_param_name(&name)).then_some(Param {
        parent_id,
        dt_id,
        name,
        ordinal,
    })
}

/// `try_parse_type_name`.
fn parse_type_name(rec: &[u8]) -> Option<String> {
    let (name, _) = read_string(rec, 0);
    name.filter(|n| !n.is_empty() && is_type_name(n))
}

/// The B-tree scan (`extract_all`): sorted, de-duplicated records.
pub fn extract_btree(bf: &BufferFile) -> Vec<String> {
    let mut type_names: HashMap<i128, String> = builtin_type_map(bf)
        .into_iter()
        .map(|(k, v)| (i128::from(k), v))
        .collect();
    let leaves: Vec<_> = bf.leaves().collect();

    let mut funcs: Vec<FuncDef> = Vec::new();
    for leaf in &leaves {
        let key = key_int(leaf.key_bytes);
        if let Some((name, ret_id)) = parse_func_def(leaf.bytes) {
            funcs.push(FuncDef { key, name, ret_id });
            continue;
        }
        if let Some(name) = parse_type_name(leaf.bytes)
            && key > 0
        {
            type_names.insert(key, name);
        }
    }

    let mut params_by_parent: HashMap<i64, Vec<Param>> = HashMap::new();
    for leaf in &leaves {
        if let Some(p) = parse_param(leaf.bytes) {
            params_by_parent.entry(p.parent_id).or_default().push(p);
        }
    }
    for list in params_by_parent.values_mut() {
        list.sort_by_key(|p| p.ordinal);
    }

    let resolve = |id: i64| -> &str {
        match type_names.get(&i128::from(id)) {
            Some(name) => name,
            None if id == 0 => "void",
            None => "int",
        }
    };

    let mut sigs = BTreeSet::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for f in &funcs {
        if !is_func_name(&f.name) || !seen.insert(&f.name) {
            continue;
        }
        let ret = resolve(f.ret_id);
        let params = i64::try_from(f.key)
            .ok()
            .and_then(|k| params_by_parent.get(&k))
            .filter(|p| !p.is_empty());
        let list = match params {
            None => "void".to_owned(),
            Some(params) => params
                .iter()
                .map(|p| {
                    let name: String = p
                        .name
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '_' {
                                c
                            } else {
                                '_'
                            }
                        })
                        .collect();
                    format!("{name}:{}", resolve(p.dt_id))
                })
                .collect::<Vec<_>>()
                .join(","),
        };
        sigs.insert(format!("{}|{ret}|{list}", f.name));
    }
    sigs.into_iter().collect()
}

/// The fallback (`fallback_string_scan`): `name|ret|void` for every
/// length-prefixed ASCII identifier in any buffer, minus common words and
/// one-letter names. A name is taken from its first buffer position; the
/// return type is `void` when a null comment (`-1`) and a zero return type id
/// follow it, else `int`.
pub fn fallback_string_scan(bf: &BufferFile) -> Vec<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut results: BTreeSet<String> = BTreeSet::new();
    for index in 0..bf.num_user_buffers() {
        let Some(buf) = bf.buffer(index) else {
            continue;
        };
        let mut i = 0usize;
        while i + 8 < buf.len() {
            let slen = i32_at(buf, i).unwrap_or(0);
            if (2..=128).contains(&slen) {
                let slen = slen as usize;
                let cand = buf.get(i + 4..i + 4 + slen);
                if let Some(cand) = cand
                    && cand.is_ascii()
                {
                    let s = std::str::from_utf8(cand).expect("ascii is utf-8");
                    if is_func_name(s) && !seen.contains(s) {
                        seen.insert(s.to_owned());
                        let ctx = i + 4 + slen;
                        let mut ret = "int";
                        if i32_at(buf, ctx).is_some_and(|c| c < 0) && ctx + 4 + 16 <= buf.len() {
                            if i64_at(buf, ctx + 4 + 8) == Some(0) {
                                ret = "void";
                            }
                        }
                        let name = s;
                        if !EXCLUDE.contains(&name) && name.chars().count() >= 2 {
                            results.insert(format!("{name}|{ret}|void"));
                        }
                    }
                    i += 4 + slen;
                    continue;
                }
            }
            i += 1;
        }
    }
    results.into_iter().collect()
}

/// The records the script writes: the B-tree scan, or the fallback when it
/// finds nothing.
pub fn extract(bf: &BufferFile) -> Vec<String> {
    let sigs = extract_btree(bf);
    if sigs.is_empty() {
        fallback_string_scan(bf)
    } else {
        sigs
    }
}

#[cfg(test)]
mod tests {
    use super::super::buffer_file::tests::{DATA, buffer_file, leaf_buffer, string};
    use super::*;

    const DT: &str = "ghidra.program.model.data.DataType";

    /// A `LONGKEY_VAR_REC` leaf from `(key, record)` entries.
    fn leaf(entries: &[(i64, Vec<u8>)]) -> Vec<u8> {
        let keys: Vec<[u8; 8]> = entries.iter().map(|(k, _)| k.to_be_bytes()).collect();
        let refs: Vec<(&[u8], &[u8])> = keys
            .iter()
            .zip(entries)
            .map(|(k, (_, r))| (&k[..], &r[..]))
            .collect();
        leaf_buffer(1, 8, &refs)
    }

    fn file(buffers: Vec<Vec<u8>>) -> BufferFile {
        let blocks: Vec<(u8, Vec<u8>)> = buffers.into_iter().map(|b| (0, b)).collect();
        BufferFile::parse(&buffer_file(&blocks)).expect("buffer file")
    }

    /// `Name | Comment | CategoryID | ReturnTypeID | Flags | CallConvID`.
    fn func_rec(name: &str, ret_id: i64) -> Vec<u8> {
        let mut r = string(name);
        r.extend(string(""));
        r.extend_from_slice(&0i64.to_be_bytes());
        r.extend_from_slice(&ret_id.to_be_bytes());
        r.push(0);
        r.extend_from_slice(&0i32.to_be_bytes());
        r
    }

    /// `ParentID | DataTypeID | Name | Comment | Ordinal | Length`.
    fn param_rec(parent: i64, dt: i64, name: &str, ordinal: i32) -> Vec<u8> {
        let mut r = parent.to_be_bytes().to_vec();
        r.extend_from_slice(&dt.to_be_bytes());
        r.extend(string(name));
        r.extend(string(""));
        r.extend_from_slice(&ordinal.to_be_bytes());
        r.extend_from_slice(&4i32.to_be_bytes());
        r
    }

    /// `Name | ClassName`.
    fn builtin_rec(name: &str, class: &str) -> Vec<u8> {
        let mut r = string(name);
        r.extend(string(class));
        r
    }

    /// The first record naming `name`.
    fn find<'a>(sigs: &'a [String], name: &str) -> Option<&'a str> {
        let prefix = format!("{name}|");
        sigs.iter()
            .map(String::as_str)
            .find(|s| s.starts_with(&prefix))
    }

    /// A built-in table (`long` = 4, `mytype` = 5, `bogus` with a foreign
    /// class = 6) plus the given function and parameter records.
    fn with_builtins(records: &[(i64, Vec<u8>)]) -> BufferFile {
        file(vec![
            leaf(&[
                (4, builtin_rec("long", DT)),
                (5, builtin_rec("mytype", DT)),
                (6, builtin_rec("bogus", "ghidra.Other")),
            ]),
            leaf(records),
        ])
    }

    #[test]
    fn a_function_without_parameters_is_name_return_void() {
        let bf = with_builtins(&[(100, func_rec("do_it", 4))]);
        assert_eq!(find(&extract(&bf), "do_it"), Some("do_it|long|void"));
    }

    #[test]
    fn parameters_follow_their_parent_in_ordinal_order() {
        let bf = with_builtins(&[
            (100, func_rec("copy", 0)),
            (200, param_rec(100, 5, "dst", 1)),
            (201, param_rec(100, 4, "src", 0)),
            (202, param_rec(999, 4, "other", 0)),
        ]);
        assert_eq!(
            find(&extract(&bf), "copy"),
            Some("copy|void|src:long,dst:mytype")
        );
    }

    #[test]
    fn type_ids_resolve_builtin_then_zero_is_void_else_int() {
        let bf = with_builtins(&[
            (100, func_rec("f_zero", 0)),
            (101, func_rec("f_unknown", 777)),
            (102, func_rec("f_negative", -5)),
            (103, func_rec("f_foreign_class", 6)),
        ]);
        let sigs = extract(&bf);
        assert_eq!(find(&sigs, "f_zero"), Some("f_zero|void|void"));
        assert_eq!(find(&sigs, "f_unknown"), Some("f_unknown|int|void"));
        assert_eq!(find(&sigs, "f_negative"), Some("f_negative|int|void"));
        // `bogus` is in a table that also has a primitive, but its class is
        // not a DataType, so id 6 stays unknown.
        assert_eq!(
            find(&sigs, "f_foreign_class"),
            Some("f_foreign_class|int|void")
        );
    }

    #[test]
    fn a_builtin_table_without_a_primitive_name_is_ignored() {
        let bf = file(vec![
            leaf(&[(10, builtin_rec("alone", DT))]),
            leaf(&[(100, func_rec("uses_alone", 10))]),
        ]);
        assert_eq!(
            find(&extract(&bf), "uses_alone"),
            Some("uses_alone|int|void")
        );
    }

    /// A buffer file of `block`-byte blocks, one per buffer (each zero-padded
    /// to the block's data size).
    fn sized_file(block: usize, buffers: Vec<Vec<u8>>) -> BufferFile {
        let mut raw = vec![0u8; block];
        raw[..8].copy_from_slice(&super::super::buffer_file::GBF_MAGIC.to_be_bytes());
        raw[20..24].copy_from_slice(&(block as i32).to_be_bytes());
        for mut data in buffers {
            data.resize(block - 5, 0);
            raw.extend_from_slice(&[0u8; 5]);
            raw.extend_from_slice(&data);
        }
        BufferFile::parse(&raw).expect("buffer file")
    }

    #[test]
    fn a_builtin_table_over_200_keys_is_not_read() {
        // 201 entries need a block bigger than the shared helper's. Entry 0
        // holds `long`; the others are indirect, so the leaf scan skips them.
        let data_len = 4096 - 5;
        let rec = builtin_rec("long", DT);
        let mut table = vec![0u8; data_len];
        table[0] = 1;
        table[1..5].copy_from_slice(&201i32.to_be_bytes());
        for i in 0..201usize {
            let base = 13 + i * 13;
            table[base..base + 8].copy_from_slice(&(4 + i as i64).to_be_bytes());
            if i == 0 {
                let off = (data_len - rec.len()) as i32;
                table[base + 8..base + 12].copy_from_slice(&off.to_be_bytes());
            } else {
                table[base + 12] = 1;
            }
        }
        let off = data_len - rec.len();
        table[off..].copy_from_slice(&rec);
        let user = leaf(&[(900, func_rec("uses_long", 4))]);
        let bf = sized_file(4096, vec![table, user]);
        assert_eq!(find(&extract(&bf), "uses_long"), Some("uses_long|int|void"));
        // With 200 keys the same table would be accepted.
        let mut ok = bf.buffer(0).unwrap().to_vec();
        ok[1..5].copy_from_slice(&200i32.to_be_bytes());
        let bf = sized_file(4096, vec![ok, leaf(&[(900, func_rec("uses_long", 4))])]);
        assert_eq!(
            find(&extract(&bf), "uses_long"),
            Some("uses_long|long|void")
        );
    }

    #[test]
    fn a_positive_keyed_type_name_record_names_that_type() {
        let bf = with_builtins(&[
            (100, func_rec("get", 0x500)),
            (0x500, string("char *")),
            (-0x600, string("neg type")),
            (101, func_rec("get_neg", -0x600)),
        ]);
        let sigs = extract(&bf);
        assert_eq!(find(&sigs, "get"), Some("get|char *|void"));
        // A non-positive key never names a type.
        assert_eq!(find(&sigs, "get_neg"), Some("get_neg|int|void"));
    }

    #[test]
    fn a_later_type_name_record_replaces_an_earlier_one() {
        let bf = with_builtins(&[
            (0x500, string("first *")),
            (0x500, string("second *")),
            (100, func_rec("get", 0x500)),
        ]);
        assert_eq!(find(&extract(&bf), "get"), Some("get|second *|void"));
    }

    #[test]
    fn parameter_names_are_sanitized_and_empty_ones_numbered() {
        let bf = with_builtins(&[
            (100, func_rec("f", 0)),
            // Python's `$` accepts one trailing newline; the name is then
            // sanitized to `x_`.
            (200, param_rec(100, 4, "x\n", 0)),
            (201, param_rec(100, 4, "", 2)),
        ]);
        assert_eq!(find(&extract(&bf), "f"), Some("f|void|x_:long,param2:long"));
    }

    #[test]
    fn a_parameter_needs_a_parent_and_an_identifier_name() {
        let bf = with_builtins(&[
            (100, func_rec("f", 0)),
            (200, param_rec(0, 4, "no_parent", 0)),
            (201, param_rec(100, 4, "9bad", 1)),
            (202, param_rec(100, 4, "has-dash", 2)),
            (203, param_rec(100, 4, "good", 3)),
        ]);
        assert_eq!(find(&extract(&bf), "f"), Some("f|void|good:long"));
    }

    #[test]
    fn function_names_follow_the_identifier_pattern() {
        let long = "n".repeat(257);
        let ok = "n".repeat(256);
        let bf = with_builtins(&[
            (100, func_rec("Foo@12", 0)),
            (101, func_rec("a$b?c", 0)),
            (102, func_rec("_ok", 0)),
            (103, func_rec("1abc", 0)),
            (104, func_rec("a b", 0)),
            (105, func_rec("?lead", 0)),
            (106, func_rec(&long, 0)),
            (107, func_rec(&ok, 0)),
            (108, func_rec("tail\n", 0)),
        ]);
        let sigs = extract(&bf);
        assert_eq!(find(&sigs, "Foo@12"), Some("Foo@12|void|void"));
        assert!(find(&sigs, "a$b?c").is_some());
        assert!(find(&sigs, "_ok").is_some());
        assert!(find(&sigs, "1abc").is_none());
        assert!(find(&sigs, "a b").is_none());
        assert!(find(&sigs, "?lead").is_none());
        assert!(find(&sigs, &long).is_none());
        assert!(find(&sigs, &ok).is_some());
        // The trailing newline is accepted and kept in the record.
        assert!(sigs.contains(&"tail\n|void|void".to_owned()));
    }

    #[test]
    fn the_first_function_with_a_name_wins() {
        let bf = with_builtins(&[
            (100, func_rec("dup", 4)),
            (101, func_rec("dup", 5)),
            (200, param_rec(101, 4, "late", 0)),
        ]);
        let dups: Vec<_> = extract(&bf)
            .into_iter()
            .filter(|s| s.starts_with("dup|"))
            .collect();
        // Key 101 had the parameter, but the first definition is the one kept.
        assert_eq!(dups, ["dup|long|void"]);
    }

    #[test]
    fn a_function_record_too_short_for_its_return_type_has_none() {
        let name_only = string("short_a");
        let mut no_ret = string("short_b");
        no_ret.extend(string(""));
        no_ret.extend_from_slice(&0i64.to_be_bytes());
        no_ret.extend_from_slice(&[0u8; 3]); // return type id cut short
        let bf = with_builtins(&[(100, name_only), (101, no_ret), (102, func_rec("full", 4))]);
        let sigs = extract(&bf);
        assert_eq!(find(&sigs, "short_a"), Some("short_a|void|void"));
        assert_eq!(find(&sigs, "short_b"), Some("short_b|void|void"));
        assert_eq!(find(&sigs, "full"), Some("full|long|void"));
    }

    #[test]
    fn output_is_sorted_and_deduplicated() {
        let bf = with_builtins(&[
            (100, func_rec("zeta", 4)),
            (101, func_rec("alpha", 4)),
            (102, func_rec("Mid", 4)),
        ]);
        let sigs = extract(&bf);
        let mut sorted = sigs.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sigs, sorted);
        let pos = |n: &str| sigs.iter().position(|s| s.starts_with(n)).unwrap();
        assert!(pos("Mid|") < pos("alpha|") && pos("alpha|") < pos("zeta|"));
    }

    #[test]
    fn a_wide_fixed_key_leaf_is_read_with_its_unsigned_key() {
        // A FIXEDKEY_VAR_REC leaf with 16-byte keys: the function's key is the
        // unsigned big-endian value, which a parameter's parent id equals.
        let mut key_fn = [0u8; 16];
        key_fn[15] = 100;
        let mut key_param = [0u8; 16];
        key_param[15] = 200;
        let rec_fn = func_rec("wide", 4);
        let rec_param = param_rec(100, 4, "p", 0);
        let wide = leaf_buffer(
            6,
            16,
            &[(&key_fn[..], &rec_fn[..]), (&key_param[..], &rec_param[..])],
        );
        let bf = file(vec![leaf(&[(4, builtin_rec("long", DT))]), wide]);
        assert_eq!(find(&extract(&bf), "wide"), Some("wide|long|p:long"));
    }

    #[test]
    fn key_int_is_signed_for_eight_bytes_and_saturates_past_i128() {
        assert_eq!(key_int(&(-3i64).to_be_bytes()), -3);
        assert_eq!(key_int(&[0, 0, 0, 7]), 7);
        assert_eq!(key_int(&[0xFF; 16]), i128::MAX);
        let mut small = [0u8; 16];
        small[15] = 9;
        assert_eq!(key_int(&small), 9);
    }

    #[test]
    fn pattern_helpers_accept_one_trailing_newline_only() {
        assert!(is_func_name("abc\n"));
        assert!(!is_func_name("abc\n\n"));
        assert!(!is_func_name("\n"));
        assert!(!is_func_name(""));
        assert!(is_type_name("char *"));
        assert!(!is_type_name("a@b"));
        assert!(is_param_name("a_1"));
        assert!(!is_param_name("a@b"));
        assert!(!is_param_name("\u{e9}"));
    }

    /// A buffer whose first byte is no leaf node type, so the B-tree scan
    /// finds nothing, with `data` placed at `at`.
    fn scan_only(at: usize, data: &[u8]) -> BufferFile {
        let mut buf = vec![0u8; DATA];
        buf[0] = 9;
        buf[at..at + data.len()].copy_from_slice(data);
        file(vec![buf])
    }

    /// `string(name)`, a null comment, a category id and a return type id.
    fn scan_item(name: &str, ret_id: i64) -> Vec<u8> {
        let mut v = string(name);
        v.extend_from_slice(&(-1i32).to_be_bytes());
        v.extend_from_slice(&0i64.to_be_bytes());
        v.extend_from_slice(&ret_id.to_be_bytes());
        v
    }

    #[test]
    fn with_no_btree_records_the_string_scan_supplies_identifiers() {
        let mut data = scan_item("open_it", 0);
        data.extend(scan_item("close_it", 5));
        let bf = scan_only(40, &data);
        assert!(extract_btree(&bf).is_empty());
        assert_eq!(extract(&bf), ["close_it|int|void", "open_it|void|void"]);
    }

    #[test]
    fn the_string_scan_drops_common_words_and_non_identifiers() {
        let mut data = scan_item("NULL", 0);
        data.extend(scan_item("Handle", 0));
        data.extend(scan_item("not valid", 0));
        data.extend(scan_item("keep_me", 0));
        data.extend(scan_item("keep_me", 0));
        let bf = scan_only(40, &data);
        assert_eq!(fallback_string_scan(&bf), ["keep_me|void|void"]);
    }

    #[test]
    fn the_string_scan_defaults_to_int_without_a_null_comment() {
        let mut data = string("plain_name");
        data.extend_from_slice(&3i32.to_be_bytes()); // a real comment length
        let bf = scan_only(40, &data);
        assert_eq!(fallback_string_scan(&bf), ["plain_name|int|void"]);
    }

    #[test]
    fn the_string_scan_skips_non_ascii_candidates() {
        let mut data = 4i32.to_be_bytes().to_vec();
        data.extend_from_slice("ab\u{e9}".as_bytes()); // 4 bytes, not ASCII
        let bf = scan_only(40, &data);
        assert!(fallback_string_scan(&bf).is_empty());
    }

    #[test]
    fn the_btree_result_wins_over_the_string_scan() {
        let bf = with_builtins(&[(100, func_rec("from_tree", 4))]);
        let sigs = extract(&bf);
        assert_eq!(sigs, extract_btree(&bf));
        assert!(sigs.contains(&"from_tree|long|void".to_owned()));
    }

    #[test]
    fn malformed_buffers_yield_nothing_and_do_not_panic() {
        // No user buffers at all.
        assert!(extract(&file(vec![])).is_empty());
        // A leaf claiming more keys than fit, with offsets out of range.
        let mut bad = vec![0xFFu8; DATA];
        bad[0] = 1;
        bad[1..5].copy_from_slice(&4000i32.to_be_bytes());
        assert!(extract_btree(&file(vec![bad])).is_empty());
        // A record whose string lengths run past its end.
        let mut huge = vec![0x7Fu8; 12];
        huge.extend_from_slice(&[0u8; 8]);
        let bf = with_builtins(&[(100, huge), (101, string("x"))]);
        let _ = extract(&bf);
        // A buffer too short for even a node header.
        let tiny = file(vec![vec![1u8; 4]]);
        assert!(extract_btree(&tiny).is_empty());
    }
}
