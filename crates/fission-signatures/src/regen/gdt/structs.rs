//! Struct layouts from a Ghidra `.gdt` archive.
//!
//! Port of the retired `scripts/gdt_extract_structs.py`; it reads the same
//! `BufferFile` as [`super::enums`]. A Data Type ID's top byte names its table
//! ([`split_kind`]). Composite (struct) records live in a `LONGKEY_VAR_REC`
//! table, component (field) records in another, keyed by their own id and
//! pointing at their struct through a `parent` field. Pointers are 17-byte
//! fixed records (`DataTypeID`, `CategoryID`, `Length`) in a
//! `LONGKEY_FIXED_REC` table, which [`BufferFile::leaves`] never yields, so
//! [`pointer_table`] reads those buffers directly.
//!
//! Record layouts (Ghidra's `CompositeDBAdapterV5V6`, `ComponentDBAdapterV0`,
//! `TypedefDBAdapterV2`, `BuiltinDBAdapterV0`, `PointerDBAdapter`):
//!
//! ```text
//! Composite  String Name | String Comment | Byte IsUnion | Long CategoryID
//!            | Int Length | Int Alignment | Int NumComponents
//! Component  Long Parent | Int Offset | Long DataTypeID | String Name
//!            | String Comment | Int Size
//! Typedef    Long DataTypeID | Short Flags | String Name
//! Built-in   String Name | String ClassName
//! Pointer    Long DataTypeID | Long CategoryID | Byte Length   (fixed)
//! ```
//!
//! Behaviour kept exactly as the script has it:
//!
//! * a record that fails its parse is skipped; a later record under the same
//!   key replaces an earlier one (a replaced typedef keeps its position, as a
//!   Python dict does);
//! * a built-in counts only when its class name contains `DataType`;
//! * a pointer leaf must fit its buffer at a 25-byte stride, have strictly
//!   ascending keys, and every key must be of kind POINTER; anything else is
//!   another table read at the wrong stride;
//! * unions are skipped, as are structs with no usable field; field names must
//!   match `[A-Za-z_][A-Za-z0-9_]*` (with Python's `$`, which also accepts one
//!   trailing newline) and fields sort by offset, ties in record order;
//! * a type name resolves through at most nine pointer levels, then `void`;
//! * a field's size is its component size when positive, else the pointer
//!   length when positive, else 8;
//! * a typedef naming a composite (through up to four typedef hops) adds an
//!   extra struct with the same layout;
//! * a single archive has one pointer width, so `size_*` and `offset_*` repeat
//!   it (see [`crate::regen::struct_merge`]).

use std::collections::{BTreeMap, HashMap};

use super::buffer_file::{BufferFile, i16_at, i32_at, i64_at, read_string};
use super::{
    KIND_BUILT_IN, KIND_COMPONENT, KIND_COMPOSITE, KIND_POINTER, KIND_TYPEDEF, keyint, split_kind,
};
use crate::regen::struct_layout::{FieldLayout, StructLayout};

/// Size of a pointer record: DataTypeID(8) + CategoryID(8) + Length(1).
const POINTER_RECORD_LENGTH: usize = 17;
/// Node header: NodeType(1) | KeyCount(4) | PrevLeafId(4) | NextLeafId(4).
const NODE_HEADER: usize = 13;
/// `NODE_LONGKEY_FIXED_REC`.
const NODE_FIXED_REC: u8 = 2;
/// Pointer indirections `TypeResolver.resolve` follows before giving up.
const MAX_DEPTH: u32 = 8;
/// The pointer width assumed when a record names none.
const NATIVE_POINTER_SIZE: i64 = 8;

/// A composite (struct or union) record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Composite {
    pub name: String,
    pub is_union: bool,
    pub length: i32,
    pub num_components: i32,
}

/// A component (field) record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub parent: i64,
    pub offset: i32,
    pub dtid: i64,
    pub name: Option<String>,
    pub size: i32,
}

/// A typedef record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Typedef {
    pub name: String,
    pub underlying: i64,
}

/// A built-in data type record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Builtin {
    pub name: String,
    pub class: String,
}

/// A pointer record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pointer {
    pub pointee: i64,
    pub length: i32,
}

/// Python's `re.match(r"^[A-Za-z_]<rest>*$", s)`: `$` also matches just before
/// one trailing newline.
fn matches_ident(s: &str, rest: impl Fn(char) -> bool) -> bool {
    let body = s.strip_suffix('\n').unwrap_or(s);
    let mut chars = body.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_') && chars.all(rest)
}

fn is_c_ident(s: &str) -> bool {
    matches_ident(s, |c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_composite_name(s: &str) -> bool {
    matches_ident(s, |c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '<' | '>' | ':' | ',' | ' ')
    })
}

/// `String Name | String Comment | Byte IsUnion | Long | Int Length | Int | Int`
pub fn parse_composite(rec: &[u8]) -> Option<Composite> {
    let (name, pos) = read_string(rec, 0);
    let name = name.filter(|n| is_composite_name(n))?;
    let (_comment, pos) = read_string(rec, pos);
    if pos + 1 + 8 + 4 + 4 + 4 > rec.len() {
        return None;
    }
    Some(Composite {
        name,
        is_union: rec[pos] != 0,
        length: i32_at(rec, pos + 9)?,
        num_components: i32_at(rec, pos + 17)?,
    })
}

/// `Long Parent | Int Offset | Long DataTypeID | String Name | String Comment | Int Size`
pub fn parse_component(rec: &[u8]) -> Option<Component> {
    if 8 + 4 + 8 > rec.len() {
        return None;
    }
    let (name, pos) = read_string(rec, 20);
    let (_comment, pos) = read_string(rec, pos);
    Some(Component {
        parent: i64_at(rec, 0)?,
        offset: i32_at(rec, 8)?,
        dtid: i64_at(rec, 12)?,
        name,
        size: if pos + 4 <= rec.len() {
            i32_at(rec, pos)?
        } else {
            0
        },
    })
}

/// `Long DataTypeID | Short Flags | String Name`
pub fn parse_typedef(rec: &[u8]) -> Option<Typedef> {
    if rec.len() < 10 {
        return None;
    }
    let _flags = i16_at(rec, 8)?;
    let (name, _pos) = read_string(rec, 10);
    Some(Typedef {
        name: name.filter(|n| !n.is_empty())?,
        underlying: i64_at(rec, 0)?,
    })
}

/// `String Name | String ClassName`
pub fn parse_builtin(rec: &[u8]) -> Option<Builtin> {
    let (name, pos) = read_string(rec, 0);
    let (class, _pos) = read_string(rec, pos);
    Some(Builtin {
        name: name.filter(|n| !n.is_empty())?,
        class: class.unwrap_or_default(),
    })
}

/// The pointer records of every buffer that is a genuine pointer leaf.
pub fn pointer_table(bf: &BufferFile) -> HashMap<i64, Pointer> {
    let mut pointers = HashMap::new();
    let entry = 8 + POINTER_RECORD_LENGTH;
    for index in 0..bf.num_user_buffers() {
        let Some(buf) = bf.buffer(index) else {
            continue;
        };
        if buf.len() < NODE_HEADER || buf[0] != NODE_FIXED_REC {
            continue;
        }
        let Some(count) = i32_at(buf, 1).and_then(|c| usize::try_from(c).ok()) else {
            continue;
        };
        if count == 0 || NODE_HEADER.saturating_add(count.saturating_mul(entry)) > buf.len() {
            continue;
        }
        let keys: Vec<i64> = (0..count)
            .filter_map(|i| i64_at(buf, NODE_HEADER + i * entry))
            .collect();
        if keys.windows(2).any(|w| w[0] >= w[1]) {
            continue;
        }
        if keys
            .iter()
            .any(|&k| split_kind(i128::from(k)).0 != KIND_POINTER)
        {
            continue;
        }
        for (i, &key) in keys.iter().enumerate() {
            let base = NODE_HEADER + i * entry + 8;
            let Some(pointee) = i64_at(buf, base) else {
                continue;
            };
            pointers.insert(
                key,
                Pointer {
                    pointee,
                    length: i32::from(buf[base + 16] as i8),
                },
            );
        }
    }
    pointers
}

/// A composite's sort key: Python orders its keys as unbounded ints, and a
/// 16-byte key at or above 2^127 is a huge positive one, but wraps negative
/// as an `i128`. Flagging it keeps it last.
type CompositeKey = (bool, i128);

/// Everything one pass over the leaves collects.
struct Tables {
    builtins: HashMap<i128, Builtin>,
    /// Typedefs in first-insertion order; a replaced key keeps its slot.
    typedefs: Vec<(i128, Typedef)>,
    typedef_index: HashMap<i128, usize>,
    composites: BTreeMap<CompositeKey, Composite>,
    components: HashMap<i64, Vec<Component>>,
}

fn scan(bf: &BufferFile) -> Tables {
    let mut t = Tables {
        builtins: HashMap::new(),
        typedefs: Vec::new(),
        typedef_index: HashMap::new(),
        composites: BTreeMap::new(),
        components: HashMap::new(),
    };
    for leaf in bf.leaves() {
        let key = keyint(leaf.key_bytes);
        match split_kind(key).0 {
            KIND_BUILT_IN => {
                if let Some(b) = parse_builtin(leaf.bytes).filter(|b| b.class.contains("DataType"))
                {
                    t.builtins.insert(key, b);
                }
            }
            KIND_TYPEDEF => {
                if let Some(td) = parse_typedef(leaf.bytes) {
                    match t.typedef_index.get(&key) {
                        Some(&slot) => t.typedefs[slot].1 = td,
                        None => {
                            t.typedef_index.insert(key, t.typedefs.len());
                            t.typedefs.push((key, td));
                        }
                    }
                }
            }
            KIND_COMPOSITE => {
                if let Some(c) = parse_composite(leaf.bytes) {
                    let huge = key < 0 && leaf.key_bytes.len() != 8;
                    t.composites.insert((huge, key), c);
                }
            }
            KIND_COMPONENT => {
                if let Some(c) = parse_component(leaf.bytes) {
                    t.components.entry(c.parent).or_default().push(c);
                }
            }
            _ => {}
        }
    }
    t
}

/// `TypeResolver`: type names and pointer sizes across the tables.
struct Resolver<'a> {
    tables: &'a Tables,
    pointers: &'a HashMap<i64, Pointer>,
}

impl Resolver<'_> {
    fn typedef(&self, key: i128) -> Option<&Typedef> {
        self.tables
            .typedef_index
            .get(&key)
            .map(|&slot| &self.tables.typedefs[slot].1)
    }

    fn resolve(&self, type_id: i64, depth: u32) -> String {
        if depth > MAX_DEPTH || type_id == 0 {
            return "void".to_owned();
        }
        let wide = i128::from(type_id);
        match split_kind(wide).0 {
            KIND_BUILT_IN => self
                .tables
                .builtins
                .get(&wide)
                .map_or("int", |b| b.name.as_str())
                .to_owned(),
            KIND_TYPEDEF => self
                .typedef(wide)
                .map_or("int", |t| t.name.as_str())
                .to_owned(),
            KIND_COMPOSITE => self
                .tables
                .composites
                .get(&(false, wide))
                .map_or("void", |c| c.name.as_str())
                .to_owned(),
            KIND_POINTER => match self.pointers.get(&type_id) {
                None => "void*".to_owned(),
                Some(p) => self.resolve(p.pointee, depth + 1) + "*",
            },
            // KIND_ENUM and everything else.
            _ => "int".to_owned(),
        }
    }

    fn pointer_size(&self, type_id: i64) -> i64 {
        if split_kind(i128::from(type_id)).0 == KIND_POINTER {
            if let Some(p) = self.pointers.get(&type_id) {
                if p.length > 0 {
                    return i64::from(p.length);
                }
            }
        }
        NATIVE_POINTER_SIZE
    }
}

/// Every non-union struct that has at least one usable field, in composite key
/// order, each followed by its typedef aliases.
pub fn extract(bf: &BufferFile) -> Vec<StructLayout> {
    let tables = scan(bf);
    let pointers = pointer_table(bf);
    let resolver = Resolver {
        tables: &tables,
        pointers: &pointers,
    };

    // Composite key -> alias names, following up to four typedef hops.
    let mut aliases: HashMap<i128, Vec<&str>> = HashMap::new();
    for (_, td) in &tables.typedefs {
        if !is_c_ident(&td.name) {
            continue;
        }
        let mut target = Some(td.underlying);
        for _hop in 0..4 {
            let Some(id) = target else {
                break;
            };
            let wide = i128::from(id);
            match split_kind(wide).0 {
                KIND_COMPOSITE => {
                    aliases.entry(wide).or_default().push(&td.name);
                    break;
                }
                KIND_TYPEDEF => target = resolver.typedef(wide).map(|t| t.underlying),
                _ => break,
            }
        }
    }

    let mut structs = Vec::new();
    for (&(huge, key), def) in &tables.composites {
        if def.is_union {
            continue;
        }
        let mut raw: Vec<&Component> = match i64::try_from(key) {
            Ok(k) if !huge => tables.components.get(&k).into_iter().flatten().collect(),
            _ => Vec::new(),
        };
        raw.sort_by_key(|f| f.offset);
        let fields: Vec<FieldLayout> = raw
            .into_iter()
            .filter_map(|f| {
                let name = f.name.as_deref().filter(|n| is_c_ident(n))?;
                let size = if f.size > 0 {
                    i64::from(f.size)
                } else {
                    resolver.pointer_size(f.dtid)
                };
                Some(FieldLayout {
                    name: name.to_owned(),
                    type_name: resolver.resolve(f.dtid, 0),
                    offset_32: i64::from(f.offset),
                    offset_64: i64::from(f.offset),
                    size_32: size,
                    size_64: size,
                })
            })
            .collect();
        if fields.is_empty() {
            continue;
        }

        let mut names = vec![def.name.as_str()];
        if !huge {
            for &alias in aliases.get(&key).into_iter().flatten() {
                if !names.contains(&alias) {
                    names.push(alias);
                }
            }
        }
        for name in names {
            structs.push(StructLayout {
                name: name.to_owned(),
                size_32: i64::from(def.length),
                size_64: i64::from(def.length),
                fields: fields.clone(),
            });
        }
    }
    structs
}

#[cfg(test)]
mod tests {
    use super::super::buffer_file::tests::{buffer_file, leaf_buffer, string};
    use super::super::{KIND_ARRAY, KIND_ENUM};
    use super::*;

    fn id(kind: u8, n: i64) -> i64 {
        (i64::from(kind) << 56) | n
    }

    fn key(kind: u8, n: i64) -> [u8; 8] {
        id(kind, n).to_be_bytes()
    }

    fn composite_rec(name: &str, union: bool, length: i32) -> Vec<u8> {
        let mut r = string(name);
        r.extend(string(""));
        r.push(u8::from(union));
        r.extend_from_slice(&0i64.to_be_bytes());
        r.extend_from_slice(&length.to_be_bytes());
        r.extend_from_slice(&4i32.to_be_bytes());
        r.extend_from_slice(&0i32.to_be_bytes());
        r
    }

    fn component_rec(
        parent: i64,
        offset: i32,
        dtid: i64,
        name: &str,
        size: Option<i32>,
    ) -> Vec<u8> {
        let mut r = parent.to_be_bytes().to_vec();
        r.extend_from_slice(&offset.to_be_bytes());
        r.extend_from_slice(&dtid.to_be_bytes());
        r.extend(string(name));
        r.extend(string(""));
        if let Some(size) = size {
            r.extend_from_slice(&size.to_be_bytes());
        }
        r
    }

    fn typedef_rec(name: &str, underlying: i64) -> Vec<u8> {
        let mut r = underlying.to_be_bytes().to_vec();
        r.extend_from_slice(&0i16.to_be_bytes());
        r.extend(string(name));
        r
    }

    fn builtin_rec(name: &str, class: &str) -> Vec<u8> {
        let mut r = string(name);
        r.extend(string(class));
        r
    }

    /// A fixed-record pointer buffer: `(key, pointee, length)` entries.
    fn pointer_buffer(entries: &[(i64, i64, u8)]) -> Vec<u8> {
        let mut b = vec![0u8; 13];
        b[0] = 2;
        b[1..5].copy_from_slice(&(entries.len() as i32).to_be_bytes());
        for &(k, pointee, len) in entries {
            b.extend_from_slice(&k.to_be_bytes());
            b.extend_from_slice(&pointee.to_be_bytes());
            b.extend_from_slice(&0i64.to_be_bytes());
            b.push(len);
        }
        b
    }

    /// An archive with one VAR_REC leaf of `entries` and the given extra buffers.
    fn archive(entries: &[([u8; 8], Vec<u8>)], extra: Vec<Vec<u8>>) -> BufferFile {
        let borrowed: Vec<(&[u8], &[u8])> = entries
            .iter()
            .map(|(k, r)| (&k[..], r.as_slice()))
            .collect();
        let mut buffers = vec![(0, leaf_buffer(1, 8, &borrowed))];
        buffers.extend(extra.into_iter().map(|b| (0, b)));
        BufferFile::parse(&buffer_file(&buffers)).unwrap()
    }

    fn int_builtin() -> ([u8; 8], Vec<u8>) {
        (
            key(KIND_BUILT_IN, 1),
            builtin_rec("int", "ghidra.IntegerDataType"),
        )
    }

    #[test]
    fn composite_name_regex_and_the_python_dollar() {
        for ok in ["A", "_a1", "vec<int, A::B>", "a b", "tail\n"] {
            let rec = composite_rec(ok, false, 4);
            assert!(parse_composite(&rec).is_some(), "{ok:?}");
        }
        for bad in ["", "1a", "a-b", "a\nb", "\n", "a\n\n", "caf\u{e9}"] {
            let rec = composite_rec(bad, false, 4);
            assert!(parse_composite(&rec).is_none(), "{bad:?}");
        }
        let c = parse_composite(&composite_rec("U", true, 12)).unwrap();
        assert_eq!((c.name.as_str(), c.is_union, c.length), ("U", true, 12));
    }

    #[test]
    fn composite_needs_its_21_fixed_bytes() {
        let full = composite_rec("A", false, 4);
        let tail = full.len() - 21;
        assert!(parse_composite(&full).is_some());
        assert!(parse_composite(&full[..full.len() - 1]).is_none());
        assert_eq!(tail, 4 + 1 + 4);
    }

    #[test]
    fn component_needs_twenty_bytes_and_defaults_a_missing_size_to_zero() {
        let full = component_rec(7, 8, 9, "f", Some(16));
        let c = parse_component(&full).unwrap();
        assert_eq!(
            (c.parent, c.offset, c.dtid, c.name.as_deref(), c.size),
            (7, 8, 9, Some("f"), 16)
        );
        let no_size = component_rec(7, 8, 9, "f", None);
        assert_eq!(parse_component(&no_size).unwrap().size, 0);
        // Three of the four size bytes: still absent.
        assert_eq!(
            parse_component(&[&no_size[..], &[0, 0, 1]].concat())
                .unwrap()
                .size,
            0
        );
        assert!(parse_component(&full[..19]).is_none());
    }

    #[test]
    fn typedef_needs_ten_bytes_and_a_name() {
        let t = parse_typedef(&typedef_rec("DWORD", 5)).unwrap();
        assert_eq!((t.name.as_str(), t.underlying), ("DWORD", 5));
        assert!(parse_typedef(&typedef_rec("", 5)).is_none());
        assert!(parse_typedef(&[0u8; 9]).is_none());
    }

    #[test]
    fn builtin_needs_a_name_and_keeps_an_empty_class() {
        let b = parse_builtin(&builtin_rec("int", "IntDataType")).unwrap();
        assert_eq!((b.name.as_str(), b.class.as_str()), ("int", "IntDataType"));
        assert!(parse_builtin(&builtin_rec("", "x")).is_none());
        assert_eq!(parse_builtin(&string("int")).unwrap().class, "");
    }

    #[test]
    fn a_builtin_only_counts_when_its_class_names_a_datatype() {
        let bf = archive(
            &[
                (key(KIND_BUILT_IN, 1), builtin_rec("int", "x.IntDataType")),
                (key(KIND_BUILT_IN, 2), builtin_rec("noise", "SomethingElse")),
                (key(KIND_COMPOSITE, 1), composite_rec("S", false, 8)),
                (
                    key(KIND_COMPONENT, 1),
                    component_rec(id(KIND_COMPOSITE, 1), 0, id(KIND_BUILT_IN, 1), "a", Some(4)),
                ),
                (
                    key(KIND_COMPONENT, 2),
                    component_rec(id(KIND_COMPOSITE, 1), 4, id(KIND_BUILT_IN, 2), "b", Some(4)),
                ),
            ],
            vec![],
        );
        let s = &extract(&bf)[0];
        assert_eq!(s.fields[0].type_name, "int");
        // The rejected builtin falls back to the unresolved-builtin default.
        assert_eq!(s.fields[1].type_name, "int");
    }

    #[test]
    fn fields_sort_by_offset_and_keep_input_order_for_ties() {
        let p = id(KIND_COMPOSITE, 1);
        let bf = archive(
            &[
                int_builtin(),
                (key(KIND_COMPOSITE, 1), composite_rec("S", false, 12)),
                (
                    key(KIND_COMPONENT, 1),
                    component_rec(p, 8, id(0, 1), "c", Some(4)),
                ),
                (
                    key(KIND_COMPONENT, 2),
                    component_rec(p, 0, id(0, 1), "a", Some(4)),
                ),
                (
                    key(KIND_COMPONENT, 3),
                    component_rec(p, 0, id(0, 1), "a2", Some(4)),
                ),
                (
                    key(KIND_COMPONENT, 4),
                    component_rec(p, -4, id(0, 1), "neg", Some(4)),
                ),
            ],
            vec![],
        );
        let names: Vec<_> = extract(&bf)[0]
            .fields
            .iter()
            .map(|f| f.name.clone())
            .collect();
        assert_eq!(names, ["neg", "a", "a2", "c"]);
    }

    #[test]
    fn field_names_must_be_c_identifiers_and_fields_may_not_be_empty() {
        let p = id(KIND_COMPOSITE, 1);
        let bf = archive(
            &[
                int_builtin(),
                (key(KIND_COMPOSITE, 1), composite_rec("Keep", false, 4)),
                (
                    key(KIND_COMPONENT, 1),
                    component_rec(p, 0, id(0, 1), "ok_1", Some(4)),
                ),
                (
                    key(KIND_COMPONENT, 2),
                    component_rec(p, 4, id(0, 1), "9bad", Some(4)),
                ),
                (
                    key(KIND_COMPONENT, 3),
                    component_rec(p, 8, id(0, 1), "has space", Some(4)),
                ),
                (
                    key(KIND_COMPONENT, 4),
                    component_rec(p, 12, id(0, 1), "", Some(4)),
                ),
                (
                    key(KIND_COMPONENT, 5),
                    component_rec(p, 16, id(0, 1), "nl\n", Some(4)),
                ),
                (key(KIND_COMPOSITE, 2), composite_rec("NoFields", false, 4)),
                (
                    key(KIND_COMPONENT, 6),
                    component_rec(id(KIND_COMPOSITE, 2), 0, id(0, 1), "1x", Some(4)),
                ),
            ],
            vec![],
        );
        let out = extract(&bf);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, "Keep");
        // `$` matches before a trailing newline, so "nl\n" is kept as is.
        let names: Vec<_> = out[0].fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["ok_1", "nl\n"]);
    }

    #[test]
    fn unions_are_skipped_and_structs_come_out_in_key_order() {
        let (p1, p2, p3) = (
            id(KIND_COMPOSITE, 1),
            id(KIND_COMPOSITE, 2),
            id(KIND_COMPOSITE, 3),
        );
        let comp = |p, n, name| {
            (
                key(KIND_COMPONENT, n),
                component_rec(p, 0, id(0, 1), name, Some(4)),
            )
        };
        let bf = archive(
            &[
                int_builtin(),
                (key(KIND_COMPOSITE, 3), composite_rec("Third", false, 4)),
                (key(KIND_COMPOSITE, 1), composite_rec("First", false, 4)),
                (key(KIND_COMPOSITE, 2), composite_rec("Un", true, 4)),
                comp(p1, 1, "a"),
                comp(p2, 2, "b"),
                comp(p3, 3, "c"),
            ],
            vec![],
        );
        let names: Vec<_> = extract(&bf).into_iter().map(|s| s.name).collect();
        assert_eq!(names, ["First", "Third"]);
    }

    #[test]
    fn a_later_record_with_the_same_key_replaces_the_earlier() {
        let p = id(KIND_COMPOSITE, 1);
        let bf = archive(
            &[
                int_builtin(),
                (key(KIND_COMPOSITE, 1), composite_rec("Old", false, 1)),
                (key(KIND_COMPOSITE, 1), composite_rec("New", false, 2)),
                (
                    key(KIND_COMPONENT, 1),
                    component_rec(p, 0, id(0, 1), "a", Some(4)),
                ),
            ],
            vec![],
        );
        let out = extract(&bf);
        assert_eq!((out[0].name.as_str(), out[0].size_32), ("New", 2));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn type_names_resolve_through_builtin_typedef_composite_pointer_and_enum() {
        let p = id(KIND_COMPOSITE, 1);
        let ptr_to_int = id(KIND_POINTER, 1);
        let ptr_to_ptr = id(KIND_POINTER, 2);
        let types = [
            ("ty_builtin", id(KIND_BUILT_IN, 1), "int"),
            ("ty_missing_builtin", id(KIND_BUILT_IN, 99), "int"),
            ("ty_typedef", id(KIND_TYPEDEF, 1), "DWORD"),
            ("ty_missing_typedef", id(KIND_TYPEDEF, 99), "int"),
            ("ty_composite", id(KIND_COMPOSITE, 1), "S"),
            ("ty_missing_composite", id(KIND_COMPOSITE, 99), "void"),
            ("ty_ptr", ptr_to_int, "int*"),
            ("ty_ptrptr", ptr_to_ptr, "int**"),
            ("ty_missing_ptr", id(KIND_POINTER, 99), "void*"),
            ("ty_enum", id(KIND_ENUM, 1), "int"),
            ("ty_array", id(KIND_ARRAY, 1), "int"),
            ("ty_zero", 0, "void"),
        ];
        let mut entries = vec![
            int_builtin(),
            (
                key(KIND_TYPEDEF, 1),
                typedef_rec("DWORD", id(KIND_BUILT_IN, 1)),
            ),
            (key(KIND_COMPOSITE, 1), composite_rec("S", false, 8)),
        ];
        for (i, (name, dtid, _)) in types.iter().enumerate() {
            entries.push((
                key(KIND_COMPONENT, i as i64 + 1),
                component_rec(p, i as i32 * 4, *dtid, name, Some(4)),
            ));
        }
        let bf = archive(
            &entries,
            vec![pointer_buffer(&[
                (ptr_to_int, id(KIND_BUILT_IN, 1), 8),
                (ptr_to_ptr, ptr_to_int, 8),
            ])],
        );
        let s = extract(&bf).into_iter().find(|s| s.name == "S").unwrap();
        for (name, _, want) in types {
            let got = &s.fields.iter().find(|f| f.name == name).unwrap().type_name;
            assert_eq!(got, want, "{name}");
        }
    }

    #[test]
    fn pointer_resolution_stops_nine_levels_deep() {
        let p = id(KIND_COMPOSITE, 1);
        let ptr = id(KIND_POINTER, 1);
        let bf = archive(
            &[
                (key(KIND_COMPOSITE, 1), composite_rec("S", false, 8)),
                (
                    key(KIND_COMPONENT, 1),
                    component_rec(p, 0, ptr, "loop", Some(8)),
                ),
            ],
            vec![pointer_buffer(&[(ptr, ptr, 8)])],
        );
        // depth 0..=8 each append '*', depth 9 returns "void".
        assert_eq!(extract(&bf)[0].fields[0].type_name, "void*********");
    }

    #[test]
    fn size_is_the_component_size_else_the_pointer_length_else_eight() {
        let p = id(KIND_COMPOSITE, 1);
        let (p4, p0, pneg) = (
            id(KIND_POINTER, 1),
            id(KIND_POINTER, 2),
            id(KIND_POINTER, 3),
        );
        let comps = [
            ("sized", id(0, 1), Some(2)),
            ("zero_plain", id(0, 1), Some(0)),
            ("absent_plain", id(0, 1), None),
            ("zero_ptr4", p4, Some(0)),
            ("zero_ptr0", p0, Some(0)),
            ("zero_ptrneg", pneg, Some(0)),
            ("neg_ptr4", p4, Some(-1)),
            ("zero_unknown_ptr", id(KIND_POINTER, 99), Some(0)),
        ];
        let mut entries = vec![
            int_builtin(),
            (key(KIND_COMPOSITE, 1), composite_rec("S", false, 8)),
        ];
        for (i, (n, d, sz)) in comps.iter().enumerate() {
            entries.push((
                key(KIND_COMPONENT, i as i64 + 1),
                component_rec(p, i as i32, *d, n, *sz),
            ));
        }
        let bf = archive(
            &entries,
            vec![pointer_buffer(&[
                (p4, id(0, 1), 4),
                (p0, id(0, 1), 0),
                (pneg, id(0, 1), 0xFF),
            ])],
        );
        let sizes: Vec<_> = extract(&bf)[0]
            .fields
            .iter()
            .map(|f| (f.size_32, f.size_64))
            .collect();
        assert_eq!(
            sizes,
            [
                (2, 2),
                (8, 8),
                (8, 8),
                (4, 4),
                (8, 8),
                (8, 8),
                (4, 4),
                (8, 8)
            ]
        );
    }

    #[test]
    fn pointer_buffers_must_be_ascending_pointer_kind_and_fit() {
        let (a, b) = (id(KIND_POINTER, 1), id(KIND_POINTER, 2));
        let target = id(0, 1);
        let ok = pointer_buffer(&[(a, target, 4), (b, target, 4)]);
        let (c, d) = (id(KIND_POINTER, 3), id(KIND_POINTER, 4));
        let descending = pointer_buffer(&[(d, target, 4), (c, target, 4)]);
        let duplicate = pointer_buffer(&[(c, target, 4), (c, target, 4)]);
        let foreign_key = pointer_buffer(&[(c, target, 4), (id(KIND_TYPEDEF, 3), target, 4)]);
        let mut empty = pointer_buffer(&[]);
        empty[0] = 2;
        let mut too_many = pointer_buffer(&[(c, target, 4)]);
        too_many[1..5].copy_from_slice(&1000i32.to_be_bytes());
        let mut negative = pointer_buffer(&[(c, target, 4)]);
        negative[1..5].copy_from_slice(&(-1i32).to_be_bytes());
        let mut wrong_node = pointer_buffer(&[(c, target, 4)]);
        wrong_node[0] = 1;
        let bf = archive(
            &[],
            vec![
                ok,
                descending,
                duplicate,
                foreign_key,
                empty,
                too_many,
                negative,
                wrong_node,
            ],
        );
        let table = pointer_table(&bf);
        let mut keys: Vec<_> = table.keys().copied().collect();
        keys.sort();
        assert_eq!(keys, [a, b]);
        assert_eq!(
            table[&a],
            Pointer {
                pointee: target,
                length: 4
            }
        );
    }

    #[test]
    fn a_pointer_length_byte_is_signed() {
        let a = id(KIND_POINTER, 1);
        let bf = archive(&[], vec![pointer_buffer(&[(a, 0, 0x80)])]);
        assert_eq!(pointer_table(&bf)[&a].length, -128);
    }

    #[test]
    fn later_pointer_buffers_override_earlier_keys() {
        let a = id(KIND_POINTER, 1);
        let bf = archive(
            &[],
            vec![pointer_buffer(&[(a, 1, 4)]), pointer_buffer(&[(a, 2, 8)])],
        );
        assert_eq!(
            pointer_table(&bf)[&a],
            Pointer {
                pointee: 2,
                length: 8
            }
        );
    }

    #[test]
    fn typedef_aliases_emit_extra_structs_sharing_the_layout() {
        let p = id(KIND_COMPOSITE, 1);
        let bf = archive(
            &[
                int_builtin(),
                (key(KIND_COMPOSITE, 1), composite_rec("tagRECT", false, 16)),
                (
                    key(KIND_COMPONENT, 1),
                    component_rec(p, 0, id(0, 1), "left", Some(4)),
                ),
                (key(KIND_TYPEDEF, 1), typedef_rec("RECT", p)),
                (
                    key(KIND_TYPEDEF, 2),
                    typedef_rec("RECTL", id(KIND_TYPEDEF, 1)),
                ),
                (key(KIND_TYPEDEF, 3), typedef_rec("tagRECT", p)),
                (key(KIND_TYPEDEF, 4), typedef_rec("RECT", p)),
                (key(KIND_TYPEDEF, 5), typedef_rec("bad name", p)),
                (key(KIND_TYPEDEF, 6), typedef_rec("ToInt", id(0, 1))),
            ],
            vec![],
        );
        let out = extract(&bf);
        let names: Vec<_> = out.iter().map(|s| s.name.as_str()).collect();
        // Real name first, then aliases in typedef order; no repeats; a typedef
        // chain is followed; an invalid or unrelated alias is ignored.
        assert_eq!(names, ["tagRECT", "RECT", "RECTL"]);
        assert!(
            out.iter()
                .all(|s| s.size_32 == 16 && s.fields == out[0].fields)
        );
    }

    #[test]
    fn typedef_chains_stop_after_four_hops() {
        let p = id(KIND_COMPOSITE, 1);
        let mut entries = vec![
            int_builtin(),
            (key(KIND_COMPOSITE, 1), composite_rec("S", false, 4)),
            (
                key(KIND_COMPONENT, 1),
                component_rec(p, 0, id(0, 1), "a", Some(4)),
            ),
            // T1 -> composite (1 hop); T2 -> T1; ... T5 needs five hops.
            (key(KIND_TYPEDEF, 1), typedef_rec("T1", p)),
        ];
        for n in 2..=5 {
            entries.push((
                key(KIND_TYPEDEF, n),
                typedef_rec(&format!("T{n}"), id(KIND_TYPEDEF, n - 1)),
            ));
        }
        let names: Vec<_> = extract(&archive(&entries, vec![]))
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(names, ["S", "T1", "T2", "T3", "T4"]);
    }

    #[test]
    fn a_replaced_typedef_keeps_its_original_alias_position() {
        let p = id(KIND_COMPOSITE, 1);
        let bf = archive(
            &[
                int_builtin(),
                (key(KIND_COMPOSITE, 1), composite_rec("S", false, 4)),
                (
                    key(KIND_COMPONENT, 1),
                    component_rec(p, 0, id(0, 1), "a", Some(4)),
                ),
                (key(KIND_TYPEDEF, 1), typedef_rec("First", p)),
                (key(KIND_TYPEDEF, 2), typedef_rec("Second", p)),
                // Same key as the first typedef: replaces it in place (Python dict).
                (key(KIND_TYPEDEF, 1), typedef_rec("Renamed", p)),
            ],
            vec![],
        );
        let names: Vec<_> = extract(&bf).into_iter().map(|s| s.name).collect();
        assert_eq!(names, ["S", "Renamed", "Second"]);
    }

    #[test]
    fn extraction_reports_both_widths_as_the_one_archive_width() {
        let p = id(KIND_COMPOSITE, 1);
        let bf = archive(
            &[
                int_builtin(),
                (key(KIND_COMPOSITE, 1), composite_rec("S", false, 24)),
                (
                    key(KIND_COMPONENT, 1),
                    component_rec(p, 8, id(0, 1), "a", Some(4)),
                ),
            ],
            vec![],
        );
        let s = &extract(&bf)[0];
        assert_eq!((s.size_32, s.size_64), (24, 24));
        let f = &s.fields[0];
        assert_eq!(
            (f.offset_32, f.offset_64, f.size_32, f.size_64),
            (8, 8, 4, 4)
        );
    }

    #[test]
    fn a_wide_key_above_a_long_sorts_after_every_other_composite() {
        // Python reads a 16-byte key at or above 2^127 as a huge positive int,
        // so it sorts last; as a wrapped i128 it would sort first.
        let mut huge = [0u8; 16];
        huge[0] = 0x80;
        huge[8] = KIND_COMPOSITE;
        let mut small = [0u8; 16];
        small[8] = KIND_COMPOSITE;
        small[15] = 5;
        let (rec_huge, rec_small) = (
            composite_rec("Huge", false, 1),
            composite_rec("Small", false, 2),
        );
        let wide = leaf_buffer(6, 16, &[(&huge, &rec_huge), (&small, &rec_small)]);
        let bf = BufferFile::parse(&buffer_file(&[(0, wide)])).unwrap();
        let tables = scan(&bf);
        let order: Vec<_> = tables
            .composites
            .values()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(order, ["Small", "Huge"]);
    }

    #[test]
    fn extraction_of_an_empty_archive_is_empty() {
        let bf = BufferFile::parse(&buffer_file(&[])).unwrap();
        assert!(extract(&bf).is_empty());
    }
}
