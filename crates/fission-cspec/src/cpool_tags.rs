//! The `cpool` tag tables of the bytecode languages (JVM, Dalvik).
//!
//! A SLEIGH `cpool(ref, token, TAG)` operation names *which kind of
//! constant-pool question* it asks with `TAG`, a constant from a
//! `@define CPOOL_* "<n>:4"` macro in the language's spec source. The macros
//! are expanded by the SLEIGH compiler and the compiled `.sla` keeps only the
//! number, so the meaning has to come from here. The number spaces of the two
//! languages are unrelated (`0` is `ANEWARRAY` in JVM and `METHOD` in Dalvik).
//!
//! A tag says what its `token` operand is ([`CpoolOperand`]), and, for an
//! index, which `fission_loader` index space and entry kinds it names, so a
//! consumer can look the token up in `LoadedBinary::pool_records` without a
//! per-language branch. It does not say what the operation's *value* is; that
//! depends on `ref` and is the resolver's business (ADR 0030, item 4).
//!
//! The tables are hand-written and are checked against the spec source by the
//! tests below: the set of `CPOOL_*` macros and their numbers must be exactly
//! the table's, every tag a `cpool(...)` call uses must be in it, and a call's
//! `token` argument must have the shape the table gives it. A tag with no
//! entry is *unknown* (`None`), never defaulted.

use fission_loader::loader::{PoolKind, PoolRecord, PoolSpace};

/// What the `token` argument of a `cpool` call with this tag is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpoolOperand {
    /// An index into `space`; the entry it names is one of `kinds`.
    Entry {
        space: PoolSpace,
        kinds: &'static [PoolKind],
    },
    /// A JVM `newarray` element-type code (JVMS 6.5, `T_INT` = 10 ...), not a
    /// pool index.
    ArrayElementTypeCode,
    /// No token (the spec passes `0:4`): the operation asks something of the
    /// runtime object in `ref` (`arraylength`) or of the current class
    /// (`SUPER`), not of the pool.
    NoToken,
}

/// One tag of a language's `cpool` number space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpoolTag {
    /// The number the spec's `@define` gives (`"11:4"` is `11`).
    pub tag: u32,
    /// The macro name without its `CPOOL_` prefix, as the spec spells it.
    pub name: &'static str,
    pub operand: CpoolOperand,
}

const fn entry(
    tag: u32,
    name: &'static str,
    space: PoolSpace,
    kinds: &'static [PoolKind],
) -> CpoolTag {
    CpoolTag {
        tag,
        name,
        operand: CpoolOperand::Entry { space, kinds },
    }
}

const fn tag(tag: u32, name: &'static str, operand: CpoolOperand) -> CpoolTag {
    CpoolTag { tag, name, operand }
}

const JVM_POOL: PoolSpace = PoolSpace::ClassFilePool;

/// `JVM.slaspec`, `@define CPOOL_*`. Names follow the instruction that asks.
/// `LDC` is also used for `ldc_w` (the spec says so); the kinds are the
/// loadable constants of JVMS 6.5 `ldc`, `ldc2_w` the two-word ones.
static JVM_TAGS: &[CpoolTag] = &[
    entry(0, "ANEWARRAY", JVM_POOL, &[PoolKind::Class]),
    entry(1, "CHECKCAST", JVM_POOL, &[PoolKind::Class]),
    entry(2, "GETFIELD", JVM_POOL, &[PoolKind::Field]),
    entry(3, "GETSTATIC", JVM_POOL, &[PoolKind::Field]),
    entry(
        4,
        "LDC",
        JVM_POOL,
        &[
            PoolKind::Integer,
            PoolKind::Float,
            PoolKind::String,
            PoolKind::Class,
            PoolKind::MethodHandle,
            PoolKind::MethodType,
            PoolKind::Dynamic,
        ],
    ),
    entry(
        5,
        "LDC2_W",
        JVM_POOL,
        &[PoolKind::Long, PoolKind::Double, PoolKind::Dynamic],
    ),
    entry(6, "INSTANCEOF", JVM_POOL, &[PoolKind::Class]),
    entry(7, "INVOKEDYNAMIC", JVM_POOL, &[PoolKind::InvokeDynamic]),
    entry(8, "INVOKEINTERFACE", JVM_POOL, &[PoolKind::InterfaceMethod]),
    entry(
        9,
        "INVOKESPECIAL",
        JVM_POOL,
        &[PoolKind::Method, PoolKind::InterfaceMethod],
    ),
    entry(
        10,
        "INVOKESTATIC",
        JVM_POOL,
        &[PoolKind::Method, PoolKind::InterfaceMethod],
    ),
    entry(11, "INVOKEVIRTUAL", JVM_POOL, &[PoolKind::Method]),
    entry(12, "MULTIANEWARRAY", JVM_POOL, &[PoolKind::Class]),
    entry(13, "NEW", JVM_POOL, &[PoolKind::Class]),
    tag(14, "NEWARRAY", CpoolOperand::ArrayElementTypeCode),
    entry(15, "PUTSTATIC", JVM_POOL, &[PoolKind::Field]),
    entry(16, "PUTFIELD", JVM_POOL, &[PoolKind::Field]),
    tag(17, "ARRAYLENGTH", CpoolOperand::NoToken),
];

/// `Dalvik_Base.sinc`, `@define CPOOL_*`. Names follow the kind of item; the
/// instruction's index is into the DEX table of that kind.
static DALVIK_TAGS: &[CpoolTag] = &[
    entry(0, "METHOD", PoolSpace::DexMethods, &[PoolKind::Method]),
    entry(1, "FIELD", PoolSpace::DexFields, &[PoolKind::Field]),
    entry(2, "STATIC_FIELD", PoolSpace::DexFields, &[PoolKind::Field]),
    entry(
        3,
        "STATIC_METHOD",
        PoolSpace::DexMethods,
        &[PoolKind::Method],
    ),
    entry(4, "STRING", PoolSpace::DexStrings, &[PoolKind::String]),
    entry(5, "CLASSREF", PoolSpace::DexTypes, &[PoolKind::Class]),
    tag(6, "ARRAYLENGTH", CpoolOperand::NoToken),
    tag(7, "SUPER", CpoolOperand::NoToken),
    entry(8, "INSTANCEOF", PoolSpace::DexTypes, &[PoolKind::Class]),
];

/// The tag table of a SLEIGH language, by the processor field of its id
/// (`JVM:BE:32:default`, `Dalvik:LE:32:DEX_Oreo`), compared without regard to
/// case. `None` for a language that does not use `cpool`.
pub fn cpool_tags(language_id: &str) -> Option<&'static [CpoolTag]> {
    let processor = language_id.split(':').next().unwrap_or(language_id);
    if processor.eq_ignore_ascii_case("JVM") {
        Some(JVM_TAGS)
    } else if processor.eq_ignore_ascii_case("Dalvik") {
        Some(DALVIK_TAGS)
    } else {
        None
    }
}

/// What `tag` means in `language_id`'s `cpool` number space, or `None` for an
/// unknown tag or a language without one.
pub fn cpool_tag(language_id: &str, tag: u32) -> Option<&'static CpoolTag> {
    cpool_tags(language_id)?.iter().find(|t| t.tag == tag)
}

/// Why a `cpool` operation could not be answered from the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpoolUnresolved {
    /// The language has no `cpool` tag table.
    UnknownLanguage,
    /// The tag is not in the language's table.
    UnknownTag,
    /// The tag does not name a pool entry (`arraylength`, `SUPER`, the JVM
    /// `newarray` type code): there is nothing to look up.
    NoPoolEntry,
    /// The token indexes the tag's space, but the loader has no record there.
    NoRecord,
    /// A record exists but is of a kind the tag cannot ask about.
    KindMismatch,
}

/// The answer to one `cpool(ref, token, tag)` operation (ADR 0030, items 4-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpoolOutcome<'a> {
    /// `ref` is the constant `0`, so the operation asks only about the pool
    /// entry. `handle` is the opaque, nonzero identity of `record`
    /// ([`handle_of_record`]); it is neither an address nor the entry's value.
    Entry { handle: u64, record: &'a PoolRecord },
    /// `ref` is a runtime object. Only the *declared* entry is known; what the
    /// operation yields (a dispatch target, a length, a test result) depends
    /// on the run, so no value is produced.
    RuntimeDependent { declared: &'a PoolRecord },
    /// The pool does not answer.
    Unresolved(CpoolUnresolved),
}

/// The handle of `records[index]`: its row index plus one, so it is never `0`
/// (the value the emulator used to fabricate) and matches
/// `fission_analysis_db::ConstantPoolId + 1` for the same table.
pub fn handle_of_record(index: usize) -> u64 {
    index as u64 + 1
}

/// The record a handle from [`handle_of_record`] names, or `None` for `0` and
/// an out-of-range handle.
pub fn record_of_handle(records: &[PoolRecord], handle: u64) -> Option<&PoolRecord> {
    records.get(usize::try_from(handle.checked_sub(1)?).ok()?)
}

/// Resolve one `cpool(reference, token, tag)` operation against the loader's
/// pool records. `records` must be in the loader's order (sorted by
/// `(space, token)`, as `LoadedBinary::pool_records` is). The result depends
/// only on the arguments: no clock, no address, no iteration over a hash map.
pub fn resolve_cpool<'a>(
    language_id: &str,
    records: &'a [PoolRecord],
    reference: u64,
    token: u64,
    tag: u64,
) -> CpoolOutcome<'a> {
    use CpoolOutcome::Unresolved;
    let Some(table) = cpool_tags(language_id) else {
        return Unresolved(CpoolUnresolved::UnknownLanguage);
    };
    let Some(info) = u32::try_from(tag)
        .ok()
        .and_then(|tag| table.iter().find(|t| t.tag == tag))
    else {
        return Unresolved(CpoolUnresolved::UnknownTag);
    };
    let CpoolOperand::Entry { space, kinds } = info.operand else {
        return Unresolved(CpoolUnresolved::NoPoolEntry);
    };
    let Ok(token) = u32::try_from(token) else {
        return Unresolved(CpoolUnresolved::NoRecord);
    };
    let Ok(index) = records.binary_search_by(|r| (r.space, r.token).cmp(&(space, token))) else {
        return Unresolved(CpoolUnresolved::NoRecord);
    };
    let record = &records[index];
    if !kinds.contains(&record.kind) {
        return Unresolved(CpoolUnresolved::KindMismatch);
    }
    if reference == 0 {
        CpoolOutcome::Entry {
            handle: handle_of_record(index),
            record,
        }
    } else {
        CpoolOutcome::RuntimeDependent { declared: record }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    /// The entry spec of a language id, from the checked-in sources.
    fn entry_spec(language_id: &str) -> PathBuf {
        let root = crate::apply::sleigh_languages_root();
        crate::ldefs::global_language_slaspec_index(&root)[language_id].clone()
    }

    /// Every `*.slaspec` / `*.sinc` of the language's directory, comments off.
    fn spec_sources(entry_spec: &Path) -> Vec<(PathBuf, String)> {
        let mut out = Vec::new();
        for item in std::fs::read_dir(entry_spec.parent().unwrap()).unwrap() {
            let path = item.unwrap().path();
            let ext = path.extension().and_then(|e| e.to_str());
            if matches!(ext, Some("slaspec" | "sinc")) {
                let text = std::fs::read_to_string(&path).unwrap();
                let code: String = text
                    .lines()
                    .map(|l| l.split('#').next().unwrap_or(""))
                    .collect::<Vec<_>>()
                    .join("\n");
                out.push((path, code));
            }
        }
        out.sort();
        out
    }

    /// `(macro name without CPOOL_, tag number)` of every `@define CPOOL_*`
    /// the language's entry spec reaches, through the real preprocessor.
    fn spec_macros(entry_spec: &Path) -> BTreeMap<String, u32> {
        crate::slaspec_parse::defines_of_entry_spec(entry_spec)
            .expect("preprocess the entry spec")
            .into_iter()
            .filter_map(|(name, value)| {
                let name = name.strip_prefix("CPOOL_")?.to_string();
                let (number, size) = value.split_once(':').expect("`<tag>:<size>`");
                assert_eq!(size, "4", "CPOOL_{name} is not a 4-byte constant");
                Some((name, number.parse().expect("tag number")))
            })
            .collect()
    }

    /// The `(tag macro, token argument)` of every `cpool(...)` call in `code`.
    fn cpool_calls(code: &str) -> Vec<(String, String)> {
        let mut calls = Vec::new();
        let bytes = code.as_bytes();
        let mut from = 0;
        while let Some(at) = code[from..].find("cpool") {
            let start = from + at + "cpool".len();
            from = start;
            let rest = code[start..].trim_start();
            if !rest.starts_with('(') {
                continue;
            }
            let open = code.len() - rest.len();
            let (mut depth, mut args, mut arg_start) = (0usize, Vec::new(), open + 1);
            for (i, b) in bytes.iter().enumerate().skip(open) {
                match b {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            args.push(code[arg_start..i].trim().to_string());
                            break;
                        }
                    }
                    b',' if depth == 1 => {
                        args.push(code[arg_start..i].trim().to_string());
                        arg_start = i + 1;
                    }
                    _ => {}
                }
            }
            assert_eq!(
                args.len(),
                3,
                "cpool call without three arguments: {args:?}"
            );
            let tag = args[2]
                .strip_prefix("$(CPOOL_")
                .and_then(|t| t.strip_suffix(')'))
                .unwrap_or_else(|| panic!("cpool tag is not a CPOOL_* macro: {}", args[2]));
            calls.push((tag.to_string(), args[1].clone()));
        }
        calls
    }

    fn check_language(language_id: &str, expected_calls: usize) {
        let table = cpool_tags(language_id).expect("a table");
        let spec = entry_spec(language_id);

        // 1. The macros of the spec are exactly the table's.
        let macros = spec_macros(&spec);
        let ours: BTreeMap<String, u32> =
            table.iter().map(|t| (t.name.to_string(), t.tag)).collect();
        assert_eq!(
            ours, macros,
            "{language_id}: table and `@define CPOOL_*` differ"
        );

        // 2. Every call uses a known tag, and its token has the table's shape.
        let mut count = 0;
        for (path, code) in spec_sources(&spec) {
            for (name, token) in cpool_calls(&code) {
                let entry = table
                    .iter()
                    .find(|t| t.name == name)
                    .unwrap_or_else(|| panic!("{}: unknown tag CPOOL_{name}", path.display()));
                let literal_zero = token == "0:4";
                match entry.operand {
                    CpoolOperand::NoToken => assert!(
                        literal_zero,
                        "{}: CPOOL_{name} is NoToken but the call passes `{token}`",
                        path.display()
                    ),
                    CpoolOperand::Entry { .. } | CpoolOperand::ArrayElementTypeCode => assert!(
                        !literal_zero,
                        "{}: CPOOL_{name} takes a token but the call passes `0:4`",
                        path.display()
                    ),
                }
                count += 1;
            }
        }
        assert_eq!(count, expected_calls, "{language_id}: cpool calls scanned");
    }

    #[test]
    fn jvm_table_matches_the_spec() {
        check_language("JVM:BE:32:default", 6);
    }

    #[test]
    fn dalvik_table_matches_the_spec() {
        // Every Dalvik entry spec reaches the same tags; check two.
        check_language("Dalvik:LE:32:DEX_Oreo", 86);
        let table = cpool_tags("Dalvik:LE:32:default").unwrap();
        assert_eq!(table, cpool_tags("Dalvik:LE:32:DEX_Oreo").unwrap());
    }

    #[test]
    fn the_two_languages_do_not_share_a_number_space() {
        assert_eq!(cpool_tag("JVM:BE:32:default", 0).unwrap().name, "ANEWARRAY");
        assert_eq!(
            cpool_tag("Dalvik:LE:32:DEX_Oreo", 0).unwrap().name,
            "METHOD"
        );
        assert!(cpool_tag("JVM:BE:32:default", 18).is_none());
        assert!(cpool_tag("Dalvik:LE:32:DEX_Oreo", 9).is_none());
    }

    #[test]
    fn other_languages_have_no_table() {
        assert!(cpool_tags("x86:LE:64:default").is_none());
        assert!(cpool_tag("x86:LE:64:default", 0).is_none());
        assert!(cpool_tags("jvm:BE:32:default").is_some());
    }

    #[test]
    fn a_tag_names_the_space_its_token_indexes() {
        let method = cpool_tag("Dalvik:LE:32:DEX_Oreo", 3).unwrap();
        assert_eq!(
            method.operand,
            CpoolOperand::Entry {
                space: PoolSpace::DexMethods,
                kinds: &[PoolKind::Method]
            }
        );
        let invoke = cpool_tag("JVM:BE:32:default", 10).unwrap();
        assert!(matches!(
            invoke.operand,
            CpoolOperand::Entry { space: PoolSpace::ClassFilePool, kinds }
                if kinds.contains(&PoolKind::InterfaceMethod)
        ));
    }

    fn rec(space: PoolSpace, token: u32, kind: PoolKind) -> PoolRecord {
        PoolRecord {
            space,
            token,
            kind,
            owner: None,
            name: Some(format!("e{token}")),
            descriptor: None,
            value: None,
        }
    }

    /// Sorted like `LoadedBinary::pool_records`.
    fn jvm_pool() -> Vec<PoolRecord> {
        vec![
            rec(PoolSpace::ClassFilePool, 2, PoolKind::Method),
            rec(PoolSpace::ClassFilePool, 3, PoolKind::Class),
            rec(PoolSpace::ClassFilePool, 7, PoolKind::Field),
        ]
    }

    const JVM: &str = "JVM:BE:32:default";
    const DALVIK: &str = "Dalvik:LE:32:DEX_Oreo";

    #[test]
    fn constant_reference_resolves_to_the_declared_entry() {
        let pool = jvm_pool();
        // INVOKEVIRTUAL (11) of #2 is the first row, CHECKCAST (1) of #3 the second.
        let CpoolOutcome::Entry { handle, record } = resolve_cpool(JVM, &pool, 0, 2, 11) else {
            panic!("expected an entry");
        };
        assert_eq!((handle, record.token), (1, 2));
        let CpoolOutcome::Entry { handle, record } = resolve_cpool(JVM, &pool, 0, 3, 1) else {
            panic!("expected an entry");
        };
        assert_eq!((handle, record.token), (2, 3));
        assert!(std::ptr::eq(
            record_of_handle(&pool, handle).unwrap(),
            record
        ));
    }

    #[test]
    fn handles_are_nonzero_and_round_trip() {
        let pool = jvm_pool();
        assert_eq!(handle_of_record(0), 1);
        assert!(record_of_handle(&pool, 0).is_none());
        assert!(record_of_handle(&pool, 4).is_none());
        for (i, r) in pool.iter().enumerate() {
            assert_eq!(record_of_handle(&pool, handle_of_record(i)), Some(r));
        }
        assert!(record_of_handle(&pool, u64::MAX).is_none());
    }

    #[test]
    fn runtime_reference_keeps_only_the_declared_entry() {
        let pool = jvm_pool();
        // `invokevirtual #2` on an object: the target depends on the object.
        let out = resolve_cpool(JVM, &pool, 0x1000, 2, 11);
        assert!(matches!(out, CpoolOutcome::RuntimeDependent { declared } if declared.token == 2));
    }

    #[test]
    fn the_same_token_in_two_spaces_is_not_confused() {
        let pool = vec![
            rec(PoolSpace::DexStrings, 1, PoolKind::String),
            rec(PoolSpace::DexTypes, 1, PoolKind::Class),
            rec(PoolSpace::DexMethods, 1, PoolKind::Method),
        ];
        let CpoolOutcome::Entry { record, .. } = resolve_cpool(DALVIK, &pool, 0, 1, 5) else {
            panic!("CLASSREF resolves in DexTypes");
        };
        assert_eq!(record.space, PoolSpace::DexTypes);
        let CpoolOutcome::Entry { record, .. } = resolve_cpool(DALVIK, &pool, 0, 1, 0) else {
            panic!("METHOD resolves in DexMethods");
        };
        assert_eq!(record.space, PoolSpace::DexMethods);
    }

    #[test]
    fn what_the_pool_cannot_answer_is_unresolved_not_zero() {
        use CpoolUnresolved::*;
        let pool = jvm_pool();
        let un = |out| match out {
            CpoolOutcome::Unresolved(why) => why,
            other => panic!("expected unresolved, got {other:?}"),
        };
        assert_eq!(
            un(resolve_cpool("x86:LE:64:default", &pool, 0, 2, 11)),
            UnknownLanguage
        );
        assert_eq!(un(resolve_cpool(JVM, &pool, 0, 2, 99)), UnknownTag);
        assert_eq!(un(resolve_cpool(JVM, &pool, 0, 2, u64::MAX)), UnknownTag);
        // arraylength (17) and newarray (14) take no pool entry.
        assert_eq!(un(resolve_cpool(JVM, &pool, 0, 0, 17)), NoPoolEntry);
        assert_eq!(un(resolve_cpool(JVM, &pool, 0, 10, 14)), NoPoolEntry);
        assert_eq!(un(resolve_cpool(JVM, &pool, 0, 4, 11)), NoRecord);
        assert_eq!(
            un(resolve_cpool(JVM, &pool, 0, u64::from(u32::MAX) + 3, 11)),
            NoRecord
        );
        // #3 is a Class: GETFIELD asks for a Field.
        assert_eq!(un(resolve_cpool(JVM, &pool, 0, 3, 2)), KindMismatch);
        assert_eq!(un(resolve_cpool(JVM, &[], 0, 2, 11)), NoRecord);
    }
}
