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

use fission_loader::loader::{PoolKind, PoolSpace};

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
}
