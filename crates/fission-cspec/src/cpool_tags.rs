//! The `cpool` tag tables and resolver of the JVM and Dalvik languages.
//!
//! The tables and `resolve_cpool` live in `fission_loader::loader::cpool` (the
//! emulator consumes them and must not depend on this crate's decompiler-side
//! dependencies); this module re-exports them and holds the tests that check the
//! hand-written tables against the `@define CPOOL_*` macros and every `cpool(...)`
//! call of the spec source (ADR 0030, item 3).

pub use fission_loader::loader::cpool::*;

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::{PoolKind, PoolSpace};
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
