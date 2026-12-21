//! Dual-width struct layouts from a 32-bit and a 64-bit extraction.
//!
//! Port of the retired `scripts/merge_gdt_struct_widths.py`. A single `.gdt`
//! archive describes one pointer width, so its extraction repeats that width in
//! both `size_32` and `size_64`. This takes `size_32`/`offset_32` from the
//! 32-bit extraction and `size_64`/`offset_64` from the 64-bit one for every
//! struct name present in both. A struct in only one extraction is skipped, and
//! so is one whose field names do not line up one to one between the widths.
//!
//! Python semantics kept: a later struct of the same name replaces an earlier
//! one in each input, a later field of the same name replaces an earlier one in
//! the 32-bit lookup, fields come out in 64-bit order, and the output is sorted
//! by name. The file is `json.dumps(.., indent=2)` with no trailing newline.

use std::collections::{BTreeSet, HashMap};

use super::struct_layout::{FieldLayout, StructLayout};

/// The merged structs and how many common names were skipped for a field
/// mismatch (the script's `[+] skipped N structs ...` line).
pub fn merge_counted(a32: &[StructLayout], a64: &[StructLayout]) -> (Vec<StructLayout>, usize) {
    let by_32: HashMap<&str, &StructLayout> = a32.iter().map(|s| (s.name.as_str(), s)).collect();
    let by_64: HashMap<&str, &StructLayout> = a64.iter().map(|s| (s.name.as_str(), s)).collect();
    let common: BTreeSet<&str> = by_32
        .keys()
        .filter(|name| by_64.contains_key(*name))
        .copied()
        .collect();

    let mut out = Vec::new();
    let mut skipped = 0;
    for name in common {
        let (s32, s64) = (by_32[name], by_64[name]);
        let fields_32: HashMap<&str, &FieldLayout> =
            s32.fields.iter().map(|f| (f.name.as_str(), f)).collect();
        let common_fields = s64
            .fields
            .iter()
            .filter(|f| fields_32.contains_key(f.name.as_str()))
            .count();
        if common_fields != s64.fields.len() || common_fields != s32.fields.len() {
            skipped += 1;
            continue;
        }
        let fields = s64
            .fields
            .iter()
            .map(|f64_| {
                let f32_ = fields_32[f64_.name.as_str()];
                FieldLayout {
                    name: f64_.name.clone(),
                    type_name: f64_.type_name.clone(),
                    offset_32: f32_.offset_32,
                    offset_64: f64_.offset_64,
                    size_32: f32_.size_32,
                    size_64: f64_.size_64,
                }
            })
            .collect();
        out.push(StructLayout {
            name: name.to_owned(),
            size_32: s32.size_32,
            size_64: s64.size_64,
            fields,
        });
    }
    (out, skipped)
}

/// The merged structs, sorted by name.
pub fn merge(a32: &[StructLayout], a64: &[StructLayout]) -> Vec<StructLayout> {
    merge_counted(a32, a64).0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(name: &str, ty: &str, off: i64, size: i64) -> FieldLayout {
        FieldLayout {
            name: name.into(),
            type_name: ty.into(),
            offset_32: off,
            offset_64: off,
            size_32: size,
            size_64: size,
        }
    }

    fn s(name: &str, size: i64, fields: Vec<FieldLayout>) -> StructLayout {
        StructLayout {
            name: name.into(),
            size_32: size,
            size_64: size,
            fields,
        }
    }

    #[test]
    fn widths_come_from_their_own_extraction() {
        let a32 = [s("S", 8, vec![f("a", "int", 0, 4), f("p", "char*", 4, 4)])];
        let a64 = [s("S", 16, vec![f("a", "int", 0, 4), f("p", "char*", 8, 8)])];
        let merged = merge(&a32, &a64);
        assert_eq!(merged.len(), 1);
        let m = &merged[0];
        assert_eq!((m.size_32, m.size_64), (8, 16));
        assert_eq!((m.fields[1].offset_32, m.fields[1].offset_64), (4, 8));
        assert_eq!((m.fields[1].size_32, m.fields[1].size_64), (4, 8));
        assert_eq!(m.fields[1].type_name, "char*");
    }

    #[test]
    fn a_struct_in_only_one_width_is_dropped() {
        let a32 = [
            s("Only32", 4, vec![f("a", "int", 0, 4)]),
            s("Both", 4, vec![f("a", "int", 0, 4)]),
        ];
        let a64 = [
            s("Both", 4, vec![f("a", "int", 0, 4)]),
            s("Only64", 4, vec![f("a", "int", 0, 4)]),
        ];
        let names: Vec<_> = merge(&a32, &a64).into_iter().map(|m| m.name).collect();
        assert_eq!(names, ["Both"]);
    }

    #[test]
    fn output_is_sorted_by_name_in_code_point_order() {
        let mk = |n: &str| s(n, 4, vec![f("a", "int", 0, 4)]);
        let a32 = [mk("b"), mk("\u{e9}"), mk("B"), mk("a")];
        let a64 = [mk("a"), mk("B"), mk("\u{e9}"), mk("b")];
        let names: Vec<_> = merge(&a32, &a64).into_iter().map(|m| m.name).collect();
        assert_eq!(names, ["B", "a", "b", "\u{e9}"]);
    }

    #[test]
    fn mismatched_field_sets_are_skipped_and_counted() {
        let a32 = [
            s("Renamed", 4, vec![f("a", "int", 0, 4)]),
            s("Extra32", 8, vec![f("a", "int", 0, 4), f("b", "int", 4, 4)]),
            s("Extra64", 4, vec![f("a", "int", 0, 4)]),
            s("Ok", 4, vec![f("a", "int", 0, 4)]),
        ];
        let a64 = [
            s("Renamed", 4, vec![f("z", "int", 0, 4)]),
            s("Extra32", 4, vec![f("a", "int", 0, 4)]),
            s("Extra64", 8, vec![f("a", "int", 0, 4), f("b", "int", 4, 4)]),
            s("Ok", 4, vec![f("a", "int", 0, 4)]),
        ];
        let (merged, skipped) = merge_counted(&a32, &a64);
        assert_eq!(skipped, 3);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].name, "Ok");
    }

    #[test]
    fn fields_follow_the_64_bit_order_and_type() {
        let a32 = [s("S", 8, vec![f("b", "long", 4, 4), f("a", "int", 0, 4)])];
        let a64 = [s(
            "S",
            8,
            vec![f("a", "int", 0, 4), f("b", "long long", 4, 4)],
        )];
        let m = &merge(&a32, &a64)[0];
        let order: Vec<_> = m
            .fields
            .iter()
            .map(|x| (x.name.as_str(), x.type_name.as_str()))
            .collect();
        assert_eq!(order, [("a", "int"), ("b", "long long")]);
    }

    #[test]
    fn a_later_struct_of_the_same_name_replaces_an_earlier_one() {
        let a32 = [
            s("S", 1, vec![f("a", "int", 0, 4)]),
            s("S", 2, vec![f("a", "int", 0, 4)]),
        ];
        let a64 = [
            s("S", 3, vec![f("a", "int", 0, 4)]),
            s("S", 4, vec![f("a", "int", 0, 4)]),
        ];
        let merged = merge(&a32, &a64);
        assert_eq!((merged[0].size_32, merged[0].size_64), (2, 4));
    }

    #[test]
    fn duplicate_field_names_use_the_last_32_bit_field_but_still_count_every_field() {
        // 32-bit has two "a"; the lookup keeps the last (offset 4). The length
        // check compares 64-bit common fields (1) with the 32-bit list (2): skipped.
        let a32 = [s("S", 8, vec![f("a", "int", 0, 4), f("a", "int", 4, 4)])];
        let a64 = [s("S", 8, vec![f("a", "int", 0, 4)])];
        let (merged, skipped) = merge_counted(&a32, &a64);
        assert!((merged.len(), skipped) == (0, 1));
        // Duplicate in both: lengths agree (2 == 2); both 64-bit fields read
        // the last 32-bit "a".
        let a64 = [s("S", 8, vec![f("a", "int", 0, 4), f("a", "int", 4, 4)])];
        let m = &merge(&a32, &a64)[0];
        assert_eq!(m.fields[0].offset_32, 4);
        assert_eq!(m.fields[1].offset_32, 4);
    }

    #[test]
    fn empty_inputs_merge_to_nothing() {
        assert!(merge(&[], &[]).is_empty());
        let a = [s("S", 4, vec![f("a", "int", 0, 4)])];
        assert!(merge(&a, &[]).is_empty());
    }
}
