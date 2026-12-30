//! Which user operations of a processor family are not calls (ADR 0009: the
//! table is per-ISA data, owned next to the `.sla` tables it describes).
//!
//! Each list names every member explicitly, never by prefix, and a name is
//! classed only within its own family. Every other user operation stays a
//! call, which is the conservative reading.

mod aarch64;
mod mips;
mod superh;
mod x86;

use fission_pcode_ir::{language_family, UseropClass};
use std::collections::HashMap;

/// The `VALUE` and `ORDERED` names of a processor family.
fn family_lists(family: &str) -> Option<(&'static [&'static str], &'static [&'static str])> {
    match family {
        "x86" => Some((x86::VALUE, x86::ORDERED)),
        "AARCH64" => Some((aarch64::VALUE, aarch64::ORDERED)),
        "MIPS" => Some((&[], mips::ORDERED)),
        "SuperH4" => Some((&[], superh::ORDERED)),
        _ => None,
    }
}

/// The class of the user operation `name` of the language family `family`
/// (`x86`, `AARCH64`, `MIPS`, `SuperH4`), when it is not a call.
pub fn userop_class_of(family: &str, name: &str) -> Option<UseropClass> {
    let (value, ordered) = family_lists(family)?;
    if value.binary_search(&name).is_ok() {
        Some(UseropClass::Value)
    } else if ordered.binary_search(&name).is_ok() {
        Some(UseropClass::Ordered)
    } else {
        None
    }
}

/// The classes of the userop table `userops` of `language_id`, by userop
/// index; an index not in the result names a call.
pub fn userop_classes(
    language_id: &str,
    userops: &HashMap<u32, String>,
) -> HashMap<u32, UseropClass> {
    let family = language_family(language_id);
    userops
        .iter()
        .filter_map(|(&index, name)| Some((index, userop_class_of(family, name)?)))
        .collect()
}

/// Every classed name of `family`, for checks against the compiled tables.
pub fn classed_userop_names(family: &str) -> impl Iterator<Item = (&'static str, UseropClass)> {
    let (value, ordered) = family_lists(family).unwrap_or((&[], &[]));
    value
        .iter()
        .map(|&name| (name, UseropClass::Value))
        .chain(ordered.iter().map(|&name| (name, UseropClass::Ordered)))
}
