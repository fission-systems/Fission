//! DWARF Type Information Extraction
//!
//! Extracts struct, class, union, and enum types from DWARF debug information.

use super::analyzer::referenced_die;
use crate::loader::types::{InferredFieldInfo, InferredTypeInfo};
use gimli::{
    AttributeValue, DebuggingInformationEntry, DwAt, DwTag, EndianSlice, RunTimeEndian, UnitOffset,
};
use std::collections::HashMap;

/// DWARF type information (struct/class/union)
#[derive(Debug, Clone)]
pub struct DwarfTypeInfo {
    pub name: String,
    pub kind: String, // "struct", "class", "union", "enum"
    pub size: u32,
    pub members: Vec<DwarfMemberInfo>,
}

/// DWARF struct/class member information
#[derive(Debug, Clone)]
pub struct DwarfMemberInfo {
    pub name: String,
    pub type_name: String,
    pub offset: u32,
    pub size: u32,
}

/// A named C function-pointer typedef recovered from DWARF.
///
/// DWARF represents `typedef int (*binop_fn)(int, int)` as a typedef whose
/// target is a pointer whose target is a `DW_TAG_subroutine_type`.  Keeping
/// that shape separate from scalar/aggregate type facts lets the renderer
/// emit a callable declaration without pretending that the alias is merely a
/// machine-width integer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DwarfFunctionTypeInfo {
    pub name: String,
    pub return_type: String,
    pub param_types: Vec<String>,
    pub variadic: bool,
}

/// A named typedef whose target is one or more ordinary pointer layers.
///
/// DWARF keeps the pointer shape in the typedef's target DIE rather than in
/// the spelling (`PIMAGE_SECTION_HEADER` is a pointer typedef, not an integer
/// alias). The loader retains that fact separately from struct layouts so the
/// decompiler can restore pointer semantics at the type-context boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DwarfPointerTypeInfo {
    pub name: String,
    pub pointee_name: String,
    pub pointer_depth: u8,
}

impl DwarfTypeInfo {
    /// Convert to InferredTypeInfo for decompiler integration
    pub fn to_inferred_type(&self) -> InferredTypeInfo {
        InferredTypeInfo {
            name: self.name.clone(),
            mangled_name: self.name.clone(), // DWARF names are already demangled
            kind: self.kind.clone(),
            source: "dwarf".to_string(),
            fields: self
                .members
                .iter()
                .map(|m| InferredFieldInfo {
                    name: m.name.clone(),
                    type_name: m.type_name.clone(),
                    offset: m.offset,
                    size: m.size,
                })
                .collect(),
            size: self.size,
            metadata_address: 0,
            vtables: Vec::new(),
            bases: Vec::new(),
        }
    }
}

/// Type extraction methods for DwarfAnalyzer
impl<'a> super::analyzer::DwarfAnalyzer<'a> {
    /// Extract named ordinary pointer typedefs from DWARF.
    pub(super) fn analyze_pointer_types_inner(
        &self,
    ) -> Result<Vec<DwarfPointerTypeInfo>, gimli::Error> {
        let dwarf = self.build_dwarf()?;
        let mut pointer_types = Vec::new();

        let mut units = dwarf.units();
        while let Some(unit_header) = units.next()? {
            let unit = dwarf.unit(unit_header)?;
            let mut type_cache: HashMap<UnitOffset<usize>, String> = HashMap::new();
            self.collect_type_names(&unit, &dwarf, &mut type_cache)?;
            self.pointer_types_in_unit(&unit, &dwarf, &type_cache, &mut pointer_types)?;
        }

        Ok(finish_pointer_types(pointer_types))
    }

    /// Extract named non-pointer, non-function typedef aliases from DWARF.
    pub(super) fn analyze_typedef_aliases_inner(
        &self,
    ) -> Result<Vec<(String, String)>, gimli::Error> {
        let dwarf = self.build_dwarf()?;
        let mut aliases = Vec::new();

        let mut units = dwarf.units();
        while let Some(unit_header) = units.next()? {
            let unit = dwarf.unit(unit_header)?;
            let mut type_cache: HashMap<UnitOffset<usize>, String> = HashMap::new();
            self.collect_type_names(&unit, &dwarf, &mut type_cache)?;
            self.typedef_aliases_in_unit(&unit, &dwarf, &type_cache, &mut aliases)?;
        }

        Ok(finish_typedef_aliases(aliases))
    }

    /// Extract named function-pointer typedefs from DWARF.
    pub(super) fn analyze_function_types_inner(
        &self,
    ) -> Result<Vec<DwarfFunctionTypeInfo>, gimli::Error> {
        let dwarf = self.build_dwarf()?;
        let mut function_types = Vec::new();

        let mut units = dwarf.units();
        while let Some(unit_header) = units.next()? {
            let unit = dwarf.unit(unit_header)?;
            let mut type_cache: HashMap<UnitOffset<usize>, String> = HashMap::new();
            self.collect_type_names(&unit, &dwarf, &mut type_cache)?;
            self.function_types_in_unit(&unit, &dwarf, &type_cache, &mut function_types)?;
        }

        Ok(finish_function_types(function_types))
    }

    /// Extract all type information from DWARF
    pub(super) fn analyze_types_inner(&self) -> Result<Vec<DwarfTypeInfo>, gimli::Error> {
        let dwarf = self.build_dwarf()?;
        let mut types = Vec::new();

        let mut units = dwarf.units();
        while let Some(unit_header) = units.next()? {
            let unit = dwarf.unit(unit_header)?;

            // Build a type name cache for cross-referencing within this CU
            let mut type_cache: HashMap<UnitOffset<usize>, String> = HashMap::new();
            self.collect_type_names(&unit, &dwarf, &mut type_cache)?;
            self.types_in_unit(&unit, &dwarf, &type_cache, &mut types)?;
        }

        Ok(types)
    }

    /// Extract type information from a single DIE
    pub(super) fn extract_type_info(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
        type_cache: &HashMap<UnitOffset<usize>, String>,
    ) -> Result<Option<DwarfTypeInfo>, gimli::Error> {
        let name = match self.get_attr_string(entry, DwAt(0x03), unit, dwarf)? {
            Some(n) if !n.is_empty() => n,
            _ => return Ok(None), // Skip anonymous types
        };

        let kind = match entry.tag() {
            DwTag(0x13) => "struct",
            DwTag(0x02) => "class",
            DwTag(0x17) => "union",
            _ => "struct",
        }
        .to_string();

        let size = self
            .get_attr_u64(entry, DwAt(0x0b))? // DW_AT_byte_size
            .unwrap_or(0) as u32;

        // Extract members from children, base classes first: a derived
        // object begins with its base subobjects.
        let mut visiting = vec![entry.offset()];
        let members =
            self.collect_members(entry.offset(), 0, unit, dwarf, type_cache, &mut visiting)?;

        Ok(Some(DwarfTypeInfo {
            name,
            kind,
            size,
            members,
        }))
    }

    /// The members of the class/struct at `offset`, with the members of each
    /// base class (`DW_TAG_inheritance`) placed at that base's
    /// `DW_AT_data_member_location`, so an access through a pointer to the
    /// derived class resolves against the inherited fields too.
    ///
    /// A base whose location is not a plain constant (virtual inheritance
    /// stores an expression) is skipped rather than guessed at. `visiting`
    /// guards against a malformed cycle and the depth is bounded.
    fn collect_members(
        &self,
        offset: UnitOffset<usize>,
        base_offset: u32,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
        type_cache: &HashMap<UnitOffset<usize>, String>,
        visiting: &mut Vec<UnitOffset<usize>>,
    ) -> Result<Vec<DwarfMemberInfo>, gimli::Error> {
        const MAX_BASE_DEPTH: usize = 8;
        let mut members = Vec::new();
        let mut tree = unit.entries_tree(Some(offset))?;
        let root = tree.root()?;
        let mut children = root.children();
        while let Some(child) = children.next()? {
            let child_entry = child.entry();
            match child_entry.tag() {
                DwTag(0x0d) => {
                    // DW_TAG_member
                    if let Some(mut member) =
                        self.extract_member_info(child_entry, unit, dwarf, type_cache)?
                    {
                        member.offset = member.offset.saturating_add(base_offset);
                        members.push(member);
                    }
                }
                DwTag(0x1c) if visiting.len() <= MAX_BASE_DEPTH => {
                    // DW_TAG_inheritance
                    let Some(AttributeValue::UnitRef(base)) = child_entry.attr_value(DwAt(0x49))
                    else {
                        continue;
                    };
                    let Some(location) = self.get_member_offset(child_entry)? else {
                        continue;
                    };
                    if visiting.contains(&base) {
                        continue;
                    }
                    visiting.push(base);
                    let inherited = self.collect_members(
                        base,
                        base_offset.saturating_add(location),
                        unit,
                        dwarf,
                        type_cache,
                        visiting,
                    );
                    visiting.pop();
                    members.extend(inherited?);
                }
                _ => {}
            }
        }
        Ok(members)
    }

    /// Extract member information from a DW_TAG_member DIE
    pub(super) fn extract_member_info(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
        type_cache: &HashMap<UnitOffset<usize>, String>,
    ) -> Result<Option<DwarfMemberInfo>, gimli::Error> {
        let name = self
            .get_attr_string(entry, DwAt(0x03), unit, dwarf)?
            .unwrap_or_default();
        if name.is_empty() {
            return Ok(None);
        }
        // A member name is emitted as `p->name`. The compiler's own members
        // are not always identifiers (GCC's hidden vtable pointer is
        // `_vptr.Base`), so anything that is not one becomes `_`.
        let name: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let name = if name.starts_with(|c: char| c.is_ascii_digit()) {
            format!("_{name}")
        } else {
            name
        };

        let type_name = self
            .resolve_type_ref(entry, unit, type_cache)?
            .unwrap_or_else(|| "unknown".to_string());

        let offset = self.get_member_offset(entry)?.unwrap_or(0);
        let size = self.get_attr_u64(entry, DwAt(0x0b))?.unwrap_or(0) as u32;

        Ok(Some(DwarfMemberInfo {
            name,
            type_name,
            offset,
            size,
        }))
    }

    /// Extract enumerator name/value pairs from a `DW_TAG_enumeration_type` DIE.
    ///
    /// Reuses [`DwarfMemberInfo`] (a struct/class/union field's shape) rather
    /// than adding a parallel type: `offset` holds the enumerator's constant
    /// value (`DW_AT_const_value`, not a byte offset -- there's no
    /// dedicated "value" slot in `InferredFieldInfo`, and adding one would
    /// touch the ~10 other files across the workspace that construct it).
    /// `DW_AT_const_value` on an enumerator is commonly encoded `Sdata` for
    /// negative values, which `get_attr_u64` doesn't handle -- see
    /// `get_attr_i64`.
    pub(super) fn extract_enum_info(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
    ) -> Result<Option<DwarfTypeInfo>, gimli::Error> {
        let name = match self.get_attr_string(entry, DwAt(0x03), unit, dwarf)? {
            Some(n) if !n.is_empty() => n,
            _ => return Ok(None), // Skip anonymous enums
        };

        let size = self
            .get_attr_u64(entry, DwAt(0x0b))? // DW_AT_byte_size
            .unwrap_or(0) as u32;

        let mut members = Vec::new();
        let mut tree = unit.entries_tree(Some(entry.offset()))?;
        let root = tree.root()?;
        let mut children = root.children();
        while let Some(child) = children.next()? {
            let child_entry = child.entry();
            if child_entry.tag() != DwTag(0x28) {
                // DW_TAG_enumerator
                continue;
            }
            let Some(enumerator_name) = self
                .get_attr_string(child_entry, DwAt(0x03), unit, dwarf)?
                .filter(|n| !n.is_empty())
            else {
                continue;
            };
            let value = self
                .get_attr_i64(child_entry, DwAt(0x1c))? // DW_AT_const_value
                .unwrap_or(0);
            members.push(DwarfMemberInfo {
                name: enumerator_name,
                type_name: name.clone(),
                offset: value as u32,
                size,
            });
        }

        Ok(Some(DwarfTypeInfo {
            name,
            kind: "enum".to_string(),
            size,
            members,
        }))
    }

    /// Read each `DW_TAG_subrange_type` child of a `DW_TAG_array_type` DIE
    /// (one per array dimension, in declaration order -- `int[3][4]` has
    /// two) into an element count: `DW_AT_count` if present, else
    /// `DW_AT_upper_bound + 1` (DWARF's upper bound is inclusive and
    /// zero-based), else `None` for an unbounded/flexible dimension
    /// (`int[]`).
    pub(super) fn array_subrange_dimensions(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
    ) -> Result<Vec<Option<u64>>, gimli::Error> {
        let mut dimensions = Vec::new();
        let mut tree = unit.entries_tree(Some(entry.offset()))?;
        let root = tree.root()?;
        let mut children = root.children();
        while let Some(child) = children.next()? {
            let child_entry = child.entry();
            if child_entry.tag() != DwTag(0x21) {
                // DW_TAG_subrange_type
                continue;
            }
            let count = match self.get_attr_u64(child_entry, DwAt(0x37))? {
                // DW_AT_count
                Some(count) => Some(count),
                None => self
                    .get_attr_u64(child_entry, DwAt(0x2f))? // DW_AT_upper_bound
                    .map(element_count_from_upper_bound),
            };
            dimensions.push(count);
        }
        Ok(dimensions)
    }
}

struct TypeDieInfo {
    tag: DwTag,
    name: Option<String>,
    type_ref: Option<UnitOffset<usize>>,
    /// One entry per `DW_TAG_subrange_type` child, populated only for
    /// `DW_TAG_array_type` (empty for every other tag). `Some(n)` when the
    /// dimension's element count is known (`DW_AT_count`, or
    /// `DW_AT_upper_bound + 1`), `None` for an unbounded/flexible dimension
    /// (renders as `[]`).
    array_dimensions: Vec<Option<u64>>,
}

/// Apply a `const`/`volatile` qualifier to the rendered name of a type.
///
/// A qualifier on a pointer type belongs to the pointer, not to what it points
/// at, and C writes it after the `*`: `const T* const`. Writing it in front --
/// `const const T*` -- repeats the qualifier on the pointee and says nothing
/// about the pointer. For every other type the qualifier leads, as before.
fn qualify(type_name: &str, qualifier: &str) -> String {
    if type_name.ends_with('*') {
        format!("{type_name} {qualifier}")
    } else {
        format!("{qualifier} {type_name}")
    }
}

fn resolve_type_name(
    offset: UnitOffset<usize>,
    all_types: &HashMap<UnitOffset<usize>, TypeDieInfo>,
    resolved: &mut HashMap<UnitOffset<usize>, Option<String>>,
    visiting: &mut std::collections::HashSet<UnitOffset<usize>>,
) -> Option<String> {
    if let Some(cached) = resolved.get(&offset) {
        return cached.clone();
    }
    if visiting.contains(&offset) {
        return None;
    }
    visiting.insert(offset);

    let die_info = all_types.get(&offset)?;
    let result = match die_info.tag {
        DwTag(0x0f) => {
            // DW_TAG_pointer_type
            let base = if let Some(ref_offset) = die_info.type_ref {
                resolve_type_name(ref_offset, all_types, resolved, visiting)
                    .unwrap_or_else(|| format!("ptr_0x{:x}", ref_offset.0))
            } else {
                "void".to_string()
            };
            Some(format!("{}*", base))
        }
        DwTag(0x26) => {
            // DW_TAG_const_type
            let base = if let Some(ref_offset) = die_info.type_ref {
                resolve_type_name(ref_offset, all_types, resolved, visiting)
            } else {
                None
            };
            base.map(|b| qualify(&b, "const"))
        }
        DwTag(0x35) => {
            // DW_TAG_volatile_type
            let base = if let Some(ref_offset) = die_info.type_ref {
                resolve_type_name(ref_offset, all_types, resolved, visiting)
            } else {
                None
            };
            base.map(|b| qualify(&b, "volatile"))
        }
        DwTag(0x01) => {
            // DW_TAG_array_type: DW_AT_type is the *element* type; each
            // DW_TAG_subrange_type child is one dimension (multiple
            // children for a multi-dimensional array, e.g. `int[3][4]`).
            let base = if let Some(ref_offset) = die_info.type_ref {
                resolve_type_name(ref_offset, all_types, resolved, visiting)
                    .unwrap_or_else(|| format!("elem_0x{:x}", ref_offset.0))
            } else {
                "void".to_string()
            };
            let dims: String = if die_info.array_dimensions.is_empty() {
                "[]".to_string()
            } else {
                die_info
                    .array_dimensions
                    .iter()
                    .map(|d| match d {
                        Some(n) => format!("[{n}]"),
                        None => "[]".to_string(),
                    })
                    .collect()
            };
            Some(format!("{base}{dims}"))
        }
        _ => {
            // typedef, base_type, struct, class, union, enum
            die_info.name.clone()
        }
    };

    visiting.remove(&offset);
    resolved.insert(offset, result.clone());
    result
}

#[cfg(test)]
thread_local! {
    /// How many times [`DwarfAnalyzer::collect_type_names`] ran on this
    /// thread, for the test that one load builds each unit's map once.
    pub(super) static TYPE_NAME_COLLECTIONS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

impl<'a> super::analyzer::DwarfAnalyzer<'a> {
    /// Collect all type names in a compilation unit for cross-referencing
    pub(super) fn collect_type_names(
        &self,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
        cache: &mut HashMap<UnitOffset<usize>, String>,
    ) -> Result<(), gimli::Error> {
        #[cfg(test)]
        TYPE_NAME_COLLECTIONS.with(|count| count.set(count.get() + 1));
        let mut all_types = HashMap::new();
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs()? {
            match entry.tag() {
                DwTag(0x13) | DwTag(0x02) | DwTag(0x17) | DwTag(0x04) | DwTag(0x16)
                | DwTag(0x24) | DwTag(0x0f) | DwTag(0x26) | DwTag(0x35) | DwTag(0x01) => {
                    let name = self.get_attr_string(entry, DwAt(0x03), unit, dwarf)?;
                    let type_ref = match entry.attr_value(DwAt(0x49)) {
                        Some(AttributeValue::UnitRef(ref_offset)) => Some(ref_offset),
                        _ => None,
                    };
                    let array_dimensions = if entry.tag() == DwTag(0x01) {
                        // DW_TAG_array_type
                        self.array_subrange_dimensions(entry, unit)?
                    } else {
                        Vec::new()
                    };
                    all_types.insert(
                        entry.offset(),
                        TypeDieInfo {
                            tag: entry.tag(),
                            name,
                            type_ref,
                            array_dimensions,
                        },
                    );
                }
                _ => {}
            }
        }

        let mut resolved = HashMap::new();
        let mut visiting = std::collections::HashSet::new();
        // Sorted, not raw HashMap iteration order: `resolve_type_name` is a
        // memoized recursive walk with cycle detection (`visiting`), so for
        // mutually-referential types (e.g. linked-list-style self/mutual
        // struct refs) which offset gets visited *first* can change which
        // side of the cycle resolves a name vs bails out -- unstable
        // std HashMap iteration order made this run-to-run nondeterministic.
        let mut offsets: Vec<_> = all_types.keys().copied().collect();
        offsets.sort();
        for offset in offsets {
            resolve_type_name(offset, &all_types, &mut resolved, &mut visiting);
        }

        for (offset, name_opt) in resolved {
            if let Some(name) = name_opt {
                cache.insert(offset, name);
            }
        }

        Ok(())
    }

    /// Resolve DW_AT_type attribute to a human-readable type name
    pub(super) fn resolve_type_ref(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        _unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        type_cache: &HashMap<UnitOffset<usize>, String>,
    ) -> Result<Option<String>, gimli::Error> {
        match entry.attr_value(DwAt(0x49)) {
            Some(AttributeValue::UnitRef(ref_offset)) => Ok(type_cache.get(&ref_offset).cloned()),
            _ => Ok(None),
        }
    }

    /// Bytes a value of `entry`'s `DW_AT_type` occupies: the `DW_AT_byte_size`
    /// reached through typedefs and qualifiers, or the unit's address size for
    /// a pointer, reference, array (which decays) or function. `None` when the
    /// chain ends without one.
    pub(super) fn resolve_type_byte_size(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
    ) -> Result<Option<u64>, gimli::Error> {
        let mut next = match entry.attr_value(DwAt(0x49)) {
            Some(AttributeValue::UnitRef(offset)) => offset,
            _ => return Ok(None),
        };
        for _ in 0..32 {
            let Some(die) = referenced_die(unit, next)? else {
                return Ok(None);
            };
            match die.tag() {
                // pointer, reference, rvalue reference, ptr-to-member,
                // array, subroutine
                DwTag(0x0f) | DwTag(0x10) | DwTag(0x42) | DwTag(0x1f) | DwTag(0x01)
                | DwTag(0x15) => return Ok(Some(u64::from(unit.encoding().address_size))),
                _ => {}
            }
            if let Some(size) = self.get_attr_u64(&die, DwAt(0x0b))? {
                return Ok(Some(size));
            }
            match die.tag() {
                // typedef, const, volatile, restrict, atomic
                DwTag(0x16) | DwTag(0x26) | DwTag(0x35) | DwTag(0x37) | DwTag(0x47) => {
                    match die.attr_value(DwAt(0x49)) {
                        Some(AttributeValue::UnitRef(offset)) => next = offset,
                        _ => return Ok(None),
                    }
                }
                _ => return Ok(None),
            }
        }
        Ok(None)
    }

    /// A subprogram's return type, where an absent `DW_AT_type` means `void`.
    ///
    /// DWARF spells "returns nothing" as the *absence* of the attribute, which
    /// [`Self::resolve_type_ref`] cannot distinguish from "there is a type and
    /// we failed to resolve it" -- both come back `None`. Collapsing the two
    /// loses every void function: `void reverse_string(char*, size_t)` was
    /// emitted as `unsigned long long reverse_string(...)` returning whatever
    /// happened to be in the return register, which for one path was never
    /// written at all.
    pub(super) fn resolve_return_type_ref(
        &self,
        entry: &DebuggingInformationEntry<EndianSlice<'a, RunTimeEndian>, usize>,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        type_cache: &HashMap<UnitOffset<usize>, String>,
    ) -> Result<Option<String>, gimli::Error> {
        if entry.attr_value(DwAt(0x49)).is_none() {
            return Ok(Some("void".to_string()));
        }
        self.resolve_type_ref(entry, unit, type_cache)
    }
}

/// Follow `start` through pointer DIEs to the first non-pointer, counting the
/// pointers crossed. `None` if the chain loops, which only a malformed or
/// hostile `.debug_info` produces.
fn follow_pointer_chain<K>(
    pointer_targets: &std::collections::HashMap<K, K>,
    start: K,
) -> Option<(K, u8)>
where
    K: Copy + Eq + std::hash::Hash,
{
    let mut seen = std::collections::HashSet::new();
    let mut target = start;
    let mut depth = 0u8;
    while let Some(next) = pointer_targets.get(&target).copied() {
        if !seen.insert(target) {
            return None;
        }
        depth = depth.saturating_add(1);
        target = next;
    }
    Some((target, depth))
}

/// Elements in an array dimension from its inclusive `DW_AT_upper_bound`.
///
/// Compilers write `-1` for a zero-length array (`int tail[0]`); read as
/// unsigned that is `u64::MAX`, and `+ 1` is then 0, the right count. A plain
/// `+ 1` panicked in debug builds there.
fn element_count_from_upper_bound(upper_bound: u64) -> u64 {
    upper_bound.wrapping_add(1)
}

#[cfg(test)]
mod hostile_input_tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn a_chain_of_pointers_is_followed_to_its_end() {
        let targets: HashMap<u32, u32> = [(1, 2), (2, 3)].into_iter().collect();
        assert_eq!(follow_pointer_chain(&targets, 1), Some((3, 2)));
        assert_eq!(follow_pointer_chain(&targets, 3), Some((3, 0)));
    }

    #[test]
    fn a_pointer_cycle_ends_instead_of_looping_for_ever() {
        let selfref: HashMap<u32, u32> = [(1, 1)].into_iter().collect();
        assert_eq!(follow_pointer_chain(&selfref, 1), None);
        let mutual: HashMap<u32, u32> = [(1, 2), (2, 3), (3, 1)].into_iter().collect();
        assert_eq!(follow_pointer_chain(&mutual, 2), None);
        // A tail that leads into a cycle is also a cycle.
        let tail: HashMap<u32, u32> = [(9, 1), (1, 2), (2, 1)].into_iter().collect();
        assert_eq!(follow_pointer_chain(&tail, 9), None);
    }

    #[test]
    fn a_minus_one_upper_bound_is_a_zero_length_array() {
        assert_eq!(element_count_from_upper_bound(0), 1);
        assert_eq!(element_count_from_upper_bound(9), 10);
        assert_eq!(element_count_from_upper_bound(u64::MAX), 0);
    }
}

#[cfg(test)]
mod inheritance_tests {
    use super::*;
    use crate::loader::dwarf::DwarfAnalyzer;

    /// `g++ -O0 -g` builds of `fixtures/x64_cpp_methods_{a,b}.cpp`.
    /// `struct Derived : Base { int b; int c; }` is laid out as its base
    /// subobject first, then its own members; DWARF lists the base only as a
    /// `DW_TAG_inheritance` child (type + `DW_AT_data_member_location`).
    fn types(fixture: &str) -> Vec<DwarfTypeInfo> {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(fixture);
        let binary = crate::loader::LoadedBinary::from_file(&path).expect("load C++ DWARF fixture");
        DwarfAnalyzer::new(&binary).analyze_types()
    }

    fn members(info: &DwarfTypeInfo) -> Vec<(&str, u32)> {
        info.members
            .iter()
            .map(|m| (m.name.as_str(), m.offset))
            .collect()
    }

    fn named<'t>(all: &'t [DwarfTypeInfo], name: &str) -> &'t DwarfTypeInfo {
        all.iter().find(|t| t.name == name).unwrap_or_else(|| {
            panic!(
                "no type {name}; have {:?}",
                all.iter().map(|t| &t.name).collect::<Vec<_>>()
            )
        })
    }

    #[test]
    fn a_derived_class_carries_the_members_of_its_base_at_the_base_offset() {
        let all = types("fixtures/x64_cpp_methods_a.elf");
        let derived = named(&all, "Derived");
        let got = members(derived);
        for expected in [("a", 8), ("tag", 12), ("b", 16), ("c", 20)] {
            assert!(got.contains(&expected), "{expected:?} missing from {got:?}");
        }
    }

    #[test]
    fn with_two_bases_each_base_is_placed_at_its_own_offset() {
        let all = types("fixtures/x64_cpp_methods_b.elf");
        let circle = named(&all, "Circle");
        let got = members(circle);
        // Shape { long id @0; double scale @8 }, Named { int len; char tag[12] }
        // placed at 16, then Circle's own `r`.
        for expected in [("id", 0), ("scale", 8), ("len", 16), ("tag", 20)] {
            assert!(got.contains(&expected), "{expected:?} missing from {got:?}");
        }
        assert!(got.iter().any(|(n, _)| *n == "r"), "{got:?}");
    }

    /// GCC names the hidden vtable pointer `_vptr.Base`. A member name ends up
    /// in decompiled C as `p->name`, so it has to be an identifier.
    #[test]
    fn member_names_are_c_identifiers() {
        for fixture in [
            "fixtures/x64_cpp_methods_a.elf",
            "fixtures/x64_cpp_methods_b.elf",
        ] {
            for ty in types(fixture) {
                for m in &ty.members {
                    let mut chars = m.name.chars();
                    let first_ok = chars
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
                    assert!(
                        first_ok && chars.all(|c| c.is_ascii_alphanumeric() || c == '_'),
                        "{}::{} is not a C identifier",
                        ty.name,
                        m.name
                    );
                }
            }
        }
    }

    #[test]
    fn the_hidden_vtable_pointer_keeps_a_recognizable_name() {
        let all = types("fixtures/x64_cpp_methods_a.elf");
        let base = named(&all, "Base");
        assert!(
            base.members
                .iter()
                .any(|m| m.name == "_vptr_Base" && m.offset == 0),
            "{:?}",
            members(base)
        );
    }

    /// The control: a class with no base keeps exactly its own members.
    #[test]
    fn a_class_without_a_base_is_unchanged() {
        let all = types("fixtures/x64_cpp_methods_a.elf");
        let base = named(&all, "Base");
        let names: Vec<&str> = base.members.iter().map(|m| m.name.as_str()).collect();
        assert!(names.contains(&"a") && names.contains(&"tag"), "{names:?}");
        assert_eq!(
            base.members.iter().filter(|m| m.name == "a").count(),
            1,
            "{names:?}"
        );
    }
}

/// The name-sorted, name-unique list a pointer-typedef pass returns.
pub(super) fn finish_pointer_types(
    mut pointer_types: Vec<DwarfPointerTypeInfo>,
) -> Vec<DwarfPointerTypeInfo> {
    pointer_types.sort_by(|left, right| left.name.cmp(&right.name));
    pointer_types.dedup_by(|left, right| left.name == right.name);
    pointer_types
}

/// The name-sorted, name-unique list a function-typedef pass returns.
pub(super) fn finish_function_types(
    mut function_types: Vec<DwarfFunctionTypeInfo>,
) -> Vec<DwarfFunctionTypeInfo> {
    function_types.sort_by(|left, right| left.name.cmp(&right.name));
    function_types.dedup_by(|left, right| left.name == right.name);
    function_types
}

/// The name-sorted, name-unique list a plain typedef-alias pass returns.
pub(super) fn finish_typedef_aliases(mut aliases: Vec<(String, String)>) -> Vec<(String, String)> {
    aliases.sort();
    aliases.dedup_by(|left, right| left.0 == right.0);
    aliases
}

fn is_plain_c_typedef_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

/// Per-unit bodies of the passes above, so one walk over the units can run
/// them all with one type-name map per unit (`DwarfAnalyzer::analyze_all`).
impl<'a> super::analyzer::DwarfAnalyzer<'a> {
    /// One unit of [`Self::analyze_typedef_aliases_inner`].
    pub(super) fn typedef_aliases_in_unit(
        &self,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
        type_cache: &HashMap<UnitOffset<usize>, String>,
        aliases: &mut Vec<(String, String)>,
    ) -> Result<(), gimli::Error> {
        let mut pointer_dies = std::collections::HashSet::new();
        let mut typedefs = Vec::new();
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs()? {
            match entry.tag() {
                DwTag(0x16) => {
                    // DW_TAG_typedef
                    let Some(name) = self
                        .get_attr_string(entry, DwAt(0x03), unit, dwarf)?
                        .filter(|name| is_plain_c_typedef_name(name))
                    else {
                        continue;
                    };
                    let Some(AttributeValue::UnitRef(type_ref)) = entry.attr_value(DwAt(0x49))
                    else {
                        continue;
                    };
                    typedefs.push((name, type_ref));
                }
                DwTag(0x0f) => {
                    // DW_TAG_pointer_type (handled by `pointer_types_in_unit` /
                    // `function_types_in_unit`)
                    pointer_dies.insert(entry.offset());
                }
                _ => {}
            }
        }

        for (name, type_ref) in typedefs {
            if pointer_dies.contains(&type_ref) {
                continue;
            }
            let Some(target) = type_cache.get(&type_ref) else {
                continue;
            };
            let target = target.trim();
            if target.is_empty()
                || target == name
                || target.contains("<anonymous>")
                || target.contains(['(', '['])
            {
                continue;
            }
            aliases.push((name, target.to_string()));
        }
        Ok(())
    }
    /// One unit of [`Self::analyze_pointer_types_inner`].
    pub(super) fn pointer_types_in_unit(
        &self,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
        type_cache: &HashMap<UnitOffset<usize>, String>,
        pointer_types: &mut Vec<DwarfPointerTypeInfo>,
    ) -> Result<(), gimli::Error> {
        let mut pointer_targets = HashMap::new();
        let mut typedefs = Vec::new();
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs()? {
            match entry.tag() {
                DwTag(0x16) => {
                    // DW_TAG_typedef
                    let Some(name) = self
                        .get_attr_string(entry, DwAt(0x03), &unit, &dwarf)?
                        .filter(|name| !name.is_empty())
                    else {
                        continue;
                    };
                    let Some(AttributeValue::UnitRef(type_ref)) = entry.attr_value(DwAt(0x49))
                    else {
                        continue;
                    };
                    typedefs.push((name, type_ref));
                }
                DwTag(0x0f) => {
                    // DW_TAG_pointer_type
                    if let Some(AttributeValue::UnitRef(type_ref)) = entry.attr_value(DwAt(0x49)) {
                        pointer_targets.insert(entry.offset(), type_ref);
                    }
                }
                _ => {}
            }
        }

        for (name, typedef_target) in typedefs {
            // A pointer DIE that refers back to itself, directly or through
            // others, has no pointee; skip the typedef rather than follow it.
            let Some((target, pointer_depth)) =
                follow_pointer_chain(&pointer_targets, typedef_target)
            else {
                continue;
            };
            if pointer_depth == 0 {
                continue;
            }
            let Some(pointee_name) = type_cache.get(&target).cloned() else {
                // Function-pointer typedefs are handled by
                // `analyze_function_types_inner`; unresolved targets are
                // not safe to use as ordinary data pointers here.
                continue;
            };
            pointer_types.push(DwarfPointerTypeInfo {
                name,
                pointee_name,
                pointer_depth,
            });
        }
        Ok(())
    }

    /// One unit of [`Self::analyze_function_types_inner`].
    pub(super) fn function_types_in_unit(
        &self,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
        type_cache: &HashMap<UnitOffset<usize>, String>,
        function_types: &mut Vec<DwarfFunctionTypeInfo>,
    ) -> Result<(), gimli::Error> {
        let mut pointer_targets = HashMap::new();
        let mut subroutine_types = HashMap::new();
        let mut typedefs = Vec::new();
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs()? {
            match entry.tag() {
                DwTag(0x16) => {
                    // DW_TAG_typedef
                    let Some(name) = self
                        .get_attr_string(entry, DwAt(0x03), &unit, &dwarf)?
                        .filter(|name| !name.is_empty())
                    else {
                        continue;
                    };
                    let Some(AttributeValue::UnitRef(type_ref)) = entry.attr_value(DwAt(0x49))
                    else {
                        continue;
                    };
                    typedefs.push((name, type_ref));
                }
                DwTag(0x0f) => {
                    // DW_TAG_pointer_type
                    if let Some(AttributeValue::UnitRef(type_ref)) = entry.attr_value(DwAt(0x49)) {
                        pointer_targets.insert(entry.offset(), type_ref);
                    }
                }
                DwTag(0x15) => {
                    // DW_TAG_subroutine_type
                    let return_type = match entry.attr_value(DwAt(0x49)) {
                        Some(AttributeValue::UnitRef(type_ref)) => Some(type_ref),
                        _ => None,
                    };
                    let mut param_types = Vec::new();
                    let mut variadic = false;
                    let mut tree = unit.entries_tree(Some(entry.offset()))?;
                    let root = tree.root()?;
                    let mut children = root.children();
                    while let Some(child) = children.next()? {
                        match child.entry().tag() {
                            DwTag(0x05) => {
                                // DW_TAG_formal_parameter
                                if let Some(AttributeValue::UnitRef(type_ref)) =
                                    child.entry().attr_value(DwAt(0x49))
                                {
                                    param_types.push(type_ref);
                                }
                            }
                            DwTag(0x18) => {
                                // DW_TAG_unspecified_parameters
                                variadic = true;
                            }
                            _ => {}
                        }
                    }
                    subroutine_types.insert(entry.offset(), (return_type, param_types, variadic));
                }
                _ => {}
            }
        }

        for (name, typedef_target) in typedefs {
            let Some(subroutine_target) = pointer_targets
                .get(&typedef_target)
                .copied()
                .filter(|target| subroutine_types.contains_key(target))
            else {
                continue;
            };
            let (return_type_ref, param_type_refs, variadic) = subroutine_types
                .get(&subroutine_target)
                .expect("checked above");
            let return_type = return_type_ref
                .and_then(|type_ref| type_cache.get(&type_ref).cloned())
                .unwrap_or_else(|| "void".to_string());
            let Some(param_types) = param_type_refs
                .iter()
                .map(|type_ref| type_cache.get(type_ref).cloned())
                .collect::<Option<Vec<_>>>()
            else {
                // An unresolved parameter type is not safe to render as a
                // source declaration. Keep the alias on its existing
                // conservative path until the producer supplies it.
                continue;
            };
            function_types.push(DwarfFunctionTypeInfo {
                name,
                return_type,
                param_types,
                variadic: *variadic,
            });
        }
        Ok(())
    }

    /// One unit of [`Self::analyze_types_inner`].
    pub(super) fn types_in_unit(
        &self,
        unit: &gimli::Unit<EndianSlice<'a, RunTimeEndian>, usize>,
        dwarf: &gimli::Dwarf<EndianSlice<'a, RunTimeEndian>>,
        type_cache: &HashMap<UnitOffset<usize>, String>,
        types: &mut Vec<DwarfTypeInfo>,
    ) -> Result<(), gimli::Error> {
        // Re-iterate for type extraction
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs()? {
            match entry.tag() {
                DwTag(0x13) | DwTag(0x02) | DwTag(0x17) => {
                    // DW_TAG_structure_type | DW_TAG_class_type | DW_TAG_union_type
                    if let Some(ti) = self.extract_type_info(entry, &unit, &dwarf, &type_cache)? {
                        types.push(ti);
                    }
                }
                DwTag(0x04) => {
                    // DW_TAG_enumeration_type
                    if let Some(ti) = self.extract_enum_info(entry, &unit, &dwarf)? {
                        types.push(ti);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}
