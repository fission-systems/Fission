//! C++ RTTI and Class Hierarchy Analyzer
//!
//! Reconstructs C++ class hierarchies, inheritance, and VTables
//! from Itanium and MSVC RTTI metadata.

use crate::loader::types::{
    InferredBase, InferredFieldInfo, InferredTypeInfo, InferredVtable, LoadedBinary,
};
use crate::prelude::*;
use msvc_demangler;
use std::collections::{BTreeMap, HashMap, HashSet};

/// C++ Class Information
#[derive(Debug, Clone)]
pub struct CppClassInfo {
    pub name: String,
    pub mangled_name: String,
    /// Address of the primary vtable's first slot, when one was found.
    pub vtable_address: Option<u64>,
    /// Type descriptors (MSVC) or type_info objects (Itanium) of the direct bases.
    pub base_classes: Vec<u64>,
    /// MSVC: the primary Complete Object Locator. Itanium: the type_info object.
    pub type_info_address: u64,
    /// MSVC type descriptor (`??_R0`); 0 for Itanium classes.
    pub type_descriptor: u64,
    /// MSVC: every Complete Object Locator that names this class, primary
    /// first. Empty for Itanium classes.
    pub cols: Vec<MsvcColRef>,
    /// MSVC: every base in the class hierarchy descriptor (the class itself
    /// excluded). Empty for Itanium classes and for a hierarchy that did not
    /// read cleanly.
    pub bases: Vec<InferredBase>,
    /// MSVC: the vtables found for the locators above.
    pub vtables: Vec<InferredVtable>,
}

/// One Complete Object Locator of a class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsvcColRef {
    pub address: u64,
    /// Offset of the vptr this locator's vtable serves, inside the object.
    pub offset: u32,
}

pub struct CppAnalyzer<'a> {
    binary: &'a LoadedBinary,
}

impl<'a> CppAnalyzer<'a> {
    pub fn new(binary: &'a LoadedBinary) -> Self {
        Self { binary }
    }

    /// Analyze C++ RTTI metadata to reconstruct class hierarchy
    pub fn analyze_classes(&self) -> Vec<CppClassInfo> {
        let mut classes = self.analyze_itanium_classes();
        classes.extend(self.analyze_msvc_classes());
        classes
    }

    fn analyze_itanium_classes(&self) -> Vec<CppClassInfo> {
        let mut classes = Vec::new();

        // 1. Find all Type Info symbols (_ZTI<name> -> type_info object,
        // _ZTV<name> -> vtable). `LoadedBinaryBuilder` demangles every
        // symbol name before it ever reaches this analyzer (see
        // `loader::demangle::demangle`, applied uniformly to
        // `iat_symbols`/`global_symbols`/`functions` regardless of format)
        // -- so `_ZTI1D`/`_ZTV1D` never appear as raw mangled strings here,
        // only as `cpp_demangle`'s own output: `"typeinfo for D"` and
        // `"{vtable(D)}"` respectively (confirmed against a real
        // `x86_64-linux-musl-g++` build; this loop used to match the raw
        // `"__ZTI"`/`"__ZTV"` mangled prefixes, which is why Itanium RTTI
        // discovery silently found zero classes on every real ELF binary).
        const TYPEINFO_PREFIX: &str = "typeinfo for ";
        const VTABLE_PREFIX: &str = "{vtable(";
        const VTABLE_SUFFIX: &str = ")}";

        let mut type_infos = HashMap::new();
        let mut vtables = HashMap::new();

        let mut collect = |name: &str, addr: u64| {
            if let Some(class_name) = name.strip_prefix(TYPEINFO_PREFIX) {
                type_infos.insert(class_name.to_string(), addr);
            } else if let Some(class_name) = name
                .strip_prefix(VTABLE_PREFIX)
                .and_then(|rest| rest.strip_suffix(VTABLE_SUFFIX))
            {
                vtables.insert(class_name.to_string(), addr);
            }
        };
        for (addr, name) in &self.binary.iat_symbols {
            collect(name, *addr);
        }
        for func in &self.binary.functions {
            collect(&func.name, func.address);
        }
        for (addr, name) in &self.binary.global_symbols {
            collect(name, *addr);
        }

        for (class_name, &ti_addr) in &type_infos {
            let vtable_address = vtables.get(class_name).cloned();

            if let Ok(info) = self.parse_itanium_type_info(ti_addr) {
                classes.push(CppClassInfo {
                    name: class_name.clone(),
                    mangled_name: format!("{TYPEINFO_PREFIX}{class_name}"),
                    vtable_address,
                    base_classes: info.base_type_infos,
                    type_info_address: ti_addr,
                    type_descriptor: 0,
                    cols: Vec::new(),
                    bases: Vec::new(),
                    vtables: Vec::new(),
                });
            }
        }

        classes
    }

    /// Every MSVC class the image's RTTI describes, one per type descriptor.
    ///
    /// A class with several vtables (multiple inheritance) has one Complete
    /// Object Locator per vtable, all sharing the type descriptor, so the
    /// locators are grouped here instead of being reported as separate
    /// classes. Vtables and bases are filled in by the same call.
    fn analyze_msvc_classes(&self) -> Vec<CppClassInfo> {
        if !self.binary.format.starts_with("PE") {
            return Vec::new();
        }
        let mut names = HashMap::new();
        let mut by_descriptor: BTreeMap<u64, Vec<(MsvcCol, String)>> = BTreeMap::new();
        for (address, mangled) in self.find_msvc_cols() {
            let Some(col) = self.read_msvc_col(address) else {
                continue;
            };
            if self.type_name(col.type_descriptor, &mut names).is_none() {
                continue;
            }
            by_descriptor
                .entry(col.type_descriptor)
                .or_default()
                .push((col, mangled));
        }

        let mut classes = Vec::with_capacity(by_descriptor.len());
        for (descriptor, mut group) in by_descriptor {
            group.sort_by_key(|(col, _)| (col.offset, col.address));
            let (primary, mangled_name) = group[0].clone();
            let Some(name) = self.type_name(descriptor, &mut names) else {
                continue;
            };
            let bases = self.read_msvc_bases(&primary, &mut names);
            classes.push(CppClassInfo {
                name,
                mangled_name,
                vtable_address: None,
                base_classes: bases
                    .iter()
                    .filter(|b| b.direct)
                    .map(|b| b.type_descriptor)
                    .collect(),
                type_info_address: primary.address,
                type_descriptor: descriptor,
                cols: group
                    .iter()
                    .map(|(col, _)| MsvcColRef {
                        address: col.address,
                        offset: col.offset,
                    })
                    .collect(),
                bases,
                vtables: Vec::new(),
            });
        }
        self.attach_msvc_vtables(&mut classes);
        classes
    }

    /// Complete Object Locator addresses, from `??_R4` symbols when the image
    /// has them and otherwise from a structural scan of the data sections.
    fn find_msvc_cols(&self) -> BTreeMap<u64, String> {
        let mut cols = BTreeMap::new();
        for (addr, name) in self
            .binary
            .iat_symbols
            .iter()
            .chain(self.binary.global_symbols.iter())
        {
            if name.starts_with("??_R4") {
                cols.entry(*addr).or_insert_with(|| name.clone());
            }
        }
        // The scan runs even when some `??_R4` symbols exist: a partial symbol
        // set (a stripped PDB, a few exports) must not hide the classes it
        // does not name. A locator found both ways keeps its symbol name.
        let image_base = self.binary.image_base;
        let max_va = self
            .binary
            .sections
            .iter()
            .map(|s| s.virtual_address.saturating_add(s.virtual_size))
            .max()
            .unwrap_or(0);
        let max_rva = max_va.saturating_sub(image_base) as u32;

        for section in &self.binary.sections {
            if section.name != ".rdata" && section.name != ".data" {
                continue;
            }
            let Some(data) = self
                .binary
                .view_bytes(section.virtual_address, section.virtual_size as usize)
            else {
                continue;
            };
            // A locator is 20 bytes (24 on x64); anything shorter cannot hold one.
            if data.len() < 24 {
                continue;
            }
            let word = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
            for i in (0..=data.len() - 24).step_by(4) {
                let signature = word(i);
                if signature > 1 {
                    continue;
                }
                let (offset, cd_offset) = (word(i + 4), word(i + 8));
                let (td_val, chd_val) = (word(i + 12), word(i + 16));
                // Offsets into an object are small.
                if offset > 0x10_0000 || cd_offset > 0x10_0000 {
                    continue;
                }
                let in_image = if signature == 1 {
                    // x64: both are RVAs
                    td_val > 0 && td_val < max_rva && chd_val > 0 && chd_val < max_rva
                } else {
                    // x86: both are absolute VAs
                    let (td, chd) = (td_val as u64, chd_val as u64);
                    td > image_base && td < max_va && chd > image_base && chd < max_va
                };
                if !in_image {
                    continue;
                }
                let addr = section.virtual_address + i as u64;
                // The scan is only a candidate generator: `read_msvc_col` and
                // the type-descriptor name check in `analyze_msvc_classes`
                // decide which candidates are classes.
                if self.read_msvc_col(addr).is_some() {
                    cols.entry(addr)
                        .or_insert_with(|| format!("??_R4_auto_{addr:x}"));
                }
            }
        }
        cols
    }

    /// Resolve an MSVC RTTI pointer field: an RVA in a 64-bit image (the COL
    /// signature is 1 there), an absolute address otherwise.
    fn msvc_ref(&self, raw: u32) -> u64 {
        if self.binary.is_64bit {
            self.binary.image_base.wrapping_add(u64::from(raw))
        } else {
            u64::from(raw)
        }
    }

    /// Read one Complete Object Locator. `None` when the bytes are not
    /// readable or the signature does not match the image's bitness (0 on a
    /// 32-bit image, 1 on a 64-bit one).
    fn read_msvc_col(&self, addr: u64) -> Option<MsvcCol> {
        // A 64-bit locator ends with `pSelf`, its own RVA.
        let raw = self
            .binary
            .view_bytes_exact(addr, if self.binary.is_64bit { 24 } else { 20 })?;
        let word = |at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
        if (word(0) == 1) != self.binary.is_64bit || word(0) > 1 {
            return None;
        }
        if self.binary.is_64bit && u64::from(word(20)) != addr.wrapping_sub(self.binary.image_base)
        {
            return None;
        }
        Some(MsvcCol {
            address: addr,
            offset: word(4),
            type_descriptor: self.msvc_ref(word(12)),
            hierarchy: self.msvc_ref(word(16)),
        })
    }

    /// The name stored in a type descriptor (`.?AVFoo@@`), demangled. `None`
    /// when it is not a class/struct/union descriptor name: every real class
    /// descriptor starts with `.?A`, which is what keeps a COL-shaped run of
    /// bytes in unrelated data from becoming a class.
    fn type_name(
        &self,
        descriptor: u64,
        cache: &mut HashMap<u64, Option<String>>,
    ) -> Option<String> {
        if let Some(hit) = cache.get(&descriptor) {
            return hit.clone();
        }
        let found = self.read_type_name(descriptor);
        cache.insert(descriptor, found.clone());
        found
    }

    fn read_type_name(&self, descriptor: u64) -> Option<String> {
        // `type_info` is a vptr, a spare pointer, then the NUL-terminated name.
        let name_at = descriptor.checked_add(if self.binary.is_64bit { 16 } else { 8 })?;
        let bytes = self.binary.view_bytes(name_at, MSVC_MAX_TYPE_NAME)?;
        let len = bytes.iter().position(|&b| b == 0)?;
        let raw = &bytes[..len];
        if raw.len() < 5 || !raw.starts_with(b".?A") || !raw.iter().all(u8::is_ascii_graphic) {
            return None;
        }
        Some(demangle_type_descriptor_name(&String::from_utf8_lossy(raw)))
    }

    /// The base classes the class hierarchy descriptor (`??_R3`) lists,
    /// through its base class array (`??_R2`), minus the class itself.
    ///
    /// Empty when the descriptor does not read cleanly or its first array
    /// entry is not the class: a corrupt hierarchy is reported as unknown
    /// instead of as a partial list that would pass for the full one.
    fn read_msvc_bases(
        &self,
        col: &MsvcCol,
        names: &mut HashMap<u64, Option<String>>,
    ) -> Vec<InferredBase> {
        let Some(chd) = self.binary.view_bytes_exact(col.hierarchy, 16) else {
            return Vec::new();
        };
        let word =
            |bytes: &[u8], at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let count = word(chd, 8) as usize;
        let array_at = self.msvc_ref(word(chd, 12));
        if count == 0 || count > MSVC_MAX_BASES {
            return Vec::new();
        }
        let Some(array) = self.binary.view_bytes_exact(array_at, count * 4) else {
            return Vec::new();
        };

        struct Descriptor {
            td: u64,
            contained: u32,
            mdisp: i32,
            pdisp: i32,
            vdisp: i32,
            attributes: u32,
        }
        let mut entries = Vec::with_capacity(count);
        for slot in 0..count {
            let at = self.msvc_ref(word(array, slot * 4));
            let Some(bcd) = self.binary.view_bytes_exact(at, 24) else {
                return Vec::new();
            };
            entries.push(Descriptor {
                td: self.msvc_ref(word(bcd, 0)),
                contained: word(bcd, 4),
                mdisp: word(bcd, 8) as i32,
                pdisp: word(bcd, 12) as i32,
                vdisp: word(bcd, 16) as i32,
                attributes: word(bcd, 20),
            });
        }
        if entries[0].td != col.type_descriptor {
            return Vec::new();
        }

        // The array is the class followed by every ancestor, depth first. An
        // entry's `contained` count says how many of the following entries
        // are its own ancestors, so skipping them leaves the direct bases.
        let mut direct = vec![false; count];
        let mut next = 1usize;
        while next < count {
            direct[next] = true;
            next = next.saturating_add(1 + entries[next].contained as usize);
        }

        entries
            .iter()
            .enumerate()
            .skip(1)
            .map(|(index, d)| InferredBase {
                name: self
                    .type_name(d.td, names)
                    .unwrap_or_else(|| format!("base@0x{:X}", d.td)),
                type_descriptor: d.td,
                member_displacement: d.mdisp,
                vbtable_displacement: d.pdisp,
                vbtable_offset: d.vdisp,
                num_contained_bases: d.contained,
                attributes: d.attributes,
                direct: direct[index],
            })
            .collect()
    }

    /// Find the vtable(s) each class owns: a vtable is the run of code
    /// pointers right after a pointer to one of the class's locators.
    fn attach_msvc_vtables(&self, classes: &mut [CppClassInfo]) {
        let all_cols: Vec<u64> = classes
            .iter()
            .flat_map(|c| c.cols.iter().map(|col| col.address))
            .collect();
        let starts = self.msvc_vtable_starts(&all_cols);
        let stop_at: HashSet<u64> = all_cols.iter().copied().collect();
        for class in classes {
            let mut vtables = Vec::new();
            for col in &class.cols {
                for &start in starts.get(&col.address).into_iter().flatten() {
                    let entries = self.sweep_vtable_slots(start, &stop_at);
                    // No entry: the reference is not a vtable. A sweep that
                    // never found an end is a table of code pointers, not a
                    // vtable.
                    if entries.is_empty() || entries.len() >= MSVC_MAX_VTABLE_SLOTS {
                        continue;
                    }
                    vtables.push(InferredVtable {
                        address: start,
                        offset: col.offset,
                        col_address: col.address,
                        entries,
                    });
                }
            }
            vtables.sort_by_key(|v| (v.offset, v.address));
            class.vtable_address = vtables.iter().find(|v| v.offset == 0).map(|v| v.address);
            class.vtables = vtables;
        }
    }

    /// Parse Itanium ABI type_info object
    fn parse_itanium_type_info(&self, addr: u64) -> Result<ItaniumTypeInfo> {
        let ptr_size = if self.binary.is_64bit { 8 } else { 4 };

        let vtable_ptr = self.binary.read_ptr(addr)?;
        let name_ptr = self.binary.read_ptr(addr + ptr_size)?;

        let mut base_type_infos = Vec::new();

        // For a dynamically-linked binary, `__si_class_type_info`'s/
        // `__vmi_class_type_info`'s own vtable lives in libstdc++ (an
        // external DSO), not this binary -- so the `vtable_ptr` field just
        // read is an *unrelocated on-disk placeholder*, almost always
        // literally `0` (ELF RELA relocations carry their addend in the
        // relocation entry itself, not in-place, so the linker leaves the
        // slot's own bytes zeroed). Checked first, before any value-based
        // lookup below: `0` (or any other placeholder) can coincidentally
        // collide with an unrelated real symbol at that address -- e.g.
        // this loader's own synthetic `"ELF_HEADER"` marker at address
        // `0` -- silently masking the correct answer. The field's *slot*
        // (`addr`, this type_info's own address) is where the loader's
        // relocation table actually names the target (an `R_X86_64_64`
        // entry here, same "resolve by slot address" pattern
        // `elf/lsda.rs`'s `symbol_at` closure already uses for LSDA
        // type-table entries). Confirmed against a real dynamically-linked
        // `x86_64-linux-musl-g++` build: `relocation_symbols[addr]`
        // resolves to `"{vtable(__cxxabiv1::__vmi_class_type_info)}"`.
        let mut vt_name_found = self.binary.relocation_symbols.get(&addr).cloned();

        if vt_name_found.is_none() {
            vt_name_found = self.binary.iat_symbols.get(&vtable_ptr).cloned();
        }
        if vt_name_found.is_none() {
            vt_name_found = self.binary.global_symbols.get(&vtable_ptr).cloned();
        }

        // On Mach-O AARCH64, these might be in GOT
        if vt_name_found.is_none() {
            for (got_addr, sym_name) in &self.binary.iat_symbols {
                if *got_addr == vtable_ptr {
                    vt_name_found = Some(sym_name.clone());
                    break;
                }
            }
        }

        if let Some(vt_name) = vt_name_found {
            if vt_name.contains("__si_class_type_info") {
                let base_ti = self.binary.read_ptr(addr + 2 * ptr_size)?;
                base_type_infos.push(base_ti);
            } else if vt_name.contains("__vmi_class_type_info") {
                // __vmi_class_type_info (multiple and/or virtual inheritance):
                // base __class_type_info (vtable_ptr, name_ptr), then
                // `unsigned int flags`, `unsigned int base_count`, then
                // `base_count` `__base_class_type_info` entries, each
                // `{ __class_type_info *base_type; long offset_flags; }` --
                // a base's own type_info pointer followed by a pointer-sized
                // word packing is-virtual (bit 0) / is-public (bit 1) / byte
                // offset (bits 8+, signed -- for a virtual base this is a
                // vcall-offset into the vtable, not a direct object offset,
                // so it can be negative) into one field. Verified byte-for-
                // byte against a real `x86_64-linux-musl-g++` build (both a
                // static and a `-fPIE` binary) with a two-base non-virtual
                // diamond leg (`struct D : B, C`) and a single virtual base
                // (`struct E : virtual A`): flags/base_count/each base's
                // type_info address, and (for the virtual case) the
                // is-virtual bit and the negative vcall-offset all decoded
                // exactly as this layout predicts.
                //
                // Only the base type_info addresses are surfaced here (not
                // the offset/virtual bits) -- `CppClassInfo::base_classes`
                // is already just a flat `Vec<u64>` of base addresses, the
                // same shape `parse_msvc_col`'s MSVC-side base array already
                // produces, so this matches existing consumption without
                // inventing a richer type nothing downstream reads yet.
                let base_count = self.binary.read_u32(addr + 2 * ptr_size + 4).unwrap_or(0);
                let base_array_addr = addr + 2 * ptr_size + 8;
                let entry_size = 2 * ptr_size;
                for i in 0..u64::from(base_count) {
                    let Ok(base_ti) = self.binary.read_ptr(base_array_addr + i * entry_size) else {
                        break;
                    };
                    base_type_infos.push(base_ti);
                }
            }
        }

        Ok(ItaniumTypeInfo {
            _vtable_ptr: vtable_ptr,
            _name_ptr: name_ptr,
            base_type_infos,
        })
    }

    /// Resolves a base class's display name from its type_info address,
    /// via a direct symbol lookup, falling back to a `function_addr_index`
    /// lookup (matching the two-step fallback `parse_itanium_type_info`
    /// itself uses for the vtable-pointer-to-symbol-name lookup), and
    /// finally an unresolved `base@0x...` placeholder.
    fn resolve_base_class_name(&self, base_ti: u64) -> String {
        // Itanium: `iat_symbols`/`global_symbols` hold `demangle()`'s own
        // output (`"typeinfo for X"`), not a raw `_ZTI`/`__ZTI` mangled
        // string -- see `analyze_itanium_classes`'s doc comment.
        for table in [&self.binary.iat_symbols, &self.binary.global_symbols] {
            if let Some(name) = table.get(&base_ti) {
                if let Some(class_name) = name.strip_prefix("typeinfo for ") {
                    return class_name.to_string();
                } else if name.starts_with("??_R0") || name.starts_with(".?AV") {
                    return msvc_demangler::demangle(
                        name,
                        msvc_demangler::DemangleFlags::NAME_ONLY,
                    )
                    .unwrap_or_else(|_| name.clone());
                }
            }
        }
        if let Some(&idx) = self.binary.function_addr_index.get(&base_ti) {
            let sym = &self.binary.functions[idx];
            if let Some(class_name) = sym.name.strip_prefix("typeinfo for ") {
                return class_name.to_string();
            } else if sym.name.starts_with("??_R0") || sym.name.starts_with(".?AV") {
                return msvc_demangler::demangle(
                    &sym.name,
                    msvc_demangler::DemangleFlags::NAME_ONLY,
                )
                .unwrap_or_else(|_| sym.name.clone());
            }
        }
        format!("base@0x{base_ti:X}")
    }

    /// One class's inferred type. Itanium classes carry only their base
    /// type_info addresses; MSVC classes also carry the vtables and the named
    /// base array recovered from RTTI.
    fn class_to_inferred(&self, c: CppClassInfo) -> InferredTypeInfo {
        let ptr_size = if self.binary.is_64bit { 8 } else { 4 };
        let mut fields = Vec::new();

        // A vptr at offset 0 for the primary vtable; one more for each other
        // vtable, at the offset its locator records.
        if c.vtables.is_empty() {
            if c.vtable_address.is_some() {
                fields.push(InferredFieldInfo {
                    name: "__vptr".to_string(),
                    type_name: "void**".to_string(),
                    offset: 0,
                    size: ptr_size,
                });
            }
        } else {
            for vtable in &c.vtables {
                fields.push(InferredFieldInfo {
                    name: if vtable.offset == 0 {
                        "__vptr".to_string()
                    } else {
                        format!("__vptr_{}", vtable.offset)
                    },
                    type_name: "void**".to_string(),
                    offset: vtable.offset,
                    size: ptr_size,
                });
            }
            fields.dedup_by(|a, b| a.offset == b.offset);
        }

        let base_names: Vec<String> = if c.bases.is_empty() {
            c.base_classes
                .iter()
                .map(|&base_ti| self.resolve_base_class_name(base_ti))
                .collect()
        } else {
            // The array is flattened; only the direct bases belong in the
            // class's own heading.
            c.bases
                .iter()
                .filter(|b| b.direct)
                .map(|b| b.name.clone())
                .collect()
        };

        InferredTypeInfo {
            name: if base_names.is_empty() {
                c.name.clone()
            } else {
                // One or more bases (single-inheritance -> exactly one;
                // multiple/virtual inheritance -> one per direct base).
                format!("{} : public {}", c.name, base_names.join(", public "))
            },
            mangled_name: c.mangled_name,
            kind: "CppClass".to_string(),
            source: "cpp_rtti".to_string(),
            fields,
            size: 0,
            metadata_address: c.type_info_address,
            vtables: c.vtables,
            bases: c.bases,
        }
    }

    pub fn to_inferred_types(&self) -> Vec<InferredTypeInfo> {
        self.analyze().types
    }

    /// Everything C++ RTTI tells us about the image, computed once: the class
    /// types, the functions that are reachable through a vtable, and a data
    /// symbol for each vtable.
    pub fn analyze(&self) -> CppAnalysis {
        let mut classes = self.analyze_itanium_classes();
        let msvc = self.analyze_msvc_classes();

        let mut vtable_functions = self.itanium_vtable_functions();
        let names = msvc_slot_names(&msvc);
        let vtable_symbols = msvc_vtable_symbols(self.binary.is_64bit, &msvc, &names.idents);
        for (&address, name) in &names.functions {
            vtable_functions.push(vtable_function(address, name.clone()));
        }

        classes.extend(msvc);
        let types = classes
            .into_iter()
            .map(|c| self.class_to_inferred(c))
            .collect();

        vtable_functions.sort_by_key(|f| f.address);
        vtable_functions.dedup_by_key(|f| f.address);
        CppAnalysis {
            types,
            vtable_functions,
            vtable_symbols,
        }
    }

    /// Index only the selected COLs, retaining section/slot order for each.
    /// This lookup is local to one discovery operation, not a program fact.
    fn msvc_vtable_starts(&self, cols: &[u64]) -> HashMap<u64, Vec<u64>> {
        let mut starts_by_col: HashMap<u64, Vec<u64>> =
            cols.iter().map(|&col| (col, Vec::new())).collect();
        if starts_by_col.is_empty() {
            return starts_by_col;
        }

        let ptr_size = if self.binary.is_64bit { 8 } else { 4 };
        for section in &self.binary.sections {
            if section.name != ".rdata" && section.name != ".data" {
                continue;
            }
            let Some(data) = self
                .binary
                .view_bytes(section.virtual_address, section.virtual_size as usize)
            else {
                continue;
            };
            let step = ptr_size as usize;
            if data.len() < step {
                continue;
            }
            for i in (0..=data.len() - step).step_by(step) {
                let value = if ptr_size == 8 {
                    u64::from_le_bytes(data[i..i + 8].try_into().unwrap())
                } else {
                    u32::from_le_bytes(data[i..i + 4].try_into().unwrap()) as u64
                };
                if let Some(starts) = starts_by_col.get_mut(&value) {
                    starts.push(section.virtual_address + i as u64 + ptr_size);
                }
            }
        }
        starts_by_col
    }

    /// Whether `ptr` points into an executable section. The first section
    /// that contains it decides, as for any other address lookup here.
    fn is_code_pointer(&self, ptr: u64) -> bool {
        self.binary
            .sections
            .iter()
            .find(|sec| ptr >= sec.virtual_address && ptr - sec.virtual_address < sec.virtual_size)
            .is_some_and(|sec| sec.is_executable)
    }

    /// The slot targets of the vtable that starts at `start`: pointers into
    /// executable sections, up to the first word that is not one. A null, a
    /// pointer to data (the next vtable's locator pointer, say) or a pointer
    /// to a known locator ends it.
    fn sweep_vtable_slots(&self, start: u64, stop_at: &HashSet<u64>) -> Vec<u64> {
        let ptr_size = if self.binary.is_64bit { 8 } else { 4 };
        let mut entries = Vec::new();
        let mut slot = start;
        while let Ok(ptr) = self.binary.read_ptr(slot) {
            if ptr == 0 || stop_at.contains(&ptr) || !self.is_code_pointer(ptr) {
                break;
            }
            entries.push(ptr);
            if entries.len() >= MSVC_MAX_VTABLE_SLOTS {
                break;
            }
            slot += ptr_size;
        }
        entries
    }

    /// Itanium vtables: `_ZTV<name>` points at the start of the vtable array,
    /// whose index 0 is offset_to_top, index 1 the typeinfo pointer and index
    /// 2 the first virtual function. Symbol names reach this analyzer
    /// demangled (`{vtable(D)}`); the raw `_ZTV`/`__ZTV` spellings are kept
    /// for a name that arrives as it was read. Matching only `__ZTV` found no
    /// vtable on any ELF.
    fn itanium_vtable_functions(&self) -> Vec<crate::loader::types::FunctionInfo> {
        fn is_itanium_vtable_symbol(name: &str) -> bool {
            (name.starts_with("{vtable(") && name.ends_with(")}"))
                || name.starts_with("_ZTV")
                || name.starts_with("__ZTV")
        }
        let ptr_size = if self.binary.is_64bit { 8 } else { 4 };
        let mut itanium_vtables = Vec::new();
        for (addr, name) in &self.binary.iat_symbols {
            if is_itanium_vtable_symbol(name) {
                itanium_vtables.push(*addr);
            }
        }
        for func in &self.binary.functions {
            if is_itanium_vtable_symbol(&func.name) {
                itanium_vtables.push(func.address);
            }
        }
        for (addr, name) in &self.binary.global_symbols {
            if is_itanium_vtable_symbol(name) {
                itanium_vtables.push(*addr);
            }
        }
        itanium_vtables.sort_unstable();
        itanium_vtables.dedup();

        let no_stop = HashSet::new();
        let mut functions = Vec::new();
        for vt_addr in itanium_vtables {
            for ptr in self.sweep_vtable_slots_unbounded(vt_addr + 2 * ptr_size, &no_stop) {
                functions.push(vtable_function(ptr, format!("vfunc_{ptr:x}")));
            }
        }
        functions
    }

    /// [`sweep_vtable_slots`](Self::sweep_vtable_slots) without the MSVC
    /// length cap, which exists to reject a table that never ended.
    fn sweep_vtable_slots_unbounded(&self, start: u64, stop_at: &HashSet<u64>) -> Vec<u64> {
        let ptr_size = if self.binary.is_64bit { 8 } else { 4 };
        let mut entries = Vec::new();
        let mut slot = start;
        while let Ok(ptr) = self.binary.read_ptr(slot) {
            if ptr == 0 || stop_at.contains(&ptr) || !self.is_code_pointer(ptr) {
                break;
            }
            entries.push(ptr);
            slot += ptr_size;
        }
        entries
    }

    /// Functions reachable through a vtable. Kept for callers that want only
    /// these; the loader uses [`analyze`](Self::analyze).
    pub fn discover_vtable_functions(&self) -> Vec<crate::loader::types::FunctionInfo> {
        self.analyze().vtable_functions
    }
}

/// What the C++ RTTI analysis recovered from one image.
pub struct CppAnalysis {
    /// One type per class.
    pub types: Vec<InferredTypeInfo>,
    /// Functions that appear as vtable slots, already named.
    pub vtable_functions: Vec<crate::loader::types::FunctionInfo>,
    /// One data symbol per MSVC vtable.
    pub vtable_symbols: Vec<VtableSymbol>,
}

/// A name for the first slot of a vtable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtableSymbol {
    pub address: u64,
    pub name: String,
    /// Bytes the table spans.
    pub size: u64,
}

fn vtable_function(address: u64, name: String) -> crate::loader::types::FunctionInfo {
    crate::loader::types::FunctionInfo {
        address,
        name,
        size: 0,
        is_export: false,
        is_import: false,
        origin: Some("cpp_rtti".to_string()),
        kind: Some("vtable".to_string()),
        ..Default::default()
    }
}

/// Names chosen for the MSVC vtable functions.
struct MsvcSlotNames {
    /// Identifier each class is named by, in `classes` order.
    idents: Vec<String>,
    /// Every function that is a slot of some vtable, with its name.
    functions: BTreeMap<u64, String>,
}

/// A class name usable inside a function name: the demangled name with every
/// character a C identifier cannot hold folded into `_`, keeping `::`.
fn cpp_identifier(display: &str) -> String {
    let chars: Vec<char> = display.chars().collect();
    let mut out = String::with_capacity(display.len());
    for (i, &c) in chars.iter().enumerate() {
        let part_of_scope =
            c == ':' && (chars.get(i + 1) == Some(&':') || (i > 0 && chars[i - 1] == ':'));
        out.push(if c.is_ascii_alphanumeric() || c == '_' || part_of_scope {
            c
        } else {
            '_'
        });
    }
    while out.contains("__") {
        out = out.replace("__", "_");
    }
    out = out.replace("_::", "::").replace("::_", "::");
    out.trim_matches(|c| c == '_' || c == ':').to_string()
}

/// Name every vtable slot function.
///
/// A function gets `Class::vfuncN` only when that is true of it: it sits in
/// slot N of the primary (offset 0) vtable of exactly one class, or of a set
/// of classes in which one is a base of all the others (a derived class that
/// does not override inherits its base's slot, so the base is the owner).
/// Anything else -- a function shared by unrelated classes, one that sits in
/// different slots, one reachable only through a secondary vtable -- keeps the
/// neutral `vfunc_<address>`, because naming it after one class would be a
/// guess.
fn msvc_slot_names(classes: &[CppClassInfo]) -> MsvcSlotNames {
    // Distinct identifiers, deterministic in class order.
    let mut used: HashMap<String, u64> = HashMap::new();
    let mut idents = Vec::with_capacity(classes.len());
    for class in classes {
        let mut ident = cpp_identifier(&class.name);
        if ident.is_empty() {
            ident = format!("class_{:x}", class.type_descriptor);
        }
        if used
            .get(&ident)
            .is_some_and(|&owner| owner != class.type_descriptor)
        {
            ident = format!("{ident}_{:x}", class.type_descriptor);
        }
        used.insert(ident.clone(), class.type_descriptor);
        idents.push(ident);
    }

    let mut owners: BTreeMap<u64, Vec<(usize, usize)>> = BTreeMap::new();
    let mut functions: BTreeMap<u64, String> = BTreeMap::new();
    for (index, class) in classes.iter().enumerate() {
        for vtable in &class.vtables {
            for &function in &vtable.entries {
                functions
                    .entry(function)
                    .or_insert_with(|| format!("vfunc_{function:x}"));
            }
        }
        if let Some(primary) = class.vtables.iter().find(|v| v.offset == 0) {
            for (slot, &function) in primary.entries.iter().enumerate() {
                owners.entry(function).or_default().push((index, slot));
            }
        }
    }

    for (function, claims) in owners {
        let slot = claims[0].1;
        if claims.iter().any(|&(_, s)| s != slot) {
            continue;
        }
        let mut candidates: Vec<usize> = claims.iter().map(|&(c, _)| c).collect();
        candidates.sort_unstable();
        candidates.dedup();
        let owner = candidates.iter().copied().find(|&root| {
            candidates.iter().all(|&other| {
                other == root
                    || classes[other]
                        .bases
                        .iter()
                        .any(|b| b.type_descriptor == classes[root].type_descriptor)
            })
        });
        if let Some(owner) = owner {
            functions.insert(function, format!("{}::vfunc{slot}", idents[owner]));
        }
    }
    MsvcSlotNames { idents, functions }
}

/// A data symbol per MSVC vtable: `Class::vftable` for the primary one and
/// `Class::vftable_<offset>` for one that serves a sub-object.
fn msvc_vtable_symbols(
    is_64bit: bool,
    classes: &[CppClassInfo],
    idents: &[String],
) -> Vec<VtableSymbol> {
    let width = if is_64bit { 8 } else { 4 };
    let mut symbols = Vec::new();
    for (class, ident) in classes.iter().zip(idents) {
        let mut previous_offset = None;
        for vtable in &class.vtables {
            let mut name = if vtable.offset == 0 {
                format!("{ident}::vftable")
            } else {
                format!("{ident}::vftable_{}", vtable.offset)
            };
            // A second vtable at the same offset is distinguished by address.
            if previous_offset == Some(vtable.offset) {
                name = format!("{name}_{:x}", vtable.address);
            }
            previous_offset = Some(vtable.offset);
            symbols.push(VtableSymbol {
                address: vtable.address,
                name,
                size: vtable.entries.len() as u64 * width,
            });
        }
    }
    symbols.sort_by_key(|s| s.address);
    symbols
}

/// `.?AVFoo@@` is how a type descriptor spells the type `Foo`. The demangler
/// only knows whole symbols, so the name is wrapped as the `??_R0` symbol that
/// carries such a descriptor and the wrapper's own words are dropped from the
/// result. The raw spelling is kept when that fails.
fn demangle_type_descriptor_name(raw: &str) -> String {
    let symbol = format!("??_R0{}@8", &raw[1..]);
    let demangled = msvc_demangler::demangle(&symbol, msvc_demangler::DemangleFlags::llvm())
        .ok()
        .and_then(|text| {
            text.strip_suffix("::`RTTI Type Descriptor'")
                .map(str::to_string)
        })
        .map(|text| {
            ["class ", "struct ", "union "]
                .iter()
                .find_map(|kw| text.strip_prefix(kw))
                .map(str::to_string)
                .unwrap_or(text)
        });
    demangled.unwrap_or_else(|| raw.to_string())
}

struct ItaniumTypeInfo {
    _vtable_ptr: u64,
    _name_ptr: u64,
    base_type_infos: Vec<u64>,
}

/// A Complete Object Locator, with its pointers resolved to addresses.
#[derive(Debug, Clone)]
struct MsvcCol {
    address: u64,
    /// Offset of the vtable's vptr inside the complete object.
    offset: u32,
    type_descriptor: u64,
    hierarchy: u64,
}

/// Longest type-descriptor name read; MSVC template names run long, but not
/// this long.
const MSVC_MAX_TYPE_NAME: usize = 4096;
/// Most entries accepted in a class hierarchy's base array.
const MSVC_MAX_BASES: usize = 4096;
/// A vtable this long is a table of code pointers, not a vtable.
const MSVC_MAX_VTABLE_SLOTS: usize = 1 << 14;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    use pdb::FallibleIterator;

    fn section(name: &str, va: u64, offset: u64, file_size: u64, size: u64) -> SectionInfo {
        SectionInfo {
            name: name.into(),
            virtual_address: va,
            virtual_size: size,
            file_offset: offset,
            file_size,
            is_executable: name == ".text",
            is_readable: true,
            is_writable: name == ".data",
        }
    }

    fn class(col: u64) -> CppClassInfo {
        CppClassInfo {
            name: "fixture".into(),
            mangled_name: "fixture".into(),
            vtable_address: None,
            base_classes: Vec::new(),
            type_info_address: col,
            type_descriptor: 0,
            cols: Vec::new(),
            bases: Vec::new(),
            vtables: Vec::new(),
        }
    }

    fn put_ptr(data: &mut [u8], offset: usize, value: u64, width: usize) {
        data[offset..offset + width].copy_from_slice(&value.to_le_bytes()[..width]);
    }

    // The old per-class traversal, kept only as a mechanical equivalence oracle.
    fn legacy_msvc_starts(binary: &LoadedBinary, classes: &[CppClassInfo]) -> Vec<Vec<u64>> {
        let width = if binary.is_64bit { 8 } else { 4 };
        classes
            .iter()
            .map(|class| {
                let mut starts = Vec::new();
                for section in &binary.sections {
                    if section.name != ".rdata" && section.name != ".data" {
                        continue;
                    }
                    let Some(data) =
                        binary.view_bytes(section.virtual_address, section.virtual_size as usize)
                    else {
                        continue;
                    };
                    if data.len() < width {
                        continue;
                    }
                    for i in (0..=data.len() - width).step_by(width) {
                        let value = if width == 8 {
                            u64::from_le_bytes(data[i..i + 8].try_into().unwrap())
                        } else {
                            u32::from_le_bytes(data[i..i + 4].try_into().unwrap()) as u64
                        };
                        if value == class.type_info_address {
                            starts.push(section.virtual_address + i as u64 + width as u64);
                        }
                    }
                }
                starts
            })
            .collect()
    }

    #[test]
    fn msvc_vtable_index_preserves_class_section_slot_and_duplicate_order() {
        for width in [4, 8] {
            let col_a = if width == 8 {
                0x1234_5678_abcd_0101
            } else {
                0xabcd_0101
            };
            let col_b = col_a + 0x100;
            let mut data = vec![0xcc; 512];
            for (offset, value) in [
                (0, col_a),
                (width * 2, col_b),
                (width * 4, col_a),
                (width * 6 + 1, col_b), // unaligned decoy
                (128, col_b),
                (128 + 64 - width, col_a),
                (320, col_a), // ignored section
            ] {
                put_ptr(&mut data, offset, value, width);
            }
            let binary = LoadedBinaryBuilder::new("slots.bin".into(), DataBuffer::Heap(data))
                .is_64bit(width == 8)
                .add_sections([
                    section(".rdata", 0x1000, 0, (8 * width - 1) as u64, 128),
                    section(".data", 0x2000, 128, 64, 64),
                    section(".text", 0x3000, 256, 64, 64),
                    section("ignored", 0x4000, 320, 64, 64),
                    section(".rdata", 0x5000, 900, 64, 64), // outside file
                    section(".data", 0x6000, 400, width as u64 - 1, 64),
                ])
                .build()
                .unwrap();
            let classes = [class(col_b), class(col_a), class(col_a), class(0xfeed)];
            let expected = legacy_msvc_starts(&binary, &classes);
            let cols: Vec<u64> = classes.iter().map(|c| c.type_info_address).collect();
            let index = CppAnalyzer::new(&binary).msvc_vtable_starts(&cols);
            let actual: Vec<_> = classes
                .iter()
                .map(|c| index[&c.type_info_address].clone())
                .collect();
            assert_eq!(actual, expected);
            assert_eq!(index.len(), 3);
            assert_eq!(
                actual[0],
                [0x1000 + 3 * width as u64, 0x2000 + width as u64]
            );
            assert_eq!(actual[1], actual[2]);
            assert_eq!(actual[1].len(), 3);
            assert!(actual[3].is_empty());
            assert!(CppAnalyzer::new(&binary).msvc_vtable_starts(&[]).is_empty());
        }
    }

    #[test]
    fn msvc_vtable_index_reaches_the_unchanged_payload_sweep() {
        for width in [4, 8] {
            let base = if width == 8 { 0x1_4000_0000 } else { 0x40_0000 };
            let rdata = base + 0x1000;
            let code = base + 0x3000;
            let col_a = rdata + 0x100;
            let col_b = rdata + 0x120;
            let mut data = vec![0; 0x700];
            for (offset, value) in [
                (0, col_a),
                (width, code),
                (2 * width, code + 0x10),
                (0x40, col_b),
                (0x40 + width, code + 0x20),
                (0x40 + 2 * width, base + 0x2000), // non-executable stop
                (0x80, col_a),
                (0x80 + width, code + 0x10), // duplicate
                (0x500, col_b),
                (0x500 + width, code + 0x30),
                (0x500 + 2 * width, u64::MAX), // unmapped stop
                (0x540, col_a),
                (0x540 + width, code + 0xf8),
                (0x540 + 2 * width, code + 0x100), // section end
                (0x500 - width, col_a),            // no mapped payload after this slot
            ] {
                put_ptr(&mut data, offset, value, width);
            }
            for (col, td, chd, name) in [
                (0x100, 0x200, 0x300, b".?AVFirst@@\0".as_slice()),
                (0x120, 0x240, 0x320, b".?AVSecond@@\0".as_slice()),
            ] {
                data[col..col + 4].copy_from_slice(&u32::from(width == 8).to_le_bytes());
                let relative_base = if width == 8 { 0 } else { base };
                put_ptr(&mut data, col + 12, relative_base + 0x1000 + td as u64, 4);
                put_ptr(&mut data, col + 16, relative_base + 0x1000 + chd as u64, 4);
                if width == 8 {
                    put_ptr(&mut data, col + 20, 0x1000 + col as u64, 4); // pSelf
                }
                let start = td + 2 * width;
                data[start..start + name.len()].copy_from_slice(name);
            }
            let mut binary = LoadedBinaryBuilder::new("rtti.bin".into(), DataBuffer::Heap(data))
                .image_base(base)
                .format("PE")
                .is_64bit(width == 8)
                .add_sections([
                    section(".rdata", rdata, 0, 0x500, 0x500),
                    section(".data", base + 0x2000, 0x500, 0x100, 0x100),
                    section(".text", code, 0x600, 0x100, 0x100),
                ])
                .build()
                .unwrap();
            binary.global_symbols.insert(col_a, "??_R4First".into());
            binary.global_symbols.insert(col_b, "??_R4Second".into());
            let analyzer = CppAnalyzer::new(&binary);
            assert_eq!(analyzer.analyze_msvc_classes().len(), 2);
            let found = analyzer.discover_vtable_functions();
            assert_eq!(
                found.iter().map(|f| f.address).collect::<Vec<_>>(),
                [code, code + 0x10, code + 0x20, code + 0x30, code + 0xf8]
            );
            for function in found {
                // Slots 0 and 1 of the first (primary) vtable of each class
                // are named after it; every other slot has no single owner
                // the vtable proves, and keeps the neutral name.
                let expected = match function.address - code {
                    0x00 => "First::vfunc0".to_string(),
                    0x10 => "First::vfunc1".to_string(),
                    0x20 => "Second::vfunc0".to_string(),
                    _ => format!("vfunc_{:x}", function.address),
                };
                assert_eq!(function.name, expected);
                assert_eq!(function.origin.as_deref(), Some("cpp_rtti"));
                assert_eq!(function.kind.as_deref(), Some("vtable"));
                assert_eq!(function.size, 0);
                assert!(!function.is_import && !function.is_export && !function.is_thunk_like);
                assert!(function.source_section.is_none() && function.thunk_target.is_none());
            }
        }
    }

    /// Real `x86_64-linux-musl-g++`-compiled (`-fPIE`) fixture:
    /// `struct D : public B, public C` (two-base, non-virtual multiple
    /// inheritance -- a "non-diamond repeat" of `A` via both `B` and `C`)
    /// and `struct E : public virtual A` (single virtual base). Both use
    /// `__vmi_class_type_info`, not `__si_class_type_info` -- `D` because
    /// it has more than one base, `E` because its one base is virtual.
    /// Addresses cross-checked against `nm`/`objdump -s` byte-for-byte
    /// before trusting this test (see `parse_itanium_type_info`'s doc
    /// comment on the `__vmi_class_type_info` branch for the full layout
    /// derivation).
    #[test]
    fn analyze_itanium_classes_resolves_vmi_multiple_and_virtual_bases() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/x64_dyn_vmi_rtti_test.elf");
        let binary = LoadedBinary::from_file(&path).expect("load VMI RTTI test ELF");
        let analyzer = CppAnalyzer::new(&binary);
        let classes = analyzer.analyze_itanium_classes();

        let d = classes
            .iter()
            .find(|c| c.name == "D")
            .unwrap_or_else(|| panic!("no class D in {classes:#x?}"));
        // B @ 0x2d88, C @ 0x2d70, in declaration order.
        assert_eq!(d.base_classes, vec![0x2d88, 0x2d70]);

        let e = classes
            .iter()
            .find(|c| c.name == "E")
            .unwrap_or_else(|| panic!("no class E in {classes:#x?}"));
        // A @ 0x2da0, via a single *virtual* base -- still a VMI type_info
        // (base_count == 1 doesn't imply __si_class_type_info once the
        // base is virtual), and its address must still be captured even
        // though the virtual/offset bits in `offset_flags` aren't decoded.
        assert_eq!(e.base_classes, vec![0x2da0]);

        // B/C : public A -- plain (non-virtual, single-base)
        // __si_class_type_info, confirming the pre-existing SI path still
        // resolves correctly through the same rewritten discovery loop
        // and the relocation-symbols-first `vt_name_found` lookup.
        let b = classes
            .iter()
            .find(|c| c.name == "B")
            .unwrap_or_else(|| panic!("no class B in {classes:#x?}"));
        assert_eq!(b.base_classes, vec![0x2da0]);
    }

    #[test]
    fn to_inferred_types_names_all_vmi_bases_not_just_the_first() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/x64_dyn_vmi_rtti_test.elf");
        let binary = LoadedBinary::from_file(&path).expect("load VMI RTTI test ELF");
        let analyzer = CppAnalyzer::new(&binary);
        let inferred = analyzer.to_inferred_types();

        let d = inferred
            .iter()
            .find(|t| t.name.starts_with("D "))
            .unwrap_or_else(|| panic!("no D entry in {inferred:#x?}"));
        assert_eq!(d.name, "D : public B, public C");
    }
    /// The Itanium sweep matched the raw `__ZTV` prefix, but every symbol name
    /// is demangled before this analyzer sees it (`{vtable(D)}`), so on a real
    /// ELF it found no vtable and no virtual function. `analyze_itanium_classes`
    /// was fixed the same way and is the positive control: it does see the
    /// classes in the same binary.
    #[test]
    fn discover_vtable_functions_finds_the_virtual_functions_of_a_real_elf() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/x64_dyn_vmi_rtti_test.elf");
        let binary = LoadedBinary::from_file(&path).expect("load RTTI test ELF");
        let analyzer = CppAnalyzer::new(&binary);
        assert!(
            !analyzer.analyze_itanium_classes().is_empty(),
            "control: the classes themselves are found"
        );
        let found = analyzer.discover_vtable_functions();
        assert!(!found.is_empty(), "no virtual function discovered");
        for function in &found {
            assert_eq!(function.origin.as_deref(), Some("cpp_rtti"));
            assert_eq!(function.kind.as_deref(), Some("vtable"));
            assert!(
                binary.sections.iter().any(|s| s.is_executable
                    && function.address >= s.virtual_address
                    && function.address < s.virtual_address + s.virtual_size),
                "0x{:x} is not in an executable section",
                function.address
            );
        }
    }

    // ---------------------------------------------------------------------
    // Hand-built MSVC RTTI image, x86-32 and x86-64 layout.
    //
    //   A            one vtable, two slots
    //   B            one vtable, one slot
    //   C : A, B     two locators: offset 0 (inherits A's slot 0, overrides
    //                slot 1) and offset 8 (the B sub-object)
    //   D : C        inherits C's slots; C's own bases are indirect for D
    //   Decoy        a well-formed class that no vtable points at, plus a
    //                stray pointer to its locator followed by data
    //   (junk)       a locator-shaped record whose type descriptor is not an
    //                RTTI name
    // ---------------------------------------------------------------------

    struct RttiFixture {
        binary: LoadedBinary,
        code: u64,
        rdata: u64,
    }

    const FIXTURE_CLASSES: [(&str, usize); 5] =
        [("A", 1), ("B", 1), ("C", 3), ("D", 4), ("Decoy", 1)];

    fn rtti_fixture(width: usize) -> RttiFixture {
        rtti_fixture_patched(width, |_| {})
    }

    /// The fixture, with `patch` applied to the `.rdata` bytes first.
    fn rtti_fixture_patched(width: usize, patch: impl FnOnce(&mut Vec<u8>)) -> RttiFixture {
        let base: u64 = if width == 8 { 0x1_4000_0000 } else { 0x40_0000 };
        let rdata = base + 0x1000;
        let code = base + 0x3000;
        let mut data = vec![0u8; 0x1000];
        let is64 = width == 8;
        // A pointer-sized field inside RTTI records: an RVA on x64.
        let rtti_ref = |off: u64| -> u32 {
            if is64 {
                (0x1000 + off) as u32
            } else {
                (rdata + off) as u32
            }
        };
        let put32 = |data: &mut Vec<u8>, at: u64, v: u32| {
            data[at as usize..at as usize + 4].copy_from_slice(&v.to_le_bytes());
        };

        // Type descriptors at 0x100 + 0x40 * k.
        let td = |k: usize| 0x100 + 0x40 * k as u64;
        for (k, (name, _)) in FIXTURE_CLASSES.iter().enumerate() {
            let at = td(k) as usize + 2 * width;
            let raw = format!(".?AV{name}@@\0");
            data[at..at + raw.len()].copy_from_slice(raw.as_bytes());
        }
        // The junk descriptor, index 5: not an RTTI name.
        let junk_td = td(5);
        let junk = b"plain_text\0";
        let at = junk_td as usize + 2 * width;
        data[at..at + junk.len()].copy_from_slice(junk);

        // Hierarchies at 0x400 + 0x100 * k: header, array at +0x20, descriptors at +0x40.
        let chd = |k: usize| 0x400 + 0x100 * k as u64;
        let bcd = |k: usize, i: usize| chd(k) + 0x40 + 0x20 * i as u64;
        // (class, [(base class, contained bases, member displacement)])
        let hierarchy: [(usize, u32, Vec<(usize, u32, i32)>); 5] = [
            (0, 0, vec![]),
            (1, 0, vec![]),
            (2, 2, vec![(0, 0, 0), (1, 0, 8)]),
            (3, 3, vec![(2, 2, 0), (0, 0, 0), (1, 0, 8)]),
            (4, 0, vec![]),
        ];
        for (k, self_contained, bases) in &hierarchy {
            let k = *k;
            put32(&mut data, chd(k) + 8, 1 + bases.len() as u32);
            put32(&mut data, chd(k) + 12, rtti_ref(chd(k) + 0x20));
            let mut entries = vec![(k, *self_contained, 0)];
            entries.extend(bases.iter().copied());
            for (i, (class, contained, mdisp)) in entries.into_iter().enumerate() {
                put32(&mut data, chd(k) + 0x20 + 4 * i as u64, rtti_ref(bcd(k, i)));
                put32(&mut data, bcd(k, i), rtti_ref(td(class)));
                put32(&mut data, bcd(k, i) + 4, contained);
                put32(&mut data, bcd(k, i) + 8, mdisp as u32);
                put32(&mut data, bcd(k, i) + 12, u32::MAX); // pdisp = -1
            }
        }

        // Locators at 0xa00 + 0x20 * n: (class, offset).
        let cols = [(0, 0u32), (1, 0), (2, 0), (2, 8), (3, 0), (4, 0), (5, 0)];
        let col = |n: usize| 0xa00 + 0x20 * n as u64;
        for (n, (class, offset)) in cols.iter().enumerate() {
            put32(&mut data, col(n), u32::from(is64));
            put32(&mut data, col(n) + 4, *offset);
            put32(&mut data, col(n) + 12, rtti_ref(td(*class)));
            let hier = if *class == 5 { 4 } else { *class };
            put32(&mut data, col(n) + 16, rtti_ref(chd(hier)));
            if is64 {
                put32(&mut data, col(n) + 20, rtti_ref(col(n)));
            }
        }

        // Vtables from 0xc00: each is [locator pointer][slots...], back to back.
        let w = width as u64;
        let mut cursor = 0xc00u64;
        for (n, slots) in [
            (0usize, vec![0x00u64, 0x10]), // A
            (1, vec![0x20]),               // B
            (2, vec![0x00, 0x50]),         // C primary
            (3, vec![0x60, 0x20]),         // C at offset 8
            (4, vec![0x00, 0x50]),         // D
        ] {
            put_ptr(&mut data, cursor as usize, rdata + col(n), width);
            for (i, slot) in slots.iter().enumerate() {
                put_ptr(
                    &mut data,
                    (cursor + w * (1 + i as u64)) as usize,
                    code + slot,
                    width,
                );
            }
            cursor += w * (1 + slots.len() as u64);
        }
        // Negative controls: a pointer to Decoy's locator followed by data,
        // and a pointer to the junk locator followed by code (it is no class).
        put_ptr(&mut data, cursor as usize, rdata + col(5), width);
        put_ptr(&mut data, (cursor + w) as usize, rdata + 0x100, width);
        cursor += 2 * w;
        put_ptr(&mut data, cursor as usize, rdata + col(6), width);
        put_ptr(&mut data, (cursor + w) as usize, code + 0x70, width);

        patch(&mut data);
        let binary = LoadedBinaryBuilder::new("rtti.bin".into(), DataBuffer::Heap(data))
            .image_base(base)
            .format("PE")
            .is_64bit(is64)
            .add_sections([
                section(".rdata", rdata, 0, 0x1000, 0x1000),
                section(".text", code, 0x1000, 0, 0x100),
            ])
            .build()
            .unwrap();
        RttiFixture {
            binary,
            code,
            rdata,
        }
    }

    fn type_named<'t>(types: &'t [InferredTypeInfo], name: &str) -> &'t InferredTypeInfo {
        types
            .iter()
            .find(|t| t.name == name || t.name.starts_with(&format!("{name} :")))
            .unwrap_or_else(|| {
                panic!(
                    "no type {name} in {:#?}",
                    types.iter().map(|t| &t.name).collect::<Vec<_>>()
                )
            })
    }

    /// The base class array is untrusted input: a hierarchy that does not
    /// read cleanly is reported as unknown (no bases), never as a partial
    /// list that would pass for the full one.
    #[test]
    fn msvc_rtti_rejects_a_hierarchy_that_does_not_read_cleanly() {
        // C's class hierarchy descriptor in the fixture, and its array.
        const CHD: usize = 0x600;
        const ARRAY: usize = CHD + 0x20;
        for width in [4, 8] {
            let base: u32 = if width == 8 { 0x1000 } else { 0x40_1000 };
            // Type descriptor of B, at 0x140.
            let other_td = base + 0x140;
            let cases: [(&str, usize, u32); 6] = [
                ("no entry", CHD + 8, 0),
                (
                    "more entries than the cap",
                    CHD + 8,
                    MSVC_MAX_BASES as u32 + 1,
                ),
                ("array past the end of the section", CHD + 12, base + 0xffc),
                (
                    "descriptor pointer that does not resolve",
                    ARRAY + 4,
                    base + 0x8000,
                ),
                ("first entry is another class", CHD + 0x40, other_td),
                ("count larger than the array", CHD + 8, 64),
            ];
            for (what, at, value) in cases {
                let fx = rtti_fixture_patched(width, |data| {
                    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
                });
                let types = CppAnalyzer::new(&fx.binary).analyze().types;
                let c = type_named(&types, "C");
                assert!(c.bases.is_empty(), "width {width}, {what}: {:?}", c.bases);
                assert_eq!(c.name, "C", "width {width}, {what}");
            }
        }
    }

    /// An entry that claims more ancestors than the array holds ends the walk
    /// over direct bases; it must not overflow or read past the entries.
    #[test]
    fn msvc_rtti_survives_a_contained_count_past_the_array() {
        // `contained` of C's first base, A.
        const A_CONTAINED: usize = 0x600 + 0x60 + 4;
        for width in [4, 8] {
            let fx = rtti_fixture_patched(width, |data| {
                data[A_CONTAINED..A_CONTAINED + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            });
            let types = CppAnalyzer::new(&fx.binary).analyze().types;
            let direct: Vec<_> = type_named(&types, "C")
                .bases
                .iter()
                .map(|b| (b.name.as_str(), b.direct))
                .collect();
            assert_eq!(direct, [("A", true), ("B", false)], "width {width}");
        }
    }

    #[test]
    fn msvc_rtti_recovers_vtables_for_each_locator_x86_and_x64() {
        for width in [4, 8] {
            let fx = rtti_fixture(width);
            let w = width as u64;
            let analysis = CppAnalyzer::new(&fx.binary).analyze();
            let types = &analysis.types;
            // junk is not a class; the other five are.
            assert_eq!(types.len(), 5, "width {width}");

            let a = type_named(types, "A");
            assert_eq!(a.vtables.len(), 1);
            assert_eq!(a.vtables[0].offset, 0);
            assert_eq!(a.vtables[0].entries, [fx.code, fx.code + 0x10]);
            // The vtable starts right after the pointer to the locator.
            assert_eq!(a.vtables[0].address, fx.rdata + 0xc00 + w);
            assert!(a.bases.is_empty());

            // C has two locators, so two vtables on one type.
            let c = type_named(types, "C");
            assert_eq!(c.vtables.len(), 2);
            assert_eq!(c.vtables[0].offset, 0);
            assert_eq!(c.vtables[0].entries, [fx.code, fx.code + 0x50]);
            assert_eq!(c.vtables[1].offset, 8);
            assert_eq!(c.vtables[1].entries, [fx.code + 0x60, fx.code + 0x20]);
            assert_eq!(c.vtables[1].col_address, fx.rdata + 0xa00 + 0x20 * 3);
            // The primary locator is the type's metadata address.
            assert_eq!(c.metadata_address, fx.rdata + 0xa00 + 0x20 * 2);
            assert_eq!(c.name, "C : public A, public B");
            let names: Vec<_> = c
                .bases
                .iter()
                .map(|b| (b.name.as_str(), b.direct))
                .collect();
            assert_eq!(names, [("A", true), ("B", true)]);
            assert_eq!(c.bases[1].member_displacement, 8);
            assert_eq!(c.bases[1].vbtable_displacement, -1);
            let fields: Vec<_> = c
                .fields
                .iter()
                .map(|f| (f.name.as_str(), f.offset))
                .collect();
            assert_eq!(fields, [("__vptr", 0), ("__vptr_8", 8)]);

            // D's hierarchy lists C, A and B, but only C is a direct base.
            let d = type_named(types, "D");
            let listed: Vec<_> = d
                .bases
                .iter()
                .map(|b| (b.name.as_str(), b.direct))
                .collect();
            assert_eq!(listed, [("C", true), ("A", false), ("B", false)]);
            assert_eq!(d.name, "D : public C");
        }
    }

    /// The negative controls: a class no vtable points at, a locator pointer
    /// followed by data, and a locator-shaped record with no RTTI name.
    #[test]
    fn msvc_rtti_does_not_invent_vtables_or_classes() {
        for width in [4, 8] {
            let fx = rtti_fixture(width);
            let analysis = CppAnalyzer::new(&fx.binary).analyze();
            let decoy = type_named(&analysis.types, "Decoy");
            assert!(decoy.vtables.is_empty(), "width {width}");
            assert!(decoy.fields.is_empty());
            // Its locator is still reported: the class exists.
            assert_ne!(decoy.metadata_address, 0);
            assert!(
                analysis
                    .types
                    .iter()
                    .all(|t| !t.name.contains("plain_text")),
                "a record whose descriptor is not an RTTI name is not a class"
            );
            // Every swept function is a slot of a real vtable.
            for f in &analysis.vtable_functions {
                assert_ne!(f.address, fx.code + 0x70, "swept from the junk reference");
            }
        }
    }

    #[test]
    fn msvc_vtable_slot_names_only_claim_what_the_vtables_prove() {
        for width in [4, 8] {
            let fx = rtti_fixture(width);
            let analysis = CppAnalyzer::new(&fx.binary).analyze();
            let name_of = |off: u64| {
                analysis
                    .vtable_functions
                    .iter()
                    .find(|f| f.address == fx.code + off)
                    .unwrap_or_else(|| panic!("0x{off:x} not found"))
                    .name
                    .clone()
            };
            // Slot 0 is inherited unchanged by C and D: the root base owns it.
            assert_eq!(name_of(0x00), "A::vfunc0", "width {width}");
            assert_eq!(name_of(0x10), "A::vfunc1");
            assert_eq!(name_of(0x20), "B::vfunc0");
            // C's own slot, inherited by D.
            assert_eq!(name_of(0x50), "C::vfunc1");
            // Reachable only through C's secondary vtable: no owner is proven.
            assert_eq!(name_of(0x60), format!("vfunc_{:x}", fx.code + 0x60));
            for f in &analysis.vtable_functions {
                assert_eq!(f.origin.as_deref(), Some("cpp_rtti"));
                assert_eq!(f.kind.as_deref(), Some("vtable"));
            }
        }
    }

    #[test]
    fn msvc_vtables_get_data_symbols() {
        let fx = rtti_fixture(4);
        let symbols = CppAnalyzer::new(&fx.binary).analyze().vtable_symbols;
        let by_name: HashMap<_, _> = symbols.iter().map(|s| (s.name.as_str(), s)).collect();
        assert_eq!(by_name["A::vftable"].address, fx.rdata + 0xc00 + 4);
        assert_eq!(by_name["A::vftable"].size, 8);
        assert!(by_name.contains_key("C::vftable"));
        assert!(by_name.contains_key("C::vftable_8"));
        assert!(!by_name.contains_key("Decoy::vftable"));
    }

    #[test]
    fn cpp_identifier_keeps_scope_and_folds_the_rest() {
        assert_eq!(
            cpp_identifier("CReadBiffFile<class CReadBiff8>"),
            "CReadBiffFile_class_CReadBiff8"
        );
        assert_eq!(cpp_identifier("ns::Inner"), "ns::Inner");
        assert_eq!(cpp_identifier("A<B::C>::D"), "A_B::C::D");
        assert_eq!(cpp_identifier("<>"), "");
    }

    #[test]
    fn type_descriptor_names_demangle_to_class_names() {
        assert_eq!(demangle_type_descriptor_name(".?AVFoo@@"), "Foo");
        assert_eq!(
            demangle_type_descriptor_name(".?AVInner@Outer@@"),
            "Outer::Inner"
        );
        assert_eq!(demangle_type_descriptor_name(".?AUPlain@@"), "Plain");
        assert_eq!(
            demangle_type_descriptor_name(".?AV?$Box@VItem@@@@"),
            "Box<class Item>"
        );
    }

    // A partial symbol set must not hide the classes it does not name.
    #[test]
    fn msvc_cols_are_scanned_even_when_some_have_symbols() {
        for width in [4, 8] {
            let mut fx = rtti_fixture(width);
            let named = fx.rdata + 0xa00; // A's locator
            fx.binary.global_symbols.insert(named, "??_R4A@@6B@".into());
            let types = CppAnalyzer::new(&fx.binary).analyze().types;
            assert_eq!(types.len(), 5, "width {width}: scan merged with symbols");
            assert_eq!(type_named(&types, "A").mangled_name, "??_R4A@@6B@");
            assert!(type_named(&types, "B").mangled_name.contains("auto"));
        }
    }

    /// A 64-bit locator whose `pSelf` is not its own RVA is not a locator.
    #[test]
    fn x64_locator_with_a_wrong_pself_is_rejected() {
        let fx = rtti_fixture_patched(8, |data| {
            // A's locator is the first one, at 0xa00; pSelf is its last word.
            data[0xa00 + 20..0xa00 + 24].copy_from_slice(&0x1234u32.to_le_bytes());
        });
        let types = CppAnalyzer::new(&fx.binary).analyze().types;
        assert!(
            types.iter().all(|t| t.name != "A"),
            "A's locator has a bad pSelf"
        );
        assert_eq!(types.len(), 4);
    }

    // -----------------------------------------------------------------
    // Real compiler output. `fixtures/msvc_rtti_vtables.cpp` is built by
    // clang-cl and lld-link for the MSVC ABI (x86-32 and x64); the PDB
    // written next to each image names every vtable, locator and type
    // descriptor, which is an answer the loader's own reader did not produce.
    // -----------------------------------------------------------------

    /// What a PDB's public symbols say: every symbol by name, as an address.
    struct PdbPublics {
        by_name: Vec<(String, u64)>,
    }

    impl PdbPublics {
        fn read(path: &std::path::Path, image_base: u64) -> Self {
            let file = std::fs::File::open(path).expect("open PDB");
            let mut pdb = pdb::PDB::open(file).expect("parse PDB");
            let map = pdb.address_map().expect("PDB address map");
            let table = pdb.global_symbols().expect("PDB global symbols");
            let mut by_name = Vec::new();
            let mut symbols = table.iter();
            while let Some(symbol) = symbols.next().expect("PDB symbol") {
                if let Ok(pdb::SymbolData::Public(public)) = symbol.parse() {
                    if let Some(rva) = public.offset.to_rva(&map) {
                        by_name.push((
                            public.name.to_string().into_owned(),
                            image_base + u64::from(rva.0),
                        ));
                    }
                }
            }
            Self { by_name }
        }

        /// Addresses of the symbols whose name starts with `prefix`, sorted.
        fn addresses(&self, prefix: &str) -> Vec<u64> {
            let mut found: Vec<u64> = self
                .by_name
                .iter()
                .filter(|(name, _)| name.starts_with(prefix))
                .map(|(_, address)| *address)
                .collect();
            found.sort_unstable();
            found.dedup();
            found
        }

        /// Whether a symbol at `address` has a name starting with `prefix`.
        fn names(&self, address: u64, prefix: &str) -> bool {
            self.by_name
                .iter()
                .any(|(name, a)| *a == address && name.starts_with(prefix))
        }
    }

    fn testdata(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(name)
    }

    /// The image without its PDB beside it, so no `??_R4` symbol reaches the
    /// loader and the structural scan is what finds the classes.
    fn load_without_pdb(name: &str) -> LoadedBinary {
        // Two tests load the same fixture in one process; a shared directory
        // let one delete it while the other was still reading it.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fission-rtti-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            name.replace('.', "_")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join(name);
        std::fs::copy(testdata(name), &copy).unwrap();
        let binary = LoadedBinary::from_file(&copy).expect("load fixture");
        let _ = std::fs::remove_dir_all(&dir);
        binary
    }

    /// For each class: the functions its vtables' slots must be, by the
    /// mangled-name prefix the PDB gives them. `[primary, secondary]`.
    fn expected_slots() -> Vec<(&'static str, Vec<Vec<&'static str>>)> {
        vec![
            ("A", vec![vec!["?f0@A@@", "?f1@A@@"]]),
            ("B", vec![vec!["?g0@B@@"]]),
            (
                "C",
                vec![vec!["?f0@A@@", "?f1@C@@", "?h@C@@"], vec!["?g0@B@@"]],
            ),
            (
                "D",
                vec![vec!["?f0@A@@", "?f1@C@@", "?h@D@@"], vec!["?g0@B@@"]],
            ),
            ("E", vec![vec!["?v@E@@"]]),
            ("F", vec![vec!["?v@F@@"]]),
            ("G", vec![vec!["?p@G@@", "?q@G@@"]]),
        ]
    }

    fn check_against_pdb(binary: &LoadedBinary, pdb: &PdbPublics) {
        let analysis = CppAnalyzer::new(binary).analyze();
        let types = &analysis.types;
        assert_eq!(types.len(), 7);

        for (class, vtables) in expected_slots() {
            let ty = type_named(types, class);
            // Vtable addresses: exactly the PDB's `??_7<class>@@6B...` set.
            let mut ours: Vec<u64> = ty.vtables.iter().map(|v| v.address).collect();
            ours.sort_unstable();
            assert_eq!(
                ours,
                pdb.addresses(&format!("??_7{class}@@6B")),
                "{class}: vtable addresses"
            );
            // Slot count and slot targets, vtable by vtable (offset order).
            assert_eq!(ty.vtables.len(), vtables.len(), "{class}: vtable count");
            for (vtable, expected) in ty.vtables.iter().zip(&vtables) {
                assert_eq!(vtable.entries.len(), expected.len(), "{class}: slot count");
                for (&entry, name) in vtable.entries.iter().zip(expected) {
                    assert!(
                        pdb.names(entry, name),
                        "{class}: slot target 0x{entry:x} is not {name}"
                    );
                }
            }
            // Locators: the PDB's `??_R4<class>@@6B...` set.
            let mut cols: Vec<u64> = ty.vtables.iter().map(|v| v.col_address).collect();
            cols.sort_unstable();
            assert_eq!(
                cols,
                pdb.addresses(&format!("??_R4{class}@@6B")),
                "{class}: locators"
            );
            // Type descriptors of the bases: the PDB's `??_R0?AU<base>@@@8`.
            for base in &ty.bases {
                assert_eq!(
                    pdb.addresses(&format!("??_R0?AU{}@@@8", base.name)),
                    [base.type_descriptor],
                    "{class}: base {}",
                    base.name
                );
            }
        }

        // Bases, as the source declares them.
        let bases = |class: &str| -> Vec<(String, bool)> {
            type_named(types, class)
                .bases
                .iter()
                .map(|b| (b.name.clone(), b.direct))
                .collect()
        };
        let own = |list: &[(&str, bool)]| -> Vec<(String, bool)> {
            list.iter().map(|&(n, d)| (n.to_string(), d)).collect()
        };
        assert_eq!(bases("A"), own(&[]));
        assert_eq!(bases("C"), own(&[("A", true), ("B", true)]));
        assert_eq!(bases("D"), own(&[("C", true), ("A", false), ("B", false)]));
        assert_eq!(bases("G"), own(&[]));
        // The B sub-object of C and D sits right after A's vptr and int.
        let width = if binary.is_64bit { 16 } else { 8 };
        assert_eq!(type_named(types, "C").vtables[1].offset, width);
        assert_eq!(type_named(types, "D").vtables[1].offset, width);
    }

    #[test]
    fn msvc_rtti_matches_the_pdb_of_a_real_build_x86_and_x64() {
        for prefix in ["x86", "x64"] {
            let exe = format!("{prefix}_msvc_rtti_vtables.exe");
            let pdb_path = testdata(&format!("{prefix}_msvc_rtti_vtables.pdb"));

            // 1. The PDB beside the image: the locators arrive as symbols.
            let with_pdb = LoadedBinary::from_file(&testdata(&exe)).expect("load fixture");
            let pdb = PdbPublics::read(&pdb_path, with_pdb.image_base);
            assert!(
                !pdb.addresses("??_R4").is_empty(),
                "control: the PDB names its locators"
            );
            check_against_pdb(&with_pdb, &pdb);

            // 2. No PDB: the structural scan finds the same classes.
            let without = load_without_pdb(&exe);
            assert!(
                without
                    .global_symbols
                    .values()
                    .all(|name| !name.starts_with("??_R4")),
                "control: no locator symbol without the PDB"
            );
            check_against_pdb(&without, &pdb);
        }
    }

    /// With the linker folding identical functions, a function can be a slot
    /// of unrelated classes (E and F), or of two slots of one class (G). The
    /// vtables do not say which class "owns" it, so it keeps the neutral name.
    /// The other slot functions are named after the class that does own them.
    #[test]
    fn real_build_names_only_proven_owners_x86_and_x64() {
        for prefix in ["x86", "x64"] {
            let binary = load_without_pdb(&format!("{prefix}_msvc_rtti_vtables.exe"));
            let types = CppAnalyzer::new(&binary).analyze().types;
            let slot = |class: &str, vtable: usize, n: usize| {
                type_named(&types, class).vtables[vtable].entries[n]
            };
            let name = |address: u64| {
                binary
                    .functions
                    .iter()
                    .find(|f| f.address == address)
                    .map(|f| f.name.clone())
                    .unwrap_or_else(|| panic!("no function at 0x{address:x}"))
            };
            // Inherited unchanged by C and D: the root base owns it.
            assert_eq!(name(slot("A", 0, 0)), "A::vfunc0", "{prefix}");
            assert_eq!(name(slot("A", 0, 1)), "A::vfunc1");
            assert_eq!(slot("C", 0, 0), slot("A", 0, 0));
            assert_eq!(name(slot("B", 0, 0)), "B::vfunc0");
            // C's own override, inherited by D.
            assert_eq!(name(slot("C", 0, 1)), "C::vfunc1");
            assert_eq!(slot("D", 0, 1), slot("C", 0, 1));
            assert_eq!(name(slot("C", 0, 2)), "C::vfunc2");
            assert_eq!(name(slot("D", 0, 2)), "D::vfunc2");
            // (a) Folded into one function shared by unrelated E and F.
            assert_eq!(slot("E", 0, 0), slot("F", 0, 0), "control: really folded");
            let shared = slot("E", 0, 0);
            assert_eq!(name(shared), format!("vfunc_{shared:x}"));
            // (b) Folded into one function in two slots of G.
            assert_eq!(slot("G", 0, 0), slot("G", 0, 1), "control: really folded");
            let twice = slot("G", 0, 0);
            assert_eq!(name(twice), format!("vfunc_{twice:x}"));
            // Every vtable has its data symbol.
            for vtable in &type_named(&types, "C").vtables {
                assert!(
                    binary
                        .global_symbols
                        .get(&vtable.address)
                        .is_some_and(|n| n.starts_with("C::vftable")),
                    "{prefix}: C vtable at 0x{:x}",
                    vtable.address
                );
            }
        }
    }
}
