//! A digest of everything a loaded program holds.
//!
//! A result computed from a [`LoadedBinary`] may be kept between processes
//! only under a key that changes whenever the program an analysis reads
//! changes. The file's content hash is not that key: the same bytes load
//! differently with a `--language` override, with a PDB or a debug companion
//! beside them, with an analysis database applied, or after function
//! discovery. [`LoadedBinary::state_fingerprint`] hashes the loaded state
//! itself, so whatever produced a difference, the digest follows it.
//!
//! Both structs are destructured without `..`: a field added to either does
//! not compile until it is hashed here.

use std::collections::HashMap;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak};

use fission_core::analysis_cache::{Digest, Fingerprinter};

use super::{
    DataBuffer, DwarfLineRow, FunctionCandidateInfo, FunctionInfo, LoadedBinary, LoadedBinaryInner,
    LoaderSymbolInfo, RelocationEntry, SectionInfo,
};

/// Bump when the encoding below changes meaning.
const ENCODING: u32 = 1;

/// Content digests of image buffers, by allocation.
///
/// The entry holds a `Weak`, so the allocation's address cannot be reused
/// while the entry lives, and `Arc::make_mut` (the only way the loader
/// rewrites image bytes) moves the bytes to a new allocation instead of
/// changing them in place. A digest remembered here is therefore the digest
/// of the bytes the allocation still holds.
static IMAGE_DIGESTS: Mutex<VecDeque<(Weak<DataBuffer>, Digest)>> = Mutex::new(VecDeque::new());
const IMAGE_DIGESTS_REMEMBERED: usize = 8;

fn remember_image_digest(data: &Arc<DataBuffer>, digest: Digest) {
    let Ok(mut digests) = IMAGE_DIGESTS.lock() else {
        return;
    };
    digests.retain(|(known, _)| {
        known.strong_count() > 0 && !std::ptr::eq(known.as_ptr(), Arc::as_ptr(data))
    });
    if digests.len() == IMAGE_DIGESTS_REMEMBERED {
        digests.pop_front();
    }
    digests.push_back((Arc::downgrade(data), digest));
}

/// Record that `blake3` is the BLAKE3 of the bytes `data` holds.
/// Called where the loader has just hashed the buffer it wraps.
pub(super) fn seed_image_digest(data: &Arc<DataBuffer>, blake3: [u8; 32]) {
    remember_image_digest(data, Digest::from_bytes(blake3));
}

fn image_digest(data: &Arc<DataBuffer>) -> Digest {
    if let Ok(digests) = IMAGE_DIGESTS.lock()
        && let Some((_, digest)) = digests
            .iter()
            .find(|(known, _)| std::ptr::eq(known.as_ptr(), Arc::as_ptr(data)))
    {
        return *digest;
    }
    let digest = Digest::from_bytes(fission_util::blake3::hash(data.as_slice()).into());
    remember_image_digest(data, digest);
    digest
}

/// The allocations a [`LoadedBinary`] is made of.
///
/// Every table of a loaded program sits behind an `Arc`. Holding a `Weak` to
/// each keeps its address from being reused and makes `Arc::make_mut` move
/// the table instead of writing to it, so a binary whose handles still point
/// at these allocations still holds the contents a digest was taken of.
struct StateIdentity {
    inner: Weak<LoadedBinaryInner>,
    dwarf_functions: Weak<HashMap<u64, super::DwarfFunctionInfo>>,
    dwarf_function_types: Weak<HashMap<String, super::DwarfFunctionTypeInfo>>,
    dwarf_pointer_types: Weak<HashMap<String, super::DwarfPointerTypeInfo>>,
    dwarf_typedef_aliases: Weak<HashMap<String, String>>,
    pdb_functions: Weak<HashMap<u64, super::PdbFunctionInfo>>,
    identity_report: Option<Weak<crate::loader::identity::BinaryIdentityReport>>,
    packing: Option<Weak<crate::loader::packers::PackingReport>>,
    vm_protection: Option<Weak<crate::loader::packers::VmRecognitionReport>>,
    unpacked_from: Option<Weak<crate::loader::packers::UnpackProvenance>>,
    go_version: Option<Weak<str>>,
    function_candidates: Weak<Vec<FunctionCandidateInfo>>,
    dwarf_lines: Weak<Vec<DwarfLineRow>>,
    eh_lsda: Weak<HashMap<u64, crate::loader::gcc_lsda::LsdaInfo>>,
    external_debug_binary: Option<Weak<LoadedBinary>>,
}

fn same<T: ?Sized>(weak: &Weak<T>, arc: &Arc<T>) -> bool {
    std::ptr::addr_eq(weak.as_ptr(), Arc::as_ptr(arc))
}

fn same_opt<T: ?Sized>(weak: &Option<Weak<T>>, arc: &Option<Arc<T>>) -> bool {
    match (weak, arc) {
        (Some(weak), Some(arc)) => same(weak, arc),
        (None, None) => true,
        _ => false,
    }
}

impl StateIdentity {
    fn of(binary: &LoadedBinary) -> Self {
        let LoadedBinary {
            inner,
            dwarf_functions,
            dwarf_function_types,
            dwarf_pointer_types,
            dwarf_typedef_aliases,
            pdb_functions,
            identity_report,
            packing,
            vm_protection,
            unpacked_from,
            go_version,
            function_candidates,
            dwarf_lines,
            eh_lsda,
            external_debug_binary,
        } = binary;
        Self {
            inner: Arc::downgrade(inner),
            dwarf_functions: Arc::downgrade(dwarf_functions),
            dwarf_function_types: Arc::downgrade(dwarf_function_types),
            dwarf_pointer_types: Arc::downgrade(dwarf_pointer_types),
            dwarf_typedef_aliases: Arc::downgrade(dwarf_typedef_aliases),
            pdb_functions: Arc::downgrade(pdb_functions),
            identity_report: identity_report.as_ref().map(Arc::downgrade),
            packing: packing.as_ref().map(Arc::downgrade),
            vm_protection: vm_protection.as_ref().map(Arc::downgrade),
            unpacked_from: unpacked_from.as_ref().map(Arc::downgrade),
            go_version: go_version.as_ref().map(Arc::downgrade),
            function_candidates: Arc::downgrade(function_candidates),
            dwarf_lines: Arc::downgrade(dwarf_lines),
            eh_lsda: Arc::downgrade(eh_lsda),
            external_debug_binary: external_debug_binary.as_ref().map(Arc::downgrade),
        }
    }

    fn matches(&self, binary: &LoadedBinary) -> bool {
        same(&self.inner, &binary.inner)
            && same(&self.dwarf_functions, &binary.dwarf_functions)
            && same(&self.dwarf_function_types, &binary.dwarf_function_types)
            && same(&self.dwarf_pointer_types, &binary.dwarf_pointer_types)
            && same(&self.dwarf_typedef_aliases, &binary.dwarf_typedef_aliases)
            && same(&self.pdb_functions, &binary.pdb_functions)
            && same_opt(&self.identity_report, &binary.identity_report)
            && same_opt(&self.packing, &binary.packing)
            && same_opt(&self.vm_protection, &binary.vm_protection)
            && same_opt(&self.unpacked_from, &binary.unpacked_from)
            && same_opt(&self.go_version, &binary.go_version)
            && same(&self.function_candidates, &binary.function_candidates)
            && same(&self.dwarf_lines, &binary.dwarf_lines)
            && same(&self.eh_lsda, &binary.eh_lsda)
            && same_opt(&self.external_debug_binary, &binary.external_debug_binary)
    }
}

/// State digests by the allocations they were taken of. One command asks for
/// the digest of the same program several times (discovery, the no-return
/// set, the control-flow facts, each rendered function's key).
static STATE_DIGESTS: Mutex<VecDeque<(StateIdentity, Digest)>> = Mutex::new(VecDeque::new());
const STATE_DIGESTS_REMEMBERED: usize = 8;

/// The digest remembered for the allocations `binary` is made of.
fn remembered_state_digest(binary: &LoadedBinary) -> Option<Digest> {
    let digests = STATE_DIGESTS.lock().ok()?;
    let (_, digest) = digests.iter().find(|(known, _)| known.matches(binary))?;
    Some(*digest)
}

/// Remember `digest` for the allocations `binary` is made of, unless one is
/// remembered for them already.
fn remember_state_digest(binary: &LoadedBinary, digest: Digest) {
    let Ok(mut digests) = STATE_DIGESTS.lock() else {
        return;
    };
    if digests.iter().any(|(known, _)| known.matches(binary)) {
        return;
    }
    if digests.len() == STATE_DIGESTS_REMEMBERED {
        digests.pop_front();
    }
    digests.push_back((StateIdentity::of(binary), digest));
}

fn map_sorted<K: Ord, V>(
    out: &mut Fingerprinter,
    map: &HashMap<K, V>,
    mut entry: impl FnMut(&mut Fingerprinter, &K, &V),
) {
    let mut entries: Vec<(&K, &V)> = map.iter().collect();
    entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
    out.usize(entries.len());
    for (key, value) in entries {
        entry(out, key, value);
    }
}

fn list<T>(out: &mut Fingerprinter, items: &[T], mut item: impl FnMut(&mut Fingerprinter, &T)) {
    out.usize(items.len());
    for value in items {
        item(out, value);
    }
}

fn function(out: &mut Fingerprinter, info: &FunctionInfo) {
    let FunctionInfo {
        name,
        address,
        size,
        is_export,
        is_import,
        origin,
        kind,
        source_section,
        external_library,
        is_thunk_like,
        thunk_target,
    } = info;
    out.str(name)
        .u64(*address)
        .u64(*size)
        .bool(*is_export)
        .bool(*is_import)
        .opt_str(origin.as_deref())
        .opt_str(kind.as_deref())
        .opt_str(source_section.as_deref())
        .opt_str(external_library.as_deref())
        .bool(*is_thunk_like)
        .opt_u64(*thunk_target);
}

fn section(out: &mut Fingerprinter, info: &SectionInfo) {
    let SectionInfo {
        name,
        virtual_address,
        virtual_size,
        file_offset,
        file_size,
        is_executable,
        is_readable,
        is_writable,
    } = info;
    out.str(name)
        .u64(*virtual_address)
        .u64(*virtual_size)
        .u64(*file_offset)
        .u64(*file_size)
        .bool(*is_executable)
        .bool(*is_readable)
        .bool(*is_writable);
}

fn relocation(out: &mut Fingerprinter, entry: &RelocationEntry) {
    let RelocationEntry {
        address,
        r_type,
        size,
        addend,
        symbol_name,
        symbol_address,
    } = entry;
    out.u64(*address)
        .u32(*r_type)
        .u8(*size)
        .i64(*addend)
        .opt_str(symbol_name.as_deref())
        .opt_u64(*symbol_address);
}

fn loader_symbol(out: &mut Fingerprinter, symbol: &LoaderSymbolInfo) {
    let LoaderSymbolInfo {
        address,
        name,
        kind,
        origin,
    } = symbol;
    out.u64(*address).str(name).debug(kind).str(origin);
}

fn line_row(out: &mut Fingerprinter, row: &DwarfLineRow) {
    let DwarfLineRow {
        address,
        file,
        line,
    } = row;
    out.u64(*address).str(file).u32(*line);
}

fn candidate(out: &mut Fingerprinter, info: &FunctionCandidateInfo) {
    let FunctionCandidateInfo {
        address,
        name,
        origin,
        source_section,
    } = info;
    out.u64(*address)
        .str(name)
        .str(origin)
        .opt_str(source_section.as_deref());
}

fn address_names(out: &mut Fingerprinter, map: &HashMap<u64, String>) {
    map_sorted(out, map, |out, address, name| {
        out.u64(*address).str(name);
    });
}

impl LoadedBinary {
    /// A digest of the program as loaded: the image bytes, every table the
    /// loader and later steps filled (functions, symbols, relocations, debug
    /// facts, user decisions) and the companion debug binary.
    ///
    /// Two programs with the same digest are the same input to any analysis
    /// that reads only the `LoadedBinary`. The digest is not stable across
    /// builds of Fission and is not an identifier to store or show.
    #[must_use]
    pub fn state_fingerprint(&self) -> Digest {
        if let Some(digest) = remembered_state_digest(self) {
            return digest;
        }
        let digest = self.state_fingerprint_uncached();
        remember_state_digest(self, digest);
        digest
    }

    /// Record that `digest` is this program's [`Self::state_fingerprint`],
    /// so the tables are not hashed to learn it again.
    ///
    /// For a caller that brought the program into a state whose digest it
    /// already holds: function discovery replayed from an outcome that was
    /// stored with the digest of the program it leaves. A digest that is not
    /// this program's would key every later lookup wrongly, so debug builds
    /// check it.
    pub fn adopt_state_fingerprint(&self, digest: Digest) {
        debug_assert_eq!(digest, self.state_fingerprint_uncached());
        remember_state_digest(self, digest);
    }

    fn state_fingerprint_uncached(&self) -> Digest {
        let mut out = Fingerprinter::new("fission.loaded-binary.state");
        out.u32(ENCODING);
        self.fingerprint_into(&mut out);
        out.finish()
    }

    fn fingerprint_into(&self, out: &mut Fingerprinter) {
        let LoadedBinary {
            inner,
            dwarf_functions,
            dwarf_function_types,
            dwarf_pointer_types,
            dwarf_typedef_aliases,
            pdb_functions,
            identity_report,
            packing,
            vm_protection,
            unpacked_from,
            go_version,
            function_candidates,
            dwarf_lines,
            eh_lsda,
            external_debug_binary,
        } = self;
        let LoadedBinaryInner {
            path,
            hash,
            data,
            arch_spec,
            load_spec,
            architecture,
            entry_point,
            image_base,
            functions,
            sections,
            is_64bit,
            format,
            iat_symbols,
            global_symbols,
            global_symbol_sizes,
            loader_symbols,
            user_signatures,
            user_comments,
            user_breakpoints,
            user_watchpoints,
            relocation_symbols,
            pool_records,
            function_addr_index,
            function_name_index,
            functions_sorted,
            inferred_types,
            string_map,
            pdb_debug_info,
            relocations,
            rich_header_records,
            symbol_versions,
            symbol_version_names,
            cfg_label_leaders,
            low_bit_mode_starts,
            mapped_data_ranges,
        } = &**inner;

        out.str(path).str(hash);
        // The recorded hash survives a patch; the bytes are what is analyzed.
        out.usize(data.as_slice().len()).digest(&image_digest(data));
        out.str(arch_spec).debug(load_spec).debug(architecture);
        out.u64(*entry_point).u64(*image_base);
        list(out, functions, function);
        list(out, sections, section);
        out.bool(*is_64bit).str(format);
        address_names(out, iat_symbols);
        address_names(out, global_symbols);
        map_sorted(out, global_symbol_sizes, |out, address, size| {
            out.u64(*address).u64(*size);
        });
        list(out, loader_symbols, loader_symbol);
        map_sorted(out, user_signatures, |out, address, signature| {
            out.u64(*address).debug(signature);
        });
        address_names(out, user_comments);
        list(out, user_breakpoints, |out, address| {
            out.u64(*address);
        });
        list(out, user_watchpoints, |out, watchpoint| {
            out.debug(watchpoint);
        });
        address_names(out, relocation_symbols);
        list(out, pool_records, |out, record| {
            out.debug(record);
        });
        map_sorted(out, function_addr_index, |out, address, index| {
            out.u64(*address).usize(*index);
        });
        map_sorted(out, function_name_index, |out, name, index| {
            out.str(name).usize(*index);
        });
        out.bool(*functions_sorted);
        list(out, inferred_types, |out, inferred| {
            out.debug(inferred);
        });
        address_names(out, string_map);
        out.debug(pdb_debug_info);
        list(out, relocations, relocation);
        out.debug(rich_header_records);
        address_names(out, symbol_versions);
        map_sorted(out, symbol_version_names, |out, name, version| {
            out.str(name).str(version);
        });
        list(out, cfg_label_leaders, |out, address| {
            out.u64(*address);
        });
        list(out, low_bit_mode_starts, |out, address| {
            out.u64(*address);
        });
        list(out, mapped_data_ranges, |out, (start, end)| {
            out.u64(*start).u64(*end);
        });

        map_sorted(out, dwarf_functions, |out, address, info| {
            out.u64(*address).debug(info);
        });
        map_sorted(out, dwarf_function_types, |out, name, info| {
            out.str(name).debug(info);
        });
        map_sorted(out, dwarf_pointer_types, |out, name, info| {
            out.str(name).debug(info);
        });
        map_sorted(out, dwarf_typedef_aliases, |out, name, target| {
            out.str(name).str(target);
        });
        map_sorted(out, pdb_functions, |out, address, info| {
            out.u64(*address).debug(info);
        });
        out.debug(identity_report)
            .debug(packing)
            .debug(vm_protection)
            .debug(unpacked_from)
            .opt_str(go_version.as_deref());
        list(out, function_candidates, candidate);
        list(out, dwarf_lines, line_row);
        map_sorted(out, eh_lsda, |out, address, info| {
            out.u64(*address).debug(info);
        });
        match external_debug_binary {
            Some(companion) => {
                out.u8(1);
                companion.fingerprint_into(out);
            }
            None => {
                out.u8(0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::LoadedBinaryBuilder;

    fn program() -> LoadedBinary {
        LoadedBinaryBuilder::new("state.bin".into(), DataBuffer::Heap(vec![0x90; 64]))
            .format("ELF")
            .arch_spec("x86:LE:64:default")
            .is_64bit(true)
            .image_base(0x1000)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: 64,
                file_offset: 0,
                file_size: 64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_function(FunctionInfo {
                name: "first".into(),
                address: 0x1000,
                size: 16,
                ..Default::default()
            })
            .add_function(FunctionInfo {
                name: "second".into(),
                address: 0x1010,
                size: 16,
                ..Default::default()
            })
            .build()
            .expect("fixture")
    }

    #[test]
    fn the_same_program_built_twice_has_one_fingerprint() {
        // Two builds: separate allocations, separately seeded hash maps.
        let mut first = program();
        let mut second = program();
        for binary in [&mut first, &mut second] {
            let inner = binary.inner_mut();
            for address in 0..64u64 {
                inner
                    .global_symbols
                    .insert(0x2000 + address, format!("g{address}"));
                inner
                    .string_map
                    .insert(0x3000 + address, format!("s{address}"));
            }
        }
        assert_eq!(first.state_fingerprint(), second.state_fingerprint());
        assert_eq!(first.state_fingerprint(), first.clone().state_fingerprint());
    }

    #[test]
    fn every_kind_of_change_moves_the_fingerprint() {
        let base = program();
        let digest = base.state_fingerprint();
        let changed = |edit: &dyn Fn(&mut LoadedBinary)| {
            let mut binary = base.clone();
            edit(&mut binary);
            binary.state_fingerprint()
        };

        // Scalars, tables in the shared storage, and maps.
        assert_ne!(changed(&|b| b.inner_mut().image_base = 0x2000), digest);
        assert_ne!(changed(&|b| b.inner_mut().path.push('x')), digest);
        assert_ne!(changed(&|b| b.functions[1].size = 8), digest);
        assert_ne!(changed(&|b| b.functions[0].is_thunk_like = true), digest);
        assert_ne!(
            changed(&|b| b.functions[0].origin = Some("symbol".into())),
            digest
        );
        assert_ne!(changed(&|b| b.sections[0].is_writable = true), digest);
        assert_ne!(
            changed(&|b| {
                b.inner_mut().global_symbols.insert(0x1020, "g".into());
            }),
            digest
        );
        assert_ne!(
            changed(&|b| {
                b.inner_mut().user_comments.insert(0x1000, "note".into());
            }),
            digest
        );
        assert_ne!(changed(&|b| b.mark_low_bit_mode_start(0x1010)), digest);
        assert_ne!(
            changed(&|b| b.inner_mut().relocations.push(RelocationEntry {
                address: 0x1008,
                r_type: 1,
                size: 8,
                addend: 0,
                symbol_name: None,
                symbol_address: None,
            })),
            digest
        );

        // Facts kept outside the shared storage.
        assert_ne!(changed(&|b| b.go_version = Some("go1.22".into())), digest);
        assert_ne!(
            changed(
                &|b| Arc::make_mut(&mut b.function_candidates).push(FunctionCandidateInfo {
                    address: 0x1020,
                    name: "candidate".into(),
                    origin: "pattern".into(),
                    source_section: None,
                })
            ),
            digest
        );
        assert_ne!(
            changed(&|b| Arc::make_mut(&mut b.dwarf_lines).push(DwarfLineRow {
                address: 0x1000,
                file: "a.c".into(),
                line: 3,
            })),
            digest
        );
        assert_ne!(
            changed(&|b| b.external_debug_binary = Some(Arc::new(program()))),
            digest
        );
        // An untouched clone still agrees.
        assert_eq!(changed(&|_| {}), digest);
    }

    /// Each table a loaded program keeps outside the shared storage moves
    /// the digest when it changes, although the digest of the state before
    /// the change is remembered and every other table is still the same
    /// allocation.
    #[test]
    fn every_table_outside_the_shared_storage_moves_the_fingerprint() {
        use crate::loader::gcc_lsda::LsdaInfo;
        use crate::loader::packers::UnpackProvenance;
        use crate::loader::types::{
            DwarfFunctionInfo, DwarfFunctionTypeInfo, DwarfPointerTypeInfo,
        };

        let base = program();
        let digest = base.state_fingerprint();
        let debug_function = || DwarfFunctionInfo {
            address: 0x1000,
            name: "first".into(),
            return_type: Some("int".into()),
            params: Vec::new(),
            variadic: false,
            local_vars: Vec::new(),
            frame_base: Default::default(),
            size: 16,
        };
        let edits: Vec<(&str, Box<dyn Fn(&mut LoadedBinary)>)> = vec![
            (
                "dwarf_functions",
                Box::new(move |b| {
                    Arc::make_mut(&mut b.dwarf_functions).insert(0x1000, debug_function());
                }),
            ),
            (
                "dwarf_function_types",
                Box::new(|b| {
                    Arc::make_mut(&mut b.dwarf_function_types).insert(
                        "binop_fn".into(),
                        DwarfFunctionTypeInfo {
                            name: "binop_fn".into(),
                            return_type: "int".into(),
                            param_types: vec!["int".into(), "int".into()],
                            variadic: false,
                        },
                    );
                }),
            ),
            (
                "dwarf_pointer_types",
                Box::new(|b| {
                    Arc::make_mut(&mut b.dwarf_pointer_types).insert(
                        "pnode".into(),
                        DwarfPointerTypeInfo {
                            name: "pnode".into(),
                            pointee_name: "node".into(),
                            pointer_depth: 1,
                        },
                    );
                }),
            ),
            (
                "dwarf_typedef_aliases",
                Box::new(|b| {
                    Arc::make_mut(&mut b.dwarf_typedef_aliases)
                        .insert("i32".into(), "int32_t".into());
                }),
            ),
            (
                "pdb_functions",
                Box::new(move |b| {
                    Arc::make_mut(&mut b.pdb_functions).insert(0x1000, debug_function());
                }),
            ),
            (
                "identity_report",
                Box::new(|b| {
                    let report = crate::loader::identity::analyze(b, Default::default());
                    b.identity_report = Some(Arc::new(report));
                }),
            ),
            (
                "packing",
                Box::new(|b| {
                    let report = crate::loader::packers::detect_packing(b);
                    b.packing = Some(Arc::new(report));
                }),
            ),
            (
                "vm_protection",
                Box::new(|b| {
                    let report = crate::loader::packers::detect_vm_protection(b);
                    b.vm_protection = Some(Arc::new(report));
                }),
            ),
            (
                "unpacked_from",
                Box::new(|b| {
                    b.unpacked_from = Some(Arc::new(UnpackProvenance {
                        packer: "UPX".into(),
                        method: "nrv2e".into(),
                        target: "linux/amd64".into(),
                        packed_hash: "00".into(),
                        packed_size: 32,
                        derived_size: 64,
                        oep: None,
                        instructions_executed: None,
                        limitations: Vec::new(),
                    }));
                }),
            ),
            (
                "go_version",
                Box::new(|b| b.go_version = Some("go1.22".into())),
            ),
            (
                "function_candidates",
                Box::new(|b| {
                    Arc::make_mut(&mut b.function_candidates).push(FunctionCandidateInfo {
                        address: 0x1020,
                        name: "candidate".into(),
                        origin: "pattern".into(),
                        source_section: None,
                    });
                }),
            ),
            (
                "dwarf_lines",
                Box::new(|b| {
                    Arc::make_mut(&mut b.dwarf_lines).push(DwarfLineRow::unattributed(0x1000));
                }),
            ),
            (
                "eh_lsda",
                Box::new(|b| {
                    Arc::make_mut(&mut b.eh_lsda).insert(
                        0x1000,
                        LsdaInfo {
                            lp_start: 0x1000,
                            call_sites: Vec::new(),
                            type_table: Vec::new(),
                        },
                    );
                }),
            ),
            (
                "external_debug_binary",
                Box::new(|b| b.external_debug_binary = Some(Arc::new(program()))),
            ),
        ];
        let mut seen = vec![digest];
        for (what, edit) in &edits {
            // Only a few digests are remembered, and the edits before this
            // one pushed the unedited program's out: remember it again, so
            // that it is there to be served by mistake.
            assert_eq!(base.state_fingerprint(), digest);
            let mut binary = base.clone();
            edit(&mut binary);
            let changed = binary.state_fingerprint();
            assert_eq!(changed, binary.state_fingerprint_uncached(), "{what}");
            assert!(!seen.contains(&changed), "{what} is part of the digest");
            seen.push(changed);
        }

        // The companion is hashed, not just counted: another one is another
        // state.
        let with_companion = |companion: LoadedBinary| {
            let mut binary = base.clone();
            binary.external_debug_binary = Some(Arc::new(companion));
            binary.state_fingerprint()
        };
        let mut other_companion = program();
        other_companion.inner_mut().image_base = 0x4000;
        assert_ne!(with_companion(program()), with_companion(other_companion));
    }

    /// A digest a caller hands over is the one served for that state, and
    /// only for that state.
    #[test]
    fn an_adopted_fingerprint_is_served_for_the_state_it_was_adopted_for() {
        let mut binary = program();
        binary.functions[0].size = 4;
        let digest = binary.state_fingerprint_uncached();
        // Nothing hashed this state yet. Other tests of this process share
        // the list of remembered digests and can push this one out again, so
        // adopt until it is seen there; a handful of tries is plenty.
        let mut remembered = None;
        for _ in 0..64 {
            binary.adopt_state_fingerprint(digest);
            remembered = remembered_state_digest(&binary);
            if remembered.is_some() {
                break;
            }
        }
        assert_eq!(remembered, Some(digest));
        assert_eq!(binary.state_fingerprint(), digest);
        // Adopting again changes nothing.
        binary.adopt_state_fingerprint(digest);
        assert_eq!(binary.state_fingerprint(), digest);

        // The state moves on: what was adopted is not its digest.
        binary.functions[0].size = 8;
        assert_eq!(remembered_state_digest(&binary), None);
        let moved = binary.state_fingerprint();
        assert_ne!(moved, digest);
        assert_eq!(moved, binary.state_fingerprint_uncached());
    }

    /// Debug builds refuse a digest that is not the program's own: every
    /// later lookup would be keyed by it.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "assertion `left == right` failed")]
    fn adopting_another_states_fingerprint_is_refused() {
        let mut binary = program();
        let before = binary.state_fingerprint_uncached();
        binary.functions[0].size = 4;
        binary.adopt_state_fingerprint(before);
    }

    #[test]
    fn a_patch_moves_the_fingerprint_though_the_recorded_hash_stays() {
        let mut binary = program();
        let before = binary.state_fingerprint();
        let hash = binary.hash.clone();
        assert!(binary.patch_bytes(4, &[0xCC]).is_some());
        assert_eq!(binary.hash, hash, "patching keeps the file's hash");
        let patched = binary.state_fingerprint();
        assert_ne!(patched, before);

        // Patch again after the digest of the patched bytes was remembered:
        // the remembered digest must not be served for the new bytes.
        assert!(binary.patch_bytes(5, &[0xCC]).is_some());
        let twice = binary.state_fingerprint();
        assert_ne!(twice, patched);

        // Undoing both patches restores the bytes and with them the digest.
        assert!(binary.patch_bytes(4, &[0x90, 0x90]).is_some());
        assert_eq!(binary.state_fingerprint(), before);
    }

    #[test]
    fn a_remembered_fingerprint_is_never_served_for_changed_state() {
        // Each edit is made after the digest of the state before it was
        // remembered; the answer must still be the digest of the state as is.
        let mut binary = program();
        let mut seen = vec![binary.state_fingerprint()];
        let mut step = |binary: &mut LoadedBinary, edit: &dyn Fn(&mut LoadedBinary)| {
            edit(binary);
            let remembered = binary.state_fingerprint();
            assert_eq!(remembered, binary.state_fingerprint_uncached());
            assert!(!seen.contains(&remembered), "a new state has a new digest");
            seen.push(remembered);
        };
        step(&mut binary, &|b| b.functions[0].size = 4);
        step(&mut binary, &|b| b.mark_low_bit_mode_start(0x1000));
        step(&mut binary, &|b| b.go_version = Some("go1.22".into()));
        step(&mut binary, &|b| {
            Arc::make_mut(&mut b.dwarf_lines).push(DwarfLineRow::unattributed(0x1000));
        });
        step(&mut binary, &|b| {
            Arc::make_mut(&mut b.dwarf_lines).push(DwarfLineRow::unattributed(0x1004));
        });
        step(&mut binary, &|b| {
            b.patch_bytes(0, &[0xC3]);
        });
        step(&mut binary, &|b| {
            b.external_debug_binary = Some(Arc::new(program()))
        });
        // A clone shares every allocation and so the remembered digest.
        assert_eq!(binary.clone().state_fingerprint(), *seen.last().unwrap());
    }

    #[test]
    fn a_remembered_image_digest_is_the_digest_of_the_bytes() {
        let binary = program();
        let seeded = image_digest(&binary.data);
        let fresh = Digest::from_bytes(fission_util::blake3::hash(binary.data.as_slice()).into());
        assert_eq!(seeded, fresh);
        assert_eq!(binary.hash, fresh.to_hex());
    }
}
