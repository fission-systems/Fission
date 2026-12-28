//! DT_NEEDED library search, dependency closure discovery and shared-library load loop.

use super::elf_read::{
    Elf, check_unsupported_symbol_versioning, collect_global_symbols, collect_module_exports,
    parse_dt_needed, parse_dynamic_deps_and_soname,
};
use super::mapping::map_elf64_segments;
use super::options::{
    DYNLINK_OPTIONS, EM_X86_64, LIB_BASE_STRIDE, LoadedLibIdentity, MAX_SHARED_LIBS, PltLazyTable,
    SHARED_LIB_BASE_START, SymbolConflict, lazy_bind_enabled, make_lazy_mark_for_arch,
};
use super::prepare::{STB_GLOBAL, elf64_machine};
use super::reloc::{ET_DYN, apply_rela_x86_64, apply_rela_x86_64_strict_with_copy_scope};
use crate::pcode::state::MachineState;
use anyhow::{Context, Result};
use fission_loader::loader::LoadedBinary;
use std::path::PathBuf;

// ── DT_NEEDED shared library load loop ──────────────────────────────────────

#[derive(Default)]
pub(super) struct SharedLoadResult {
    pub(super) loaded_libs: Vec<(String, u64)>,
    pub(super) identities: Vec<LoadedLibIdentity>,
    pub(super) hle_modeled_libs: Vec<String>,
    pub(super) cycles_detected: Vec<(String, String)>,
    pub(super) symbol_conflicts: Vec<SymbolConflict>,
    pub(super) bind_now_applied: bool,
    pub(super) globals: std::collections::HashMap<String, u64>,
}

/// Configured target library roots only (`DynlinkOptions.lib_paths` then
/// `FISSION_LIB_PATH`). Never falls back to unrestricted host system dirs: an
/// empty result means no libraries were staged, and a closure that cannot be
/// satisfied then degrades to the HLE GOT path instead of failing the run.
pub(super) fn lib_search_paths() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = DYNLINK_OPTIONS
        .get()
        .map(|options| options.lib_paths.clone())
        .unwrap_or_default();
    if let Ok(p) = std::env::var("FISSION_LIB_PATH") {
        for part in p.split(':') {
            if !part.is_empty() {
                paths.push(PathBuf::from(part));
            }
        }
    }
    paths
}

/// `DT_NEEDED` may be a bare soname, a relative path, or an absolute path.
/// Under the target-root policy all three are resolved *inside* a configured
/// root: the leading `/` is stripped, and traversal, backslashes and NUL are
/// rejected so a crafted dependency cannot escape the root.
fn validate_soname_for_root_lookup(soname: &str) -> Result<()> {
    if soname.is_empty()
        || soname.trim_start_matches('/').is_empty()
        || soname.contains('\\')
        || soname.contains('\0')
        || soname.contains("..")
    {
        anyhow::bail!("unsafe DT_NEEDED soname `{soname}` rejected by target-root policy");
    }
    Ok(())
}

pub(super) fn is_hle_modeled_runtime_soname(soname: &str) -> bool {
    const HLE_PREFIXES: &[&str] = &[
        "libc.so",
        "libc.musl-",
        "libm.so",
        "libpthread.so",
        "libdl.so",
        "librt.so",
        "ld-linux",
        "ld-musl",
        "libgcc_s.so",
    ];
    HLE_PREFIXES.iter().any(|prefix| soname.starts_with(prefix))
}

/// Search only within configured target roots, verifying that canonicalized
/// candidates do not escape the root directory (e.g. via symlinks or traversal).
fn find_library_in_roots(soname: &str, search: &[PathBuf]) -> Option<PathBuf> {
    if validate_soname_for_root_lookup(soname).is_err() {
        return None;
    }
    // An absolute or relative `DT_NEEDED` path resolves inside each root, never
    // against the host filesystem.
    let relative = soname.trim_start_matches('/');
    for dir in search {
        let Ok(canon_dir) = std::fs::canonicalize(dir) else {
            continue;
        };
        let cand = canon_dir.join(relative);
        let Ok(canon_cand) = std::fs::canonicalize(&cand) else {
            continue;
        };
        if canon_cand.starts_with(&canon_dir) && canon_cand.is_file() {
            return Some(canon_cand);
        }
    }
    None
}

struct DiscoveredModule {
    soname: String,
    canonical_soname: String,
    canonical_path: PathBuf,
    blake3: String,
    bytes: Vec<u8>,
    needed: Vec<String>,
}

struct MappedModule {
    soname: String,
    canonical_path: PathBuf,
    blake3: String,
    base: u64,
    bias: u64,
    bytes: Vec<u8>,
    needed: Vec<String>,
}

fn reaches_in_graph(
    edges: &std::collections::HashMap<String, Vec<String>>,
    start: &str,
    goal: &str,
) -> bool {
    if start == goal {
        return true;
    }
    let mut visited = std::collections::HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    visited.insert(start);
    queue.push_back(start);
    while let Some(node) = queue.pop_front() {
        if let Some(neighbors) = edges.get(node) {
            for next in neighbors {
                if next == goal {
                    return true;
                }
                if visited.insert(next.as_str()) {
                    queue.push_back(next.as_str());
                }
            }
        }
    }
    false
}

/// Phase 1: Bounded BFS transitive dependency closure within configured target
/// search roots, detecting cycles and duplicate identities without mapping.
fn discover_dependency_closure(
    main_data: &[u8],
    search_paths: &[PathBuf],
) -> Result<(
    Vec<DiscoveredModule>,
    Vec<String>,
    Vec<(String, String)>,
    bool,
)> {
    check_unsupported_symbol_versioning(main_data, "<main>")?;
    let (main_needed, _, bind_now) = parse_dynamic_deps_and_soname(main_data);

    let mut discovered: Vec<DiscoveredModule> = Vec::new();
    let mut visited_by_name: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut visited_by_identity: std::collections::HashMap<(PathBuf, String), usize> =
        std::collections::HashMap::new();
    let mut hle_modeled_libs: Vec<String> = Vec::new();
    let mut cycles_detected: Vec<(String, String)> = Vec::new();
    let mut edges: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut queue: std::collections::VecDeque<(String, String)> = main_needed
        .into_iter()
        .map(|dep| ("<main>".to_string(), dep))
        .collect();

    while let Some((requester, soname)) = queue.pop_front() {
        validate_soname_for_root_lookup(&soname)
            .with_context(|| format!("invalid dependency requested by `{requester}`"))?;

        if let Some(&idx) = visited_by_name.get(&soname) {
            let target_name = discovered[idx].canonical_soname.clone();
            if reaches_in_graph(&edges, &target_name, &requester) {
                cycles_detected.push((requester.clone(), target_name.clone()));
            }
            edges.entry(requester).or_default().push(target_name);
            continue;
        }

        let Some(canonical_path) = find_library_in_roots(&soname, search_paths) else {
            if is_hle_modeled_runtime_soname(&soname) {
                if !hle_modeled_libs.contains(&soname) {
                    hle_modeled_libs.push(soname);
                }
                continue;
            }
            anyhow::bail!(
                "missing required shared library `{soname}` (needed by `{requester}`) in configured target library roots"
            );
        };

        let lib_bin = LoadedBinary::from_file(&canonical_path)
            .with_context(|| format!("load shared library {}", canonical_path.display()))?;
        let blake3 = lib_bin.hash.clone();
        let bytes = lib_bin.inner().data.as_slice().to_vec();
        let machine = elf64_machine(&bytes)
            .with_context(|| format!("validate ELF64 header of shared library `{soname}`"))?;
        if machine != EM_X86_64 {
            anyhow::bail!(
                "shared library `{soname}` e_machine={machine} mismatch (expected {EM_X86_64})"
            );
        }
        check_unsupported_symbol_versioning(&bytes, &soname)?;

        if let Some(&idx) = visited_by_identity.get(&(canonical_path.clone(), blake3.clone())) {
            let target_name = discovered[idx].canonical_soname.clone();
            visited_by_name.insert(soname, idx);
            if reaches_in_graph(&edges, &target_name, &requester) {
                cycles_detected.push((requester.clone(), target_name.clone()));
            }
            edges.entry(requester).or_default().push(target_name);
            continue;
        }

        if discovered.len() >= MAX_SHARED_LIBS {
            anyhow::bail!(
                "transitive shared library closure exceeded bound of {MAX_SHARED_LIBS} modules"
            );
        }

        let (child_needed, dt_soname, _) = parse_dynamic_deps_and_soname(&bytes);
        let canonical_soname = dt_soname.unwrap_or_else(|| soname.clone());
        let idx = discovered.len();
        visited_by_name.insert(soname.clone(), idx);
        visited_by_name.insert(canonical_soname.clone(), idx);
        visited_by_identity.insert((canonical_path.clone(), blake3.clone()), idx);
        edges
            .entry(requester)
            .or_default()
            .push(canonical_soname.clone());

        for dep in &child_needed {
            queue.push_back((canonical_soname.clone(), dep.clone()));
        }

        discovered.push(DiscoveredModule {
            soname,
            canonical_soname,
            canonical_path,
            blake3,
            bytes,
            needed: child_needed,
        });
    }

    Ok((discovered, hle_modeled_libs, cycles_detected, bind_now))
}

/// Phase 2: Map every discovered library into `staged_state` in deterministic
/// order while checking segment collisions against main image and earlier libs.
fn map_discovered_libraries(
    staged_state: &mut MachineState,
    binary: &LoadedBinary,
    discovered: Vec<DiscoveredModule>,
) -> Result<Vec<MappedModule>> {
    let mut occupied_ranges: Vec<(u64, u64, String)> = binary
        .inner()
        .sections
        .iter()
        .filter(|s| s.virtual_size > 0)
        .map(|s| {
            (
                s.virtual_address,
                s.virtual_address.saturating_add(s.virtual_size),
                "<main>".to_string(),
            )
        })
        .collect();

    let mut mapped_modules = Vec::with_capacity(discovered.len());
    let mut next_base = SHARED_LIB_BASE_START;

    for module in discovered {
        let mapped = map_elf64_segments(
            staged_state,
            &module.bytes,
            next_base,
            EM_X86_64,
            &module.soname,
            Some(&mut occupied_ranges),
        )
        .with_context(|| {
            format!(
                "map shared lib {} ({})",
                module.soname,
                module.canonical_path.display()
            )
        })?;
        tracing::info!(
            "dynlink: mapped `{}` from {} at base=0x{:X} (blake3={})",
            module.soname,
            module.canonical_path.display(),
            mapped.base,
            module.blake3
        );
        if mapped.bias != 0 {
            let aligned_end = (mapped.max_end.saturating_add(0xFFF)) & !0xFFF;
            next_base = next_base
                .saturating_add(LIB_BASE_STRIDE)
                .max(aligned_end.saturating_add(0x1000));
        }
        mapped_modules.push(MappedModule {
            soname: module.soname,
            canonical_path: module.canonical_path,
            blake3: module.blake3,
            base: mapped.base,
            bias: mapped.bias,
            bytes: module.bytes,
            needed: module.needed,
        });
    }

    Ok(mapped_modules)
}

/// Phase 3: Build complete deterministic global symbol scope across `[main, lib_1, ...]`
/// enforcing visibility and strong-vs-weak rules while recording strong collisions.
fn build_global_symbol_scope(
    main_data: &[u8],
    main_bias: u64,
    mapped_modules: &[MappedModule],
) -> Result<(
    std::collections::HashMap<String, u64>,
    std::collections::HashMap<String, u64>,
    Vec<SymbolConflict>,
)> {
    let mut chosen: std::collections::HashMap<String, (u64, u8, String)> =
        std::collections::HashMap::new();
    let mut dep_globals: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut conflicts: Vec<SymbolConflict> = Vec::new();

    let mut ingest = |module: &str, bytes: &[u8], bias: u64, is_dep: bool| -> Result<()> {
        for (name, addr, bind) in collect_module_exports(bytes, bias, module, true)? {
            if is_dep {
                dep_globals.entry(name.clone()).or_insert(addr);
            }
            match chosen.get(&name) {
                None => {
                    chosen.insert(name, (addr, bind, module.to_string()));
                }
                // Linux (glibc `do_lookup_x`, musl `find_sym`) binds to the first
                // definition in scope order, weak or strong: a later strong
                // definition does not displace an earlier weak one.
                Some(&(prev_addr, prev_bind, ref prev_mod)) => {
                    if prev_bind == STB_GLOBAL && bind == STB_GLOBAL && prev_mod != module {
                        conflicts.push(SymbolConflict {
                            symbol: name,
                            chosen_module: prev_mod.clone(),
                            chosen_addr: prev_addr,
                            shadowed_module: module.to_string(),
                            shadowed_addr: addr,
                        });
                    }
                }
            }
        }
        Ok(())
    };

    ingest("<main>", main_data, main_bias, false)?;
    for module in mapped_modules {
        ingest(&module.soname, &module.bytes, module.bias, true)?;
    }

    let globals = chosen
        .into_iter()
        .map(|(name, (addr, _, _))| (name, addr))
        .collect();
    Ok((globals, dep_globals, conflicts))
}

/// What the HLE GOT path keeps from the main image when the strict closure
/// could not be satisfied.
pub(super) struct MainOnlyFixups {
    pub(super) globals: std::collections::HashMap<String, u64>,
    pub(super) hle_modeled_libs: Vec<String>,
}

/// Lenient, main-image-only relocation used when there are no library roots
/// and the strict pipeline refused (an unmodeled `DT_NEEDED`, or a relocation
/// outside the strict subset such as `R_X86_64_COPY`). Unlike the strict
/// pipeline it never fails on what it cannot resolve: RELATIVE / ABS64 /
/// self-defined symbol slots are written, everything else is left for the HLE
/// GOT patching. It is committed to `state` only if every write succeeds.
pub(super) fn apply_main_fixups_without_closure(
    state: &mut MachineState,
    binary: &LoadedBinary,
) -> Result<MainOnlyFixups> {
    let main_data = binary.inner().data.as_slice();
    let main_is_dyn = Elf(main_data).u16(16) == Some(ET_DYN);
    let main_bias = if main_is_dyn {
        binary
            .inner()
            .image_base
            .wrapping_add(crate::os::linux::image_info::elf_load_bias(
                binary.inner(),
                state.pie_placement,
            ))
    } else {
        0
    };
    let (needed, bind_now) = parse_dt_needed(main_data);
    let globals = collect_global_symbols(main_data, main_bias);

    let mut hle_modeled_libs: Vec<String> = Vec::new();
    for soname in needed {
        if is_hle_modeled_runtime_soname(&soname) && !hle_modeled_libs.contains(&soname) {
            hle_modeled_libs.push(soname);
        }
    }

    let eager = bind_now && !lazy_bind_enabled();
    let mut staged = state.clone();
    let stats = apply_rela_x86_64(&mut staged, main_data, main_bias, |name| {
        if eager {
            globals.get(name).copied()
        } else {
            None
        }
    })
    .context("apply main-image relocations without a library closure")?;
    tracing::info!(
        "dynlink: HLE GOT fallback — applied {} RELATIVE, {} ABS64 to the main image",
        stats.relative,
        stats.absolute
    );
    *state = staged;
    Ok(MainOnlyFixups {
        globals,
        hle_modeled_libs,
    })
}

/// Four-phase mini dynamic linker:
/// 1. Discover bounded transitive closure (failing on missing required modules)
/// 2. Map all modules into staged `MachineState` (checking range collisions)
/// 3. Construct complete global symbol scope with visibility/conflict tracking
/// 4. Validate and apply relocations for libraries and main before committing `state`.
pub(super) fn load_shared_libraries_with_paths(
    state: &mut MachineState,
    binary: &LoadedBinary,
    search_paths: &[PathBuf],
) -> Result<SharedLoadResult> {
    let main_data = binary.inner().data.as_slice();
    let main_base =
        binary
            .inner()
            .image_base
            .wrapping_add(crate::os::linux::image_info::elf_load_bias(
                binary.inner(),
                state.pie_placement,
            ));
    let main_is_dyn = Elf(main_data).u16(16) == Some(ET_DYN);
    let main_bias = if main_is_dyn { main_base } else { 0 };

    // Phase 1: Bounded transitive closure discovery.
    let (discovered, hle_modeled_libs, cycles_detected, bind_now) =
        discover_dependency_closure(main_data, search_paths)?;

    // Phase 2: Map every discovered library into a staged state copy.
    let mut staged_state = state.clone();
    let mapped_modules = map_discovered_libraries(&mut staged_state, binary, discovered)?;

    // Phase 3: Build global symbol scope across main and all mapped modules.
    let (globals, dep_globals, symbol_conflicts) =
        build_global_symbol_scope(main_data, main_bias, &mapped_modules)?;

    // Phase 4: Strict relocation across libraries and main against complete scope.
    let mut loaded_libs = Vec::with_capacity(mapped_modules.len());
    let mut identities = Vec::with_capacity(mapped_modules.len());
    for module in mapped_modules {
        let _lib_stats = apply_rela_x86_64_strict_with_copy_scope(
            &mut staged_state,
            &module.bytes,
            module.bias,
            &module.soname,
            |_| false,
            |name| globals.get(name).copied(),
            |name| dep_globals.get(name).copied(),
        )
        .with_context(|| format!("relocate shared library `{}`", module.soname))?;
        loaded_libs.push((module.soname.clone(), module.base));
        identities.push(LoadedLibIdentity {
            soname: module.soname,
            canonical_path: module.canonical_path,
            blake3: module.blake3,
            base: module.base,
            bias: module.bias,
            needed: module.needed,
        });
    }

    let has_hle_runtime = !hle_modeled_libs.is_empty();
    let hle_got_only = loaded_libs.is_empty() && hle_modeled_libs.is_empty();
    let iat_symbols = &binary.inner().iat_symbols;
    let main_allows_hle_slot = |slot: u64| -> bool {
        has_hle_runtime || (hle_got_only && iat_symbols.contains_key(&slot.wrapping_sub(main_bias)))
    };

    let mut bind_now_applied = false;
    let eager = bind_now && !lazy_bind_enabled();
    if eager {
        // Eager BIND_NOW: RELATIVE + symbols found in loaded modules.
        // Main imports belonging to HLE-modeled runtime libs remain for patch_imports.
        let stats = apply_rela_x86_64_strict_with_copy_scope(
            &mut staged_state,
            main_data,
            main_bias,
            "<main>",
            main_allows_hle_slot,
            |name| globals.get(name).copied(),
            |name| dep_globals.get(name).copied(),
        )
        .context("relocate main ELF dynamic entries")?;
        bind_now_applied = stats.jump_slot > 0 || stats.relative > 0 || stats.glob_dat > 0;
    } else {
        let stats = apply_rela_x86_64_strict_with_copy_scope(
            &mut staged_state,
            main_data,
            main_bias,
            "<main>",
            |_| true,
            |_name| None,
            |name| dep_globals.get(name).copied(),
        )
        .context("apply RELATIVE fixups for lazy PLT mode")?;
        tracing::info!(
            "dynlink: lazy bind mode — applied {} RELATIVE, JUMP_SLOT deferred",
            stats.relative
        );
    }

    *state = staged_state;
    Ok(SharedLoadResult {
        loaded_libs,
        identities,
        hle_modeled_libs,
        cycles_detected,
        symbol_conflicts,
        bind_now_applied,
        globals,
    })
}

/// Build a lazy PLT table from main binary `iat_symbols` + shared globals.
pub fn build_plt_lazy_table(
    binary: &LoadedBinary,
    globals: std::collections::HashMap<String, u64>,
) -> PltLazyTable {
    let is_64bit = binary.inner().is_64bit;
    let mut entries: Vec<(u64, String)> = binary
        .inner()
        .iat_symbols
        .iter()
        .map(|(&addr, name)| {
            let bare = name
                .split('@')
                .next()
                .unwrap_or(name)
                .split('!')
                .next_back()
                .unwrap_or(name)
                .to_string();
            (addr, bare)
        })
        .collect();
    entries.sort_by_key(|(addr, _)| *addr);
    PltLazyTable {
        entries,
        globals,
        is_64bit,
    }
}

/// Write lazy markers into GOT slots (in-memory). Call after sections are mapped.
pub fn install_lazy_got(state: &mut MachineState, table: &PltLazyTable) -> Result<()> {
    let ptr_size = if table.is_64bit { 8 } else { 4 };
    for (i, (got_va, name)) in table.entries.iter().enumerate() {
        let mark = make_lazy_mark_for_arch(i, table.is_64bit);
        let bytes = crate::pcode::state::encode_u64(mark, ptr_size, state.spaces_layout.big_endian);
        state.write_ram_unwatched(*got_va, &bytes[..ptr_size])?;
        tracing::debug!(
            "plt lazy install: [{}] {} GOT 0x{:X} mark=0x{:X}",
            i,
            name,
            got_va,
            mark
        );
    }
    Ok(())
}
