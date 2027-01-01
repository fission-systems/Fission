use std::collections::{HashMap, HashSet};

use fission_loader::{FunctionCandidateInfo, FunctionInfo, LoadedBinary};
use fission_sleigh::runtime::{DecodeContract, RuntimeFrontendStatus, RuntimeSleighFrontend};
use rayon::prelude::*;

use super::candidate_validation::{
    is_padded_leaf, validate_subroutine_candidate, validate_subroutine_candidate_in_context,
};
use super::control_flow_scan::{ControlFlowReferences, scan_executable_sections};
use super::coverage_decode::DecodeCache;
use super::data_references::scan_data_code_pointers;
use super::discovery_diag_enabled;
use super::extent::{
    StatedExtents, WalkContext, Walls, compute_extents, publish_extents, publishes_sizes,
};
use super::ghidra_patterns::scan_ghidra_patterns;
use super::instruction_boundaries::{
    InstructionCoverage, is_plausible_function_boundary_for_candidate,
};
use super::ranges::{executable_ranges, is_in_executable_ranges, runtime_load_spec_for};
use super::tail_calls::scan_tail_call_targets;
use super::targets::{
    ThunkAbi, discovery_candidate_targets, import_thunk_slot, is_target_no_return,
};
use super::thumb::{decode_context_for_address, has_settled_mode};
use super::types::FunctionDiscoveryReport;
use crate::analysis::control_flow_facts::{decode_memory_context_for, function_max_bytes};
use crate::analysis::runtime_callback::{
    entry_register_namer, is_libc_start_main_symbol, runtime_callback_from_entry_pcode,
};

pub fn discover_functions_with_runtime(binary: &mut LoadedBinary) -> FunctionDiscoveryReport {
    super::persisted::discover_or_replay(
        fission_core::analysis_cache::active(),
        binary,
        discover_functions_uncached,
    )
}

fn discover_functions_uncached(binary: &mut LoadedBinary) -> FunctionDiscoveryReport {
    let mut report = FunctionDiscoveryReport::default();
    let Some(load_spec) = runtime_load_spec_for(binary) else {
        report.unsupported_runtime = true;
        return report;
    };

    let Ok(frontend) = RuntimeSleighFrontend::new_for_load_spec(load_spec) else {
        report.unsupported_runtime = true;
        return report;
    };
    if frontend.status() != RuntimeFrontendStatus::ExecutableCandidate {
        report.unsupported_runtime = true;
        return report;
    }

    let executable_ranges = executable_ranges(binary);
    let thunk_abi = ThunkAbi::for_binary(binary);
    let ControlFlowReferences {
        decoded_instruction_count: total_decoded,
        call_targets,
        direct_call_targets,
        jump_targets,
        jump_edges,
        decodes,
    } = scan_executable_sections(binary, &frontend);

    // A call into an import thunk whose import does not return (a PLT stub of
    // `__stack_chk_fail`) ends its block. The thunk is named only once it is
    // accepted below, so every walk and boundary check before then asks here.
    // A call the sweep could not decode (a Thumb `blx` into an ARM stub) is
    // probed when a walk first meets it.
    let mut thunk_entries: Vec<u64> = call_targets
        .iter()
        .chain(jump_targets.iter())
        .copied()
        .filter(|address| is_in_executable_ranges(*address, &executable_ranges))
        .collect();
    thunk_entries.sort_unstable();
    thunk_entries.dedup();
    let no_return_thunks: Vec<u64> = thunk_entries
        .par_iter()
        .copied()
        .filter(|&address| {
            import_thunk_slot(binary, &frontend, &thunk_abi, address, &decodes)
                .is_some_and(|(slot, _)| is_target_no_return(binary, slot))
        })
        .collect();
    let decodes = decodes
        .with_no_return_thunks(no_return_thunks)
        .with_thunk_probe(thunk_abi.clone());
    if discovery_diag_enabled() {
        eprintln!(
            "DISCOVERY_DIAG: no_return_thunks={}",
            decodes.no_return_thunk_count()
        );
    }

    let entry_runtime_main = discover_entry_runtime_main(
        binary,
        &frontend,
        &executable_ranges,
        &thunk_abi,
        &thunk_entries,
        &decodes,
    );
    let entry_runtime_main = entry_runtime_main.map(|(main_addr, low_bit_mode)| {
        if low_bit_mode {
            binary.mark_low_bit_mode_start(main_addr);
        }
        main_addr
    });
    if let Some(main_addr) = entry_runtime_main {
        let mut renamed_existing = false;
        for func in &mut binary.functions {
            // Only a nameless entry or the placeholder discovery itself spells
            // for this address; a symbol or debug name is kept.
            if !func.is_import
                && func.address == main_addr
                && (func.name.is_empty() || func.name == format!("sub_{main_addr:x}"))
            {
                func.name = "main".to_string();
                renamed_existing = true;
            }
        }
        if renamed_existing {
            binary.rebuild_function_indices();
        }
    }

    report.decoded_instruction_count = total_decoded;
    report.call_target_count = call_targets.len();
    report.jump_target_count = jump_targets.len();

    let known_function_addresses: HashSet<u64> =
        binary.functions.iter().map(|f| f.address).collect();
    // Heuristic scanners (`data_refs`, pattern hits, tail calls) can pick up
    // switch-case targets of absolute jump tables that lie strictly inside a
    // known sized function (e.g. Go `pclntab` functions whose indirect dispatch
    // stops the coverage walk). Exclude those interior addresses up front.
    let sized_function_ranges = build_sized_function_ranges(&binary.functions);
    let mut coverage_seeds = known_function_addresses.clone();
    coverage_seeds.extend(call_targets.iter().copied());
    if let Some(main_addr) = entry_runtime_main {
        coverage_seeds.insert(main_addr);
    }

    let mut all_references = HashSet::new();
    all_references.extend(call_targets.iter().copied());
    all_references.extend(jump_targets.iter().copied());

    let mut candidates = discovery_candidate_targets(call_targets, &jump_targets);
    let call_candidate_count = candidates.len();
    // These addresses already seed the downstream known set and will be
    // rejected at insertion. Keep their references and coverage seeds, but
    // avoid decoding their bodies again solely to validate a new start.
    candidates.retain(|address| {
        !known_function_addresses.contains(address)
            || !binary.function_addr_index.contains_key(address)
    });
    if discovery_diag_enabled() {
        eprintln!(
            "DISCOVERY_DIAG: candidates={} already_known={} validate_stage_start",
            candidates.len(),
            call_candidate_count - candidates.len(),
        );
    }
    let validate_start = std::time::Instant::now();

    let valid_call_targets: Vec<u64> = candidates
        .par_iter()
        .copied()
        .filter_map(|addr| {
            let bytes = binary.view_bytes(addr, 1)?;
            if bytes[0] == 0xcc || bytes[0] == 0x90 {
                return None;
            }
            let mut local_cache = HashMap::new();
            let empty_known = HashSet::new();
            let (valid, _) = validate_subroutine_candidate(
                binary,
                &frontend,
                addr,
                3,
                4000,
                true,
                &empty_known,
                &mut local_cache,
                Some(&all_references),
                &decodes,
            );
            // A call into an import thunk is a call to the import, whether or
            // not the thunk passes as a routine on its own: a PE `jmp [IAT]`
            // thunk is one instruction, below the minimum a routine needs, and
            // an ARM PLT entry in a Thumb image does not decode in its mode.
            // It is a start because the loader names its slot.
            (valid
                || (direct_call_targets.binary_search(&addr).is_ok()
                    && !is_strictly_inside_sized_function(addr, &sized_function_ranges)
                    && is_padded_leaf(binary, &frontend, addr, &all_references, &decodes))
                || import_thunk_slot(binary, &frontend, &thunk_abi, addr, &decodes).is_some())
            .then_some(addr)
        })
        .collect();
    if discovery_diag_enabled() {
        eprintln!(
            "DISCOVERY_DIAG: validate_stage={:?}",
            validate_start.elapsed()
        );
    }
    if discovery_diag_enabled() {
        eprintln!(
            "SCANNER_STATS: call_targets validated = {} / {}",
            valid_call_targets.len(),
            candidates.len()
        );
    }
    let mut candidates = valid_call_targets;
    // A tail call (`b stub`) enters an import thunk as surely as a call does,
    // and a jump target is never a function start by itself; one that is an
    // import thunk is.
    let mut thunk_jump_targets: Vec<u64> = jump_targets
        .par_iter()
        .copied()
        .filter(|address| {
            !binary.function_addr_index.contains_key(address)
                && is_in_executable_ranges(*address, &executable_ranges)
                && import_thunk_slot(binary, &frontend, &thunk_abi, *address, &decodes).is_some()
        })
        .collect();
    thunk_jump_targets.sort_unstable();
    thunk_jump_targets.dedup();
    candidates.extend(thunk_jump_targets);
    let tail_start = std::time::Instant::now();

    let valid_symbol_seeds: Vec<FunctionCandidateInfo> = binary
        .function_candidates
        .par_iter()
        .filter(|seed| !known_function_addresses.contains(&seed.address))
        .filter_map(|seed| {
            let mut local_cache = HashMap::new();
            let (valid_routine, _) = validate_subroutine_candidate(
                binary,
                &frontend,
                seed.address,
                1,
                4000,
                true,
                &known_function_addresses,
                &mut local_cache,
                Some(&all_references),
                &decodes,
            );
            (valid_routine
                || import_thunk_slot(binary, &frontend, &thunk_abi, seed.address, &decodes)
                    .is_some())
            .then(|| seed.clone())
        })
        .collect();
    candidates.extend(valid_symbol_seeds.iter().map(|seed| seed.address));
    if let Some(main_addr) = entry_runtime_main
        && !known_function_addresses.contains(&main_addr)
    {
        candidates.push(main_addr);
    }
    // Starts that only a reference or signature scan names. See
    // `FunctionInfo::is_scan_inferred`.
    let mut scan_inferred: HashSet<u64> = HashSet::new();

    let mut coverage = InstructionCoverage::build(
        binary,
        &frontend,
        &coverage_seeds,
        &executable_ranges,
        &decodes,
    );

    let mut all_known = known_function_addresses;
    all_known.extend(candidates.iter().copied());

    let data_starts = scan_data_code_pointers(
        binary,
        &frontend,
        &executable_ranges,
        &all_known,
        Some(&all_references),
        &decodes,
    );
    all_references.extend(data_starts.iter().map(|start| start.address));
    let mut data_refs: Vec<u64> = Vec::with_capacity(data_starts.len());
    for start in data_starts {
        if coverage.covers(start.address)
            || is_strictly_inside_sized_function(start.address, &sized_function_ranges)
        {
            continue;
        }
        if start.low_bit_mode {
            binary.mark_low_bit_mode_start(start.address);
        }
        data_refs.push(start.address);
    }
    if discovery_diag_enabled() {
        eprintln!("SCANNER_STATS: data_refs={}", data_refs.len());
    }
    coverage.add_function_starts(binary, &frontend, &data_refs, &executable_ranges, &decodes);
    candidates.extend(data_refs.clone());
    scan_inferred.extend(data_refs.iter().copied());
    all_known.extend(data_refs.clone());

    // MSVC C++ exception-handling FuncInfo tables (x86 only -- see
    // msvc_eh's module doc). Unlike every other scanner here, catch
    // handlers and unwind actions are reachable *only* from these
    // tables, never from code -- structurally invisible otherwise.
    //
    // Deliberately skips `validate_subroutine_candidate`'s CFG-shape
    // heuristic (does this decode to something that looks like a
    // normal function start/body?) and `is_plausible_function_boundary` (is there
    // padding or a terminator right before this address?): a real
    // catch/unwind handler routinely starts mid-instruction-stream
    // right after another call ends, or opens with a `call` of its
    // own rather than a typical prologue -- confirmed on a real
    // catch handler this scanner found (`sqlite3.dll`'s
    // `Catch_All@0x101c36c5` per Ghidra's own naming) that both of
    // those checks reject outright. The FuncInfo/UnwindMap/
    // TryBlockMap chain's own bounds/same-section checks (already
    // applied in `msvc_eh::scan_msvc_eh_funcinfo`) are the actual
    // validation here, the same way Ghidra's own `PEExceptionAnalyzer`
    // trusts a validated `EHFunctionInfoModel` without any additional
    // disassembly-based check.
    let raw_eh_candidates = super::msvc_eh::scan_msvc_eh_funcinfo(binary);
    let mut eh_funcinfo_hits: Vec<u64> = raw_eh_candidates
        .into_iter()
        .filter(|&addr| {
            !coverage.covers(addr)
                && !all_known.contains(&addr)
                && is_in_executable_ranges(addr, &executable_ranges)
        })
        .collect();
    eh_funcinfo_hits.sort_unstable();
    if discovery_diag_enabled() {
        eprintln!("SCANNER_STATS: msvc_eh_funcinfo={}", eh_funcinfo_hits.len());
    }
    coverage.add_function_starts(
        binary,
        &frontend,
        &eh_funcinfo_hits,
        &executable_ranges,
        &decodes,
    );
    candidates.extend(eh_funcinfo_hits.clone());
    all_known.extend(eh_funcinfo_hits);

    // SafeSEH handler table + Control Flow Guard check-function
    // pointer, from IMAGE_LOAD_CONFIG_DIRECTORY (x86 only -- see
    // load_config's module doc). Same "PE-metadata-only reachability"
    // rationale and same trust level as msvc_eh_funcinfo above: every
    // SafeSEH entry is, by construction, a real handler the OS loader
    // itself validates before ever running it.
    let raw_load_config_candidates = super::load_config::scan_load_config_candidates(binary);
    let mut load_config_hits: Vec<u64> = raw_load_config_candidates
        .into_iter()
        .filter(|&addr| {
            !coverage.covers(addr)
                && !all_known.contains(&addr)
                && is_in_executable_ranges(addr, &executable_ranges)
        })
        .collect();
    load_config_hits.sort_unstable();
    if discovery_diag_enabled() {
        eprintln!("SCANNER_STATS: load_config={}", load_config_hits.len());
    }
    coverage.add_function_starts(
        binary,
        &frontend,
        &load_config_hits,
        &executable_ranges,
        &decodes,
    );
    candidates.extend(load_config_hits.clone());
    all_known.extend(load_config_hits);

    // Ghidra XML static patterns (x86-64win / x86win)
    let pattern_starts = scan_ghidra_patterns(
        binary,
        &frontend,
        &executable_ranges,
        &all_known,
        &coverage,
        Some(&all_references),
        &decodes,
    );
    // Walk plausible-boundary starts first (pre-seeded so adjacent mixed-mode
    // functions terminate cleanly at each other) and only accept remaining
    // pattern hits that remain uncovered afterward, preventing interior
    // prologue bytes (e.g. callee-saved register pushes) from becoming `sub_*`.
    let mut plausible_addrs: Vec<u64> = Vec::new();
    let mut fallback_candidates: Vec<(u64, bool)> = Vec::new();
    for start in pattern_starts {
        if is_plausible_function_boundary_for_candidate(
            binary,
            Some((&frontend, &decodes)),
            start.address,
            start.low_bit_mode,
        ) {
            if start.low_bit_mode {
                binary.mark_low_bit_mode_start(start.address);
            }
            plausible_addrs.push(start.address);
        } else {
            fallback_candidates.push((start.address, start.low_bit_mode));
        }
    }
    plausible_addrs.sort_unstable();
    plausible_addrs.dedup();
    coverage.add_function_starts(
        binary,
        &frontend,
        &plausible_addrs,
        &executable_ranges,
        &decodes,
    );
    fallback_candidates.sort_unstable_by_key(|&(addr, low_bit)| (addr, !low_bit));
    let mut xml_hits = plausible_addrs;
    xml_hits.extend(coverage.filter_and_add_uncovered_starts(
        binary,
        &frontend,
        &fallback_candidates,
        &executable_ranges,
        &decodes,
    ));
    xml_hits.retain(|&addr| !is_strictly_inside_sized_function(addr, &sized_function_ranges));
    if discovery_diag_enabled() {
        eprintln!("SCANNER_STATS: xml_hits={}", xml_hits.len());
    }
    candidates.extend(xml_hits.clone());
    scan_inferred.extend(xml_hits.iter().copied());
    all_known.extend(xml_hits);

    if !jump_edges.is_empty() {
        let mut tail_call_targets = scan_tail_call_targets(
            binary,
            &frontend,
            &jump_edges,
            &all_known,
            &coverage,
            &all_references,
            &decodes,
        );
        tail_call_targets
            .retain(|&addr| !is_strictly_inside_sized_function(addr, &sized_function_ranges));
        if discovery_diag_enabled() {
            eprintln!("SCANNER_STATS: tail_calls={}", tail_call_targets.len());
        }
        coverage.add_function_starts(
            binary,
            &frontend,
            &tail_call_targets,
            &executable_ranges,
            &decodes,
        );
        candidates.extend(tail_call_targets.iter().copied());
        scan_inferred.extend(tail_call_targets.iter().copied());
        all_known.extend(tail_call_targets);
    }

    // Calls made by functions found after the sweep, decoded in their own
    // mode by the coverage walks: a Thumb function an ARM image's sweep read
    // as ARM still calls its imports through the PLT.
    let known_candidates: HashSet<u64> = candidates.iter().copied().collect();
    let walked_thunks: Vec<u64> = coverage
        .call_targets()
        .par_iter()
        .copied()
        .filter(|address| {
            !known_candidates.contains(address)
                && !binary.function_addr_index.contains_key(address)
                && is_in_executable_ranges(*address, &executable_ranges)
                && import_thunk_slot(binary, &frontend, &thunk_abi, *address, &decodes).is_some()
        })
        .collect();
    candidates.extend(walked_thunks);

    candidates.sort_unstable();
    candidates.dedup();

    let valid_symbol_seed_by_address: HashMap<u64, FunctionCandidateInfo> = valid_symbol_seeds
        .into_iter()
        .map(|seed| (seed.address, seed))
        .collect();

    let mut accepted = Vec::new();
    for target in candidates {
        if binary.function_addr_index.contains_key(&target) {
            continue;
        }
        if is_in_executable_ranges(target, &executable_ranges) {
            accepted.push(target);
        }
    }

    report.accepted_function_count = accepted.len();
    if !accepted.is_empty() {
        for address in accepted {
            let seed = valid_symbol_seed_by_address.get(&address);
            let thunk = import_thunk_slot(binary, &frontend, &thunk_abi, address, &decodes);
            // A thunk found in the alternate (Thumb) mode where the address
            // would not otherwise decode in it keeps that mode for every later
            // decode of it.
            if let Some((_, context)) = thunk
                && context.is_some()
                && context == frontend.low_bit_code_mode_override()
                && decode_context_for_address(binary, &frontend, address, None) != context
            {
                binary.mark_low_bit_mode_start(address);
            }
            let thunk_target = thunk.map(|(slot, _)| slot);
            let import_identity = thunk_target
                .and_then(|target| binary.iat_symbols.get(&target))
                .map(|name| split_import_identity(name));
            let is_thunk_like = thunk_target.is_some();
            let is_entry_main = !is_thunk_like
                && entry_runtime_main == Some(address)
                && binary.functions.iter().all(|f| f.name != "main");
            binary.functions.push(FunctionInfo {
                name: import_identity
                    .as_ref()
                    .map(|(_, name)| name.clone())
                    .or_else(|| seed.map(|seed| seed.name.clone()))
                    .or_else(|| is_entry_main.then(|| "main".to_string()))
                    .unwrap_or_else(|| format!("sub_{address:x}")),
                address,
                size: 0,
                is_export: false,
                is_import: false,
                origin: if is_thunk_like {
                    Some("sleigh-import-thunk".to_string())
                } else if let Some(seed) = seed {
                    Some(seed.origin.clone())
                } else if is_entry_main {
                    Some("entry-runtime-callback".to_string())
                } else if scan_inferred.contains(&address) {
                    Some(FunctionInfo::SCAN_INFERRED_ORIGIN.to_string())
                } else {
                    None
                },
                kind: if is_thunk_like {
                    Some("import_thunk".to_string())
                } else if is_entry_main {
                    Some("entry_callback".to_string())
                } else {
                    seed.map(|_| "validated_symbol".to_string())
                },
                source_section: seed.and_then(|seed| seed.source_section.clone()),
                external_library: import_identity.and_then(|(library, _)| library),
                is_thunk_like,
                thunk_target,
            });
        }
        binary.functions.sort_by_key(|function| function.address);
        binary.functions_sorted = true;
        binary.rebuild_function_indices();
    }

    (report.extent_closed_count, report.extent_open_count) =
        publish_function_sizes(binary, &frontend, &decodes, &executable_ranges);
    report.decode_count = decodes.decode_count();
    if discovery_diag_enabled() {
        eprintln!("DISCOVERY_DIAG: tail_stage={:?}", tail_start.elapsed());
        eprintln!(
            "DISCOVERY_DIAG: decodes={} swept={}",
            report.decode_count, report.decoded_instruction_count
        );
    }
    report
}

/// Walk the functions that may take a size for where their control flow ends
/// and publish the sizes that are proven. Returns how many walks closed and how
/// many stayed open.
fn publish_function_sizes(
    binary: &mut LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    decodes: &DecodeCache,
    executable_ranges: &[(u64, u64)],
) -> (usize, usize) {
    let isa_verified = publishes_sizes(binary);
    if !isa_verified {
        return (0, 0);
    }
    let stated = StatedExtents::of(&binary.functions);
    let mut starts: Vec<u64> = binary
        .functions
        .iter()
        .filter(|function| {
            stated.may_take_size(function) && has_settled_mode(binary, frontend, function.address)
        })
        .map(|function| function.address)
        .collect();
    if starts.is_empty() {
        return (0, 0);
    }
    starts.sort_unstable();
    starts.dedup();
    let mut walkable = Vec::new();
    let (mut firm, mut inferred) = (Vec::new(), Vec::new());
    for function in &binary.functions {
        if function.is_scan_inferred() {
            inferred.push(function.address);
        } else {
            firm.push(function.address);
        }
        if !function.is_import && has_settled_mode(binary, frontend, function.address) {
            walkable.push(function.address);
        }
    }
    firm.sort_unstable();
    inferred.sort_unstable();
    walkable.sort_unstable();
    let walks = compute_extents(
        &WalkContext {
            binary,
            frontend,
            decodes,
            executable_ranges,
            walls: Walls {
                firm: &firm,
                inferred: &inferred,
            },
        },
        &starts,
        &walkable,
    );
    publish_extents(&mut binary.functions, &walks, isa_verified)
}

fn discover_entry_runtime_main(
    binary: &LoadedBinary,
    frontend: &RuntimeSleighFrontend,
    executable_ranges: &[(u64, u64)],
    thunk_abi: &ThunkAbi,
    thunk_entries: &[u64],
    decodes: &super::coverage_decode::DecodeCache,
) -> Option<(u64, bool)> {
    if !binary.format.to_ascii_lowercase().starts_with("elf")
        || binary.entry_point == 0
        || binary
            .functions
            .iter()
            .any(|f| !f.is_import && f.name == "main")
    {
        return None;
    }

    let mut libc_start_main_targets: HashSet<u64> = binary
        .iat_symbols
        .iter()
        .filter(|(_, name)| is_libc_start_main_symbol(name))
        .map(|(&slot, _)| slot)
        .collect();
    for reloc in &binary.relocations {
        if reloc
            .symbol_name
            .as_deref()
            .is_some_and(is_libc_start_main_symbol)
        {
            libc_start_main_targets.insert(reloc.address);
        }
    }
    for func in &binary.functions {
        if (func.is_import || func.is_thunk_like) && is_libc_start_main_symbol(&func.name) {
            libc_start_main_targets.insert(func.address);
            if let Some(slot) = func.thunk_target {
                libc_start_main_targets.insert(slot);
            }
        }
    }
    for &addr in thunk_entries {
        if let Some((slot, _)) = import_thunk_slot(binary, frontend, thunk_abi, addr, decodes)
            && binary
                .iat_symbols
                .get(&slot)
                .is_some_and(|name| is_libc_start_main_symbol(name))
        {
            libc_start_main_targets.insert(addr);
        }
    }
    libc_start_main_targets.remove(&0);
    if libc_start_main_targets.is_empty() {
        return None;
    }

    let register_namer = entry_register_namer(binary)?;
    let entry_state = frontend.normalize_low_bit_code_address(binary.entry_point);
    let context_override = decode_context_for_address(
        binary,
        frontend,
        binary.entry_point,
        entry_state.context_override,
    );
    let max_bytes = function_max_bytes(binary, entry_state.address, 4096);
    let bytes = binary.view_bytes(entry_state.address, max_bytes)?;
    let memory_context = decode_memory_context_for(binary, entry_state.address, max_bytes);
    let entry_pcode = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            bytes,
            entry_state.address,
            DecodeContract::decomp_function(128),
            &memory_context,
            context_override,
        )
        .ok()?;

    let callback = runtime_callback_from_entry_pcode(
        &entry_pcode.function,
        &register_namer,
        &libc_start_main_targets,
        None,
    )?;
    // A Thumb `main` is passed with bit 0 set: the function starts at the
    // even address, in the low-bit mode.
    let callback_state = frontend.normalize_low_bit_code_address(callback);
    let low_bit_mode = callback_state.context_override.is_some();
    let callback = callback_state.address;
    if !is_in_executable_ranges(callback, executable_ranges) {
        return None;
    }
    if binary.function_addr_index.contains_key(&callback) {
        return Some((callback, low_bit_mode));
    }
    let mut local_cache = HashMap::new();
    let empty_known = HashSet::new();
    let decode_context = if low_bit_mode {
        callback_state.context_override
    } else {
        decode_context_for_address(binary, frontend, callback, None)
    };
    let (valid, _) = validate_subroutine_candidate_in_context(
        binary,
        frontend,
        callback,
        1,
        4000,
        true,
        &empty_known,
        &mut local_cache,
        None,
        decode_context,
        decodes,
    );
    valid.then_some((callback, low_bit_mode))
}

fn split_import_identity(name: &str) -> (Option<String>, String) {
    match name.split_once('!') {
        Some((library, symbol)) if !symbol.is_empty() => {
            (Some(library.to_string()), symbol.to_string())
        }
        _ => (None, name.to_string()),
    }
}

fn build_sized_function_ranges(functions: &[FunctionInfo]) -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = functions
        .iter()
        .filter(|f| f.size > 0 && !f.is_import && !f.is_thunk_like)
        .map(|f| (f.address, f.address.saturating_add(f.size)))
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start < last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

fn is_strictly_inside_sized_function(address: u64, ranges: &[(u64, u64)]) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start < address);
    idx > 0 && address < ranges[idx - 1].1
}

#[cfg(test)]
mod sized_range_tests {
    use super::*;

    #[test]
    fn interior_addresses_of_sized_functions_are_excluded_but_boundaries_are_kept() {
        let funcs = vec![
            FunctionInfo {
                name: "runtime.typehash".to_string(),
                address: 0x401000,
                size: 0x200,
                ..Default::default()
            },
            FunctionInfo {
                name: "import_thunk".to_string(),
                address: 0x402000,
                size: 0x40,
                is_import: true,
                is_thunk_like: true,
                ..Default::default()
            },
            FunctionInfo {
                name: "unsized".to_string(),
                address: 0x403000,
                size: 0,
                ..Default::default()
            },
        ];
        let ranges = build_sized_function_ranges(&funcs);
        assert_eq!(ranges, vec![(0x401000, 0x401200)]);
        assert!(!is_strictly_inside_sized_function(0x401000, &ranges));
        assert!(is_strictly_inside_sized_function(0x401050, &ranges));
        assert!(is_strictly_inside_sized_function(0x4011ff, &ranges));
        assert!(!is_strictly_inside_sized_function(0x401200, &ranges));
        assert!(!is_strictly_inside_sized_function(0x402010, &ranges));
        assert!(!is_strictly_inside_sized_function(0x403010, &ranges));
    }
}
