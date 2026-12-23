use crate::decode_rust_sleigh_pcode;
use crate::pipeline::rust_sleigh::apply_spec_overrides;
use crate::pipeline::rust_sleigh::decode_rust_sleigh_pcode_with_completion;
use crate::{
    ArgumentTransfer, CallEdgeKind, CallEffectSummarySource, CallTargetProvenance, CallTargetRef,
    EntryRegisterParamUse, NirCallEffectSummary, NirCallParamRule, NirCallPointerPointee,
    NirCallPrototypeSummary, NirCalleeStackFrame, NirFunctionHints, NirFunctionType,
    NirPointerTypeAlias, NirStackOffsetBase, NirStructFieldHint, NirStructTypeHint, NirType,
    NirTypeContext, PcodeFunction, PcodeOpcode, RegisterNamer, infer_entry_register_param_use,
};
use fission_analysis_db::SymbolKind;

use fission_core::core::ghidra_no_return::{
    binary_format_to_ghidra_format, ghidra_no_return_index,
};
use fission_core::{normalize_named_type_identity, sanitize_symbol_name};
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::types::DwarfLocation;
use fission_midend_normalize::prelude::pre_hir_function_expr_nodes_fit_budget;
use fission_signatures::golang_typeinfo::GoTypeinfoDatabase;
use fission_signatures::win_types::WindowsStructures;
use fission_signatures::{
    SIGNATURE_RESOURCES, is_known_variadic_runtime_symbol, pointer_surface_type_name_is_specific,
    runtime_api_parameter_surface_type, symbol_for_win_api_database_lookup,
};
use fission_static::analysis::decomp::facts::FactProvenance;
use fission_static::analysis::decomp::facts::FactStore;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};

mod caller_returns;

fn get_well_known_function_hints(name: &str) -> Option<NirFunctionHints> {
    let lower = name.to_ascii_lowercase();
    if lower == "main" || lower == "wmain" || lower == "winmain" || lower == "wwinmain" {
        return None;
    }
    // The database is a map; scanning all 115,900 signatures to find one by
    // name was doing a lookup the long way, once per function.
    let matched_sig = SIGNATURE_RESOURCES.api_signature(name)?;

    let mut param_names = Vec::new();
    let mut param_type_names = HashMap::new();
    for (index, param) in matched_sig.params.iter().enumerate() {
        param_names.push(param.name.clone());
        param_type_names.insert(
            index,
            runtime_api_parameter_surface_type(name, index, &param.type_name),
        );
    }

    Some(NirFunctionHints {
        param_names,
        param_type_names,
        variadic_fixed_arity: None,
        stack_local_names: HashMap::new(),
        stack_local_type_names: HashMap::new(),
        debug_stack_local_names: HashMap::new(),
        debug_stack_local_type_names: HashMap::new(),
        debug_stack_offset_base: NirStackOffsetBase::BuilderFrame,
        return_type_name: Some(matched_sig.return_type.clone()),
        register_local_names: HashMap::new(),
        register_local_type_names: HashMap::new(),
        knowledge_sources: Default::default(),
    })
}

/// Whether the function at `address` *is* the library function its name says.
///
/// A name alone is not evidence: a first-party `int encrypt(int)` shares its
/// name with glibc's `void encrypt(char *, int)`, and taking that prototype
/// replaced the recovered return type and parameters (and printed the body as
/// `return;`). The API database may describe a function's own signature only
/// when something other than the spelling ties the function to a library: it
/// is an import (or a thunk that jumps through an import slot, which the call
/// target index already files as an import), or a FID match named it.
fn function_is_library_function(
    target_ref: &CallTargetRef,
    fact_store: &FactStore,
    address: u64,
) -> bool {
    target_ref.provenance == CallTargetProvenance::Import
        || fact_store.chosen_name_fact(address).is_some_and(|fact| {
            matches!(
                fact.provenance,
                FactProvenance::StrongFid | FactProvenance::StrongFunctionDb
            ) && sanitize_nir_symbol_name(&fact.name) == target_ref.symbol
        })
}

fn get_go_function_hints(name: &str, binary: &LoadedBinary) -> Option<NirFunctionHints> {
    let go_ver = binary.go_version.as_deref()?;
    let goos = GoTypeinfoDatabase::goos_from_format(&binary.format);
    let goarch = GoTypeinfoDatabase::goarch_from_spec(binary.is_64bit, &binary.arch_spec);
    let db = GoTypeinfoDatabase::get_cached(go_ver, goos, goarch)?;
    let sig = db.get_func(name)?;

    let mut param_names = Vec::new();
    let mut param_type_names = HashMap::new();
    for (index, (pname, ptype)) in sig.params.iter().enumerate() {
        param_names.push(pname.clone());
        param_type_names.insert(index, ptype.clone());
    }
    let return_type_name = sig.results.first().map(|(_, t)| t.clone());

    Some(NirFunctionHints {
        param_names,
        param_type_names,
        variadic_fixed_arity: None,
        stack_local_names: HashMap::new(),
        stack_local_type_names: HashMap::new(),
        debug_stack_local_names: HashMap::new(),
        debug_stack_local_type_names: HashMap::new(),
        debug_stack_offset_base: NirStackOffsetBase::BuilderFrame,
        return_type_name,
        register_local_names: HashMap::new(),
        register_local_type_names: HashMap::new(),
        knowledge_sources: Default::default(),
    })
}

/// Per-binary memo for the parts of `NirTypeContext` that do not depend on the
/// function being decompiled.
///
/// `build_nir_type_context` takes an address, but `all_target_refs` is derived
/// from the whole program, so `build_nir_call_param_rules` produced identical
/// output for every function in a binary and was recomputed for each one. It
/// walks all 151,408 signatures and every one of their 835,245 parameters to
/// arrive at ~716 rules -- 4.5ms per function, on a corpus run once per row.
///
/// Keyed by the binary's Blake3 hash, so two different binaries in one process
/// do not share an entry and the same binary re-decompiled reuses one.
const BINARY_SCOPED_RULES_CACHE_CAPACITY: usize = 256;

static BINARY_SCOPED_RULES: LazyLock<
    Mutex<fission_util::lru::LruCache<(String, bool, u128), Arc<Vec<NirCallParamRule>>>>,
> = LazyLock::new(|| {
    Mutex::new(fission_util::lru::LruCache::new(
        std::num::NonZeroUsize::new(BINARY_SCOPED_RULES_CACHE_CAPACITY).expect("non-zero capacity"),
    ))
});

#[inline]
fn mix_u64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
fn fast_hash_bytes(mut seed: u64, bytes: &[u8]) -> u64 {
    seed = mix_u64(seed ^ (bytes.len() as u64));
    for chunk in bytes.chunks(8) {
        let mut word = 0u64;
        for (i, &b) in chunk.iter().enumerate() {
            word |= u64::from(b) << (i * 8);
        }
        seed = mix_u64(seed ^ word);
    }
    seed
}

fn target_refs_fingerprint(all_target_refs: &HashMap<u64, CallTargetRef>) -> u128 {
    let mut lo = 0u64;
    let mut hi = 0u64;
    for (&address, target_ref) in all_target_refs {
        let v1 = fast_hash_bytes(mix_u64(address), target_ref.symbol.as_bytes());
        let v2 = mix_u64(
            fast_hash_bytes(0x9e37_79b9_7f4a_7c15u64, target_ref.symbol.as_bytes()) ^ address,
        );
        lo = lo.wrapping_add(v1 ^ v1.rotate_left(17));
        hi = hi.wrapping_add(v2 ^ v2.rotate_left(29));
    }
    (u128::from(hi) << 64) | u128::from(lo)
}

const BASE_TYPE_CONTEXT_CACHE_CAPACITY: usize = 64;

#[derive(Clone, Hash, PartialEq, Eq)]
struct BaseTypeContextKey {
    binary_hash: String,
    is_64bit: bool,
    fact_store_revision: u64,
    binary_shape_fingerprint: u64,
}

static BASE_TYPE_CONTEXTS: LazyLock<
    Mutex<fission_util::lru::LruCache<BaseTypeContextKey, Arc<NirTypeContext>>>,
> = LazyLock::new(|| {
    Mutex::new(fission_util::lru::LruCache::new(
        std::num::NonZeroUsize::new(BASE_TYPE_CONTEXT_CACHE_CAPACITY).expect("non-zero capacity"),
    ))
});

fn binary_shape_fingerprint(binary: &LoadedBinary) -> u64 {
    let mut h = mix_u64(binary.functions.len() as u64);
    h = mix_u64(h ^ (binary.iat_symbols.len() as u64));
    h = mix_u64(h ^ (binary.user_signatures.len() as u64));
    h = mix_u64(h ^ (binary.inferred_types.len() as u64));
    h = mix_u64(h ^ (binary.dwarf_functions.len() as u64));
    h = mix_u64(h ^ (binary.pdb_functions.len() as u64));
    h = mix_u64(h ^ (binary.dwarf_function_types.len() as u64));
    h = mix_u64(h ^ (binary.dwarf_pointer_types.len() as u64));
    let mut sig_mix = 0u64;
    for (&addr, sig) in &binary.user_signatures {
        let mut s = mix_u64(addr ^ (sig.param_types.len() as u64));
        if let Some(ret) = sig.return_type.as_deref() {
            s = fast_hash_bytes(s, ret.as_bytes());
        }
        sig_mix ^= s;
    }
    h = mix_u64(h ^ sig_mix);
    h = fast_hash_bytes(h, binary.format.as_bytes());
    h = fast_hash_bytes(h, binary.arch_spec.as_bytes());
    if let Some(go_ver) = binary.go_version.as_deref() {
        h = fast_hash_bytes(h ^ 1, go_ver.as_bytes());
    }
    h
}

fn call_param_rules_for_binary(
    binary: &LoadedBinary,
    all_target_refs: &HashMap<u64, CallTargetRef>,
) -> Arc<Vec<NirCallParamRule>> {
    let key = (
        binary.hash.clone(),
        binary.is_64bit,
        target_refs_fingerprint(all_target_refs),
    );
    // The lock is held across the build on purpose. Releasing it to compute and
    // re-taking it to store lets every thread that arrives first miss: on an
    // 79-function `--all` run, 14 workers each built the same 716 rules,
    // 45ms apiece, and the cache saved nothing. Holding it means one build and
    // the rest wait for it.
    let mut cache = match BINARY_SCOPED_RULES.lock() {
        Ok(cache) => cache,
        // A poisoned lock means another thread panicked mid-build. Fall back to
        // computing rather than propagating the panic.
        Err(_) => {
            return Arc::new(build_nir_call_param_rules_for_bitness(
                all_target_refs,
                binary.is_64bit,
            ));
        }
    };
    if let Some(hit) = cache.get(&key) {
        return Arc::clone(hit);
    }
    let rules = Arc::new(build_nir_call_param_rules_for_bitness(
        all_target_refs,
        binary.is_64bit,
    ));
    cache.put(key, Arc::clone(&rules));
    rules
}

pub(crate) fn build_nir_type_context(
    binary: &LoadedBinary,
    fact_store: &FactStore,
    address: u64,
) -> NirTypeContext {
    let base = cached_base_nir_type_context(binary, fact_store);
    let mut function_hints = build_nir_function_hints(binary, fact_store, address);
    if function_hints.is_none() {
        let target_ref = base
            .iat_target_refs
            .get(&address)
            .or_else(|| base.call_target_refs.get(&address));
        let name = target_ref.map(|tr| tr.symbol.as_str()).unwrap_or("");
        if let Some(well_known) = target_ref
            .filter(|tr| function_is_library_function(tr, fact_store, address))
            .and_then(|tr| get_well_known_function_hints(&tr.symbol))
        {
            function_hints = Some(well_known);
        } else if let Some(typedb_hints) = target_ref
            .filter(|tr| function_is_library_function(tr, fact_store, address))
            .and_then(|tr| crate::typedb::prototype_hints_for_symbol(binary, &tr.symbol))
        {
            function_hints = Some(typedb_hints);
        } else if let Some(go_hints) = get_go_function_hints(name, binary) {
            function_hints = Some(go_hints);
        }
    }
    if function_hints
        .as_ref()
        .and_then(|hints| hints.return_type_name.as_deref())
        .is_none_or(|name| name.trim().is_empty())
        && caller_returns::internal_function_result_unobserved(binary, address)
        && !call_name_is_shared(binary, &base, address)
    {
        let mut hints = function_hints.unwrap_or_default();
        hints.return_type_name = Some("void".to_string());
        function_hints = Some(hints);
    }
    let mut ctx = (*base).clone();
    ctx.function_hints = function_hints;
    let mut typedef_seeds = Vec::new();
    if let Some(hints) = ctx.function_hints.as_ref() {
        for type_name in hints.param_type_names.values() {
            typedef_seeds.extend(crate::typedb::type_identifier_tokens(type_name));
        }
        if let Some(ret) = hints.return_type_name.as_deref() {
            typedef_seeds.extend(crate::typedb::type_identifier_tokens(ret));
        }
    }
    for summary in ctx.call_prototype_summaries.values() {
        for surface in summary.param_surface_type_names.iter().flatten() {
            typedef_seeds.extend(crate::typedb::type_identifier_tokens(surface));
        }
    }
    for struct_hint in ctx.struct_types.values() {
        for field in &struct_hint.fields {
            typedef_seeds.extend(crate::typedb::type_identifier_tokens(&field.type_name));
        }
    }
    typedef_seeds.sort();
    typedef_seeds.dedup();
    crate::typedb::populate_typedef_hints(binary, &mut ctx, &typedef_seeds);
    ctx
}

fn cached_base_nir_type_context(
    binary: &LoadedBinary,
    fact_store: &FactStore,
) -> Arc<NirTypeContext> {
    if binary.hash.is_empty() {
        return Arc::new(build_base_nir_type_context_uncached(binary, fact_store));
    }
    let key = BaseTypeContextKey {
        binary_hash: binary.hash.clone(),
        is_64bit: binary.is_64bit,
        fact_store_revision: fact_store.cache_revision(),
        binary_shape_fingerprint: binary_shape_fingerprint(binary),
    };
    // Hold the lock across the build (matching `BINARY_SCOPED_RULES` above) so
    // concurrent `--all` workers do not all miss and rebuild the same context.
    // Lock order is strictly `BASE_TYPE_CONTEXTS` -> `BINARY_SCOPED_RULES`.
    let mut cache = match BASE_TYPE_CONTEXTS.lock() {
        Ok(cache) => cache,
        Err(_) => return Arc::new(build_base_nir_type_context_uncached(binary, fact_store)),
    };
    if let Some(hit) = cache.get(&key) {
        return Arc::clone(hit);
    }
    let built = Arc::new(build_base_nir_type_context_uncached(binary, fact_store));
    cache.put(key, Arc::clone(&built));
    built
}

fn build_base_nir_type_context_uncached(
    binary: &LoadedBinary,
    fact_store: &FactStore,
) -> NirTypeContext {
    let mut index = CallTargetIndex::default();
    let mut iat_index = CallTargetIndex::default();
    let program = fact_store.program();

    for function in program
        .functions()
        .iter()
        .filter(|function| function.is_import)
    {
        if function.entry == 0 || function.name.is_empty() {
            continue;
        }
        iat_index.add(function.entry, &function.name, CandidateClass::Import);
    }

    for symbol in program
        .symbols()
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Import)
    {
        if symbol.address == 0 || symbol.name.is_empty() {
            continue;
        }
        iat_index.add(symbol.address, &symbol.name, CandidateClass::Import);
    }

    for (resolved_address, fact) in fact_store.iter_resolved_name_facts() {
        if matches!(fact.provenance, FactProvenance::ImportExport) {
            continue;
        }
        if fact.name.is_empty() {
            continue;
        }
        index.add(resolved_address, &fact.name, CandidateClass::Fact);
    }

    for function in program.functions() {
        if function.name.is_empty() {
            continue;
        }
        if function.is_import {
            continue;
        }
        // A thunk that does nothing but jump through an import slot *is* that
        // import for its callers, so it takes the import's identity: the type
        // library's prototype and effect summaries are keyed on it, and an
        // ELF PLT stub (listed as an import) already reaches them that way.
        let class = if function.is_thunk
            && !function.is_export
            && function
                .thunk_target
                .is_some_and(|slot| binary.iat_symbols.contains_key(&slot))
        {
            CandidateClass::Import
        } else if function.is_export && function.is_thunk {
            CandidateClass::ExportThunk
        } else if function.is_export {
            CandidateClass::Export
        } else {
            CandidateClass::Direct
        };
        index.add(function.entry, &function.name, class);
        if function.is_export
            && function.is_thunk
            && let Some(thunk_target) = function.thunk_target
            && thunk_target != 0
        {
            index.add(
                thunk_target,
                &function.name,
                CandidateClass::ExportThunkTarget,
            );
        }
    }

    for symbol in program
        .symbols()
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Data)
    {
        if symbol.name.is_empty() {
            continue;
        }
        index.add(symbol.address, &symbol.name, CandidateClass::Global);
    }
    let resolved_index = index.finish();
    let resolved_iat_index = iat_index.finish();
    let call_target_refs = resolved_index.call_target_refs;
    let iat_target_refs = resolved_iat_index.call_target_refs;
    let call_targets = call_target_refs
        .iter()
        .chain(iat_target_refs.iter())
        .map(|(address, target_ref)| (*address, target_ref.symbol.clone()))
        .collect::<HashMap<_, _>>();
    let all_target_refs = call_target_refs
        .iter()
        .chain(iat_target_refs.iter())
        .map(|(address, target_ref)| (*address, target_ref.clone()))
        .collect::<HashMap<_, _>>();

    // The targets the binary *defines* take nothing from the API database by
    // name: only those tied to a library by more than their spelling do.
    let library_target_refs = all_target_refs
        .iter()
        .filter(|(target_address, target_ref)| {
            function_is_library_function(target_ref, fact_store, **target_address)
        })
        .map(|(target_address, target_ref)| (*target_address, target_ref.clone()))
        .collect::<HashMap<_, _>>();
    let library_names = library_target_refs
        .values()
        .map(|target_ref| target_ref.symbol.as_str())
        .collect::<HashSet<_>>();
    let defined_names = all_target_refs
        .values()
        .map(|target_ref| target_ref.symbol.as_str())
        .filter(|name| !library_names.contains(name))
        .collect::<HashSet<_>>();

    let mut call_prototype_summaries = build_nir_call_prototype_summaries(&all_target_refs, binary);
    merge_fact_store_call_prototype_hints(
        &mut call_prototype_summaries,
        &all_target_refs,
        binary,
        fact_store,
    );
    NirTypeContext {
        call_targets,
        call_target_refs,
        iat_target_refs,
        ambiguous_call_targets: resolved_index.ambiguous_call_targets,
        call_effect_summaries: build_nir_call_effect_summaries(&all_target_refs, binary),
        callee_argument_register_writes: HashMap::new(),
        callee_stack_frames: HashMap::new(),
        call_prototype_summaries,
        call_result_is_source_value: build_nir_call_result_facts(&library_target_refs),
        call_param_rules: call_param_rules_for_binary(binary, &all_target_refs)
            .iter()
            .filter(|rule| !defined_names.contains(rule.callee_name.as_str()))
            .cloned()
            .collect(),
        function_hints: None,
        struct_types: build_nir_struct_type_hints(binary),
        function_type_aliases: binary
            .dwarf_function_types
            .iter()
            .map(|(name, function_type)| {
                (
                    name.clone(),
                    NirFunctionType {
                        return_type: function_type.return_type.clone(),
                        param_types: function_type.param_types.clone(),
                        variadic: function_type.variadic,
                    },
                )
            })
            .collect(),
        pointer_type_aliases: binary
            .dwarf_pointer_types
            .iter()
            .map(|(name, pointer_type)| {
                (
                    name.clone(),
                    NirPointerTypeAlias {
                        pointee_name: pointer_type.pointee_name.clone(),
                        pointer_depth: pointer_type.pointer_depth,
                    },
                )
            })
            .collect(),
        typedef_aliases: HashMap::new(),
        database_typedefs: Default::default(),
    }
}

/// Transport exact source-result facts from the signature owner to the
/// builder. ABI result registers remain machine clobbers for declared-void
/// calls; this fact only says that the clobber is not a source-language value.
fn build_nir_call_result_facts(
    call_target_refs: &HashMap<u64, CallTargetRef>,
) -> HashMap<String, bool> {
    let mut facts = HashMap::new();
    for target_ref in call_target_refs.values() {
        let signature = SIGNATURE_RESOURCES
            .api_signature(&target_ref.symbol)
            .or_else(|| {
                symbol_for_win_api_database_lookup(&target_ref.symbol)
                    .and_then(|name| SIGNATURE_RESOURCES.api_signature(name))
            });
        let Some(signature) = signature else {
            continue;
        };
        if !signature.return_type.trim().eq_ignore_ascii_case("void") {
            continue;
        }
        facts.insert(target_ref.symbol.clone(), false);
    }
    facts
}

/// Transport declaration arity into the builder, where call operands still
/// exist as ABI-slot values. Normalize already consumes the same signatures
/// for types and pruning, but it is too late there to reconstruct a slot that
/// builder recovery discarded because its definition lived in a predecessor.
/// Prototype summaries for callees, from API signatures and from debug info.
///
/// Imports have always been covered, from the bundled Win32/libc signature
/// tables. A binary's *own* functions were not, so nothing at a call site knew
/// that `__mingw_setusermatherr` returns nothing -- and a call clobbers the
/// result register, so the site materialises a receiver anyway and prints
/// `rax = (uint *)(__mingw_setusermatherr(...))`, inventing a value.
/// Whether the user or debug information declares a return type for the
/// function at `address`.
fn function_has_declared_return_type(binary: &LoadedBinary, address: u64) -> bool {
    let declared = |name: Option<&str>| name.is_some_and(|name| !name.trim().is_empty());
    declared(
        binary
            .user_signatures
            .get(&address)
            .and_then(|signature| signature.return_type.as_deref()),
    ) || declared(
        binary
            .dwarf_functions
            .get(&address)
            .and_then(|debug| debug.return_type.as_deref()),
    )
}

fn build_nir_call_prototype_summaries(
    call_target_refs: &HashMap<u64, CallTargetRef>,
    binary: &LoadedBinary,
) -> HashMap<String, NirCallPrototypeSummary> {
    let mut summaries =
        build_nir_import_call_prototype_summaries(call_target_refs, binary.is_64bit);
    let stack_slot_size = if binary.is_64bit { 8 } else { 4 };

    // Signatures somebody chose, first and unconditionally. A caller reads
    // these to declare and type its calls, so without them a typed callee is
    // typed only inside itself: the caller still printed
    // `extern unsigned long long list_sum(...)` while the function above it
    // read `int list_sum(const Node *head)`.
    //
    // `insert` rather than `entry().or_insert`: this is the one source that
    // outranks the rest, and the imports pass above has already filled in
    // whatever a name happens to collide with in a signature database.
    //
    // Summaries are keyed by name, and two functions can share one (static
    // functions of different translation units: dash has an arithmetic
    // `primary(token, val, op, noeval)` and a test-builtin `primary(n)`).
    // Both maps below are `HashMap`s, whose order changes per process, so
    // visit them in address order or the summary a name gets -- and the
    // argument count of every call to it -- changes from run to run.
    let mut user_signatures = binary.user_signatures.iter().collect::<Vec<_>>();
    user_signatures.sort_unstable_by_key(|(address, _)| **address);
    for (address, signature) in user_signatures {
        let Some(function) = binary.function_at_exact(*address) else {
            continue;
        };
        let sanitized_name = sanitize_nir_symbol_name(&function.name);
        if sanitized_name.is_empty() {
            continue;
        }
        let arity = signature.param_types.len();
        summaries.insert(
            sanitized_name,
            NirCallPrototypeSummary {
                min_arity: arity,
                max_arity: arity,
                // Exact, because a person wrote it down. Inference locks an
                // arity only when it can prove one.
                locked_exact_arity: Some(arity),
                proven_min_arity: None,
                variadic_fixed_arity: None,
                param_pointer_pointees: vec![None; arity],
                param_surface_type_names: signature
                    .param_types
                    .iter()
                    .map(|name| (!name.is_empty()).then(|| name.clone()))
                    .collect(),
                returns_void: signature
                    .return_type
                    .as_deref()
                    .is_some_and(|name| name.trim().eq_ignore_ascii_case("void")),
                param_exceeds_stack_slot: signature
                    .param_types
                    .iter()
                    .map(|name| {
                        fission_signatures::api_types::by_value_type_exceeds_stack_slot(
                            name,
                            stack_slot_size,
                        )
                    })
                    .collect(),
            },
        );
    }

    let mut dwarf_functions = binary.dwarf_functions.iter().collect::<Vec<_>>();
    dwarf_functions.sort_unstable_by_key(|(address, _)| **address);
    for (&address, debug) in dwarf_functions {
        let sanitized_name = sanitize_nir_symbol_name(&debug.name);
        if sanitized_name.is_empty() {
            continue;
        }
        // Debug info spells "returns nothing" as an absent `DW_AT_type`, which
        // the loader resolves to `void` for subprograms specifically.  A
        // non-void function's formal parameters are also declaration-level
        // evidence: callers need the same source pointer surface that the
        // project renderer emits for the definition (for example, an array
        // argument must decay at a typed call site).
        let returns_void = debug
            .return_type
            .as_deref()
            .is_some_and(|name| name.trim().eq_ignore_ascii_case("void"));
        if !returns_void && debug.params.is_empty() && !debug.variadic {
            continue;
        }
        let arity = debug.params.len();
        // An explicitly supplied user signature remains the strongest local
        // contract. Otherwise the declaration-level DWARF ellipsis wins over
        // call-site arity observations and inferred register slots.
        let variadic_fixed_arity =
            (debug.variadic && !binary.user_signatures.contains_key(&address)).then_some(arity);
        let summary = summaries
            .entry(sanitized_name)
            .or_insert_with(|| NirCallPrototypeSummary {
                min_arity: arity,
                max_arity: arity,
                locked_exact_arity: variadic_fixed_arity.is_none().then_some(arity),
                proven_min_arity: None,
                variadic_fixed_arity,
                param_pointer_pointees: vec![None; arity],
                param_surface_type_names: debug
                    .params
                    .iter()
                    .map(|param| {
                        let type_name = param.type_name.trim();
                        (!type_name.is_empty()).then(|| type_name.to_string())
                    })
                    .collect(),
                returns_void,
                // The type's own size where debug info gives one. Without it
                // the name must prove the parameter fits: an aggregate is
                // named by its bare tag here, so an unknown name may be one.
                param_exceeds_stack_slot: debug
                    .params
                    .iter()
                    .map(|param| match param.byte_size {
                        Some(size) => size > u64::from(stack_slot_size),
                        None => {
                            fission_signatures::api_types::by_value_type_stack_fit(
                                &param.type_name,
                                stack_slot_size,
                            ) != Some(true)
                        }
                    })
                    .collect(),
            });
        if let Some(fixed_arity) = variadic_fixed_arity {
            summary.min_arity = fixed_arity;
            summary.max_arity = summary.max_arity.max(fixed_arity);
            summary.locked_exact_arity = None;
            summary.variadic_fixed_arity = Some(fixed_arity);
        }
        for (index, param) in debug.params.iter().enumerate() {
            let type_name = param.type_name.trim();
            if type_name.is_empty() {
                continue;
            }
            if let Some(slot) = summary.param_surface_type_names.get_mut(index)
                && slot.is_none()
            {
                *slot = Some(type_name.to_string());
            }
        }
    }
    summaries
}

/// Transport typed function facts to direct internal call sites. Function
/// definitions already consume these `FactStore` hints; without the matching
/// prototype summary, their callers still lower against a guessed register
/// width and can emit an incompatible C argument expression.
fn merge_fact_store_call_prototype_hints(
    summaries: &mut HashMap<String, NirCallPrototypeSummary>,
    call_target_refs: &HashMap<u64, CallTargetRef>,
    binary: &LoadedBinary,
    fact_store: &FactStore,
) {
    let mut targets = call_target_refs
        .iter()
        .filter_map(|(&address, target_ref)| {
            let function = binary.function_at_exact(address)?;
            if function.is_import {
                return None;
            }
            let hints = fact_store.structuring_hints(address)?;
            (!hints.param_type_names.is_empty()
                || hints.return_type_name.is_some()
                || hints.variadic_fixed_arity.is_some())
            .then_some((address, target_ref.symbol.clone(), hints.clone()))
        })
        .collect::<Vec<_>>();
    targets.sort_by_key(|(address, _, _)| *address);

    for (_, symbol, hints) in targets {
        let hinted_arity = hints
            .param_type_names
            .keys()
            .map(|index| index.saturating_add(1))
            .max()
            .unwrap_or(0)
            .max(hints.param_names.len());
        let summary = summaries.entry(symbol).or_default();
        summary.max_arity = summary.max_arity.max(hinted_arity);
        summary
            .param_pointer_pointees
            .resize(summary.max_arity, None);
        summary
            .param_surface_type_names
            .resize(summary.max_arity, None);

        for (&index, type_name) in &hints.param_type_names {
            let Some(surface) = summary.param_surface_type_names.get_mut(index) else {
                continue;
            };
            if surface.is_none() && !type_name.trim().is_empty() {
                *surface = Some(type_name.trim().to_string());
            }
            if type_name.trim().ends_with('*')
                && let Some(pointee) = summary.param_pointer_pointees.get_mut(index)
                && pointee.is_none()
            {
                // The surface declaration carries the exact pointer depth;
                // this lattice slot only needs to mark the ABI value as a
                // pointer for call-site lowering.
                *pointee = Some(NirCallPointerPointee::Unknown);
            }
        }
        if hints
            .return_type_name
            .as_deref()
            .is_some_and(|name| name.trim().eq_ignore_ascii_case("void"))
        {
            summary.returns_void = true;
        }
        if let Some(fixed_arity) = hints.variadic_fixed_arity {
            summary.min_arity = fixed_arity;
            summary.max_arity = summary.max_arity.max(fixed_arity);
            summary.locked_exact_arity = None;
            summary.variadic_fixed_arity = Some(fixed_arity);
        }
    }
}

fn build_nir_import_call_prototype_summaries(
    call_target_refs: &HashMap<u64, CallTargetRef>,
    is_64bit: bool,
) -> HashMap<String, NirCallPrototypeSummary> {
    let mut summaries = HashMap::new();
    for target_ref in call_target_refs.values() {
        if target_ref.provenance != CallTargetProvenance::Import {
            continue;
        }
        let signature = SIGNATURE_RESOURCES
            .api_signature_for_bitness(&target_ref.symbol, is_64bit)
            .or_else(|| {
                symbol_for_win_api_database_lookup(&target_ref.symbol)
                    .and_then(|name| SIGNATURE_RESOURCES.api_signature_for_bitness(name, is_64bit))
            });
        let Some(signature) = signature else {
            continue;
        };
        let arity = signature.params.len();
        let is_variadic =
            signature.is_variadic || is_known_variadic_runtime_symbol(&target_ref.symbol);
        let slot_size = if is_64bit { 8 } else { 4 };
        summaries.insert(
            target_ref.symbol.clone(),
            NirCallPrototypeSummary {
                min_arity: arity,
                max_arity: arity,
                locked_exact_arity: (!is_variadic).then_some(arity),
                proven_min_arity: None,
                variadic_fixed_arity: is_variadic.then_some(arity),
                returns_void: signature.return_type.trim().eq_ignore_ascii_case("void"),
                param_pointer_pointees: vec![None; arity],
                param_surface_type_names: vec![None; arity],
                param_exceeds_stack_slot: signature
                    .params
                    .iter()
                    .map(|param| {
                        fission_signatures::api_types::by_value_type_exceeds_stack_slot(
                            &param.type_name,
                            slot_size,
                        )
                    })
                    .collect(),
            },
        );
    }
    summaries
}

/// Struct/union/class layouts known from debug info (DWARF `DW_TAG_structure_
/// type`/`DW_TAG_union_type`/`DW_TAG_class_type`), keyed by type name.
///
/// Used only to overlay real field names onto heuristically-recovered
/// `NirType::Aggregate` fields in `type_hints.rs` -- see `NirStructTypeHint`.
fn build_nir_struct_type_hints(binary: &LoadedBinary) -> HashMap<String, NirStructTypeHint> {
    let mut struct_types = HashMap::default();
    for ty in &binary.inferred_types {
        if ty.name.is_empty() || ty.fields.is_empty() {
            continue;
        }
        struct_types
            .entry(ty.name.clone())
            .or_insert_with(|| NirStructTypeHint {
                name: ty.name.clone(),
                size: ty.size,
                fields: ty
                    .fields
                    .iter()
                    .map(|field| NirStructFieldHint {
                        name: field.name.clone(),
                        type_name: field.type_name.clone(),
                        offset: field.offset,
                        size: field.size,
                    })
                    .collect(),
                knowledge_id: None,
            });
    }
    let fkb_aggregates = crate::typedb::fkb_aggregate_hint_set(binary);
    let mut blocked_legacy = BTreeSet::new();
    for issue in fkb_aggregates
        .ambiguous
        .iter()
        .chain(fkb_aggregates.rejected.iter())
    {
        if let Some(name) = issue.name.as_ref() {
            blocked_legacy.insert(name.clone());
        }
    }
    for selected in &fkb_aggregates.resolved {
        struct_types
            .entry(selected.hints.name.clone())
            .or_insert_with(|| selected.hints.clone());
    }
    for record in crate::typedb::aggregate_records() {
        let Some(hint) = crate::typedb::aggregate_hint(record) else {
            continue;
        };
        if blocked_legacy.contains(&hint.name) {
            continue;
        }
        struct_types.entry(hint.name.clone()).or_insert(hint);
    }
    struct_types
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CandidateClass {
    Import,
    Fact,
    ExportThunk,
    ExportThunkTarget,
    Export,
    Direct,
    Global,
}

impl CandidateClass {
    fn rank(self) -> u8 {
        match self {
            CandidateClass::Import => 7,
            CandidateClass::ExportThunk | CandidateClass::ExportThunkTarget => 6,
            CandidateClass::Export => 5,
            CandidateClass::Fact => 4,
            CandidateClass::Direct => 3,
            CandidateClass::Global => 2,
        }
    }

    fn provenance(self) -> CallTargetProvenance {
        match self {
            CandidateClass::Import => CallTargetProvenance::Import,
            CandidateClass::Fact => CallTargetProvenance::Fact,
            CandidateClass::ExportThunk => CallTargetProvenance::Export,
            CandidateClass::ExportThunkTarget => CallTargetProvenance::ExportThunkTarget,
            CandidateClass::Export => CallTargetProvenance::Export,
            CandidateClass::Direct => CallTargetProvenance::Direct,
            CandidateClass::Global => CallTargetProvenance::Global,
        }
    }

    fn edge_kind(self) -> CallEdgeKind {
        match self {
            CandidateClass::Import => CallEdgeKind::Import,
            CandidateClass::Direct => CallEdgeKind::Direct,
            _ => CallEdgeKind::Reference,
        }
    }

    fn confidence(self) -> u8 {
        match self {
            CandidateClass::Import | CandidateClass::Fact => 255,
            CandidateClass::ExportThunk | CandidateClass::ExportThunkTarget => 240,
            CandidateClass::Export => 232,
            CandidateClass::Direct => 224,
            CandidateClass::Global => 192,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CallTargetCandidate {
    symbol: String,
    class: CandidateClass,
}

#[derive(Debug, Default)]
struct CallTargetIndex {
    candidates: BTreeMap<u64, Vec<CallTargetCandidate>>,
}

#[derive(Debug, Default)]
struct ResolvedCallTargetIndex {
    call_target_refs: HashMap<u64, CallTargetRef>,
    ambiguous_call_targets: HashSet<u64>,
}

impl CallTargetIndex {
    fn add(&mut self, address: u64, name: &str, class: CandidateClass) {
        let sanitized = sanitize_nir_symbol_name(name);
        if sanitized.is_empty() || is_generic_loader_symbol(&sanitized) {
            return;
        }
        self.candidates
            .entry(address)
            .or_default()
            .push(CallTargetCandidate {
                symbol: sanitized,
                class,
            });
    }

    fn finish(self) -> ResolvedCallTargetIndex {
        let mut resolved = ResolvedCallTargetIndex::default();
        for (address, mut candidates) in self.candidates {
            candidates.sort_by(|left, right| {
                right
                    .class
                    .rank()
                    .cmp(&left.class.rank())
                    .then_with(|| left.symbol.cmp(&right.symbol))
            });
            let Some(best) = candidates.first() else {
                continue;
            };
            let best_rank = best.class.rank();
            let same_rank_symbols = candidates
                .iter()
                .filter(|candidate| candidate.class.rank() == best_rank)
                .map(|candidate| candidate.symbol.as_str())
                .collect::<BTreeSet<_>>();
            if same_rank_symbols.len() > 1 {
                resolved.ambiguous_call_targets.insert(address);
                continue;
            }
            resolved.call_target_refs.insert(
                address,
                CallTargetRef {
                    address: Some(address),
                    symbol: best.symbol.clone(),
                    provenance: best.class.provenance(),
                    edge_kind: best.class.edge_kind(),
                    confidence: best.class.confidence(),
                },
            );
        }
        resolved
    }
}

fn is_generic_loader_symbol(name: &str) -> bool {
    let stripped = name.strip_prefix('_').unwrap_or(name);
    is_generic_symbol_with_prefix(stripped, "sub_")
        || is_generic_symbol_with_prefix(stripped, "FUN_0x")
        || is_generic_symbol_with_prefix(stripped, "FUN_")
        || is_generic_symbol_with_prefix(stripped, "ltmp")
        || is_generic_symbol_with_prefix(stripped, "tmp_")
}

fn is_generic_symbol_with_prefix(name: &str, prefix: &str) -> bool {
    let Some(rest) = name.strip_prefix(prefix) else {
        return false;
    };
    !rest.is_empty() && rest.chars().all(|ch| ch.is_ascii_hexdigit())
}

fn build_nir_call_effect_summaries(
    call_target_refs: &HashMap<u64, CallTargetRef>,
    binary: &LoadedBinary,
) -> HashMap<String, NirCallEffectSummary> {
    let ghidra_format = binary_format_to_ghidra_format(&binary.format);
    let compiler_key = ghidra_no_return_compiler_key(binary);
    let no_return_idx = ghidra_no_return_index();

    let mut result: HashMap<String, NirCallEffectSummary> = HashMap::new();

    for (&address, target_ref) in call_target_refs {
        let library_name: Option<&str> = binary
            .function_at_exact(address)
            .and_then(|f| f.external_library.as_deref());

        let may_exit = ghidra_format.and_then(|fmt| {
            if no_return_idx.is_no_return(fmt, compiler_key, library_name, &target_ref.symbol) {
                Some(true)
            } else {
                None
            }
        });

        let source = if may_exit.is_some() {
            Some(CallEffectSummarySource::GhidraNoReturnData)
        } else {
            Some(CallEffectSummarySource::CallTargetRef)
        };

        let entry = result
            .entry(target_ref.symbol.clone())
            .or_insert(NirCallEffectSummary {
                reads_memory: None,
                writes_memory: None,
                escapes_args: None,
                may_call_unknown: None,
                may_exit,
                modified_argument_register_slots: None,
                source,
            });
        // Upgrade to may_exit=true if a later address for the same symbol name provides evidence.
        if entry.may_exit.is_none() && may_exit.is_some() {
            entry.may_exit = may_exit;
            entry.source = source;
        }
    }

    // What the binary's own fixpoint proved, under the name the renderer
    // will call it by. A local `report-and-die` helper has no import symbol
    // and no `CallTargetRef`, so nothing above ever reaches it -- and on a
    // stripped binary that helper is every `exit` wrapper the program has.
    record_transitive_no_return(
        &mut result,
        call_target_refs,
        fission_static::analysis::noreturn::no_return_functions_for(binary),
    );

    result
}

/// Record `may_exit` for functions the whole-binary fixpoint proved no-return.
///
/// The renderer looks a callee up by the name it prints, which is the resolved
/// call-target symbol when one exists and `sub_<addr>` otherwise. Keying only
/// the generic form left a symbol-named helper (`die`) unrecognised while the
/// identical function in a stripped build (`sub_401146`) was recognised, so
/// the same code rendered differently depending on whether its name survived.
fn record_transitive_no_return(
    result: &mut HashMap<String, NirCallEffectSummary>,
    call_target_refs: &HashMap<u64, CallTargetRef>,
    addresses: impl IntoIterator<Item = u64>,
) {
    for address in addresses {
        let generic = format!("sub_{address:x}");
        let named = call_target_refs
            .get(&address)
            .map(|target_ref| target_ref.symbol.clone())
            .filter(|symbol| *symbol != generic);
        for key in std::iter::once(generic).chain(named) {
            let entry = result.entry(key).or_default();
            if entry.may_exit.is_none() {
                entry.may_exit = Some(true);
                entry.source = Some(CallEffectSummarySource::TransitiveNoReturnAnalysis);
            }
        }
    }
}

fn ghidra_no_return_compiler_key(binary: &LoadedBinary) -> Option<&'static str> {
    let lang = binary
        .identity_report
        .as_ref()?
        .summary
        .likely_language
        .as_deref()?;
    match lang.to_ascii_lowercase().as_str() {
        "go" | "golang" => Some("golang"),
        "rust" => Some("rustc"),
        _ => None,
    }
}

/// Walk a raw (pre-normalize) PreHIR body and record, per callee name, the
/// highest `Call` argument count seen -- mirrors
/// `fission-midend-normalize`'s `apply_interproc_callsite_arity_pass`, but
/// deliberately re-implemented here rather than reused: that pass reads
/// `PreHirFunction::callee_observed_max_arity` *after* normalize's early
/// type-signature fixed point has already run
/// `apply_callsite_type_prop_pass`, which truncates each call's `args` down
/// to the callee's own body-inferred arity (`prune_known_api_call_args_stmts`
/// in `callsite_type_prop.rs`) -- so by the time it runs, a call site can
/// never be observed as wider than what the callee's own preview-inferred
/// signature already implied. Walking the *raw*, pre-normalize body from the
/// typed render result reads the builder's real, uncapped argument recovery
/// instead.
fn collect_raw_call_arities(stmts: &[fission_pcode::PreHirStmt], out: &mut HashMap<String, usize>) {
    use fission_pcode::{PreHirExpr, PreHirStmt};

    fn visit_expr(expr: &PreHirExpr, out: &mut HashMap<String, usize>) {
        match expr {
            PreHirExpr::Call { target, args, .. } => {
                for arg in args {
                    visit_expr(arg, out);
                }
                out.entry(target.clone())
                    .and_modify(|max| *max = (*max).max(args.len()))
                    .or_insert(args.len());
            }
            PreHirExpr::Binary { lhs, rhs, .. } => {
                visit_expr(lhs, out);
                visit_expr(rhs, out);
            }
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. } => visit_expr(expr, out),
            PreHirExpr::Index { base, index, .. } => {
                visit_expr(base, out);
                visit_expr(index, out);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                visit_expr(cond, out);
                visit_expr(then_expr, out);
                visit_expr(else_expr, out);
            }
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(_, _) => {}
        }
    }

    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { rhs, .. }
            | PreHirStmt::Expr(rhs, _)
            | PreHirStmt::Return(Some(rhs), _) => {
                visit_expr(rhs, out);
            }
            PreHirStmt::VaStart { va_list, .. } => visit_expr(va_list, out),
            PreHirStmt::Block(body) => collect_raw_call_arities(body, out),
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
                visit_expr(cond, out);
                collect_raw_call_arities(body, out);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(i) = init {
                    collect_raw_call_arities(std::slice::from_ref(i.as_ref()), out);
                }
                if let Some(c) = cond {
                    visit_expr(c, out);
                }
                if let Some(u) = update {
                    collect_raw_call_arities(std::slice::from_ref(u.as_ref()), out);
                }
                collect_raw_call_arities(body, out);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                visit_expr(expr, out);
                for case in cases {
                    collect_raw_call_arities(&case.body, out);
                }
                collect_raw_call_arities(default, out);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                visit_expr(cond, out);
                collect_raw_call_arities(then_body, out);
                collect_raw_call_arities(else_body, out);
            }
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(None, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

/// Record real, observed call-site arity as a structuring hint for each
/// resolved callee of the function that was just built.
///
/// The highest argument count any real call site in this function passed
/// to a callee is a sound, structural fact. Feeding it forward into
/// `FactStore` lets a *later* decompile of that callee -- in this same
/// session -- widen its own rendered signature via
/// `ensure_missing_hinted_params` (`fission-pcode`'s `type_hints.rs`) when
/// the callee's own body doesn't clearly reveal all of its parameters (e.g.
/// a trailing register param it never reads). Recorded directly on the
/// `FactStore`, not via `DecompFacts::record_discovered_hints` -- that
/// trait method also flips `hints_changed` and rebuilds `type_context`
/// centered on whatever address is passed in, which is the right behavior
/// for the self-referential "rebuild the function I'm currently building"
/// round trip (see `render.rs`'s 3-round loop), not for recording facts
/// about a *different* function.
fn unique_call_target_addrs_by_name(call_targets: &HashMap<u64, String>) -> HashMap<&str, u64> {
    let mut name_counts: HashMap<&str, usize> = HashMap::new();
    for name in call_targets.values() {
        *name_counts.entry(name.as_str()).or_default() += 1;
    }
    let mut name_to_addr: HashMap<&str, u64> = HashMap::new();
    for (addr, name) in call_targets {
        if name_counts.get(name.as_str()).copied() == Some(1) {
            name_to_addr.insert(name.as_str(), *addr);
        }
    }
    name_to_addr
}

pub(crate) fn record_interprocedural_arity_facts(
    fact_store: &mut FactStore,
    type_context: &NirTypeContext,
    raw_hir: &fission_pcode::PreHirFunction,
    self_address: u64,
) {
    let mut observed_arity = HashMap::new();
    collect_raw_call_arities(&raw_hir.body, &mut observed_arity);
    if observed_arity.is_empty() {
        return;
    }
    // Bounded by this one function's own direct call targets, not the
    // whole binary's call_target index.
    let name_to_addr = unique_call_target_addrs_by_name(&type_context.call_targets);

    let resolve_callee_addr = |callee_name: &str| -> Option<u64> {
        if let Some(&addr) = name_to_addr.get(callee_name) {
            return Some(addr);
        }
        if let Some(hex) = callee_name.strip_prefix("sub_") {
            if let Ok(addr) = u64::from_str_radix(hex, 16) {
                if type_context.call_targets.contains_key(&addr) {
                    return Some(addr);
                }
            }
        }
        None
    };

    for (callee_name, arity) in observed_arity {
        if arity == 0 {
            continue; // uninformative / can't distinguish from "not a real call"
        }
        if is_known_variadic_runtime_symbol(&callee_name) {
            continue; // an observed suffix is not a fixed-arity contract
        }
        let Some(callee_addr) = resolve_callee_addr(callee_name.as_str()) else {
            continue; // unresolved or ambiguous symbol (external import, indirect, etc.)
        };
        if callee_addr == self_address {
            continue; // recursive call carries no new arity info
        }
        // `nir_function_hints_are_empty` (this file, below) treats an
        // all-blank `param_names` as "no real hint" and
        // `merge_nir_function_hints` discards it before it ever reaches
        // `ensure_missing_hinted_params` -- so a pure arity signal needs
        // *some* non-empty name per slot to survive that gate. Using the
        // same `param_{index+1}` default `ensure_missing_hinted_params`
        // itself falls back to (`type_hints.rs`) makes this a no-op rename
        // for any slot a function's own body already reveals (matches its
        // own default naming exactly) and only has visible effect on the
        // slots this hint is actually widening arity for.
        let hints = NirFunctionHints {
            param_names: (1..=arity).map(|i| format!("param_{i}")).collect(),
            ..Default::default()
        };
        fact_store.record_structuring_hints(callee_addr, hints);
    }
}

/// The standard narrow-character C program-entry prototypes supported by the
/// runtime call-arity evidence. A two-argument call uses the hosted C form;
/// the third `envp` argument is the documented implementation-defined
/// environment extension used by common CRTs.
fn c_main_runtime_hints(arity: usize) -> Option<NirFunctionHints> {
    let (param_names, param_types) = match arity {
        2 => (vec!["argc", "argv"], vec![(0, "int"), (1, "char **")]),
        3 => (
            vec!["argc", "argv", "envp"],
            vec![(0, "int"), (1, "char **"), (2, "char **")],
        ),
        _ => return None,
    };
    Some(NirFunctionHints {
        param_names: param_names.into_iter().map(str::to_string).collect(),
        param_type_names: param_types
            .into_iter()
            .map(|(index, name)| (index, name.to_string()))
            .collect(),
        return_type_name: Some("int".to_string()),
        ..Default::default()
    })
}

/// Whole-program call-arity pre-analysis: decode every non-import function in
/// the binary once, harvest each one's own real (pre-normalize) call-site
/// argument counts via [`collect_raw_call_arities`], and record every
/// resolved callee's observed arity as a structuring hint on `fact_store` --
/// before any per-request decompile has happened.
///
/// This is what lets a *first-ever* decompile of a callee in a fresh session
/// already show a widened signature, which
/// [`record_interprocedural_arity_facts`] alone cannot: that helper only
/// records what it observes *during* a real decompile, so it requires the
/// caller to have already been rendered earlier in the same session. Meant
/// to run once during background discovery (mirrors the whole-binary,
/// bounded-per-function decode shape already used by
/// `ingest_signature_matches_with_databases` for FID matching, and by Phase
/// A's no-return fixpoint), not per decompile request.
pub fn seed_whole_program_call_arity_facts(binary: &LoadedBinary, fact_store: &mut FactStore) {
    use rayon::prelude::*;

    let type_context = build_nir_type_context(binary, fact_store, 0);
    let mut options = crate::seed_nir_render_options(binary);
    apply_spec_overrides(binary, &mut options);
    options.userops = crate::pipeline::rust_sleigh::language_userops(binary)
        .as_ref()
        .clone();

    let name_to_addr = unique_call_target_addrs_by_name(&type_context.call_targets);

    let resolve_callee_addr = |callee_name: &str| -> Option<u64> {
        if let Some(&addr) = name_to_addr.get(callee_name) {
            return Some(addr);
        }
        if let Some(hex) = callee_name.strip_prefix("sub_") {
            if let Ok(addr) = u64::from_str_radix(hex, 16) {
                if binary.function_at_exact(addr).is_some() {
                    return Some(addr);
                }
            }
        }
        None
    };

    let observations: Vec<(u64, HashMap<String, usize>)> = binary
        .functions
        .par_iter()
        .filter(|f| !f.is_import && f.address != 0)
        .filter_map(|f| {
            let max_bytes = direct_callee_max_bytes(binary, f.address)?;
            let instruction_limit = direct_callee_instruction_limit(max_bytes);
            let pcode = decode_rust_sleigh_pcode(
                binary,
                &f.name,
                f.address,
                max_bytes,
                instruction_limit,
                true,
                true,
            )
            .ok()?;
            let pcode = with_value_userops(binary, pcode);
            let raw_hir = fission_pcode::build_raw_hir(
                &pcode,
                &f.name,
                f.address,
                &options,
                Some(binary),
                Some(&type_context),
            )
            .ok()?;
            let mut arities = HashMap::new();
            collect_raw_call_arities(&raw_hir.body, &mut arities);
            (!arities.is_empty()).then_some((f.address, arities))
        })
        .collect();

    let mut merged: HashMap<u64, usize> = HashMap::new();
    for (caller_addr, arities) in &observations {
        for (callee_name, &arity) in arities {
            if arity == 0 {
                continue; // uninformative / can't distinguish from "not a real call"
            }
            if is_known_variadic_runtime_symbol(callee_name) {
                continue; // preserve the API's declared prefix and variadic tail
            }
            let Some(callee_addr) = resolve_callee_addr(callee_name.as_str()) else {
                continue; // unresolved or ambiguous symbol (external import, indirect, same-named conflict, etc.)
            };
            if callee_addr == *caller_addr {
                continue; // recursive call carries no new arity info
            }
            merged
                .entry(callee_addr)
                .and_modify(|max| *max = (*max).max(arity))
                .or_insert(arity);
        }
    }

    for (callee_addr, arity) in merged {
        let hints = binary
            .function_at_exact(callee_addr)
            .filter(|function| !function.is_import && function.name.eq_ignore_ascii_case("main"))
            .and_then(|_| c_main_runtime_hints(arity))
            .unwrap_or_else(|| NirFunctionHints {
                // See `record_interprocedural_arity_facts` above for why
                // `param_{i}` placeholders must remain non-empty.
                param_names: (1..=arity).map(|i| format!("param_{i}")).collect(),
                ..Default::default()
            });
        fact_store.record_structuring_hints(callee_addr, hints);
    }
}

/// How many call-graph levels below a direct callee still contribute their
/// own summaries to the callee's typed preview.
///
/// A callee's pointer parameter is often proven only by what it hands on to
/// *its* callee (`f(p)` -> `g(p)` -> `*p`). Its preview is built from the
/// summaries in the context, so without this the proof stops one level short
/// and the caller keeps the integer. Bounded because every level is another
/// raw-HIR build; the single-flight cache below still dedups each distinct
/// (address, inner-summaries) pair across callers.
const CALLEE_SUMMARY_TRANSITIVE_DEPTH: usize = 2;

/// A callee with more direct internal callees than this is not looked through.
///
/// Each callee looked through is another raw-HIR build per distinct callee below
/// it, so the work grows with the fan-out, and a function that calls many others
/// is rarely one that only hands its argument on. Measured on 2,597 sampled
/// functions (40 per binary, gcc O0/O2): looking through every callee turned 45
/// integer-printed pointers into pointers at +18 to +35% CPU; a limit of 8 keeps
/// 39 of them at +3 to +8%, and a limit of 4 keeps 34.
const CALLEE_SUMMARY_TRANSITIVE_MAX_CALLEES: usize = 8;

fn callee_fan_out_allows_transitive_summaries(direct_internal_callees: usize) -> bool {
    direct_internal_callees <= CALLEE_SUMMARY_TRANSITIVE_MAX_CALLEES
}

/// The context entries `refine_callee_summaries` overwrote while building one
/// callee's inner summaries, so the caller's context can be put back exactly
/// as it was once that callee's own summary is done. Without it the inner
/// levels' summaries would leak into the top-level function's context and make
/// its output depend on the order functions are decompiled in.
#[derive(Default)]
struct ContextRestore {
    frames: Vec<(u64, Option<NirCalleeStackFrame>)>,
    register_writes: Vec<(u64, Option<Vec<usize>>)>,
    effects: Vec<(String, Option<NirCallEffectSummary>)>,
    prototypes: Vec<(String, Option<NirCallPrototypeSummary>)>,
}

impl ContextRestore {
    /// Undo in reverse so a key written twice ends on its first value.
    fn restore(self, ctx: &mut NirTypeContext) {
        fn put<K: std::hash::Hash + Eq, V>(map: &mut HashMap<K, V>, entries: Vec<(K, Option<V>)>) {
            for (key, old) in entries.into_iter().rev() {
                match old {
                    Some(value) => {
                        map.insert(key, value);
                    }
                    None => {
                        map.remove(&key);
                    }
                }
            }
        }
        put(&mut ctx.callee_stack_frames, self.frames);
        put(
            &mut ctx.callee_argument_register_writes,
            self.register_writes,
        );
        put(&mut ctx.call_effect_summaries, self.effects);
        put(&mut ctx.call_prototype_summaries, self.prototypes);
    }
}

pub(crate) fn refine_nir_type_context_with_callee_effect_summaries(
    binary: &LoadedBinary,
    pcode: &PcodeFunction,
    type_context: &mut NirTypeContext,
) {
    let entry = pcode.blocks.first().map(|block| block.start_address);
    let mut stack: Vec<u64> = entry.into_iter().collect();
    refine_callee_summaries(
        binary,
        pcode,
        type_context,
        CALLEE_SUMMARY_TRANSITIVE_DEPTH,
        &mut stack,
        None,
    );
}

/// Summarise every direct internal callee of `pcode` into `type_context`.
///
/// `stack` holds the functions being summarised above this one (the function
/// under decompilation first), so a call cycle is cut where it closes.
/// `restore` is `Some` below the top level: those entries are scratch for one
/// callee's preview and are recorded for undoing.
fn refine_callee_summaries(
    binary: &LoadedBinary,
    pcode: &PcodeFunction,
    type_context: &mut NirTypeContext,
    depth: usize,
    stack: &mut Vec<u64>,
    mut restore: Option<&mut ContextRestore>,
) {
    let direct_callees = collect_direct_internal_callee_targets(pcode);
    if std::env::var_os("FISSION_PREVIEW_DIAG").is_some() {
        let resolved_in_refs = direct_callees
            .iter()
            .filter(|a| type_context.call_target_refs.contains_key(a))
            .count();
        eprintln!(
            "[CALLEE-DIAG] fn_entry=0x{:x} blocks={} direct_callees={} resolved_in_refs={} call_target_refs_total={}",
            pcode.blocks.first().map(|b| b.start_address).unwrap_or(0),
            pcode.blocks.len(),
            direct_callees.len(),
            resolved_in_refs,
            type_context.call_target_refs.len(),
        );
    }
    for target_addr in direct_callees {
        if stack.contains(&target_addr) {
            continue;
        }
        let has_resolved_target_identity = type_context.call_target_refs.contains_key(&target_addr);
        let target_ref = type_context
            .call_target_refs
            .get(&target_addr)
            .cloned()
            .unwrap_or_else(|| CallTargetRef {
                address: Some(target_addr),
                symbol: format!("sub_{target_addr:x}"),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 160,
            });
        if matches!(target_ref.provenance, CallTargetProvenance::Import) {
            continue;
        }
        let Some(facts) = build_preview_callee_summaries(
            binary,
            target_addr,
            &target_ref.symbol,
            type_context,
            depth,
            stack,
        ) else {
            continue;
        };
        if facts.stack_frame != NirCalleeStackFrame::default() {
            if let Some(log) = restore.as_deref_mut() {
                log.frames.push((
                    target_addr,
                    type_context.callee_stack_frames.get(&target_addr).cloned(),
                ));
            }
            type_context
                .callee_stack_frames
                .insert(target_addr, facts.stack_frame);
        }
        let Some((effect_summary, prototype_summary)) = facts.summaries else {
            continue;
        };
        if !has_resolved_target_identity
            && let Some(written) = effect_summary.modified_argument_register_slots.clone()
        {
            // No symbol to key a summary by, and naming one here would give
            // the callee an identity elsewhere. Its argument-register writes
            // are still a fact about the call: record them by address.
            if let Some(log) = restore.as_deref_mut() {
                log.register_writes.push((
                    target_addr,
                    type_context
                        .callee_argument_register_writes
                        .get(&target_addr)
                        .cloned(),
                ));
            }
            type_context
                .callee_argument_register_writes
                .insert(target_addr, written);
        }
        if has_resolved_target_identity {
            let effect_summary = type_context
                .call_effect_summaries
                .get(&target_ref.symbol)
                .filter(|existing| {
                    existing.source == Some(CallEffectSummarySource::PreviewCalleeAnalysis)
                })
                .map(|existing| {
                    merge_preview_argument_register_writes(existing, effect_summary.clone())
                })
                .unwrap_or(effect_summary);
            if let Some(log) = restore.as_deref_mut() {
                log.effects.push((
                    target_ref.symbol.clone(),
                    type_context
                        .call_effect_summaries
                        .get(&target_ref.symbol)
                        .cloned(),
                ));
            }
            type_context
                .call_effect_summaries
                .insert(target_ref.symbol.clone(), effect_summary);
        }
        let had_existing_prototype = type_context
            .call_prototype_summaries
            .contains_key(&target_ref.symbol);
        // `build_nir_call_prototype_summaries` omits a non-void DWARF function
        // that has no parameters, so a missing prototype does not mean the
        // function has no declared return type. The definition keeps that type
        // (`build_nir_type_context`), and a call-site summary saying `void`
        // would contradict it.
        let target_returns_void = !had_existing_prototype
            && !function_has_declared_return_type(binary, target_addr)
            && caller_returns::internal_function_result_unobserved(binary, target_addr)
            && !call_name_is_shared(binary, type_context, target_addr);
        if let Some(prototype_summary) = prototype_summary {
            if let Some(log) = restore.as_deref_mut() {
                log.prototypes.push((
                    target_ref.symbol.clone(),
                    type_context
                        .call_prototype_summaries
                        .get(&target_ref.symbol)
                        .cloned(),
                ));
            }
            if let Some(existing) = type_context
                .call_prototype_summaries
                .get_mut(&target_ref.symbol)
            {
                // The binary-wide context may already carry declaration-level
                // evidence from DWARF or a user signature.  The bounded callee
                // preview is useful supplemental ABI-slot evidence, but its
                // raw-HIR path intentionally does not run the full function
                // type overlay and can therefore be less specific.  Preserve
                // the stronger surface facts and fill only missing pointer
                // evidence from the preview.
                merge_preview_pointer_evidence(existing, prototype_summary);
            } else {
                type_context
                    .call_prototype_summaries
                    .insert(target_ref.symbol.clone(), prototype_summary);
            }
        }
        if target_returns_void
            && let Some(existing) = type_context
                .call_prototype_summaries
                .get_mut(&target_ref.symbol)
        {
            existing.returns_void = true;
        }
    }
}

/// Call sites look a callee's prototype up by name, and names are cut at `(`:
/// `emit(int)` and `emit(long)` are both `emit`. A fact proven about the body
/// at `address` may be stored under its name only while no other function goes
/// by that name, and the definition follows the same rule so both agree.
fn call_name_is_shared(binary: &LoadedBinary, context: &NirTypeContext, address: u64) -> bool {
    let refs = || {
        context
            .call_target_refs
            .iter()
            .chain(context.iat_target_refs.iter())
    };
    let functions = || {
        binary
            .functions
            .iter()
            .map(|function| (function.address, sanitize_nir_symbol_name(&function.name)))
    };
    let names: BTreeSet<String> = functions()
        .filter(|&(at, _)| at == address)
        .map(|(_, name)| name)
        .chain(
            refs()
                .filter(|&(&at, _)| at == address)
                .map(|(_, target)| target.symbol.clone()),
        )
        .filter(|name| !name.is_empty())
        .collect();
    refs().any(|(&at, target)| at != address && names.contains(&target.symbol))
        || functions().any(|(at, name)| at != address && names.contains(&name))
}

fn collect_direct_internal_callee_targets(pcode: &PcodeFunction) -> BTreeSet<u64> {
    let mut callees = BTreeSet::new();
    for block in &pcode.blocks {
        for op in &block.ops {
            if op.opcode != PcodeOpcode::Call {
                continue;
            }
            let Some(target) = op.inputs.first() else {
                continue;
            };
            callees.insert(target.offset);
        }
    }
    callees
}

type CalleeSummary = Option<(NirCallEffectSummary, Option<NirCallPrototypeSummary>)>;

#[derive(Clone)]
struct CachedCalleePcode {
    pcode: Arc<PcodeFunction>,
    complete_decode: bool,
    /// Unsized, but every path was lifted to its end. Enough to count which
    /// argument registers the body reads; the proofs that need the exact
    /// window (#832's lock on the callee itself, its register effects) still
    /// ask for `complete_decode`.
    lifted_every_path: bool,
    single_pass_instructions: Option<usize>,
    /// Read off the decoded body alone, so cached with it rather than with
    /// the context-keyed summary.
    stack_frame: NirCalleeStackFrame,
}

/// What a caller learns from one direct callee's body.
struct PreviewCalleeFacts {
    /// `None` when the summary ran out of its work budget.
    summaries: CalleeSummary,
    stack_frame: NirCalleeStackFrame,
}

/// The stack facts of a decoded callee body; nothing without the whole body.
fn callee_stack_frame(
    binary: &LoadedBinary,
    pcode: &PcodeFunction,
    complete_decode: bool,
) -> NirCalleeStackFrame {
    if !complete_decode {
        return NirCalleeStackFrame::default();
    }
    let (options, register_namer) = cached_preview_render_options_and_namer(binary);
    crate::summarize_callee_stack_frame(pcode, &register_namer, options.cspec_extrapop)
}

type PreviewRenderOptionsEntry = (
    std::sync::Weak<fission_loader::loader::types::LoadedBinaryInner>,
    Arc<crate::NirRenderOptions>,
    Arc<RegisterNamer>,
);

static PREVIEW_RENDER_OPTIONS: LazyLock<Mutex<Vec<PreviewRenderOptionsEntry>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

fn cached_preview_render_options_and_namer(
    binary: &LoadedBinary,
) -> (Arc<crate::NirRenderOptions>, Arc<RegisterNamer>) {
    let selection_axis = fission_midend_core::ir::SelectionAxis::from_env();
    if let Ok(cache) = PREVIEW_RENDER_OPTIONS.lock()
        && let Some(hit) = cache
            .iter()
            .find(|(snapshot, opts, _)| {
                binary.is_inner_snapshot(snapshot) && opts.selection_axis == selection_axis
            })
            .map(|(_, opts, namer)| (Arc::clone(opts), Arc::clone(namer)))
    {
        return hit;
    }
    let mut options = crate::seed_nir_render_options(binary);
    apply_spec_overrides(binary, &mut options);
    options.userops = crate::pipeline::rust_sleigh::language_userops(binary)
        .as_ref()
        .clone();
    options.force_linear_structuring = true;
    options.selection_axis = selection_axis;
    let arc_opts = Arc::new(options);
    let arc_namer = Arc::new(RegisterNamer::from_options(&arc_opts));
    if let Ok(mut cache) = PREVIEW_RENDER_OPTIONS.lock() {
        cache.retain(|(snapshot, _, _)| snapshot.strong_count() > 0);
        if cache.len() >= 4 {
            cache.remove(0);
        }
        cache.push((
            binary.inner_snapshot(),
            Arc::clone(&arc_opts),
            Arc::clone(&arc_namer),
        ));
    }
    (arc_opts, arc_namer)
}

/// Callee summaries already computed, keyed by what they can actually depend
/// on.
///
/// `refine_nir_type_context_with_callee_effect_summaries` runs for every
/// function being decompiled and summarises each of its direct callees, so a
/// popular callee is rebuilt once per caller: on `bash`, 8,331 summaries for
/// 2,307 distinct targets, with one callee rebuilt **442 times**. Each rebuild
/// decodes the callee and, for small ones, builds its raw HIR -- which is
/// 22-33% of a decompile (measured by disabling the prototype half: `bash`
/// 77.4 s -> 60.7 s, `ssh` 41.8 s -> 27.8 s).
///
/// The key is the address plus the prototype summaries of the callee's *own*
/// direct callees. Those are the only context entries that can reach the
/// result -- `build_raw_hir` uses the context to type the calls inside the
/// callee, and nothing else in it is consulted. Keying on the whole context
/// instead is sound but useless: it accumulates as the caller's loop runs, so
/// it hits 26% where this hits **69%**, against 72% for an address-only key
/// that would not be sound at all.
/// Entries kept. Both caches are bounded because a session can be long
/// lived and would otherwise hold every callee of every binary it ever opened;
/// the p-code cache is the smaller of the two because it stores decoded
/// bodies, not summaries.
const CALLEE_SUMMARY_CACHE_CAPACITY: usize = 8192;
const CALLEE_PCODE_CACHE_CAPACITY: usize = 2048;

/// Callee summaries coordinated through a generation-tagged single-flight
/// LRU cache so concurrent workers outside Rayon deduplicate identical misses
/// cleanly and unwind/panics abandon only the active generation while waking
/// waiters without caching partial state.
///
/// Only threads outside the Rayon pool wait: a Rayon worker blocked here can
/// be the one the computing thread's own nested Rayon work needs, so it uses
/// [`super::single_flight::ExecutionMode::NonBlockingPool`].
static CALLEE_SUMMARY_SINGLE_FLIGHT: LazyLock<
    super::single_flight::SingleFlightCache<(String, u64, u64), CalleeSummary>,
> = LazyLock::new(|| {
    super::single_flight::SingleFlightCache::new(
        std::num::NonZeroUsize::new(CALLEE_SUMMARY_CACHE_CAPACITY).expect("non-zero capacity"),
    )
});

/// Snapshot of single-flight contention, deduplication, failure, and lock-hold
/// counters for [`CALLEE_SUMMARY_SINGLE_FLIGHT`].
pub fn callee_summary_single_flight_metrics() -> super::single_flight::SingleFlightMetricsSnapshot {
    CALLEE_SUMMARY_SINGLE_FLIGHT.metrics_snapshot()
}

/// Callee decodes, keyed by address alone.
///
/// The decode depends on the binary and the address and nothing else, so
/// unlike the summary above it needs no context in its key. It is cached
/// separately because the summary key cannot be built without it: the key
/// names the callee's own callees, which only the decoded body knows.
static CALLEE_PCODE_CACHE: LazyLock<
    Mutex<fission_util::lru::LruCache<(String, u64), CachedCalleePcode>>,
> = LazyLock::new(|| {
    Mutex::new(fission_util::lru::LruCache::new(
        std::num::NonZeroUsize::new(CALLEE_PCODE_CACHE_CAPACITY).expect("non-zero capacity"),
    ))
});

fn lock_disposable_pcode_cache()
-> std::sync::MutexGuard<'static, fission_util::lru::LruCache<(String, u64), CachedCalleePcode>> {
    match CALLEE_PCODE_CACHE.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            tracing::warn!(
                "callee pcode cache lock poisoned; clearing disposable cache and recovering"
            );
            let mut guard = poisoned.into_inner();
            guard.clear();
            CALLEE_PCODE_CACHE.clear_poison();
            guard
        }
    }
}

struct Fnv64(u64);

impl Default for Fnv64 {
    #[inline]
    fn default() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl std::hash::Hasher for Fnv64 {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        self.0 = h;
    }
}

fn hash_prototype_summary<H: std::hash::Hasher>(summary: &NirCallPrototypeSummary, state: &mut H) {
    use std::hash::Hash;
    summary.min_arity.hash(state);
    summary.max_arity.hash(state);
    summary.locked_exact_arity.hash(state);
    summary.variadic_fixed_arity.hash(state);
    summary.returns_void.hash(state);
    summary.param_pointer_pointees.len().hash(state);
    for pointee in &summary.param_pointer_pointees {
        match pointee {
            None => 0u8.hash(state),
            Some(fission_midend_core::ir::NirCallPointerPointee::Unknown) => 1u8.hash(state),
            Some(fission_midend_core::ir::NirCallPointerPointee::Int { bits, signed }) => {
                2u8.hash(state);
                bits.hash(state);
                signed.hash(state);
            }
        }
    }
    summary.param_surface_type_names.hash(state);
}

/// Hash of the context entries a callee's summary can depend on.
fn callee_context_key(callee_pcode: &PcodeFunction, type_context: &NirTypeContext) -> u64 {
    use std::borrow::Cow;
    use std::hash::{Hash, Hasher};

    if type_context.call_prototype_summaries.is_empty() {
        return 0;
    }
    let mut targets: Vec<u64> = Vec::new();
    for block in &callee_pcode.blocks {
        for op in &block.ops {
            if op.opcode == PcodeOpcode::Call
                && let Some(target) = op.inputs.first()
            {
                targets.push(target.offset);
            }
        }
    }
    if targets.is_empty() {
        return 0;
    }
    if targets.len() > 1 {
        targets.sort_unstable();
        targets.dedup();
    }

    let mut entries: Vec<(Cow<'_, str>, &NirCallPrototypeSummary)> =
        Vec::with_capacity(targets.len());
    for inner in targets {
        let symbol: Cow<'_, str> = match type_context.call_target_refs.get(&inner) {
            Some(reference) => Cow::Borrowed(reference.symbol.as_str()),
            None => Cow::Owned(format!("sub_{inner:x}")),
        };
        if let Some(summary) = type_context.call_prototype_summaries.get(symbol.as_ref()) {
            entries.push((symbol, summary));
        }
    }
    if entries.is_empty() {
        return 0;
    }
    if entries.len() > 1 {
        entries.sort_unstable_by(|(a, _), (b, _)| a.as_ref().cmp(b.as_ref()));
    }
    let mut hasher = Fnv64::default();
    entries.len().hash(&mut hasher);
    for (symbol, summary) in entries {
        symbol.as_ref().hash(&mut hasher);
        hash_prototype_summary(summary, &mut hasher);
    }
    hasher.finish()
}

/// A callee's lifted body as the call and ABI analyses must read it: a user
/// operation that only computes a value is not a call. Callee decodes leave
/// the language's userop names out, so they are looked up here.
fn with_value_userops(binary: &LoadedBinary, pcode: PcodeFunction) -> PcodeFunction {
    let userops = crate::pipeline::rust_sleigh::language_userops(binary);
    fission_pcode::with_plain_pure_userops(&pcode, &userops).unwrap_or(pcode)
}

/// Decode a direct callee's whole body, through the process-wide p-code cache.
fn decode_direct_callee_cached(
    binary: &LoadedBinary,
    target_addr: u64,
    target_name: &str,
) -> Option<CachedCalleePcode> {
    let function = binary.function_at_exact(target_addr)?;
    if function.is_import {
        return None;
    }
    let max_bytes = direct_callee_max_bytes(binary, target_addr)?;
    let instruction_limit = direct_callee_instruction_limit(max_bytes);
    let pcode_key = (binary.hash.clone(), target_addr);
    if let Some(hit) = lock_disposable_pcode_cache().get(&pcode_key).cloned() {
        return Some(hit);
    }
    // Decoded outside the lock: two callers racing on the same callee each
    // decode it and one copy is dropped, which is cheaper than serialising
    // every callee decode in the binary behind one mutex.
    let decoded = decode_rust_sleigh_pcode_with_completion(
        binary,
        target_name,
        target_addr,
        max_bytes,
        instruction_limit,
        function.size,
        true,
        true,
    )
    .ok()?;
    let pcode = with_value_userops(binary, decoded.pcode);
    let stack_frame = callee_stack_frame(binary, &pcode, decoded.complete);
    let decoded = CachedCalleePcode {
        pcode: Arc::new(pcode),
        complete_decode: decoded.complete,
        lifted_every_path: decoded.lifted_every_path,
        single_pass_instructions: decoded.single_pass_instructions,
        stack_frame,
    };
    lock_disposable_pcode_cache().put(pcode_key, decoded.clone());
    Some(decoded)
}

/// How many integer argument registers a function is proven to consume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConsumedArgumentArity {
    /// Exactly this many: every slot below it is read by the body or by a
    /// receiver the body hands it to, and no slot above it can be.
    Exact(usize),
    /// At least `min`: a slot at or above it reaches a receiver whose own
    /// count is unknown, so it may be consumed there.
    AtLeast { min: usize },
}

impl ConsumedArgumentArity {
    const UNKNOWN: Self = Self::AtLeast { min: 0 };

    /// Slots below this are consumed for certain.
    fn proven(self) -> usize {
        match self {
            Self::Exact(n) | Self::AtLeast { min: n } => n,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ArityResolution {
    arity: ConsumedArgumentArity,
    /// Callee bodies the answer read, counting the deepest chain: this body
    /// plus the tallest receiver below it.
    height: usize,
    /// The answer met a cycle or the depth limit, so it depends on where it
    /// was asked from and is not a fact about the callee alone.
    path_dependent: bool,
}

/// Bodies a forwarding chain is followed through before its receivers count
/// as unknown.
const FORWARDED_ARITY_DEPTH_LIMIT: usize = 8;
const FORWARDED_ARITY_CACHE_CAPACITY: usize = 8192;

/// Body-derived arities that are facts about the callee alone (see
/// [`ArityResolution::path_dependent`]), with the height their answer used:
/// an entry answers a query `depth` deep when `depth + height` stays within
/// [`FORWARDED_ARITY_DEPTH_LIMIT`], which is exactly when computing it afresh
/// would have read the same bodies.
static FORWARDED_ARITY_CACHE: LazyLock<
    Mutex<fission_util::lru::LruCache<(String, u64), (ConsumedArgumentArity, usize)>>,
> = LazyLock::new(|| {
    Mutex::new(fission_util::lru::LruCache::new(
        std::num::NonZeroUsize::new(FORWARDED_ARITY_CACHE_CAPACITY).expect("non-zero capacity"),
    ))
});

fn lock_forwarded_arity_cache() -> std::sync::MutexGuard<
    'static,
    fission_util::lru::LruCache<(String, u64), (ConsumedArgumentArity, usize)>,
> {
    FORWARDED_ARITY_CACHE.lock().unwrap_or_else(|poisoned| {
        let mut guard = poisoned.into_inner();
        guard.clear();
        FORWARDED_ARITY_CACHE.clear_poison();
        guard
    })
}

/// `FISSION_PREVIEW_DIAG`: why a forwarded slot's receiver could not be
/// counted. `opaque` names the body that made the opaque transfer.
fn trace_forwarded_arity(address: u64, reason: &str) {
    static ENABLED: LazyLock<bool> =
        LazyLock::new(|| std::env::var_os("FISSION_PREVIEW_DIAG").is_some());
    if *ENABLED {
        eprintln!("[CALLEE-ARITY-DIAG] receiver=0x{address:x} unknown={reason}");
    }
}

/// Whether a `CALLOTHER` reads the argument registers without naming them:
/// a supervisor call. A userop the language table does not name could be
/// one, so it counts.
fn callother_reads_argument_registers(
    op: &fission_pcode::PcodeOp,
    userops: &std::collections::HashMap<u32, String>,
) -> bool {
    let Some(index) = op.inputs.first().and_then(|input| {
        if !input.is_constant {
            None
        } else if input.offset != 0 {
            Some(input.offset)
        } else {
            u64::try_from(input.constant_val).ok()
        }
    }) else {
        return true;
    };
    u32::try_from(index)
        .ok()
        .and_then(|index| userops.get(&index))
        .is_none_or(|name| fission_sleigh::runtime::is_supervisor_call_userop(name))
}

/// Callee parameter counts, bottom-up over the call graph.
///
/// A body's own reads prove a lower bound. An argument register it hands on
/// untouched -- to a call, a tail jump, or the kernel -- is a parameter
/// exactly when the receiver consumes that slot, so the receiver is asked in
/// turn: by its declaration when it has one (user signature, DWARF, an
/// import's library prototype), otherwise by the same analysis of its own
/// body. Ghidra's parameter ID answers the same question in the same
/// bottom-up order. A receiver that exists but cannot be counted (a
/// supervisor call, a non-function target, a cycle, the depth limit, a failed
/// or truncated decode) leaves the slot possibly consumed, and the count only
/// a lower bound. A call through a pointer is the exception: there is no
/// receiver to ask, and the body is assumed to stage what it passes (see
/// [`ArgumentTransfer::Indirect`] in `body_arity`).
struct ForwardedArityResolver<'a> {
    receivers: &'a dyn ReceiverFacts,
    /// Bodies being resolved, outermost first.
    stack: Vec<u64>,
}

/// What the resolver may ask about a receiver.
trait ReceiverFacts {
    /// Names the program the addresses belong to, for the cache.
    fn program_key(&self) -> &str;
    /// The receiver's arity from its declaration, or `None` to read its body.
    fn declared_arity(&self, target: u64) -> Option<ConsumedArgumentArity>;
    /// The receiver body's register use: `Ok(None)` when the decode stopped
    /// short of the whole body, `Err(())` when it failed.
    fn body_use(&self, target: u64) -> Result<Option<EntryRegisterParamUse>, ()>;
    /// Where a loader-proven thunk at `target` jumps.
    fn thunk_target(&self, _target: u64) -> Option<u64> {
        None
    }
}

struct BinaryReceiverFacts<'a> {
    binary: &'a LoadedBinary,
    call_target_refs: &'a HashMap<u64, CallTargetRef>,
    register_namer: &'a RegisterNamer,
    incoming_stack_argument_base: Option<i64>,
    /// The language's `CALLOTHER` names, to tell a supervisor call from the
    /// rest.
    userops: Arc<std::collections::HashMap<u32, String>>,
}

impl ForwardedArityResolver<'_> {
    /// The arity of a body whose register use is `body_use`; the body itself
    /// must already be on [`Self::stack`].
    fn body_arity(&mut self, body_use: &EntryRegisterParamUse) -> ArityResolution {
        let read = body_use.read_arity.unwrap_or(0);
        let mut proven = read;
        let mut unknown_highest: Option<usize> = None;
        let mut height = 0;
        let mut path_dependent = false;
        // Every receiver of a slot the body does not read is asked, whatever
        // the others answer, so what is asked -- and so what is cached --
        // does not depend on the order of the answers.
        for site in &body_use.forwarded {
            let Some(&highest) = site.slots.last() else {
                continue;
            };
            if highest < read {
                continue;
            }
            let receiver = match site.transfer {
                ArgumentTransfer::Direct(target) => {
                    let resolution = self.transfer_arity(target);
                    height = height.max(resolution.height);
                    path_dependent |= resolution.path_dependent;
                    resolution.arity
                }
                // A call through a pointer has no receiver to ask. A register
                // left untouched there is the caller's own argument passed
                // through, or a stale value the pointer's target ignores, and
                // nothing in the binary tells them apart. Like Ghidra's
                // parameter ID, assume the body staged everything it passes:
                // counting every live register as a possible argument made
                // `__fwritex(s, l, f)` -- which calls `f->write(f, s, l)` with
                // `rcx` untouched -- a lower bound, and every ancestor that
                // leaves `rcx` alone with it. This is the one place the count
                // can still be short: `f(a, b) { a->op(a, b); }` reads `b`
                // only through the pointer.
                ArgumentTransfer::Indirect => ConsumedArgumentArity::Exact(0),
                ArgumentTransfer::Opaque => {
                    trace_forwarded_arity(self.stack.last().copied().unwrap_or(0), "opaque");
                    ConsumedArgumentArity::UNKNOWN
                }
            };
            let consumed = receiver.proven();
            if let Some(&slot) = site.slots.iter().rev().find(|&&slot| slot < consumed) {
                proven = proven.max(slot + 1);
            }
            if matches!(receiver, ConsumedArgumentArity::AtLeast { .. }) && highest >= consumed {
                unknown_highest = Some(unknown_highest.map_or(highest, |h| h.max(highest)));
            }
        }
        // A body that also reads stack arguments takes more than any register
        // count says, and an exact count would tell its call sites to pass
        // nothing on the stack.
        let arity = match unknown_highest {
            Some(highest) if highest >= proven => ConsumedArgumentArity::AtLeast { min: proven },
            _ if body_use.reads_stack_arguments => ConsumedArgumentArity::AtLeast { min: proven },
            _ => ConsumedArgumentArity::Exact(proven),
        };
        ArityResolution {
            arity,
            height,
            path_dependent,
        }
    }

    /// The arity of whatever a transfer to `target` reaches.
    fn transfer_arity(&mut self, target: u64) -> ArityResolution {
        let leaf = |arity, path_dependent| ArityResolution {
            arity,
            height: 0,
            path_dependent,
        };
        // A declaration answers wherever it is asked from, a recursive call
        // included; only a body has to be read, and only a body can recur.
        if let Some(arity) = self.receivers.declared_arity(target) {
            return leaf(arity, false);
        }
        // A loader-proven thunk hands every register on to its target.
        if let Some(thunk_target) = self.receivers.thunk_target(target)
            && thunk_target != target
            && !self.stack.contains(&target)
        {
            self.stack.push(target);
            let mut resolution = self.transfer_arity(thunk_target);
            self.stack.pop();
            // The thunk held a level of the stack: an answer cached above it
            // must account for that level.
            resolution.height += 1;
            return resolution;
        }
        if self.stack.contains(&target) {
            trace_forwarded_arity(target, "cycle");
            return leaf(ConsumedArgumentArity::UNKNOWN, true);
        }
        let depth = self.stack.len();
        let key = (self.receivers.program_key().to_string(), target);
        if let Some(&(arity, height)) = lock_forwarded_arity_cache().get(&key)
            && depth + height <= FORWARDED_ARITY_DEPTH_LIMIT
        {
            return ArityResolution {
                arity,
                height,
                path_dependent: false,
            };
        }
        if depth >= FORWARDED_ARITY_DEPTH_LIMIT {
            trace_forwarded_arity(target, "depth-limit");
            return leaf(ConsumedArgumentArity::UNKNOWN, true);
        }
        let mut resolution = match self.receivers.body_use(target) {
            // A failed decode may be a spent work budget, not a property of
            // the callee.
            Err(()) => {
                trace_forwarded_arity(target, "decode-failed");
                return leaf(ConsumedArgumentArity::UNKNOWN, true);
            }
            // A truncated body may read any slot past where it stops.
            Ok(None) => {
                trace_forwarded_arity(target, "truncated-decode");
                leaf(ConsumedArgumentArity::UNKNOWN, false)
            }
            Ok(Some(body_use)) => {
                self.stack.push(target);
                let resolution = self.body_arity(&body_use);
                self.stack.pop();
                resolution
            }
        };
        resolution.height += 1;
        if !resolution.path_dependent {
            lock_forwarded_arity_cache().put(key, (resolution.arity, resolution.height));
        }
        resolution
    }
}

impl ReceiverFacts for BinaryReceiverFacts<'_> {
    fn program_key(&self) -> &str {
        &self.binary.hash
    }

    fn thunk_target(&self, target: u64) -> Option<u64> {
        self.binary.function_at_exact(target)?.thunk_target
    }

    fn body_use(&self, target: u64) -> Result<Option<EntryRegisterParamUse>, ()> {
        let decoded = decode_direct_callee_cached(self.binary, target, &format!("sub_{target:x}"))
            .ok_or(())?;
        Ok(
            (decoded.complete_decode || decoded.lifted_every_path).then(|| {
                infer_entry_register_param_use(
                    &decoded.pcode,
                    self.register_namer,
                    &|op| callother_reads_argument_registers(op, &self.userops),
                    self.incoming_stack_argument_base,
                )
            }),
        )
    }

    fn declared_arity(&self, target: u64) -> Option<ConsumedArgumentArity> {
        let binary = self.binary;
        if let Some(signature) = binary.user_signatures.get(&target) {
            return Some(ConsumedArgumentArity::Exact(signature.param_types.len()));
        }
        if let Some(debug) = binary.dwarf_functions.get(&target) {
            let arity = debug.params.len();
            if debug.variadic {
                return Some(ConsumedArgumentArity::AtLeast { min: arity });
            }
            // A non-void function with no formals may be an unprototyped
            // declaration; `build_nir_call_prototype_summaries` skips it too.
            let returns_void = debug
                .return_type
                .as_deref()
                .is_some_and(|name| name.trim().eq_ignore_ascii_case("void"));
            if returns_void || arity > 0 {
                return Some(ConsumedArgumentArity::Exact(arity));
            }
        }
        let function = binary.function_at_exact(target);
        let import_symbol = self
            .call_target_refs
            .get(&target)
            .filter(|target_ref| target_ref.provenance == CallTargetProvenance::Import)
            .map(|target_ref| target_ref.symbol.as_str())
            .or_else(|| {
                function
                    .filter(|function| function.is_import)
                    .map(|function| function.name.as_str())
            });
        if let Some(symbol) = import_symbol {
            let signature = SIGNATURE_RESOURCES
                .api_signature_for_bitness(symbol, binary.is_64bit)
                .or_else(|| {
                    symbol_for_win_api_database_lookup(symbol).and_then(|name| {
                        SIGNATURE_RESOURCES.api_signature_for_bitness(name, binary.is_64bit)
                    })
                });
            return Some(match signature {
                Some(signature)
                    if !signature.is_variadic && !is_known_variadic_runtime_symbol(symbol) =>
                {
                    ConsumedArgumentArity::Exact(signature.params.len())
                }
                Some(signature) => ConsumedArgumentArity::AtLeast {
                    min: signature.params.len(),
                },
                None => {
                    trace_forwarded_arity(target, "import-without-prototype");
                    ConsumedArgumentArity::UNKNOWN
                }
            });
        }
        // Not a function this binary has a body for: a jump into the middle
        // of one, or into a split-off cold block.
        function.is_none().then(|| {
            trace_forwarded_arity(target, "not-a-function");
            ConsumedArgumentArity::UNKNOWN
        })
    }
}

struct ScopedCalleeTypeContext<'a> {
    ctx: &'a mut NirTypeContext,
    target_name: String,
    saved_proto: Option<NirCallPrototypeSummary>,
    saved_hints: Option<NirFunctionHints>,
}

impl<'a> ScopedCalleeTypeContext<'a> {
    fn enter(ctx: &'a mut NirTypeContext, target_name: &str, new_hints: NirFunctionHints) -> Self {
        let saved_proto = ctx.call_prototype_summaries.remove(target_name);
        let saved_hints = ctx.function_hints.replace(new_hints);
        Self {
            ctx,
            target_name: target_name.to_string(),
            saved_proto,
            saved_hints,
        }
    }

    fn context(&self) -> &NirTypeContext {
        self.ctx
    }
}

impl Drop for ScopedCalleeTypeContext<'_> {
    fn drop(&mut self) {
        self.ctx.function_hints = self.saved_hints.take();
        if let Some(proto) = self.saved_proto.take() {
            self.ctx
                .call_prototype_summaries
                .insert(std::mem::take(&mut self.target_name), proto);
        }
    }
}

fn build_preview_callee_summaries(
    binary: &LoadedBinary,
    target_addr: u64,
    target_name: &str,
    type_context: &mut NirTypeContext,
    depth: usize,
    stack: &mut Vec<u64>,
) -> Option<PreviewCalleeFacts> {
    let (function, decode_addr) = match binary.function_at_exact(target_addr) {
        Some(function) => (function, target_addr),
        None => {
            // A PPC64 ELFv1 call branches to the `.opd` descriptor address;
            // decode and summarize the code symbol it names.
            let symbol = binary.global_symbols.get(&target_addr)?;
            let function = binary
                .functions
                .iter()
                .find(|candidate| !candidate.is_import && candidate.name == *symbol)?;
            (function, function.address)
        }
    };
    if function.is_import {
        return None;
    }
    let max_bytes = direct_callee_max_bytes(binary, decode_addr)?;
    let instruction_limit = direct_callee_instruction_limit(max_bytes);
    let next_function = binary.function_after(decode_addr).map(|func| func.address);
    let decoded = decode_direct_callee_cached(binary, decode_addr, target_name)?;
    // The callee's own callees' summaries, so its typed preview sees what it
    // hands its arguments to. They sit in the context only while this callee's
    // summary is built; `callee_context_key` hashes them, so the cache keeps
    // callees whose inner summaries differ apart.
    let mut inner_summaries = ContextRestore::default();
    if depth > 0
        && callee_fan_out_allows_transitive_summaries(
            collect_direct_internal_callee_targets(&decoded.pcode).len(),
        )
    {
        stack.push(target_addr);
        refine_callee_summaries(
            binary,
            &decoded.pcode,
            type_context,
            depth - 1,
            stack,
            Some(&mut inner_summaries),
        );
        stack.pop();
    }
    // The decode above is a pure function of the binary and the address, so it
    // is repeated work too -- but it is also what tells us which inner callees
    // the key needs, so it happens before the lookup rather than after it.
    let cache_key = (
        binary.hash.clone(),
        decode_addr,
        callee_context_key(&decoded.pcode, type_context),
    );
    let mode = if rayon::current_thread_index().is_some() {
        super::single_flight::ExecutionMode::NonBlockingPool
    } else {
        super::single_flight::ExecutionMode::SingleFlight
    };
    // The summary is shared through a process-wide cache, so whichever
    // function asks first pays for it. Charged to that caller's work meter,
    // a function's work would depend on which functions ran before it; it is
    // charged to a meter of its own instead, with the caller's limits. A
    // summary that runs out of that budget is no summary: its content then
    // depends on the callee alone, whoever computes it.
    let limits = fission_core::work_budget::current_work_meter()
        .map(|meter| meter.limits())
        .unwrap_or(fission_core::work_budget::StageWorkLimits::UNLIMITED);
    let mut build = || {
        let meter = fission_core::work_budget::WorkMeter::new(limits);
        let summary = fission_core::work_budget::with_work_scope(meter.clone(), || {
            build_preview_callee_summaries_uncached(
                binary,
                decode_addr,
                target_name,
                type_context,
                function,
                max_bytes,
                instruction_limit,
                next_function,
                &decoded.pcode,
                // A body every path of which reached its end was read whole
                // even when the symbol table gives it no size, as the
                // receiver walk above already takes it.
                decoded.complete_decode || decoded.lifted_every_path,
                decoded.single_pass_instructions,
            )
        });
        summary.filter(|_| meter.exhausted().is_none())
    };
    let stack_frame = decoded.stack_frame;
    let summaries =
        match CALLEE_SUMMARY_SINGLE_FLIGHT.get_or_try_compute(cache_key, mode, || Ok(build())) {
            Ok(summary) => summary,
            Err(err) => {
                // A panicking owner, a poisoned flight lock, or a cancelled waiter
                // used to drop the summary silently. Recompute on this thread so a
                // single failed flight does not degrade every later call site.
                tracing::warn!(
                    target: "fission::facts",
                    address = format_args!("0x{target_addr:x}"),
                    %err,
                    "callee summary single-flight degraded; recomputing locally"
                );
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(build))
                    .ok()
                    .flatten()
            }
        };
    inner_summaries.restore(type_context);
    Some(PreviewCalleeFacts {
        summaries,
        stack_frame,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_preview_callee_summaries_uncached(
    binary: &LoadedBinary,
    target_addr: u64,
    target_name: &str,
    type_context: &mut NirTypeContext,
    function: &fission_loader::loader::types::FunctionInfo,
    max_bytes: usize,
    instruction_limit: usize,
    next_function: Option<u64>,
    pcode: &PcodeFunction,
    complete_decode: bool,
    single_pass_instructions: Option<usize>,
) -> Option<(NirCallEffectSummary, Option<NirCallPrototypeSummary>)> {
    let (options, register_namer) = cached_preview_render_options_and_namer(binary);
    // Callee decodes leave the language's userop names out; the supervisor
    // calls among them are looked up once per binary.
    let userops = crate::pipeline::rust_sleigh::language_userops(binary);
    let (mut summary, detail) = summarize_preview_callee_effects(pcode);
    summary.modified_argument_register_slots =
        summarize_modified_argument_register_slots(pcode, &register_namer, complete_decode);
    trace_preview_callee_effect_detail(
        target_name,
        target_addr,
        function.size,
        max_bytes,
        instruction_limit,
        next_function,
        &pcode,
        &detail,
    );
    // Full raw-HIR construction and normalization is deliberately bounded by
    // the callee's decoded semantic size. Effect summarization above remains
    // linear and useful for larger callees, while typed previews beyond this
    // boundary have a sharply different downstream cost profile (large nested
    // regions, type fixed points, and cleanup), so they are not a safe fact
    // source for an interactive caller decompilation.
    const MAX_TYPED_PREVIEW_PCODE_OPS: usize = 2_000;
    const MAX_TYPED_PREVIEW_EXPR_NODES: usize = 20_000;
    let mut infer_prototype = |candidate_pcode: &PcodeFunction,
                               evidence: DirectCalleePrototypeEvidence|
     -> Option<NirCallPrototypeSummary> {
        let op_count = candidate_pcode
            .blocks
            .iter()
            .map(|block| block.ops.len())
            .sum::<usize>();
        if op_count > MAX_TYPED_PREVIEW_PCODE_OPS {
            return None;
        }
        // The body's own reads, plus every slot it hands on untouched to a
        // receiver that consumes it. A slot handed to a receiver whose count
        // is unknown leaves only a lower bound, which must not be locked:
        // a lock deletes a call's further arguments, and those may be the
        // ones the receiver reads.
        let body_use = infer_entry_register_param_use(
            candidate_pcode,
            &register_namer,
            &|op| callother_reads_argument_registers(op, &userops),
            options.cspec_stack_arg_base,
        );
        let (arity, proven_exact) = {
            let receivers = BinaryReceiverFacts {
                binary,
                call_target_refs: &type_context.call_target_refs,
                register_namer: &register_namer,
                incoming_stack_argument_base: options.cspec_stack_arg_base,
                userops: Arc::clone(&userops),
            };
            let mut resolver = ForwardedArityResolver {
                receivers: &receivers,
                stack: vec![target_addr],
            };
            match resolver.body_arity(&body_use).arity {
                ConsumedArgumentArity::Exact(arity) => (arity, true),
                ConsumedArgumentArity::AtLeast { min } => (min, false),
            }
        };
        (arity > 0)
            .then_some(arity)
            .map(|arity| {
                let variadic_fixed_arity = binary
                    .dwarf_functions
                    .get(&target_addr)
                    .filter(|debug| debug.variadic)
                    .filter(|_| !binary.user_signatures.contains_key(&target_addr))
                    .map(|debug| debug.params.len());
                let typed_arity = variadic_fixed_arity.unwrap_or(arity);
                let callee_hints = NirFunctionHints {
                    param_names: (1..=typed_arity)
                        .map(|index| format!("param_{index}"))
                        .collect(),
                    variadic_fixed_arity,
                    ..Default::default()
                };
                let scoped_context =
                    ScopedCalleeTypeContext::enter(type_context, target_name, callee_hints);

                let typed_params = fission_pcode::build_raw_hir(
                    candidate_pcode,
                    target_name,
                    target_addr,
                    &options,
                    Some(binary),
                    Some(scoped_context.context()),
                )
                .ok()
                .and_then(|mut callee| {
                    if !pre_hir_function_expr_nodes_fit_budget(&callee, MAX_TYPED_PREVIEW_EXPR_NODES)
                    {
                        if std::env::var_os("FISSION_PREVIEW_DIAG").is_some() {
                            eprintln!(
                                "[CALLEE-TYPE-DIAG] target={} evidence={} skipped=expr-budget limit={}",
                                target_name,
                                evidence.label(),
                                MAX_TYPED_PREVIEW_EXPR_NODES,
                            );
                        }
                        return None;
                    }
                    fission_midend_normalize::normalize_hir_function(&mut callee);
                    expose_preview_callsite_copy_sources(&mut callee);
                    Some(callee.params)
                })
                .unwrap_or_default();
                drop(scoped_context);

            let mut param_pointer_pointees = vec![None; typed_arity];
            let mut param_surface_type_names = vec![None; typed_arity];
            for (index, param) in typed_params.into_iter().take(typed_arity).enumerate() {
                let surface = param
                    .surface_type_name
                    .filter(|name| pointer_surface_type_name_is_specific(name));
                let pointee = match param.ty {
                    NirType::Ptr(inner) => match *inner {
                        NirType::Int { bits, signed } => {
                            Some(NirCallPointerPointee::Int { bits, signed })
                        }
                        _ if surface.is_some() => Some(NirCallPointerPointee::Unknown),
                        _ => None,
                    },
                    _ if surface.is_some() => Some(NirCallPointerPointee::Unknown),
                    _ => None,
                };
                if pointee.is_some() {
                    param_pointer_pointees[index] = pointee;
                    param_surface_type_names[index] = surface;
                }
            }

            if std::env::var_os("FISSION_PREVIEW_DIAG").is_some() {
                eprintln!(
                    "[CALLEE-TYPE-DIAG] target={} evidence={} arity={} exact={} pointer_pointees={:?} surface_types={:?}",
                    target_name,
                    evidence.label(),
                    arity,
                    proven_exact,
                    param_pointer_pointees,
                    param_surface_type_names
                );
            }

            NirCallPrototypeSummary {
                param_exceeds_stack_slot: Vec::new(),
                min_arity: variadic_fixed_arity.unwrap_or(arity),
                max_arity: arity.max(variadic_fixed_arity.unwrap_or(0)),
                // A lower bound is not locked: the lock deletes a call's
                // further arguments, and a receiver nobody could count may
                // read them. The slots it does prove are still read at every
                // call, wherever their values come from.
                locked_exact_arity: (proven_exact && variadic_fixed_arity.is_none())
                    .then_some(arity),
                proven_min_arity: (!proven_exact && variadic_fixed_arity.is_none())
                    .then_some(arity),
                variadic_fixed_arity,
                returns_void: false,
                param_pointer_pointees,
                param_surface_type_names,
            }
        })
    };

    let mut prototype = infer_prototype(&pcode, DirectCalleePrototypeEvidence::Complete);
    // The parameter count is read off the callee's own body, so it is a proof
    // of how many arguments the callee takes only when the whole body was
    // decoded. A truncated decode can miss a later read of a further argument
    // register: it is a lower bound, and a lower bound must not delete the
    // call's extra arguments.
    if !complete_decode && let Some(summary) = prototype.as_mut() {
        summary.locked_exact_arity = None;
        summary.proven_min_arity = None;
        summary.min_arity = 0;
    }
    let stable_prefix_limit = direct_callee_stable_prefix_instruction_limit(max_bytes);
    if stable_prefix_limit < instruction_limit
        && !single_pass_instructions.is_some_and(|count| count < stable_prefix_limit)
        && let Some(complete) = prototype.as_mut()
        && complete.param_pointer_pointees.iter().any(Option::is_none)
        && let Ok(stable_prefix_pcode) = decode_rust_sleigh_pcode(
            binary,
            target_name,
            target_addr,
            max_bytes,
            stable_prefix_limit,
            true,
            true,
        )
        .map(|prefix| with_value_userops(binary, prefix))
        // A callee shorter than the prefix limit decodes to the same body
        // either way, and the preview is a function of the p-code alone (the
        // evidence kind only labels diagnostics): it would reproduce the
        // complete preview, whose pointees `merge_preview_pointer_evidence`
        // already keeps. 14-59% of prefix previews on the full benchmark
        // dataset were such repeats, each a raw-HIR build plus a normalize.
        && stable_prefix_pcode != *pcode
        && let Some(stable_prefix) = infer_prototype(
            &stable_prefix_pcode,
            DirectCalleePrototypeEvidence::StablePrefix,
        )
    {
        merge_preview_pointer_evidence(complete, stable_prefix);
    }
    Some((summary, prototype))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectCalleePrototypeEvidence {
    Complete,
    StablePrefix,
}

impl DirectCalleePrototypeEvidence {
    fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::StablePrefix => "stable-prefix",
        }
    }
}

/// Options for a direct-callee prototype preview.
///
/// Every evidence source takes the same bounded linear path, so this does not
/// vary by `DirectCalleePrototypeEvidence`.
#[cfg(test)]
fn direct_callee_preview_options(base: &crate::NirRenderOptions) -> crate::NirRenderOptions {
    let mut options = base.clone();
    options.force_linear_structuring = true;
    options
}

/// Match the ordinary render path's bounded post-layout type opportunity
/// without running structuring (or recursively previewing another callee).
/// The copy pass carries values only inside one effect-free statement run;
/// reapplying the existing call contract then lets an exact callee parameter
/// type reach the newly exposed source binding.
fn expose_preview_callsite_copy_sources(callee: &mut fission_pcode::PreHirFunction) -> bool {
    if !fission_midend_normalize::propagate_copies_in_runs(callee) {
        return false;
    }
    let _ = fission_midend_normalize::apply_callsite_type_prop_pass(callee);
    true
}

fn direct_callee_max_bytes(binary: &LoadedBinary, target_addr: u64) -> Option<usize> {
    let function = binary.function_at_exact(target_addr)?;
    const DEFAULT_BYTES: usize = 0x400;
    const MAX_BYTES_CAP: usize = 0x4000;

    if function.size > 0 {
        return Some((function.size as usize).min(MAX_BYTES_CAP).max(1));
    }

    if let Some(next) = binary.function_after(target_addr)
        && next.address > target_addr
    {
        let distance = (next.address - target_addr) as usize;
        return Some(distance.min(MAX_BYTES_CAP).max(1));
    }

    Some(DEFAULT_BYTES)
}

fn direct_callee_instruction_limit(max_bytes: usize) -> usize {
    max_bytes.clamp(32, 512)
}

fn direct_callee_stable_prefix_instruction_limit(max_bytes: usize) -> usize {
    (max_bytes / 4).clamp(32, 512)
}

fn merge_preview_pointer_evidence(
    complete: &mut NirCallPrototypeSummary,
    supplemental: NirCallPrototypeSummary,
) {
    for (index, pointee) in supplemental.param_pointer_pointees.into_iter().enumerate() {
        if pointee.is_none()
            || complete
                .param_pointer_pointees
                .get(index)
                .is_some_and(Option::is_some)
        {
            continue;
        }
        if index >= complete.param_pointer_pointees.len() {
            break;
        }
        complete.param_pointer_pointees[index] = pointee;
        if let Some(surface) = supplemental
            .param_surface_type_names
            .get(index)
            .cloned()
            .flatten()
        {
            complete.param_surface_type_names[index] = Some(surface);
        }
    }
}

#[derive(Debug, Clone, Default)]
struct PreviewCalleeEffectDetail {
    store_count: usize,
    call_count: usize,
    callind_count: usize,
    callother_count: usize,
    return_count: usize,
    block_count: usize,
    op_count: usize,
    first_store: Option<(u64, PcodeOpcode)>,
    first_call: Option<(u64, Option<u64>, PcodeOpcode)>,
    first_callother: Option<(u64, PcodeOpcode)>,
    first_return: Option<(u64, PcodeOpcode)>,
    last_op_addr: Option<u64>,
    has_fallthrough_past_return: bool,
    is_single_call_return_wrapper: bool,
}

fn summarize_preview_callee_effects(
    pcode: &PcodeFunction,
) -> (NirCallEffectSummary, PreviewCalleeEffectDetail) {
    let mut reads_memory = Some(false);
    let mut writes_memory = Some(false);
    let mut may_call_unknown = Some(false);
    let mut may_exit = None;
    let mut saw_return = false;
    let mut detail = PreviewCalleeEffectDetail {
        block_count: pcode.blocks.len(),
        ..PreviewCalleeEffectDetail::default()
    };

    for block in &pcode.blocks {
        for op in &block.ops {
            detail.op_count += 1;
            detail.last_op_addr = Some(op.address);
            match op.opcode {
                PcodeOpcode::Load => {
                    reads_memory = Some(true);
                }
                PcodeOpcode::Store => {
                    reads_memory = Some(true);
                    writes_memory = Some(true);
                    detail.store_count += 1;
                    detail.first_store.get_or_insert((op.address, op.opcode));
                }
                PcodeOpcode::Call => {
                    may_call_unknown = Some(true);
                    detail.call_count += 1;
                    detail.first_call.get_or_insert((
                        op.address,
                        op.inputs
                            .first()
                            .and_then(|input| input.is_constant.then_some(input.offset)),
                        op.opcode,
                    ));
                }
                PcodeOpcode::CallInd => {
                    may_call_unknown = Some(true);
                    detail.callind_count += 1;
                    detail
                        .first_call
                        .get_or_insert((op.address, None, op.opcode));
                }
                PcodeOpcode::CallOther => {
                    may_call_unknown = Some(true);
                    may_exit = Some(true);
                    detail.callother_count += 1;
                    detail
                        .first_callother
                        .get_or_insert((op.address, op.opcode));
                }
                PcodeOpcode::Return => {
                    saw_return = true;
                    detail.return_count += 1;
                    detail.first_return.get_or_insert((op.address, op.opcode));
                }
                _ => {}
            }
        }
    }

    if let (Some((return_addr, _)), Some(last_op_addr)) = (detail.first_return, detail.last_op_addr)
    {
        detail.has_fallthrough_past_return = last_op_addr > return_addr;
    }
    detail.is_single_call_return_wrapper = detail.store_count == 0
        && detail.callother_count == 0
        && detail.callind_count == 0
        && detail.call_count == 1
        && detail.return_count == 1
        && detail.op_count <= 3;

    if may_exit != Some(true) {
        may_exit = if saw_return && may_call_unknown == Some(false) {
            Some(false)
        } else {
            None
        };
    }

    (
        NirCallEffectSummary {
            reads_memory,
            writes_memory,
            escapes_args: None,
            may_call_unknown,
            may_exit,
            modified_argument_register_slots: None,
            source: Some(CallEffectSummarySource::PreviewCalleeAnalysis),
        },
        detail,
    )
}

fn summarize_modified_argument_register_slots(
    pcode: &PcodeFunction,
    register_namer: &RegisterNamer,
    complete_decode: bool,
) -> Option<Vec<usize>> {
    if !complete_decode || pcode.blocks.is_empty() {
        return None;
    }

    let block_indices = pcode
        .blocks
        .iter()
        .map(|block| block.start_address)
        .enumerate()
        .map(|(index, address)| (address, index as u32))
        .collect::<HashMap<_, _>>();
    let instruction_addresses = pcode
        .blocks
        .iter()
        .flat_map(|block| block.ops.iter().map(|op| op.address))
        .collect::<HashSet<_>>();
    let mut instruction_op_seqs = HashSet::new();
    let mut op_seq_to_block = HashMap::new();
    for block in &pcode.blocks {
        for op in &block.ops {
            instruction_op_seqs.insert((op.address, op.seq_num));
            op_seq_to_block
                .entry((op.address, op.seq_num))
                .or_insert(block.index);
        }
    }
    let mut written_slots = BTreeSet::new();
    let mut saw_return = false;

    for (block_position, block) in pcode.blocks.iter().enumerate() {
        if block.index as usize != block_position || block.ops.is_empty() {
            return None;
        }
        if block
            .successors
            .iter()
            .any(|successor| *successor as usize >= pcode.blocks.len())
        {
            return None;
        }

        let last_op_index = block.ops.len() - 1;
        match block.ops[last_op_index].opcode {
            PcodeOpcode::Return => {
                if !block.successors.is_empty() {
                    return None;
                }
                saw_return = true;
            }
            PcodeOpcode::Branch | PcodeOpcode::CBranch => {}
            _ if has_linear_fallthrough_successor(pcode, block_position, block) => {}
            _ => {
                return None;
            }
        }

        for (op_index, op) in block.ops.iter().enumerate() {
            if op.opcode.is_call()
                || op.opcode == PcodeOpcode::BranchInd
                || (op.opcode == PcodeOpcode::Return && op_index != last_op_index)
            {
                return None;
            }
            if op.opcode.is_branch() {
                let target_vn = op.inputs.first()?;
                if target_vn.is_constant && target_vn.space_id == 0 {
                    let raw = if target_vn.offset != 0 {
                        target_vn.offset as u32
                    } else {
                        target_vn.constant_val as u32
                    };
                    let delta = i32::from_le_bytes(raw.to_le_bytes());
                    let target_seq = if delta > 0 {
                        op.seq_num.checked_add(delta as u32)
                    } else if delta < 0 {
                        op.seq_num.checked_sub(delta.unsigned_abs())
                    } else {
                        None
                    }?;
                    let within_same_block_forward = delta > 0
                        && block.ops[op_index + 1..]
                            .iter()
                            .any(|later| later.seq_num == target_seq);
                    let at_instruction = instruction_op_seqs.contains(&(op.address, target_seq));
                    if !at_instruction && !within_same_block_forward {
                        return None;
                    }
                    if op_index == last_op_index
                        && let Some(&target_index) = op_seq_to_block.get(&(op.address, target_seq))
                        && target_index != block.index
                        && !block.successors.contains(&target_index)
                    {
                        return None;
                    }
                } else {
                    let target = target_vn.offset;
                    if !instruction_addresses.contains(&target) {
                        return None;
                    }
                    if op_index == last_op_index
                        && let Some(&target_index) = block_indices.get(&target)
                        && !block.successors.contains(&target_index)
                    {
                        return None;
                    }
                }
            }
            let Some(output) = op.output.as_ref() else {
                continue;
            };
            if register_namer.is_architectural_register_varnode(output)
                && register_namer.hw_name(output).is_none()
            {
                // An unrecognized write in a register space could alias an
                // ABI argument register, so it cannot support an exact set.
                return None;
            }
            if let Some(slot) = register_namer.integer_param_slot_for_varnode(output) {
                written_slots.insert(slot);
            }
        }
    }

    saw_return.then(|| written_slots.into_iter().collect())
}

/// A non-control p-code block with one edge to the next address-ordered block
/// is an ordinary instruction fallthrough. Rust-Sleigh intentionally creates
/// leaders at nops and other instruction boundaries, so such a block need not
/// end with an explicit p-code Branch even though the decoded CFG has its
/// successor. Requiring that exact single forward edge keeps effect proofs
/// conservative for ambiguous or terminal blocks.
fn has_linear_fallthrough_successor(
    pcode: &PcodeFunction,
    block_position: usize,
    block: &crate::PcodeBasicBlock,
) -> bool {
    let Some(next_block) = pcode.blocks.get(block_position + 1) else {
        return false;
    };
    block.successors.as_slice() == [next_block.index]
        && next_block.index as usize == block_position + 1
        && next_block.start_address > block.start_address
}

fn merge_preview_argument_register_writes(
    existing: &NirCallEffectSummary,
    mut incoming: NirCallEffectSummary,
) -> NirCallEffectSummary {
    incoming.modified_argument_register_slots = match (
        existing.modified_argument_register_slots.as_ref(),
        incoming.modified_argument_register_slots.as_ref(),
    ) {
        (Some(existing), Some(incoming)) => Some(
            existing
                .iter()
                .chain(incoming)
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        ),
        _ => None,
    };
    incoming
}

fn trace_preview_callee_effect_detail(
    target_name: &str,
    target_addr: u64,
    function_size: u64,
    max_bytes: usize,
    instruction_limit: usize,
    next_function: Option<u64>,
    pcode: &PcodeFunction,
    detail: &PreviewCalleeEffectDetail,
) {
    if std::env::var_os("FISSION_PREVIEW_DIAG").is_none() {
        return;
    }
    eprintln!(
        "[GT-TRACE] callee-lift-bounds target={} start=0x{:x} max_bytes={} instruction_limit={} function_size={} next_function={:?}",
        target_name,
        target_addr,
        max_bytes,
        instruction_limit,
        function_size,
        next_function.map(|addr| format!("0x{:x}", addr))
    );
    eprintln!(
        "[GT-TRACE] callee-effect-detail target={} target_addr=0x{:x} store_count={} call_count={} callind_count={} callother_count={} return_count={}",
        target_name,
        target_addr,
        detail.store_count,
        detail.call_count,
        detail.callind_count,
        detail.callother_count,
        detail.return_count
    );
    eprintln!(
        "[GT-TRACE] callee-shape target={} block_count={} op_count={} return_count={} has_fallthrough_past_return={} single_call_return_wrapper={}",
        target_name,
        detail.block_count,
        detail.op_count,
        detail.return_count,
        detail.has_fallthrough_past_return,
        detail.is_single_call_return_wrapper
    );
    if let Some((address, opcode)) = detail.first_store {
        let within_function =
            addr_within_function_bounds(address, target_addr, function_size, next_function);
        eprintln!(
            "[GT-TRACE] callee-effect-first-store target={} addr=0x{:x} op={:?}",
            target_name, address, opcode
        );
        eprintln!(
            "[GT-TRACE] callee-effect-first-op-detail target={} kind=Store addr=0x{:x} within_function={} block_count={} op_count={}",
            target_name,
            address,
            within_function,
            pcode.blocks.len(),
            detail.op_count
        );
    }
    if let Some((address, call_target, opcode)) = detail.first_call {
        let within_function =
            addr_within_function_bounds(address, target_addr, function_size, next_function);
        eprintln!(
            "[GT-TRACE] callee-effect-first-call target={} addr=0x{:x} call_target={:?} op={:?}",
            target_name, address, call_target, opcode
        );
        eprintln!(
            "[GT-TRACE] callee-effect-first-op-detail target={} kind={:?} addr=0x{:x} within_function={} block_count={} op_count={}",
            target_name,
            opcode,
            address,
            within_function,
            pcode.blocks.len(),
            detail.op_count
        );
    }
    if let Some((address, opcode)) = detail.first_callother {
        let within_function =
            addr_within_function_bounds(address, target_addr, function_size, next_function);
        eprintln!(
            "[GT-TRACE] callee-effect-first-callother target={} addr=0x{:x} op={:?}",
            target_name, address, opcode
        );
        eprintln!(
            "[GT-TRACE] callee-effect-first-op-detail target={} kind=CallOther addr=0x{:x} within_function={} block_count={} op_count={}",
            target_name,
            address,
            within_function,
            pcode.blocks.len(),
            detail.op_count
        );
    }
}

fn addr_within_function_bounds(
    address: u64,
    start_addr: u64,
    function_size: u64,
    next_function: Option<u64>,
) -> bool {
    if function_size > 0 {
        return address >= start_addr && address < start_addr.saturating_add(function_size);
    }
    if let Some(next_addr) = next_function {
        return address >= start_addr && address < next_addr;
    }
    address >= start_addr
}

/// What somebody chose for this function, if anything.
///
/// Rides on the binary, put there by an analysis database after load (see
/// `fission-project`), so this layer does not have to know where decisions
/// are stored -- only that the binary may carry some.
fn nir_hints_from_user_signature(binary: &LoadedBinary, address: u64) -> Option<NirFunctionHints> {
    let signature = binary.user_signatures.get(&address)?;

    let mut hints = NirFunctionHints::default();
    hints.return_type_name.clone_from(&signature.return_type);
    for (index, type_name) in signature.param_types.iter().enumerate() {
        if !type_name.is_empty() {
            hints.param_type_names.insert(index, type_name.clone());
        }
    }
    // Names are positional and may be sparse: a caller can type a parameter
    // without naming it, and `param_names` is a dense `Vec`, so the gaps are
    // empty strings rather than missing entries.
    let named = signature
        .param_names
        .iter()
        .rposition(|name| !name.is_empty())
        .map(|last| last + 1)
        .unwrap_or(0);
    hints.param_names = signature.param_names[..named].to_vec();

    (!nir_function_hints_are_empty(&hints)).then_some(hints)
}

fn build_nir_function_hints(
    binary: &LoadedBinary,
    fact_store: &FactStore,
    address: u64,
) -> Option<NirFunctionHints> {
    let debug_hints = fact_store
        .preferred_debug_function(address)
        .and_then(|debug| nir_hints_from_debug_function(debug, binary));

    // A chosen signature outranks debug information, which outranks what was
    // inferred. Someone correcting a type is correcting exactly this: DWARF
    // can be absent, stale, or about a different build, and the inference is
    // a guess -- the one thing nobody has to second-guess is what a person
    // just typed.
    let chosen = nir_hints_from_user_signature(binary, address);
    let debug_hints = merge_nir_function_hints(chosen, debug_hints.as_ref());
    let typedb_hints = typedb_function_hints(binary, fact_store, address);
    let debug_hints = merge_nir_function_hints(debug_hints, typedb_hints.as_ref());

    merge_nir_function_hints(debug_hints, fact_store.structuring_hints(address))
}

fn typedb_function_hints(
    binary: &LoadedBinary,
    fact_store: &FactStore,
    address: u64,
) -> Option<NirFunctionHints> {
    let fact = fact_store.chosen_name_fact(address)?;
    if !matches!(
        fact.provenance,
        FactProvenance::StrongFunctionDb
            | FactProvenance::StrongFid
            | FactProvenance::BinarySymbol
            | FactProvenance::ImportExport
            | FactProvenance::PdbMetadata
    ) {
        return None;
    }
    crate::typedb::prototype_hints_for_symbol(binary, &fact.name)
}

/// Resolve register-resident DWARF locals (`DW_OP_reg*` for the whole
/// declared scope, or a location list where every range agrees on the same
/// register -- see `DwarfAnalyzer::parse_location_list`) to the underlying
/// SLEIGH register *offset*, e.g. DWARF `reg5` on x86-64 -> Ghidra `RDI` ->
/// offset via the checked-in `.slaspec` register model (the size half of
/// `RegisterModel::lookup_name`'s result is dropped: `DW_OP_reg*` doesn't
/// carry a width, and a binding's access width can legitimately differ
/// slightly from the declared variable's type without meaning it's an
/// unrelated value -- see `NirFunctionHints::register_local_names`).
/// Deliberately keyed by offset rather than by name: most register-resident
/// values get a generic `uVarN`/`iVarN` display name during materialization
/// rather than their raw hardware register name, so matching by name alone
/// would miss most real cases (`type_hints.rs`'s `apply_function_name_hints`
/// matches this against each binding's actual `register_origins` entry --
/// its *real* originating register, independent of whatever name
/// materialization gave it).
///
/// Returns an empty map on any missing piece (no load spec, no `.dwarf` file
/// for this architecture, no register-resident locals) -- best-effort, same
/// posture as the rest of this file's debug-info handling.
fn record_unambiguous_register_type_hint(
    types: &mut HashMap<u64, String>,
    conflicts: &mut HashSet<u64>,
    offset: u64,
    type_name: &str,
) {
    let type_name = type_name.trim();
    if type_name.is_empty() || conflicts.contains(&offset) {
        return;
    }
    match types.get(&offset) {
        None => {
            types.insert(offset, type_name.to_string());
        }
        Some(existing) if existing == type_name => {}
        Some(_) => {
            types.remove(&offset);
            conflicts.insert(offset);
        }
    }
}

fn register_local_hints_from_debug_function(
    debug: &fission_loader::loader::types::DwarfFunctionInfo,
    binary: &LoadedBinary,
) -> (HashMap<u64, String>, HashMap<u64, String>) {
    let mut names = HashMap::new();
    let mut types = HashMap::new();
    let mut type_conflicts = HashSet::new();
    let register_locals = debug
        .local_vars
        .iter()
        .filter(|local| {
            matches!(local.location, DwarfLocation::Register(_))
                && (!local.name.trim().is_empty() || !local.type_name.trim().is_empty())
        })
        .collect::<Vec<_>>();
    if register_locals.is_empty() {
        return (names, types);
    }
    let Some(load_spec) = binary.load_spec() else {
        return (names, types);
    };
    let language_id = load_spec.pair.language_id.as_str();
    let compiler_spec_id = load_spec.pair.compiler_spec_id.as_str();

    let languages_root = fission_sleigh::compiler::sleigh_languages_root();
    let Some(dwarf_map) = fission_pcode::midend::cspec::dwarf_regs::load_dwarf_regs_for_pair(
        &languages_root,
        language_id,
        compiler_spec_id,
    ) else {
        return (names, types);
    };
    let Some(model) = fission_pcode::midend::cspec::register_model_for_language(language_id) else {
        return (names, types);
    };

    for local in register_locals {
        let DwarfLocation::Register(reg_str) = &local.location else {
            continue;
        };
        let Some(dwarf_num) = reg_str
            .strip_prefix("reg")
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(ghidra_name) = dwarf_map.ghidra_name_for(dwarf_num) else {
            continue;
        };
        let Some((offset, _size)) = model.lookup_name(ghidra_name) else {
            continue;
        };
        let name = local.name.trim();
        if !name.is_empty() {
            names.entry(offset).or_insert_with(|| name.to_string());
        }

        record_unambiguous_register_type_hint(
            &mut types,
            &mut type_conflicts,
            offset,
            &local.type_name,
        );
    }
    (names, types)
}

fn nir_hints_from_debug_function(
    debug: &fission_loader::loader::types::DwarfFunctionInfo,
    binary: &LoadedBinary,
) -> Option<NirFunctionHints> {
    let param_names = debug
        .params
        .iter()
        .map(|param| param.name.trim().to_string())
        .collect::<Vec<_>>();
    let param_type_names = debug
        .params
        .iter()
        .enumerate()
        .filter_map(|(index, param)| {
            let type_name = param.type_name.trim();
            (!type_name.is_empty()).then(|| (index, type_name.to_string()))
        })
        .collect::<HashMap<_, _>>();
    let debug_stack_local_names = debug
        .local_vars
        .iter()
        .filter_map(|local| match local.location {
            DwarfLocation::StackOffset(offset) if !local.name.trim().is_empty() => {
                Some((offset, local.name.trim().to_string()))
            }
            _ => None,
        })
        .collect::<HashMap<_, _>>();
    let debug_stack_local_type_names = debug
        .local_vars
        .iter()
        .filter_map(|local| match local.location {
            DwarfLocation::StackOffset(offset) => {
                let type_name = local.type_name.trim();
                (!type_name.is_empty()).then(|| (offset, type_name.to_string()))
            }
            _ => None,
        })
        .collect::<HashMap<_, _>>();
    let return_type_name = debug
        .return_type
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(ToOwned::to_owned);
    let (register_local_names, register_local_type_names) =
        register_local_hints_from_debug_function(debug, binary);

    let variadic_fixed_arity = debug.variadic.then_some(debug.params.len());
    if param_names.is_empty()
        && param_type_names.is_empty()
        && variadic_fixed_arity.is_none()
        && debug_stack_local_names.is_empty()
        && debug_stack_local_type_names.is_empty()
        && return_type_name.is_none()
        && register_local_names.is_empty()
        && register_local_type_names.is_empty()
    {
        None
    } else {
        Some(NirFunctionHints {
            param_names,
            param_type_names,
            variadic_fixed_arity,
            stack_local_names: HashMap::new(),
            stack_local_type_names: HashMap::new(),
            debug_stack_local_names,
            debug_stack_local_type_names,
            debug_stack_offset_base: match debug.frame_base {
                fission_loader::loader::types::DwarfFrameBase::CallFrameCfa => {
                    NirStackOffsetBase::CallFrameCfa
                }
                _ => NirStackOffsetBase::BuilderFrame,
            },
            return_type_name,
            register_local_names,
            register_local_type_names,
            knowledge_sources: Default::default(),
        })
    }
}

fn merge_nir_function_hints(
    debug: Option<NirFunctionHints>,
    structural: Option<&NirFunctionHints>,
) -> Option<NirFunctionHints> {
    let mut merged = debug.unwrap_or_default();
    let Some(structural) = structural else {
        return (!nir_function_hints_are_empty(&merged)).then_some(merged);
    };
    let variadic_fixed_arity = merged
        .variadic_fixed_arity
        .or(structural.variadic_fixed_arity);
    let had_debug_stack_hints = !merged.debug_stack_local_names.is_empty()
        || !merged.debug_stack_local_type_names.is_empty();

    let structural_param_limit = variadic_fixed_arity.unwrap_or(structural.param_names.len());
    if merged.param_names.len() < structural.param_names.len().min(structural_param_limit) {
        merged.param_names.resize(
            structural.param_names.len().min(structural_param_limit),
            String::new(),
        );
    }
    for (index, name) in structural
        .param_names
        .iter()
        .take(structural_param_limit)
        .enumerate()
    {
        if merged.param_names[index].is_empty() && !name.is_empty() {
            merged.param_names[index] = name.clone();
            if let Some(source) = structural.knowledge_sources.param_names.get(&index) {
                merged
                    .knowledge_sources
                    .param_names
                    .insert(index, source.clone());
            } else {
                merged.knowledge_sources.param_names.remove(&index);
            }
        }
    }
    for (index, type_name) in &structural.param_type_names {
        if variadic_fixed_arity.is_some_and(|fixed| *index >= fixed) {
            continue;
        }
        if !merged.param_type_names.contains_key(index) {
            merged.param_type_names.insert(*index, type_name.clone());
            if let Some(source) = structural.knowledge_sources.param_type_names.get(index) {
                merged
                    .knowledge_sources
                    .param_type_names
                    .insert(*index, source.clone());
            } else {
                merged.knowledge_sources.param_type_names.remove(index);
            }
        }
    }
    for (offset, name) in &structural.stack_local_names {
        merged
            .stack_local_names
            .entry(*offset)
            .or_insert_with(|| name.clone());
    }
    for (offset, type_name) in &structural.stack_local_type_names {
        merged
            .stack_local_type_names
            .entry(*offset)
            .or_insert_with(|| type_name.clone());
    }
    for (offset, name) in &structural.debug_stack_local_names {
        merged
            .debug_stack_local_names
            .entry(*offset)
            .or_insert_with(|| name.clone());
    }
    for (offset, type_name) in &structural.debug_stack_local_type_names {
        merged
            .debug_stack_local_type_names
            .entry(*offset)
            .or_insert_with(|| type_name.clone());
    }
    if !had_debug_stack_hints
        && (!structural.debug_stack_local_names.is_empty()
            || !structural.debug_stack_local_type_names.is_empty())
    {
        merged.debug_stack_offset_base = structural.debug_stack_offset_base;
    }
    if merged.return_type_name.is_none() && structural.return_type_name.is_some() {
        merged
            .return_type_name
            .clone_from(&structural.return_type_name);
        merged.knowledge_sources.return_type_name =
            structural.knowledge_sources.return_type_name.clone();
    }
    merged.variadic_fixed_arity = variadic_fixed_arity;
    for (reg_name, var_name) in &structural.register_local_names {
        merged
            .register_local_names
            .entry(reg_name.clone())
            .or_insert_with(|| var_name.clone());
    }
    for (reg_name, type_name) in &structural.register_local_type_names {
        merged
            .register_local_type_names
            .entry(*reg_name)
            .or_insert_with(|| type_name.clone());
    }

    (!nir_function_hints_are_empty(&merged)).then_some(merged)
}

fn nir_function_hints_are_empty(hints: &NirFunctionHints) -> bool {
    hints.param_names.iter().all(String::is_empty)
        && hints.param_type_names.is_empty()
        && hints.variadic_fixed_arity.is_none()
        && hints.stack_local_names.is_empty()
        && hints.stack_local_type_names.is_empty()
        && hints.debug_stack_local_names.is_empty()
        && hints.debug_stack_local_type_names.is_empty()
        && hints.return_type_name.is_none()
        && hints.register_local_names.is_empty()
        && hints.register_local_type_names.is_empty()
}

pub(crate) fn sanitize_nir_symbol_name(name: &str) -> String {
    sanitize_symbol_name(name)
}

/// The rules that depend only on the signature tables and struct layouts.
///
/// Both inputs are static, so this is the same list in every process and for
/// every binary; `callee_address` is the only part that varies, and it is
/// attached in [`build_nir_call_param_rules_for_bitness`] from the binary's own
/// call targets. `bin/export_call_param_rules` writes both lists to
/// [`call_param_rules_file`] so the runtime can load ~716 rules instead of
/// walking 151,408 signatures to rediscover them.
pub fn name_keyed_call_param_rules_for_bitness(is_64bit: bool) -> Vec<NirCallParamRule> {
    let mut rules = Vec::new();
    let Ok(structures) = WindowsStructures::try_new() else {
        return rules;
    };
    let Ok(signatures) = SIGNATURE_RESOURCES.api_signatures() else {
        return rules;
    };
    let pointer_size = if is_64bit { 8 } else { 4 };
    for sig in signatures {
        for (arg_index, param) in sig.params.iter().enumerate() {
            let Some(struct_name) = resolve_nir_struct_name(&param.type_name, &structures) else {
                continue;
            };
            let Some(struct_def) = structures.get(&struct_name) else {
                continue;
            };
            let struct_size = if is_64bit {
                struct_def.size_64
            } else {
                struct_def.size_32
            };
            if struct_size == 0 {
                continue;
            }
            rules.push(NirCallParamRule {
                callee_address: None,
                callee_name: sig.name.clone(),
                arg_index,
                pointer_alias: param.type_name.clone(),
                pointee_alias: struct_name,
                pointer_size,
                pointee_sizes: vec![struct_size as u32],
            });
        }
    }
    rules.sort_by(|a, b| {
        a.callee_name
            .cmp(&b.callee_name)
            .then_with(|| a.arg_index.cmp(&b.arg_index))
    });
    rules
}

/// The `typeinfo/win32/` file that holds the precomputed rules for one pointer
/// width. The struct sizes differ between the two, so each has its own.
pub fn call_param_rules_file(is_64bit: bool) -> &'static str {
    if is_64bit {
        "call_param_rules.json"
    } else {
        "call_param_rules_32.json"
    }
}

/// The precomputed rules, or `None` when the bundle does not carry them.
fn shipped_call_param_rules(is_64bit: bool) -> Option<Vec<NirCallParamRule>> {
    let file = fission_core::resources::ResourceProvider::global()
        .win32_typeinfo_file(call_param_rules_file(is_64bit))?;
    let text = file.read_to_string().ok()?;
    serde_json::from_str(&text).ok()
}

/// Falling back to computing the rules keeps a checkout without the file
/// working; what the file buys is not having to read 151,408 signatures to
/// rediscover 716 rules.
fn load_call_param_rules(is_64bit: bool) -> Vec<NirCallParamRule> {
    shipped_call_param_rules(is_64bit)
        .unwrap_or_else(|| name_keyed_call_param_rules_for_bitness(is_64bit))
}

static CALL_PARAM_RULES_64: LazyLock<Vec<NirCallParamRule>> =
    LazyLock::new(|| load_call_param_rules(true));

static CALL_PARAM_RULES_32: LazyLock<Vec<NirCallParamRule>> =
    LazyLock::new(|| load_call_param_rules(false));

#[cfg(test)]
fn build_nir_call_param_rules(
    call_target_refs: &HashMap<u64, CallTargetRef>,
) -> Vec<NirCallParamRule> {
    build_nir_call_param_rules_for_bitness(call_target_refs, true)
}

fn build_nir_call_param_rules_for_bitness(
    call_target_refs: &HashMap<u64, CallTargetRef>,
    is_64bit: bool,
) -> Vec<NirCallParamRule> {
    let rules = if is_64bit {
        &CALL_PARAM_RULES_64
    } else {
        &CALL_PARAM_RULES_32
    };
    attach_addresses(rules, call_target_refs)
}

/// Expand name-keyed rules into per-address ones for this binary.
///
/// A rule for a callee the binary never calls is kept with no address, exactly
/// as the signature walk produced it: `collect_call_hints_from_expr` matches on
/// `callee_name` as well as address, so a call rendered by bare name still
/// finds its rule.
fn attach_addresses(
    rules: &[NirCallParamRule],
    call_target_refs: &HashMap<u64, CallTargetRef>,
) -> Vec<NirCallParamRule> {
    let mut addresses_by_name: HashMap<&str, Vec<u64>> = HashMap::new();
    for (address, target_ref) in call_target_refs {
        addresses_by_name
            .entry(target_ref.symbol.as_str())
            .or_default()
            .push(*address);
    }
    let mut out = Vec::with_capacity(rules.len());
    for rule in rules {
        match addresses_by_name.get(rule.callee_name.as_str()) {
            Some(addresses) if !addresses.is_empty() => {
                for address in addresses {
                    let mut with_address = rule.clone();
                    with_address.callee_address = Some(*address);
                    out.push(with_address);
                }
            }
            _ => out.push(rule.clone()),
        }
    }
    out
}

fn resolve_nir_struct_name(type_name: &str, structures: &WindowsStructures) -> Option<String> {
    if type_name.contains('*') {
        return None;
    }
    for prefix in ["LP", "P"] {
        let Some(candidate) = type_name.strip_prefix(prefix) else {
            continue;
        };
        let Some(candidate) = normalize_named_type_identity(candidate) else {
            continue;
        };
        if structures.get(&candidate).is_some() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{
        build_nir_call_param_rules, build_nir_call_result_facts,
        build_nir_import_call_prototype_summaries, collect_raw_call_arities,
        direct_callee_instruction_limit, direct_callee_preview_options,
        direct_callee_stable_prefix_instruction_limit, expose_preview_callsite_copy_sources,
        merge_nir_function_hints, merge_preview_argument_register_writes,
        merge_preview_pointer_evidence, record_interprocedural_arity_facts,
        record_unambiguous_register_type_hint, resolve_nir_struct_name,
        summarize_modified_argument_register_slots, summarize_preview_callee_effects,
    };
    use crate::{
        CallEdgeKind, CallEffectSummarySource, CallTargetProvenance, CallTargetRef,
        NirCallEffectSummary, NirCallPointerPointee, NirCallPrototypeSummary, NirFunctionHints,
        NirTypeContext, PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode,
    };
    use fission_core::CallingConvention;
    use fission_loader::loader::types::{
        DataBuffer, DwarfFrameBase, DwarfFunctionInfo, DwarfLocation, DwarfParamInfo,
        LoadedBinaryBuilder,
    };
    use fission_midend_normalize::prelude::{
        NirBindingOrigin, NirType, PreHirBinding, PreHirExpr, PreHirFunction, PreHirLValue,
        PreHirStmt, pre_hir_function_expr_nodes_fit_budget,
    };
    use fission_pcode::midend::cspec::register_namer_for_abi;
    use fission_signatures::win_types::WindowsStructures;
    use fission_static::analysis::decomp::facts::FactStore;
    use std::collections::{BTreeSet, HashMap, HashSet};

    fn type_context_with_call_target(addr: u64, name: &str) -> NirTypeContext {
        let mut ctx = NirTypeContext::default();
        ctx.call_targets.insert(addr, name.to_string());
        ctx
    }

    #[test]
    fn transitive_no_return_is_recorded_under_the_symbol_the_renderer_prints() {
        let named_addr = 0x401146;
        let anonymous_addr = 0x401200;
        let refs = HashMap::from([(
            named_addr,
            CallTargetRef {
                address: Some(named_addr),
                symbol: "die".to_string(),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 100,
            },
        )]);
        // A later-resolved symbol must not be overwritten by the default entry.
        let mut result = HashMap::from([(
            "die".to_string(),
            NirCallEffectSummary {
                source: Some(CallEffectSummarySource::CallTargetRef),
                ..NirCallEffectSummary::default()
            },
        )]);

        super::record_transitive_no_return(&mut result, &refs, [named_addr, anonymous_addr]);

        for key in ["die", "sub_401146", "sub_401200"] {
            assert_eq!(result[key].may_exit, Some(true), "{key}");
            assert_eq!(
                result[key].source,
                Some(CallEffectSummarySource::TransitiveNoReturnAnalysis),
                "{key}"
            );
        }
        assert_eq!(result.len(), 3);
    }

    #[test]
    fn explicit_dwarf_variadic_marker_survives_prototype_and_hint_merging() {
        let address = 0x401000;
        let mut binary = LoadedBinaryBuilder::new(
            "variadic-helper.exe".to_string(),
            DataBuffer::Heap(Vec::new()),
        )
        .format("PE")
        .arch_spec("x86:LE:64:default")
        .entry_point(address)
        .image_base(0x400000)
        .is_64bit(true)
        .build()
        .expect("build variadic helper fixture");
        let debug = DwarfFunctionInfo {
            address,
            name: "defined_helper".to_string(),
            return_type: Some("void".to_string()),
            params: vec![DwarfParamInfo {
                byte_size: None,
                name: "format".to_string(),
                type_name: "const char *".to_string(),
                location: DwarfLocation::Unknown,
            }],
            variadic: true,
            local_vars: Vec::new(),
            frame_base: DwarfFrameBase::Unknown,
            size: 0,
        };
        binary.dwarf_functions = std::sync::Arc::new(HashMap::from([(address, debug.clone())]));

        let summaries = super::build_nir_call_prototype_summaries(&HashMap::new(), &binary);
        let summary = &summaries["defined_helper"];
        assert_eq!(summary.min_arity, 1);
        assert_eq!(summary.variadic_fixed_arity, Some(1));
        assert_eq!(summary.locked_exact_arity, None);

        let structural = NirFunctionHints {
            param_names: (1..=4).map(|index| format!("param_{index}")).collect(),
            param_type_names: HashMap::from([
                (1, "unsigned long long".to_string()),
                (2, "unsigned long long".to_string()),
                (3, "unsigned long long".to_string()),
            ]),
            ..Default::default()
        };
        let hints = super::merge_nir_function_hints(
            super::nir_hints_from_debug_function(&debug, &binary),
            Some(&structural),
        )
        .expect("declaration metadata should produce function hints");
        assert_eq!(hints.variadic_fixed_arity, Some(1));
        assert_eq!(hints.param_names, ["format"]);
        assert!(hints.param_type_names.keys().all(|index| *index == 0));
    }

    /// Two debug-info functions share a name with different arities. The
    /// name-keyed summary used to keep whichever `HashMap` iteration reached
    /// first, so the arity of every call to the name changed between runs.
    /// Each fresh `HashMap` has fresh random keys, so rebuilding many times
    /// in one process exposes the order dependence.
    #[test]
    fn same_named_debug_functions_summarise_in_address_order() {
        let debug = |address: u64, arity: usize| DwarfFunctionInfo {
            address,
            name: "primary".to_string(),
            return_type: Some("int".to_string()),
            params: (0..arity)
                .map(|index| DwarfParamInfo {
                    byte_size: None,
                    name: format!("p{index}"),
                    type_name: "int".to_string(),
                    location: DwarfLocation::Unknown,
                })
                .collect(),
            variadic: false,
            local_vars: Vec::new(),
            frame_base: DwarfFrameBase::Unknown,
            size: 0,
        };
        let arities = (0..64)
            .map(|_| {
                let mut binary = LoadedBinaryBuilder::new(
                    "shared-name.elf".to_string(),
                    DataBuffer::Heap(Vec::new()),
                )
                .format("ELF")
                .arch_spec("x86:LE:64:default")
                .entry_point(0x535a)
                .is_64bit(true)
                .build()
                .expect("build shared-name fixture");
                binary.dwarf_functions = std::sync::Arc::new(HashMap::from([
                    (0x535a, debug(0x535a, 4)),
                    (0x18a83, debug(0x18a83, 1)),
                ]));
                let summaries = super::build_nir_call_prototype_summaries(&HashMap::new(), &binary);
                summaries["primary"].locked_exact_arity
            })
            .collect::<BTreeSet<_>>();

        assert_eq!(arities, BTreeSet::from([Some(4)]));
    }

    /// Summaries are keyed by the *sanitized* name, so two spellings that differ
    /// in the loader (`primary(token, val, op, noeval)` from a demangled or
    /// prototype-bearing symbol, `primary` from a plain one) collide on one
    /// key. The winner must be chosen by address, not by `HashMap` order: the
    /// lowest-addressed DWARF function (first insert wins) and the
    /// highest-addressed user signature (later `insert` overwrites).
    #[test]
    fn sanitized_name_collisions_summarise_in_address_order() {
        let debug = |address: u64, name: &str, arity: usize| DwarfFunctionInfo {
            address,
            name: name.to_string(),
            return_type: Some("int".to_string()),
            params: (0..arity)
                .map(|index| DwarfParamInfo {
                    byte_size: None,
                    name: format!("p{index}"),
                    type_name: "int".to_string(),
                    location: DwarfLocation::Unknown,
                })
                .collect(),
            variadic: false,
            local_vars: Vec::new(),
            frame_base: DwarfFrameBase::Unknown,
            size: 0,
        };
        let signature = |arity: usize| fission_loader::loader::types::UserSignature {
            return_type: Some("int".to_string()),
            param_types: vec!["int".to_string(); arity],
            param_names: Vec::new(),
        };
        let outcomes = (0..64)
            .map(|_| {
                let mut binary = LoadedBinaryBuilder::new(
                    "sanitized-collision.elf".to_string(),
                    DataBuffer::Heap(Vec::new()),
                )
                .format("ELF")
                .arch_spec("x86:LE:64:default")
                .entry_point(0x535a)
                .is_64bit(true)
                .add_function(fission_loader::loader::types::FunctionInfo {
                    name: "helper(int, int)".to_string(),
                    address: 0x7000,
                    ..Default::default()
                })
                .add_function(fission_loader::loader::types::FunctionInfo {
                    name: "helper".to_string(),
                    address: 0x9000,
                    ..Default::default()
                })
                .build()
                .expect("build sanitized-collision fixture");
                binary.dwarf_functions = std::sync::Arc::new(HashMap::from([
                    (0x535a, debug(0x535a, "primary(token, val, op, noeval)", 4)),
                    (0x18a83, debug(0x18a83, "primary", 1)),
                ]));
                binary.user_signatures =
                    HashMap::from([(0x7000, signature(2)), (0x9000, signature(3))]);
                let summaries = super::build_nir_call_prototype_summaries(&HashMap::new(), &binary);
                (
                    summaries["primary"].locked_exact_arity,
                    summaries["helper"].locked_exact_arity,
                )
            })
            .collect::<BTreeSet<_>>();

        assert_eq!(outcomes, BTreeSet::from([(Some(4), Some(3))]));
    }

    /// `__set_thread_area` of `x64_xor_gate_o2.elf` is `mov rsi, rdi; ...;
    /// syscall; ret`, sixteen bytes in a stripped image that gives it no size.
    /// Every path of it was lifted, so its argument count is proven; before,
    /// only a body that filled its sized window counted, and the caller's
    /// `call` printed `__set_thread_area()` with the register it passed (`ptr`)
    /// left out.
    #[test]
    fn a_callee_the_symbol_table_gives_no_size_still_proves_its_arity() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-causal/fixtures/x64_xor_gate_o2.elf");
        let binary = fission_loader::loader::LoadedBinary::from_file(&path)
            .unwrap_or_else(|e| panic!("load committed fixture {}: {e}", path.display()));
        let target = 0x100191c;
        assert_eq!(
            binary.function_at_exact(target).map(|f| f.size),
            Some(0),
            "the premise: the fixture's symbol table gives the callee no size"
        );
        let mut ctx = NirTypeContext::default();
        let facts = super::build_preview_callee_summaries(
            &binary,
            target,
            "__set_thread_area",
            &mut ctx,
            0,
            &mut Vec::new(),
        )
        .expect("callee summary");
        let (_, prototype) = facts.summaries.expect("within budget");
        let prototype = prototype.expect("a prototype");
        assert!(
            prototype.proven_min_arity == Some(1) || prototype.locked_exact_arity == Some(1),
            "{prototype:?}"
        );
    }

    #[test]
    fn direct_callee_budget_covers_each_bounded_byte() {
        assert_eq!(direct_callee_instruction_limit(1), 32);
        assert_eq!(direct_callee_instruction_limit(117), 117);
        assert_eq!(direct_callee_instruction_limit(420), 420);
        assert_eq!(direct_callee_instruction_limit(4096), 512);
        assert_eq!(direct_callee_stable_prefix_instruction_limit(117), 32);
        assert_eq!(direct_callee_stable_prefix_instruction_limit(420), 105);
    }

    #[test]
    fn direct_callee_prototype_previews_force_linear_structuring() {
        let mut base = crate::NirRenderOptions::default();
        base.force_linear_structuring = false;

        assert!(direct_callee_preview_options(&base).force_linear_structuring);
    }

    #[test]
    fn typed_preview_expr_budget_counts_nested_nodes() {
        let ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let func = PreHirFunction {
            body: vec![PreHirStmt::Return(
                Some(PreHirExpr::Binary {
                    op: fission_midend_normalize::prelude::PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Const(1, ty.clone())),
                    rhs: Box::new(PreHirExpr::Const(2, ty.clone())),
                    ty,
                }),
                Default::default(),
            )],
            ..Default::default()
        };

        assert!(pre_hir_function_expr_nodes_fit_budget(&func, 3));
        assert!(!pre_hir_function_expr_nodes_fit_budget(&func, 2));
    }

    #[test]
    fn preview_reapplies_call_contract_after_run_copy_exposes_source() {
        let uint64 = NirType::Int {
            bits: 64,
            signed: false,
        };
        let mut callee = PreHirFunction {
            name: "callee".to_string(),
            params: vec![PreHirBinding {
                name: "param_1".to_string(),
                ty: uint64.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            }],
            locals: vec![
                PreHirBinding {
                    name: "xVar1".to_string(),
                    ty: uint64.clone(),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::Temp),
                    initializer: None,
                },
                PreHirBinding {
                    name: "local_8".to_string(),
                    ty: uint64.clone(),
                    surface_type_name: None,
                    origin: Some(NirBindingOrigin::StackOffset(-8)),
                    initializer: None,
                },
            ],
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("xVar1".to_string()),
                    rhs: PreHirExpr::Const(0, uint64.clone()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("xVar1".to_string()),
                    rhs: PreHirExpr::Var("param_1".to_string()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("local_8".to_string()),
                    rhs: PreHirExpr::Var("xVar1".to_string()),
                },
                PreHirStmt::Expr(
                    PreHirExpr::Call {
                        origin: None,
                        target: "strlen".to_string(),
                        args: vec![PreHirExpr::Var("local_8".to_string())],
                        ty: uint64,
                    },
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        // The ordinary callsite pass cannot cross a reused PreHIR name.
        assert!(fission_midend_normalize::apply_callsite_type_prop_pass(
            &mut callee
        ));
        assert!(callee.params[0].surface_type_name.is_none());

        // Run-local propagation proves which definition reaches this call,
        // exposes the source formal, and lets the same exact contract apply.
        assert!(expose_preview_callsite_copy_sources(&mut callee));
        assert_eq!(callee.params[0].surface_type_name.as_deref(), Some("char*"));
    }

    #[test]
    fn stable_prefix_only_supplements_missing_pointer_evidence() {
        let concrete = NirCallPointerPointee::Int {
            bits: 64,
            signed: true,
        };
        let mut complete = NirCallPrototypeSummary {
            param_exceeds_stack_slot: Vec::new(),
            min_arity: 2,
            max_arity: 2,
            locked_exact_arity: Some(2),
            proven_min_arity: None,
            variadic_fixed_arity: None,
            returns_void: false,
            param_pointer_pointees: vec![None, Some(concrete.clone())],
            param_surface_type_names: vec![None, Some("long*".to_string())],
        };
        let supplemental = NirCallPrototypeSummary {
            param_exceeds_stack_slot: Vec::new(),
            min_arity: 3,
            max_arity: 3,
            locked_exact_arity: Some(3),
            proven_min_arity: None,
            variadic_fixed_arity: None,
            returns_void: false,
            param_pointer_pointees: vec![
                Some(NirCallPointerPointee::Unknown),
                Some(NirCallPointerPointee::Unknown),
                Some(NirCallPointerPointee::Unknown),
            ],
            param_surface_type_names: vec![
                Some("char*".to_string()),
                Some("void*".to_string()),
                Some("char*".to_string()),
            ],
        };

        merge_preview_pointer_evidence(&mut complete, supplemental);

        assert_eq!(complete.max_arity, 2);
        assert_eq!(complete.locked_exact_arity, Some(2));
        assert_eq!(
            complete.param_pointer_pointees,
            vec![Some(NirCallPointerPointee::Unknown), Some(concrete)]
        );
        assert_eq!(
            complete.param_surface_type_names,
            vec![Some("char*".to_string()), Some("long*".to_string())]
        );
    }

    #[test]
    fn exact_void_signature_marks_abi_result_as_non_source() {
        let call_targets = HashMap::from([(
            0x401000,
            CallTargetRef {
                address: Some(0x401000),
                symbol: "free".to_string(),
                provenance: CallTargetProvenance::Import,
                edge_kind: CallEdgeKind::Direct,
                confidence: 100,
            },
        )]);

        let facts = build_nir_call_result_facts(&call_targets);
        assert_eq!(facts.get("free"), Some(&false));
    }

    #[test]
    fn imported_prototypes_transport_exact_but_not_variadic_arity() {
        let call_targets = HashMap::from([
            (
                0x401000,
                CallTargetRef {
                    address: Some(0x401000),
                    symbol: "fstat".to_string(),
                    provenance: CallTargetProvenance::Import,
                    edge_kind: CallEdgeKind::Import,
                    confidence: 255,
                },
            ),
            (
                0x402000,
                CallTargetRef {
                    address: Some(0x402000),
                    symbol: "printf".to_string(),
                    provenance: CallTargetProvenance::Import,
                    edge_kind: CallEdgeKind::Import,
                    confidence: 255,
                },
            ),
            (
                0x403000,
                CallTargetRef {
                    address: Some(0x403000),
                    symbol: "open".to_string(),
                    provenance: CallTargetProvenance::Import,
                    edge_kind: CallEdgeKind::Import,
                    confidence: 255,
                },
            ),
        ]);

        let summaries = build_nir_import_call_prototype_summaries(&call_targets, true);
        assert_eq!(summaries["fstat"].locked_exact_arity, Some(2));
        assert_eq!(summaries["fstat"].variadic_fixed_arity, None);
        assert_eq!(summaries["printf"].locked_exact_arity, None);
        assert_eq!(summaries["printf"].variadic_fixed_arity, Some(1));
        assert_eq!(summaries["open"].locked_exact_arity, None);
        assert_eq!(summaries["open"].variadic_fixed_arity, Some(2));
    }

    #[test]
    fn direct_internal_symbol_does_not_receive_import_prototype() {
        let call_targets = HashMap::from([(
            0x401000,
            CallTargetRef {
                address: Some(0x401000),
                symbol: "fstat".to_string(),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 224,
            },
        )]);

        assert!(build_nir_import_call_prototype_summaries(&call_targets, true).is_empty());
    }

    fn raw_hir_calling(callee_name: &str, arg_count: usize) -> fission_pcode::PreHirFunction {
        use fission_pcode::{NirType, PreHirExpr, PreHirStmt};
        let args = (0..arg_count)
            .map(|i| PreHirExpr::Const(i as i64, NirType::Unknown))
            .collect();
        fission_pcode::PreHirFunction {
            body: vec![PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: callee_name.to_string(),
                    args,
                    ty: NirType::Unknown,
                },
                Default::default(),
            )],
            ..Default::default()
        }
    }

    #[test]
    fn observed_variadic_call_arity_does_not_seed_a_fixed_signature() {
        let mut facts = FactStore::default();
        let mut ctx = type_context_with_call_target(0x401000, "fprintf");
        ctx.call_target_refs.insert(
            0x401000,
            CallTargetRef {
                address: Some(0x401000),
                symbol: "fprintf".to_string(),
                provenance: CallTargetProvenance::Import,
                edge_kind: CallEdgeKind::Import,
                confidence: 255,
            },
        );
        let raw_hir = raw_hir_calling("fprintf", 7);

        record_interprocedural_arity_facts(&mut facts, &ctx, &raw_hir, 0x400000);

        assert!(facts.structuring_hints(0x401000).is_none());

        let mut unannotated_facts = FactStore::default();
        let unannotated_ctx = type_context_with_call_target(0x401000, "fprintf");
        record_interprocedural_arity_facts(
            &mut unannotated_facts,
            &unannotated_ctx,
            &raw_hir,
            0x400000,
        );
        assert!(unannotated_facts.structuring_hints(0x401000).is_none());
    }

    #[test]
    fn records_observed_arity_for_resolved_callee() {
        let mut facts = FactStore::default();
        let ctx = type_context_with_call_target(0x401000, "target_fn");
        let raw_hir = raw_hir_calling("target_fn", 3);

        record_interprocedural_arity_facts(&mut facts, &ctx, &raw_hir, 0x400000);

        let hints = facts.structuring_hints(0x401000).expect("hints recorded");
        assert_eq!(hints.param_names.len(), 3);
    }

    #[test]
    fn skips_zero_arity() {
        let mut facts = FactStore::default();
        let ctx = type_context_with_call_target(0x401000, "target_fn");
        let raw_hir = raw_hir_calling("target_fn", 0);

        record_interprocedural_arity_facts(&mut facts, &ctx, &raw_hir, 0x400000);

        assert!(facts.structuring_hints(0x401000).is_none());
    }

    #[test]
    fn skips_unresolved_callee_name() {
        let mut facts = FactStore::default();
        let ctx = type_context_with_call_target(0x401000, "target_fn");
        let raw_hir = raw_hir_calling("some_other_fn", 2);

        record_interprocedural_arity_facts(&mut facts, &ctx, &raw_hir, 0x400000);

        assert!(facts.structuring_hints(0x401000).is_none());
    }

    #[test]
    fn skips_self_recursive_call() {
        let mut facts = FactStore::default();
        // The function being built (0x400000) calls itself.
        let ctx = type_context_with_call_target(0x400000, "self_fn");
        let raw_hir = raw_hir_calling("self_fn", 4);

        record_interprocedural_arity_facts(&mut facts, &ctx, &raw_hir, 0x400000);

        assert!(facts.structuring_hints(0x400000).is_none());
    }

    #[test]
    fn debug_hints_keep_precedence_over_structuring_overlay() {
        let debug = crate::NirFunctionHints {
            param_names: vec!["debug_name".into()],
            param_type_names: HashMap::from([(0, "int".into())]),
            register_local_type_names: HashMap::from([(0x20, "long".into())]),
            return_type_name: Some("int".into()),
            ..Default::default()
        };
        let structural = crate::NirFunctionHints {
            param_names: vec!["structural_name".into(), "second".into()],
            param_type_names: HashMap::from([(0, "uint32_t".into()), (1, "char *".into())]),
            register_local_type_names: HashMap::from([
                (0x20, "unsigned long".into()),
                (0x28, "size_t".into()),
            ]),
            return_type_name: Some("uint32_t".into()),
            ..Default::default()
        };

        let merged = merge_nir_function_hints(Some(debug), Some(&structural)).unwrap();
        assert_eq!(merged.param_names, ["debug_name", "second"]);
        assert_eq!(merged.param_type_names[&0], "int");
        assert_eq!(merged.param_type_names[&1], "char *");
        assert_eq!(merged.register_local_type_names[&0x20], "long");
        assert_eq!(merged.register_local_type_names[&0x28], "size_t");
        assert_eq!(merged.return_type_name.as_deref(), Some("int"));
    }

    #[test]
    fn conflicting_register_local_types_are_rejected_for_the_whole_offset() {
        let mut types = HashMap::new();
        let mut conflicts = HashSet::new();

        record_unambiguous_register_type_hint(&mut types, &mut conflicts, 0x20, "int");
        record_unambiguous_register_type_hint(&mut types, &mut conflicts, 0x20, "int");
        assert_eq!(types.get(&0x20).map(String::as_str), Some("int"));

        record_unambiguous_register_type_hint(&mut types, &mut conflicts, 0x20, "char *");
        record_unambiguous_register_type_hint(&mut types, &mut conflicts, 0x20, "int");
        assert!(!types.contains_key(&0x20));
        assert!(conflicts.contains(&0x20));

        record_unambiguous_register_type_hint(&mut types, &mut conflicts, 0x28, "size_t");
        assert_eq!(types.get(&0x28).map(String::as_str), Some("size_t"));
    }

    // -------------------------------------------------------------------------
    // GDT pattern matching: resolve_nir_struct_name
    // -------------------------------------------------------------------------

    #[test]
    fn gdt_pattern_match_lp_prefix_resolves_to_struct() {
        let ws =
            WindowsStructures::try_new().expect("structures.json must be loadable from workspace");
        assert_eq!(
            resolve_nir_struct_name("PSECURITY_DESCRIPTOR", &ws),
            Some("SECURITY_DESCRIPTOR".to_string()),
            "PSECURITY_DESCRIPTOR -> SECURITY_DESCRIPTOR via P-prefix strip"
        );
    }

    #[test]
    fn gdt_pattern_match_p_prefix_resolves_sid() {
        let ws =
            WindowsStructures::try_new().expect("structures.json must be loadable from workspace");
        assert_eq!(
            resolve_nir_struct_name("PSID", &ws),
            Some("SID".to_string()),
            "PSID -> SID via P-prefix strip"
        );
    }

    #[test]
    fn gdt_pattern_match_lp_prefix_resolves_critical_section() {
        let ws =
            WindowsStructures::try_new().expect("structures.json must be loadable from workspace");
        assert_eq!(
            resolve_nir_struct_name("LPCRITICAL_SECTION", &ws),
            Some("CRITICAL_SECTION".to_string()),
            "LPCRITICAL_SECTION -> CRITICAL_SECTION via LP-prefix strip"
        );
    }

    #[test]
    fn gdt_pattern_match_pointer_star_returns_none() {
        let ws =
            WindowsStructures::try_new().expect("structures.json must be loadable from workspace");
        assert_eq!(
            resolve_nir_struct_name("SECURITY_DESCRIPTOR*", &ws),
            None,
            "pointer-star types must be rejected"
        );
    }

    #[test]
    fn gdt_pattern_match_bare_type_no_prefix_returns_none() {
        let ws =
            WindowsStructures::try_new().expect("structures.json must be loadable from workspace");
        assert_eq!(
            resolve_nir_struct_name("UINT", &ws),
            None,
            "bare scalar type without LP/P prefix must not match"
        );
    }

    #[test]
    fn gdt_pattern_match_p_prefix_unknown_struct_returns_none() {
        let ws =
            WindowsStructures::try_new().expect("structures.json must be loadable from workspace");
        assert_eq!(
            resolve_nir_struct_name("PVOID", &ws),
            None,
            "PVOID -> VOID is not a known struct"
        );
    }

    // -------------------------------------------------------------------------
    // GDT pattern matching: build_nir_call_param_rules (end-to-end)
    // -------------------------------------------------------------------------

    fn make_call_target_refs(entries: &[(u64, &str)]) -> HashMap<u64, CallTargetRef> {
        entries
            .iter()
            .map(|&(addr, name)| {
                (
                    addr,
                    CallTargetRef {
                        address: Some(addr),
                        symbol: name.to_string(),
                        provenance: CallTargetProvenance::Import,
                        edge_kind: CallEdgeKind::Import,
                        confidence: 255,
                    },
                )
            })
            .collect()
    }

    #[test]
    fn gdt_call_param_rules_generated_for_known_win32_api() {
        let refs = make_call_target_refs(&[(0x1000, "AccessCheckAndAuditAlarmA")]);
        let rules = build_nir_call_param_rules(&refs);
        assert!(
            !rules.is_empty(),
            "expected at least one NirCallParamRule for AccessCheckAndAuditAlarmA \
             (has PSECURITY_DESCRIPTOR param)"
        );
        let sd_rule = rules.iter().find(|r| {
            r.callee_name == "AccessCheckAndAuditAlarmA" && r.pointee_alias == "SECURITY_DESCRIPTOR"
        });
        assert!(
            sd_rule.is_some(),
            "expected a rule for SECURITY_DESCRIPTOR param of AccessCheckAndAuditAlarmA"
        );
    }

    #[test]
    fn gdt_call_param_rules_empty_for_unknown_function() {
        let refs = make_call_target_refs(&[(0x2000, "NonExistentFunctionXYZ")]);
        let rules = build_nir_call_param_rules(&refs);
        let matched: Vec<_> = rules
            .iter()
            .filter(|r| r.callee_name == "NonExistentFunctionXYZ")
            .collect();
        assert!(
            matched.is_empty(),
            "unknown function must produce no param rules"
        );
    }

    #[test]
    fn gdt_call_param_rules_no_address_when_not_in_refs() {
        let refs = HashMap::new();
        let rules = build_nir_call_param_rules(&refs);
        let no_addr_rules: Vec<_> = rules
            .iter()
            .filter(|r| r.callee_address.is_none())
            .collect();
        assert!(
            !no_addr_rules.is_empty(),
            "rules without a resolved address must still be emitted for signature-only coverage"
        );
    }

    fn op(seq_num: u32, opcode: PcodeOpcode) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address: 0x401000 + seq_num as u64,
            output: None,
            inputs: Vec::new(),
            asm_mnemonic: None,
        }
    }

    fn constant_call_op(seq_num: u32, target: u64) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode: PcodeOpcode::Call,
            address: 0x401000 + seq_num as u64,
            output: None,
            inputs: vec![Varnode::constant(target as i64, 8)],
            asm_mnemonic: None,
        }
    }

    fn test_pcode(ops: Vec<PcodeOp>) -> PcodeFunction {
        PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x401000,
                successors: Vec::new(),
                ops,
            }],
        }
    }

    #[test]
    fn preview_callee_effect_summary_marks_leaf_return_as_non_exiting() {
        let pcode = test_pcode(vec![op(0, PcodeOpcode::Copy), op(1, PcodeOpcode::Return)]);
        let (summary, detail) = summarize_preview_callee_effects(&pcode);
        assert_eq!(summary.reads_memory, Some(false));
        assert_eq!(summary.writes_memory, Some(false));
        assert_eq!(summary.may_call_unknown, Some(false));
        assert_eq!(summary.may_exit, Some(false));
        assert_eq!(detail.return_count, 1);
    }

    #[test]
    fn preview_callee_effect_summary_marks_store_and_nested_call_as_unsafe() {
        let pcode = test_pcode(vec![
            op(0, PcodeOpcode::Load),
            op(1, PcodeOpcode::Store),
            constant_call_op(2, 0x500000),
            op(3, PcodeOpcode::Return),
        ]);
        let (summary, detail) = summarize_preview_callee_effects(&pcode);
        assert_eq!(summary.reads_memory, Some(true));
        assert_eq!(summary.writes_memory, Some(true));
        assert_eq!(summary.may_call_unknown, Some(true));
        assert_eq!(summary.may_exit, None);
        assert_eq!(detail.store_count, 1);
        assert_eq!(detail.call_count, 1);
        assert_eq!(detail.first_store, Some((0x401001, PcodeOpcode::Store)));
        assert_eq!(
            detail.first_call,
            Some((0x401002, Some(0x500000), PcodeOpcode::Call))
        );
    }

    #[test]
    fn preview_callee_register_effect_requires_complete_leaf_control_flow() {
        let mut register_namer = register_namer_for_abi(CallingConvention::WindowsX64);
        register_namer.int_param_offsets = vec![0x08, 0x10, 0x80, 0x88];
        let mut rcx_write = op(0, PcodeOpcode::Copy);
        rcx_write.output = Some(Varnode {
            space_id: 1,
            offset: 0x08,
            size: 8,
            is_constant: false,
            constant_val: 0,
        });
        let mut r8_write = op(1, PcodeOpcode::IntAdd);
        r8_write.output = Some(Varnode {
            space_id: 1,
            offset: 0x80,
            size: 4,
            is_constant: false,
            constant_val: 0,
        });
        let leaf = test_pcode(vec![rcx_write, r8_write, op(2, PcodeOpcode::Return)]);

        assert_eq!(
            summarize_modified_argument_register_slots(&leaf, &register_namer, true),
            Some(vec![0, 2])
        );
        assert_eq!(
            summarize_modified_argument_register_slots(&leaf, &register_namer, false),
            None,
            "a truncated or recovery decode cannot claim an exact write set"
        );

        let mut conditional_branch = op(0, PcodeOpcode::CBranch);
        conditional_branch.inputs = vec![
            Varnode {
                space_id: 3,
                offset: 0x401001,
                size: 8,
                is_constant: false,
                constant_val: 0,
            },
            Varnode {
                space_id: 2,
                offset: 0x100,
                size: 1,
                is_constant: false,
                constant_val: 0,
            },
        ];
        conditional_branch.address = 0x401000;
        let mut conditional_rcx_write = op(1, PcodeOpcode::Copy);
        conditional_rcx_write.address = 0x401001;
        conditional_rcx_write.output = Some(Varnode {
            space_id: 1,
            offset: 0x08,
            size: 8,
            is_constant: false,
            constant_val: 0,
        });
        let mut conditional_return = op(2, PcodeOpcode::Return);
        conditional_return.address = 0x401002;
        let intra_instruction_branch = test_pcode(vec![
            conditional_branch,
            conditional_rcx_write,
            conditional_return,
        ]);
        assert_eq!(
            summarize_modified_argument_register_slots(
                &intra_instruction_branch,
                &register_namer,
                true,
            ),
            Some(vec![0]),
            "a direct p-code branch to a decoded instruction inside the same block is complete"
        );

        let mut fallthrough_write = op(0, PcodeOpcode::Copy);
        fallthrough_write.output = Some(Varnode {
            space_id: 1,
            offset: 0x08,
            size: 8,
            is_constant: false,
            constant_val: 0,
        });
        let fallthrough = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x401000,
                    successors: vec![1],
                    ops: vec![fallthrough_write.clone(), op(1, PcodeOpcode::IntAdd)],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x401002,
                    successors: Vec::new(),
                    ops: vec![op(2, PcodeOpcode::Return)],
                },
            ],
        };
        assert_eq!(
            summarize_modified_argument_register_slots(&fallthrough, &register_namer, true),
            Some(vec![0]),
            "a non-control block with one forward edge to the next block is a complete fallthrough"
        );

        let ambiguous_fallthrough = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x401000,
                    successors: vec![1, 2],
                    ops: vec![fallthrough_write, op(1, PcodeOpcode::IntAdd)],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x401002,
                    successors: Vec::new(),
                    ops: vec![op(2, PcodeOpcode::Return)],
                },
                PcodeBasicBlock {
                    index: 2,
                    start_address: 0x401004,
                    successors: Vec::new(),
                    ops: vec![op(3, PcodeOpcode::Return)],
                },
            ],
        };
        assert_eq!(
            summarize_modified_argument_register_slots(
                &ambiguous_fallthrough,
                &register_namer,
                true,
            ),
            None,
            "an unterminated block with multiple successors cannot prove a write set"
        );

        let nested_call = test_pcode(vec![
            constant_call_op(0, 0x500000),
            op(1, PcodeOpcode::Return),
        ]);
        assert_eq!(
            summarize_modified_argument_register_slots(&nested_call, &register_namer, true),
            None,
            "nested calls can modify any caller-saved argument slot"
        );
    }

    #[test]
    fn same_symbol_preview_register_effects_merge_conservatively() {
        let existing = NirCallEffectSummary {
            modified_argument_register_slots: Some(vec![1]),
            source: Some(CallEffectSummarySource::PreviewCalleeAnalysis),
            ..Default::default()
        };
        let incoming = NirCallEffectSummary {
            modified_argument_register_slots: Some(vec![0, 2]),
            source: Some(CallEffectSummarySource::PreviewCalleeAnalysis),
            ..Default::default()
        };
        let merged = merge_preview_argument_register_writes(&existing, incoming);
        assert_eq!(merged.modified_argument_register_slots, Some(vec![0, 1, 2]));

        let unknown = NirCallEffectSummary {
            modified_argument_register_slots: None,
            source: Some(CallEffectSummarySource::PreviewCalleeAnalysis),
            ..Default::default()
        };
        let merged = merge_preview_argument_register_writes(&merged, unknown);
        assert_eq!(merged.modified_argument_register_slots, None);
    }

    #[test]
    fn collect_raw_call_arities_collects_calls_in_loop_control_expressions() {
        let mut arities = HashMap::new();
        let stmts = vec![
            PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Call {
                    origin: None,
                    target: "has_next".into(),
                    args: vec![PreHirExpr::Const(
                        1,
                        NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    )],
                    ty: NirType::Bool,
                },
                body: std::rc::Rc::new(vec![]),
            },
            PreHirStmt::For {
                origin: Default::default(),
                init: Some(Box::new(PreHirStmt::Expr(
                    PreHirExpr::Call {
                        origin: None,
                        target: "list_head".into(),
                        args: vec![PreHirExpr::Const(
                            1,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        )],
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    },
                    Default::default(),
                ))),
                cond: Some(PreHirExpr::Call {
                    origin: None,
                    target: "list_valid".into(),
                    args: vec![
                        PreHirExpr::Const(
                            1,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        ),
                        PreHirExpr::Const(
                            2,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        ),
                    ],
                    ty: NirType::Bool,
                }),
                update: Some(Box::new(PreHirStmt::Expr(
                    PreHirExpr::Call {
                        origin: None,
                        target: "list_next".into(),
                        args: vec![
                            PreHirExpr::Const(
                                1,
                                NirType::Int {
                                    bits: 32,
                                    signed: false,
                                },
                            ),
                            PreHirExpr::Const(
                                2,
                                NirType::Int {
                                    bits: 32,
                                    signed: false,
                                },
                            ),
                            PreHirExpr::Const(
                                3,
                                NirType::Int {
                                    bits: 32,
                                    signed: false,
                                },
                            ),
                        ],
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    },
                    Default::default(),
                ))),
                body: std::rc::Rc::new(vec![]),
            },
        ];
        collect_raw_call_arities(&stmts, &mut arities);
        assert_eq!(arities.get("has_next"), Some(&1));
        assert_eq!(arities.get("list_head"), Some(&1));
        assert_eq!(arities.get("list_valid"), Some(&2));
        assert_eq!(arities.get("list_next"), Some(&3));
    }

    #[test]
    fn record_interprocedural_arity_facts_skips_ambiguous_same_named_targets() {
        let mut fact_store = FactStore::default();
        let mut call_targets = HashMap::new();
        call_targets.insert(0x1000, "parse".to_string());
        call_targets.insert(0x5000, "parse".to_string());
        call_targets.insert(0x2000, "unique_fn".to_string());

        let type_context = NirTypeContext {
            call_targets,
            ..Default::default()
        };

        let raw_hir = fission_pcode::PreHirFunction {
            body: vec![
                PreHirStmt::Expr(
                    PreHirExpr::Call {
                        origin: None,
                        target: "parse".into(),
                        args: vec![
                            PreHirExpr::Const(
                                1,
                                NirType::Int {
                                    bits: 32,
                                    signed: false,
                                },
                            ),
                            PreHirExpr::Const(
                                2,
                                NirType::Int {
                                    bits: 32,
                                    signed: false,
                                },
                            ),
                        ],
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    },
                    Default::default(),
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Call {
                        origin: None,
                        target: "unique_fn".into(),
                        args: vec![PreHirExpr::Const(
                            1,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        )],
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    },
                    Default::default(),
                ),
            ],
            ..Default::default()
        };

        record_interprocedural_arity_facts(&mut fact_store, &type_context, &raw_hir, 0x9000);

        // Ambiguous "parse" must not be recorded on either address.
        assert!(fact_store.structuring_hints(0x1000).is_none());
        assert!(fact_store.structuring_hints(0x5000).is_none());

        // Unique target "unique_fn" should be recorded with arity 1.
        let hints = fact_store
            .structuring_hints(0x2000)
            .expect("hints for unique_fn");
        assert_eq!(hints.param_names.len(), 1);
    }

    #[test]
    fn binary_scoped_rules_cache_distinguishes_fact_store_updates_and_bitness() {
        let build_bin = |is_64bit: bool| {
            LoadedBinaryBuilder::new("same_hash.exe".to_string(), DataBuffer::Heap(vec![0u8; 64]))
                .format("PE")
                .is_64bit(is_64bit)
                .build()
                .expect("build test PE")
        };

        let mut bin64 = build_bin(true);
        bin64.hash = "shared_cache_test_hash".to_string();
        let ctx_empty = super::build_nir_type_context(&bin64, &FactStore::default(), 0x1000);
        assert!(!ctx_empty.call_param_rules.iter().any(|r| {
            r.callee_address == Some(0x2000) && r.callee_name == "AccessCheckAndAuditAlarmA"
        }));

        let mut facts = FactStore::default();
        facts.ingest_name_fact(
            0x2000,
            "AccessCheckAndAuditAlarmA".to_string(),
            fission_static::analysis::decomp::facts::FactProvenance::StrongFid,
        );
        let ctx_enriched = super::build_nir_type_context(&bin64, &facts, 0x1000);
        assert!(
            ctx_enriched.call_param_rules.iter().any(|r| {
                r.callee_address == Some(0x2000)
                    && r.callee_name == "AccessCheckAndAuditAlarmA"
                    && r.pointer_size == 8
            }),
            "expected enriched FactStore to invalidate cached rules for same binary.hash"
        );

        let mut bin32 = build_bin(false);
        bin32.hash = "shared_cache_test_hash".to_string();
        let ctx32 = super::build_nir_type_context(&bin32, &facts, 0x1000);
        assert!(
            ctx32.call_param_rules.iter().any(|r| {
                r.callee_address == Some(0x2000)
                    && r.callee_name == "AccessCheckAndAuditAlarmA"
                    && r.pointer_size == 4
            }),
            "expected 32-bit binary with matching hash to receive pointer_size=4 rules"
        );

        let uncached_64 = super::build_base_nir_type_context_uncached(&bin64, &facts);
        let cached_64 = super::build_nir_type_context(&bin64, &facts, 0x1000);
        assert_eq!(cached_64.call_targets, uncached_64.call_targets);
        assert_eq!(
            cached_64.call_effect_summaries,
            uncached_64.call_effect_summaries
        );
        assert_eq!(
            cached_64.call_prototype_summaries,
            uncached_64.call_prototype_summaries
        );
        assert_eq!(cached_64.call_param_rules, uncached_64.call_param_rules);

        let mut facts_mutated = facts.clone();
        facts_mutated.ingest_name_fact(
            0x3000,
            "extra_helper".to_string(),
            fission_static::analysis::decomp::facts::FactProvenance::StrongFid,
        );
        let ctx_after_mut = super::build_nir_type_context(&bin64, &facts_mutated, 0x1000);
        assert_eq!(
            ctx_after_mut.call_targets.get(&0x3000).map(String::as_str),
            Some("extra_helper"),
            "mutating FactStore must invalidate cached BaseNirTypeContext"
        );
    }

    #[test]
    fn unique_call_target_addrs_resolves_sanitized_and_skips_duplicates() {
        let mut call_targets = HashMap::new();
        call_targets.insert(0x1000, super::sanitize_nir_symbol_name("worker.isra.0"));
        call_targets.insert(0x2000, "dup_sym".to_string());
        call_targets.insert(0x3000, "dup_sym".to_string());

        let map = super::unique_call_target_addrs_by_name(&call_targets);
        assert_eq!(map.get("worker.isra.0").copied(), Some(0x1000));
        assert!(!map.contains_key("dup_sym"));

        let mut idx = super::CallTargetIndex::default();
        idx.add(
            0x4000,
            "int __cdecl helper_x(int)",
            super::CandidateClass::Direct,
        );
        let resolved = idx.finish();
        assert_eq!(
            resolved
                .call_target_refs
                .get(&0x4000)
                .map(|r| r.symbol.as_str()),
            Some("helper_x")
        );
    }

    #[test]
    fn name_keyed_call_param_rules_use_32bit_sizes_on_32bit_targets() {
        let rules32 = super::name_keyed_call_param_rules_for_bitness(false);
        let rules64 = super::name_keyed_call_param_rules_for_bitness(true);
        assert!(!rules32.is_empty());
        assert!(rules32.iter().all(|r| r.pointer_size == 4));
        assert!(rules64.iter().all(|r| r.pointer_size == 8));
        let differs = rules32.iter().any(|r32| {
            rules64.iter().any(|r64| {
                r32.callee_name == r64.callee_name
                    && r32.arg_index == r64.arg_index
                    && r32.pointee_sizes != r64.pointee_sizes
            })
        });
        assert!(
            differs,
            "expected at least one Win32 call_param_rule struct size to differ between 32-bit and 64-bit"
        );
    }

    /// The runtime reads the shipped files and never looks at the signature
    /// tables again, so a table or layout change that is not exported would
    /// leave it with the old rules.
    #[test]
    fn shipped_call_param_rules_match_the_signature_tables() {
        for is_64bit in [true, false] {
            let file = super::call_param_rules_file(is_64bit);
            let shipped = super::shipped_call_param_rules(is_64bit)
                .unwrap_or_else(|| panic!("{file} is not shipped, or does not parse"));
            assert!(
                shipped == super::name_keyed_call_param_rules_for_bitness(is_64bit),
                "{file} is stale: regenerate it with `cargo run -p fission-decompiler \
                 --bin export_call_param_rules -- \
                 crates/fission-resources/data/signatures/typeinfo/win32`"
            );
        }
    }

    /// An ELF carrying one function named `name` at 0x1000, imported or not.
    fn named_function_binary(name: &str, is_import: bool) -> fission_loader::loader::LoadedBinary {
        LoadedBinaryBuilder::new("named.elf".to_string(), DataBuffer::Heap(vec![0u8; 0x3000]))
            .format("ELF")
            .is_64bit(true)
            .add_section(fission_loader::loader::SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x1000,
                virtual_size: 0x2000,
                file_offset: 0,
                file_size: 0x2000,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_function(fission_loader::loader::types::FunctionInfo {
                name: name.to_string(),
                address: 0x1000,
                size: 8,
                is_import,
                ..Default::default()
            })
            .build()
            .expect("build named fixture")
    }

    /// A RISC-V ELF whose `.text` at 0x1000 holds `words`, with `functions`
    /// as `(name, address, size)`.
    fn rv64_binary(
        words: &[u32],
        functions: &[(&str, u64, u64)],
    ) -> fission_loader::loader::LoadedBinary {
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let len = code.len() as u64;
        let mut builder = LoadedBinaryBuilder::new("rv64.elf".to_string(), DataBuffer::Heap(code))
            .load_spec(fission_core::architecture::BinaryLoadSpec::new(
                "ELF",
                0x1000,
                "RISCV:LE:64:default",
                "gcc",
                "test",
            ))
            .format("ELF")
            .is_64bit(true)
            .add_section(fission_loader::loader::SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x1000,
                virtual_size: len,
                file_offset: 0,
                file_size: len,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            });
        for &(name, address, size) in functions {
            builder = builder.add_function(fission_loader::loader::types::FunctionInfo {
                name: name.to_string(),
                address,
                size,
                ..Default::default()
            });
        }
        builder.build().expect("build rv64 fixture")
    }

    /// `fcvt.wu.d` is a user operation in p-code; left a call, it ends the
    /// argument recovery of the call after it.
    #[test]
    fn an_unsigned_float_conversion_does_not_hide_a_callers_arguments() {
        // caller: li a0,1; li a1,2; fcvt.wu.d a2,fa0,rtz; jal callee; ret
        // callee: ret
        let binary = rv64_binary(
            &[
                0x0010_0513,
                0x0020_0593,
                0xc215_1653,
                0x0080_00ef,
                0x0000_8067,
                0x0000_8067,
            ],
            &[("caller", 0x1000, 20), ("callee", 0x1014, 4)],
        );
        let mut facts = FactStore::from_binary_without_signature_matches(&binary);
        super::seed_whole_program_call_arity_facts(&binary, &mut facts);
        let arity = facts
            .structuring_hints(0x1014)
            .map(|hints| hints.param_names.len());
        assert_eq!(arity, Some(3));
    }

    /// The same in a callee's typed preview: its pointer parameter is proven
    /// by the call it makes after the conversion.
    #[test]
    fn an_unsigned_float_conversion_does_not_hide_a_callees_pointer_evidence() {
        // outer: fcvt.wu.d a1,fa0,rtz; jal inner; ret
        // inner: sd a1,0(a0); ret
        let binary = rv64_binary(
            &[
                0xc215_15d3,
                0x0080_00ef,
                0x0000_8067,
                0x00b5_3023,
                0x0000_8067,
            ],
            &[("outer", 0x1000, 12), ("inner", 0x100c, 8)],
        );
        let facts = FactStore::from_binary_without_signature_matches(&binary);
        let mut context = super::build_nir_type_context(&binary, &facts, 0);
        let (_, prototype) = super::build_preview_callee_summaries(
            &binary,
            0x1000,
            "outer",
            &mut context,
            super::CALLEE_SUMMARY_TRANSITIVE_DEPTH,
            &mut Vec::new(),
        )
        .and_then(|preview| preview.summaries)
        .expect("a preview of outer");
        let prototype = prototype.expect("a prototype for outer");
        assert!(
            prototype.param_pointer_pointees[0].is_some(),
            "{prototype:?}"
        );
    }

    /// A function whose body is defined in the binary does not take a library
    /// prototype because its name matches one: glibc's `void encrypt(char *,
    /// int)` made a local `int encrypt(int)` print as `return;`.
    #[test]
    fn defined_function_takes_no_api_prototype_from_its_name_alone() {
        let binary = named_function_binary("encrypt", false);
        let facts = FactStore::from_binary_without_signature_matches(&binary);
        let ctx = super::build_nir_type_context(&binary, &facts, 0x1000);
        assert!(
            ctx.function_hints.is_none(),
            "a defined function must keep its recovered signature, got {:?}",
            ctx.function_hints
        );
    }

    /// Negative control: an import is the library function, so the database
    /// prototype still names its parameters and return type.
    #[test]
    fn imported_function_still_takes_its_api_prototype() {
        let binary = named_function_binary("encrypt", true);
        let facts = FactStore::from_binary_without_signature_matches(&binary);
        let ctx = super::build_nir_type_context(&binary, &facts, 0x1000);
        let hints = ctx.function_hints.expect("an import keeps its prototype");
        assert_eq!(hints.return_type_name.as_deref(), Some("void"));
        assert_eq!(hints.param_names.len(), 2);
    }

    /// Negative control: a statically linked library function that a FID match
    /// named is that library function, whatever the symbol table says.
    #[test]
    fn fid_matched_function_still_takes_its_api_prototype() {
        let binary = named_function_binary("encrypt", false);
        let mut facts = FactStore::from_binary_without_signature_matches(&binary);
        facts.ingest_name_fact(
            0x1000,
            "encrypt".to_string(),
            fission_static::analysis::decomp::facts::FactProvenance::StrongFid,
        );
        let ctx = super::build_nir_type_context(&binary, &facts, 0x1000);
        let hints = ctx.function_hints.expect("a FID match keeps its prototype");
        assert_eq!(hints.return_type_name.as_deref(), Some("void"));
    }

    /// The call side of the same rule: a call to a defined function is not
    /// told its result is void, nor given the library's pointer-parameter
    /// rules, because of its name. Calls to the real import still are.
    #[test]
    fn calls_to_a_defined_function_take_no_api_facts_from_its_name() {
        for name in ["encrypt", "AccessCheckAndAuditAlarmA"] {
            let binary = named_function_binary(name, false);
            let facts = FactStore::from_binary_without_signature_matches(&binary);
            let ctx = super::build_nir_type_context(&binary, &facts, 0x2000);
            assert!(
                ctx.call_result_is_source_value.get(name).is_none(),
                "{name}: a defined function's result is not void by name"
            );
            assert!(
                !ctx.call_param_rules.iter().any(|r| r.callee_name == name),
                "{name}: a defined function takes no library parameter rule by name"
            );
        }
        let binary = named_function_binary("encrypt", true);
        let facts = FactStore::from_binary_without_signature_matches(&binary);
        let ctx = super::build_nir_type_context(&binary, &facts, 0x2000);
        assert_eq!(ctx.call_result_is_source_value.get("encrypt"), Some(&false));
        let binary = named_function_binary("AccessCheckAndAuditAlarmA", true);
        let facts = FactStore::from_binary_without_signature_matches(&binary);
        let ctx = super::build_nir_type_context(&binary, &facts, 0x2000);
        assert!(
            ctx.call_param_rules
                .iter()
                .any(|r| r.callee_name == "AccessCheckAndAuditAlarmA"),
            "an import keeps its parameter rule"
        );
    }

    #[test]
    fn build_nir_call_prototype_summaries_sanitizes_user_and_dwarf_keys() {
        let mut binary =
            LoadedBinaryBuilder::new("proto.elf".to_string(), DataBuffer::Heap(vec![0u8; 0x3000]))
                .format("ELF")
                .is_64bit(true)
                .add_section(fission_loader::loader::SectionInfo {
                    name: ".text".to_string(),
                    virtual_address: 0x1000,
                    virtual_size: 0x2000,
                    file_offset: 0,
                    file_size: 0x2000,
                    is_executable: true,
                    is_readable: true,
                    is_writable: false,
                })
                .add_function(fission_loader::loader::types::FunctionInfo {
                    name: "int __cdecl user_sig_fn(int)".to_string(),
                    address: 0x1000,
                    size: 16,
                    ..Default::default()
                })
                .build()
                .expect("build proto fixture");
        binary.user_signatures.insert(
            0x1000,
            fission_loader::loader::types::UserSignature {
                return_type: Some("void".to_string()),
                param_types: vec!["int".to_string(), "const char *".to_string()],
                ..Default::default()
            },
        );
        let debug = DwarfFunctionInfo {
            address: 0x2000,
            name: "__imp_dwarf_helper".to_string(),
            return_type: Some("void".to_string()),
            params: vec![DwarfParamInfo {
                byte_size: None,
                name: "x".to_string(),
                type_name: "int".to_string(),
                location: DwarfLocation::Unknown,
            }],
            variadic: false,
            local_vars: Vec::new(),
            frame_base: DwarfFrameBase::Unknown,
            size: 0,
        };
        binary.dwarf_functions = std::sync::Arc::new(HashMap::from([(0x2000, debug)]));

        let summaries = super::build_nir_call_prototype_summaries(&HashMap::new(), &binary);
        assert_eq!(summaries.get("user_sig_fn").map(|s| s.min_arity), Some(2));
        assert_eq!(summaries.get("dwarf_helper").map(|s| s.min_arity), Some(1));
    }

    /// A non-void DWARF function with no parameters gets no call prototype, so
    /// "no prototype" must not be read as "no declared return type": the
    /// definition keeps that type and a `void` call-site summary would
    /// contradict it.
    #[test]
    fn declared_return_types_come_from_user_signatures_and_debug_info() {
        let mut binary = LoadedBinaryBuilder::new(
            "declared.elf".to_string(),
            DataBuffer::Heap(vec![0u8; 0x3000]),
        )
        .format("ELF")
        .is_64bit(true)
        .build()
        .expect("build declared-return fixture");
        let debug = |return_type: Option<&str>| DwarfFunctionInfo {
            address: 0x2000,
            name: "no_params".to_string(),
            return_type: return_type.map(str::to_string),
            params: Vec::new(),
            variadic: false,
            local_vars: Vec::new(),
            frame_base: DwarfFrameBase::Unknown,
            size: 0,
        };
        binary.dwarf_functions = std::sync::Arc::new(HashMap::from([
            (0x2000, debug(Some("int"))),
            (0x2100, debug(None)),
            (0x2200, debug(Some("  "))),
        ]));
        binary.user_signatures.insert(
            0x3000,
            fission_loader::loader::types::UserSignature {
                return_type: Some("char *".to_string()),
                ..Default::default()
            },
        );

        assert!(super::function_has_declared_return_type(&binary, 0x2000));
        assert!(super::function_has_declared_return_type(&binary, 0x3000));
        assert!(!super::function_has_declared_return_type(&binary, 0x2100));
        assert!(!super::function_has_declared_return_type(&binary, 0x2200));
        assert!(!super::function_has_declared_return_type(&binary, 0x9999));
    }

    /// On a 32-bit target a debug-info parameter is wider than a stack slot by
    /// its type's size; without a size, only a name known to fit counts as
    /// one slot. Debug info names a struct by its bare tag (`rec`), so a
    /// by-value struct with no size must not read as narrow.
    #[test]
    fn dwarf_parameter_width_uses_the_type_size_and_fails_closed_without_one() {
        let mut binary = LoadedBinaryBuilder::new(
            "proto32.elf".to_string(),
            DataBuffer::Heap(vec![0u8; 0x3000]),
        )
        .format("ELF")
        .is_64bit(false)
        .build()
        .expect("build proto fixture");
        let param = |name: &str, type_name: &str, byte_size| DwarfParamInfo {
            byte_size,
            name: name.to_string(),
            type_name: type_name.to_string(),
            location: DwarfLocation::Unknown,
        };
        let debug = DwarfFunctionInfo {
            address: 0x2000,
            name: "widths".to_string(),
            return_type: Some("void".to_string()),
            params: vec![
                param("a", "u64", Some(8)),
                param("b", "uint32_t", Some(4)),
                param("c", "rec", None),
                param("d", "unsigned int", None),
                param("e", "rec *", None),
            ],
            variadic: false,
            local_vars: Vec::new(),
            frame_base: DwarfFrameBase::Unknown,
            size: 0,
        };
        binary.dwarf_functions = std::sync::Arc::new(HashMap::from([(0x2000, debug)]));

        let summaries = super::build_nir_call_prototype_summaries(&HashMap::new(), &binary);
        assert_eq!(
            summaries["widths"].param_exceeds_stack_slot,
            [true, false, true, false, false]
        );
    }

    /// A callee that computes a value by a user operation has called
    /// nothing: its effect summary stays exact.
    #[test]
    fn a_value_user_operation_is_not_a_call_in_a_callee_summary() {
        use fission_core::architecture::{
            BinaryLoadSpec, CompilerSpecId, GhidraLanguageId, LanguageCompilerSpecPair,
        };
        // Bytes of its own: the userop table is cached by the binary's hash.
        let binary = LoadedBinaryBuilder::new(
            "value_userop.elf".to_string(),
            DataBuffer::Heap(b"a callee with a value user operation".to_vec()),
        )
        .load_spec(BinaryLoadSpec {
            format: "ELF".to_string(),
            image_base: 0,
            pair: LanguageCompilerSpecPair {
                language_id: GhidraLanguageId("Hexagon:LE:32:default".to_string()),
                compiler_spec_id: CompilerSpecId("default".to_string()),
            },
            preferred: true,
            source: "test".to_string(),
        })
        .build()
        .expect("build test binary");
        let index = crate::pipeline::rust_sleigh::language_userops(&binary)
            .iter()
            .find_map(|(&index, name)| (name == "lane_add").then_some(index))
            .expect("Hexagon declares lane_add");
        let register = |offset| Varnode {
            space_id: 1,
            offset,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let mut lanes = op(0, PcodeOpcode::CallOther);
        lanes.output = Some(register(0x08));
        lanes.inputs = vec![
            Varnode::constant(index.into(), 4),
            register(0x10),
            register(0x14),
            Varnode::constant(2, 4),
        ];
        let leaf =
            super::with_value_userops(&binary, test_pcode(vec![lanes, op(1, PcodeOpcode::Return)]));

        let (summary, _) = summarize_preview_callee_effects(&leaf);
        assert_eq!(summary.may_call_unknown, Some(false));
        assert_eq!(summary.may_exit, Some(false));
        let mut register_namer = register_namer_for_abi(CallingConvention::WindowsX64);
        register_namer.int_param_offsets = vec![0x00, 0x08];
        assert_eq!(
            summarize_modified_argument_register_slots(&leaf, &register_namer, true),
            Some(vec![1])
        );
    }

    #[test]
    fn summarize_modified_argument_register_slots_accepts_intra_instruction_relative_branch() {
        let mut register_namer = register_namer_for_abi(CallingConvention::WindowsX64);
        register_namer.int_param_offsets = vec![0x08];
        let rel_cbranch = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::CBranch,
            address: 0x401000,
            output: None,
            inputs: vec![
                Varnode {
                    space_id: 0,
                    offset: 2,
                    size: 4,
                    is_constant: true,
                    constant_val: 2,
                },
                Varnode {
                    space_id: 2,
                    offset: 0x100,
                    size: 1,
                    is_constant: false,
                    constant_val: 0,
                },
            ],
            asm_mnemonic: Some("CMOVNZ".to_string()),
        };
        let rcx_write = PcodeOp {
            seq_num: 1,
            opcode: PcodeOpcode::Copy,
            address: 0x401000,
            output: Some(Varnode {
                space_id: 1,
                offset: 0x08,
                size: 8,
                is_constant: false,
                constant_val: 0,
            }),
            inputs: Vec::new(),
            asm_mnemonic: Some("CMOVNZ".to_string()),
        };
        let target_nop = PcodeOp {
            seq_num: 2,
            opcode: PcodeOpcode::Copy,
            address: 0x401000,
            output: None,
            inputs: Vec::new(),
            asm_mnemonic: Some("CMOVNZ".to_string()),
        };
        let ret = PcodeOp {
            seq_num: 3,
            opcode: PcodeOpcode::Return,
            address: 0x401004,
            output: None,
            inputs: Vec::new(),
            asm_mnemonic: None,
        };
        let pcode = test_pcode(vec![rel_cbranch, rcx_write, target_nop, ret]);
        assert_eq!(
            summarize_modified_argument_register_slots(&pcode, &register_namer, true),
            Some(vec![0]),
            "intra-instruction space-0 constant relative branch must not fail slot summary"
        );
    }

    /// A call graph for the arity resolver, given as each receiver's
    /// declaration or body register use.
    struct FakeReceivers {
        key: String,
        declared: HashMap<u64, ConsumedArgumentArity>,
        bodies: HashMap<u64, EntryRegisterParamUse>,
    }

    impl ReceiverFacts for FakeReceivers {
        fn program_key(&self) -> &str {
            &self.key
        }
        fn declared_arity(&self, target: u64) -> Option<ConsumedArgumentArity> {
            self.declared.get(&target).copied()
        }
        fn body_use(&self, target: u64) -> Result<Option<EntryRegisterParamUse>, ()> {
            self.bodies.get(&target).cloned().map(Some).ok_or(())
        }
    }

    fn body(
        read_arity: usize,
        forwarded: &[(ArgumentTransfer, &[usize])],
    ) -> EntryRegisterParamUse {
        EntryRegisterParamUse {
            read_arity: (read_arity > 0).then_some(read_arity),
            forwarded: forwarded
                .iter()
                .map(|(transfer, slots)| crate::ForwardedArgumentSlots {
                    transfer: *transfer,
                    slots: slots.to_vec(),
                })
                .collect(),
            reads_stack_arguments: false,
        }
    }

    fn resolve(receivers: &FakeReceivers, root: u64) -> ConsumedArgumentArity {
        let mut resolver = ForwardedArityResolver {
            receivers,
            stack: vec![root],
        };
        resolver.body_arity(&receivers.bodies[&root]).arity
    }

    fn receivers(
        key: &str,
        bodies: Vec<(u64, EntryRegisterParamUse)>,
        declared: Vec<(u64, ConsumedArgumentArity)>,
    ) -> FakeReceivers {
        FakeReceivers {
            key: key.to_string(),
            declared: declared.into_iter().collect(),
            bodies: bodies.into_iter().collect(),
        }
    }

    use super::{
        ConsumedArgumentArity, FORWARDED_ARITY_DEPTH_LIMIT, ForwardedArityResolver, ReceiverFacts,
    };
    use crate::{ArgumentTransfer, EntryRegisterParamUse};
    use ArgumentTransfer::{Direct, Indirect, Opaque};
    use ConsumedArgumentArity::{AtLeast, Exact};

    #[test]
    fn a_slot_handed_to_a_receiver_that_reads_it_is_a_parameter() {
        // `strndup(s, n)` reads `rdi` and hands `rsi` untouched to
        // `strnlen(s, n)`, which reads both: the count is 2, not the 1 its
        // own reads show.
        let graph = receivers(
            "forwarded-consumed",
            vec![
                (0x1000, body(1, &[(Direct(0x2000), &[0, 1, 2, 3, 4, 5])])),
                (0x2000, body(2, &[])),
            ],
            vec![],
        );
        assert_eq!(resolve(&graph, 0x1000), Exact(2));
    }

    #[test]
    fn a_slot_handed_to_a_receiver_that_ignores_it_is_not_a_parameter() {
        // `f(a) { g(a); }` leaves the caller's `rsi` in place at the call.
        // `g` reads one register, so `f` takes one argument -- the case the
        // lock is for, and the one unlocking at every live slot would lose.
        let graph = receivers(
            "forwarded-ignored",
            vec![
                (0x1000, body(1, &[(Direct(0x2000), &[0, 1, 2, 3, 4, 5])])),
                (0x2000, body(1, &[])),
            ],
            vec![],
        );
        assert_eq!(resolve(&graph, 0x1000), Exact(1));
    }

    #[test]
    fn a_forwarding_chain_is_followed_to_the_body_that_reads() {
        // `__tunable_set_val(id, valp, minp, maxp)` is `jmp` to a helper that
        // reads `rdi` then tail-jumps on with the other three untouched.
        let graph = receivers(
            "forwarded-chain",
            vec![
                (0x1000, body(0, &[(Direct(0x2000), &[0, 1, 2, 3, 4, 5])])),
                (0x2000, body(1, &[(Direct(0x3000), &[1, 2, 3, 4, 5])])),
                (0x3000, body(4, &[])),
            ],
            vec![],
        );
        assert_eq!(resolve(&graph, 0x1000), Exact(4));
    }

    #[test]
    fn a_body_that_reads_stack_arguments_is_only_a_lower_bound() {
        // `__syscall_cancel(a1..a6, nr)`: six registers and `nr` on the
        // stack. Locking six told every call site to pass nothing on the
        // stack, and `nr` was dropped.
        let mut stack_reader = body(6, &[]);
        stack_reader.reads_stack_arguments = true;
        let graph = receivers(
            "stack-arguments",
            vec![
                (0x1000, stack_reader),
                (0x2000, body(1, &[(Direct(0x1000), &[1, 2, 3, 4, 5])])),
            ],
            vec![],
        );
        assert_eq!(resolve(&graph, 0x1000), AtLeast { min: 6 });
        // Its receiver's slots are still proven consumed.
        assert_eq!(resolve(&graph, 0x2000), Exact(6));
    }

    #[test]
    fn a_loader_proven_thunk_is_followed_to_its_target() {
        struct Thunked(FakeReceivers);
        impl ReceiverFacts for Thunked {
            fn program_key(&self) -> &str {
                self.0.program_key()
            }
            fn declared_arity(&self, target: u64) -> Option<ConsumedArgumentArity> {
                self.0.declared_arity(target)
            }
            fn body_use(&self, target: u64) -> Result<Option<EntryRegisterParamUse>, ()> {
                self.0.body_use(target)
            }
            fn thunk_target(&self, target: u64) -> Option<u64> {
                (target == 0x2000).then_some(0x3000)
            }
        }
        // `call 0x2000` where 0x2000 is a PLT-style `jmp` to 0x3000, which
        // reads two registers.
        let graph = Thunked(receivers(
            "forwarded-thunk",
            vec![
                (0x1000, body(1, &[(Direct(0x2000), &[1, 2])])),
                (0x3000, body(2, &[])),
            ],
            vec![],
        ));
        let mut resolver = ForwardedArityResolver {
            receivers: &graph,
            stack: vec![0x1000],
        };
        assert_eq!(
            resolver.body_arity(&graph.0.bodies[&0x1000]).arity,
            Exact(2)
        );
    }

    #[test]
    fn only_a_supervisor_call_userop_reads_the_argument_registers() {
        let callother = |index: i64| PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::CallOther,
            address: 0x1000,
            output: None,
            inputs: vec![Varnode::constant(index, 4)],
            asm_mnemonic: None,
        };
        let userops: std::collections::HashMap<u32, String> =
            [(5, "syscall".to_string()), (6, "LOCK".to_string())].into();
        assert!(super::callother_reads_argument_registers(
            &callother(5),
            &userops
        ));
        assert!(!super::callother_reads_argument_registers(
            &callother(6),
            &userops
        ));
        // A name the table does not have could be a supervisor call.
        assert!(super::callother_reads_argument_registers(
            &callother(7),
            &userops
        ));
        assert!(super::callother_reads_argument_registers(
            &callother(6),
            &Default::default()
        ));
    }

    #[test]
    fn a_register_left_untouched_at_a_pointer_call_is_not_counted() {
        // `__fwritex(s, l, f)` ends in `f->write(f, s, l)` with `rcx`
        // untouched; it takes three arguments, not "at least three".
        let graph = receivers(
            "forwarded-indirect",
            vec![(0x1000, body(3, &[(Indirect, &[3, 4, 5])]))],
            vec![],
        );
        assert_eq!(resolve(&graph, 0x1000), Exact(3));
    }

    #[test]
    fn a_declared_receiver_answers_without_its_body() {
        let graph = receivers(
            "forwarded-declared",
            vec![(0x1000, body(1, &[(Direct(0x2000), &[1, 2, 3])]))],
            vec![(0x2000, Exact(3))],
        );
        assert_eq!(resolve(&graph, 0x1000), Exact(3));
    }

    #[test]
    fn a_slot_handed_to_an_unknown_receiver_leaves_a_lower_bound() {
        // A supervisor call, a cycle back into the body, a receiver whose
        // decode failed, and a variadic receiver past its fixed parameters
        // may each read the slot.
        for (label, graph) in [
            (
                "opaque",
                receivers(
                    "forwarded-opaque",
                    vec![(0x1000, body(1, &[(Opaque, &[0, 1])]))],
                    vec![],
                ),
            ),
            (
                "cycle",
                receivers(
                    "forwarded-cycle",
                    vec![
                        (0x1000, body(1, &[(Direct(0x2000), &[1])])),
                        (0x2000, body(0, &[(Direct(0x1000), &[0, 1])])),
                    ],
                    vec![],
                ),
            ),
            (
                "undecodable",
                receivers(
                    "forwarded-undecodable",
                    vec![(0x1000, body(1, &[(Direct(0x2000), &[1])]))],
                    vec![],
                ),
            ),
            (
                "variadic",
                receivers(
                    "forwarded-variadic",
                    vec![(0x1000, body(1, &[(Direct(0x2000), &[1, 2])]))],
                    vec![(0x2000, AtLeast { min: 2 })],
                ),
            ),
        ] {
            let expected = if label == "variadic" {
                // Slot 1 is within the fixed parameters; slot 2 may be read.
                AtLeast { min: 2 }
            } else {
                AtLeast { min: 1 }
            };
            assert_eq!(resolve(&graph, 0x1000), expected, "{label}");
        }
    }

    #[test]
    fn a_cached_answer_is_used_only_where_a_fresh_one_would_agree() {
        // FORWARDED_ARITY_DEPTH_LIMIT bodies each tail-jumping to the next,
        // ending in a body that reads two registers. From the top the limit
        // cuts the chain off; from one step down it does not. Asking the
        // shorter chain first caches its answers, and the longer chain must
        // still be cut off at the same place, or the answer would depend on
        // query order.
        let limit = FORWARDED_ARITY_DEPTH_LIMIT as u64;
        let mut bodies = Vec::new();
        for level in 0..limit {
            let address = 0x1000 * (level + 1);
            bodies.push((address, body(1, &[(Direct(address + 0x1000), &[1])])));
        }
        bodies.push((0x1000 * (limit + 1), body(2, &[])));
        let graph = receivers("forwarded-depth", bodies, vec![]);
        let top = 0x1000;
        let cold = resolve(&graph, top);
        assert_eq!(cold, AtLeast { min: 1 });
        assert_eq!(resolve(&graph, 0x2000), Exact(2), "one step down fits");
        assert_eq!(
            resolve(&graph, top),
            cold,
            "a warm cache must not change the answer"
        );
    }

    #[test]
    fn callee_context_key_is_deterministic_and_sensitive_to_prototype_fields() {
        let call_a = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Call,
            address: 0x401000,
            output: None,
            inputs: vec![Varnode {
                space_id: 0,
                offset: 0x402000,
                size: 8,
                is_constant: true,
                constant_val: 0x402000,
            }],
            asm_mnemonic: None,
        };
        let call_b = PcodeOp {
            seq_num: 1,
            opcode: PcodeOpcode::Call,
            address: 0x401008,
            output: None,
            inputs: vec![Varnode {
                space_id: 0,
                offset: 0x403000,
                size: 8,
                is_constant: true,
                constant_val: 0x403000,
            }],
            asm_mnemonic: None,
        };
        let pcode_ab = test_pcode(vec![call_a.clone(), call_b.clone()]);
        let pcode_ba = test_pcode(vec![call_b, call_a]);

        let mut ctx = NirTypeContext::default();
        ctx.call_target_refs.insert(
            0x402000,
            CallTargetRef {
                address: Some(0x402000),
                symbol: "callee_a".into(),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 200,
            },
        );
        ctx.call_prototype_summaries.insert(
            "callee_a".into(),
            NirCallPrototypeSummary {
                min_arity: 1,
                max_arity: 1,
                locked_exact_arity: Some(1),
                returns_void: false,
                ..Default::default()
            },
        );

        let k1 = super::callee_context_key(&pcode_ab, &ctx);
        let k2 = super::callee_context_key(&pcode_ba, &ctx);
        assert_eq!(k1, k2);
        assert_ne!(k1, 0);

        ctx.call_prototype_summaries
            .get_mut("callee_a")
            .unwrap()
            .returns_void = true;
        let k3 = super::callee_context_key(&pcode_ab, &ctx);
        assert_ne!(k1, k3);
    }

    #[test]
    fn scoped_callee_type_context_restores_hints_and_summary_on_normal_drop_and_unwind() {
        let mut ctx = NirTypeContext::default();
        let original_summary = NirCallPrototypeSummary {
            min_arity: 2,
            max_arity: 2,
            locked_exact_arity: Some(2),
            ..Default::default()
        };
        let original_hints = NirFunctionHints {
            param_names: vec!["orig".to_string()],
            ..Default::default()
        };
        ctx.call_prototype_summaries
            .insert("target_fn".to_string(), original_summary.clone());
        ctx.function_hints = Some(original_hints.clone());

        {
            let scoped = super::ScopedCalleeTypeContext::enter(
                &mut ctx,
                "target_fn",
                NirFunctionHints {
                    param_names: vec!["param_1".to_string()],
                    ..Default::default()
                },
            );
            assert!(
                !scoped
                    .context()
                    .call_prototype_summaries
                    .contains_key("target_fn")
            );
            assert_eq!(
                scoped
                    .context()
                    .function_hints
                    .as_ref()
                    .unwrap()
                    .param_names,
                vec!["param_1"]
            );
        }
        assert_eq!(
            ctx.call_prototype_summaries.get("target_fn"),
            Some(&original_summary)
        );
        assert_eq!(ctx.function_hints, Some(original_hints.clone()));

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _scoped = super::ScopedCalleeTypeContext::enter(
                &mut ctx,
                "target_fn",
                NirFunctionHints::default(),
            );
            panic!("simulated unwind inside callee preview");
        }));
        assert!(res.is_err());
        assert_eq!(
            ctx.call_prototype_summaries.get("target_fn"),
            Some(&original_summary)
        );
        assert_eq!(ctx.function_hints, Some(original_hints));
    }

    /// The three functions of `fixtures/callee_pointer_chain.c`, by address in
    /// the stripped committed binary: `top(p)` calls `mid(p)` calls `leaf(p)`,
    /// and only `leaf` dereferences.
    const CHAIN_TOP: u64 = 0x401038;
    const CHAIN_MID: u64 = 0x401019;
    const CHAIN_LEAF: u64 = 0x401000;

    fn refine_chain_top() -> NirTypeContext {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join("callee_pointer_chain_x86_64.elf");
        let mut binary = fission_loader::loader::LoadedBinary::from_file(&path)
            .unwrap_or_else(|e| panic!("load committed fixture {}: {e}", path.display()));
        // The loader does not discover functions in a stripped image; the
        // pipeline does that above it. Name the three the way it would.
        binary.inner_mut().functions = [(CHAIN_LEAF, 0x19), (CHAIN_MID, 0x1f), (CHAIN_TOP, 0x1f)]
            .into_iter()
            .map(|(address, size)| fission_loader::loader::FunctionInfo {
                name: format!("sub_{address:x}"),
                address,
                size,
                ..Default::default()
            })
            .collect();
        binary.rebuild_function_indices();
        let pcode =
            crate::decode_rust_sleigh_pcode(&binary, "sub_401038", CHAIN_TOP, 0x21, 80, true, true)
                .expect("decode top");
        let mut ctx = NirTypeContext::default();
        super::refine_nir_type_context_with_callee_effect_summaries(&binary, &pcode, &mut ctx);
        ctx
    }

    /// `top` calls only `mid`, and `mid` only passes its argument on. That
    /// `mid`'s parameter is a pointer is proven by `leaf` alone, so `top`'s
    /// summary of `mid` has it only if `mid`'s own preview saw `leaf`'s.
    #[test]
    fn callee_summary_sees_the_pointer_its_callee_hands_the_argument_to() {
        let ctx = refine_chain_top();
        let mid = ctx
            .call_prototype_summaries
            .get(&format!("sub_{CHAIN_MID:x}"))
            .expect("summary of mid");
        assert_eq!(
            mid.param_pointer_pointees,
            vec![Some(NirCallPointerPointee::Int {
                bits: 32,
                signed: false
            })],
            "{mid:?}"
        );
    }

    #[test]
    fn a_callee_that_calls_many_functions_is_not_looked_through() {
        use super::{
            CALLEE_SUMMARY_TRANSITIVE_MAX_CALLEES, callee_fan_out_allows_transitive_summaries,
        };
        assert!(callee_fan_out_allows_transitive_summaries(0));
        assert!(callee_fan_out_allows_transitive_summaries(
            CALLEE_SUMMARY_TRANSITIVE_MAX_CALLEES
        ));
        assert!(!callee_fan_out_allows_transitive_summaries(
            CALLEE_SUMMARY_TRANSITIVE_MAX_CALLEES + 1
        ));
    }

    /// The levels below a direct callee are scratch for that callee's preview:
    /// what `top` is decompiled with must not depend on them, or the output
    /// would depend on which functions were decompiled before it.
    #[test]
    fn callee_summaries_of_inner_levels_do_not_leak_into_the_caller_context() {
        let ctx = refine_chain_top();
        let leaf = format!("sub_{CHAIN_LEAF:x}");
        assert!(!ctx.call_prototype_summaries.contains_key(&leaf), "{ctx:?}");
        assert!(!ctx.call_effect_summaries.contains_key(&leaf), "{ctx:?}");
    }
}
