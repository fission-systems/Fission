use super::*;
use crate::{
    CallTargetProvenance, CallTargetRef, NirCallParamRule, NirFunctionHints, NirFunctionType,
    NirPointerTypeAlias, NirStackOffsetBase, NirTypeContext,
};
use fission_analysis_db::SymbolKind;
use fission_loader::loader::LoadedBinary;
use fission_signatures::golang_typeinfo::GoTypeinfoDatabase;
use fission_signatures::{SIGNATURE_RESOURCES, runtime_api_parameter_surface_type};
use fission_static::analysis::decomp::facts::FactProvenance;
use fission_static::analysis::decomp::facts::FactStore;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};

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
/// target index already files as an import), or a signature database match named it.
fn function_is_library_function(
    target_ref: &CallTargetRef,
    fact_store: &FactStore,
    address: u64,
) -> bool {
    target_ref.provenance == CallTargetProvenance::Import
        || fact_store.chosen_name_fact(address).is_some_and(|fact| {
            matches!(fact.provenance, FactProvenance::StrongFunctionDb)
                && sanitize_nir_symbol_name(&fact.name) == target_ref.symbol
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
    h = mix_u64(h ^ (binary.dwarf_typedef_aliases.len() as u64));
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
    let return_status = if function_hints
        .as_ref()
        .and_then(|hints| hints.return_type_name.as_deref())
        .is_none_or(|name| name.trim().is_empty())
    {
        caller_returns::internal_function_caller_return_status(binary, address)
    } else {
        caller_returns::CallerReturnStatus::Unknown
    };
    if return_status == caller_returns::CallerReturnStatus::Unobserved
        && !call_name_is_shared(binary, &base, address)
    {
        let mut hints = function_hints.unwrap_or_default();
        hints.return_type_name = Some("void".to_string());
        function_hints = Some(hints);
    }
    let mut ctx = (*base).clone();
    ctx.function_hints = function_hints;
    ctx.caller_observes_return = return_status == caller_returns::CallerReturnStatus::Observed;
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

pub(super) fn build_base_nir_type_context_uncached(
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
        typedef_aliases: binary
            .dwarf_typedef_aliases
            .iter()
            .map(|(name, target)| (name.clone(), target.clone()))
            .collect(),
        database_typedefs: Default::default(),
        caller_observes_return: false,
    }
}
