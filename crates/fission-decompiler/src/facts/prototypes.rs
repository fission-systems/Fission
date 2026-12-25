use super::*;
use crate::{
    CallTargetProvenance, CallTargetRef, NirCallPointerPointee, NirCallPrototypeSummary,
    NirStructFieldHint, NirStructTypeHint,
};
use fission_loader::loader::LoadedBinary;
use fission_signatures::{
    SIGNATURE_RESOURCES, is_known_variadic_runtime_symbol, symbol_for_win_api_database_lookup,
};
use fission_static::analysis::decomp::facts::FactStore;
use std::collections::{BTreeSet, HashMap};

/// Transport exact source-result facts from the signature owner to the
/// builder. ABI result registers remain machine clobbers for declared-void
/// calls; this fact only says that the clobber is not a source-language value.
pub(super) fn build_nir_call_result_facts(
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
pub(super) fn function_has_declared_return_type(binary: &LoadedBinary, address: u64) -> bool {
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

pub(super) fn build_nir_call_prototype_summaries(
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
                param_register_offsets: Vec::new(),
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
                param_register_offsets: Vec::new(),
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
pub(super) fn merge_fact_store_call_prototype_hints(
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

pub(super) fn build_nir_import_call_prototype_summaries(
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
                param_register_offsets: Vec::new(),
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
pub(super) fn build_nir_struct_type_hints(
    binary: &LoadedBinary,
) -> HashMap<String, NirStructTypeHint> {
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
