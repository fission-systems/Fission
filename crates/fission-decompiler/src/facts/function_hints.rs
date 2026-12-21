use crate::{NirFunctionHints, NirStackOffsetBase};
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::types::DwarfLocation;
use fission_static::analysis::decomp::facts::FactProvenance;
use fission_static::analysis::decomp::facts::FactStore;
use std::collections::{HashMap, HashSet};

/// What somebody chose for this function, if anything.
///
/// Rides on the binary, put there by an analysis database after load (see
/// `fission-project`), so this layer does not have to know where decisions
/// are stored -- only that the binary may carry some.
pub(super) fn nir_hints_from_user_signature(
    binary: &LoadedBinary,
    address: u64,
) -> Option<NirFunctionHints> {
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

pub(super) fn build_nir_function_hints(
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

pub(super) fn typedb_function_hints(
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
pub(super) fn record_unambiguous_register_type_hint(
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

pub(super) fn register_local_hints_from_debug_function(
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

pub(super) fn nir_hints_from_debug_function(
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

pub(super) fn merge_nir_function_hints(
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

pub(super) fn nir_function_hints_are_empty(hints: &NirFunctionHints) -> bool {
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
