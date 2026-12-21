use crate::{CallTargetRef, NirCallParamRule};
use fission_core::{normalize_named_type_identity, sanitize_symbol_name};
use fission_signatures::SIGNATURE_RESOURCES;
use fission_signatures::win_types::WindowsStructures;
use std::collections::HashMap;
use std::sync::LazyLock;

pub(crate) fn sanitize_nir_symbol_name(name: &str) -> String {
    sanitize_symbol_name(name)
}

/// The rules that depend only on the signature tables and struct layouts.
///
/// Both inputs are static, so this is the same list in every process and for
/// every binary; `callee_address` is the only part that varies, and it is
/// attached in [`build_nir_call_param_rules`] from the binary's own call
/// targets. Exported by `bin/export_call_param_rules` so the runtime can load
/// ~716 rules instead of walking 151,408 signatures to rediscover them.
pub fn name_keyed_call_param_rules() -> Vec<NirCallParamRule> {
    name_keyed_call_param_rules_for_bitness(true)
}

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

/// The precomputed rules, or `None` when the bundle does not carry them.
///
/// Falling back to computing them keeps a checkout without the file working;
/// what the file buys is not having to read 151,408 signatures to rediscover
/// 716 rules.
pub(super) static PRECOMPUTED_RULES: LazyLock<Option<Vec<NirCallParamRule>>> =
    LazyLock::new(|| {
        let file = fission_core::resources::ResourceProvider::global()
            .win32_typeinfo_file("call_param_rules.json")?;
        let text = file.read_to_string().ok()?;
        serde_json::from_str(&text).ok()
    });

pub(super) static PRECOMPUTED_RULES_32: LazyLock<Vec<NirCallParamRule>> =
    LazyLock::new(|| name_keyed_call_param_rules_for_bitness(false));

#[cfg(test)]
pub(super) fn build_nir_call_param_rules(
    call_target_refs: &HashMap<u64, CallTargetRef>,
) -> Vec<NirCallParamRule> {
    build_nir_call_param_rules_for_bitness(call_target_refs, true)
}

pub(super) fn build_nir_call_param_rules_for_bitness(
    call_target_refs: &HashMap<u64, CallTargetRef>,
    is_64bit: bool,
) -> Vec<NirCallParamRule> {
    if !is_64bit {
        return attach_addresses(&PRECOMPUTED_RULES_32, call_target_refs);
    }
    if let Some(precomputed) = PRECOMPUTED_RULES.as_ref() {
        return attach_addresses(precomputed, call_target_refs);
    }
    build_nir_call_param_rules_from_signatures(call_target_refs, is_64bit)
}

/// Expand name-keyed rules into per-address ones for this binary.
///
/// A rule for a callee the binary never calls is kept with no address, exactly
/// as the signature walk produced it: `collect_call_hints_from_expr` matches on
/// `callee_name` as well as address, so a call rendered by bare name still
/// finds its rule.
pub(super) fn attach_addresses(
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

pub(super) fn build_nir_call_param_rules_from_signatures(
    call_target_refs: &HashMap<u64, CallTargetRef>,
    is_64bit: bool,
) -> Vec<NirCallParamRule> {
    attach_addresses(
        &name_keyed_call_param_rules_for_bitness(is_64bit),
        call_target_refs,
    )
}

pub(super) fn resolve_nir_struct_name(
    type_name: &str,
    structures: &WindowsStructures,
) -> Option<String> {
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
