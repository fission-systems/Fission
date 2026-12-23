use fission_analysis_protocol::{FnEntry, FunctionsResponse};
use fission_loader::loader::FunctionInfo;
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::function_view::{
    canonical_functions_sorted, discovered_functions_sorted,
};
use std::io::{self, Write};

pub fn function_info_to_fn_entry(f: &FunctionInfo) -> FnEntry {
    FnEntry {
        addr: f.address,
        name: f.display_name().into_owned(),
        is_import: f.is_import,
        is_export: f.is_export,
        is_thunk: f.is_thunk_like,
        size: f.size,
        calling_convention: None,
        return_type: None,
        parameter_types: Vec::new(),
        symbol_source: f.origin.clone(),
    }
}

pub fn build_functions_response(
    binary: &LoadedBinary,
    include_nonuser_functions: bool,
) -> FunctionsResponse {
    let functions = if include_nonuser_functions {
        discovered_functions_sorted(binary)
    } else {
        canonical_functions_sorted(binary)
    };
    let entries = functions
        .into_iter()
        .map(function_info_to_fn_entry)
        .collect();
    FunctionsResponse {
        functions: entries,
        analyzing: false,
    }
}

/// What the alternate code mode is called on this architecture.
fn low_bit_mode_name(binary: &LoadedBinary) -> &'static str {
    match binary.architecture.as_ref().map(|a| a.processor.as_str()) {
        Some("ARM") => "thumb",
        _ => "alternate",
    }
}

/// Attach per-function `is_noreturn`, `provenance`, and `control_flow_facts`
/// onto a JSON object (`list --facts`, `whatis --facts`).
pub(crate) fn insert_function_facts(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    address: u64,
    slice: &fission_static::analysis::FunctionControlFlowFacts,
    noreturn: &std::collections::BTreeSet<u64>,
    provenance: &fission_static::analysis::FunctionProvenanceIndex,
) {
    let hex = |v: u64| format!("0x{v:x}");
    obj.insert(
        "is_noreturn".into(),
        serde_json::json!(noreturn.contains(&address)),
    );
    obj.insert(
        "provenance".into(),
        provenance
            .records
            .get(&address)
            .map(|rec| {
                serde_json::json!({
                    "kind": rec.kind,
                    "confidence": rec.confidence,
                    "evidence": rec.evidence,
                })
            })
            .unwrap_or(serde_json::Value::Null),
    );
    obj.insert(
        "control_flow_facts".into(),
        serde_json::json!({
            "labels": slice.labels.iter().copied().map(hex).collect::<Vec<_>>(),
            "flow_edges": slice
                .flow_edges
                .iter()
                .copied()
                .map(|(from, to)| serde_json::json!({ "from": hex(from), "to": hex(to) }))
                .collect::<Vec<_>>(),
            "indirect_targets": slice.indirect_targets.iter().copied().map(hex).collect::<Vec<_>>(),
            "noreturn_callsites": slice.noreturn_callsites.iter().copied().map(hex).collect::<Vec<_>>(),
        }),
    );
}

/// The `list --json` payload: one entry per function, in address order.
pub(crate) fn function_list_value(
    binary: &LoadedBinary,
    include_nonuser_functions: bool,
) -> serde_json::Value {
    function_list_value_with_facts(binary, include_nonuser_functions, false)
}

pub(crate) fn function_list_value_with_facts(
    binary: &LoadedBinary,
    include_nonuser_functions: bool,
    include_facts: bool,
) -> serde_json::Value {
    let functions = if include_nonuser_functions {
        discovered_functions_sorted(binary)
    } else {
        canonical_functions_sorted(binary)
    };
    let facts_bundle = include_facts.then(|| {
        let addresses: Vec<u64> = functions.iter().map(|f| f.address).collect();
        let cf_slices =
            fission_static::analysis::function_control_flow_facts_batch(binary, &addresses, 0x4000);
        let noreturn = fission_static::analysis::noreturn::no_return_functions_for(binary);
        let provenance = fission_static::analysis::build_function_provenance_index(binary, None);
        (cf_slices, noreturn, provenance)
    });
    let funcs: Vec<serde_json::Value> = functions
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            let mut entry = serde_json::json!({
                "address": format!("0x{:x}", f.address),
                "name": f.display_name(),
                "name_is_generic": f.name_is_generic(),
                "size": f.size,
                "is_import": f.is_import,
                "is_export": f.is_export,
                "origin": f.origin,
                "kind": f.kind,
                "source_section": f.source_section,
                "external_library": f.external_library,
                "is_thunk_like": f.is_thunk_like,
                "thunk_target": f.thunk_target.map(|target| format!("0x{target:x}")),
            });
            // Only a function in the architecture's alternate code mode
            // says so, so listings of everything else are unchanged.
            if binary.runs_in_low_bit_mode(f.address) {
                entry["isa_mode"] = serde_json::json!(low_bit_mode_name(binary));
            }
            if let Some((cf_slices, noreturn, provenance)) = &facts_bundle
                && let Some(obj) = entry.as_object_mut()
            {
                insert_function_facts(obj, f.address, &cf_slices[idx], noreturn, provenance);
            }
            entry
        })
        .collect();
    serde_json::Value::Array(funcs)
}

pub(super) fn print_function_list(
    binary: &LoadedBinary,
    json: bool,
    include_nonuser_functions: bool,
    include_facts: bool,
) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    if json {
        let funcs =
            function_list_value_with_facts(binary, include_nonuser_functions, include_facts);
        writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&funcs).map_err(|e| io::Error::new(
                io::ErrorKind::Other,
                format!("JSON serialization failed: {}", e)
            ))?
        )?;
    } else {
        let functions = if include_nonuser_functions {
            discovered_functions_sorted(binary)
        } else {
            canonical_functions_sorted(binary)
        };
        let noreturn = include_facts
            .then(|| fission_static::analysis::noreturn::no_return_functions_for(binary));
        writeln!(stdout, "Functions ({}):", functions.len())?;
        writeln!(stdout, "{:>18}  {:>8}  Name", "Address", "Size")?;
        writeln!(stdout, "{:─<60}", "")?;
        for func in functions {
            let marker = if func.is_import {
                " [import]"
            } else if func.is_thunk_like {
                " [thunk]"
            } else if func.is_export {
                " [export]"
            } else {
                ""
            };
            let noreturn_marker = if noreturn
                .as_ref()
                .is_some_and(|set| set.contains(&func.address))
            {
                " [noreturn]"
            } else {
                ""
            };
            writeln!(
                stdout,
                "  0x{:012x}  {:>6}  {}{}{}",
                func.address,
                func.size,
                func.display_name(),
                marker,
                noreturn_marker
            )?;
        }
    }
    Ok(())
}
