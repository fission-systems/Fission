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

/// The `list --json` payload: one entry per function, in address order.
pub(crate) fn function_list_value(
    binary: &LoadedBinary,
    include_nonuser_functions: bool,
) -> serde_json::Value {
    let functions = if include_nonuser_functions {
        discovered_functions_sorted(binary)
    } else {
        canonical_functions_sorted(binary)
    };
    let funcs: Vec<serde_json::Value> = functions
        .iter()
        .map(|f| {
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
            entry
        })
        .collect();
    serde_json::Value::Array(funcs)
}

pub(super) fn print_function_list(
    binary: &LoadedBinary,
    json: bool,
    include_nonuser_functions: bool,
) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    if json {
        let funcs = function_list_value(binary, include_nonuser_functions);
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
            writeln!(
                stdout,
                "  0x{:012x}  {:>6}  {}{}",
                func.address,
                func.size,
                func.display_name(),
                marker
            )?;
        }
    }
    Ok(())
}
