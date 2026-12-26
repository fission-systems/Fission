//! `identify`: what FunctionDB (`fission_decompiler::functiondb`) and the
//! user's IDA FLIRT `.sig` files say a binary's functions are.

use anyhow::{Context, Result};
use fission_decompiler::functiondb::{FunctionDbIdentification, FunctionDbIdentifier};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::decomp::facts::{FactStore, FlirtIdentification, FlirtScan};
use serde_json::{Value, json};
use std::io::Write;

use crate::cli::args::OneShotArgs;

fn functiondb_value(m: &FunctionDbIdentification) -> Value {
    json!({
        "name": m.name,
        "library_family": m.library_family,
        "library_version": m.library_version,
        "object": m.object,
        "dataset": m.dataset,
        "source_file": m.source_file,
        "source_line": m.source_line,
        "binding": m.binding,
        "normalized_code_sha256": m.normalized_code_sha256,
    })
}

/// One FLIRT match as `identify` prints it.
fn flirt_row(m: &FlirtIdentification, binary: &LoadedBinary) -> Value {
    json!({
        "address": format!("0x{:x}", m.address),
        "fission_name": binary
            .function_at_exact(m.address)
            .map(|f| f.display_name().into_owned()),
        "name": m.name,
        "library": m.library,
        "module_length": m.module_length,
        "module_offset": m.module_offset,
    })
}

pub(super) fn run_identify(cli: &OneShotArgs, binary: &LoadedBinary) -> Result<()> {
    let functiondb = FunctionDbIdentifier::load();
    // IDA FLIRT `.sig` files the user supplied. Nothing is searched, and the
    // output has no `flirt` part, unless there is at least one.
    let flirt = FactStore::flirt_scan(binary);
    let flirt_searched = flirt.databases > 0;

    let mut stdout = std::io::stdout().lock();

    if let Some(address) = cli.identify_function {
        let functiondb_matches = functiondb.identify(binary, address);
        let flirt_here: Vec<&FlirtIdentification> = flirt
            .matches
            .iter()
            .filter(|m| m.address == address)
            .collect();
        if cli.json {
            let functiondb_nodes: Vec<Value> =
                functiondb_matches.iter().map(functiondb_value).collect();
            let mut payload = json!({
                "address": format!("0x{:x}", address),
                "functiondb_matched": !functiondb_matches.is_empty(),
                "functiondb_matches": functiondb_nodes,
            });
            if flirt_searched {
                payload["flirt"] = match flirt_here.first() {
                    Some(m) => json!({
                        "matched": true,
                        "name": m.name,
                        "library": m.library,
                        "module_length": m.module_length,
                        "module_offset": m.module_offset,
                    }),
                    None => json!({ "matched": false }),
                };
            }
            let text = serde_json::to_string_pretty(&payload).context("serialize identify JSON")?;
            println!("{}", text);
            return Ok(());
        }
        if functiondb_matches.is_empty() {
            writeln!(stdout, "0x{:012x}  functiondb: no match", address)
                .context("write identify no-match")?;
        }
        for m in &functiondb_matches {
            writeln!(
                stdout,
                "0x{:012x}  functiondb: {} ({}-{}) {} {}:{}",
                address,
                m.name,
                m.library_family,
                m.library_version,
                m.object,
                m.source_file,
                m.source_line
            )
            .context("write identify functiondb match")?;
        }
        if flirt_searched {
            match flirt_here.first() {
                Some(m) => writeln!(
                    stdout,
                    "0x{:012x}  flirt: {}  ({})  module_length={}  module_offset={}",
                    address, m.name, m.library, m.module_length, m.module_offset
                ),
                None => writeln!(stdout, "0x{:012x}  flirt: no match", address),
            }
            .context("write identify flirt")?;
        }
        return Ok(());
    }

    let mut functiondb_matches = Vec::new();
    let mut functiondb_considered = 0usize;
    let mut functiondb_seen = std::collections::HashSet::new();
    for func in &binary.functions {
        if func.is_import {
            continue;
        }
        if func.size > 0 && functiondb_seen.insert(func.address) {
            functiondb_considered += 1;
            for found in functiondb.identify(binary, func.address) {
                functiondb_matches.push((func.address, func.name.clone(), found));
            }
        }
    }

    if cli.json {
        let functiondb_nodes: Vec<_> = functiondb_matches
            .iter()
            .map(|(addr, fission_name, m)| {
                let mut node = functiondb_value(m);
                if let Some(object) = node.as_object_mut() {
                    object.insert("address".to_string(), json!(format!("0x{:x}", addr)));
                    object.insert("fission_name".to_string(), json!(fission_name));
                }
                node
            })
            .collect();
        let mut payload = json!({
            "functiondb_considered": functiondb_considered,
            "functiondb_matched": functiondb_matches.len(),
            "functiondb_matches": functiondb_nodes,
            "functiondb_databases": functiondb.database_count(),
            "functiondb_functions": functiondb.function_count(),
        });
        if flirt_searched {
            payload["flirt"] = flirt_json(&flirt, binary);
        }
        let text = serde_json::to_string_pretty(&payload).context("serialize identify JSON")?;
        println!("{}", text);
        return Ok(());
    }

    writeln!(
        stdout,
        "functiondb: functions_considered={} functions_matched={}",
        functiondb_considered,
        functiondb_matches.len()
    )
    .context("write functiondb header")?;
    for (addr, fission_name, m) in &functiondb_matches {
        writeln!(
            stdout,
            "  0x{:012x}  {}  ->  {} ({}-{}) functiondb {} {}:{}",
            addr,
            fission_name,
            m.name,
            m.library_family,
            m.library_version,
            m.object,
            m.source_file,
            m.source_line
        )
        .context("write identify functiondb match")?;
    }
    if flirt_searched {
        writeln!(
            stdout,
            "flirt: signature_files={} functions_matched={}",
            flirt.databases,
            flirt.matches.len()
        )
        .context("write flirt header")?;
        for m in &flirt.matches {
            let fission_name = binary
                .function_at_exact(m.address)
                .map(|f| f.display_name().into_owned())
                .unwrap_or_default();
            writeln!(
                stdout,
                "  0x{:012x}  {}  ->  {} ({})  module_length={}  module_offset={}",
                m.address, fission_name, m.name, m.library, m.module_length, m.module_offset
            )
            .context("write flirt match")?;
        }
    }

    Ok(())
}

/// The `flirt` object of the whole-binary JSON.
fn flirt_json(flirt: &FlirtScan, binary: &LoadedBinary) -> Value {
    json!({
        "signature_files": flirt.databases,
        "functions_matched": flirt.matches.len(),
        "matches": flirt.matches.iter().map(|m| flirt_row(m, binary)).collect::<Vec<_>>(),
    })
}
