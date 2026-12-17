//! FID (Function ID) signature matching (`fission_decompiler::fid`).

use anyhow::{Context, Result, bail};
use fission_decompiler::fid::{FidIdentifier, load_fid_databases};
use fission_decompiler::functiondb::{FunctionDbIdentification, FunctionDbIdentifier};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::decomp::facts::{FactStore, FlirtIdentification, FlirtScan};
use serde_json::{Value, json};
use std::io::Write;

use crate::cli::args::OneShotArgs;

/// The warning code `identify` reports when it had no FID database to search.
pub(super) const NO_FID_DATABASES_CODE: &str = "fid_no_databases";

/// Say that `identify` searched nothing: no usable FID database was found for
/// this binary (none installed, none for its language, or none that loads), so a count of zero matches means "no database", not "no known
/// library code". One `warning:` line on stderr and, under `--contract v1`,
/// an entry in the envelope's `warnings`. The output itself is unchanged.
///
/// `flirt_searched` says that IDA `.sig` files were searched all the same: they
/// are a separate search, so the FID warning stays, and says so.
fn report_no_fid_databases(flirt_searched: bool) {
    let scope = if flirt_searched {
        "so no FID search was made (the IDA `.sig` files were searched separately, and their result is the `flirt` section) and zero FID matches does not mean"
    } else {
        "so nothing was searched and zero matches does not mean"
    };
    let message = format!(
        "no usable FID database was found for this binary (none installed, none for its language, or none that could be read), {scope} the binary has no known library code; `fission_cli resources status` shows `fid_dir`, `--signature-path <DIR>` adds a directory of FID databases, and `fission_cli fid build` makes one from the library the binary was linked with"
    );
    eprintln!("warning: {message}");
    crate::cli::contract::emit_child_warning(NO_FID_DATABASES_CODE, &message);
}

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
    let databases = load_fid_databases(binary);
    let functiondb = FunctionDbIdentifier::load();
    let Some(identifier) = FidIdentifier::new(binary, &databases) else {
        bail!(
            "FID identification is not available for this binary (no register model or SLEIGH frontend for its language)"
        );
    };
    // IDA FLIRT `.sig` files the user supplied. Nothing is searched, and the
    // output keeps its earlier shape, unless there is at least one.
    let flirt = FactStore::flirt_scan(binary);
    let flirt_searched = flirt.databases > 0;

    // Only once identification is possible does "no database" matter: it is
    // the reason a zero-match result below carries no information. A FLIRT
    // search is not an FID one, so the warning stays when only that was made.
    if databases.is_empty() && functiondb.is_empty() {
        report_no_fid_databases(flirt_searched);
    }

    let mut stdout = std::io::stdout().lock();

    if let Some(address) = cli.identify_function {
        let result = identifier.identify(address);
        let functiondb_matches = functiondb.identify(binary, address);
        let functiondb_nodes: Vec<Value> =
            functiondb_matches.iter().map(functiondb_value).collect();
        let flirt_here: Vec<&FlirtIdentification> = flirt
            .matches
            .iter()
            .filter(|m| m.address == address)
            .collect();
        if cli.json {
            let mut payload = match &result {
                Some(m) => json!({
                    "address": format!("0x{:x}", address),
                    "matched": true,
                    "name": m.name,
                    "library_family": m.library_family,
                    "score": m.score,
                    "full_hash": format!("0x{:016x}", m.full_hash),
                    "code_unit_count": m.code_unit_count,
                    "specific_matched": m.specific_matched,
                }),
                // No match says nothing about why; the hashes a match was
                // looked up by do -- they are what to search a FID database
                // for, or what a missing signature would have to carry.
                None => match identifier.hashes(address) {
                    Some((code_unit_count, full_hash, specific_hash)) => json!({
                        "address": format!("0x{:x}", address),
                        "matched": false,
                        "code_unit_count": code_unit_count,
                        "full_hash": format!("0x{:016x}", full_hash),
                        "specific_hash": format!("0x{:016x}", specific_hash),
                    }),
                    None => json!({
                        "address": format!("0x{:x}", address),
                        "matched": false,
                        "hashed": false,
                        "reason": "no FID hash: the function is too short, uses an operand shape the hasher does not support, or failed to decode",
                    }),
                },
            };
            if let Some(object) = payload.as_object_mut() {
                object.insert(
                    "functiondb_matched".to_string(),
                    json!(!functiondb_matches.is_empty()),
                );
                object.insert("functiondb_matches".to_string(), json!(functiondb_nodes));
            }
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
        match result {
            Some(m) => writeln!(
                stdout,
                "0x{:012x}  {}  ({})  score={:.1}  full_hash=0x{:016x}  code_units={}  specific_matched={}",
                address,
                m.name,
                m.library_family,
                m.score,
                m.full_hash,
                m.code_unit_count,
                m.specific_matched
            )
            .context("write identify match")?,
            None => match identifier.hashes(address) {
                Some((code_units, full_hash, specific_hash)) => writeln!(
                    stdout,
                    "0x{:012x}  no match  full_hash=0x{:016x}  specific_hash=0x{:016x}  code_units={}",
                    address, full_hash, specific_hash, code_units
                )
                .context("write identify no-match")?,
                None => writeln!(stdout, "0x{:012x}  no match (could not be hashed)", address)
                    .context("write identify no-match")?,
            },
        }
        for m in &functiondb_matches {
            writeln!(
                stdout,
                "  functiondb: {} ({}-{}) {} {}:{}",
                m.name, m.library_family, m.library_version, m.object, m.source_file, m.source_line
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

    let mut matches = Vec::new();
    let mut functiondb_matches = Vec::new();
    let mut functiondb_considered = 0usize;
    let mut functiondb_seen = std::collections::HashSet::new();
    let mut attempted = 0usize;
    for func in &binary.functions {
        if func.is_import {
            continue;
        }
        attempted += 1;
        if let Some(m) = identifier.identify(func.address) {
            matches.push((func.address, func.name.clone(), m));
        }
        if func.size > 0 && functiondb_seen.insert(func.address) {
            functiondb_considered += 1;
            for found in functiondb.identify(binary, func.address) {
                functiondb_matches.push((func.address, func.name.clone(), found));
            }
        }
    }

    if cli.json {
        let nodes: Vec<_> = matches
            .iter()
            .map(|(addr, fission_name, m)| {
                json!({
                    "address": format!("0x{:x}", addr),
                    "fission_name": fission_name,
                    "name": m.name,
                    "library_family": m.library_family,
                    "score": m.score,
                    "full_hash": format!("0x{:016x}", m.full_hash),
                    "code_unit_count": m.code_unit_count,
                    "specific_matched": m.specific_matched,
                })
            })
            .collect();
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
            "functions_considered": attempted,
            "functions_matched": matches.len(),
            "matches": nodes,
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
        "identify: functions_considered={} functions_matched={}",
        attempted,
        matches.len()
    )
    .context("write identify header")?;
    if !functiondb_matches.is_empty() {
        writeln!(
            stdout,
            "functiondb: functions_considered={} functions_matched={}",
            functiondb_considered,
            functiondb_matches.len()
        )
        .context("write functiondb header")?;
    }
    for (addr, fission_name, m) in &matches {
        writeln!(
            stdout,
            "  0x{:012x}  {}  ->  {} ({})  score={:.1}  full_hash=0x{:016x}",
            addr, fission_name, m.name, m.library_family, m.score, m.full_hash
        )
        .context("write identify match")?;
    }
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
