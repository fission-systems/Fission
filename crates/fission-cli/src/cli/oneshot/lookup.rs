//! Point lookups over facts the loader and the type library already hold:
//! `types` (recovered classes and structs), `whatis` (what is at an
//! address) and `api` (a known API's prototype). Nothing here derives a
//! fact; each reads one its owner computed.

use crate::cli::args::{ApiArgs, OneShotArgs};
use anyhow::Result;
use fission_loader::loader::LoadedBinary;
use serde_json::{Value, json};

/// A query `types` or `whatis` makes of the loaded binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LookupQuery {
    Types {
        source: Option<String>,
        name: Option<String>,
    },
    Whatis {
        address: u64,
        facts: bool,
    },
}

/// Every value `InferredTypeInfo::source` takes.
const TYPE_SOURCES: &[&str] = &[
    "cpp_rtti",
    "dwarf",
    "pdb",
    "go",
    "rust_vtable",
    "objc",
    "swift",
    "pe_header",
    "elf_header",
    "te_header",
    "mz_header",
    "user_sidecar",
];

/// Type recovery with no test behind it yet; reported, but marked.
const UNVERIFIED_TYPE_SOURCES: &[&str] = &["objc", "swift", "rust_vtable"];

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

pub(crate) fn run(cli: &OneShotArgs, binary: &LoadedBinary, query: &LookupQuery) -> Result<()> {
    if let LookupQuery::Types {
        source: Some(source),
        ..
    } = query
    {
        // A misspelt source would list nothing and look like "no such types".
        anyhow::ensure!(
            TYPE_SOURCES.contains(&source.as_str()),
            "unknown --source `{source}`; one of: {}",
            TYPE_SOURCES.join(", ")
        );
    }
    let value = match query {
        LookupQuery::Types { source, name } => {
            types_json(binary, source.as_deref(), name.as_deref())
        }
        LookupQuery::Whatis { address, facts } => whatis_json(binary, *address, *facts),
    };
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        match query {
            LookupQuery::Types { .. } => print_types(&value),
            LookupQuery::Whatis { .. } => println!("{}", serde_json::to_string_pretty(&value)?),
        }
    }
    Ok(())
}

pub(crate) fn types_json(binary: &LoadedBinary, source: Option<&str>, name: Option<&str>) -> Value {
    let needle = name.map(str::to_ascii_lowercase);
    let mut types: Vec<Value> = binary
        .inferred_types
        .iter()
        .filter(|ty| source.is_none_or(|s| ty.source == s))
        .filter(|ty| {
            needle
                .as_deref()
                .is_none_or(|n| ty.name.to_ascii_lowercase().contains(n))
        })
        .map(|ty| {
            json!({
                "name": ty.name,
                "mangled_name": ty.mangled_name,
                "kind": ty.kind,
                "source": ty.source,
                "verified": !UNVERIFIED_TYPE_SOURCES.contains(&ty.source.as_str()),
                "size": ty.size,
                "metadata_address": (ty.metadata_address != 0).then(|| hex(ty.metadata_address)),
                "fields": ty.fields.iter().map(|f| json!({
                    "name": f.name,
                    "type": f.type_name,
                    "offset": f.offset,
                    "size": f.size,
                })).collect::<Vec<_>>(),
                "vtables": ty.vtables.iter().map(|v| json!({
                    "address": hex(v.address),
                    "offset": v.offset,
                    "col_address": hex(v.col_address),
                    "entries": v.entries.iter().map(|&e| hex(e)).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
                "bases": ty.bases.iter().map(|b| json!({
                    "name": b.name,
                    "type_descriptor": hex(b.type_descriptor),
                    "direct": b.direct,
                    "member_displacement": b.member_displacement,
                    "vbtable_displacement": b.vbtable_displacement,
                    "vbtable_offset": b.vbtable_offset,
                    "num_contained_bases": b.num_contained_bases,
                    "attributes": b.attributes,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    types.sort_by(|a, b| {
        (a["source"].as_str(), a["name"].as_str()).cmp(&(b["source"].as_str(), b["name"].as_str()))
    });
    Value::Array(types)
}

fn print_types(types: &Value) {
    let types = types.as_array().map(Vec::as_slice).unwrap_or_default();
    println!("Types ({}):", types.len());
    for ty in types {
        println!(
            "  {:<12} {:<10} {}{}  ({} bytes, {} fields{})",
            ty["source"].as_str().unwrap_or(""),
            ty["kind"].as_str().unwrap_or(""),
            ty["name"].as_str().unwrap_or(""),
            if ty["verified"] == false {
                "  [unverified]"
            } else {
                ""
            },
            ty["size"],
            ty["fields"].as_array().map_or(0, Vec::len),
            match ty["vtables"].as_array().map_or(0, Vec::len) {
                0 => String::new(),
                n => format!(", {n} vtable{}", if n == 1 { "" } else { "s" }),
            },
        );
    }
}

pub(crate) fn whatis_json(binary: &LoadedBinary, address: u64, include_facts: bool) -> Value {
    let mut out = json!({ "address": hex(address) });
    let outcome =
        fission_analysis_db::ProgramSnapshot::publish_loaded_binary_quarantining_rows(binary);
    if !outcome.rejected_rows.is_empty() {
        out["rejected_rows"] = serde_json::to_value(&outcome.rejected_rows).unwrap_or(Value::Null);
    }
    let mut function_entry = None;
    match outcome.publication.into_result() {
        Ok(snapshot) => {
            out["function"] = snapshot
                .function_containing(address)
                .map(|f| {
                    let mut f = serde_json::to_value(f).unwrap_or(Value::Null);
                    if let Some(entry) = f["entry"].as_u64() {
                        function_entry = Some(entry);
                        f["offset"] = json!(address - entry);
                    }
                    f
                })
                .unwrap_or(Value::Null);
            out["memory_block"] = snapshot
                .memory_block_containing(address)
                .map(|b| serde_json::to_value(b).unwrap_or(Value::Null))
                .unwrap_or(Value::Null);
            out["symbols"] = snapshot
                .symbols_at(address)
                .map(|s| serde_json::to_value(s).unwrap_or(Value::Null))
                .collect::<Vec<_>>()
                .into();
            out["relocations"] = snapshot
                .relocations_at(address)
                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
                .collect::<Vec<_>>()
                .into();
        }
        Err(report) => {
            out["error"] = json!(format!(
                "program metadata failed its integrity check: {report:?}"
            ));
        }
    }
    if include_facts
        && let Some(entry) = function_entry
        && let Some(obj) = out.as_object_mut()
    {
        let cf_slices =
            fission_static::analysis::function_control_flow_facts_batch(binary, &[entry], 0x4000);
        let noreturn = fission_static::analysis::noreturn::no_return_functions_for(binary);
        let provenance = fission_static::analysis::build_function_provenance_index(binary, None);
        if let Some(slice) = cf_slices.first() {
            super::functions::insert_function_facts(obj, entry, slice, &noreturn, &provenance);
        }
    }
    out["source"] = super::disasm::source_line(binary, address).unwrap_or(Value::Null);
    out
}

fn is_constant_stub_signature(
    signature: &fission_signatures::ApiSignature,
    consts: &fission_signatures::win_constants::WinConstantsDb,
) -> bool {
    if !(signature.params.is_empty() && !signature.is_variadic && signature.return_type == "int") {
        return false;
    }
    if !consts.find_by_name(&signature.name).is_empty() {
        return true;
    }
    // Scraped header macro constants without an entry in `WIN_CONSTANTS_DB`
    // (such as `INVALID_HANDLE_VALUE`) also appear as `ALL_CAPS_NAME|int|`.
    signature.name.contains('_')
        && signature
            .name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// `fission_cli api NAME`: the prototype, constant/enum, or struct layout
/// the bundled type library holds.
pub(crate) fn run_api(args: &ApiArgs) -> Result<()> {
    if args.structure {
        return run_api_struct(args);
    }
    if args.constant {
        return run_api_const(args);
    }
    let resources = &fission_signatures::SIGNATURE_RESOURCES;
    let consts = &*fission_signatures::win_constants::WIN_CONSTANTS_DB;
    let raw_signature = resources.api_signature_for_bitness(&args.name, !args.bits32);
    let stubbed_constant = raw_signature.is_some_and(|sig| is_constant_stub_signature(sig, consts));
    let Some(signature) = raw_signature.filter(|_| !stubbed_constant) else {
        if !consts.find_by_name(&args.name).is_empty() || consts.get_group(&args.name).is_some() {
            return run_api_const(args);
        }
        if stubbed_constant {
            anyhow::bail!(
                "`{}` does not have a known function prototype (it looks like a constant; try `--const`)",
                args.name
            );
        }
        anyhow::bail!(
            "`{}` is not in the bundled {}-bit API type library",
            args.name,
            if args.bits32 { 32 } else { 64 }
        );
    };
    if args.json {
        println!("{}", serde_json::to_string_pretty(signature)?);
    } else {
        let mut params: Vec<String> = signature
            .params
            .iter()
            .map(|p| format!("{} {}", p.type_name, p.name).trim().to_string())
            .collect();
        if signature.is_variadic {
            params.push("...".into());
        }
        println!(
            "{} {}({});",
            signature.return_type,
            signature.name,
            params.join(", ")
        );
    }
    Ok(())
}

fn run_api_struct(args: &ApiArgs) -> Result<()> {
    let structs = fission_signatures::win_types::WindowsStructures::new();
    let Some(def) = structs.get(&args.name) else {
        anyhow::bail!("`{}` is not in the bundled structure corpus", args.name);
    };
    let bits = if args.bits32 { 32u32 } else { 64u32 };
    let size = if args.bits32 {
        def.size_32
    } else {
        def.size_64
    };
    if args.json {
        let fields: Vec<Value> = def
            .fields
            .iter()
            .map(|f| {
                json!({
                    "name": f.name,
                    "type_name": f.type_name,
                    "offset": if args.bits32 { f.offset_32 } else { f.offset_64 },
                    "size": if args.bits32 { f.size_32 } else { f.size_64 },
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "kind": "struct",
                "name": def.name,
                "bits": bits,
                "size": size,
                "fields": fields,
            }))?
        );
    } else {
        println!("struct {} /* {bits}-bit, size {size} */ {{", def.name);
        for f in &def.fields {
            let offset = if args.bits32 {
                f.offset_32
            } else {
                f.offset_64
            };
            let fsize = if args.bits32 { f.size_32 } else { f.size_64 };
            println!(
                "  /* +0x{offset:03x} ({fsize}) */ {} {};",
                f.type_name, f.name
            );
        }
        println!("}};");
    }
    Ok(())
}

fn parse_const_value(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(hex_digits) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex_digits, 16).ok()
    } else if let Ok(v) = s.parse::<u64>() {
        Some(v)
    } else {
        s.parse::<i64>().ok().map(|v| v as u64)
    }
}

fn run_api_const(args: &ApiArgs) -> Result<()> {
    let db = &*fission_signatures::win_constants::WIN_CONSTANTS_DB;
    if let Some((group_name, raw_val)) = args.name.split_once(':') {
        let value = parse_const_value(raw_val).ok_or_else(|| {
            anyhow::anyhow!("invalid constant value `{raw_val}` (expected decimal or 0x hex)")
        })?;
        let Some(group) = db.get_group(group_name) else {
            anyhow::bail!("`{group_name}` is not a known Windows constant group");
        };
        let resolved = group.resolve(value).ok_or_else(|| {
            anyhow::anyhow!("0x{value:x} does not resolve in constant group `{group_name}`")
        })?;
        if args.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "kind": "constant_resolution",
                    "group": group.name,
                    "flags": group.flags,
                    "value": value,
                    "hex": hex(value),
                    "resolved": resolved,
                }))?
            );
        } else {
            println!("{} (0x{value:x} in {})", resolved, group.name);
        }
        return Ok(());
    }

    if let Some(group) = db.get_group(&args.name) {
        if args.json {
            let members: Vec<Value> = group
                .values
                .iter()
                .map(|(name, value)| {
                    json!({
                        "name": name,
                        "value": value,
                        "hex": hex(*value),
                    })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "kind": "constant_group",
                    "group": group.name,
                    "flags": group.flags,
                    "members": members,
                }))?
            );
        } else {
            println!(
                "group {} ({}):",
                group.name,
                if group.flags { "flags" } else { "enum" }
            );
            for (name, value) in &group.values {
                println!("  {name} = 0x{value:x} ({value})");
            }
        }
        return Ok(());
    }

    let matches = db.find_by_name(&args.name);
    if matches.is_empty() {
        anyhow::bail!(
            "`{}` is not a Windows constant or constant group",
            args.name
        );
    }
    if args.json {
        let entries: Vec<Value> = matches
            .iter()
            .map(|(group, value)| {
                json!({
                    "group": group,
                    "value": value,
                    "hex": hex(*value),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "kind": "constant",
                "name": args.name,
                "matches": entries,
            }))?
        );
    } else {
        for (group, value) in matches {
            println!("{} = 0x{value:x} ({value}) [group {group}]", args.name);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::{DataBuffer, InferredTypeInfo, LoadedBinaryBuilder};

    fn with_types(types: &[(&str, &str)]) -> LoadedBinary {
        let mut binary = LoadedBinaryBuilder::new("t.bin".into(), DataBuffer::Heap(vec![0; 16]))
            .build()
            .expect("build");
        binary.inner_mut().inferred_types = types
            .iter()
            .map(|(name, source)| InferredTypeInfo {
                name: name.to_string(),
                mangled_name: String::new(),
                kind: "Struct".into(),
                source: source.to_string(),
                fields: Vec::new(),
                size: 0,
                metadata_address: 0,
                vtables: Vec::new(),
                bases: Vec::new(),
            })
            .collect();
        binary
    }

    /// Go and Swift both say `Struct`; only the source tells which recovery
    /// is tested and which is not.
    #[test]
    fn untested_recoveries_are_marked_unverified() {
        let binary = with_types(&[("GoThing", "go"), ("SwiftThing", "swift"), ("Cls", "objc")]);
        let types = types_json(&binary, None, None);
        let verified = |name: &str| {
            types
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["name"] == name)
                .map(|t| t["verified"].clone())
        };
        assert_eq!(verified("GoThing"), Some(json!(true)));
        assert_eq!(verified("SwiftThing"), Some(json!(false)));
        assert_eq!(verified("Cls"), Some(json!(false)));
    }

    /// `vtables` and `bases` are always present, empty for a type without
    /// them, and carry hex addresses when the loader recovered some.
    #[test]
    fn types_json_carries_vtables_and_bases() {
        use fission_loader::loader::{InferredBase, InferredVtable};
        let mut binary = with_types(&[("Plain", "dwarf"), ("Derived", "cpp_rtti")]);
        let derived = binary
            .inner_mut()
            .inferred_types
            .iter_mut()
            .find(|t| t.name == "Derived")
            .unwrap();
        derived.vtables = vec![InferredVtable {
            address: 0x1000,
            offset: 8,
            col_address: 0x2000,
            entries: vec![0x3000, 0x3010],
        }];
        derived.bases = vec![InferredBase {
            name: "Base".into(),
            type_descriptor: 0x4000,
            member_displacement: 8,
            vbtable_displacement: -1,
            vbtable_offset: 0,
            num_contained_bases: 0,
            attributes: 0,
            direct: true,
        }];
        let types = types_json(&binary, None, None);
        let find = |name: &str| {
            types
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["name"] == name)
                .unwrap()
                .clone()
        };
        let plain = find("Plain");
        assert_eq!(plain["vtables"], json!([]));
        assert_eq!(plain["bases"], json!([]));
        let derived = find("Derived");
        assert_eq!(
            derived["vtables"],
            json!([{"address": "0x1000", "offset": 8, "col_address": "0x2000",
                    "entries": ["0x3000", "0x3010"]}])
        );
        assert_eq!(derived["bases"][0]["name"], "Base");
        assert_eq!(derived["bases"][0]["type_descriptor"], "0x4000");
        assert_eq!(derived["bases"][0]["vbtable_displacement"], -1);
        assert_eq!(derived["bases"][0]["direct"], true);
    }

    #[test]
    fn filters_by_source_and_name() {
        let binary = with_types(&[("point", "dwarf"), ("Elf64_Ehdr", "elf_header")]);
        assert_eq!(
            types_json(&binary, Some("dwarf"), None)
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            types_json(&binary, None, Some("POINT"))
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            types_json(&binary, Some("pdb"), None)
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn constant_names_are_not_answered_as_zero_arg_int_prototypes() {
        let sigs = &*fission_signatures::SIGNATURE_RESOURCES;
        let consts = &*fission_signatures::win_constants::WIN_CONSTANTS_DB;
        for name in ["MB_ICONERROR", "FILE_SHARE_READ", "INVALID_HANDLE_VALUE"] {
            let sig = sigs
                .api_signature_for_bitness(name, true)
                .filter(|sig| !is_constant_stub_signature(sig, consts));
            assert!(
                sig.is_none(),
                "`{name}` must not be answered with a function prototype: {sig:?}"
            );
        }
        for name in ["MB_ICONERROR", "FILE_SHARE_READ"] {
            assert!(
                !consts.find_by_name(name).is_empty(),
                "`{name}` should resolve as a constant"
            );
        }
        let get_tick = sigs
            .api_signature_for_bitness("GetTickCount", true)
            .filter(|sig| !is_constant_stub_signature(sig, consts));
        assert!(get_tick.is_some(), "GetTickCount must remain a function");
    }
}
