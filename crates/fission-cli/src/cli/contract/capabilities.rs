//! Machine-discoverable effective capability catalog for `fission_cli schema --capabilities`.
//!
//! Derives command syntax, arguments, and flags directly from the live `clap`
//! definition (`canonical_clap_command()`), combines them with compile-time
//! feature gates, build identity, and local runtime resource status, and
//! keeps hidden or compatibility-only ignored flags out of advertised support.

use super::CONTRACT_ID;
use super::ERROR_CODES;
use super::schema::{contract_commands, has_payload_schema, payload_schema_id};
use crate::cli::args::{CANONICAL_SUBCOMMANDS, canonical_clap_command};
use crate::cli::build_identity::build_identity;
use anyhow::{Result, bail};
use clap::{Arg, ArgAction, Command};
use fission_core::resource_roots::resource_status_snapshot;
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Topics accepted by `fission_cli schema --capabilities --topic <TOPIC>`.
pub const CAPABILITY_TOPICS: &[&str] = &[
    "command_surface",
    "ignored_flags",
    "resource_status",
    "feature_gates",
    "build_identity",
    "schemas",
];

#[derive(Clone, Copy)]
struct IgnoredFlagSpec {
    flag: &'static str,
    scope: &'static str,
    reason: &'static str,
}

#[derive(Clone, Copy)]
struct CommandSemantics {
    name: &'static str,
    category: &'static str,
    summary: &'static str,
    feature_gate: Option<&'static str>,
    ignored_flags: &'static [IgnoredFlagSpec],
}

const IGNORED_ONE_SHOT_DECOMP_FLAGS: &[IgnoredFlagSpec] = &[
    IgnoredFlagSpec {
        flag: "--compiler-id",
        scope: "command",
        reason: "accepted for compatibility and emitted with a stderr warning; ignored during analysis",
    },
    IgnoredFlagSpec {
        flag: "--profile",
        scope: "command",
        reason: "accepted for compatibility and emitted with a stderr warning; echoed only in metadata",
    },
    IgnoredFlagSpec {
        flag: "--format",
        scope: "command",
        reason: "accepted for compatibility and emitted with a stderr warning; ignored during analysis",
    },
    IgnoredFlagSpec {
        flag: "--engine",
        scope: "command",
        reason: "accepted for compatibility and emitted with a stderr warning; only the native engine runs",
    },
];

const IGNORED_RAW_LOAD_FLAGS: &[IgnoredFlagSpec] = &[
    IgnoredFlagSpec {
        flag: "--base",
        scope: "global_inherited",
        reason: "only one-shot analysis commands map raw images with `--base`",
    },
    IgnoredFlagSpec {
        flag: "--entry",
        scope: "global_inherited",
        reason: "only one-shot analysis commands seed a raw entry point with `--entry`",
    },
];

const IGNORED_NON_ONESHOT_WITH_DB: &[IgnoredFlagSpec] = &[
    IgnoredFlagSpec {
        flag: "--language",
        scope: "global_inherited",
        reason: "global flag accepted by clap but ignored by this command",
    },
    IgnoredFlagSpec {
        flag: "--arch",
        scope: "global_inherited",
        reason: "global flag accepted by clap but ignored by this command",
    },
    IgnoredFlagSpec {
        flag: "--db",
        scope: "global_inherited",
        reason: "global flag accepted by clap but ignored by this command",
    },
    IgnoredFlagSpec {
        flag: "--no-db",
        scope: "global_inherited",
        reason: "global flag accepted by clap but ignored by this command",
    },
    IgnoredFlagSpec {
        flag: "--base",
        scope: "global_inherited",
        reason: "only one-shot analysis commands map raw images with `--base`",
    },
    IgnoredFlagSpec {
        flag: "--entry",
        scope: "global_inherited",
        reason: "only one-shot analysis commands seed a raw entry point with `--entry`",
    },
];

const IGNORED_DB_COMMAND_FLAGS: &[IgnoredFlagSpec] = &[
    IgnoredFlagSpec {
        flag: "--language",
        scope: "global_inherited",
        reason: "global flag accepted by clap but ignored by `db`",
    },
    IgnoredFlagSpec {
        flag: "--arch",
        scope: "global_inherited",
        reason: "global flag accepted by clap but ignored by `db`",
    },
    IgnoredFlagSpec {
        flag: "--no-db",
        scope: "global_inherited",
        reason: "global flag accepted by clap but ignored by `db`",
    },
    IgnoredFlagSpec {
        flag: "--base",
        scope: "global_inherited",
        reason: "only one-shot analysis commands map raw images with `--base`",
    },
    IgnoredFlagSpec {
        flag: "--entry",
        scope: "global_inherited",
        reason: "only one-shot analysis commands seed a raw entry point with `--entry`",
    },
];

const IGNORED_DEBUG_COMMAND_FLAGS: &[IgnoredFlagSpec] = &[
    IgnoredFlagSpec {
        flag: "--db",
        scope: "global_inherited",
        reason: "accepted by clap but ignored by non-session `debug` subcommands",
    },
    IgnoredFlagSpec {
        flag: "--no-db",
        scope: "global_inherited",
        reason: "accepted by clap but ignored by non-session `debug` subcommands",
    },
    IgnoredFlagSpec {
        flag: "--base",
        scope: "global_inherited",
        reason: "only one-shot analysis commands map raw images with `--base`",
    },
    IgnoredFlagSpec {
        flag: "--entry",
        scope: "global_inherited",
        reason: "only one-shot analysis commands seed a raw entry point with `--entry`",
    },
];

const COMMAND_SEMANTICS: &[CommandSemantics] = &[
    CommandSemantics {
        name: "info",
        category: "analysis",
        summary: "Inspect binary format, architecture, entrypoints, imports, exports, and sections.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "list",
        category: "analysis",
        summary: "Discover and list functions with addresses, sizes, and calling-convention hints.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "disasm",
        category: "disassembly",
        summary: "Disassemble a function or address window using native SLEIGH decoding.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "raw-pcode",
        category: "disassembly",
        summary: "Emit unoptimized lifted p-code operations for an instruction window or function.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "pcode-stages",
        category: "decompilation",
        summary: "Inspect NIR/HIR IR stages for a function across structuring and optimization passes.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "nir-stats",
        category: "decompilation",
        summary: "Report structured NIR build metrics (`NirBuildStats`) for one or more functions.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "pcode-topology",
        category: "decompilation",
        summary: "Inspect control-flow topology and dominator structure for a lifted function.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "decomp",
        category: "decompilation",
        summary: "Decompile one or more functions into pseudocode, AST metrics, or buildable projects.",
        feature_gate: None,
        ignored_flags: IGNORED_ONE_SHOT_DECOMP_FLAGS,
    },
    CommandSemantics {
        name: "strings",
        category: "analysis",
        summary: "Extract ASCII/UTF strings and optional cross-reference context from a binary.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "hex",
        category: "analysis",
        summary: "Dump raw bytes from a file offset or virtual address.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "search",
        category: "analysis",
        summary: "Search for strings, byte patterns, or constant values inside a binary.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "patch",
        category: "analysis",
        summary: "Inspect or apply deterministic byte/instruction patches to a target binary.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "xrefs",
        category: "analysis",
        summary: "Compute and query typed code, data, string, and relocation cross-references.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "callgraph",
        category: "analysis",
        summary: "Build the whole-binary or function-rooted call graph with call-site counts.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "identify",
        category: "analysis",
        summary: "Identify compiler, packer, runtime signatures, and language hints on a binary.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "similar",
        category: "analysis",
        summary: "Compare functions across binaries or within a binary for structural similarity.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "inventory",
        category: "analysis",
        summary: "Emit operator-level function fact and candidate scan inventories.",
        feature_gate: None,
        ignored_flags: IGNORED_ONE_SHOT_DECOMP_FLAGS,
    },
    CommandSemantics {
        name: "resources",
        category: "resources",
        summary: "Inspect resolved signatures, FID databases, DiE corpora, and resource roots.",
        feature_gate: None,
        ignored_flags: IGNORED_RAW_LOAD_FLAGS,
    },
    CommandSemantics {
        name: "script",
        category: "scripting",
        summary: "Typecheck or execute Python-syntax analysis scripts inside the Fission runtime.",
        feature_gate: None,
        ignored_flags: IGNORED_NON_ONESHOT_WITH_DB,
    },
    CommandSemantics {
        name: "sandbox",
        category: "debugging",
        summary: "Execute a binary inside the dynamic tracing sandbox to observe syscalls and behavior.",
        feature_gate: None,
        ignored_flags: IGNORED_NON_ONESHOT_WITH_DB,
    },
    CommandSemantics {
        name: "verify",
        category: "verification",
        summary: "Verify decompiled pseudocode against native/symbolic/ground-truth execution tiers.",
        feature_gate: None,
        ignored_flags: IGNORED_NON_ONESHOT_WITH_DB,
    },
    CommandSemantics {
        name: "debug",
        category: "debugging",
        summary: "Inspect emulator/debugger capabilities and drive debugging or emulation sessions.",
        feature_gate: Some("debugger"),
        ignored_flags: IGNORED_DEBUG_COMMAND_FLAGS,
    },
    CommandSemantics {
        name: "db",
        category: "project",
        summary: "Read and mutate the per-binary persistent analysis database (names, notes, types).",
        feature_gate: None,
        ignored_flags: IGNORED_DB_COMMAND_FLAGS,
    },
    CommandSemantics {
        name: "schema",
        category: "contract",
        summary: "Inspect the CLI v1 JSON contract, error registry, payload schemas, and capabilities.",
        feature_gate: None,
        ignored_flags: IGNORED_RAW_LOAD_FLAGS,
    },
    CommandSemantics {
        name: "skill",
        category: "knowledge",
        summary: "Print the built-in agent workflow guide (`SKILL.md`).",
        feature_gate: None,
        ignored_flags: IGNORED_RAW_LOAD_FLAGS,
    },
    CommandSemantics {
        name: "languages",
        category: "resources",
        summary: "Audit and list SLEIGH processor/language definitions available to this build.",
        feature_gate: None,
        ignored_flags: IGNORED_RAW_LOAD_FLAGS,
    },
    CommandSemantics {
        name: "call",
        category: "analysis",
        summary: "Inspect call-site signatures and argument recovery for specific call targets.",
        feature_gate: None,
        ignored_flags: IGNORED_NON_ONESHOT_WITH_DB,
    },
    CommandSemantics {
        name: "quotient",
        category: "verification",
        summary: "Run behavioral quotient analysis over lifted functions and test vectors.",
        feature_gate: None,
        ignored_flags: IGNORED_NON_ONESHOT_WITH_DB,
    },
    CommandSemantics {
        name: "evidence",
        category: "analysis",
        summary: "Inspect provenance, confidence, and supporting facts for analysis conclusions.",
        feature_gate: None,
        ignored_flags: IGNORED_NON_ONESHOT_WITH_DB,
    },
    CommandSemantics {
        name: "types",
        category: "knowledge",
        summary: "Inspect bundled/recovered type definitions and struct layouts.",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "whatis",
        category: "analysis",
        summary: "Identify what lives at a virtual address or file offset (function, section, symbol, data).",
        feature_gate: None,
        ignored_flags: &[],
    },
    CommandSemantics {
        name: "api",
        category: "knowledge",
        summary: "Search bundled Windows/POSIX API prototypes and signature databases.",
        feature_gate: None,
        ignored_flags: &[],
    },
];

fn find_semantics(name: &str) -> Option<&'static CommandSemantics> {
    COMMAND_SEMANTICS.iter().find(|entry| entry.name == name)
}

fn feature_enabled(name: &str) -> bool {
    match name {
        "debugger" => cfg!(feature = "debugger"),
        "windows_native_debugger" => cfg!(feature = "windows_native_debugger"),
        "allocator-mimalloc" => cfg!(feature = "allocator-mimalloc"),
        "allocator-jemallocator" => cfg!(feature = "allocator-jemallocator"),
        "sentry" => cfg!(feature = "sentry"),
        _ => false,
    }
}

/// Effective machine-readable capability catalog for the current binary build and host.
pub fn effective_capabilities_json(topic: Option<&str>, command: Option<&str>) -> Result<Value> {
    if let Some(topic_name) = topic
        && !CAPABILITY_TOPICS.contains(&topic_name)
    {
        bail!(
            "unknown capability topic {topic_name:?}; expected one of: {}",
            CAPABILITY_TOPICS.join(", ")
        );
    }

    if let Some(command_name) = command
        && !CANONICAL_SUBCOMMANDS.contains(&command_name)
    {
        bail!("unknown command {command_name:?}; see `fission_cli schema --capabilities`");
    }

    let root = canonical_clap_command();
    let mut catalog = serde_json::Map::new();
    catalog.insert("contract".to_string(), json!(CONTRACT_ID));
    catalog.insert("topics".to_string(), json!(CAPABILITY_TOPICS));
    catalog.insert(
        "filter".to_string(),
        json!({
            "topic": topic,
            "command": command,
        }),
    );

    let include = |name: &str| topic.is_none() || topic == Some(name);

    if include("build_identity") {
        catalog.insert("build_identity".to_string(), build_identity_json());
    }
    if include("feature_gates") {
        catalog.insert("feature_gates".to_string(), feature_gates_json());
    }
    if include("resource_status") {
        catalog.insert("resource_status".to_string(), resource_status_json());
    }
    if include("schemas") {
        catalog.insert("schemas".to_string(), schemas_summary_json(command));
    }
    if include("command_surface") {
        catalog.insert(
            "command_surface".to_string(),
            command_surface_json(&root, command),
        );
    }
    if include("ignored_flags") {
        catalog.insert("ignored_flags".to_string(), ignored_flags_json(command));
    }

    Ok(Value::Object(catalog))
}

fn build_identity_json() -> Value {
    let identity = build_identity();
    json!({
        "version": identity.version,
        "release_tag": identity.tag,
        "commit_sha": identity.sha,
        "release_build": identity.tag.is_some() && identity.sha.is_some(),
    })
}

fn feature_gates_json() -> Value {
    json!({
        "host_os": std::env::consts::OS,
        "host_arch": std::env::consts::ARCH,
        "features": {
            "debugger": feature_enabled("debugger"),
            "windows_native_debugger": feature_enabled("windows_native_debugger"),
            "allocator_mimalloc": feature_enabled("allocator-mimalloc"),
            "allocator_jemallocator": feature_enabled("allocator-jemallocator"),
            "sentry": feature_enabled("sentry"),
        },
        "debugger_session_support": {
            "emulated": feature_enabled("debugger"),
            "native_windows": feature_enabled("windows_native_debugger") && cfg!(windows),
            "note": "live backend operation support matrix is exposed by `fission_cli debug --emulator capabilities --json`"
        }
    })
}

fn resource_status_json() -> Value {
    let snap = resource_status_snapshot(build_identity());
    let manifest_state = serde_json::to_value(snap.resource_manifest.state).unwrap_or(Value::Null);
    let roots: Vec<Value> = snap
        .resource_roots
        .iter()
        .map(|root| {
            json!({
                "kind": root.kind,
                "path": root.path,
                "exists": root.exists,
            })
        })
        .collect();
    let signature_paths: Vec<Value> = snap
        .signature_paths
        .iter()
        .map(|sig| {
            json!({
                "path": sig.path,
                "exists": sig.exists,
                "fid_databases": sig.fid_databases,
            })
        })
        .collect();
    let res = &snap.resources;
    json!({
        "manifest": {
            "state": manifest_state,
            "detail": snap.resource_manifest.detail,
            "path": snap.resource_manifest.path,
        },
        "workspace_root": res.workspace_root,
        "signatures_base": res.signatures_base,
        "availability": {
            "fid": res.fid_present,
            "fidb_java": res.fidb_java_present,
            "die_corpus": res.die_corpus_present,
            "die_pe_json": res.die_pe_json_present,
            "patterns": res.patterns_present,
            "win32_typeinfo": res.win32_typeinfo_present,
            "win_api_pipe_text": res.win_api_pipe_text_present,
            "generic_clib_pipe_text": res.generic_clib_pipe_text_present,
            "generic_clib_64_pipe_text": res.generic_clib_64_pipe_text_present,
            "mac_osx_pipe_text": res.mac_osx_pipe_text_present,
        },
        "resource_roots": roots,
        "signature_paths": signature_paths,
    })
}

fn schemas_summary_json(command_filter: Option<&str>) -> Value {
    let contract_cmds = contract_commands();
    let mut typed = Vec::new();
    let mut untyped = Vec::new();
    for &cmd in &contract_cmds {
        if command_filter.is_some_and(|target| target != cmd) {
            continue;
        }
        if has_payload_schema(cmd) {
            typed.push(json!({
                "command": cmd,
                "schema_id": payload_schema_id(cmd),
            }));
        } else {
            untyped.push(json!(cmd));
        }
    }
    json!({
        "envelope_schema_id": "https://fission.sh/schemas/cli-envelope.v1.schema.json",
        "error_codes_count": ERROR_CODES.len(),
        "typed_data_commands": typed,
        "untyped_data_commands": untyped,
    })
}

fn command_surface_json(root: &Command, command_filter: Option<&str>) -> Value {
    let mut global_flags = Vec::new();
    for arg in root.get_arguments() {
        if is_hidden_or_builtin(arg) || arg.is_positional() {
            continue;
        }
        if arg.is_global_set() {
            global_flags.push(describe_flag(arg));
        }
    }

    let commands: Vec<Value> = CANONICAL_SUBCOMMANDS
        .iter()
        .copied()
        .filter(|name| command_filter.is_none_or(|target| target == *name))
        .filter_map(|name| {
            let sub = root
                .get_subcommands()
                .find(|candidate| candidate.get_name() == name)?;
            Some(describe_command(sub, name))
        })
        .collect();

    json!({
        "canonical_command_count": commands.len(),
        "global_flags": global_flags,
        "commands": commands,
    })
}

fn ignored_flags_json(command_filter: Option<&str>) -> Value {
    let entries: Vec<Value> = CANONICAL_SUBCOMMANDS
        .iter()
        .copied()
        .filter(|name| command_filter.is_none_or(|target| target == *name))
        .filter_map(|name| {
            let semantics = find_semantics(name)?;
            if semantics.ignored_flags.is_empty() {
                return None;
            }
            let flags: Vec<Value> = semantics
                .ignored_flags
                .iter()
                .map(|entry| {
                    json!({
                        "flag": entry.flag,
                        "scope": entry.scope,
                        "status": "ignored_with_warning",
                        "reason": entry.reason,
                    })
                })
                .collect();
            Some(json!({
                "command": name,
                "flags": flags,
            }))
        })
        .collect();

    Value::Array(entries)
}

fn describe_command(cmd: &Command, name: &str) -> Value {
    let semantics = find_semantics(name);
    let ignored_set: BTreeSet<&'static str> = semantics
        .map(|s| s.ignored_flags.iter().map(|f| f.flag).collect())
        .unwrap_or_default();

    let mut positionals = Vec::new();
    let mut supported_flags = Vec::new();
    let mut supports_json = name == "schema";

    for arg in cmd.get_arguments() {
        if is_hidden_or_builtin(arg) {
            continue;
        }
        if arg.is_positional() {
            positionals.push(describe_positional(arg));
            continue;
        }
        let long_name = arg.get_long().map(|l| format!("--{l}"));
        if long_name.as_deref() == Some("--json") {
            supports_json = true;
        }
        if long_name
            .as_deref()
            .is_some_and(|flag| ignored_set.contains(flag))
        {
            continue;
        }
        supported_flags.push(describe_flag(arg));
    }

    let subcommands: Vec<Value> = cmd
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
        .map(|sub| describe_nested_subcommand(sub, &ignored_set))
        .collect();

    if !subcommands.is_empty()
        && !supports_json
        && subcommands
            .iter()
            .any(|s| s.get("supports_json").and_then(Value::as_bool) == Some(true))
    {
        supports_json = true;
    }

    let in_contract = !matches!(name, "schema" | "skill");
    let feature_gate = semantics.and_then(|s| s.feature_gate);
    let support_status = match feature_gate {
        Some(feat) if !feature_enabled(feat) => "disabled_by_feature",
        _ if name == "debug" => "conditional",
        _ => "supported",
    };

    let ignored_list: Vec<Value> = semantics
        .map(|s| {
            s.ignored_flags
                .iter()
                .map(|entry| {
                    json!({
                        "flag": entry.flag,
                        "scope": entry.scope,
                        "status": "ignored_with_warning",
                        "reason": entry.reason,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    json!({
        "name": name,
        "category": semantics.map(|s| s.category).unwrap_or("other"),
        "summary": semantics.map(|s| s.summary).unwrap_or_default(),
        "support_status": support_status,
        "feature_gate": feature_gate,
        "in_v1_contract": in_contract,
        "has_typed_data_schema": has_payload_schema(name),
        "schema_id": has_payload_schema(name).then(|| payload_schema_id(name)),
        "supports_json": supports_json,
        "positional_args": positionals,
        "supported_flags": supported_flags,
        "ignored_or_compatibility_flags": ignored_list,
        "subcommands": subcommands,
    })
}

fn describe_nested_subcommand(cmd: &Command, ignored_set: &BTreeSet<&'static str>) -> Value {
    let mut positionals = Vec::new();
    let mut supported_flags = Vec::new();
    let mut supports_json = false;

    for arg in cmd.get_arguments() {
        if is_hidden_or_builtin(arg) {
            continue;
        }
        if arg.is_positional() {
            positionals.push(describe_positional(arg));
            continue;
        }
        let long_name = arg.get_long().map(|l| format!("--{l}"));
        if long_name.as_deref() == Some("--json") {
            supports_json = true;
        }
        if long_name
            .as_deref()
            .is_some_and(|flag| ignored_set.contains(flag))
        {
            continue;
        }
        supported_flags.push(describe_flag(arg));
    }

    let subcommands: Vec<Value> = cmd
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
        .map(|sub| describe_nested_subcommand(sub, ignored_set))
        .collect();

    if !subcommands.is_empty()
        && !supports_json
        && subcommands
            .iter()
            .any(|s| s.get("supports_json").and_then(Value::as_bool) == Some(true))
    {
        supports_json = true;
    }

    json!({
        "name": cmd.get_name(),
        "about": cmd.get_about().map(|s| s.to_string()),
        "supports_json": supports_json,
        "positional_args": positionals,
        "supported_flags": supported_flags,
        "subcommands": subcommands,
    })
}

fn is_hidden_or_builtin(arg: &Arg) -> bool {
    arg.is_hide_set() || matches!(arg.get_id().as_str(), "help" | "version")
}

fn describe_positional(arg: &Arg) -> Value {
    let value_names: Vec<String> = arg
        .get_value_names()
        .map(|names| names.iter().map(|n| n.to_string()).collect())
        .unwrap_or_default();
    json!({
        "id": arg.get_id().as_str(),
        "value_names": value_names,
        "required": arg.is_required_set(),
        "multiple": matches!(arg.get_action(), ArgAction::Append),
        "help": arg.get_help().map(|h| h.to_string()),
    })
}

fn describe_flag(arg: &Arg) -> Value {
    let takes_value = arg.get_action().takes_values();
    let value_names: Vec<String> = arg
        .get_value_names()
        .map(|names| names.iter().map(|n| n.to_string()).collect())
        .unwrap_or_default();
    let flag = arg
        .get_long()
        .map(|l| format!("--{l}"))
        .or_else(|| arg.get_short().map(|s| format!("-{s}")))
        .unwrap_or_else(|| arg.get_id().to_string());
    json!({
        "flag": flag,
        "short": arg.get_short().map(|c| format!("-{c}")),
        "takes_value": takes_value,
        "value_names": value_names,
        "multiple": matches!(arg.get_action(), ArgAction::Append | ArgAction::Count),
        "global": arg.is_global_set(),
        "required": arg.is_required_set(),
        "help": arg.get_help().map(|h| h.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_canonical_subcommand_has_semantics_and_matches_clap() {
        let root = canonical_clap_command();
        let clap_subs: BTreeSet<String> = root
            .get_subcommands()
            .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
            .map(|sub| sub.get_name().to_string())
            .collect();
        let canonical_set: BTreeSet<String> = CANONICAL_SUBCOMMANDS
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        assert_eq!(
            clap_subs, canonical_set,
            "canonical_clap_command subcommands must match CANONICAL_SUBCOMMANDS"
        );

        let semantic_set: BTreeSet<String> = COMMAND_SEMANTICS
            .iter()
            .map(|s| s.name.to_string())
            .collect();
        assert_eq!(
            semantic_set, canonical_set,
            "COMMAND_SEMANTICS must stay 1:1 with CANONICAL_SUBCOMMANDS"
        );
    }

    #[test]
    fn ignored_and_hidden_flags_are_never_in_supported_flags() {
        let doc = effective_capabilities_json(Some("command_surface"), Some("decomp"))
            .expect("decomp capabilities should build");
        let commands = doc["command_surface"]["commands"]
            .as_array()
            .expect("commands array");
        assert_eq!(commands.len(), 1);
        let decomp = &commands[0];
        let supported: Vec<&str> = decomp["supported_flags"]
            .as_array()
            .expect("supported_flags")
            .iter()
            .filter_map(|v| v["flag"].as_str())
            .collect();

        for forbidden in [
            "--compiler-id",
            "--profile",
            "--format",
            "--engine",
            "--layer",
        ] {
            assert!(
                !supported.contains(&forbidden),
                "decomp supported_flags must not advertise `{forbidden}`"
            );
        }

        let ignored: Vec<&str> = decomp["ignored_or_compatibility_flags"]
            .as_array()
            .expect("ignored_or_compatibility_flags")
            .iter()
            .filter_map(|v| v["flag"].as_str())
            .collect();
        for expected in ["--compiler-id", "--profile", "--format", "--engine"] {
            assert!(
                ignored.contains(&expected),
                "decomp ignored_or_compatibility_flags should disclose `{expected}`"
            );
        }
        assert!(
            !ignored.contains(&"--layer"),
            "hidden `--layer` stub must stay hidden"
        );
    }

    #[test]
    fn capabilities_topics_and_command_filters_work() {
        for &topic in CAPABILITY_TOPICS {
            let doc = effective_capabilities_json(Some(topic), None)
                .unwrap_or_else(|err| panic!("topic {topic} failed: {err}"));
            assert!(
                doc.get(topic).is_some(),
                "missing requested topic `{topic}`"
            );
            for &other in CAPABILITY_TOPICS {
                if other != topic {
                    assert!(
                        doc.get(other).is_none(),
                        "unrequested topic `{other}` leaked when filtering for `{topic}`"
                    );
                }
            }
        }

        let err = effective_capabilities_json(Some("nonexistent_topic"), None)
            .expect_err("unknown topic must error");
        assert!(err.to_string().contains("nonexistent_topic"));
    }
}
