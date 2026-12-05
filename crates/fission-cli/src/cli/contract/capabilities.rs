//! Machine-discoverable effective capability catalog for `fission_cli schema --capabilities`.
//!
//! Derives command syntax, arguments, and flags directly from the live `clap`
//! definition (`canonical_clap_command()`), combines them with compile-time
//! feature gates, build identity, and local runtime resource status, and
//! keeps hidden or compatibility-only ignored flags out of advertised support.

use super::CONTRACT_ID;
use super::ERROR_CODES;
use super::schema::{contract_commands, has_payload_schema, payload_schema_id};
use crate::cli::args::ignored_flags::{IgnoredFlag, ignored_flags_for};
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

/// What clap cannot express about a command. The summary, arguments and flags
/// come from the live clap definition; the ignored-flag list from the table
/// the runtime warnings also read (`args::ignored_flags`).
#[derive(Clone, Copy)]
struct CommandSemantics {
    name: &'static str,
    category: &'static str,
    /// What running the command can do beyond printing: `read` the binary or
    /// resources, `execute` the binary's code (emulated, or under the native
    /// debugger), `write` a file or the analysis database.
    effects: &'static [&'static str],
    feature_gate: Option<&'static str>,
}

const COMMAND_SEMANTICS: &[CommandSemantics] = &[
    CommandSemantics {
        name: "info",
        category: "analysis",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "list",
        category: "analysis",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "disasm",
        category: "disassembly",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "raw-pcode",
        category: "disassembly",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "pcode-stages",
        category: "decompilation",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "nir-stats",
        category: "decompilation",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "pcode-topology",
        category: "decompilation",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "decomp",
        category: "decompilation",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "strings",
        category: "analysis",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "hex",
        category: "analysis",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "search",
        category: "analysis",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "patch",
        category: "analysis",
        effects: &["read", "write"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "xrefs",
        category: "analysis",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "callgraph",
        category: "analysis",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "leads",
        category: "analysis",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "identify",
        category: "analysis",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "similar",
        category: "analysis",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "inventory",
        category: "analysis",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "resources",
        category: "resources",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "script",
        category: "scripting",
        effects: &["read", "execute"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "sandbox",
        category: "debugging",
        effects: &["read", "execute", "write"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "verify",
        category: "verification",
        effects: &["read", "execute"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "debug",
        category: "debugging",
        effects: &["read", "execute"],
        feature_gate: Some("debugger"),
    },
    CommandSemantics {
        name: "db",
        category: "project",
        effects: &["read", "write"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "schema",
        category: "contract",
        effects: &[],
        feature_gate: None,
    },
    CommandSemantics {
        name: "skill",
        category: "knowledge",
        effects: &[],
        feature_gate: None,
    },
    CommandSemantics {
        name: "mcp",
        category: "contract",
        effects: &["read", "execute"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "languages",
        category: "resources",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "call",
        category: "debugging",
        effects: &["read", "execute"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "fuzz",
        category: "verification",
        effects: &["read", "execute", "write"],
        feature_gate: Some("fuzz"),
    },
    CommandSemantics {
        name: "quotient",
        category: "verification",
        effects: &["read", "execute"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "evidence",
        category: "project",
        effects: &["read", "write"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "fid",
        category: "resources",
        effects: &["read", "write"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "types",
        category: "knowledge",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "whatis",
        category: "analysis",
        effects: &["read"],
        feature_gate: None,
    },
    CommandSemantics {
        name: "api",
        category: "knowledge",
        effects: &["read"],
        feature_gate: None,
    },
];

fn find_semantics(name: &str) -> Option<&'static CommandSemantics> {
    COMMAND_SEMANTICS.iter().find(|entry| entry.name == name)
}

fn feature_enabled(name: &str) -> bool {
    match name {
        "debugger" => cfg!(feature = "debugger"),
        // A default feature, so it is enabled in every default build, but it
        // compiles the Win32 debugger only on Windows: report whether this
        // binary has it, not whether Cargo turned the flag on.
        "windows_native_debugger" => cfg!(all(feature = "windows_native_debugger", windows)),
        "allocator-mimalloc" => cfg!(feature = "allocator-mimalloc"),
        "allocator-jemallocator" => cfg!(feature = "allocator-jemallocator"),
        "sentry" => cfg!(feature = "sentry"),
        "fuzz" => cfg!(feature = "fuzz"),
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
            "fuzz": feature_enabled("fuzz"),
        },
        "debugger_session_support": {
            "emulated": feature_enabled("debugger"),
            "native_windows": feature_enabled("windows_native_debugger"),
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
        "required_resources": snap.required_resources,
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

fn ignored_flag_json(entry: &IgnoredFlag) -> Value {
    json!({
        "flag": entry.flag,
        "scope": entry.scope,
        "status": "ignored_with_warning",
        "reason": entry.reason,
    })
}

fn ignored_flags_json(command_filter: Option<&str>) -> Value {
    let entries: Vec<Value> = CANONICAL_SUBCOMMANDS
        .iter()
        .copied()
        .filter(|name| command_filter.is_none_or(|target| target == *name))
        .filter_map(|name| {
            let ignored = ignored_flags_for(name);
            if ignored.is_empty() {
                return None;
            }
            Some(json!({
                "command": name,
                "flags": ignored.iter().map(ignored_flag_json).collect::<Vec<_>>(),
            }))
        })
        .collect();

    Value::Array(entries)
}

fn describe_command(cmd: &Command, name: &str) -> Value {
    let semantics = find_semantics(name);
    let ignored = ignored_flags_for(name);
    let ignored_set: BTreeSet<&'static str> = ignored.iter().map(|f| f.flag).collect();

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

    let in_contract = !matches!(name, "schema" | "skill" | "mcp");
    let feature_gate = semantics.and_then(|s| s.feature_gate);
    // Clap's own help marks a command experimental; read it from there so the
    // catalog cannot call it supported.
    let experimental = cmd
        .get_about()
        .is_some_and(|about| about.to_string().contains("(experimental)"));
    let support_status = match feature_gate {
        Some(feat) if !feature_enabled(feat) => "disabled_by_feature",
        _ if name == "debug" => "conditional",
        _ if experimental => "experimental",
        _ => "supported",
    };

    let ignored_list: Vec<Value> = ignored.iter().map(ignored_flag_json).collect();

    json!({
        "name": name,
        "category": semantics.map(|s| s.category).unwrap_or("other"),
        "summary": cmd.get_about().map(|about| about.to_string()).unwrap_or_default(),
        "effects": semantics.map(|s| s.effects).unwrap_or_default(),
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

    /// A summary the catalog writes by hand can drift from, or contradict, what
    /// `--help` says; it is read from clap, and this keeps it that way.
    #[test]
    fn catalog_summaries_are_clap_about() {
        let root = canonical_clap_command();
        let doc = effective_capabilities_json(Some("command_surface"), None).expect("catalog");
        let commands = doc["command_surface"]["commands"]
            .as_array()
            .expect("commands");
        assert_eq!(commands.len(), CANONICAL_SUBCOMMANDS.len());
        for entry in commands {
            let name = entry["name"].as_str().expect("name");
            let about = root
                .get_subcommands()
                .find(|sub| sub.get_name() == name)
                .and_then(|sub| sub.get_about())
                .unwrap_or_else(|| panic!("`{name}` has no clap about"))
                .to_string();
            assert!(!about.is_empty(), "`{name}` about is empty");
            assert_eq!(entry["summary"].as_str(), Some(about.as_str()), "{name}");
        }
    }

    #[test]
    fn effects_and_support_status_match_what_the_commands_do() {
        let doc = effective_capabilities_json(Some("command_surface"), None).expect("catalog");
        let by_name = |name: &str| {
            doc["command_surface"]["commands"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"] == name)
                .unwrap_or_else(|| panic!("no `{name}`"))
                .clone()
        };
        let effects = |name: &str| -> Vec<String> {
            by_name(name)["effects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        };
        // `call` runs the function in the emulator; it does not inspect signatures.
        assert!(effects("call").contains(&"execute".to_string()));
        assert!(effects("quotient").contains(&"execute".to_string()));
        assert!(effects("patch").contains(&"write".to_string()));
        assert!(effects("db").contains(&"write".to_string()));
        assert!(!effects("decomp").contains(&"execute".to_string()));
        // clap marks `quotient` experimental; the catalog must not say supported.
        assert_eq!(by_name("quotient")["support_status"], "experimental");
        assert_eq!(by_name("decomp")["support_status"], "supported");
        // Every effect is one of the three the contract names.
        for name in CANONICAL_SUBCOMMANDS {
            for effect in effects(name) {
                assert!(
                    ["read", "execute", "write"].contains(&effect.as_str()),
                    "`{name}` has unknown effect `{effect}`"
                );
            }
        }
    }

    /// The catalog's ignored-flag list and the warnings the parser prints read
    /// one table; this parses a real command line per subcommand, passing every
    /// flag that could be ignored, and checks they name the same flags.
    #[test]
    fn catalog_ignored_flags_match_runtime_warnings() {
        use crate::cli::args::runtime_ignored_flags_for_test;

        let globals = [
            "--library-path",
            "libs",
            "--language",
            "x86:LE:64:default",
            "--arch",
            "x86_64",
            "--member",
            "m",
            "--db",
            "p.db",
            "--no-db",
            "--base",
            "0x1000",
            "--entry",
            "0x1000",
        ];
        let local = [
            "--compiler-id",
            "gcc",
            "--profile",
            "p",
            "--format",
            "f",
            "--engine",
            "e",
        ];
        let doc = effective_capabilities_json(Some("ignored_flags"), None).expect("catalog");
        let catalog_for = |name: &str| -> BTreeSet<String> {
            doc["ignored_flags"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["command"] == name)
                .flat_map(|e| e["flags"].as_array().unwrap().iter())
                .map(|f| f["flag"].as_str().unwrap().to_string())
                .collect()
        };
        for &name in CANONICAL_SUBCOMMANDS {
            let own: &[&str] = match name {
                "decomp" => &local,
                // `inventory` subcommands parse only `--compiler-id` and `--profile`.
                "inventory" => &local[..4],
                _ => &[],
            };
            let runtime = runtime_ignored_flags_for_test(name, &globals, own);
            assert_eq!(
                runtime,
                catalog_for(name),
                "`{name}`: runtime warnings and catalog disagree"
            );
        }
    }
}
