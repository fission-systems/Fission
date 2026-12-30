//! `fission_cli schema`: machine-readable description of the contract.
//!
//! The generic envelope and the per-command payload contracts are versioned
//! separately. Publishing a schema for an existing payload preserves its version.

use super::CONTRACT_ID;
use super::capabilities::{CAPABILITY_TOPICS, effective_capabilities_json};
use super::errors::registry_json;
use crate::cli::args::{CANONICAL_SUBCOMMANDS, SchemaArgs};
use anyhow::{Result, bail};
use serde_json::{Value, json};

/// Commands the contract covers: everything except `schema`, which prints
/// its own documents, and `mcp`, whose stdout is a JSON-RPC stream. `skill`
/// is covered through `skill --install --json`; plain `skill` prints the
/// guide and, like any command without `--json`, is `json_required` under
/// the contract.
pub(super) fn contract_commands() -> Vec<&'static str> {
    CANONICAL_SUBCOMMANDS
        .iter()
        .copied()
        .filter(|name| !is_outside_contract(name))
        .collect()
}

/// The commands `--contract v1` does not wrap.
pub(super) fn is_outside_contract(name: &str) -> bool {
    matches!(name, "schema" | "mcp")
}

pub(super) fn has_payload_schema(command: &str) -> bool {
    payload_schema_text(command).is_some()
}

pub(super) fn payload_schema_id(command: &str) -> String {
    format!("https://fission.sh/schemas/cli-{command}-data.v1.schema.json")
}

fn payload_schema_text(command: &str) -> Option<&'static str> {
    let text = match command {
        "info" => include_str!("../../../../../docs/schemas/cli-info-data.v1.schema.json"),
        "list" => include_str!("../../../../../docs/schemas/cli-list-data.v1.schema.json"),
        "decomp" => include_str!("../../../../../docs/schemas/cli-decomp-data.v1.schema.json"),
        "decomp-dir" => {
            include_str!("../../../../../docs/schemas/cli-decomp-dir-data.v1.schema.json")
        }
        "xrefs" => include_str!("../../../../../docs/schemas/cli-xrefs-data.v1.schema.json"),
        "strings" => include_str!("../../../../../docs/schemas/cli-strings-data.v1.schema.json"),
        "disasm" => include_str!("../../../../../docs/schemas/cli-disasm-data.v1.schema.json"),
        "callgraph" => {
            include_str!("../../../../../docs/schemas/cli-callgraph-data.v1.schema.json")
        }
        "db" => include_str!("../../../../../docs/schemas/cli-db-data.v1.schema.json"),
        "verify" => include_str!("../../../../../docs/schemas/cli-verify-data.v1.schema.json"),
        "debug" => include_str!("../../../../../docs/schemas/cli-debug-data.v1.schema.json"),
        "hex" => include_str!("../../../../../docs/schemas/cli-hex-data.v1.schema.json"),
        "call" => include_str!("../../../../../docs/schemas/cli-call-data.v1.schema.json"),
        "identify" => include_str!("../../../../../docs/schemas/cli-identify-data.v1.schema.json"),
        "inventory" => {
            include_str!("../../../../../docs/schemas/cli-inventory-data.v1.schema.json")
        }
        "languages" => {
            include_str!("../../../../../docs/schemas/cli-languages-data.v1.schema.json")
        }
        "leads" => include_str!("../../../../../docs/schemas/cli-leads-data.v1.schema.json"),
        "model" => include_str!("../../../../../docs/schemas/cli-model-data.v1.schema.json"),
        "nir-stats" => {
            include_str!("../../../../../docs/schemas/cli-nir-stats-data.v1.schema.json")
        }
        "patch" => include_str!("../../../../../docs/schemas/cli-patch-data.v1.schema.json"),
        "pcode-stages" => {
            include_str!("../../../../../docs/schemas/cli-pcode-stages-data.v1.schema.json")
        }
        "pcode-topology" => {
            include_str!("../../../../../docs/schemas/cli-pcode-topology-data.v1.schema.json")
        }
        "raw-pcode" => {
            include_str!("../../../../../docs/schemas/cli-raw-pcode-data.v1.schema.json")
        }
        "resources" => {
            include_str!("../../../../../docs/schemas/cli-resources-data.v1.schema.json")
        }
        "sandbox" => include_str!("../../../../../docs/schemas/cli-sandbox-data.v1.schema.json"),
        "script" => include_str!("../../../../../docs/schemas/cli-script-data.v1.schema.json"),
        "search" => include_str!("../../../../../docs/schemas/cli-search-data.v1.schema.json"),
        "similar" => include_str!("../../../../../docs/schemas/cli-similar-data.v1.schema.json"),
        "api" => include_str!("../../../../../docs/schemas/cli-api-data.v1.schema.json"),
        "evidence" => include_str!("../../../../../docs/schemas/cli-evidence-data.v1.schema.json"),
        "fuzz" => include_str!("../../../../../docs/schemas/cli-fuzz-data.v1.schema.json"),
        "boot" => include_str!("../../../../../docs/schemas/cli-boot-data.v1.schema.json"),
        "types" => include_str!("../../../../../docs/schemas/cli-types-data.v1.schema.json"),
        "whatis" => include_str!("../../../../../docs/schemas/cli-whatis-data.v1.schema.json"),
        "skill" => include_str!("../../../../../docs/schemas/cli-skill-data.v1.schema.json"),
        "runtime" => include_str!("../../../../../docs/schemas/cli-runtime-data.v1.schema.json"),
        "compile" => include_str!("../../../../../docs/schemas/cli-compile-data.v1.schema.json"),
        _ => return None,
    };
    Some(text)
}

fn payload_schema(command: &str) -> Option<Value> {
    let text = payload_schema_text(command)?;
    let mut value: Value =
        serde_json::from_str(text).expect("committed payload schema is valid JSON");
    value
        .as_object_mut()
        .expect("payload schema is an object")
        .remove("$schema");
    Some(value)
}

pub(crate) fn envelope_schema(command: Option<&str>) -> Value {
    let command_property = match command {
        Some(name) => json!({ "const": name }),
        None => json!({ "type": "string" }),
    };
    let mut schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "fission_cli --contract v1 response envelope",
        "description": "One JSON document on stdout for every contract-mode invocation, success or failure.",
        "type": "object",
        "required": ["contract", "command", "ok", "warnings", "tool", "elapsed_ms"],
        "properties": {
            "contract": { "const": CONTRACT_ID },
            "command": command_property,
            "ok": { "type": "boolean" },
            "schema_version": {
                "type": "integer",
                "minimum": 1,
                "description": "Version of the `data` payload for this command."
            },
            "data": {
                "description": "The command's own JSON output, unchanged.",
                "x-data-schema": "untyped"
            },
            "summary": {
                "type": "object",
                "description": "Present for batch commands whose rows report per-item errors.",
                "required": ["total", "succeeded", "failed"],
                "properties": {
                    "total": { "type": "integer", "minimum": 0 },
                    "succeeded": { "type": "integer", "minimum": 0 },
                    "failed": { "type": "integer", "minimum": 0 }
                }
            },
            "warnings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["code", "message"],
                    "properties": {
                        "code": { "type": "string" },
                        "message": { "type": "string" }
                    }
                }
            },
            "error": {
                "type": "object",
                "required": ["code", "kind", "message", "retryable"],
                "properties": {
                    "code": { "type": "string", "description": "See `fission_cli schema --error-codes`." },
                    "kind": {
                        "enum": [
                            "failed", "usage", "input", "partial",
                            "timeout", "environment", "internal"
                        ]
                    },
                    "message": { "type": "string" },
                    "hint": { "type": "string" },
                    "retryable": { "type": "boolean" },
                    "context": { "type": "object" }
                }
            },
            "tool": {
                "type": "object",
                "required": ["name", "version"],
                "properties": {
                    "name": { "type": "string" },
                    "version": { "type": "string" },
                    "commit": { "type": ["string", "null"] }
                }
            },
            "elapsed_ms": { "type": "integer", "minimum": 0 }
        },
        "allOf": [
            {
                "if": { "properties": { "ok": { "const": true } }, "required": ["ok"] },
                "then": { "required": ["schema_version", "data"] }
            },
            {
                "if": { "properties": { "ok": { "const": false } }, "required": ["ok"] },
                "then": { "required": ["error"] }
            }
        ]
    });
    if let Some(payload) = command.and_then(payload_schema) {
        schema["properties"]["data"] = payload;
        schema["properties"]["schema_version"]["const"] = json!(1);
    }
    schema
}

fn commands_json() -> Value {
    json!({
        "contract": CONTRACT_ID,
        "commands": contract_commands(),
        "note": "typed_data_commands lists the commands whose v1 data schemas are available",
        "typed_data_commands": contract_commands().into_iter().filter(|name| has_payload_schema(name)).collect::<Vec<_>>(),
        "capabilities_query": "fission_cli schema --capabilities [--topic <TOPIC>] [COMMAND]",
        "topics": CAPABILITY_TOPICS,
    })
}

fn print_json(value: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

pub fn run_schema(args: &SchemaArgs) -> Result<()> {
    if args.list {
        return print_json(&commands_json());
    }
    if args.error_codes {
        return print_json(&registry_json());
    }
    if args.capabilities {
        return print_json(&effective_capabilities_json(
            args.topic.as_deref(),
            args.command.as_deref(),
        )?);
    }
    match args.command.as_deref() {
        None => print_json(&envelope_schema(None)),
        Some(name) if contract_commands().contains(&name) => {
            print_json(&envelope_schema(Some(name)))
        }
        Some(name) => bail!("unknown command {name:?}; see `fission_cli schema --list`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn committed(text: &str) -> String {
        text.replace("\r\n", "\n")
    }

    fn pretty(value: &Value) -> String {
        format!(
            "{}\n",
            serde_json::to_string_pretty(value).expect("serializes")
        )
    }

    #[test]
    fn envelope_schema_matches_the_committed_file() {
        let committed_text = committed(include_str!(
            "../../../../../docs/schemas/cli-envelope.v1.schema.json"
        ));
        assert_eq!(
            pretty(&envelope_schema(None)),
            committed_text,
            "regenerate with `fission_cli schema > docs/schemas/cli-envelope.v1.schema.json`"
        );
    }

    #[test]
    fn error_code_registry_matches_the_committed_file() {
        let committed_text = committed(include_str!(
            "../../../../../docs/schemas/cli-error-codes.v1.json"
        ));
        assert_eq!(
            pretty(&registry_json()),
            committed_text,
            "regenerate with `fission_cli schema --error-codes > docs/schemas/cli-error-codes.v1.json`"
        );
    }

    /// A payload schema is embedded under the envelope's `data`, so a `$ref`
    /// in it would resolve against the envelope, not against itself.
    #[test]
    fn payload_schemas_are_self_contained() {
        for command in contract_commands() {
            let Some(schema) = payload_schema(command) else {
                continue;
            };
            let text = schema.to_string();
            assert!(
                !text.contains("\"$ref\""),
                "{command}: payload schema uses $ref"
            );
            assert!(
                !text.contains("\"$defs\""),
                "{command}: payload schema uses $defs"
            );
        }
    }

    #[test]
    fn command_schema_pins_the_command_name() {
        let schema = envelope_schema(Some("decomp"));
        assert_eq!(schema["properties"]["command"]["const"], "decomp");
        assert!(!contract_commands().contains(&"schema"));
    }
}
