//! P-code+ P0-1: inventory of compiled SLA userops and reviewed backend evidence.
//! Run from a clean checkout. Does not execute guest instructions or infer semantics from names.

use anyhow::{bail, ensure, Context, Result};
use fission_core::architecture::BinaryLoadSpec;
use fission_pcode_ir::{BackendIntrinsicCapabilities, SemanticBackend};
use fission_sleigh::runtime::{intrinsic_registry_for_language, try_userop_map_for_load_spec};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

#[derive(Deserialize)]
struct Manifest {
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    processor: String,
    entry_id: String,
    language_ids: Vec<String>,
    #[serde(default)]
    language_aliases: Vec<String>,
    runtime_status: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    language_id: String,
    processor: String,
    entry: String,
    spec_version: String,
    userop_id: u32,
    userop_name: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Full,
    Partial,
    ZeroFallback,
    Unsupported,
    Unknown,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Capability {
    status: Status,
    // Presence is independent of correctness. None means not investigated.
    handler_present: Option<bool>,
    evidence: Vec<String>,
    limitations: Vec<String>,
}

impl Capability {
    fn unknown() -> Self {
        Self {
            status: Status::Unknown,
            handler_present: None,
            evidence: Vec::new(),
            limitations: Vec::new(),
        }
    }

    fn validate(&self, concrete: bool) -> Result<()> {
        ensure!(
            concrete || self.status != Status::ZeroFallback,
            "zero_fallback is a concrete backend classification"
        );
        ensure!(
            self.status == Status::Unknown && self.handler_present.is_none()
                || !self.evidence.is_empty() && self.evidence.iter().all(|s| !s.trim().is_empty()),
            "a capability or handler claim requires evidence"
        );
        ensure!(
            !matches!(self.status, Status::Full | Status::Partial)
                || self.handler_present == Some(true),
            "full/partial requires a handler"
        );
        ensure!(
            self.status != Status::Partial || !self.limitations.is_empty(),
            "partial requires an explicit limitation"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewedEvidence {
    revision: String,
    observations: Vec<Observation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    key: Key,
    concrete: Capability,
    symbolic: Capability,
    abstract_backend: Capability,
    caqp_scope: String,
}

fn git(args: &[&str]) -> Result<String> {
    let output = Command::new("git").args(args).output()?;
    ensure!(output.status.success(), "git command failed: {args:?}");
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn main() -> Result<()> {
    let mut selected = BTreeSet::new();
    let mut evidence_path = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--language" => {
                selected.insert(
                    args.next()
                        .context("--language needs an exact Language ID")?,
                );
            }
            "--evidence" => {
                ensure!(evidence_path.is_none(), "duplicate --evidence");
                evidence_path = Some(args.next().context("--evidence needs a JSON file")?);
            }
            _ => bail!("unknown argument: {arg}"),
        }
    }

    ensure!(
        git(&["status", "--porcelain", "--untracked-files=no"])?.is_empty(),
        "audit requires a clean tracked checkout"
    );
    let revision = git(&["rev-parse", "HEAD"])?;
    for var in ["FISSION_SLEIGH_SPEC_DIR", "FISSION_RESOURCE_ROOT"] {
        ensure!(
            std::env::var_os(var).is_none(),
            "unset {var} for a canonical audit"
        );
    }
    let manifest_bytes = fission_sleigh_specs::files()?
        .into_iter()
        .find(|(path, _)| path == "ghidra_language_manifest.json")
        .context("embedded manifest missing")?
        .1;
    let manifest: Manifest = serde_json::from_slice(&manifest_bytes)?;
    let mut languages = BTreeMap::new();
    let mut aliases = BTreeSet::new();
    let mut processors = BTreeSet::new();
    let mut entries = BTreeSet::new();
    for entry in &manifest.entries {
        processors.insert(&entry.processor);
        ensure!(
            entries.insert((&entry.processor, &entry.entry_id)),
            "duplicate manifest entry"
        );
        aliases.extend(entry.language_aliases.iter());
        for id in &entry.language_ids {
            ensure!(
                languages.insert(id.clone(), entry).is_none(),
                "ambiguous canonical language: {id}"
            );
        }
    }
    let folded: BTreeSet<_> = languages.keys().map(|id| id.to_ascii_lowercase()).collect();
    ensure!(
        folded.len() == languages.len(),
        "case-insensitive Language ID collision"
    );
    for id in &selected {
        ensure!(
            languages.contains_key(id),
            "unknown canonical language: {id}"
        );
    }

    let mut observations = BTreeMap::new();
    if let Some(path) = evidence_path {
        let evidence: ReviewedEvidence = serde_json::from_slice(&std::fs::read(path)?)?;
        ensure!(evidence.revision == revision, "evidence revision mismatch");
        for obs in evidence.observations {
            obs.concrete.validate(true)?;
            obs.symbolic.validate(false)?;
            obs.abstract_backend.validate(false)?;
            ensure!(
                matches!(obs.caqp_scope.as_str(), "row" | "entry" | "profile"),
                "invalid CAQP scope"
            );
            let key = obs.key.clone();
            ensure!(
                observations.insert(key, obs).is_none(),
                "duplicate evidence key"
            );
        }
    }

    let capabilities = BackendIntrinsicCapabilities::new();
    let mut inventory = Vec::new();
    let mut rows = Vec::new();
    let mut errors = 0usize;
    let mut declared = 0usize;
    let mut matched_observations = 0usize;
    for (language_id, entry) in &languages {
        if !selected.is_empty() && !selected.contains(language_id) {
            continue;
        }
        let entry_key = format!("{}/{}", entry.processor, entry.entry_id);
        let digest = fission_sleigh_specs::pinned_digests().get(&entry_key);
        let mut item = json!({
            "language_id": language_id,
            "processor": entry.processor,
            "entry": entry.entry_id,
            "runtime_status": entry.runtime_status,
            "pinned_digest": digest,
        });
        if digest.is_none() {
            item["table_status"] = json!("no_compiled_digest");
            item["userop_count"] = Value::Null;
            inventory.push(item);
            continue;
        }

        let spec = BinaryLoadSpec::new("raw", 0, language_id.as_str(), "default", "userop-audit");
        let table = try_userop_map_for_load_spec(&spec);
        let userops = match table {
            Ok(Some(table)) => table,
            other => {
                errors += 1;
                item["table_status"] = json!("unavailable");
                item["error"] = json!(format!("{other:?}"));
                item["userop_count"] = Value::Null;
                inventory.push(item);
                continue;
            }
        };
        let Some(registry) =
            intrinsic_registry_for_language(language_id, SemanticBackend::Concrete, &capabilities)
        else {
            errors += 1;
            item["table_status"] = json!("registry_unavailable");
            item["userop_count"] = json!(userops.len());
            inventory.push(item);
            continue;
        };
        item["table_status"] = json!("extracted");
        item["userop_count"] = json!(userops.len());
        item["spec_version"] = json!(registry.scope().spec_version);
        inventory.push(item);

        for (userop_id, userop_name) in userops {
            let key = Key {
                language_id: language_id.clone(),
                processor: entry.processor.clone(),
                entry: entry.entry_id.clone(),
                spec_version: registry.scope().spec_version.clone(),
                userop_id,
                userop_name,
            };
            let decl = registry.declaration(userop_id);
            declared += usize::from(decl.is_some());
            let obs = observations.remove(&key);
            matched_observations += usize::from(obs.is_some());
            let (concrete, symbolic, abstract_backend, scope) = match obs {
                Some(obs) => (
                    obs.concrete,
                    obs.symbolic,
                    obs.abstract_backend,
                    Some(obs.caqp_scope),
                ),
                None => (
                    Capability::unknown(),
                    Capability::unknown(),
                    Capability::unknown(),
                    None,
                ),
            };
            rows.push(json!({
                "revision": revision,
                "key": key,
                "operand_signature": decl.map(|d| &d.signature),
                "effect_contract": decl.map(|d| &d.effects),
                "declaration_source": decl.map(|_| "fission-sleigh/src/runtime/intrinsics.rs"),
                "semantic_provenance": decl.map(|d| &d.provenance),
                "registry_availability_without_backend_claims": decl.map(|d| &d.availability),
                "sla_table_present": true,
                "registry_opaque_if_undeclared": decl.is_none(),
                "backend": {"concrete": concrete, "symbolic": symbolic, "abstract": abstract_backend},
                "caqp_scope": scope,
            }));
        }
    }

    ensure!(
        observations.is_empty(),
        "evidence contains unmatched/stale/unselected keys"
    );
    let report = json!({
        "schema_version": 1,
        "revision": revision,
        "scope": if selected.is_empty() { "all_canonical_languages" } else { "selected_languages" },
        "manifest": {
            "processors": processors.len(), "entries": entries.len(),
            "canonical_language_ids": languages.len(), "distinct_aliases": aliases.len(),
            "compiled_digest_entries": fission_sleigh_specs::pinned_digests().len(),
        },
        "summary": {
            "selected_language_count": inventory.len(),
            "table_errors": errors,
            "userop_rows": rows.len(),
            "typed_declarations": declared,
            "undeclared_userops": rows.len() - declared,
            "reviewed_observations": matched_observations,
            "unreviewed_observations": rows.len() - matched_observations,
        },
        "languages": inventory,
        "userops": rows,
        "limitations": [
            "SLA table presence does not prove an emitted call site or a backend handler",
            "registry availability is queried with no verified backend claims",
            "backend observations are reviewed evidence, not proofs generated by this tool",
            "no observation means unknown, not unsupported or zero_fallback",
        ],
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    ensure!(
        errors == 0,
        "one or more pinned SLA tables could not be audited"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_is_not_an_implementation_claim() {
        assert!(Capability::unknown().validate(true).is_ok());
        let mut capability = Capability::unknown();
        capability.status = Status::Full;
        assert!(capability.validate(true).is_err());
        capability.handler_present = Some(true);
        capability
            .evidence
            .push("independent reviewed oracle".into());
        assert!(capability.validate(true).is_ok());
    }

    #[test]
    fn partial_and_zero_fallback_require_evidence_and_scope() {
        let mut capability = Capability::unknown();
        capability.status = Status::Partial;
        capability.handler_present = Some(true);
        capability.evidence.push("handler path".into());
        assert!(capability.validate(true).is_err());
        capability.limitations.push("only one width".into());
        assert!(capability.validate(true).is_ok());
        capability.status = Status::ZeroFallback;
        assert!(capability.validate(true).is_ok());
        assert!(capability.validate(false).is_err());
    }
}
