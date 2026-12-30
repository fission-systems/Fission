//! P-code+ P0-1C: concrete backend capability mapping for statically
//! referenced UserOps.
//!
//! This tool consumes the P0-1B CALLOTHER reference report and classifies each
//! statically referenced UserOp row against Fission's existing concrete
//! dispatch paths: interpreter special cases, vector handler contracts,
//! processor userops, OS-layer userops, and the default zero fallback. It does
//! not execute guest code, infer runtime observation, or introduce a new
//! registry. Unmatched names are reported as explicit `zero_fallback` rows.

use anyhow::{Context, Result, bail, ensure};
use fission_core::architecture::BinaryLoadSpec;
use fission_emulator::arch::ArchInfo;
use fission_emulator::arch::vector::{VectorIsa, describe_vector_op, is_known_vector_userop};
use fission_emulator::os::env::{ProcessorUserop, classify_processor_userop, is_syscall_userop};
use fission_emulator::os::linux::syscall_conv::SyscallAbi;
use fission_pcode_ir::BackendIntrinsicCapabilities;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::process::Command;

const ENVIRONMENTS: [&str; 3] = ["linux", "windows", "bare_metal"];
const VECTOR_OUTPUT_SIZES: [usize; 7] = [1, 2, 4, 8, 16, 32, 64];
const VERIFICATION_STATUS_UNVERIFIED: &str = "unverified";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
struct ManifestSummary {
    processors: usize,
    entries: usize,
    canonical_language_ids: usize,
    compiled_digest_entries: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ReferenceKey {
    language_id: String,
    processor: String,
    entry: String,
    spec_version: String,
    userop_id: u32,
}

#[derive(Deserialize)]
struct InputStaticReference {
    referenced: bool,
    site_count: usize,
    constructor_count: usize,
}

#[derive(Deserialize)]
struct InputRow {
    key: ReferenceKey,
    #[serde(default)]
    table_userop_name: Option<String>,
    #[serde(default)]
    table_registered: bool,
    #[serde(default)]
    typed_declaration: bool,
    static_reference: InputStaticReference,
}

#[derive(Deserialize)]
struct InputSummary {
    selected_language_count: usize,
    table_extracted_languages: usize,
    no_pinned_digest_languages: usize,
    table_errors: usize,
    languages_with_callother_references: usize,
    userop_rows: usize,
    table_registered_rows: usize,
    static_referenced_rows: usize,
    both_table_and_referenced_rows: usize,
    table_only_rows: usize,
    referenced_only_rows: usize,
    static_reference_site_count: usize,
    unresolved_callother_ops: usize,
}

#[derive(Deserialize)]
struct InputLanguage {
    language_id: String,
    processor: String,
    entry: String,
    runtime_status: String,
    sla_status: String,
    #[serde(default)]
    spec_version: Option<String>,
}

#[derive(Deserialize)]
struct ReferencesReport {
    schema_version: u32,
    revision: String,
    scope: String,
    manifest: ManifestSummary,
    summary: InputSummary,
    languages: Vec<InputLanguage>,
    userops: Vec<InputRow>,
}

struct InputIntegrity {
    input_digest_sha256: String,
    input_revision: String,
    input_scope: String,
    input_language_count: usize,
    input_row_count: usize,
    verified_sla_fingerprints: usize,
    no_pinned_digest_languages: usize,
    table_extracted_languages: usize,
    table_ids_verified: usize,
    rows_verified_against_sla: usize,
    typed_declaration_rows_verified: usize,
    table_errors: usize,
    unresolved_callother_ops: usize,
}

fn audit_load_spec(language_id: &str) -> BinaryLoadSpec {
    BinaryLoadSpec::new(
        "raw",
        0,
        language_id,
        "default",
        "pcode-plus-concrete-capability-audit",
    )
}

#[derive(Clone)]
struct EnvCapability {
    status: &'static str,
    verification_status: &'static str,
    handler_present: bool,
    fallback_reachability: &'static str,
    paths: Vec<&'static str>,
    conditions: Vec<&'static str>,
    limitations: Vec<String>,
    evidence: Vec<&'static str>,
}

impl EnvCapability {
    fn zero_fallback(env: &str) -> Self {
        let (paths, limitations, evidence) = match env {
            "linux" => (
                vec![
                    "interpreter.call_other.default_zero",
                    "linux.dispatch_userop.unhandled",
                ],
                vec![
                    "no Linux handler matched; dispatch logs unhandled and leaves callother_result at zero",
                    "unhandled_userops metric is incremented",
                ],
                vec![
                    "crates/fission-emulator/src/interp.rs",
                    "crates/fission-emulator/src/os/linux/mod.rs",
                ],
            ),
            "windows" => (
                vec![
                    "interpreter.call_other.default_zero",
                    "windows.dispatch_userop.unhandled",
                ],
                vec![
                    "no Windows handler matched; dispatch leaves callother_result at zero",
                    "unhandled_userops metric is incremented",
                ],
                vec![
                    "crates/fission-emulator/src/interp.rs",
                    "crates/fission-emulator/src/os/windows/hle/dispatch.rs",
                ],
            ),
            _ => (
                vec![
                    "interpreter.call_other.default_zero",
                    "os.default_trait.dispatch_userop",
                ],
                vec![
                    "bare-metal uses the default OsEnvironment::dispatch_userop path",
                    "default dispatch warns, records unhandled_userops, and treats the op as a no-op returning zero",
                ],
                vec![
                    "crates/fission-emulator/src/interp.rs",
                    "crates/fission-emulator/src/os/env.rs",
                ],
            ),
        };
        Self {
            status: "zero_fallback",
            verification_status: VERIFICATION_STATUS_UNVERIFIED,
            handler_present: false,
            fallback_reachability: "proven",
            paths,
            conditions: vec!["no concrete handler matches this userop name in this environment"],
            limitations: limitations.into_iter().map(str::to_owned).collect(),
            evidence,
        }
    }

    fn zero_fallback_with_reason(env: &str, reason: impl Into<String>) -> Self {
        let mut capability = Self::zero_fallback(env);
        capability.limitations.push(reason.into());
        capability
    }
}

struct RowCapability {
    status: &'static str,
    handler_present: bool,
    fallback_reachability: &'static str,
    supported_domain: Value,
    environments: BTreeMap<&'static str, EnvCapability>,
    paths: Vec<&'static str>,
    conditions: Vec<&'static str>,
    evidence: Vec<&'static str>,
    limitations: Vec<String>,
}

#[derive(Deserialize)]
struct EmbeddedManifest {
    entries: Vec<EmbeddedManifestEntry>,
}

#[derive(Deserialize)]
struct EmbeddedManifestEntry {
    processor: String,
    entry_id: String,
    runtime_status: String,
    language_ids: Vec<String>,
}

fn git(args: &[&str]) -> Result<String> {
    let output = Command::new("git").args(args).output()?;
    ensure!(output.status.success(), "git command failed: {args:?}");
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn validate_references_input(
    input: &ReferencesReport,
    input_bytes: &[u8],
) -> Result<InputIntegrity> {
    ensure!(
        input.schema_version == 1,
        "unsupported P0-1B schema_version {}",
        input.schema_version
    );
    ensure!(
        !input.revision.is_empty(),
        "P0-1B report has empty revision"
    );
    ensure!(
        matches!(
            input.scope.as_str(),
            "all_canonical_languages" | "selected_languages"
        ),
        "unsupported P0-1B scope: {}",
        input.scope
    );
    ensure!(!input.userops.is_empty(), "P0-1B report has no userop rows");
    let input_digest_sha256 = fission_util::hex::to_hex(&fission_util::sha256::sha256(input_bytes));

    let manifest_bytes = fission_sleigh_specs::files()?
        .into_iter()
        .find(|(path, _)| path == "ghidra_language_manifest.json")
        .context("embedded ghidra_language_manifest.json missing")?
        .1;
    let manifest: EmbeddedManifest =
        serde_json::from_slice(&manifest_bytes).context("parse embedded language manifest")?;
    let mut processors = BTreeSet::new();
    let mut entries = BTreeSet::new();
    let mut expected_languages: BTreeMap<String, (String, String, String)> = BTreeMap::new();
    for entry in &manifest.entries {
        processors.insert(entry.processor.clone());
        ensure!(
            entries.insert((entry.processor.clone(), entry.entry_id.clone())),
            "duplicate embedded manifest entry: {}/{}",
            entry.processor,
            entry.entry_id
        );
        for language_id in &entry.language_ids {
            ensure!(
                expected_languages
                    .insert(
                        language_id.clone(),
                        (
                            entry.processor.clone(),
                            entry.entry_id.clone(),
                            entry.runtime_status.clone(),
                        ),
                    )
                    .is_none(),
                "ambiguous canonical language in embedded manifest: {language_id}"
            );
        }
    }
    let pinned_digests = fission_sleigh_specs::pinned_digests();
    let current_manifest = ManifestSummary {
        processors: processors.len(),
        entries: entries.len(),
        canonical_language_ids: expected_languages.len(),
        compiled_digest_entries: pinned_digests.len(),
    };
    ensure!(
        input.manifest == current_manifest,
        "P0-1B manifest summary mismatch: input {:?}, current {:?}",
        input.manifest,
        current_manifest
    );

    let mut language_by_id: BTreeMap<&str, &InputLanguage> = BTreeMap::new();
    let mut extracted_languages = 0usize;
    let mut no_pinned_digest_languages = 0usize;
    let mut verified_sla_fingerprints = 0usize;
    for language in &input.languages {
        ensure!(
            language_by_id
                .insert(language.language_id.as_str(), language)
                .is_none(),
            "duplicate input language row: {}",
            language.language_id
        );
        let (processor, entry, runtime_status) = expected_languages
            .get(&language.language_id)
            .with_context(|| {
                format!(
                    "input language is not in the embedded manifest: {}",
                    language.language_id
                )
            })?;
        ensure!(
            language.processor == *processor,
            "input processor mismatch for {}: input `{}`, manifest `{}`",
            language.language_id,
            language.processor,
            processor
        );
        ensure!(
            language.entry == *entry,
            "input entry mismatch for {}: input `{}`, manifest `{}`",
            language.language_id,
            language.entry,
            entry
        );
        ensure!(
            language.runtime_status == *runtime_status,
            "input runtime_status mismatch for {}: input `{}`, manifest `{}`",
            language.language_id,
            language.runtime_status,
            runtime_status
        );
        let entry_key = format!("{}/{}", language.processor, language.entry);
        let has_pinned_digest = pinned_digests.contains_key(&entry_key);
        match language.sla_status.as_str() {
            "extracted" => {
                ensure!(
                    has_pinned_digest,
                    "input marks {} extracted but `{entry_key}` has no pinned digest in this checkout",
                    language.language_id
                );
                let expected_spec_version =
                    language.spec_version.as_deref().with_context(|| {
                        format!(
                            "extracted input language {} has no spec_version",
                            language.language_id
                        )
                    })?;
                ensure!(
                    !expected_spec_version.is_empty(),
                    "extracted input language {} has empty spec_version",
                    language.language_id
                );
                let load_spec = audit_load_spec(&language.language_id);
                let current_spec_version =
                    fission_sleigh::runtime::sla_spec_version_for_load_spec(&load_spec)
                        .with_context(|| {
                            format!(
                                "resolve current SLA fingerprint for {}",
                                language.language_id
                            )
                        })?;
                ensure!(
                    current_spec_version == expected_spec_version,
                    "SLA fingerprint mismatch for {}: input `{expected_spec_version}`, current `{current_spec_version}`",
                    language.language_id
                );
                extracted_languages += 1;
                verified_sla_fingerprints += 1;
            }
            "no_pinned_digest" => {
                ensure!(
                    !has_pinned_digest,
                    "input marks {} no_pinned_digest but `{entry_key}` has a pinned digest in this checkout",
                    language.language_id
                );
                ensure!(
                    language.spec_version.is_none(),
                    "no_pinned_digest input language {} unexpectedly has spec_version",
                    language.language_id
                );
                no_pinned_digest_languages += 1;
            }
            other => bail!(
                "unsupported sla_status `{other}` for input language {}",
                language.language_id
            ),
        }
    }
    match input.scope.as_str() {
        "all_canonical_languages" => ensure!(
            language_by_id.len() == expected_languages.len()
                && expected_languages
                    .keys()
                    .all(|language_id| language_by_id.contains_key(language_id.as_str())),
            "all_canonical_languages input does not match the current manifest Language ID set"
        ),
        "selected_languages" => ensure!(
            !language_by_id.is_empty(),
            "selected_languages input has no language rows"
        ),
        _ => unreachable!("scope validated above"),
    }

    ensure!(
        input.summary.selected_language_count == input.languages.len(),
        "P0-1B summary selected_language_count mismatch: {} vs {}",
        input.summary.selected_language_count,
        input.languages.len()
    );
    ensure!(
        input.summary.table_extracted_languages == extracted_languages,
        "P0-1B summary table_extracted_languages mismatch: {} vs {}",
        input.summary.table_extracted_languages,
        extracted_languages
    );
    ensure!(
        input.summary.no_pinned_digest_languages == no_pinned_digest_languages,
        "P0-1B summary no_pinned_digest_languages mismatch: {} vs {}",
        input.summary.no_pinned_digest_languages,
        no_pinned_digest_languages
    );
    ensure!(
        input.summary.table_errors == 0,
        "P0-1B report has {} table errors",
        input.summary.table_errors
    );
    ensure!(
        input.summary.unresolved_callother_ops == 0,
        "P0-1B report has {} unresolved CALLOTHER operands",
        input.summary.unresolved_callother_ops
    );
    let total_rows = input.userops.len();
    let mut rows_by_language: BTreeMap<&str, Vec<&InputRow>> = BTreeMap::new();
    let mut seen_keys = BTreeSet::new();
    let mut referenced_rows = 0usize;
    let mut table_registered_rows = 0usize;
    let mut both_table_and_referenced_rows = 0usize;
    let mut table_only_rows = 0usize;
    let mut referenced_only_rows = 0usize;
    let mut static_reference_site_count = 0usize;
    for row in &input.userops {
        let language = language_by_id
            .get(row.key.language_id.as_str())
            .with_context(|| {
                format!(
                    "P0-1B row references a language missing from its language list: {}",
                    row.key.language_id
                )
            })?;
        ensure!(
            row.key.processor == language.processor,
            "P0-1B row processor mismatch for {} userop {}",
            row.key.language_id,
            row.key.userop_id
        );
        ensure!(
            row.key.entry == language.entry,
            "P0-1B row entry mismatch for {} userop {}",
            row.key.language_id,
            row.key.userop_id
        );
        let expected_spec_version = language.spec_version.as_deref().with_context(|| {
            format!(
                "P0-1B row references a language without spec_version: {}",
                row.key.language_id
            )
        })?;
        ensure!(
            row.key.spec_version == expected_spec_version,
            "P0-1B row spec_version mismatch for {} userop {}: row `{}`, language `{expected_spec_version}`",
            row.key.language_id,
            row.key.userop_id,
            row.key.spec_version
        );
        if row.static_reference.referenced {
            ensure!(
                row.static_reference.site_count > 0,
                "P0-1B row {} userop {} is referenced but site_count is 0",
                row.key.language_id,
                row.key.userop_id
            );
            ensure!(
                row.static_reference.constructor_count > 0,
                "P0-1B row {} userop {} is referenced but constructor_count is 0",
                row.key.language_id,
                row.key.userop_id
            );
            ensure!(
                row.static_reference.constructor_count <= row.static_reference.site_count,
                "P0-1B row {} userop {} has constructor_count {} > site_count {}",
                row.key.language_id,
                row.key.userop_id,
                row.static_reference.constructor_count,
                row.static_reference.site_count
            );
        } else {
            ensure!(
                row.static_reference.site_count == 0 && row.static_reference.constructor_count == 0,
                "P0-1B row {} userop {} is not referenced but has nonzero site/constructor counts ({}/{})",
                row.key.language_id,
                row.key.userop_id,
                row.static_reference.site_count,
                row.static_reference.constructor_count
            );
        }
        ensure!(
            seen_keys.insert((
                row.key.language_id.as_str(),
                row.key.processor.as_str(),
                row.key.entry.as_str(),
                row.key.spec_version.as_str(),
                row.key.userop_id,
            )),
            "duplicate P0-1B UserOp key: {} / {} / {} / {}",
            row.key.language_id,
            row.key.entry,
            row.key.spec_version,
            row.key.userop_id
        );
        if row.static_reference.referenced {
            referenced_rows += 1;
            static_reference_site_count += row.static_reference.site_count;
        }
        if row.table_registered {
            table_registered_rows += 1;
        }
        match (row.table_registered, row.static_reference.referenced) {
            (true, true) => both_table_and_referenced_rows += 1,
            (true, false) => table_only_rows += 1,
            (false, true) => referenced_only_rows += 1,
            (false, false) => {}
        }
        rows_by_language
            .entry(row.key.language_id.as_str())
            .or_default()
            .push(row);
    }
    let languages_with_callother_references = rows_by_language
        .values()
        .filter(|rows| rows.iter().any(|row| row.static_reference.referenced))
        .count();
    ensure!(
        input.summary.userop_rows == total_rows,
        "P0-1B summary userop_rows mismatch: {} vs {}",
        input.summary.userop_rows,
        total_rows
    );
    ensure!(
        input.summary.static_referenced_rows == referenced_rows,
        "P0-1B summary static_referenced_rows mismatch: {} vs {}",
        input.summary.static_referenced_rows,
        referenced_rows
    );
    ensure!(
        input.summary.table_registered_rows == table_registered_rows,
        "P0-1B summary table_registered_rows mismatch: {} vs {}",
        input.summary.table_registered_rows,
        table_registered_rows
    );
    ensure!(
        input.summary.both_table_and_referenced_rows == both_table_and_referenced_rows,
        "P0-1B summary both_table_and_referenced_rows mismatch: {} vs {}",
        input.summary.both_table_and_referenced_rows,
        both_table_and_referenced_rows
    );
    ensure!(
        input.summary.table_only_rows == table_only_rows,
        "P0-1B summary table_only_rows mismatch: {} vs {}",
        input.summary.table_only_rows,
        table_only_rows
    );
    ensure!(
        input.summary.referenced_only_rows == referenced_only_rows,
        "P0-1B summary referenced_only_rows mismatch: {} vs {}",
        input.summary.referenced_only_rows,
        referenced_only_rows
    );
    ensure!(
        input.summary.static_reference_site_count == static_reference_site_count,
        "P0-1B summary static_reference_site_count mismatch: {} vs {}",
        input.summary.static_reference_site_count,
        static_reference_site_count
    );
    ensure!(
        input.summary.languages_with_callother_references == languages_with_callother_references,
        "P0-1B summary languages_with_callother_references mismatch: {} vs {}",
        input.summary.languages_with_callother_references,
        languages_with_callother_references
    );

    let capabilities = BackendIntrinsicCapabilities::new();
    let mut table_ids_verified = 0usize;
    let mut rows_verified_against_sla = 0usize;
    let mut typed_declaration_rows_verified = 0usize;
    for language in &input.languages {
        let rows = rows_by_language
            .get(language.language_id.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if language.sla_status != "extracted" {
            ensure!(
                rows.is_empty(),
                "P0-1B report has {} UserOp rows for non-extracted language {}",
                rows.len(),
                language.language_id
            );
            continue;
        }
        let load_spec = audit_load_spec(&language.language_id);
        let table_map = fission_sleigh::runtime::try_userop_map_for_load_spec(&load_spec)
            .with_context(|| format!("load current SLA UserOp table for {}", language.language_id))?
            .with_context(|| {
                format!(
                    "current packaged SLA UserOp table is unavailable for {}",
                    language.language_id
                )
            })?;
        let registry = fission_sleigh::runtime::intrinsic_registry_for_language(
            &language.language_id,
            fission_pcode_ir::SemanticBackend::Concrete,
            &capabilities,
        )
        .with_context(|| {
            format!(
                "build current intrinsic registry for {}",
                language.language_id
            )
        })?;
        let row_ids: BTreeSet<u32> = rows.iter().map(|row| row.key.userop_id).collect();
        for (userop_id, table_name) in &table_map {
            ensure!(
                row_ids.contains(userop_id),
                "P0-1B report is missing UserOp row for {} id {userop_id} (current table name `{table_name}`)",
                language.language_id
            );
        }
        table_ids_verified += table_map.len();
        rows_verified_against_sla += rows.len();
        for row in rows {
            let userop_id = row.key.userop_id;
            match table_map.get(&userop_id) {
                Some(expected_name) => {
                    ensure!(
                        row.table_registered,
                        "P0-1B row {} id {userop_id} marks table_registered=false but current SLA table registers `{expected_name}`",
                        language.language_id
                    );
                    ensure!(
                        row.table_userop_name.as_deref() == Some(expected_name.as_str()),
                        "P0-1B row {} id {userop_id} table_userop_name mismatch: input {:?}, current table `{expected_name}`",
                        language.language_id,
                        row.table_userop_name
                    );
                }
                None => {
                    ensure!(
                        !row.table_registered,
                        "P0-1B row {} id {userop_id} marks table_registered=true but current SLA table has no entry",
                        language.language_id
                    );
                    ensure!(
                        row.table_userop_name.is_none(),
                        "P0-1B row {} id {userop_id} has table_userop_name {:?} but current SLA table has no entry",
                        language.language_id,
                        row.table_userop_name
                    );
                    ensure!(
                        row.static_reference.referenced,
                        "P0-1B row {} id {userop_id} is absent from the current table and has referenced=false",
                        language.language_id
                    );
                }
            }
            let expected_declaration = registry.declaration(userop_id).is_some();
            ensure!(
                row.typed_declaration == expected_declaration,
                "P0-1B row {} id {userop_id} typed_declaration mismatch: input {}, current registry {}",
                language.language_id,
                row.typed_declaration,
                expected_declaration
            );
            if row.typed_declaration {
                typed_declaration_rows_verified += 1;
            }
        }
    }
    ensure!(
        table_ids_verified == table_registered_rows,
        "current SLA tables registered {table_ids_verified} IDs but P0-1B table_registered_rows is {table_registered_rows}"
    );
    ensure!(
        rows_verified_against_sla == total_rows,
        "only {rows_verified_against_sla} of {total_rows} P0-1B rows were verified against an extracted SLA"
    );

    Ok(InputIntegrity {
        input_digest_sha256,
        input_revision: input.revision.clone(),
        input_scope: input.scope.clone(),
        input_language_count: input.languages.len(),
        input_row_count: total_rows,
        verified_sla_fingerprints,
        no_pinned_digest_languages,
        table_extracted_languages: extracted_languages,
        table_ids_verified,
        rows_verified_against_sla,
        typed_declaration_rows_verified,
        table_errors: input.summary.table_errors,
        unresolved_callother_ops: input.summary.unresolved_callother_ops,
    })
}

fn combine_status(statuses: &[&'static str]) -> &'static str {
    if statuses.iter().all(|status| *status == "full") {
        "full"
    } else if statuses.iter().all(|status| *status == "zero_fallback") {
        "zero_fallback"
    } else if statuses.iter().all(|status| *status == "unsupported") {
        "unsupported"
    } else if statuses
        .iter()
        .all(|status| *status == "architectural_trap")
    {
        "architectural_trap"
    } else if statuses.iter().all(|status| *status == "unknown") {
        "unknown"
    } else if statuses
        .iter()
        .any(|status| *status == "partial" || *status == "full")
    {
        "partial"
    } else if statuses.contains(&"unsupported") {
        "unsupported"
    } else if statuses.contains(&"zero_fallback") {
        "zero_fallback"
    } else if statuses.contains(&"architectural_trap") {
        "architectural_trap"
    } else {
        "unknown"
    }
}

fn combine_fallback_reachability(levels: &[&'static str]) -> &'static str {
    if levels.contains(&"observed") {
        "observed"
    } else if levels.contains(&"proven") {
        "proven"
    } else if levels.contains(&"potential") {
        "potential"
    } else if levels.contains(&"unknown") || levels.is_empty() {
        "unknown"
    } else {
        "excluded"
    }
}

fn dedup_push<T: Clone + Ord>(target: &mut Vec<T>, values: impl IntoIterator<Item = T>) {
    let mut seen: BTreeSet<T> = target.iter().cloned().collect();
    for value in values {
        if seen.insert(value.clone()) {
            target.push(value);
        }
    }
}

fn build_row_capability(
    envs: BTreeMap<&'static str, EnvCapability>,
    supported_domain: Value,
) -> RowCapability {
    let statuses: Vec<&'static str> = envs.values().map(|cap| cap.status).collect();
    let status = combine_status(&statuses);
    let handler_present = envs.values().any(|cap| cap.handler_present);
    let fallback_levels: Vec<&'static str> =
        envs.values().map(|cap| cap.fallback_reachability).collect();
    let fallback_reachability = combine_fallback_reachability(&fallback_levels);
    let mut paths = Vec::new();
    let mut conditions = Vec::new();
    let mut evidence = Vec::new();
    let mut limitations = Vec::new();
    for cap in envs.values() {
        dedup_push(&mut paths, cap.paths.iter().copied());
        dedup_push(&mut conditions, cap.conditions.iter().copied());
        dedup_push(&mut evidence, cap.evidence.iter().copied());
        dedup_push(&mut limitations, cap.limitations.iter().cloned());
    }
    RowCapability {
        status,
        handler_present,
        fallback_reachability,
        supported_domain,
        environments: envs,
        paths,
        conditions,
        evidence,
        limitations,
    }
}

fn dir_effect(capability: &RowCapability) -> &'static str {
    if capability.status == "architectural_trap" {
        "interpreter raises the explicit GuestTrap::InvalidInstruction before OS dispatch; this is an architectural trap, not compare-and-continue zero fallback, and is not counted in the unsupported-handler risk set"
    } else if capability.status == "zero_fallback" {
        "default/unhandled path returns zero (or ENOSYS for an unknown syscall) and increments an unanswered counter consumed by fission-dir; ground truth treats a run that reaches it as a non-verdict"
    } else if capability.status == "unsupported" {
        match capability.fallback_reachability {
            "observed" | "proven" => {
                "row is outside the handler's supported domain; for a dispatched row a counted unanswered fallback path is source-proven/observed, but a name-based handler may also intercept/answer without that marker, so an uncounted answer is not evidence"
            }
            "potential" => {
                "row is outside the handler's supported domain; fallback is only source-potential (see environments), and a name-based handler may intercept/answer without that marker, so an uncounted answer is not evidence"
            }
            "excluded" => {
                "concrete handler exists by name but this row is outside its supported domain; execution answers or traps without a counted unanswered fallback, so the unanswered guard is not a rejection and an uncounted answer is not evidence"
            }
            _ => {
                "row is outside the handler's supported domain and fallback reachability is unknown; do not treat an answer as evidence"
            }
        }
    } else if matches!(
        capability.fallback_reachability,
        "observed" | "proven" | "potential"
    ) {
        "supported handler paths answer without incrementing unanswered counters; operand/domain/unknown-number paths that return false or ENOSYS can reach a counted unanswered path and turn a reached run into a non-verdict"
    } else {
        "handler answers without reaching an unanswered-counter fallback; errors/traps still propagate, and verification's unanswered guard is not triggered by this row"
    }
}

fn vector_isa_name(isa: VectorIsa) -> &'static str {
    match isa {
        VectorIsa::X86 => "x86",
        VectorIsa::AArch64 => "aarch64",
    }
}

struct VectorContractInfo {
    isa: VectorIsa,
    names: BTreeSet<&'static str>,
    policy_by_width: BTreeMap<usize, String>,
}

fn vector_contract_info(name: &str) -> Option<VectorContractInfo> {
    let first = VECTOR_OUTPUT_SIZES
        .into_iter()
        .find_map(|size| describe_vector_op(name, size))?;
    let mut names = BTreeSet::new();
    let mut policy_by_width = BTreeMap::new();
    for width in first.allowed_total_bytes.iter().copied() {
        if let Some(contract) = describe_vector_op(name, width) {
            names.insert(contract.name);
            policy_by_width.insert(width, format!("{:?}", contract.policy));
        }
    }
    let mut info = VectorContractInfo {
        isa: first.isa,
        names,
        policy_by_width,
    };
    if info.policy_by_width.is_empty() {
        info.policy_by_width
            .insert(VECTOR_OUTPUT_SIZES[0], format!("{:?}", first.policy));
    }
    Some(info)
}

fn vector_capability(name: &str, language_id: &str, processor: &str) -> (EnvCapability, Value) {
    let contract = vector_contract_info(name);
    let isa = contract
        .as_ref()
        .map(|info| info.isa)
        .unwrap_or(if name.starts_with("NEON_") {
            VectorIsa::AArch64
        } else {
            VectorIsa::X86
        });
    let endian = language_id
        .split(':')
        .nth(1)
        .unwrap_or("unknown")
        .to_ascii_uppercase();
    let processor_matches = match isa {
        VectorIsa::X86 => processor.eq_ignore_ascii_case("x86"),
        VectorIsa::AArch64 => processor.eq_ignore_ascii_case("AARCH64"),
    };
    let endian_matches = endian == "LE";
    let in_domain = processor_matches && endian_matches;
    let mut limitations: Vec<String> = vec![
        "static P0-1B rows lack per-site operand/output widths; vector width and operand-shape admission is unproven"
            .into(),
        "answer_vector_userop_checked returns false on a missing userop-map name, missing output varnode, or unsupported little-endian state; the interpreter records unhandled_userops and continues without applying a vector result"
            .into(),
        "some FP vector handlers fail closed with an error for unmodeled exception/flush conditions instead of returning false"
            .into(),
    ];
    if contract.is_some() {
        limitations.push(
            "writeback contract details come from arch::vector::describe_vector_op; handler-specific operand checks still apply"
                .into(),
        );
    } else {
        limitations.push(
            "arch::vector::describe_vector_op exposes no writeback contract for this handler; ISA is inferred from the handler registry category (NEON_ prefix vs x86 list) and the handler enforces its own width/shape checks"
                .into(),
        );
    }
    if !processor_matches {
        limitations.push(format!(
            "row processor `{processor}` does not match vector handler ISA `{}`; dispatch is name-based and may return false (unhandled) or error/answer against wrong-ISA state, so this audit marks the row unsupported",
            vector_isa_name(isa)
        ));
    }
    if !endian_matches {
        limitations.push(format!(
            "row language endian `{endian}` is not little-endian; answer_vector_userop_checked returns Ok(false) and the interpreter records unhandled_userops without applying the vector result"
        ));
    }
    let status = if in_domain { "partial" } else { "unsupported" };
    let fallback_reachability = if endian_matches {
        "potential"
    } else {
        "proven"
    };
    let capability = EnvCapability {
        status,
        verification_status: VERIFICATION_STATUS_UNVERIFIED,
        handler_present: true,
        fallback_reachability,
        paths: vec![
            "interpreter.vector_userop",
            "interpreter.vector_userop.unhandled",
        ],
        conditions: vec![
            "is_vector_userop(op, userop_map) routes the CallOther to answer_vector_userop_checked before call_other",
            "answer_vector_userop_checked requires little-endian state, a userop-map name, and an output varnode",
            "the handler returns true only for its modeled ISA and operand/output geometry",
        ],
        limitations,
        evidence: vec![
            "crates/fission-emulator/src/interp.rs",
            "crates/fission-emulator/src/arch/vector/mod.rs",
            "crates/fission-emulator/src/arch/vector/contract.rs",
            "crates/fission-emulator/src/arch/vector/x86.rs",
            "crates/fission-emulator/src/arch/vector/aarch64.rs",
            "crates/fission-emulator/tests/integration/vector_userops.rs",
            "crates/fission-emulator/tests/integration/simd_register_contract.rs",
        ],
    };
    let writeback_contract = contract.map(|info| {
        json!({
            "api": "arch::vector::describe_vector_op",
            "canonical_names": info.names,
            "allowed_output_bytes": info.policy_by_width.keys().copied().collect::<Vec<_>>(),
            "policy_by_output_bytes": info.policy_by_width,
        })
    });
    let domain = json!({
        "kind": "vector_handler",
        "isa": vector_isa_name(isa),
        "endianness": ["little"],
        "processor_matches": processor_matches,
        "endian_matches": endian_matches,
        "row_in_domain": in_domain,
        "writeback_contract": writeback_contract.unwrap_or(Value::Null),
        "static_width_admission": "unproven",
    });
    (capability, domain)
}

struct ProcessorMeta {
    status: &'static str,
    processors: Option<&'static [&'static str]>,
    language_variants: Option<&'static [&'static str]>,
    extra_conditions: &'static [&'static str],
    limitation: Option<&'static str>,
    extra_limitations: &'static [&'static str],
    fallback_on_false: bool,
    evidence: &'static [&'static str],
}

fn processor_meta(op: ProcessorUserop) -> ProcessorMeta {
    use ProcessorUserop::*;
    match op {
        ExclusiveAccessMark => ProcessorMeta {
            status: "partial",
            processors: None,
            language_variants: None,
            extra_conditions: &[],
            limitation: Some(
                "single-processor monitor model: ExclusiveAccessMark opens the A32/T32 local monitor; the address is not tracked",
            ),
            extra_limitations: &[],
            fallback_on_false: false,
            evidence: &["crates/fission-emulator/src/os/env.rs"],
        },
        ExclusiveMonitorPass => ProcessorMeta {
            status: "partial",
            processors: None,
            language_variants: None,
            extra_conditions: &[],
            limitation: Some(
                "single-processor monitor model: monitor pass always succeeds; no cross-core monitor stealing",
            ),
            extra_limitations: &[],
            fallback_on_false: false,
            evidence: &["crates/fission-emulator/src/os/env.rs"],
        },
        StoreExclusivePass => ProcessorMeta {
            status: "partial",
            processors: None,
            language_variants: None,
            extra_conditions: &[],
            limitation: Some(
                "A32/T32 local monitor without an address: passes while open, and clears it",
            ),
            extra_limitations: &[],
            fallback_on_false: false,
            evidence: &["crates/fission-emulator/src/os/env.rs"],
        },
        ClearExclusive => ProcessorMeta {
            status: "partial",
            processors: None,
            language_variants: None,
            extra_conditions: &[],
            limitation: Some(
                "A32/T32 local monitor: cleared; no effect on AArch64, whose pass always succeeds",
            ),
            extra_limitations: &[],
            fallback_on_false: false,
            evidence: &["crates/fission-emulator/src/os/env.rs"],
        },
        ExclusiveMonitorStatus => ProcessorMeta {
            status: "partial",
            processors: None,
            language_variants: None,
            extra_conditions: &[],
            limitation: Some(
                "single-processor monitor model: status always reports success; no cross-core monitor stealing",
            ),
            extra_limitations: &[],
            fallback_on_false: false,
            evidence: &["crates/fission-emulator/src/os/env.rs"],
        },
        Barrier => ProcessorMeta {
            status: "partial",
            processors: None,
            language_variants: None,
            extra_conditions: &[],
            limitation: Some(
                "single-observer/program-order model: barrier is a deliberate no-op; cross-thread observer ordering is not modeled",
            ),
            extra_limitations: &[],
            fallback_on_false: false,
            evidence: &[
                "crates/fission-emulator/src/os/env.rs",
                "crates/fission-emulator/tests/integration/corpus_dev_sweep.rs",
            ],
        },
        Hint => ProcessorMeta {
            status: "partial",
            processors: None,
            language_variants: None,
            extra_conditions: &[],
            limitation: Some(
                "advisory prefetch/hint is a deliberate no-op in this timing-free model; prefetch side effects and timing are not modeled",
            ),
            extra_limitations: &[],
            fallback_on_false: false,
            evidence: &["crates/fission-emulator/src/os/env.rs"],
        },
        SetIsaMode => ProcessorMeta {
            status: "partial",
            processors: Some(&["ARM", "MIPS"]),
            language_variants: None,
            extra_conditions: &[],
            limitation: Some(
                "commits ISAModeSwitch to the decode context and flushes cached blocks; runtime tests cover ARM/Thumb",
            ),
            extra_limitations: &[
                "MIPS ISA_MODE support relies on the shared low-bit context fields and MIPS specs; no MIPS runtime witness is in the checked tests",
            ],
            fallback_on_false: false,
            evidence: &[
                "crates/fission-emulator/src/os/env.rs",
                "crates/fission-emulator/src/core/init.rs",
                "crates/fission-sleigh/specs/languages/ARM/ARM.sinc",
                "crates/fission-sleigh/specs/languages/MIPS/mips.sinc",
                "crates/fission-emulator/tests/integration/cortex_m_system_registers.rs",
            ],
        },
        Cpuid => ProcessorMeta {
            status: "partial",
            processors: Some(&["x86"]),
            language_variants: None,
            extra_conditions: &["userop name starts with \"cpuid\""],
            limitation: Some(
                "cpuid* prefix covers all leaf names; leaves 0 and 1 are modeled, other leaves answer zero; returns scratch memory pointer; models x86-64 baseline feature bits only",
            ),
            extra_limitations: &[
                "scratch allocation/write failure returns false, falling through to the environment's unhandled zero fallback",
            ],
            fallback_on_false: true,
            evidence: &[
                "crates/fission-emulator/src/os/env.rs",
                "crates/fission-emulator/tests/integration/cpuid_userop.rs",
            ],
        },
        Rdtsc => ProcessorMeta {
            status: "partial",
            processors: Some(&["x86"]),
            language_variants: None,
            extra_conditions: &[],
            limitation: Some(
                "synthetic instruction-count-derived monotonic cycle counter incremented per read, not host wall-clock TSC or architectural serializing timing",
            ),
            extra_limitations: &[],
            fallback_on_false: false,
            evidence: &[
                "crates/fission-emulator/src/os/env.rs",
                "crates/fission-emulator/tests/integration/rdtsc_userop.rs",
            ],
        },
        DataCacheZero => ProcessorMeta {
            status: "partial",
            processors: Some(&["AARCH64"]),
            language_variants: None,
            extra_conditions: &[],
            limitation: Some(
                "AArch64 DC ZVA block-size register model; zeroes one block and invalidates executable pages; memory write failure goes through record_memory_fault rather than a handler error",
            ),
            extra_limitations: &[],
            fallback_on_false: false,
            evidence: &[
                "crates/fission-emulator/src/os/env.rs",
                "crates/fission-emulator/src/arch/aarch64.rs",
            ],
        },
        CacheInvalidateLine | CacheInvalidateAll => ProcessorMeta {
            status: "partial",
            processors: Some(&["AARCH64"]),
            language_variants: None,
            extra_conditions: &[],
            limitation: Some(
                "Single-core coherent memory model: invalidates cached translated blocks for the addressed page or all blocks without modeling hardware cache hierarchy or privilege checks",
            ),
            extra_limitations: &[],
            fallback_on_false: false,
            evidence: &[
                "crates/fission-emulator/src/os/env.rs",
                "crates/fission-emulator/src/block_cache.rs",
            ],
        },
        ReadThreadPointer | WriteThreadPointer => ProcessorMeta {
            status: "partial",
            processors: Some(&["ARM"]),
            language_variants: None,
            extra_conditions: &[],
            limitation: Some(
                "ARM CP15 c13,c0 thread-pointer read/write through the shared guest thread pointer (fs_base): TPIDRURO and TPIDRURW are not told apart and privilege is not checked",
            ),
            extra_limitations: &[],
            fallback_on_false: false,
            evidence: &["crates/fission-emulator/src/os/env.rs"],
        },
        GetMainStackPointer
        | SetMainStackPointer
        | GetProcessStackPointer
        | SetProcessStackPointer
        | GetMainStackLimit
        | SetMainStackLimit
        | GetProcessStackLimit
        | SetProcessStackLimit
        | GetBasePriority
        | SetBasePriority
        | IsCurrentModePrivileged
        | IsThreadMode
        | IsThreadModePrivileged
        | SetThreadModePrivileged
        | IsUsingMainStack
        | SetStackMode => ProcessorMeta {
            status: "full",
            processors: Some(&["ARM"]),
            language_variants: Some(&["Cortex", "v8-m"]),
            extra_conditions: &[],
            limitation: Some(
                "Cortex-M system-register state model; no interrupt/exception delivery is wired; runtime classifier is name-based and does not check ARM subtype, so this audit restricts support to Cortex/v8-m language variants",
            ),
            extra_limitations: &[],
            fallback_on_false: false,
            evidence: &[
                "crates/fission-emulator/src/os/env.rs",
                "crates/fission-sleigh/specs/languages/ARM/ARMCortex.pspec",
                "crates/fission-emulator/tests/integration/cortex_m_system_registers.rs",
            ],
        },
        EnableIrq
        | DisableIrq
        | IsIrqEnabled
        | EnableFault
        | DisableFault
        | IsFaultEnabled
        | CurrentExceptionNumber => ProcessorMeta {
            status: "partial",
            processors: Some(&["ARM"]),
            language_variants: Some(&["Cortex", "v8-m"]),
            extra_conditions: &[],
            limitation: Some(
                "Cortex-M mask/exception fields are read/write state only; no interrupt controller or exception delivery is modeled; runtime classifier is name-based and does not check ARM subtype, so this audit restricts support to Cortex/v8-m language variants",
            ),
            extra_limitations: &[],
            fallback_on_false: false,
            evidence: &[
                "crates/fission-emulator/src/os/env.rs",
                "crates/fission-sleigh/specs/languages/ARM/ARMCortex.pspec",
                "crates/fission-emulator/tests/integration/cortex_m_system_registers.rs",
            ],
        },
    }
}

fn language_variant(language_id: &str) -> &str {
    language_id.split(':').nth(3).unwrap_or("")
}

fn processor_capability(
    op: ProcessorUserop,
    language_id: &str,
    processor: &str,
) -> (EnvCapability, Value) {
    let meta = processor_meta(op);
    let row_processor_matches = meta.processors.is_none_or(|processors| {
        processors
            .iter()
            .any(|domain| processor.eq_ignore_ascii_case(domain))
    });
    let variant = language_variant(language_id);
    let row_variant_matches = meta
        .language_variants
        .is_none_or(|variants| variants.contains(&variant));
    let domain_matches = row_processor_matches && row_variant_matches;
    let mut limitations: Vec<String> = meta
        .extra_limitations
        .iter()
        .map(|value| (*value).to_owned())
        .collect();
    if let Some(limitation) = meta.limitation {
        limitations.push(limitation.to_owned());
    }
    if !row_processor_matches {
        limitations.push(format!(
            "row processor `{processor}` is outside declared processor domain {:?}; runtime classification matches the name and would intercept it on any processor, so an answer would be name-only promotion",
            meta.processors.unwrap_or(&[])
        ));
    }
    if !row_variant_matches {
        limitations.push(format!(
            "row language variant `{variant}` is outside declared variants {:?} (Cortex-M state model); runtime classification does not check this and would still intercept by name",
            meta.language_variants.unwrap_or(&[])
        ));
    }
    let status = if domain_matches {
        meta.status
    } else {
        "unsupported"
    };
    let fallback_reachability = if meta.fallback_on_false {
        "potential"
    } else {
        "excluded"
    };
    let mut conditions = vec![
        "classify_processor_userop(name) returns the matching ProcessorUserop variant",
        "built-in environments call answer_processor_userop before their default unhandled path",
    ];
    conditions.extend(meta.extra_conditions.iter().copied());
    let capability = EnvCapability {
        status,
        verification_status: VERIFICATION_STATUS_UNVERIFIED,
        handler_present: true,
        fallback_reachability,
        paths: vec!["processor.answer_processor_userop"],
        conditions,
        limitations,
        evidence: meta.evidence.to_vec(),
    };
    let domain = json!({
        "kind": "processor_userop",
        "variant": format!("{op:?}"),
        "processor_agnostic": meta.processors.is_none(),
        "processors": meta.processors,
        "language_variants": meta.language_variants,
        "row_processor_matches": row_processor_matches,
        "row_language_variant_matches": row_variant_matches,
        "row_in_domain": domain_matches,
    });
    (capability, domain)
}

fn os_segment_capability(
    name: &str,
    processor: &str,
) -> (BTreeMap<&'static str, EnvCapability>, Value) {
    let row_processor_matches = processor.eq_ignore_ascii_case("x86");
    let mut envs = BTreeMap::new();
    for env in ["linux", "windows"] {
        let (path, source) = if env == "linux" {
            (
                "linux.dispatch_userop.segment",
                "crates/fission-emulator/src/os/linux/mod.rs",
            )
        } else {
            (
                "windows.dispatch_userop.segment",
                "crates/fission-emulator/src/os/windows/hle/dispatch.rs",
            )
        };
        let mut limitations = vec![
            "models x86 FS/GS TLS base convention as base.wrapping_add(offset); no descriptor-table, limit, or privilege model".to_owned(),
            "handler selects the base from emulator fs_base/gs_base state without verifying the guest processor".to_owned(),
        ];
        if name == "segment" {
            limitations.push(
                "generic `segment` name uses a selector/address heuristic (small first input treated as selector) and does not distinguish segment registers"
                    .to_owned(),
            );
        }
        if !row_processor_matches {
            limitations.push(format!(
                "row processor `{processor}` is outside the x86 convention, but the OS handler matches the userop name and applies the x86 FS/GS base heuristic anyway; audit marks unsupported"
            ));
        }
        envs.insert(
            env,
            EnvCapability {
                status: if row_processor_matches {
                    "partial"
                } else {
                    "unsupported"
                },
                verification_status: VERIFICATION_STATUS_UNVERIFIED,
                handler_present: true,
                fallback_reachability: "excluded",
                paths: vec![path],
                conditions: vec![
                    "Linux/Windows dispatch_userop matches the userop name before processor dispatch",
                ],
                limitations,
                evidence: vec![source],
            },
        );
    }
    envs.insert(
        "bare_metal",
        EnvCapability::zero_fallback_with_reason(
            "bare_metal",
            "bare-metal has no OS segment handler; default dispatch records unhandled_userops and returns zero",
        ),
    );
    let domain = json!({
        "kind": "os_segment_handler",
        "environments": ["linux", "windows"],
        "processors": ["x86"],
        "row_processor_matches": row_processor_matches,
        "row_in_domain": row_processor_matches,
        "generic_name_heuristic": name == "segment",
    });
    (envs, domain)
}

fn os_swi_capability(
    language_id: &str,
    processor: &str,
) -> (BTreeMap<&'static str, EnvCapability>, Value) {
    let arch_guard_matches =
        processor.eq_ignore_ascii_case("x86") && language_id.starts_with("x86:LE:32");
    let mut envs = BTreeMap::new();
    if arch_guard_matches {
        envs.insert(
            "linux",
            EnvCapability {
                status: "partial",
                verification_status: VERIFICATION_STATUS_UNVERIFIED,
                handler_present: true,
                fallback_reachability: "potential",
                paths: vec![
                    "linux.dispatch_userop.swi",
                    "linux.dispatch_hle.syscall",
                    "linux.dispatch_hle.syscall_unknown_enosys",
                ],
                conditions: vec![
                    "Linux dispatch_userop match userop_name == \"swi\"",
                    "inputs[0] == 0x80 (runtime operand is not known in static P0-1B rows)",
                    "arch.name starts_with(\"x86:LE:32\") for this row language",
                ],
                limitations: vec![
                    "only int 0x80 is handled; any other runtime input value falls through to the Linux unhandled_userops zero fallback".into(),
                    "handled path forwards to Linux syscall HLE and replaces callother_result with the instruction fallthrough; syscall-number coverage is partial and unknown syscall numbers are counted as unanswered".into(),
                ],
                evidence: vec![
                    "crates/fission-emulator/src/os/linux/mod.rs",
                    "crates/fission-emulator/src/interp.rs",
                ],
            },
        );
    } else {
        envs.insert(
            "linux",
            EnvCapability::zero_fallback_with_reason(
                "linux",
                format!(
                    "Linux dispatch_userop has a guarded swi arm requiring arch.name.starts_with(\"x86:LE:32\") and inputs[0] == 0x80; row processor `{processor}` / language `{language_id}` fails the arch guard, so execution falls through to unhandled zero fallback"
                ),
            ),
        );
    }
    envs.insert(
        "windows",
        EnvCapability::zero_fallback_with_reason(
            "windows",
            "Windows dispatch_userop has no swi handler",
        ),
    );
    envs.insert(
        "bare_metal",
        EnvCapability::zero_fallback_with_reason(
            "bare_metal",
            "bare-metal has no OS swi handler; default dispatch records unhandled_userops and returns zero",
        ),
    );
    let domain = json!({
        "kind": "linux_swi_handler",
        "environments": ["linux"],
        "processors": ["x86"],
        "language_prefix": "x86:LE:32",
        "required_first_input": 128,
        "static_operand_known": false,
        "arch_guard_matches": arch_guard_matches,
        "row_in_domain": arch_guard_matches,
    });
    (envs, domain)
}

struct SyscallAbiSummary {
    number_reg: &'static str,
    args_regs: [&'static str; 6],
    result_reg: &'static str,
    generic_numbers: bool,
}

impl SyscallAbiSummary {
    fn from_abi(abi: SyscallAbi) -> Self {
        Self {
            number_reg: abi.number,
            args_regs: abi.args,
            result_reg: abi.result,
            generic_numbers: abi.generic_numbers,
        }
    }
}

struct SyscallSelection {
    arch_name: Option<String>,
    pointer_size: Option<u8>,
    selected_abi: Option<SyscallAbiSummary>,
    selection: &'static str,
    row_in_domain: bool,
    detail: String,
}

fn language_bits(language_id: &str) -> Option<u32> {
    language_id.split(':').nth(2)?.parse().ok()
}

fn resolve_syscall_selection(language_id: &str, processor: &str) -> SyscallSelection {
    let arch = match ArchInfo::from_language_id(language_id, None) {
        Ok(arch) => arch,
        Err(error) => {
            return SyscallSelection {
                arch_name: None,
                pointer_size: None,
                selected_abi: None,
                selection: "architecture_info_error",
                row_in_domain: false,
                detail: format!(
                    "ArchInfo::from_language_id failed for this language ({error}); SyscallAbi selection is unavailable"
                ),
            };
        }
    };
    let Some(abi) = SyscallAbi::try_for_arch(&arch) else {
        return SyscallSelection {
            arch_name: Some(arch.name.to_owned()),
            pointer_size: Some(arch.pointer_size),
            selected_abi: None,
            selection: "unsupported_syscall_abi",
            row_in_domain: false,
            detail: format!(
                "SyscallAbi::try_for_arch has no explicit Linux syscall ABI for ArchInfo `{}` (processor `{processor}`); silent x86 fallback is disabled",
                arch.name
            ),
        };
    };
    let selected = SyscallAbiSummary::from_abi(abi);
    let bits = language_bits(language_id);
    let is_x86_language = language_id.starts_with("x86:");
    let is_compat32 = language_id.contains(":compat32");
    let explicit_arch = arch.name.starts_with("AARCH64")
        || arch.name.starts_with("RISCV")
        || arch.name.starts_with("Loongarch")
        || arch.name.starts_with("LoongArch")
        || arch.name.starts_with("ARM")
        || arch.name.starts_with("s390x")
        || arch.name.starts_with("PowerPC")
        || arch.name.starts_with("MIPS")
        || arch.name.starts_with("sparc");
    let explicit_x86 = is_x86_language
        && !is_compat32
        && matches!(bits, Some(32 | 64))
        && ((bits == Some(32) && arch.pointer_size == 4)
            || (bits == Some(64) && arch.pointer_size == 8));
    let (selection, row_in_domain, detail) = if is_compat32 {
        (
            "x86_compat32_unverified",
            false,
            "x86:LE:64:compat32 resolves through ArchInfo to the x86-64 architecture and selects the x86-64 SyscallAbi; the 32-bit compatibility syscall ABI is not established by this path"
                .to_owned(),
        )
    } else if arch.pointer_size != 0 && bits == Some(32) && arch.pointer_size != 4 && explicit_arch
    {
        (
            "language_width_mismatch",
            false,
            format!(
                "language declares 32-bit width but ArchInfo resolves to `{}` with pointer_size {}; Linux syscall HLE guest words would use {} bytes",
                arch.name, arch.pointer_size, arch.pointer_size
            ),
        )
    } else if explicit_arch || explicit_x86 {
        (
            "explicit_architecture",
            true,
            format!(
                "SyscallAbi::try_for_arch selects registers number={} args={:?} result={} generic_numbers={} for ArchInfo `{}`",
                selected.number_reg,
                selected.args_regs,
                selected.result_reg,
                selected.generic_numbers,
                arch.name
            ),
        )
    } else {
        (
            "unsupported_syscall_abi",
            false,
            format!(
                "SyscallAbi::try_for_arch has no explicit Linux syscall ABI for ArchInfo `{}` (processor `{processor}`); silent x86 fallback is disabled",
                arch.name
            ),
        )
    };
    SyscallSelection {
        arch_name: Some(arch.name.to_owned()),
        pointer_size: Some(arch.pointer_size),
        selected_abi: Some(selected),
        selection,
        row_in_domain,
        detail,
    }
}

fn syscall_capability(
    language_id: &str,
    processor: &str,
) -> (BTreeMap<&'static str, EnvCapability>, Value) {
    let selection = resolve_syscall_selection(language_id, processor);
    let mut envs = BTreeMap::new();
    let linux_status = if selection.row_in_domain {
        "partial"
    } else {
        "unsupported"
    };
    let mut linux_limitations: Vec<String> = vec![
        "Linux syscall HLE implements a subset of canonical syscall numbers; unmapped/unimplemented numbers set ENOSYS and increment unknown_syscalls, which emu_driver merges into unanswered counts"
            .into(),
        "handled syscalls read guest ABI registers selected by SyscallAbi::try_for_arch and use ArchInfo pointer_size for guest words"
            .into(),
        "dispatch errors from dispatch_hle are converted to a syscall hle_miss and execution continues".into(),
        selection.detail.clone(),
    ];
    if selection.row_in_domain {
        linux_limitations.push(
            "no guest syscall number, ABI register value, or runtime execution is observed by this static audit"
                .into(),
        );
    } else {
        linux_limitations.push(
            "the interpreter routes by shared supervisor-call name and Linux dispatch_hle executes anyway; audit marks Linux unsupported rather than promoting name-only routing"
                .into(),
        );
    }
    envs.insert(
        "linux",
        EnvCapability {
            status: linux_status,
            verification_status: VERIFICATION_STATUS_UNVERIFIED,
            handler_present: true,
            fallback_reachability: "potential",
            paths: vec![
                "interpreter.syscall_router",
                "linux.dispatch_hle.syscall",
                "linux.dispatch_hle.syscall_unknown_enosys",
            ],
            conditions: vec![
                "is_syscall_userop(name) is true (shared supervisor-call name list)",
                "call_other routes to OsEnvironment::dispatch_hle(\"syscall\") before dispatch_userop",
                "Linux dispatch_hle(\"syscall\") decodes the guest ABI selected by SyscallAbi::try_for_arch",
            ],
            limitations: linux_limitations,
            evidence: vec![
                "crates/fission-emulator/src/interp.rs",
                "crates/fission-emulator/src/os/env.rs",
                "crates/fission-emulator/src/os/linux/mod.rs",
                "crates/fission-emulator/src/os/linux/syscall_conv.rs",
                "crates/fission-sleigh/src/runtime/intrinsics.rs",
            ],
        },
    );
    envs.insert(
        "windows",
        EnvCapability {
            status: "zero_fallback",
            verification_status: VERIFICATION_STATUS_UNVERIFIED,
            handler_present: false,
            fallback_reachability: "potential",
            paths: vec![
                "interpreter.syscall_router",
                "windows.dispatch_hle.default_zero",
            ],
            conditions: vec![
                "is_syscall_userop(name) is true",
                "strict_hle is false (strict HLE returns HleResult::Unimplemented, which call_other converts to an interpreter error)",
            ],
            limitations: vec![
                "Windows dispatch_hle has no syscall entry; the default unimplemented-HLE path records an hle_miss, writes return value zero, and continues unless strict HLE is set"
                    .into(),
            ],
            evidence: vec![
                "crates/fission-emulator/src/interp.rs",
                "crates/fission-emulator/src/os/windows/hle/dispatch.rs",
            ],
        },
    );
    envs.insert(
        "bare_metal",
        EnvCapability {
            status: "zero_fallback",
            verification_status: VERIFICATION_STATUS_UNVERIFIED,
            handler_present: false,
            fallback_reachability: "proven",
            paths: vec![
                "interpreter.syscall_router",
                "bare_metal.dispatch_hle.zero",
            ],
            conditions: vec!["is_syscall_userop(name) is true"],
            limitations: vec![
                "BareMetalEnv::dispatch_hle has no kernel; it records an hle_miss, writes return value zero, and continues"
                    .into(),
            ],
            evidence: vec![
                "crates/fission-emulator/src/interp.rs",
                "crates/fission-emulator/src/os/bare_metal/mod.rs",
            ],
        },
    );
    let domain = json!({
        "kind": "linux_syscall_hle",
        "environments": ["linux"],
        "supported_abis": [
            "aarch64",
            "riscv",
            "arm32",
            "loongarch",
            "x86_32",
            "x86_64"
        ],
        "row_processor": processor,
        "row_language_bits": language_bits(language_id),
        "architecture_info": {
            "name": selection.arch_name,
            "pointer_size": selection.pointer_size,
        },
        "selected_abi": selection.selected_abi.map(|abi| json!({
            "number_reg": abi.number_reg,
            "args_regs": abi.args_regs,
            "result_reg": abi.result_reg,
            "generic_numbers": abi.generic_numbers,
        })),
        "abi_selection": selection.selection,
        "row_in_domain": selection.row_in_domain,
        "static_syscall_number_known": false,
    });
    (envs, domain)
}

fn classify_row(row: &InputRow) -> RowCapability {
    let language_id = &row.key.language_id;
    let processor = &row.key.processor;
    let Some(name) = row.table_userop_name.as_deref() else {
        let mut envs = BTreeMap::new();
        for env in ENVIRONMENTS {
            envs.insert(
                env,
                EnvCapability {
                    status: "unknown",
                    verification_status: VERIFICATION_STATUS_UNVERIFIED,
                    handler_present: false,
                    fallback_reachability: "unknown",
                    paths: vec![],
                    conditions: vec!["userop table has no name for this referenced index"],
                    limitations: vec![
                        "the interpreter would synthesize userop_<id> and reach the environment's default path, but without a table name the audit keeps the row unknown"
                            .into(),
                    ],
                    evidence: vec!["docs/validation/2026-12-17-pcode-plus-callother-reference-audit.md"],
                },
            );
        }
        return build_row_capability(
            envs,
            json!({
                "kind": "unregistered_index",
                "row_in_domain": false,
            }),
        );
    };

    let mut envs: BTreeMap<&'static str, EnvCapability> = BTreeMap::new();
    let supported_domain: Value;

    if is_known_vector_userop(name) {
        let (capability, domain) = vector_capability(name, language_id, processor);
        for env in ENVIRONMENTS {
            envs.insert(env, capability.clone());
        }
        supported_domain = domain;
    } else if name == "invalidInstructionException" {
        for env in ENVIRONMENTS {
            envs.insert(
                env,
                EnvCapability {
                    status: "architectural_trap",
                    verification_status: VERIFICATION_STATUS_UNVERIFIED,
                    handler_present: true,
                    fallback_reachability: "excluded",
                    paths: vec!["interpreter.invalid_instruction"],
                    conditions: vec!["userop_name == \"invalidInstructionException\""],
                    limitations: vec![
                        "interpreter raises GuestTrap::InvalidInstruction before OS dispatch; this is an explicit trap, not a semantic implementation"
                            .into(),
                    ],
                    evidence: vec!["crates/fission-emulator/src/interp.rs"],
                },
            );
        }
        supported_domain = json!({
            "kind": "interpreter_trap",
            "environments": ENVIRONMENTS,
            "processors": null,
            "row_in_domain": true,
            "behavior": "GuestTrap::InvalidInstruction",
        });
    } else if name == "x87CheckPending" {
        let row_processor_matches = processor.eq_ignore_ascii_case("x86");
        let status = if row_processor_matches {
            "partial"
        } else {
            "unsupported"
        };
        for env in ENVIRONMENTS {
            let mut limitations = vec![
                "checks only FPUStatusWord pending bit 0x80 and turns a set bit into GuestTrap::X87FloatingPoint; does not model x87 exception delivery/masking".to_owned(),
                "interpreter requires arch.name starts_with(\"x86:\"), empty inputs, and output_size == 0; any other shape is an explicit error".to_owned(),
            ];
            if !row_processor_matches {
                limitations.push(format!(
                    "row processor `{processor}` is outside the x86 domain; interpreter intercepts by name and returns an invalid-shape error, not semantic support"
                ));
            }
            envs.insert(
                env,
                EnvCapability {
                    status,
                    verification_status: VERIFICATION_STATUS_UNVERIFIED,
                    handler_present: true,
                    fallback_reachability: "excluded",
                    paths: vec!["interpreter.x87_check_pending"],
                    conditions: vec![
                        "userop_name == \"x87CheckPending\"",
                        "arch.name starts_with(\"x86:\")",
                        "input_vals.is_empty() and output_size == 0",
                    ],
                    limitations,
                    evidence: vec!["crates/fission-emulator/src/interp.rs"],
                },
            );
        }
        supported_domain = json!({
            "kind": "interpreter_x87_check_pending",
            "processors": ["x86"],
            "operand_shape": {"inputs": 0, "output_size": 0},
            "row_processor_matches": row_processor_matches,
            "row_in_domain": row_processor_matches,
        });
    } else if is_syscall_userop(name) {
        let (syscall_envs, domain) = syscall_capability(language_id, processor);
        envs = syscall_envs;
        supported_domain = domain;
    } else if matches!(name, "segment_fs" | "segment_gs" | "segment") {
        let (segment_envs, domain) = os_segment_capability(name, processor);
        envs = segment_envs;
        supported_domain = domain;
    } else if name == "swi" {
        let (swi_envs, domain) = os_swi_capability(language_id, processor);
        envs = swi_envs;
        supported_domain = domain;
    } else if let Some(op) = classify_processor_userop(name) {
        let (capability, domain) = processor_capability(op, language_id, processor);
        for env in ENVIRONMENTS {
            envs.insert(env, capability.clone());
        }
        supported_domain = domain;
    } else {
        for env in ENVIRONMENTS {
            envs.insert(env, EnvCapability::zero_fallback(env));
        }
        supported_domain = json!({
            "kind": "none",
            "handler": "default_zero_fallback",
            "row_in_domain": false,
        });
    }

    build_row_capability(envs, supported_domain)
}

fn dispatch_catalog() -> Value {
    json!({
        "interpreter.invalid_instruction": {
            "stage": "interpreter",
            "source": "crates/fission-emulator/src/interp.rs",
            "function": "Emulator::call_other",
            "conditions": ["userop_name == \"invalidInstructionException\""],
            "effect": "returns GuestTrap::InvalidInstruction before OS dispatch"
        },
        "interpreter.x87_check_pending": {
            "stage": "interpreter",
            "source": "crates/fission-emulator/src/interp.rs",
            "function": "Emulator::call_other",
            "conditions": ["userop_name == \"x87CheckPending\"", "arch.name starts_with(\"x86:\")", "inputs empty", "output_size == 0"],
            "effect": "raises GuestTrap::X87FloatingPoint when FPUStatusWord bit 0x80 is set; otherwise continues"
        },
        "interpreter.vector_userop": {
            "stage": "interpreter",
            "source": "crates/fission-emulator/src/interp.rs",
            "function": "StepResult::CallOther + arch::vector::is_vector_userop",
            "conditions": ["wide vector operand OR is_known_vector_userop(name)", "answer_vector_userop_checked receives little-endian state, userop_map name, and output varnode"],
            "effect": "answers vector op through the handler/contract; an Err propagates (fail closed)"
        },
        "interpreter.vector_userop.unhandled": {
            "stage": "interpreter",
            "source": "crates/fission-emulator/src/interp.rs",
            "function": "StepResult::CallOther",
            "conditions": ["is_vector_userop is true", "answer_vector_userop_checked returns Ok(false)"],
            "effect": "records unhandled_userops and continues without applying a vector result or calling OS dispatch_userop"
        },
        "interpreter.syscall_router": {
            "stage": "interpreter",
            "source": "crates/fission-emulator/src/interp.rs",
            "function": "Emulator::call_other",
            "conditions": ["is_syscall_userop(name) is true"],
            "effect": "dispatches OsEnvironment::dispatch_hle(\"syscall\") instead of dispatch_userop"
        },
        "interpreter.call_other.default_zero": {
            "stage": "interpreter",
            "source": "crates/fission-emulator/src/interp.rs",
            "function": "Emulator::call_other",
            "conditions": ["after special/vector/syscall routing"],
            "effect": "sets callother_result = 0 before OS dispatch; output write receives zero unless a handler changes it"
        },
        "processor.answer_processor_userop": {
            "stage": "processor",
            "source": "crates/fission-emulator/src/os/env.rs",
            "function": "classify_processor_userop + answer_processor_userop",
            "conditions": ["classify_processor_userop(name) is Some(variant)"],
            "effect": "all built-in environments answer via this shared processor handler; returns true when handled"
        },
        "linux.dispatch_userop.segment": {
            "stage": "os_linux",
            "source": "crates/fission-emulator/src/os/linux/mod.rs",
            "function": "LinuxEnv::dispatch_userop",
            "conditions": ["match userop_name in segment_fs | segment_gs | segment (any processor)"],
            "effect": "writes callother_result using x86 FS/GS base plus last/generic offset heuristic"
        },
        "linux.dispatch_userop.swi": {
            "stage": "os_linux",
            "source": "crates/fission-emulator/src/os/linux/mod.rs",
            "function": "LinuxEnv::dispatch_userop",
            "conditions": ["userop_name == \"swi\"", "inputs[0] == 0x80", "arch.name starts_with(\"x86:LE:32\")"],
            "effect": "dispatches Linux syscall HLE and returns instruction fallthrough as callother_result"
        },
        "linux.dispatch_userop.syscall_arm_unreachable": {
            "stage": "os_linux",
            "source": "crates/fission-emulator/src/os/linux/mod.rs",
            "function": "LinuxEnv::dispatch_userop",
            "conditions": ["userop_name in syscall | sysenter", "only if called directly, not through interpreter call_other"],
            "effect": "logs and continues; interpreter routes is_syscall_userop names to dispatch_hle first, so this arm is not the executed syscall path"
        },
        "linux.dispatch_hle.syscall": {
            "stage": "os_linux",
            "source": "crates/fission-emulator/src/os/linux/mod.rs",
            "function": "LinuxEnv::dispatch_hle",
            "conditions": ["func_name == \"syscall\""],
            "effect": "selects SyscallAbi via ArchInfo/SyscallAbi::try_for_arch, decodes guest registers, models known syscall numbers, returns ENOSYS otherwise"
        },
        "linux.dispatch_hle.syscall_unknown_enosys": {
            "stage": "os_linux",
            "source": "crates/fission-emulator/src/os/linux/mod.rs",
            "function": "LinuxEnv::dispatch_hle",
            "conditions": ["syscall number maps to no canonical number or has no modeled handler"],
            "effect": "records unknown_syscalls and returns ENOSYS; emu_driver merges unknown_syscalls into unanswered counts"
        },
        "linux.dispatch_userop.unhandled": {
            "stage": "os_linux",
            "source": "crates/fission-emulator/src/os/linux/mod.rs",
            "function": "LinuxEnv::dispatch_userop",
            "conditions": ["no match after segment/syscall/swi arms and processor handler returns false"],
            "effect": "logs unhandled, increments unhandled_userops; callother_result stays zero"
        },
        "windows.dispatch_userop.segment": {
            "stage": "os_windows",
            "source": "crates/fission-emulator/src/os/windows/hle/dispatch.rs",
            "function": "WindowsEnv::dispatch_userop_inner",
            "conditions": ["match userop_name in segment_fs | segment_gs | segment (any processor)"],
            "effect": "writes callother_result using TEB/segment base heuristic"
        },
        "windows.dispatch_userop.unhandled": {
            "stage": "os_windows",
            "source": "crates/fission-emulator/src/os/windows/hle/dispatch.rs",
            "function": "WindowsEnv::dispatch_userop_inner",
            "conditions": ["no match after segment arm and processor handler returns false"],
            "effect": "logs unhandled, increments unhandled_userops; callother_result stays zero"
        },
        "windows.dispatch_hle.default_zero": {
            "stage": "os_windows",
            "source": "crates/fission-emulator/src/os/windows/hle/dispatch.rs",
            "function": "WindowsEnv::dispatch_hle_inner",
            "conditions": ["unimplemented HLE name not handled by legacy/CRT dispatch"],
            "effect": "with strict_hle returns Unimplemented (converted to interpreter error); otherwise notes hle_miss, sets return value zero, and continues"
        },
        "os.default_trait.dispatch_userop": {
            "stage": "os_default",
            "source": "crates/fission-emulator/src/os/env.rs",
            "function": "OsEnvironment::dispatch_userop default",
            "conditions": ["answer_processor_userop returns false", "environment does not override dispatch_userop (bare-metal)"],
            "effect": "warns, increments unhandled_userops, treats op as no-op returning zero"
        },
        "bare_metal.dispatch_hle.zero": {
            "stage": "os_bare_metal",
            "source": "crates/fission-emulator/src/os/bare_metal/mod.rs",
            "function": "BareMetalEnv::dispatch_hle",
            "conditions": ["any HLE/syscall name"],
            "effect": "records hle_miss and writes return value zero; no kernel behind it"
        }
    })
}

fn env_json(capability: &EnvCapability) -> Value {
    json!({
        "implementation_status": capability.status,
        "verification_status": capability.verification_status,
        "handler_present": capability.handler_present,
        "fallback_reachability": capability.fallback_reachability,
        "dispatch_paths": capability.paths,
        "conditions": capability.conditions,
        "limitations": capability.limitations,
        "evidence": capability.evidence,
    })
}

fn write_report<W: Write>(mut writer: W, report: &Value) -> Result<()> {
    serde_json::to_writer_pretty(&mut writer, report)?;
    writeln!(writer)?;
    writer.flush()?;
    Ok(())
}

fn main() -> Result<()> {
    let mut references_path = None;
    let mut output_path = None;
    let mut selected = BTreeSet::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--references" => {
                ensure!(references_path.is_none(), "duplicate --references");
                references_path = Some(
                    args.next()
                        .context("--references needs a P0-1B JSON path")?,
                );
            }
            "--output" => {
                ensure!(output_path.is_none(), "duplicate --output");
                output_path = Some(args.next().context("--output needs a file path")?);
            }
            "--language" => {
                selected.insert(
                    args.next()
                        .context("--language needs an exact Language ID")?,
                );
            }
            _ => bail!("unknown argument: {arg}"),
        }
    }
    let references_path = references_path.context("missing --references <P0-1B JSON>")?;

    ensure!(
        git(&["status", "--porcelain", "--untracked-files=no"])?.is_empty(),
        "audit requires a clean tracked checkout"
    );
    for var in ["FISSION_SLEIGH_SPEC_DIR", "FISSION_RESOURCE_ROOT"] {
        ensure!(
            std::env::var_os(var).is_none(),
            "unset {var} for a canonical audit"
        );
    }
    let revision = git(&["rev-parse", "HEAD"])?;
    let input_bytes = std::fs::read(&references_path)
        .with_context(|| format!("read P0-1B report {references_path}"))?;
    let input: ReferencesReport =
        serde_json::from_slice(&input_bytes).context("parse P0-1B report")?;
    let integrity = validate_references_input(&input, &input_bytes)?;
    let input_manifest = input.manifest;
    let InputIntegrity {
        input_digest_sha256,
        input_revision,
        input_scope,
        input_language_count,
        input_row_count,
        verified_sla_fingerprints,
        no_pinned_digest_languages,
        table_extracted_languages,
        table_ids_verified,
        rows_verified_against_sla,
        typed_declaration_rows_verified,
        table_errors,
        unresolved_callother_ops,
    } = integrity;

    let mut rows = Vec::new();
    let mut status_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut fallback_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut environment_counts: BTreeMap<&'static str, BTreeMap<&'static str, usize>> =
        BTreeMap::new();
    let mut environment_fallback_counts: BTreeMap<&'static str, BTreeMap<&'static str, usize>> =
        BTreeMap::new();
    let mut by_processor: BTreeMap<String, BTreeMap<&'static str, usize>> = BTreeMap::new();
    let mut input_rows = 0usize;
    let mut table_only_rows_skipped = 0usize;
    let mut handler_present_rows = 0usize;
    for row in input.userops {
        if !selected.is_empty() && !selected.contains(&row.key.language_id) {
            continue;
        }
        input_rows += 1;
        if !row.static_reference.referenced {
            table_only_rows_skipped += 1;
            continue;
        }
        let capability = classify_row(&row);
        *status_counts.entry(capability.status).or_default() += 1;
        *fallback_counts
            .entry(capability.fallback_reachability)
            .or_default() += 1;
        if capability.handler_present {
            handler_present_rows += 1;
        }
        for (env, env_capability) in &capability.environments {
            *environment_counts
                .entry(env)
                .or_default()
                .entry(env_capability.status)
                .or_default() += 1;
            *environment_fallback_counts
                .entry(env)
                .or_default()
                .entry(env_capability.fallback_reachability)
                .or_default() += 1;
        }
        *by_processor
            .entry(row.key.processor.clone())
            .or_default()
            .entry(capability.status)
            .or_default() += 1;
        let effect = dir_effect(&capability);
        let environments: BTreeMap<&str, Value> = capability
            .environments
            .iter()
            .map(|(env, env_capability)| (*env, env_json(env_capability)))
            .collect();
        rows.push(json!({
            "key": row.key,
            "table_userop_name": row.table_userop_name,
            "table_registered": row.table_registered,
            "typed_declaration": row.typed_declaration,
            "static_reference_site_count": row.static_reference.site_count,
            "static_reference_constructor_count": row.static_reference.constructor_count,
            "implementation_status": capability.status,
            "verification_status": VERIFICATION_STATUS_UNVERIFIED,
            "handler_present": capability.handler_present,
            "fallback_reachability": capability.fallback_reachability,
            "runtime_observed": Value::Null,
            "supported_domain": capability.supported_domain,
            "environments": environments,
            "dispatch_paths": capability.paths,
            "handler_conditions": capability.conditions,
            "evidence": capability.evidence,
            "limitations": capability.limitations,
            "dir_effect": effect,
        }));
    }
    ensure!(
        !rows.is_empty(),
        "no statically referenced userop rows selected"
    );
    let verification_counts = BTreeMap::from([(VERIFICATION_STATUS_UNVERIFIED, rows.len())]);
    let report = json!({
        "schema_version": 4,
        "audit_revision": revision,
        "references_revision": input_revision.clone(),
        "references_scope": input_scope.clone(),
        "scope": if selected.is_empty() { "all_statically_referenced_userops" } else { "selected_languages" },
        "manifest": {
            "processors": input_manifest.processors,
            "entries": input_manifest.entries,
            "canonical_language_ids": input_manifest.canonical_language_ids,
            "compiled_digest_entries": input_manifest.compiled_digest_entries,
        },
        "input_integrity": {
            "status": "verified",
            "input_report_digest": {
                "algorithm": "sha256",
                "hex": input_digest_sha256,
            },
            "input_revision": input_revision,
            "input_scope": input_scope,
            "input_language_count": input_language_count,
            "input_row_count": input_row_count,
            "embedded_manifest": {
                "processors": input_manifest.processors,
                "entries": input_manifest.entries,
                "canonical_language_ids": input_manifest.canonical_language_ids,
                "compiled_digest_entries": input_manifest.compiled_digest_entries,
                "embedded_specs_id": fission_sleigh_specs::ID,
            },
            "manifest_mapping": "exact for every input language and row key",
            "sla_fingerprints": {
                "verified_extracted_languages": verified_sla_fingerprints,
                "no_pinned_digest_languages": no_pinned_digest_languages,
                "mismatches": 0,
            },
            "sla_table_content": {
                "table_ids_verified_against_current_sla": table_ids_verified,
                "rows_verified_against_current_sla": rows_verified_against_sla,
                "userop_id_name_registration_match": "exact",
                "missing_table_userop_rows": 0,
                "typed_declaration_rows_verified_against_current_registry": typed_declaration_rows_verified,
                "typed_declaration_mismatches": 0,
            },
            "static_reference_integrity": {
                "validated": [
                    "referenced vs site_count/constructor_count consistency per row",
                    "summary totals: referenced, both, table-only, referenced-only, site count, languages with references"
                ],
                "trust_boundary": "ConstructTpl site membership/counts are inherited from the P0-1B report identified by input_revision and input_report_digest; P0-1C does not re-extract construct templates. Re-run callother_reference_audit at the recorded revision or replace the input artifact to refresh static-reference evidence.",
                "reextracted_construct_templates": false,
            },
            "duplicate_userop_keys": 0,
            "row_key_language_entry_spec_version": "exact",
            "input_summary_counts": "verified",
            "table_extracted_languages": table_extracted_languages,
            "table_errors": table_errors,
            "unresolved_callother_ops": unresolved_callother_ops,
        },
        "summary": {
            "input_rows": input_rows,
            "table_only_rows_skipped": table_only_rows_skipped,
            "referenced_rows": rows.len(),
            "implementation_status_counts": status_counts,
            "verification_status_counts": verification_counts,
            "handler_present_rows": handler_present_rows,
            "fallback_reachability_counts": fallback_counts,
            "runtime_observed_rows": 0,
            "oracle_verified_rows": 0,
            "by_environment_implementation_status": environment_counts,
            "by_environment_fallback_reachability": environment_fallback_counts,
            "by_processor_implementation_status": by_processor,
            "selected_languages": selected.len(),
        },
        "field_semantics": {
            "implementation_status": {
                "full": "concrete handler implements the userop's exact modeled semantics within the emulator execution model over the row's declared supported domain with no known partial component; not ISA-wide completeness and not verification (see verification_status)",
                "partial": "concrete handler is present and the row is in its declared domain, but known model limitations, guarded operands, abstractions (for example timing-free no-ops or synthetic counters), or unproven operand/width admission remain",
                "zero_fallback": "no applicable concrete handler for this row in this environment; execution reaches the default zero/unhandled/HLE-miss path and records an unanswered counter",
                "unsupported": "a concrete handler exists by name, but the row's processor/language/ABI/width/endian domain is outside its supported semantics; handler presence does not imply support",
                "architectural_trap": "the interpreter raises an explicit architectural trap before semantic dispatch (for example GuestTrap::InvalidInstruction); this is distinct from unsupported handler semantics and from zero fallback",
                "unknown": "no capability claim is made (for example the table row has no userop name to classify)"
            },
            "verification_status": {
                "unverified": "static source mapping only; no runtime observation or independent oracle verification is recorded in this audit (all rows)",
                "runtime_observed": "reserved for rows with observed runtime execution evidence (none in this static audit)",
                "oracle_verified": "reserved for rows checked by an independent oracle (P0-1E; none in this static audit)"
            },
            "handler_present": "a concrete handler path is selected for this userop name and row metadata in this environment; for guarded arms that reject the row's processor/language, false",
            "fallback_reachability": {
                "observed": "fallback was actually observed in runtime execution (none in this static audit)",
                "proven": "source guarantees the fallback path for every dispatch of this row in this environment given its row metadata; this is conditional on the userop being dispatched and does not prove constructor selection, operand shape, or runtime reachability",
                "potential": "source can reach fallback for some runtime operand, configuration, shape, or unknown syscall number, but the static row does not establish that condition",
                "excluded": "source dispatch path for this row's environment/domain cannot reach an unanswered/zero fallback (handler answers or traps/errors before fallback)",
                "unknown": "fallback reachability cannot be determined from the static evidence"
            },
            "runtime_observed": "always null in this static audit; null means unmeasured, not observed-false",
            "supported_domain": "row-specific domain constraints: processor/ISA, language variant, endianness/width, ABI selection, operand guards, and whether this row matches",
            "environments": "independent Linux, Windows, and bare-metal capability records with their own implementation_status, verification_status, handler_present, fallback_reachability, paths, conditions, limitations, and evidence; verification_status is recorded per environment so future rows can differ by environment"
        },
        "runtime_observation_semantics": "runtime_observed is null for every row: this audit is static and does not execute guest instructions; null means unmeasured, not observed-false",
        "verification_semantics": "verification_status is unverified for every row; implementation_status is not oracle or runtime verification, and P0-1E independent evidence is still pending",
        "dispatch_catalog": dispatch_catalog(),
        "verification_propagation": {
            "mechanism": "EmulatorMetrics::unhandled_userops, hle_misses, and unknown_syscalls are merged by fission-dir::emu_driver::unanswered_counts; ground_truth treats a run that reached an unanswered operation as a non-verdict until the first unanswered point",
            "sources": [
                "crates/fission-dir/src/emu_driver.rs",
                "crates/fission-dir/src/ground_truth.rs"
            ],
            "tests": [
                "crates/fission-dir/tests/integration/ground_truth_unhandled_userop.rs",
                "crates/fission-emulator/tests/integration/unanswered_dispatch_is_counted.rs"
            ]
        },
        "rows": rows,
        "limitations": [
            "Classification is based on the built-in Linux, Windows, and BareMetal environments and current concrete dispatch code; a third-party OsEnvironment can replace dispatch_userop/dispatch_hle behavior",
            "Static P0-1B rows contain names and site counts but not per-site operand/output widths or runtime input values, so vector width admission, swi input 0x80 guards, and syscall numbers are not proven per site",
            "Processor, OS userop, and syscall dispatch are largely name-based; rows whose processor/ABI/width is outside a handler's declared domain are marked unsupported even where runtime code would intercept or answer by name",
            "zero_fallback documents current default behavior, not a semantic implementation; P0-2 must remove zero fallback or return explicit Unsupported/Unknown",
            "verification_status is unverified for every row: implementation_status is static source mapping, not runtime or independent oracle verification",
            "fallback_reachability is source-level evidence conditional on a UserOp being dispatched; it does not prove constructor selection, operand shape, or runtime reachability",
            "This audit maps concrete handler source conditions; apart from syscall ABI selection via ArchInfo, it does not assess loader/ArchInfo/format support for every language, and a static P0-1B row may reference an unreachable constructor",
            "Symbolic and abstract backend mappings (P0-1D) and independent oracle evidence (P0-1E) are separate audit stages; implementation_status here is static source mapping"
        ],
    });
    match output_path {
        Some(path) => {
            let file = File::create(&path).with_context(|| format!("create output {path}"))?;
            write_report(BufWriter::new(file), &report)?;
        }
        None => {
            let stdout = std::io::stdout();
            write_report(BufWriter::new(stdout.lock()), &report)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(language_id: &str, processor: &str, name: &str) -> InputRow {
        InputRow {
            key: ReferenceKey {
                language_id: language_id.to_string(),
                processor: processor.to_string(),
                entry: "entry".to_string(),
                spec_version: "spec".to_string(),
                userop_id: 1,
            },
            table_userop_name: Some(name.to_string()),
            table_registered: true,
            typed_declaration: false,
            static_reference: InputStaticReference {
                referenced: true,
                site_count: 1,
                constructor_count: 1,
            },
        }
    }

    #[test]
    fn unknown_name_is_explicit_zero_fallback_without_handler() {
        let cap = classify_row(&row("PowerPC:BE:32:default", "PowerPC", "noSuchUserop"));
        assert_eq!(cap.status, "zero_fallback");
        assert!(!cap.handler_present);
        assert_eq!(cap.fallback_reachability, "proven");
        assert_eq!(cap.environments["linux"].status, "zero_fallback");
        assert_eq!(cap.environments["linux"].fallback_reachability, "proven");
        assert!(cap.paths.contains(&"os.default_trait.dispatch_userop"));
    }

    #[test]
    fn unregistered_index_stays_unknown() {
        let mut input = row("x86:LE:64:default", "x86", "ignored");
        input.table_userop_name = None;
        let cap = classify_row(&input);
        assert_eq!(cap.status, "unknown");
        assert!(!cap.handler_present);
        assert_eq!(cap.fallback_reachability, "unknown");
        assert_eq!(cap.environments["linux"].status, "unknown");
        assert_eq!(cap.environments["linux"].fallback_reachability, "unknown");
    }

    #[test]
    fn processor_and_vector_capabilities_use_real_classifiers() {
        let rdtsc = classify_row(&row("x86:LE:64:default", "x86", "rdtsc"));
        assert_eq!(rdtsc.status, "partial");
        assert!(rdtsc.handler_present);
        assert_eq!(rdtsc.fallback_reachability, "excluded");
        assert!(rdtsc.paths.contains(&"processor.answer_processor_userop"));

        let cpuid = classify_row(&row("x86:LE:64:default", "x86", "cpuid_basic_info"));
        assert_eq!(cpuid.status, "partial");
        assert_eq!(cpuid.fallback_reachability, "potential");
        assert_eq!(cpuid.supported_domain["variant"], "Cpuid");

        let neon = classify_row(&row("AARCH64:LE:64:v8A", "AARCH64", "NEON_ext"));
        assert_eq!(neon.status, "partial");
        assert_eq!(neon.fallback_reachability, "potential");
        assert!(neon.paths.contains(&"interpreter.vector_userop"));
        assert_eq!(neon.supported_domain["isa"], "aarch64");
        assert_eq!(neon.supported_domain["row_in_domain"], true);
        assert!(
            neon.supported_domain["writeback_contract"]["allowed_output_bytes"] == json!([8, 16])
        );
    }

    #[test]
    fn vector_domain_and_handler_only_contracts_are_distinguished() {
        let be = classify_row(&row("AARCH64:BE:64:v8A", "AARCH64", "NEON_ext"));
        assert_eq!(be.status, "unsupported");
        assert!(be.handler_present);
        assert_eq!(be.fallback_reachability, "proven");
        assert_eq!(be.supported_domain["endian_matches"], false);

        let wrong_processor = classify_row(&row("x86:LE:64:default", "x86", "NEON_ext"));
        assert_eq!(wrong_processor.status, "unsupported");
        assert_eq!(wrong_processor.fallback_reachability, "potential");
        assert_eq!(wrong_processor.supported_domain["processor_matches"], false);

        let crc32 = classify_row(&row("x86:LE:64:default", "x86", "crc32"));
        assert_eq!(crc32.status, "partial");
        assert!(crc32.handler_present);
        assert_eq!(crc32.fallback_reachability, "potential");
        assert_eq!(crc32.supported_domain["isa"], "x86");
        assert!(crc32.supported_domain["writeback_contract"].is_null());
        assert!(crc32.paths.contains(&"interpreter.vector_userop.unhandled"));
    }

    #[test]
    fn syscall_domain_tracks_abi_selection_and_width() {
        let x86 = classify_row(&row("x86:LE:64:default", "x86", "syscall"));
        assert_eq!(x86.status, "partial");
        assert_eq!(x86.environments["linux"].status, "partial");
        assert_eq!(x86.environments["windows"].status, "zero_fallback");
        assert_eq!(x86.environments["bare_metal"].status, "zero_fallback");
        assert_eq!(x86.environments["linux"].fallback_reachability, "potential");
        assert_eq!(
            x86.environments["windows"].fallback_reachability,
            "potential"
        );
        assert_eq!(
            x86.environments["bare_metal"].fallback_reachability,
            "proven"
        );
        assert_eq!(x86.fallback_reachability, "proven");
        assert_eq!(
            x86.supported_domain["abi_selection"],
            "explicit_architecture"
        );
        assert_eq!(x86.supported_domain["selected_abi"]["number_reg"], "RAX");

        let powerpc = classify_row(&row("PowerPC:BE:32:default", "PowerPC", "syscall"));
        assert_eq!(powerpc.status, "partial");
        assert_eq!(powerpc.environments["linux"].status, "partial");
        assert!(powerpc.handler_present);
        assert_eq!(powerpc.fallback_reachability, "proven");
        assert_eq!(
            powerpc.supported_domain["abi_selection"],
            "explicit_architecture"
        );
        assert_eq!(powerpc.supported_domain["selected_abi"]["number_reg"], "r0");

        let compat32 = classify_row(&row("x86:LE:64:compat32", "x86", "syscall"));
        assert_eq!(compat32.status, "unsupported");
        assert_eq!(
            compat32.supported_domain["abi_selection"],
            "x86_compat32_unverified"
        );

        let x86_16 = classify_row(&row("x86:LE:16:Real Mode", "x86", "sysenter"));
        assert_eq!(x86_16.status, "unsupported");
        assert_eq!(
            x86_16.supported_domain["abi_selection"],
            "architecture_info_error"
        );

        let ilp32 = classify_row(&row("AARCH64:LE:32:ilp32", "AARCH64", "CallSupervisor"));
        assert_eq!(ilp32.status, "unsupported");
        assert_eq!(
            ilp32.supported_domain["abi_selection"],
            "language_width_mismatch"
        );

        let aarch64 = classify_row(&row("AARCH64:LE:64:v8A", "AARCH64", "CallSupervisor"));
        assert_eq!(aarch64.status, "partial");
        assert_eq!(
            aarch64.supported_domain["abi_selection"],
            "explicit_architecture"
        );
    }

    #[test]
    fn segment_and_swi_do_not_promote_across_processors() {
        let segment_x86 = classify_row(&row("x86:LE:32:default", "x86", "segment"));
        assert_eq!(segment_x86.status, "partial");
        assert_eq!(segment_x86.environments["linux"].status, "partial");
        assert_eq!(
            segment_x86.environments["linux"].fallback_reachability,
            "excluded"
        );
        assert_eq!(
            segment_x86.environments["bare_metal"].status,
            "zero_fallback"
        );
        assert_eq!(segment_x86.fallback_reachability, "proven");
        assert!(segment_x86.handler_present);

        let segment_other = classify_row(&row("HCS12:BE:24:default", "HCS12", "segment"));
        assert_eq!(segment_other.status, "unsupported");
        assert_eq!(segment_other.environments["linux"].status, "unsupported");
        assert_eq!(
            segment_other.environments["linux"].fallback_reachability,
            "excluded"
        );
        assert!(segment_other.handler_present);
        assert_eq!(segment_other.supported_domain["row_in_domain"], false);

        let swi_x86 = classify_row(&row("x86:LE:32:default", "x86", "swi"));
        assert_eq!(swi_x86.status, "partial");
        assert_eq!(swi_x86.environments["linux"].status, "partial");
        assert_eq!(
            swi_x86.environments["linux"].fallback_reachability,
            "potential"
        );
        assert_eq!(swi_x86.fallback_reachability, "proven");
        assert_eq!(swi_x86.supported_domain["arch_guard_matches"], true);

        let swi_16 = classify_row(&row("x86:LE:16:Real Mode", "x86", "swi"));
        assert_eq!(swi_16.status, "zero_fallback");
        assert!(!swi_16.handler_present);
        assert_eq!(swi_16.fallback_reachability, "proven");
        assert_eq!(swi_16.supported_domain["arch_guard_matches"], false);

        let swi_arm = classify_row(&row("ARM:LE:32:v7", "ARM", "swi"));
        assert_eq!(swi_arm.status, "zero_fallback");
        assert!(!swi_arm.handler_present);
    }

    #[test]
    fn architectural_trap_is_distinct_from_unsupported_and_fallback() {
        let invalid = classify_row(&row(
            "x86:LE:64:default",
            "x86",
            "invalidInstructionException",
        ));
        assert_eq!(invalid.status, "architectural_trap");
        assert!(invalid.handler_present);
        assert_eq!(invalid.fallback_reachability, "excluded");
        assert_eq!(invalid.environments["linux"].status, "architectural_trap");
        assert_eq!(
            combine_status(&["architectural_trap"]),
            "architectural_trap"
        );
        assert_eq!(combine_status(&["unsupported"]), "unsupported");

        let x87 = classify_row(&row("x86:LE:64:default", "x86", "x87CheckPending"));
        assert_eq!(x87.status, "partial");
        assert_eq!(x87.fallback_reachability, "excluded");

        let x87_wrong = classify_row(&row("PowerPC:BE:32:default", "PowerPC", "x87CheckPending"));
        assert_eq!(x87_wrong.status, "unsupported");
        assert_eq!(x87_wrong.fallback_reachability, "excluded");
    }

    #[test]
    fn fallback_reachability_combines_evidence_levels() {
        assert_eq!(
            combine_fallback_reachability(&["excluded", "excluded"]),
            "excluded"
        );
        assert_eq!(
            combine_fallback_reachability(&["excluded", "potential"]),
            "potential"
        );
        assert_eq!(
            combine_fallback_reachability(&["excluded", "proven"]),
            "proven"
        );
        assert_eq!(
            combine_fallback_reachability(&["proven", "observed"]),
            "observed"
        );
        assert_eq!(
            combine_fallback_reachability(&["excluded", "unknown"]),
            "unknown"
        );
    }

    #[test]
    fn processor_domains_include_mips_isa_switch_and_cortex_m_variants() {
        let mips = classify_row(&row("MIPS:BE:32:default", "MIPS", "setISAMode"));
        assert_eq!(mips.status, "partial");
        assert_eq!(mips.fallback_reachability, "excluded");

        let arm = classify_row(&row("ARM:LE:32:v7", "ARM", "setISAMode"));
        assert_eq!(arm.status, "partial");

        let hint = classify_row(&row("ARM:LE:32:v7", "ARM", "HintYield"));
        assert_eq!(hint.status, "partial");

        let exclusive = classify_row(&row("ARM:LE:32:v7", "ARM", "ExclusiveAccess"));
        assert_eq!(exclusive.status, "partial");

        let cortex = classify_row(&row("ARM:LE:32:Cortex", "ARM", "getMainStackPointer"));
        assert_eq!(cortex.status, "full");
        assert_eq!(cortex.fallback_reachability, "excluded");

        let v8m = classify_row(&row("ARM:LE:32:v8-m", "ARM", "getMainStackPointer"));
        assert_eq!(v8m.status, "full");

        let non_m = classify_row(&row("ARM:LE:32:v7", "ARM", "getMainStackPointer"));
        assert_eq!(non_m.status, "unsupported");
        assert!(non_m.handler_present);
        assert_eq!(non_m.fallback_reachability, "excluded");

        let rdtsc_arm = classify_row(&row("ARM:LE:32:v7", "ARM", "rdtsc"));
        assert_eq!(rdtsc_arm.status, "unsupported");
        assert_eq!(rdtsc_arm.fallback_reachability, "excluded");
    }

    #[test]
    fn verification_status_constant_is_unverified() {
        assert_eq!(VERIFICATION_STATUS_UNVERIFIED, "unverified");
    }

    #[test]
    fn env_json_exposes_per_environment_verification_and_fallback_fields() {
        let cap = classify_row(&row("x86:LE:64:default", "x86", "syscall"));
        let linux = env_json(&cap.environments["linux"]);
        assert_eq!(linux["implementation_status"], "partial");
        assert_eq!(linux["verification_status"], "unverified");
        assert_eq!(linux["fallback_reachability"], "potential");
        let windows = env_json(&cap.environments["windows"]);
        assert_eq!(windows["implementation_status"], "zero_fallback");
        assert_eq!(windows["verification_status"], "unverified");
        assert_eq!(windows["fallback_reachability"], "potential");
    }
}
