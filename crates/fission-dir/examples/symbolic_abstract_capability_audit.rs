//! P-code+ P0-1D: symbolic, concolic, abstract, and supporting backend
//! capability mapping for statically referenced UserOps.
//!
//! This audit consumes the P0-1B CALLOTHER reference report and classifies
//! every statically referenced UserOp row independently for:
//! symbolic execution, concolic execution, abstract interpretation, NIR/HIR
//! preservation, optimizer handling, DIR verification propagation, and solver
//! constraint representation.
//!
//! Concrete backend capability from P0-1C is never read or inherited: each
//! backend is classified from its own source path and recorded with an
//! independent implementation status, verification status, and mechanism
//! reference. No IR, registry, crate, or runtime behavior is changed.

use anyhow::{Context, Result, bail, ensure};
use fission_core::architecture::BinaryLoadSpec;
use fission_cspec::CspecDocument;
use fission_emulator::arch::vector::is_known_vector_userop;
use fission_pcode_ir::BackendIntrinsicCapabilities;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::process::Command;

const VERIFICATION_UNVERIFIED: &str = "unverified";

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

#[derive(Clone, Copy)]
struct BackendCapability {
    implementation_status: &'static str,
    verification_status: &'static str,
    semantic_handler_present: bool,
    mechanism_present: bool,
    mechanism: &'static str,
}

impl BackendCapability {
    const fn new(
        implementation_status: &'static str,
        semantic_handler_present: bool,
        mechanism_present: bool,
        mechanism: &'static str,
    ) -> Self {
        Self {
            implementation_status,
            verification_status: VERIFICATION_UNVERIFIED,
            semantic_handler_present,
            mechanism_present,
            mechanism,
        }
    }

    fn to_json(self) -> Value {
        json!({
            "implementation_status": self.implementation_status,
            "verification_status": self.verification_status,
            "semantic_handler_present": self.semantic_handler_present,
            "mechanism_present": self.mechanism_present,
            "mechanism": self.mechanism,
        })
    }
}

struct RowBackends {
    symbolic: BackendCapability,
    concolic: BackendCapability,
    abstract_interpretation: BackendCapability,
    nir_hir: BackendCapability,
    pcode_optimizer: BackendCapability,
    nir_optimizer: BackendCapability,
    dir: BackendCapability,
    solver: BackendCapability,
}

impl RowBackends {
    fn entries(&self) -> [(&'static str, BackendCapability); 8] {
        [
            ("symbolic", self.symbolic),
            ("concolic", self.concolic),
            ("abstract_interpretation", self.abstract_interpretation),
            ("nir_hir", self.nir_hir),
            ("pcode_optimizer", self.pcode_optimizer),
            ("nir_optimizer", self.nir_optimizer),
            ("dir", self.dir),
            ("solver", self.solver),
        ]
    }

    fn to_json(&self) -> BTreeMap<&'static str, Value> {
        self.entries()
            .into_iter()
            .map(|(backend, capability)| (backend, capability.to_json()))
            .collect()
    }
}

#[derive(Default)]
struct BackendTally {
    implementation_status: BTreeMap<&'static str, usize>,
    verification_status: BTreeMap<&'static str, usize>,
    semantic_handler_present_rows: usize,
    mechanism_present_rows: usize,
    mechanism_counts: BTreeMap<&'static str, usize>,
}

impl BackendTally {
    fn record(&mut self, capability: BackendCapability) {
        *self
            .implementation_status
            .entry(capability.implementation_status)
            .or_default() += 1;
        *self
            .verification_status
            .entry(capability.verification_status)
            .or_default() += 1;
        if capability.semantic_handler_present {
            self.semantic_handler_present_rows += 1;
        }
        if capability.mechanism_present {
            self.mechanism_present_rows += 1;
        }
        *self
            .mechanism_counts
            .entry(capability.mechanism)
            .or_default() += 1;
    }

    fn to_json(&self) -> Value {
        json!({
            "implementation_status_counts": self.implementation_status,
            "verification_status_counts": self.verification_status,
            "semantic_handler_present_rows": self.semantic_handler_present_rows,
            "mechanism_present_rows": self.mechanism_present_rows,
            "mechanism_counts": self.mechanism_counts,
        })
    }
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

fn audit_load_spec(language_id: &str) -> BinaryLoadSpec {
    BinaryLoadSpec::new(
        "raw",
        0,
        language_id,
        "default",
        "pcode-plus-symbolic-abstract-capability-audit",
    )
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
                row.static_reference.site_count > 0
                    && row.static_reference.constructor_count > 0
                    && row.static_reference.constructor_count <= row.static_reference.site_count,
                "P0-1B row {} userop {} has inconsistent referenced site/constructor counts ({}/{})",
                row.key.language_id,
                row.key.userop_id,
                row.static_reference.site_count,
                row.static_reference.constructor_count
            );
            referenced_rows += 1;
            static_reference_site_count += row.static_reference.site_count;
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
            fission_pcode_ir::SemanticBackend::Symbolic,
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

fn embedded_cspec_empty_fixup_names() -> Result<(BTreeSet<String>, usize, usize)> {
    let mut names = BTreeSet::new();
    let mut parsed = 0usize;
    let mut unparsed = 0usize;
    for (path, bytes) in fission_sleigh_specs::files()? {
        if !path.ends_with(".cspec") {
            continue;
        }
        let text = match std::str::from_utf8(&bytes) {
            Ok(text) => text,
            Err(_) => {
                unparsed += 1;
                continue;
            }
        };
        let Some(document) = CspecDocument::parse_str(text) else {
            unparsed += 1;
            continue;
        };
        parsed += 1;
        for fixup in document.callotherfixups {
            if fixup.noop_body {
                names.insert(fixup.targetop);
            }
        }
    }
    Ok((names, parsed, unparsed))
}

fn classify_backends(name: &str, cspec_empty_fixups: &BTreeSet<String>) -> RowBackends {
    let is_vector = is_known_vector_userop(name);
    let is_trap = name == "invalidInstructionException";
    let is_x87_check = name == "x87CheckPending";
    let is_neon_fused = matches!(name, "NEON_fpmuladd" | "NEON_fpmulsub");
    let is_cspec_empty_fixup = cspec_empty_fixups.contains(name);

    let symbolic = if is_trap {
        BackendCapability::new(
            "architectural_trap",
            false,
            true,
            "interpreter_trap_before_dispatch",
        )
    } else if is_x87_check {
        BackendCapability::new(
            "unsupported",
            false,
            true,
            "interpreter_x87_pending_concrete_check",
        )
    } else if is_vector {
        BackendCapability::new("unsupported", false, true, "vector_userop_concrete_only")
    } else {
        BackendCapability::new(
            "unsupported",
            false,
            true,
            "callother_concrete_dispatch_only",
        )
    };

    let concolic = if is_trap {
        BackendCapability::new(
            "architectural_trap",
            false,
            true,
            "interpreter_trap_before_path_constraint",
        )
    } else if is_x87_check {
        BackendCapability::new(
            "unsupported",
            false,
            true,
            "interpreter_x87_pending_concrete_check",
        )
    } else if is_vector {
        BackendCapability::new("unsupported", false, true, "vector_userop_concrete_only")
    } else {
        BackendCapability::new(
            "unsupported",
            false,
            true,
            "callother_concrete_dispatch_only",
        )
    };

    let abstract_interpretation =
        BackendCapability::new("unsupported", false, true, "prehir_call_top");

    let (nir_mechanism, nir_optimizer_mechanism, dir_mechanism) = if is_neon_fused {
        (
            "neon_fpmul_binary_lowering",
            "binary_or_call_side_effect_barrier",
            "binary_or_opaque_call_event",
        )
    } else if is_cspec_empty_fixup {
        (
            "opaque_call_or_cspec_fixup_candidate_elision",
            "prepass_absence_or_call_side_effect_barrier",
            "opaque_call_event_or_cspec_fixup_candidate_absence",
        )
    } else {
        (
            "opaque_call_or_structural_elision",
            "call_side_effect_barrier",
            "opaque_call_event_and_concrete_refusal",
        )
    };

    RowBackends {
        symbolic,
        concolic,
        abstract_interpretation,
        nir_hir: BackendCapability::new("partial", false, true, nir_mechanism),
        pcode_optimizer: BackendCapability::new(
            "partial",
            false,
            true,
            "conservative_opaque_barrier",
        ),
        nir_optimizer: BackendCapability::new("partial", false, true, nir_optimizer_mechanism),
        dir: BackendCapability::new("partial", false, true, dir_mechanism),
        solver: BackendCapability::new("unsupported", false, false, "no_intrinsic_constraint_node"),
    }
}

fn backend_catalog(
    cspec_empty_fixups: &BTreeSet<String>,
    cspec_files_parsed: usize,
    cspec_files_unparsed: usize,
    cspec_candidate_rows: usize,
) -> Value {
    json!({
        "symbolic_execution": {
            "owner": "crates/fission-emulator/src/interp.rs, shadow_ops.rs, pcode/eval.rs, core.rs",
            "summary": "CALLOTHER executes through concrete OS/processor/vector dispatch; the symbolic shadow has no CallOther expression converter, so output shadows are cleared and symbolic input dependencies are lost. Triton/fission-sym drivers reuse this same emulator shadow.",
            "mechanisms": {
                "callother_concrete_dispatch_only": {
                    "description": "Interpreter StepResult::CallOther calls Emulator::call_other after shadow application. apply_symbolic_shadow_to_op has no CallOther arm: its default arm clears the output shadow when an output exists, then concrete dispatch writes the concrete result (which also clears the covered shadow bytes). No SymExpr node is built from symbolic inputs.",
                    "symbolic_expression_conversion": "absent",
                    "output_shadow_effect": "cleared",
                    "concrete_dispatch_result": "written_as_concrete_output",
                    "limitations": [
                        "A result depending on a symbolic input is concretized; a later branch on it has no symbolic condition node.",
                        "No per-userop symbolic effect model (memory, register, trap, or control) exists.",
                        "Concrete OS/processor dispatch may answer or reach the concrete zero fallback, but that is not symbolic capability."
                    ],
                    "evidence": [
                        "crates/fission-emulator/src/interp.rs",
                        "crates/fission-emulator/src/shadow_ops.rs",
                        "crates/fission-emulator/src/pcode/eval.rs",
                        "crates/fission-emulator/src/core/init.rs"
                    ]
                },
                "vector_userop_concrete_only": {
                    "description": "Vector UserOps bypass call_other through answer_vector_userop_checked. The handler reads and writes concrete varnode bytes; packed VEX FP explicitly refuses Symbolic shadow mode with an error, while other vector handlers execute concretely. No symbolic expression transfer exists.",
                    "symbolic_expression_conversion": "absent",
                    "output_shadow_effect": "cleared_or_concretely_overwritten",
                    "limitations": [
                        "Symbolic vector operands are not evaluated lane-wise symbolically.",
                        "Packed VEX FP handlers fail closed in Symbolic mode; other vector handlers may silently concretize symbolic inputs.",
                        "No vector symbolic expression model is present in fission-solver or the shadow layer."
                    ],
                    "evidence": [
                        "crates/fission-emulator/src/interp.rs",
                        "crates/fission-emulator/src/arch/vector/mod.rs",
                        "crates/fission-emulator/src/arch/vector/x86/packed_fp.rs"
                    ]
                },
                "interpreter_x87_pending_concrete_check": {
                    "description": "call_other has an interpreter special case for x87CheckPending that reads the concrete FPUStatusWord register and traps when bit 0x80 is set. It does not inspect or construct a symbolic condition for the pending flag.",
                    "symbolic_expression_conversion": "absent",
                    "output_shadow_effect": "no_symbolic_output",
                    "limitations": [
                        "FPUStatusWord symbolic dependence is not represented in the pending check.",
                        "Invalid operand shape is an interpreter error, not a symbolic effect."
                    ],
                    "evidence": [
                        "crates/fission-emulator/src/interp.rs",
                        "crates/fission-emulator/src/core/abi.rs"
                    ]
                },
                "interpreter_trap_before_dispatch": {
                    "description": "invalidInstructionException raises GuestTrap::InvalidInstruction before OS dispatch. The trap behavior is explicit and preserved as an execution failure; it is not a symbolic value conversion and is not zero fallback.",
                    "symbolic_expression_conversion": "not_applicable_trap",
                    "limitations": [
                        "No symbolic trap event/value is produced; execution errors out before OS dispatch.",
                        "This status records an explicit architectural trap, not semantic implementation of a value-producing UserOp."
                    ],
                    "evidence": [
                        "crates/fission-emulator/src/interp.rs"
                    ]
                }
            }
        },
        "concolic_execution": {
            "owner": "crates/fission-emulator/src/interp.rs, shadow_ops.rs, concolic.rs; crates/fission-sym/src/manager.rs, state.rs",
            "summary": "SimulationManager enables the emulator Symbolic shadow and forks only on CBranch nodes emitted from that shadow. It has no CallOther/userop-specific transfer: concrete dispatch results, output shadow clearing, and symbolic dependency loss are inherited from the emulator symbolic path rather than modeled.",
            "mechanisms": {
                "callother_concrete_dispatch_only": {
                    "description": "The concrete call_other result is written while the output shadow is cleared. ConcolicPathState captures MachineState per-byte shadows and GuestRuntimeState (including callother_result), but no symbolic expression or path constraint is recorded for a UserOp result; SimulationManager only forks when a CBranch produces a shadow condition_node.",
                    "concrete_result_symbolic_propagation": "none",
                    "symbolic_path_constraint": "absent",
                    "limitations": [
                        "A symbolic input reaching a UserOp is concretized; a later branch on that result becomes concrete and can be missed by concolic exploration.",
                        "fission-sym/src has no CallOther/userop handler or userop-aware state propagation.",
                        "Snapshot/restore preserves concrete state and shadows, not a semantic UserOp summary."
                    ],
                    "evidence": [
                        "crates/fission-emulator/src/interp.rs",
                        "crates/fission-emulator/src/shadow_ops.rs",
                        "crates/fission-emulator/src/concolic.rs",
                        "crates/fission-sym/src/manager.rs",
                        "crates/fission-sym/src/state.rs"
                    ]
                },
                "vector_userop_concrete_only": {
                    "description": "Vector handlers operate on concrete varnode bytes; packed VEX FP rejects Symbolic mode and other vector handlers do not build concolic expressions. Concolic exploration has no vector lane symbolic transfer.",
                    "concrete_result_symbolic_propagation": "none",
                    "limitations": [
                        "Symbolic vector inputs are concretized or a fail-closed error is raised for packed VEX FP.",
                        "No path constraint is emitted for vector UserOp results."
                    ],
                    "evidence": [
                        "crates/fission-emulator/src/interp.rs",
                        "crates/fission-emulator/src/arch/vector/mod.rs",
                        "crates/fission-emulator/src/arch/vector/x86/packed_fp.rs",
                        "crates/fission-sym/src/manager.rs"
                    ]
                },
                "interpreter_x87_pending_concrete_check": {
                    "description": "The concrete pending-bit check reads FPUStatusWord and traps/continues; there is no symbolic condition for the status bit in the concolic branch set.",
                    "concrete_result_symbolic_propagation": "none",
                    "limitations": [
                        "The pending check is concrete-only; symbolic FPUStatusWord dependence is not constrained.",
                        "No path constraint records the check's bit."
                    ],
                    "evidence": [
                        "crates/fission-emulator/src/interp.rs",
                        "crates/fission-sym/src/manager.rs"
                    ]
                },
                "interpreter_trap_before_path_constraint": {
                    "description": "invalidInstructionException returns GuestTrap before dispatch. SimulationManager treats a run error as a deadended state; the trap is explicit but is not encoded as a symbolic path constraint or branch event.",
                    "symbolic_path_constraint": "absent",
                    "limitations": [
                        "Trap behavior is an execution error/deadended state, not a concolic branch constraint.",
                        "This status records an explicit architectural trap, not semantic value modeling."
                    ],
                    "evidence": [
                        "crates/fission-emulator/src/interp.rs",
                        "crates/fission-sym/src/manager.rs"
                    ]
                }
            }
        },
        "abstract_interpretation": {
            "owner": "crates/fission-midend-prehir/src/vsa/transfer.rs, solver.rs; crates/fission-pcode/src/midend/vsa/mod.rs",
            "summary": "PreHIR Value Set Analysis (CircleRange/KnownBits) evaluates calls conservatively as top; no UserOp identity, range/state/effect, or trap model exists. P-code abstract passes (known_bits, cond_const) similarly forget or havoc on unknown CallOther. Conservative top is sound only as an unknown over-approximation, not semantic implementation.",
            "mechanisms": {
                "prehir_call_top": {
                    "description": "transfer::eval_expr matches PreHirExpr::Call in its catch-all `_ => CircleRange::top(64)` arm; solver::propagate_stmt joins top into any assignment receiving the call result. Args/results are not related by any UserOp contract, and state/memory/effect/trap behavior is not propagated.",
                    "value_range_transfer": "top",
                    "state_effect_transfer": "none",
                    "identity_aware_transfer": false,
                    "limitations": [
                        "PreHIR VSA is flow-insensitive for names and treats calls as top; it cannot prove uop-specific ranges or effects.",
                        "P-code known_bits returns an empty/default environment for unknown CallOther (except explicit noop_userops) and cond_const clears tracked bytes; cond_const is a research prototype not wired into production.",
                        "No abstract domain consumes IntrinsicDeclaration or names to refine transfer."
                    ],
                    "supporting_abstract_analyses": [
                        "crates/fission-pcode-ir/src/pcode/optimizer/passes/known_bits.rs",
                        "crates/fission-pcode-ir/src/pcode/optimizer/passes/cond_const.rs"
                    ],
                    "evidence": [
                        "crates/fission-midend-prehir/src/vsa/transfer.rs",
                        "crates/fission-midend-prehir/src/vsa/solver.rs",
                        "crates/fission-pcode/src/midend/vsa/mod.rs",
                        "crates/fission-pcode-ir/src/pcode/optimizer/passes/known_bits.rs",
                        "crates/fission-pcode-ir/src/pcode/optimizer/passes/cond_const.rs"
                    ]
                }
            }
        },
        "nir_hir": {
            "owner": "crates/fission-pcode/src/midend/builder/expr/call.rs, materialize/mod.rs, cfg.rs, orchestrate.rs; crates/fission-midend-prehir/src/ir/convert.rs",
            "summary": "CALLOTHER is lowered to an opaque Call expression named by the UserOp (or __pcodeop_<id>/__pcodeop_unknown when unresolved), with arguments and a result type inferred from width (or packed FP vector type). PreHIR to HIR conversion preserves target/args/type, but no typed effect/identity semantics is attached. This is the NIR/HIR builder stage, which runs after the raw P-code optimizer; the cspec empty-fixup prepass runs inside this stage before the builder, and structural marker elision can also omit specific no-output CALLOTHERs.",
            "cspec_empty_fixup_userops": cspec_empty_fixups,
            "cspec_files_parsed": cspec_files_parsed,
            "cspec_files_unparsed": cspec_files_unparsed,
            "cspec_empty_fixup_candidate_group": {
                "row_count": cspec_candidate_rows,
                "confirmed_eliminated_rows": 0,
                "name_set_scope": "global name set across parsed embedded .cspec files; not resolved by processor, language, or compiler specification",
                "required_application_criteria": [
                    "processor",
                    "language_id",
                    "compiler_specification",
                    "userop_identity",
                    "operand_output_shape"
                ],
                "available_in_p0_1b_row": [
                    "processor",
                    "language_id",
                    "userop_identity"
                ],
                "unresolved_from_p0_1b_row": [
                    "compiler_specification",
                    "operand_output_shape"
                ],
                "note": "row_count is a candidate group whose UserOp name appears in at least one empty <callotherfixup> declaration; no row is confirmed stripped by this audit"
            },
            "mechanisms": {
                "opaque_call_or_structural_elision": {
                    "description": "lower_callother emits PreHirExpr::Call { target: userop_name, args: lowered inputs[1..], ty: output width type or Unknown, origin: None }. prehir_expr_to_hir_expr preserves target/args/ty. No UserOp semantic declaration/effect contract is attached; expression-side-effect queries treat calls as side-effecting unless they are known pure intrinsics. In addition, materialize can structurally elide a no-output CallOther when it is a same-instruction call-adjacent marker or guarded-trap marker, so structure preservation is conditional rather than guaranteed for every site.",
                    "semantics_preserved_as": "conditional_structural_call_or_marker_elision_not_typed_semantics",
                    "limitations": [
                        "Name, argument expressions, and width-derived result type survive PreHIR/HIR for ordinary Call sites, but semantics/effects are not typed or checked against IntrinsicRegistry.",
                        "CallOther has origin None; callother_is_same_instruction_call_marker and callother_is_guarded_trap_marker can elide matching no-output structural markers in the materializer; static rows do not carry instruction context.",
                        "The printer declares/calls opaque extern names; NIR/HIR preservation is structural and conditional, not a semantic implementation."
                    ],
                    "evidence": [
                        "crates/fission-pcode/src/midend/builder/expr/call.rs",
                        "crates/fission-pcode/src/midend/builder/materialize/mod.rs",
                        "crates/fission-pcode/src/midend/builder/materialize/call_results.rs",
                        "crates/fission-midend-prehir/src/ir/convert.rs",
                        "crates/fission-midend-normalize/src/cleanup/utils.rs",
                        "crates/fission-pcode/src/render/layered/externs.rs"
                    ]
                },
                "opaque_call_or_cspec_fixup_candidate_elision": {
                    "description": "The UserOp name appears in the global empty <callotherfixup> name set, making the row a candidate for cspec no-op removal. Within the NIR/HIR stage, without_callother_noops runs before builder lowering and strips matching no-output CALLOTHER ops only when the resolved cspec declares the empty fixup; otherwise the op remains an opaque call (subject to structural marker elision). Static P0-1B rows carry no resolved compiler specification or operand/output shape, so this is a candidate classification only.",
                    "semantics_preserved_as": "opaque_call_or_unconfirmed_cspec_fixup_candidate_elision",
                    "limitations": [
                        "No row is confirmed eliminated: application requires processor, language ID, resolved compiler specification, UserOp identity, and operand/output shape.",
                        "Whether stripping applies depends on resolved compiler spec and per-site output shape, not the static row key.",
                        "A stripped op is intentionally a decompiler no-op by cspec contract; it is absent from PreHIR/HIR and carries no typed intrinsic record.",
                        "If not stripped, it remains the opaque named call and may hit structural marker elision."
                    ],
                    "evidence": [
                        "crates/fission-cspec/src/lib.rs",
                        "crates/fission-pcode/src/midend/cfg.rs",
                        "crates/fission-pcode/src/midend/orchestrate.rs",
                        "crates/fission-pcode/src/midend/builder/expr/call.rs",
                        "crates/fission-sleigh/specs/languages"
                    ]
                },
                "neon_fpmul_binary_lowering": {
                    "description": "lower_callother special-cases NEON_fpmuladd and NEON_fpmulsub: with three args and output size 2/4/8 it emits PreHirExpr::Binary Mul followed by Add/Sub instead of an opaque Call. Other shapes fall through to opaque_call_or_structural_elision.",
                    "semantics_preserved_as": "structured_arithmetic_or_opaque_call_depending_on_shape",
                    "limitations": [
                        "Static P0-1B rows do not carry operand/output shape, so per-site decomposition versus opaque call is unproven.",
                        "Even the Binary lowering covers only the builder's admitted shape; unsupported widths keep the opaque call."
                    ],
                    "evidence": [
                        "crates/fission-pcode/src/midend/builder/expr/call.rs",
                        "crates/fission-midend-prehir/src/ir/convert.rs"
                    ]
                }
            }
        },
        "pcode_optimizer": {
            "owner": "crates/fission-decompiler/src/rendering/render.rs; crates/fission-pcode-ir/src/pcode/optimizer/passes/dead_code.rs, driver.rs, cse.rs, copy_propagation.rs, subvariable_flow.rs",
            "stage_order": "Raw lifted P-code optimizer runs in render_nir_request (PcodeOptimizer::optimize) BEFORE render_nir_with_context_output/NIR builder. At this stage without_callother_noops, PreviewBuilder::callother lowering, and NIR/HIR normalization have not run.",
            "summary": "Production raw P-code optimizer builds production_intrinsic_capabilities() as BackendIntrinsicCapabilities::new() with no Verified entries, so optimizer_for_request does not attach an IntrinsicRegistry; every CALLOTHER row is a conservative barrier in DCE/CSE/copy propagation/subvariable-flow decisions. Intrinsic-aware dead-code elimination exists only for a registry with a Verified pure proof and is not active production support. Cspec empty-fixup stripping and NEON builder lowering occur later in the NIR/HIR stage and are not visible to this raw optimizer stage.",
            "mechanisms": {
                "conservative_opaque_barrier": {
                    "description": "Raw PcodeOptimizer keeps every CallOther barrier because production capabilities have no verified entries and the registry is not attached; CSE clears expression availability on CallOther, and copy-propagation/subvariable-flow paths refuse crossing CallOther. The optimizer runs before the NIR builder's cspec no-op prepass and CallOther lowering.",
                    "stage_order": "raw_pcode_optimizer_before_nir_builder",
                    "cspec_prepass_applied_at_this_stage": false,
                    "builder_lowering_applied_at_this_stage": false,
                    "elimination_safety": "conservative_no_unverified_removal",
                    "reordering_safety": "barrier_no_reorder",
                    "intrinsic_aware_elimination_active": false,
                    "production_any_verified_capability": false,
                    "intrinsic_registry_attached": false,
                    "limitations": [
                        "Production capabilities have no Verified entries; the verified-registry DCE path exists but does not apply to any row in production.",
                        "Opaque UserOp calls are retained as barriers rather than optimized with semantic contracts.",
                        "Cspec candidate stripping and NEON binary lowering happen in the later NIR/HIR stage, not here."
                    ],
                    "evidence": [
                        "crates/fission-decompiler/src/rendering/render.rs",
                        "crates/fission-pcode-ir/src/pcode/optimizer/driver.rs",
                        "crates/fission-pcode-ir/src/pcode/optimizer/passes/dead_code.rs",
                        "crates/fission-pcode-ir/src/pcode/optimizer/passes/cse.rs",
                        "crates/fission-pcode-ir/src/pcode/optimizer/passes/copy_propagation.rs",
                        "crates/fission-pcode-ir/src/pcode/optimizer/passes/subvariable_flow.rs",
                        "crates/fission-pcode-ir/src/pcode/optimizer/passes/mod.rs"
                    ]
                }
            }
        },
        "nir_optimizer": {
            "owner": "crates/fission-pcode/src/midend/orchestrate.rs; crates/fission-midend-normalize/src/cleanup/utils.rs, global_opt/licm.rs, global_opt/sccp.rs, types/*; crates/fission-midend-structuring/src/guarded_tail/pure_hir.rs",
            "stage_order": "NIR/HIR normalization and structuring run after build_hir in render_mlil_preview_with_binary_and_context_output: without_callother_noops/fold_abi_proven_local_branches/builder lowering happen first, then normalize_hir_function_with_context_and_facts, structuring, and prehir_stmts_to_hir_stmts. This is distinct from the raw P-code optimizer stage that runs earlier in render_nir_request.",
            "summary": "After NIR/HIR lowering, normalization and structuring passes treat non-intrinsic Calls conservatively: cleanup side-effect predicates classify them as side-effecting, LICM refuses to hoist them, and SCCP/pruning keep branches/stores whose discarded path contains calls. No UserOp semantic effect contract or intrinsic-aware NIR optimization exists. A cspec candidate op may already be absent if its resolved cspec/site shape caused stripping; a NEON fused op may already be Binary arithmetic if the builder shape matched, otherwise it remains an opaque Call barrier.",
            "mechanisms": {
                "call_side_effect_barrier": {
                    "description": "Non-intrinsic HIR/PreHIR Call nodes (including opaque UserOp calls) are treated as side-effecting/non-pure barriers by cleanup/LICM/SCCP/pruning; no semantic contract is consulted. This describes the post-builder normalization stage, separate from raw PcodeOptimizer barriers.",
                    "stage_order": "nir_hir_normalization_after_builder_lowering",
                    "build_prepass_applied_at_this_stage": true,
                    "elimination_safety": "call_side_effect_preserved_no_unverified_removal",
                    "reordering_safety": "non_pure_call_barrier_no_hoist",
                    "userop_semantic_contract_consulted": false,
                    "limitations": [
                        "Side-effect barrier handling preserves non-intrinsic calls in normalize/LICM/SCCP decisions, but does not model UserOp semantics or prove effect equivalence.",
                        "This stage is separate from the raw P-code optimizer in render_nir_request, which runs earlier and never sees HIR Calls."
                    ],
                    "evidence": [
                        "crates/fission-pcode/src/midend/orchestrate.rs",
                        "crates/fission-midend-normalize/src/cleanup/utils.rs",
                        "crates/fission-midend-normalize/src/global_opt/licm.rs",
                        "crates/fission-midend-normalize/src/global_opt/sccp.rs",
                        "crates/fission-midend-structuring/src/guarded_tail/pure_hir.rs"
                    ]
                },
                "prepass_absence_or_call_side_effect_barrier": {
                    "description": "For rows in the cspec empty-fixup candidate group, a no-output site may already have been stripped by without_callother_noops inside the NIR/HIR builder stage when the resolved cspec declares the empty fixup; otherwise the surviving opaque Call is handled by the NIR/HIR normalization side-effect barrier path. Static rows do not resolve cspec or output shape, so this is candidate-level only.",
                    "stage_order": "nir_hir_normalization_after_builder_prepass",
                    "build_prepass_applied_at_this_stage": true,
                    "cspec_candidate_confirmed_stripped": false,
                    "elimination_safety": "candidate_prepass_absence_or_call_side_effect_preserved",
                    "reordering_safety": "call_barrier_if_present",
                    "userop_semantic_contract_consulted": false,
                    "limitations": [
                        "No row is confirmed removed; actual prepass removal requires processor/language/resolved cspec/identity/operand-output shape.",
                        "Surviving calls are conservative normalization barriers; no verified UserOp semantic optimization exists."
                    ],
                    "evidence": [
                        "crates/fission-pcode/src/midend/cfg.rs",
                        "crates/fission-pcode/src/midend/orchestrate.rs",
                        "crates/fission-midend-normalize/src/cleanup/utils.rs",
                        "crates/fission-midend-normalize/src/global_opt/licm.rs"
                    ]
                },
                "binary_or_call_side_effect_barrier": {
                    "description": "When the builder lowers NEON_fpmuladd/NEON_fpmulsub to Binary arithmetic, the NIR/HIR normalization stage sees ordinary arithmetic expressions; otherwise it sees an opaque Call and treats it as a side-effecting/non-pure barrier. Static rows do not determine which shape applies.",
                    "stage_order": "nir_hir_normalization_after_builder_lowering",
                    "build_prepass_applied_at_this_stage": true,
                    "elimination_safety": "arith_for_decomposed_sites_or_call_preserved",
                    "reordering_safety": "arith_purity_or_call_barrier",
                    "userop_semantic_contract_consulted": false,
                    "limitations": [
                        "No static row-level proof of which normalization path a concrete site takes.",
                        "Even decomposed arithmetic is a builder lowering, not a UserOp semantic contract."
                    ],
                    "evidence": [
                        "crates/fission-pcode/src/midend/builder/expr/call.rs",
                        "crates/fission-pcode/src/midend/orchestrate.rs",
                        "crates/fission-midend-normalize/src/cleanup/utils.rs",
                        "crates/fission-midend-normalize/src/global_opt/licm.rs"
                    ]
                }
            }
        },
        "dir": {
            "owner": "crates/fission-dir/src/lower_sym/lowering.rs, lower_sym.rs, symbolic/obligations.rs, symbolic/paths.rs, symbolic/types.rs, eval/interpreter.rs, emu_driver.rs, ground_truth.rs",
            "summary": "DIR's symbolic tier treats generic HIR Calls as opaque SymbolicCall events with a fresh shared 64-bit return value and requires PreHIR/HIR call-sequence agreement; solver counterexamples with calls remain inconclusive. DIR's concrete HIR interpreter models only the four pure x86-flag intrinsics (__carry/__scarry/__sborrow/__popcount) and refuses other calls; the p-code formal lifter rejects CallOther as Unsupported. Concrete ground-truth verification propagates emulator unanswered userops/HLE/unknown syscalls as non-verdicts. This is propagation/refusal, not UserOp semantics.",
            "mechanisms": {
                "opaque_call_event_and_concrete_refusal": {
                    "description": "Symbolic lowering records a generic Call as SymbolicCall(target,args) and returns a shared unconstrained 64-bit value; call-sequence agreement is checked as an obligation, and a solver Counterexample with makes_calls=true is reported Inconclusive. The concrete HIR interpreter supports only four pure flag intrinsics and rejects other calls (CallOther has origin=None, so it has no machine call instruction). Formal pcode export rejects CallOther as Unsupported.",
                    "unknown_unsupported_propagation": "ground_truth_unanswered_counts_to_non_verdict_and_symbolic_call_obligations",
                    "userop_semantics_modeled": false,
                    "limitations": [
                        "No UserOp target is lowered to a semantic contract in DIR; generic calls are uninterpreted shared variables.",
                        "A symbolic equivalence proof for a body with calls is conditional on call-sequence agreement and treats return values as unconstrained; counterexamples with calls are inconclusive.",
                        "The concrete HIR interpreter refuses unknown calls/userops instead of modeling them; formal pcode export rejects CallOther outright.",
                        "Concrete ground truth counts unhandled_userops, hle_misses, and unknown_syscalls as unanswered and turns reached runs into non-verdicts; it does not make the UserOp semantically verified."
                    ],
                    "evidence": [
                        "crates/fission-dir/src/lower_sym/lowering.rs",
                        "crates/fission-dir/src/lower_sym.rs",
                        "crates/fission-dir/src/symbolic/obligations.rs",
                        "crates/fission-dir/src/symbolic/paths.rs",
                        "crates/fission-dir/src/symbolic/types.rs",
                        "crates/fission-dir/src/eval/interpreter.rs",
                        "crates/fission-dir/src/formal/expr.rs",
                        "crates/fission-dir/src/emu_driver.rs",
                        "crates/fission-dir/src/ground_truth.rs"
                    ]
                },
                "opaque_call_event_or_cspec_fixup_candidate_absence": {
                    "description": "For rows in the cspec empty-fixup candidate group, a no-output site may already have been stripped by the NIR/HIR builder prepass when the resolved cspec declares the empty fixup, in which case DIR sees no opaque Call event; otherwise DIR follows the opaque-call event/refusal path. Static rows do not resolve compiler specification or output shape, so this is candidate-level only and no row is confirmed stripped.",
                    "unknown_unsupported_propagation": "same_as_opaque_call_event_or_candidate_absence",
                    "cspec_candidate_confirmed_stripped": false,
                    "userop_semantics_modeled": false,
                    "limitations": [
                        "No row is confirmed removed; application requires processor/language/resolved compiler specification/UserOp identity/operand-output shape.",
                        "Whether the op reaches DIR depends on resolved cspec and site output shape.",
                        "A stripped no-op leaves no opaque call event, but DIR still has no UserOp semantic contract for it."
                    ],
                    "evidence": [
                        "crates/fission-pcode/src/midend/cfg.rs",
                        "crates/fission-pcode/src/midend/orchestrate.rs",
                        "crates/fission-dir/src/lower_sym/lowering.rs",
                        "crates/fission-dir/src/eval/interpreter.rs",
                        "crates/fission-dir/src/emu_driver.rs"
                    ]
                },
                "binary_or_opaque_call_event": {
                    "description": "When the builder lowers NEON_fpmuladd/NEON_fpmulsub to Binary arithmetic, DIR sees ordinary scalar binary operations instead of a Call; otherwise the generic opaque-call event/refusal path applies. Static rows do not determine the site shape.",
                    "unknown_unsupported_propagation": "ordinary_binary_or_opaque_call_path",
                    "userop_semantics_modeled": false,
                    "limitations": [
                        "No static row-level proof of which path a concrete site takes.",
                        "Even a decomposed arithmetic path is a builder lowering, not a DIR UserOp semantic contract."
                    ],
                    "evidence": [
                        "crates/fission-pcode/src/midend/builder/expr/call.rs",
                        "crates/fission-dir/src/lower_sym/lowering.rs",
                        "crates/fission-dir/src/eval/interpreter.rs"
                    ]
                }
            }
        },
        "solver": {
            "owner": "crates/fission-solver/src/ast.rs, solver.rs, lib.rs",
            "summary": "The pure-Rust solver consumes generic SymExpr bitvector/float/array constraints built by other owners; it has no CallOther/UserOp/intrinsic AST node and no intrinsic-contract-to-constraint lowering API. Existing BitVector, FloatingPoint, and Array expressions are sufficient to host a future lowering of expressible UserOp semantics; a new solver IR/AST node is not required for that. What is absent is the shared semantic definition plus backend lowering contract mapping UserOp contracts into existing expressions.",
            "mechanisms": {
                "no_intrinsic_constraint_node": {
                    "description": "SymExpr has constants, variables, bitvector/float/array operations, and no CallOther/userop/intrinsic constructor. Solver queries only see constraints supplied by emulator shadow or DIR lowering; there is no translation from IntrinsicDeclaration to solver constraints and no per-userop constraint template.",
                    "constraint_representation": "absent",
                    "new_solver_ast_node_required_for_expressible_semantics": false,
                    "existing_bitvector_float_array_ast_sufficient_for_expressible_semantics": true,
                    "intrinsic_to_existing_ast_lowering_present": false,
                    "limitations": [
                        "Existing bitvector/float/array theories can host a future lowering of expressible UserOp semantics; no such lowering exists for any row today.",
                        "The required next connection is a common semantic definition and per-backend lowering contract (P0-3), not a new solver AST node for expressible operations.",
                        "A UserOp result is either unconstrained (DIR opaque call) or concrete (emulator shadow), never an intrinsic-constrained solver term.",
                        "This audit does not create a new intrinsic registry or solver encoding; direct solver support remains absent."
                    ],
                    "evidence": [
                        "crates/fission-solver/src/ast.rs",
                        "crates/fission-solver/src/solver.rs",
                        "crates/fission-solver/src/lib.rs"
                    ]
                }
            }
        }
    })
}

fn field_semantics() -> Value {
    json!({
        "independence": "Each backend is classified from its own implementation evidence; P0-1C concrete capability is not read or inherited. concrete_capability_inherited is false on every row.",
        "implementation_status": {
            "full": "this backend independently models the UserOp semantics completely in its declared domain (no such rows in this audit)",
            "partial": "this backend has a structural preservation, barrier, obligation, or propagation mechanism for the op, but not complete UserOp semantics",
            "unsupported": "this backend has no semantic model; only a generic conservative/refusal path exists (top, cleared shadow, refusal, or no intrinsic node)",
            "architectural_trap": "an explicit architectural trap path exists before semantic dispatch; this is trap behavior, not a semantic value implementation",
            "unknown": "no capability claim is made"
        },
        "verification_status": {
            "unverified": "static source/interface mapping only; no runtime or independent oracle verification is recorded in this audit"
        },
        "semantic_handler_present": "whether a backend-specific semantic handler/transfer for the UserOp exists; all false here (architectural trap is an early error path, not a semantic handler)",
        "mechanism_present": "whether a backend mechanism at all applies to the row (for example an opaque Call event or conservative top transfer). It is true even when implementation_status is unsupported; solver has no intrinsic node mechanism and is false.",
        "mechanism": "key into backend_catalog.<backend>.mechanisms with the mechanism description, conditions, limitations, and source evidence",
        "runtime_observed": "always null in this static audit; null means unmeasured, not observed-false",
        "concrete_capability_inherited": "false on every row; concrete P0-1C status is not consulted by this audit"
    })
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
    let (cspec_empty_fixups, cspec_files_parsed, cspec_files_unparsed) =
        embedded_cspec_empty_fixup_names()?;
    ensure!(
        cspec_files_unparsed == 0,
        "{cspec_files_unparsed} embedded .cspec files could not be parsed for callotherfixup discovery"
    );

    let mut rows = Vec::new();
    let mut tallies: BTreeMap<&'static str, BackendTally> = BTreeMap::new();
    let mut input_rows = 0usize;
    let mut table_only_rows_skipped = 0usize;
    for row in input.userops {
        if !selected.is_empty() && !selected.contains(&row.key.language_id) {
            continue;
        }
        input_rows += 1;
        if !row.static_reference.referenced {
            table_only_rows_skipped += 1;
            continue;
        }
        let name = row.table_userop_name.as_deref().unwrap_or("");
        let backends = classify_backends(name, &cspec_empty_fixups);
        for (backend, capability) in backends.entries() {
            tallies.entry(backend).or_default().record(capability);
        }
        rows.push(json!({
            "key": row.key,
            "table_userop_name": row.table_userop_name,
            "table_registered": row.table_registered,
            "typed_declaration": row.typed_declaration,
            "static_reference_site_count": row.static_reference.site_count,
            "static_reference_constructor_count": row.static_reference.constructor_count,
            "concrete_capability_inherited": false,
            "runtime_observed": Value::Null,
            "backends": backends.to_json(),
        }));
    }
    ensure!(
        !rows.is_empty(),
        "no statically referenced userop rows selected"
    );
    let by_backend: BTreeMap<&'static str, Value> = tallies
        .iter()
        .map(|(backend, tally)| (*backend, tally.to_json()))
        .collect();
    let cspec_candidate_rows = tallies
        .get("nir_hir")
        .and_then(|tally| {
            tally
                .mechanism_counts
                .get("opaque_call_or_cspec_fixup_candidate_elision")
        })
        .copied()
        .unwrap_or(0);
    let report = json!({
        "schema_version": 2,
        "audit_scope": "pcode_plus_p0_1d_symbolic_abstract_capabilities",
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
                "trust_boundary": "ConstructTpl site membership/counts are inherited from the P0-1B report identified by input_revision and input_report_digest; P0-1D does not re-extract construct templates.",
                "reextracted_construct_templates": false,
            },
            "duplicate_userop_keys": 0,
            "row_key_language_entry_spec_version": "exact",
            "input_summary_counts": "verified",
            "table_extracted_languages": table_extracted_languages,
            "table_errors": table_errors,
            "unresolved_callother_ops": unresolved_callother_ops,
        },
        "field_semantics": field_semantics(),
        "runtime_observation_semantics": "runtime_observed is null for every row: this audit is static and does not execute guest code; null means unmeasured, not observed-false",
        "verification_semantics": "verification_status is unverified for every backend and row; P0-1E independent oracle evidence remains pending",
        "concrete_capability_inheritance": {
            "inherited": false,
            "rule": "P0-1D does not read or inherit P0-1C concrete capability status; every backend is classified independently from its own implementation evidence.",
            "rows_with_concrete_capability_inherited": 0,
        },
        "pipeline_stage_order": {
            "raw_pcode_optimizer": {
                "owner": "crates/fission-decompiler/src/rendering/render.rs",
                "runs_before_nir_builder": true,
                "steps": [
                    "parse p-code request",
                    "optimizer_for_request with production_intrinsic_capabilities() (no Verified entries)",
                    "PcodeOptimizer::optimize on raw lifted p-code"
                ],
                "notes": "At this stage cspec callotherfixup no-op stripping, PreviewBuilder CallOther lowering, and NIR/HIR normalization have not run."
            },
            "nir_hir_lowering": {
                "owner": "crates/fission-pcode/src/midend/orchestrate.rs, cfg.rs, builder/expr/call.rs, builder/materialize/mod.rs",
                "runs_after_raw_pcode_optimizer": true,
                "steps": [
                    "without_callother_noops (cspec empty-fixup prepass for matching no-output ops)",
                    "fold_abi_proven_local_branches",
                    "with_landing_pad_entry_definitions and instruction-local CFG preparation",
                    "PreviewBuilder::build_hir / lower_callother (opaque Call or NEON fused Binary lowering)",
                    "materialize structural CallOther marker elision when instruction pattern matches"
                ]
            },
            "nir_hir_normalization": {
                "owner": "crates/fission-pcode/src/midend/orchestrate.rs; crates/fission-midend-normalize/src; crates/fission-midend-structuring/src",
                "runs_after_nir_hir_lowering": true,
                "steps": [
                    "normalize_hir_function_with_context_and_facts",
                    "structuring",
                    "prehir_stmts_to_hir_stmts (HIR boundary)",
                    "presentation/printer-facing stages"
                ],
                "notes": "Side-effect barriers and purity checks operate on HIR/PreHIR Calls after builder lowering; this stage is recorded separately from raw PcodeOptimizer."
            }
        },
        "backend_catalog": backend_catalog(
            &cspec_empty_fixups,
            cspec_files_parsed,
            cspec_files_unparsed,
            cspec_candidate_rows,
        ),
        "verification_propagation": {
            "concrete_ground_truth": {
                "mechanism": "EmulatorMetrics::unhandled_userops, hle_misses, and unknown_syscalls are merged by fission-dir::emu_driver::unanswered_counts; ground_truth treats a run that reached an unanswered operation as a non-verdict until the first unanswered point.",
                "sources": [
                    "crates/fission-dir/src/emu_driver.rs",
                    "crates/fission-dir/src/ground_truth.rs"
                ],
                "tests": [
                    "crates/fission-dir/tests/integration/ground_truth_unhandled_userop.rs",
                    "crates/fission-emulator/tests/integration/unanswered_dispatch_is_counted.rs"
                ]
            },
            "symbolic_ast_tier": {
                "mechanism": "Generic non-intrinsic Calls become opaque SymbolicCall events with shared unconstrained return variables; PreHIR/HIR call-sequence agreement is an obligation; solver Counterexample with call events remains inconclusive; unsupported constructs/lowering errors become Unsupported or Inconclusive.",
                "sources": [
                    "crates/fission-dir/src/lower_sym/lowering.rs",
                    "crates/fission-dir/src/lower_sym.rs",
                    "crates/fission-dir/src/symbolic/obligations.rs",
                    "crates/fission-dir/src/symbolic/paths.rs",
                    "crates/fission-dir/src/symbolic/types.rs"
                ]
            }
        },
        "summary": {
            "input_rows": input_rows,
            "table_only_rows_skipped": table_only_rows_skipped,
            "referenced_rows": rows.len(),
            "runtime_observed_rows": 0,
            "oracle_verified_rows": 0,
            "by_backend": by_backend,
            "selected_languages": selected.len(),
        },
        "rows": rows,
        "limitations": [
            "Classification is static source/interface mapping over built-in backends; it does not execute guest code or create runtime/oracle evidence.",
            "P0-1C concrete capability status is not consulted or inherited; concrete handlers do not imply symbolic, concolic, abstract, optimizer, DIR, or solver support.",
            "Static P0-1B rows lack per-site operand/output shapes, resolved cspec identity, and constructor decision-tree reachability; NIR/HIR, optimizer, and DIR special paths (NEON fused lowering, cspec empty-fixup candidate elision, structural call/trap markers) are therefore recorded as partial with explicit limitations.",
            "The 33 cspec-empty-fixup candidate rows are a name-set candidate group, not confirmed-eliminated rows: actual stripping additionally requires processor, language ID, resolved compiler specification, UserOp identity, and operand/output shape.",
            "No new IR, registry, crate, solver encoding, or production backend behavior is introduced by this audit."
        ],
    });
    match output_path {
        Some(path) => {
            let file = File::create(&path).with_context(|| format!("create output {path}"))?;
            let mut writer = BufWriter::new(file);
            serde_json::to_writer_pretty(&mut writer, &report)?;
            writeln!(writer)?;
            writer.flush()?;
        }
        None => {
            let stdout = std::io::stdout();
            let mut writer = BufWriter::new(stdout.lock());
            serde_json::to_writer_pretty(&mut writer, &report)?;
            writeln!(writer)?;
            writer.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statuses(backends: &RowBackends) -> (Vec<&'static str>, Vec<&'static str>) {
        let implementation = backends
            .entries()
            .iter()
            .map(|(_, capability)| capability.implementation_status)
            .collect();
        let verification = backends
            .entries()
            .iter()
            .map(|(_, capability)| capability.verification_status)
            .collect();
        (implementation, verification)
    }

    #[test]
    fn unmodeled_userop_is_unsupported_in_symbolic_abstract_solver_and_partial_in_supporting_layers()
     {
        let empty = BTreeSet::new();
        let backends = classify_backends("noSuchUserop", &empty);
        assert_eq!(backends.symbolic.implementation_status, "unsupported");
        assert_eq!(
            backends.symbolic.mechanism,
            "callother_concrete_dispatch_only"
        );
        assert!(!backends.symbolic.semantic_handler_present);
        assert!(backends.symbolic.mechanism_present);
        assert_eq!(backends.concolic.implementation_status, "unsupported");
        assert_eq!(
            backends.abstract_interpretation.implementation_status,
            "unsupported"
        );
        assert_eq!(
            backends.abstract_interpretation.mechanism,
            "prehir_call_top"
        );
        assert_eq!(backends.nir_hir.implementation_status, "partial");
        assert_eq!(
            backends.nir_hir.mechanism,
            "opaque_call_or_structural_elision"
        );
        assert_eq!(backends.pcode_optimizer.implementation_status, "partial");
        assert_eq!(
            backends.pcode_optimizer.mechanism,
            "conservative_opaque_barrier"
        );
        assert_eq!(backends.nir_optimizer.implementation_status, "partial");
        assert_eq!(backends.nir_optimizer.mechanism, "call_side_effect_barrier");
        assert_eq!(backends.dir.implementation_status, "partial");
        assert_eq!(
            backends.dir.mechanism,
            "opaque_call_event_and_concrete_refusal"
        );
        assert_eq!(backends.solver.implementation_status, "unsupported");
        assert!(!backends.solver.mechanism_present);
        assert!(!backends.solver.semantic_handler_present);
        let (_, verification) = statuses(&backends);
        assert!(verification.iter().all(|value| *value == "unverified"));
    }

    #[test]
    fn concrete_handler_presence_never_promotes_other_backends() {
        let empty = BTreeSet::new();
        let backends = classify_backends("crc32", &empty);
        assert_eq!(backends.symbolic.implementation_status, "unsupported");
        assert_eq!(backends.concolic.implementation_status, "unsupported");
        assert_eq!(
            backends.abstract_interpretation.implementation_status,
            "unsupported"
        );
        assert_eq!(backends.solver.implementation_status, "unsupported");
        assert!(!backends.symbolic.semantic_handler_present);
        assert!(!backends.concolic.semantic_handler_present);
        assert!(!backends.abstract_interpretation.semantic_handler_present);
    }

    #[test]
    fn trap_separates_from_unsupported_in_symbolic_and_concolic() {
        let empty = BTreeSet::new();
        let backends = classify_backends("invalidInstructionException", &empty);
        assert_eq!(
            backends.symbolic.implementation_status,
            "architectural_trap"
        );
        assert_eq!(
            backends.concolic.implementation_status,
            "architectural_trap"
        );
        assert!(!backends.symbolic.semantic_handler_present);
        assert_eq!(
            backends.abstract_interpretation.implementation_status,
            "unsupported"
        );
    }

    #[test]
    fn vector_and_x87_special_mechanisms_are_recorded() {
        let empty = BTreeSet::new();
        let neon = classify_backends("NEON_ext", &empty);
        assert_eq!(neon.symbolic.mechanism, "vector_userop_concrete_only");
        assert_eq!(neon.concolic.mechanism, "vector_userop_concrete_only");
        let x87 = classify_backends("x87CheckPending", &empty);
        assert_eq!(
            x87.symbolic.mechanism,
            "interpreter_x87_pending_concrete_check"
        );
        assert_eq!(
            x87.concolic.mechanism,
            "interpreter_x87_pending_concrete_check"
        );
    }

    #[test]
    fn optimizer_stages_are_distinct_and_nir_special_paths_are_conditional() {
        let mut cspec = BTreeSet::new();
        cspec.insert("getFieldCallOther".to_string());
        let fused = classify_backends("NEON_fpmuladd", &cspec);
        assert_eq!(fused.nir_hir.mechanism, "neon_fpmul_binary_lowering");
        assert_eq!(
            fused.pcode_optimizer.mechanism,
            "conservative_opaque_barrier"
        );
        assert_eq!(
            fused.nir_optimizer.mechanism,
            "binary_or_call_side_effect_barrier"
        );
        assert_eq!(fused.dir.mechanism, "binary_or_opaque_call_event");

        let cspec_noop = classify_backends("getFieldCallOther", &cspec);
        assert_eq!(
            cspec_noop.nir_hir.mechanism,
            "opaque_call_or_cspec_fixup_candidate_elision"
        );
        assert_eq!(
            cspec_noop.pcode_optimizer.mechanism,
            "conservative_opaque_barrier"
        );
        assert_eq!(
            cspec_noop.nir_optimizer.mechanism,
            "prepass_absence_or_call_side_effect_barrier"
        );
        assert_eq!(
            cspec_noop.dir.mechanism,
            "opaque_call_event_or_cspec_fixup_candidate_absence"
        );
    }

    #[test]
    fn embedded_cspec_empty_fixup_discovery_finds_known_noops() {
        let (names, parsed, unparsed) = embedded_cspec_empty_fixup_names().expect("parse cspecs");
        assert!(parsed > 0);
        assert_eq!(unparsed, 0);
        assert!(names.contains("x87CheckPending"), "{names:?}");
        assert!(names.contains("getFieldCallOther"), "{names:?}");
    }

    #[test]
    fn row_backend_json_has_independent_status_verification_and_mechanism_fields() {
        let empty = BTreeSet::new();
        let backends = classify_backends("noSuchUserop", &empty);
        let json = backends.to_json();
        assert_eq!(json["symbolic"]["implementation_status"], "unsupported");
        assert_eq!(json["symbolic"]["verification_status"], "unverified");
        assert_eq!(json["symbolic"]["mechanism_present"], true);
        assert_eq!(json["solver"]["mechanism_present"], false);
        assert_eq!(json["nir_hir"]["implementation_status"], "partial");
        assert_eq!(json["pcode_optimizer"]["implementation_status"], "partial");
        assert_eq!(json["nir_optimizer"]["implementation_status"], "partial");
    }
}
