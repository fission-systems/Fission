//! P-code+ P0-1B: static inventory of `CALLOTHER` references in compiled `.sla`
//! construct templates.
//!
//! Run from a clean checkout. This tool decodes the packaged `.sla` templates
//! directly and records which table-registered UserOps are referenced by at
//! least one constructor template, plus any referenced index absent from the
//! table. It does not evaluate the decision tree, execute guest instructions,
//! or infer backend handler semantics. No new IR or registry is introduced.

use anyhow::{bail, ensure, Context, Result};
use fission_core::architecture::BinaryLoadSpec;
use fission_pcode_ir::{BackendIntrinsicCapabilities, SemanticBackend};
use fission_sleigh::compiler::sla::load_construct_templates_from_sla_bytes;
use fission_sleigh::compiler::{
    discover_all_entry_specs, packaged_sla_image_for_entry_spec, CompiledConstTpl, CompiledOpTpl,
    CompiledOpTplOpcode, CompiledSlaTemplateLibrary, CompiledSpaceTpl, CompiledVarnodeTpl,
};
use fission_sleigh::runtime::intrinsic_registry_for_language;
use serde::{Deserialize, Serialize};
use serde_json::json;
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
    runtime_status: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferenceKey {
    language_id: String,
    processor: String,
    entry: String,
    spec_version: String,
    userop_id: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReferenceSite {
    subtable: String,
    constructor_id: u32,
    constructor_slot: usize,
    source_file: String,
    source_line: u64,
    template_section: String,
    op_index: usize,
}

#[derive(Serialize)]
struct StaticReference {
    referenced: bool,
    site_count: usize,
    constructor_count: usize,
    sites: Vec<ReferenceSite>,
}

#[derive(Serialize)]
struct RuntimeObservation {
    status: &'static str,
    observed_callsite_count: Option<usize>,
    evidence: Vec<String>,
}

impl RuntimeObservation {
    fn unknown() -> Self {
        Self {
            status: "unknown",
            observed_callsite_count: None,
            evidence: Vec::new(),
        }
    }
}

#[derive(Serialize)]
struct ReferenceRow {
    revision: String,
    key: ReferenceKey,
    table_userop_name: Option<String>,
    table_registered: bool,
    typed_declaration: bool,
    static_reference: StaticReference,
    runtime_observation: RuntimeObservation,
}

#[derive(Serialize)]
struct LanguageAudit {
    language_id: String,
    processor: String,
    entry: String,
    runtime_status: String,
    sla_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spec_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    table_userop_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    referenced_userop_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    table_only_userop_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    referenced_only_userop_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    both_userop_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    static_reference_site_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unresolved_callother_op_count: Option<usize>,
}

fn git(args: &[&str]) -> Result<String> {
    let output = Command::new("git").args(args).output()?;
    ensure!(output.status.success(), "git command failed: {args:?}");
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn callother_userop_index(op: &CompiledOpTpl) -> Result<u32> {
    let Some(input) = op.inputs.first() else {
        bail!("CALLOTHER template op has no inputs");
    };
    let CompiledVarnodeTpl::Varnode { space, offset, .. } = input else {
        bail!("CALLOTHER userop operand is a handle, not a constant");
    };
    let in_constant_space = match space {
        CompiledSpaceTpl::Const(_) => true,
        CompiledSpaceTpl::SpaceRef(space_ref) => {
            space_ref.name.eq_ignore_ascii_case("const") || space_ref.index == 0
        }
    };
    if !in_constant_space {
        bail!("CALLOTHER userop operand is not in the constant space");
    }
    let value = match offset.as_ref() {
        CompiledConstTpl::Real { value } => *value,
        CompiledConstTpl::Integer { value, .. } => {
            u64::try_from(*value).context("negative CALLOTHER userop index")?
        }
        other => bail!("CALLOTHER userop index is not a literal: {other:?}"),
    };
    u32::try_from(value).context("CALLOTHER userop index exceeds u32")
}

fn scan_template_ops(
    subtable: &str,
    constructor_id: u32,
    constructor_slot: usize,
    source_file: &str,
    source_line: u64,
    section: &str,
    ops: &[CompiledOpTpl],
    references: &mut BTreeMap<u32, Vec<ReferenceSite>>,
    unresolved: &mut usize,
) {
    for (op_index, op) in ops.iter().enumerate() {
        if op.opcode != CompiledOpTplOpcode::CallOther {
            continue;
        }
        match callother_userop_index(op) {
            Ok(userop_id) => {
                references
                    .entry(userop_id)
                    .or_default()
                    .push(ReferenceSite {
                        subtable: subtable.to_string(),
                        constructor_id,
                        constructor_slot,
                        source_file: source_file.to_string(),
                        source_line,
                        template_section: section.to_string(),
                        op_index,
                    });
            }
            Err(_) => {
                *unresolved += 1;
            }
        }
    }
}

fn scan_library(
    library: &CompiledSlaTemplateLibrary,
) -> (BTreeMap<u32, Vec<ReferenceSite>>, usize) {
    let mut references: BTreeMap<u32, Vec<ReferenceSite>> = BTreeMap::new();
    let mut unresolved = 0usize;
    for subtable in library.subtables.values() {
        for constructor in &subtable.constructors {
            scan_template_ops(
                &constructor.subtable_name,
                constructor.id,
                constructor.constructor_slot,
                &constructor.source_file,
                constructor.line,
                "main",
                &constructor.constructor_template.ops,
                &mut references,
                &mut unresolved,
            );
            for (section_index, named) in constructor.named_templates.iter().enumerate() {
                if let Some(template) = named {
                    scan_template_ops(
                        &constructor.subtable_name,
                        constructor.id,
                        constructor.constructor_slot,
                        &constructor.source_file,
                        constructor.line,
                        &format!("named:{section_index}"),
                        &template.ops,
                        &mut references,
                        &mut unresolved,
                    );
                }
            }
        }
    }
    (references, unresolved)
}

fn main() -> Result<()> {
    let mut selected = BTreeSet::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--language" => {
                selected.insert(
                    args.next()
                        .context("--language needs an exact Language ID")?,
                );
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
    let mut processors = BTreeSet::new();
    let mut entries = BTreeSet::new();
    for entry in &manifest.entries {
        processors.insert(&entry.processor);
        ensure!(
            entries.insert((&entry.processor, &entry.entry_id)),
            "duplicate manifest entry"
        );
        for id in &entry.language_ids {
            ensure!(
                languages.insert(id.clone(), entry).is_none(),
                "ambiguous canonical language: {id}"
            );
        }
    }
    for id in &selected {
        ensure!(
            languages.contains_key(id),
            "unknown canonical language: {id}"
        );
    }
    let entry_specs: BTreeMap<(String, String), std::path::PathBuf> = discover_all_entry_specs()?
        .into_iter()
        .map(|spec| ((spec.arch, spec.entry_id), spec.path))
        .collect();

    let capabilities = BackendIntrinsicCapabilities::new();
    let mut language_audits = Vec::new();
    let mut rows: BTreeMap<ReferenceKey, ReferenceRow> = BTreeMap::new();
    let mut errors = 0usize;
    let mut unresolved_callother_ops = 0usize;
    let mut selected_language_count = 0usize;
    let mut table_extracted_languages = 0usize;
    let mut no_digest_languages = 0usize;
    let mut languages_with_references = 0usize;
    let mut site_count_total = 0usize;

    for entry in &manifest.entries {
        let selected_languages: Vec<String> = entry
            .language_ids
            .iter()
            .filter(|id| selected.is_empty() || selected.contains(*id))
            .cloned()
            .collect();
        if selected_languages.is_empty() {
            continue;
        }
        let entry_key = format!("{}/{}", entry.processor, entry.entry_id);
        let has_pinned_digest = fission_sleigh_specs::pinned_digests().contains_key(&entry_key);
        if !has_pinned_digest {
            no_digest_languages += selected_languages.len();
            selected_language_count += selected_languages.len();
            for language_id in selected_languages {
                language_audits.push(LanguageAudit {
                    language_id,
                    processor: entry.processor.clone(),
                    entry: entry.entry_id.clone(),
                    runtime_status: entry.runtime_status.clone(),
                    sla_status: "no_pinned_digest".to_string(),
                    error: None,
                    spec_version: None,
                    table_userop_count: None,
                    referenced_userop_count: None,
                    table_only_userop_count: None,
                    referenced_only_userop_count: None,
                    both_userop_count: None,
                    static_reference_site_count: None,
                    unresolved_callother_op_count: None,
                });
            }
            continue;
        }

        let Some(entry_path) = entry_specs.get(&(entry.processor.clone(), entry.entry_id.clone()))
        else {
            errors += 1;
            selected_language_count += selected_languages.len();
            for language_id in selected_languages {
                language_audits.push(LanguageAudit {
                    language_id,
                    processor: entry.processor.clone(),
                    entry: entry.entry_id.clone(),
                    runtime_status: entry.runtime_status.clone(),
                    sla_status: "entry_spec_unavailable".to_string(),
                    error: Some(format!("missing EntrySpec for {entry_key}")),
                    spec_version: None,
                    table_userop_count: None,
                    referenced_userop_count: None,
                    table_only_userop_count: None,
                    referenced_only_userop_count: None,
                    both_userop_count: None,
                    static_reference_site_count: None,
                    unresolved_callother_op_count: None,
                });
            }
            continue;
        };

        let packaged = match packaged_sla_image_for_entry_spec(entry_path) {
            Ok(Some(sla)) => sla,
            Ok(None) => {
                errors += 1;
                selected_language_count += selected_languages.len();
                for language_id in selected_languages {
                    language_audits.push(LanguageAudit {
                        language_id,
                        processor: entry.processor.clone(),
                        entry: entry.entry_id.clone(),
                        runtime_status: entry.runtime_status.clone(),
                        sla_status: "no_packaged_sla".to_string(),
                        error: Some(format!("no packaged .sla for {entry_key}")),
                        spec_version: None,
                        table_userop_count: None,
                        referenced_userop_count: None,
                        table_only_userop_count: None,
                        referenced_only_userop_count: None,
                        both_userop_count: None,
                        static_reference_site_count: None,
                        unresolved_callother_op_count: None,
                    });
                }
                continue;
            }
            Err(error) => {
                errors += 1;
                selected_language_count += selected_languages.len();
                for language_id in selected_languages {
                    language_audits.push(LanguageAudit {
                        language_id,
                        processor: entry.processor.clone(),
                        entry: entry.entry_id.clone(),
                        runtime_status: entry.runtime_status.clone(),
                        sla_status: "sla_resolution_error".to_string(),
                        error: Some(format!("{error:#}")),
                        spec_version: None,
                        table_userop_count: None,
                        referenced_userop_count: None,
                        table_only_userop_count: None,
                        referenced_only_userop_count: None,
                        both_userop_count: None,
                        static_reference_site_count: None,
                        unresolved_callother_op_count: None,
                    });
                }
                continue;
            }
        };

        let library = match load_construct_templates_from_sla_bytes(&packaged.path, &packaged.image)
        {
            Ok(library) => library,
            Err(error) => {
                errors += 1;
                selected_language_count += selected_languages.len();
                for language_id in selected_languages {
                    language_audits.push(LanguageAudit {
                        language_id,
                        processor: entry.processor.clone(),
                        entry: entry.entry_id.clone(),
                        runtime_status: entry.runtime_status.clone(),
                        sla_status: "sla_decode_error".to_string(),
                        error: Some(format!("{error:#}")),
                        spec_version: None,
                        table_userop_count: None,
                        referenced_userop_count: None,
                        table_only_userop_count: None,
                        referenced_only_userop_count: None,
                        both_userop_count: None,
                        static_reference_site_count: None,
                        unresolved_callother_op_count: None,
                    });
                }
                continue;
            }
        };

        let (references, unresolved) = scan_library(&library);
        unresolved_callother_ops += unresolved;
        table_extracted_languages += selected_languages.len();
        selected_language_count += selected_languages.len();
        if !references.is_empty() {
            languages_with_references += selected_languages.len();
        }

        for language_id in selected_languages {
            let load_spec = BinaryLoadSpec::new(
                "raw",
                0,
                language_id.as_str(),
                "default",
                "userop-ref-audit",
            );
            let spec_version = fission_sleigh::runtime::sla_spec_version_for_load_spec(&load_spec)
                .with_context(|| format!("resolve spec version for {language_id}"))?;
            let registry = intrinsic_registry_for_language(
                &language_id,
                SemanticBackend::Concrete,
                &capabilities,
            )
            .with_context(|| format!("build intrinsic registry for {language_id}"))?;
            let table_ids: BTreeSet<u32> = library.userops.keys().copied().collect();
            let referenced_ids: BTreeSet<u32> = references.keys().copied().collect();
            let union_ids: BTreeSet<u32> = table_ids.union(&referenced_ids).copied().collect();
            let table_only = table_ids.difference(&referenced_ids).count();
            let referenced_only = referenced_ids.difference(&table_ids).count();
            let both = table_ids.intersection(&referenced_ids).count();
            let language_sites: usize = references.values().map(Vec::len).sum();
            site_count_total += language_sites;

            language_audits.push(LanguageAudit {
                language_id: language_id.clone(),
                processor: entry.processor.clone(),
                entry: entry.entry_id.clone(),
                runtime_status: entry.runtime_status.clone(),
                sla_status: "extracted".to_string(),
                error: None,
                spec_version: Some(spec_version.clone()),
                table_userop_count: Some(library.userops.len()),
                referenced_userop_count: Some(references.len()),
                table_only_userop_count: Some(table_only),
                referenced_only_userop_count: Some(referenced_only),
                both_userop_count: Some(both),
                static_reference_site_count: Some(language_sites),
                unresolved_callother_op_count: Some(unresolved),
            });

            for userop_id in union_ids {
                let table_name = library.userops.get(&userop_id).cloned();
                let sites = references.get(&userop_id).cloned().unwrap_or_default();
                let distinct_constructors: BTreeSet<(String, u32, usize)> = sites
                    .iter()
                    .map(|site| {
                        (
                            site.subtable.clone(),
                            site.constructor_id,
                            site.constructor_slot,
                        )
                    })
                    .collect();
                let key = ReferenceKey {
                    language_id: language_id.clone(),
                    processor: entry.processor.clone(),
                    entry: entry.entry_id.clone(),
                    spec_version: spec_version.clone(),
                    userop_id,
                };
                rows.insert(
                    key.clone(),
                    ReferenceRow {
                        revision: revision.clone(),
                        key,
                        table_userop_name: table_name,
                        table_registered: table_ids.contains(&userop_id),
                        typed_declaration: registry.declaration(userop_id).is_some(),
                        static_reference: StaticReference {
                            referenced: !sites.is_empty(),
                            site_count: sites.len(),
                            constructor_count: distinct_constructors.len(),
                            sites,
                        },
                        runtime_observation: RuntimeObservation::unknown(),
                    },
                );
            }
        }
    }

    let rows: Vec<ReferenceRow> = rows.into_values().collect();
    let table_registered_rows = rows.iter().filter(|row| row.table_registered).count();
    let static_referenced_rows = rows
        .iter()
        .filter(|row| row.static_reference.referenced)
        .count();
    let both_rows = rows
        .iter()
        .filter(|row| row.table_registered && row.static_reference.referenced)
        .count();
    let table_only_rows = rows
        .iter()
        .filter(|row| row.table_registered && !row.static_reference.referenced)
        .count();
    let referenced_only_rows = rows
        .iter()
        .filter(|row| !row.table_registered && row.static_reference.referenced)
        .count();
    let report = json!({
        "schema_version": 1,
        "revision": revision,
        "scope": if selected.is_empty() { "all_canonical_languages" } else { "selected_languages" },
        "manifest": {
            "processors": processors.len(),
            "entries": entries.len(),
            "canonical_language_ids": languages.len(),
            "compiled_digest_entries": fission_sleigh_specs::pinned_digests().len(),
        },
        "summary": {
            "selected_language_count": selected_language_count,
            "table_extracted_languages": table_extracted_languages,
            "no_pinned_digest_languages": no_digest_languages,
            "table_errors": errors,
            "languages_with_callother_references": languages_with_references,
            "userop_rows": rows.len(),
            "table_registered_rows": table_registered_rows,
            "static_referenced_rows": static_referenced_rows,
            "both_table_and_referenced_rows": both_rows,
            "table_only_rows": table_only_rows,
            "referenced_only_rows": referenced_only_rows,
            "static_reference_site_count": site_count_total,
            "unresolved_callother_ops": unresolved_callother_ops,
        },
        "languages": language_audits,
        "userops": rows,
        "limitations": [
            "ConstructTpl membership is a static template reference, not proof that the decision tree selects the constructor",
            "runtime_observation is unknown: no guest instruction was executed and no call site was observed",
            "typed_declaration records only the existing intrinsic registry declaration, not backend handler correctness",
            "Stage names use main or named:<index>; a named section is reachable only through the constructor's section dispatch",
            "Reachability, concrete/symbolic/abstract handlers, and independent oracle evidence are separate audit stages",
        ],
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    ensure!(
        errors == 0,
        "one or more pinned entries could not be audited"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn callother_reference_index_parses_const_literal() {
        let op = CompiledOpTpl {
            sla_raw_pcode_opcode: 0,
            opcode: CompiledOpTplOpcode::CallOther,
            output: None,
            inputs: vec![CompiledVarnodeTpl::Varnode {
                space: CompiledSpaceTpl::Const(Box::new(CompiledConstTpl::Real { value: 0 })),
                offset: Box::new(CompiledConstTpl::Real { value: 7 }),
                size: Box::new(CompiledConstTpl::Real { value: 4 }),
            }],
            label: None,
        };
        assert_eq!(callother_userop_index(&op).unwrap(), 7);
    }

    #[test]
    fn callother_reference_index_accepts_named_const_space_ref() {
        let op = CompiledOpTpl {
            sla_raw_pcode_opcode: 0,
            opcode: CompiledOpTplOpcode::CallOther,
            output: None,
            inputs: vec![CompiledVarnodeTpl::Varnode {
                space: CompiledSpaceTpl::SpaceRef(fission_sleigh::compiler::CompiledSpaceRef {
                    name: "const".into(),
                    index: 0,
                    word_size: 0,
                    addr_size: 0,
                }),
                offset: Box::new(CompiledConstTpl::Real { value: 5 }),
                size: Box::new(CompiledConstTpl::Real { value: 4 }),
            }],
            label: None,
        };
        assert_eq!(callother_userop_index(&op).unwrap(), 5);
    }

    #[test]
    fn scan_records_static_sites_and_unresolved_ops() {
        let call = |id| CompiledOpTpl {
            sla_raw_pcode_opcode: 0,
            opcode: CompiledOpTplOpcode::CallOther,
            output: None,
            inputs: vec![CompiledVarnodeTpl::Varnode {
                space: CompiledSpaceTpl::Const(Box::new(CompiledConstTpl::Real { value: 0 })),
                offset: Box::new(CompiledConstTpl::Real { value: id }),
                size: Box::new(CompiledConstTpl::Real { value: 4 }),
            }],
            label: None,
        };
        let ops = vec![call(7), call(7)];
        let invalid = CompiledOpTpl {
            sla_raw_pcode_opcode: 0,
            opcode: CompiledOpTplOpcode::CallOther,
            output: None,
            inputs: Vec::new(),
            label: None,
        };
        let mut references = BTreeMap::new();
        let mut unresolved = 0usize;
        scan_template_ops(
            "table",
            1,
            2,
            "file.sinc",
            3,
            "main",
            &ops,
            &mut references,
            &mut unresolved,
        );
        scan_template_ops(
            "table",
            1,
            2,
            "file.sinc",
            3,
            "named:1",
            &[invalid],
            &mut references,
            &mut unresolved,
        );
        assert_eq!(unresolved, 1);
        let sites = &references[&7];
        assert_eq!(sites.len(), 2);
        assert_eq!(sites[0].template_section, "main");
        assert_eq!(sites[1].op_index, 1);
    }

    #[test]
    fn callother_reference_index_rejects_missing_input() {
        let op = CompiledOpTpl {
            sla_raw_pcode_opcode: 0,
            opcode: CompiledOpTplOpcode::CallOther,
            output: None,
            inputs: Vec::new(),
            label: None,
        };
        assert!(callother_userop_index(&op).is_err());
        let _: Value = json!({});
    }
}
