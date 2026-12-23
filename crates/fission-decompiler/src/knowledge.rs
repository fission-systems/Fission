//! End-to-end function knowledge provenance report assembly.

use fission_knowledge::provenance::{
    knowledge_provenance_enabled, legacy_knowledge_provenance_enabled,
};
use fission_knowledge::{
    FKB_SOURCE, KnowledgeApplicationSite, KnowledgeKind, KnowledgeProvenance, KnowledgeRecord,
    KnowledgeStatus, LEGACY_FUNCTIONDB_SOURCE, LEGACY_TYPEDB_SOURCE,
};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::decomp::facts::{FactProvenance, FactStore};

use crate::{NirHintStats, typedb};

fn token_in_text(text: &str, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let bytes = text.as_bytes();
    let token_bytes = token.as_bytes();
    let mut start = 0usize;
    while let Some(offset) = text[start..].find(token) {
        let index = start + offset;
        let before_ok = index == 0 || !is_ident(bytes[index - 1] as char);
        let after = index + token_bytes.len();
        let after_ok = after >= bytes.len() || !is_ident(bytes[after] as char);
        if before_ok && after_ok {
            return true;
        }
        start = index + 1;
        if start >= text.len() {
            break;
        }
    }
    false
}

/// The identifiers of a text, to look up many names without reading it again.
struct Tokens<'a> {
    text: &'a str,
    words: std::collections::HashSet<&'a str>,
}

impl<'a> Tokens<'a> {
    fn new(text: &'a str) -> Self {
        let words = text
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .collect();
        Self { text, words }
    }

    /// The same answer as [`token_in_text`].
    fn contains(&self, token: &str) -> bool {
        if token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            !token.is_empty() && self.words.contains(token)
        } else {
            token_in_text(self.text, token)
        }
    }
}

fn application_sites(
    events: &[crate::midend_core::ir::NirKnowledgeApplication],
    knowledge_id: &str,
) -> Vec<KnowledgeApplicationSite> {
    let mut sites = events
        .iter()
        .filter(|event| event.knowledge_id == knowledge_id)
        .map(|event| KnowledgeApplicationSite {
            location: event.location.clone(),
            parameter_index: event.parameter_index,
            field_name: event.field_name.clone(),
            field_offset: event.field_offset,
        })
        .collect::<Vec<_>>();
    sites.sort();
    sites.dedup();
    sites
}

fn prototype_record(
    status: KnowledgeStatus,
    name: &str,
    address: u64,
    source: &str,
    provenance: Option<KnowledgeProvenance>,
    structural_provenance: Option<KnowledgeProvenance>,
    reason: Option<String>,
) -> KnowledgeRecord {
    let mut record = KnowledgeRecord::new(KnowledgeKind::Prototype, status, source)
        .with_name(name)
        .with_target_address(address)
        .with_location("function_signature");
    if let Some(reason) = reason {
        record = record.with_reason(reason);
    }
    if let Some(provenance) = provenance {
        record = record.with_provenance(provenance);
    }
    if let Some(provenance) = structural_provenance {
        record = record.with_structural_provenance(provenance);
    }
    record
}

fn reconcile_name_records(
    records: &mut Vec<KnowledgeRecord>,
    fact_store: &FactStore,
    address: u64,
) {
    let chosen = fact_store.chosen_name_fact(address);
    for record in records.iter_mut().filter(|record| {
        record.kind == KnowledgeKind::FunctionName && record.status == KnowledgeStatus::Applied
    }) {
        let matches_chosen = chosen.is_some_and(|fact| {
            fact.name == record.name.as_deref().unwrap_or_default()
                && match (&fact.knowledge_provenance, &record.provenance) {
                    (Some(left), Some(right)) => {
                        left.entity_id == right.entity_id && left.record_id == right.record_id
                    }
                    (None, None) => true,
                    _ => false,
                }
        });
        if !matches_chosen {
            record.status = KnowledgeStatus::Superseded;
            record.reason = Some(format!(
                "higher-priority name fact '{}'",
                chosen.map(|fact| fact.name.as_str()).unwrap_or("<none>")
            ));
        }
    }
    if let Some(fact) = chosen {
        if let Some(provenance) = fact.knowledge_provenance.as_ref() {
            let name = fact.name.clone();
            let exists = records.iter().any(|record| {
                record.kind == KnowledgeKind::FunctionName
                    && record.status == KnowledgeStatus::Applied
                    && record.name.as_deref() == Some(name.as_str())
                    && record.provenance.as_ref().is_some_and(|existing| {
                        existing.entity_id == provenance.entity_id
                            && existing.record_id == provenance.record_id
                    })
            });
            if !exists {
                records.push(
                    KnowledgeRecord::new(
                        KnowledgeKind::FunctionName,
                        KnowledgeStatus::Applied,
                        FKB_SOURCE,
                    )
                    .with_name(name)
                    .with_target_address(address)
                    .with_location("function_name")
                    .with_provenance(provenance.clone()),
                );
            }
        }
    }
}

fn append_prototype_records(
    records: &mut Vec<KnowledgeRecord>,
    binary: &LoadedBinary,
    fact_store: &FactStore,
    address: u64,
    hint_stats: Option<&NirHintStats>,
) {
    let Some(name_fact) = fact_store.chosen_name_fact(address) else {
        return;
    };
    if !matches!(
        name_fact.provenance,
        FactProvenance::StrongFunctionDb
            | FactProvenance::StrongFid
            | FactProvenance::BinarySymbol
            | FactProvenance::ImportExport
            | FactProvenance::PdbMetadata
    ) {
        return;
    }
    let symbol = name_fact.name.clone();
    match typedb::prototype_hint_outcome(binary, &symbol) {
        typedb::PrototypeHintOutcome::NotFound => {}
        typedb::PrototypeHintOutcome::Ambiguous { reason, candidates } => {
            if candidates.is_empty() {
                records.push(prototype_record(
                    KnowledgeStatus::Ambiguous,
                    &symbol,
                    address,
                    FKB_SOURCE,
                    None,
                    None,
                    Some(reason),
                ));
            } else {
                for provenance in candidates {
                    records.push(prototype_record(
                        KnowledgeStatus::Ambiguous,
                        &symbol,
                        address,
                        FKB_SOURCE,
                        Some(provenance),
                        None,
                        Some(reason.clone()),
                    ));
                }
            }
        }
        typedb::PrototypeHintOutcome::Rejected { reason, candidates } => {
            if candidates.is_empty() {
                records.push(prototype_record(
                    KnowledgeStatus::Rejected,
                    &symbol,
                    address,
                    FKB_SOURCE,
                    None,
                    None,
                    Some(reason),
                ));
            } else {
                for provenance in candidates {
                    records.push(prototype_record(
                        KnowledgeStatus::Rejected,
                        &symbol,
                        address,
                        FKB_SOURCE,
                        Some(provenance),
                        None,
                        Some(reason.clone()),
                    ));
                }
            }
        }
        typedb::PrototypeHintOutcome::Resolved {
            hints: _,
            source,
            knowledge_id,
            provenance,
            structural_provenance,
        } => {
            if provenance.is_none() && !legacy_knowledge_provenance_enabled() {
                // Legacy TypeDB fallback is not an FKB provenance record.
                return;
            }
            let Some(knowledge_id) = knowledge_id else {
                return;
            };
            records.push(prototype_record(
                KnowledgeStatus::Candidate,
                &symbol,
                address,
                source,
                provenance.clone(),
                structural_provenance.clone(),
                None,
            ));
            let events = hint_stats
                .map(|stats| stats.knowledge_applications.as_slice())
                .unwrap_or(&[]);
            let sites = application_sites(events, &knowledge_id);
            let applied = !sites.is_empty();
            let higher_priority_present = binary.user_signatures.contains_key(&address)
                || fact_store.preferred_debug_function(address).is_some();
            let (status, reason) = if applied {
                (KnowledgeStatus::Applied, None)
            } else if higher_priority_present {
                (
                    KnowledgeStatus::Superseded,
                    Some("higher-priority signature hints are present".to_owned()),
                )
            } else {
                (
                    KnowledgeStatus::Eligible,
                    Some(
                        "resolved but no source-attributed NIR/HIR prototype application recorded"
                            .to_owned(),
                    ),
                )
            };
            if status != KnowledgeStatus::Eligible {
                records.push(prototype_record(
                    KnowledgeStatus::Eligible,
                    &symbol,
                    address,
                    source,
                    provenance.clone(),
                    structural_provenance.clone(),
                    None,
                ));
            }
            let mut record = prototype_record(
                status,
                &symbol,
                address,
                source,
                provenance,
                structural_provenance,
                reason,
            );
            if applied {
                record = record.with_applications(sites);
            }
            records.push(record);
        }
    }
}

fn append_struct_records(
    records: &mut Vec<KnowledgeRecord>,
    binary: &LoadedBinary,
    address: u64,
    hint_stats: Option<&NirHintStats>,
    code: Option<&str>,
) {
    let set = typedb::fkb_aggregate_hint_set(binary);
    let code = code.map(Tokens::new);
    for issue in &set.ambiguous {
        let issue_name = issue.name.as_deref().unwrap_or("<unknown>");
        if !code.as_ref().is_some_and(|text| text.contains(issue_name)) {
            continue;
        }
        let location = format!("struct_fields:{issue_name}");
        if issue.candidates.is_empty() {
            records.push(
                KnowledgeRecord::new(
                    KnowledgeKind::StructFields,
                    KnowledgeStatus::Ambiguous,
                    FKB_SOURCE,
                )
                .with_target_address(address)
                .with_location(location)
                .with_name(issue.name.clone().unwrap_or_default())
                .with_reason(issue.reason.clone()),
            );
        } else {
            for provenance in &issue.candidates {
                records.push(
                    KnowledgeRecord::new(
                        KnowledgeKind::StructFields,
                        KnowledgeStatus::Ambiguous,
                        FKB_SOURCE,
                    )
                    .with_target_address(address)
                    .with_location(location.clone())
                    .with_name(issue.name.clone().unwrap_or_default())
                    .with_reason(issue.reason.clone())
                    .with_provenance(provenance.clone()),
                );
            }
        }
    }
    for issue in &set.rejected {
        let issue_name = issue.name.as_deref().unwrap_or("<unknown>");
        if !code.as_ref().is_some_and(|text| text.contains(issue_name)) {
            continue;
        }
        let location = format!("struct_fields:{issue_name}");
        if issue.candidates.is_empty() {
            records.push(
                KnowledgeRecord::new(
                    KnowledgeKind::StructFields,
                    KnowledgeStatus::Rejected,
                    FKB_SOURCE,
                )
                .with_target_address(address)
                .with_location(location)
                .with_name(issue.name.clone().unwrap_or_default())
                .with_reason(issue.reason.clone()),
            );
        } else {
            for provenance in &issue.candidates {
                records.push(
                    KnowledgeRecord::new(
                        KnowledgeKind::StructFields,
                        KnowledgeStatus::Rejected,
                        FKB_SOURCE,
                    )
                    .with_target_address(address)
                    .with_location(location.clone())
                    .with_name(issue.name.clone().unwrap_or_default())
                    .with_reason(issue.reason.clone())
                    .with_provenance(provenance.clone()),
                );
            }
        }
    }
    for selected in &set.resolved {
        let hint = &selected.hints;
        let events = hint_stats
            .map(|stats| stats.knowledge_applications.as_slice())
            .unwrap_or(&[]);
        let sites = application_sites(events, &selected.provenance.entity_id);
        let applied = !sites.is_empty();
        let relevant = applied || code.as_ref().is_none_or(|text| text.contains(&hint.name));
        if !relevant {
            continue;
        }
        let location = format!("struct_fields:{}", hint.name);
        records.push(
            KnowledgeRecord::new(
                KnowledgeKind::StructFields,
                KnowledgeStatus::Candidate,
                FKB_SOURCE,
            )
            .with_target_address(address)
            .with_location(location.clone())
            .with_name(hint.name.clone())
            .with_provenance(selected.provenance.clone())
            .with_structural_provenance(selected.structural_provenance.clone()),
        );
        if applied {
            records.push(
                KnowledgeRecord::new(
                    KnowledgeKind::StructFields,
                    KnowledgeStatus::Eligible,
                    FKB_SOURCE,
                )
                .with_target_address(address)
                .with_location(location.clone())
                .with_name(hint.name.clone())
                .with_provenance(selected.provenance.clone())
                .with_structural_provenance(selected.structural_provenance.clone()),
            );
            records.push(
                KnowledgeRecord::new(
                    KnowledgeKind::StructFields,
                    KnowledgeStatus::Applied,
                    FKB_SOURCE,
                )
                .with_target_address(address)
                .with_location(location)
                .with_name(hint.name.clone())
                .with_provenance(selected.provenance.clone())
                .with_structural_provenance(selected.structural_provenance.clone())
                .with_applications(sites),
            );
        } else {
            records.push(
                KnowledgeRecord::new(
                    KnowledgeKind::StructFields,
                    KnowledgeStatus::Eligible,
                    FKB_SOURCE,
                )
                .with_target_address(address)
                .with_location(location)
                .with_name(hint.name.clone())
                .with_reason(
                    "resolved but no source-attributed NIR/HIR struct application recorded"
                        .to_owned(),
                )
                .with_provenance(selected.provenance.clone())
                .with_structural_provenance(selected.structural_provenance.clone()),
            );
        }
    }
    if legacy_knowledge_provenance_enabled() {
        let blocked_legacy: std::collections::BTreeSet<&str> = set
            .ambiguous
            .iter()
            .chain(set.rejected.iter())
            .filter_map(|issue| issue.name.as_deref())
            .collect();
        let fkb_resolved_names: std::collections::BTreeSet<&str> = set
            .resolved
            .iter()
            .map(|selected| selected.hints.name.as_str())
            .collect();
        for record in typedb::aggregate_records() {
            let Some(hint) = typedb::aggregate_hint(record) else {
                continue;
            };
            if blocked_legacy.contains(hint.name.as_str())
                || fkb_resolved_names.contains(hint.name.as_str())
            {
                continue;
            }
            let Some(knowledge_id) = hint.knowledge_id.as_deref() else {
                continue;
            };
            let events = hint_stats
                .map(|stats| stats.knowledge_applications.as_slice())
                .unwrap_or(&[]);
            let sites = application_sites(events, knowledge_id);
            let applied = !sites.is_empty();
            let relevant = applied || code.as_ref().is_none_or(|text| text.contains(&hint.name));
            if !relevant {
                continue;
            }
            let location = format!("struct_fields:{}", hint.name);
            records.push(
                KnowledgeRecord::new(
                    KnowledgeKind::StructFields,
                    KnowledgeStatus::Candidate,
                    LEGACY_TYPEDB_SOURCE,
                )
                .with_target_address(address)
                .with_location(location.clone())
                .with_name(hint.name.clone()),
            );
            records.push(
                KnowledgeRecord::new(
                    KnowledgeKind::StructFields,
                    KnowledgeStatus::Eligible,
                    LEGACY_TYPEDB_SOURCE,
                )
                .with_target_address(address)
                .with_location(location.clone())
                .with_name(hint.name.clone()),
            );
            if applied {
                records.push(
                    KnowledgeRecord::new(
                        KnowledgeKind::StructFields,
                        KnowledgeStatus::Applied,
                        LEGACY_TYPEDB_SOURCE,
                    )
                    .with_target_address(address)
                    .with_location(location)
                    .with_name(hint.name.clone())
                    .with_applications(sites),
                );
            }
        }
    }
}

/// Collect the deterministic provenance report for one decompiled function.
///
/// Returns an empty list when provenance reporting is disabled, no FKB
/// generation is configured, or only non-FKB records exist (preserving the
/// legacy JSON shape when FKB is absent).
pub fn function_knowledge_records(
    binary: &LoadedBinary,
    fact_store: &FactStore,
    address: u64,
    hint_stats: Option<&NirHintStats>,
    code: Option<&str>,
) -> Vec<KnowledgeRecord> {
    if !knowledge_provenance_enabled() {
        return Vec::new();
    }
    let mut records = fact_store.knowledge_records_for(address);
    reconcile_name_records(&mut records, fact_store, address);
    append_prototype_records(&mut records, binary, fact_store, address, hint_stats);
    append_struct_records(&mut records, binary, address, hint_stats, code);
    let include_legacy = legacy_knowledge_provenance_enabled();
    if !records.iter().any(|record| {
        record.provenance.is_some()
            || record.structural_provenance.is_some()
            || record.source == FKB_SOURCE
            || (include_legacy
                && matches!(
                    record.source.as_str(),
                    LEGACY_FUNCTIONDB_SOURCE | LEGACY_TYPEDB_SOURCE
                ))
    }) {
        return Vec::new();
    }
    records.sort_by(|left, right| {
        let key = |record: &KnowledgeRecord| {
            (
                format!("{:?}", record.kind),
                record.name.clone().unwrap_or_default(),
                record.location.clone().unwrap_or_default(),
                format!("{:?}", record.status),
                record
                    .provenance
                    .as_ref()
                    .map(|p| p.entity_id.clone())
                    .unwrap_or_default(),
                record
                    .provenance
                    .as_ref()
                    .map(|p| p.record_id.clone())
                    .unwrap_or_default(),
            )
        };
        key(left).cmp(&key(right))
    });
    records
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::midend_core::ir::NirKnowledgeApplication;

    #[test]
    fn tokens_answer_like_a_search_of_the_text() {
        let text = "struct node* head; node_count = a->node2 + é_x; union u<int>{};";
        let tokens = Tokens::new(text);
        for (token, found) in [
            ("node", true),
            ("head", true),
            ("node_count", true),
            ("nod", false),
            ("count", false),
            ("node2", true),
            ("_x", true),
            ("u<int>", true),
            ("u<in", false),
            ("struct node", true),
            ("", false),
        ] {
            assert_eq!(tokens.contains(token), found, "{token}");
            assert_eq!(token_in_text(text, token), found, "{token}");
        }
    }

    #[test]
    fn application_sites_filter_by_exact_knowledge_id() {
        let events = vec![
            NirKnowledgeApplication {
                knowledge_id: "fkb:layout-a".to_string(),
                location: "param_name".to_string(),
                parameter_index: Some(0),
                field_name: Some("buf".to_string()),
                field_offset: None,
            },
            NirKnowledgeApplication {
                knowledge_id: "fkb:layout-b".to_string(),
                location: "param_name".to_string(),
                parameter_index: Some(0),
                field_name: Some("buf".to_string()),
                field_offset: None,
            },
            NirKnowledgeApplication {
                knowledge_id: String::new(),
                location: "param_name".to_string(),
                parameter_index: Some(0),
                field_name: Some("buf".to_string()),
                field_offset: None,
            },
        ];
        let sites = application_sites(&events, "fkb:layout-a");
        assert_eq!(
            sites,
            vec![KnowledgeApplicationSite {
                location: "param_name".to_string(),
                parameter_index: Some(0),
                field_name: Some("buf".to_string()),
                field_offset: None,
            }]
        );
        assert!(application_sites(&events, "fkb:layout-c").is_empty());
    }
}
