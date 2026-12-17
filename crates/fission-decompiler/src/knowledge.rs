//! End-to-end function knowledge provenance report assembly.

use fission_knowledge::provenance::knowledge_provenance_enabled;
use fission_knowledge::{
    FKB_SOURCE, KnowledgeKind, KnowledgeProvenance, KnowledgeRecord, KnowledgeStatus,
};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::decomp::facts::{FactProvenance, FactStore};

use crate::{NirFunctionHints, NirHintStats, typedb};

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

fn prototype_hint_applied(stats: Option<&NirHintStats>, hints: &NirFunctionHints) -> bool {
    let Some(stats) = stats else {
        return false;
    };
    let has_names = hints.param_names.iter().any(|name| !name.trim().is_empty());
    (has_names && stats.explicit_param_name_hits > 0)
        || (!hints.param_type_names.is_empty() && stats.explicit_param_type_hits > 0)
        || (hints.return_type_name.is_some() && stats.explicit_return_type_hit > 0)
}

fn struct_hint_applied(
    stats: Option<&NirHintStats>,
    hint: &crate::NirStructTypeHint,
    code: Option<&str>,
) -> bool {
    let Some(stats) = stats else {
        return false;
    };
    if stats.debug_struct_field_hits == 0 && stats.debug_struct_promotions == 0 {
        return false;
    }
    let Some(code) = code else {
        return false;
    };
    hint.fields
        .iter()
        .any(|field| token_in_text(code, &field.name))
}

fn prototype_record(
    status: KnowledgeStatus,
    name: &str,
    address: u64,
    provenance: Option<KnowledgeProvenance>,
    structural_provenance: Option<KnowledgeProvenance>,
    reason: Option<String>,
) -> KnowledgeRecord {
    let mut record = KnowledgeRecord::new(KnowledgeKind::Prototype, status, FKB_SOURCE)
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
    code: Option<&str>,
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
            for provenance in candidates {
                records.push(prototype_record(
                    KnowledgeStatus::Ambiguous,
                    &symbol,
                    address,
                    Some(provenance),
                    None,
                    Some(reason.clone()),
                ));
            }
        }
        typedb::PrototypeHintOutcome::Rejected { reason, candidates } => {
            for provenance in candidates {
                records.push(prototype_record(
                    KnowledgeStatus::Rejected,
                    &symbol,
                    address,
                    Some(provenance),
                    None,
                    Some(reason.clone()),
                ));
            }
        }
        typedb::PrototypeHintOutcome::Resolved {
            hints,
            source,
            provenance,
            structural_provenance,
        } => {
            let Some(provenance) = provenance else {
                // Legacy TypeDB fallback is not an FKB provenance record.
                let _ = (source, hints, structural_provenance);
                return;
            };
            records.push(prototype_record(
                KnowledgeStatus::Candidate,
                &symbol,
                address,
                Some(provenance.clone()),
                structural_provenance.clone(),
                None,
            ));
            let higher_priority_present = binary.user_signatures.contains_key(&address)
                || fact_store.preferred_debug_function(address).is_some();
            let applied = !higher_priority_present
                && prototype_hint_applied(hint_stats, &hints)
                && code.is_some_and(|text| token_in_text(text, &symbol));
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
                    Some("resolved but no NIR type-hint application recorded".to_owned()),
                )
            };
            if status != KnowledgeStatus::Eligible {
                records.push(prototype_record(
                    KnowledgeStatus::Eligible,
                    &symbol,
                    address,
                    Some(provenance.clone()),
                    structural_provenance.clone(),
                    None,
                ));
            }
            records.push(prototype_record(
                status,
                &symbol,
                address,
                Some(provenance),
                structural_provenance,
                reason,
            ));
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
    for issue in set.ambiguous {
        let location = format!(
            "struct_fields:{}",
            issue.name.as_deref().unwrap_or("<unknown>")
        );
        for provenance in issue.candidates {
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
                .with_provenance(provenance),
            );
        }
    }
    for issue in set.rejected {
        let location = format!(
            "struct_fields:{}",
            issue.name.as_deref().unwrap_or("<unknown>")
        );
        for provenance in issue.candidates {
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
                .with_provenance(provenance),
            );
        }
    }
    for selected in set.resolved {
        let hint = selected.hints;
        let relevant = code.is_none_or(|text| token_in_text(text, &hint.name));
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
        let applied = struct_hint_applied(hint_stats, &hint, code);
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
        }
        let mut record = KnowledgeRecord::new(
            KnowledgeKind::StructFields,
            KnowledgeStatus::Applied,
            FKB_SOURCE,
        )
        .with_target_address(address)
        .with_location(location)
        .with_name(hint.name.clone())
        .with_provenance(selected.provenance)
        .with_structural_provenance(selected.structural_provenance);
        if !applied {
            record.status = KnowledgeStatus::Eligible;
            record.reason =
                Some("resolved but no aggregate field/promotion hit recorded".to_owned());
        }
        records.push(record);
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
    append_prototype_records(&mut records, binary, fact_store, address, hint_stats, code);
    append_struct_records(&mut records, binary, address, hint_stats, code);
    if !records.iter().any(|record| {
        record.provenance.is_some()
            || record.structural_provenance.is_some()
            || record.source == FKB_SOURCE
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
