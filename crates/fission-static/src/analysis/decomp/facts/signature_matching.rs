//! FunctionDB, FKB, and FLIRT signature matching into `FactStore`.

use super::*;
use crate::analysis::control_flow_facts::function_max_bytes;
use fission_knowledge::{
    FKB_SOURCE, FissionKnowledge, KnowledgeKind, KnowledgeRecord, KnowledgeStatus,
    LEGACY_FUNCTIONDB_SOURCE,
};
use fission_loader::loader::LoadedBinary;
use fission_signatures::functiondb::{FunctionDatabase, discover_function_databases};
use fission_sleigh::runtime::RuntimeSleighFrontend;
use std::collections::{HashMap, HashSet};

impl FactStore {
    /// Restore names from native FunctionDB FPK kind 20 tables installed under
    /// `databases/functions`. Matching is byte-fingerprint based, so it does
    /// not need SLEIGH decoding and runs for single-function and batch
    /// decompilation alike. Ambiguous code with several symbol names is left
    /// unnamed rather than guessing.
    pub(super) fn ingest_functiondb_matches(&mut self, binary: &LoadedBinary) {
        let fkb_knowledge = FissionKnowledge::from_env_cached();
        let paths = fission_core::PATHS.all_function_database_paths();
        let (databases, _errors) = if paths.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            discover_function_databases(&paths)
        };
        if fkb_knowledge.is_none() && databases.is_empty() {
            return;
        }
        self.ingest_reconciled_functiondb_matches(binary, fkb_knowledge.as_deref(), &databases);
    }

    fn collect_functiondb_name_candidates(
        &mut self,
        binary: &LoadedBinary,
        knowledge: Option<&FissionKnowledge>,
        databases: &[FunctionDatabase],
    ) -> std::collections::BTreeMap<u64, Vec<FunctionNameCandidate>> {
        let fkb = knowledge.and_then(|resolver| {
            crate::analysis::decomp::fkb_consumer_context(binary).map(|context| (resolver, context))
        });
        let mut seen = HashSet::new();
        let mut candidates: std::collections::BTreeMap<u64, Vec<FunctionNameCandidate>> =
            std::collections::BTreeMap::new();
        for function in &binary.functions {
            if function.is_import || function.is_export || function.size == 0 {
                continue;
            }
            if !seen.insert(function.address) {
                continue;
            }
            if self.pdb_functions.contains_key(&function.address) {
                continue;
            }
            let Ok(size) = usize::try_from(function.size) else {
                continue;
            };
            let Some(bytes) = binary.view_executable_bytes(function.address, size) else {
                continue;
            };
            if bytes.len() != size {
                continue;
            }
            let mut add_candidate = |candidate: FunctionNameCandidate| {
                let list = candidates.entry(function.address).or_default();
                if !list.iter().any(|existing| {
                    existing.name == candidate.name
                        && existing.source == candidate.source
                        && existing.provenance.as_ref().map(|p| &p.entity_id)
                            == candidate.provenance.as_ref().map(|p| &p.entity_id)
                }) {
                    list.push(candidate);
                }
            };
            if let Some((resolver, context)) = fkb.as_ref() {
                match resolver.identify_function_bytes_detailed(bytes, context) {
                    Ok((eligible, rejected)) => {
                        for candidate in eligible {
                            let Some(name) = candidate.symbol_name.clone() else {
                                continue;
                            };
                            let provenance = candidate.provenance.clone();
                            self.push_knowledge_record(
                                KnowledgeRecord::new(
                                    KnowledgeKind::FunctionName,
                                    KnowledgeStatus::Candidate,
                                    FKB_SOURCE,
                                )
                                .with_name(name.clone())
                                .with_target_address(function.address)
                                .with_location("function_name")
                                .with_provenance(provenance.clone()),
                            );
                            self.push_knowledge_record(
                                KnowledgeRecord::new(
                                    KnowledgeKind::FunctionName,
                                    KnowledgeStatus::Eligible,
                                    FKB_SOURCE,
                                )
                                .with_name(name.clone())
                                .with_target_address(function.address)
                                .with_location("function_name")
                                .with_provenance(provenance.clone()),
                            );
                            add_candidate(FunctionNameCandidate {
                                name,
                                source: FKB_SOURCE,
                                provenance: Some(provenance),
                            });
                        }
                        for candidate in rejected {
                            let Some(name) = candidate.symbol_name.clone() else {
                                continue;
                            };
                            let provenance = candidate.provenance.clone();
                            let reason = candidate.trust.reason.clone().unwrap_or_else(|| {
                                format!(
                                    "trust policy '{}' does not permit analysis use",
                                    candidate.trust.consumer_policy
                                )
                            });
                            self.push_knowledge_record(
                                KnowledgeRecord::new(
                                    KnowledgeKind::FunctionName,
                                    KnowledgeStatus::Candidate,
                                    FKB_SOURCE,
                                )
                                .with_name(name.clone())
                                .with_target_address(function.address)
                                .with_location("function_name")
                                .with_provenance(provenance.clone()),
                            );
                            self.push_knowledge_record(
                                KnowledgeRecord::new(
                                    KnowledgeKind::FunctionName,
                                    KnowledgeStatus::Rejected,
                                    FKB_SOURCE,
                                )
                                .with_name(name)
                                .with_target_address(function.address)
                                .with_location("function_name")
                                .with_reason(reason)
                                .with_provenance(provenance),
                            );
                        }
                    }
                    Err(error) => {
                        self.push_knowledge_record(
                            KnowledgeRecord::new(
                                KnowledgeKind::FunctionName,
                                KnowledgeStatus::Rejected,
                                FKB_SOURCE,
                            )
                            .with_target_address(function.address)
                            .with_location("function_name")
                            .with_reason(format!("FKB function resolution failed: {error}")),
                        );
                    }
                }
            }
            for database in databases {
                for record in database.identify_bytes(bytes) {
                    let name = record.symbol.clone();
                    self.push_knowledge_record(
                        KnowledgeRecord::new(
                            KnowledgeKind::FunctionName,
                            KnowledgeStatus::Candidate,
                            LEGACY_FUNCTIONDB_SOURCE,
                        )
                        .with_name(name.clone())
                        .with_target_address(function.address)
                        .with_location("function_name"),
                    );
                    self.push_knowledge_record(
                        KnowledgeRecord::new(
                            KnowledgeKind::FunctionName,
                            KnowledgeStatus::Eligible,
                            LEGACY_FUNCTIONDB_SOURCE,
                        )
                        .with_name(name.clone())
                        .with_target_address(function.address)
                        .with_location("function_name"),
                    );
                    add_candidate(FunctionNameCandidate {
                        name,
                        source: LEGACY_FUNCTIONDB_SOURCE,
                        provenance: None,
                    });
                }
            }
        }
        candidates
    }

    pub(super) fn ingest_reconciled_functiondb_matches(
        &mut self,
        binary: &LoadedBinary,
        knowledge: Option<&FissionKnowledge>,
        databases: &[FunctionDatabase],
    ) {
        let candidates = self.collect_functiondb_name_candidates(binary, knowledge, databases);
        // Build our own address lookup once rather than relying on
        // `LoadedBinary`'s derived index: callers/tests that construct or
        // mutate `binary.functions` directly may not refresh that index. This
        // is still O(F) once + O(1) per candidate, not O(F^2). Prefer the first
        // duplicate address, matching candidate collection.
        let mut functions_by_address = HashMap::new();
        for function in &binary.functions {
            if function.is_import || function.is_export || function.size == 0 {
                continue;
            }
            functions_by_address
                .entry(function.address)
                .or_insert(function);
        }
        for (address, candidates) in candidates {
            let names = candidates
                .iter()
                .map(|candidate| candidate.name.as_str())
                .collect::<std::collections::BTreeSet<_>>();
            if names.len() != 1 {
                let conflict = names.iter().copied().collect::<Vec<_>>().join(", ");
                for candidate in candidates {
                    let mut record = KnowledgeRecord::new(
                        KnowledgeKind::FunctionName,
                        KnowledgeStatus::Ambiguous,
                        candidate.source,
                    )
                    .with_name(candidate.name)
                    .with_target_address(address)
                    .with_location("function_name")
                    .with_reason(format!("conflicting name candidates: {conflict}"));
                    if let Some(provenance) = candidate.provenance {
                        record = record.with_provenance(provenance);
                    }
                    self.push_knowledge_record(record);
                }
                continue;
            }
            let chosen = *names.iter().next().expect("one candidate name");
            let Some(function) = functions_by_address.get(&address).copied() else {
                continue;
            };
            if !function.name_is_generic() && function.name != chosen {
                for candidate in candidates {
                    let mut record = KnowledgeRecord::new(
                        KnowledgeKind::FunctionName,
                        KnowledgeStatus::Superseded,
                        candidate.source,
                    )
                    .with_name(candidate.name)
                    .with_target_address(address)
                    .with_location("function_name")
                    .with_reason(format!(
                        "existing non-generic function name '{}'",
                        function.name
                    ));
                    if let Some(provenance) = candidate.provenance {
                        record = record.with_provenance(provenance);
                    }
                    self.push_knowledge_record(record);
                }
                continue;
            }
            let applied_index = candidates
                .iter()
                .position(|candidate| candidate.provenance.is_some())
                .unwrap_or(0);
            let applied = candidates[applied_index].clone();
            let provenance = applied.provenance.clone();
            self.ingest_name_fact_with_provenance(
                address,
                chosen.to_owned(),
                FactProvenance::StrongFunctionDb,
                provenance.clone(),
            );
            let mut applied_record = KnowledgeRecord::new(
                KnowledgeKind::FunctionName,
                KnowledgeStatus::Applied,
                applied.source,
            )
            .with_name(chosen.to_owned())
            .with_target_address(address)
            .with_location("function_name");
            if let Some(provenance) = provenance {
                applied_record = applied_record.with_provenance(provenance);
            }
            self.push_knowledge_record(applied_record);
            for (index, candidate) in candidates.iter().enumerate() {
                if index == applied_index {
                    continue;
                }
                let mut record = KnowledgeRecord::new(
                    KnowledgeKind::FunctionName,
                    KnowledgeStatus::Superseded,
                    candidate.source,
                )
                .with_name(candidate.name.clone())
                .with_target_address(address)
                .with_location("function_name")
                .with_reason(format!(
                    "same name resolved from applied source '{}'",
                    applied.source
                ));
                if let Some(provenance) = candidate.provenance.clone() {
                    record = record.with_provenance(provenance);
                }
                self.push_knowledge_record(record);
            }
        }
    }

    pub(super) fn ingest_fkb_matches_with_knowledge(
        &mut self,
        binary: &LoadedBinary,
        knowledge: &FissionKnowledge,
    ) {
        self.ingest_reconciled_functiondb_matches(binary, Some(knowledge), &[]);
    }

    pub(super) fn ingest_functiondb_matches_with_databases(
        &mut self,
        binary: &LoadedBinary,
        databases: &[FunctionDatabase],
    ) {
        self.ingest_reconciled_functiondb_matches(binary, None, databases);
    }

    /// Name functions from the IDA FLIRT `.sig` files the user supplied with
    /// `--signature-path` / `FISSION_SIGNATURE_PATH`. Nothing runs without
    /// them: Fission ships no `.sig`.
    ///
    /// Only x86 and x86-64 programs are matched. A function is named when
    /// exactly one module agrees on its first byte and the module fits in the
    /// function's extent (`fission_signatures::FlirtDatabaseSet::name_function`);
    /// a module that needs referenced functions resolved matches once each
    /// `call`/`jmp rel32` at a reference lands on a function already named so.
    pub(super) fn ingest_flirt_matches(&mut self, binary: &LoadedBinary) {
        let paths = fission_core::PATHS.all_flirt_signature_paths();
        self.ingest_flirt_matches_from(binary, &paths);
    }

    /// What the user's FLIRT `.sig` files name in `binary`, on its own: the
    /// names symbols, exports and PDB data give are the starting point. This is
    /// the naming `decomp` applies for a
    /// function nothing but FLIRT names.
    pub fn flirt_scan(binary: &LoadedBinary) -> FlirtScan {
        let paths = fission_core::PATHS.all_flirt_signature_paths();
        Self::flirt_scan_from(binary, &paths)
    }

    /// [`Self::flirt_scan`] over an explicit list of `.sig` files.
    pub fn flirt_scan_from(binary: &LoadedBinary, paths: &[std::path::PathBuf]) -> FlirtScan {
        let mut store = Self::from_binary_without_signature_matches(binary);
        store.ingest_flirt_matches_from(binary, paths)
    }

    /// [`Self::ingest_flirt_matches`] over an explicit list of `.sig` files.
    pub(super) fn ingest_flirt_matches_from(
        &mut self,
        binary: &LoadedBinary,
        paths: &[std::path::PathBuf],
    ) -> FlirtScan {
        let mut scan = FlirtScan::default();
        let arch = binary.arch_spec.to_lowercase();
        if paths.is_empty()
            || !(arch.contains("x86") || arch.contains("x64") || arch.contains("amd64"))
        {
            return scan;
        }
        let set = fission_signatures::FlirtDatabaseSet::open_all(paths, true);
        // A file the user named that cannot be used must not look like "no match".
        for (path, error) in &set.errors {
            tracing::warn!(
                "FLIRT signature file {} was not used: {error}",
                path.display()
            );
        }
        if set.is_empty() {
            return scan;
        }
        scan.databases = set.databases.len();

        use rayon::prelude::*;
        let entries = crate::analysis::distinct_code_entries(binary);
        let cookie = super::super::flirt_anchors::pe_security_cookie(binary);
        let is_security_cookie_name = super::super::flirt_anchors::is_security_cookie_name;
        // The decoder that tells a reference's operand from a look-alike. With
        // none, no reference can be confirmed, and only modules without any can
        // name a function.
        let frontend = binary
            .load_spec()
            .and_then(|spec| RuntimeSleighFrontend::new_for_load_spec(spec).ok());
        // A module told apart from its siblings only by what it calls can be
        // confirmed once those callees are named, so naming runs in rounds: each
        // round sees the names the previous ones gave. It stops when a round
        // names nothing, or after `FLIRT_MAX_ROUNDS` (a call chain deeper than
        // that is left for a later run rather than looped on).
        const FLIRT_MAX_ROUNDS: usize = 8;
        // Addresses whose proposed names disagreed: left unnamed for good, not
        // retried once the other proposer has gone.
        let mut disputed: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
        for _round in 0..FLIRT_MAX_ROUNDS {
            // What each function is called now, and whether that is still only
            // the address-made name: a callee not named yet may be named by a
            // later round, so a reference to it is not disproven.
            let known: HashMap<u64, (String, bool)> = binary
                .functions
                .iter()
                .filter_map(|func| {
                    self.resolved_name(func.address).map(|name| {
                        let unnamed =
                            func.name_is_generic() && self.name_facts_are_all_generic(func);
                        (func.address, (name.to_string(), unnamed))
                    })
                })
                .collect();
            let named: Vec<(u64, fission_signatures::FlirtNaming)> = entries
                .par_iter()
                .filter_map(|&index| {
                    let func = &binary.functions[index];
                    if func.is_export || self.pdb_functions.contains_key(&func.address) {
                        return None;
                    }
                    // Only a function nothing has named: the loader's own
                    // address-made name does not count, any symbol does.
                    if !func.name_is_generic()
                        || !self.name_facts_are_all_generic(func)
                        || disputed.contains(&func.address)
                    {
                        return None;
                    }
                    let extent = function_max_bytes(binary, func.address, 4096);
                    let code = binary.view_bytes(func.address, 4096)?;
                    let sites = super::super::flirt_decode::FunctionSites::new(
                        frontend.as_ref(),
                        &code[..extent.min(code.len())],
                        func.address,
                        binary.is_64bit,
                    );
                    // A reference is read from the decoded instruction at its
                    // offset. It holds when the call or jump reaches a function,
                    // or goes through an import slot, that is named as the module
                    // says; it fails when that is named otherwise; it is left
                    // open when nothing can say yet (a callee not named, an
                    // operand the decoder does not read) or ever (a variable).
                    let check = |reference: &fission_signatures::flirt::FlirtReference| {
                        use super::super::flirt_decode::ReferenceSite;
                        use fission_signatures::flirt::ReferenceCheck;
                        if reference.negative_offset {
                            return ReferenceCheck::Unverifiable;
                        }
                        match sites.classify(reference.offset) {
                            ReferenceSite::Call { target } => match known.get(&target) {
                                None | Some((_, true)) => ReferenceCheck::Unverifiable,
                                Some((name, false)) => {
                                    if flirt_names_match(name, &reference.name) {
                                        ReferenceCheck::Holds
                                    } else {
                                        ReferenceCheck::Fails
                                    }
                                }
                            },
                            ReferenceSite::Indirect { slot } => match binary.iat_symbols.get(&slot)
                            {
                                None => ReferenceCheck::Unverifiable,
                                Some(symbol) => {
                                    if flirt_names_match(symbol, &reference.name) {
                                        ReferenceCheck::Holds
                                    } else {
                                        ReferenceCheck::Fails
                                    }
                                }
                            },
                            // No name is known for a variable but the security
                            // cookie's, and only a PE says where that is.
                            ReferenceSite::Data { address } => match cookie {
                                Some(cookie) => {
                                    match (
                                        address == cookie,
                                        is_security_cookie_name(&reference.name),
                                    ) {
                                        (true, true) => ReferenceCheck::Holds,
                                        // The module says one variable and the
                                        // code reads the other.
                                        (true, false) | (false, true) => ReferenceCheck::Fails,
                                        (false, false) => ReferenceCheck::Unverifiable,
                                    }
                                }
                                None => ReferenceCheck::Unverifiable,
                            },
                            ReferenceSite::Unknown => ReferenceCheck::Unverifiable,
                        }
                    };
                    let naming = set.name_function_checked(code, extent, &check)?;
                    Some((func.address, naming))
                })
                .collect();
            tracing::debug!(round = _round, named = named.len(), "FLIRT naming round");
            if named.is_empty() {
                break;
            }
            // Every name proposed for every address this round: one function can
            // be named directly and also be another module's inner name. Names
            // that disagree about an address give it no name.
            let mut proposals: std::collections::BTreeMap<u64, Vec<FlirtIdentification>> =
                std::collections::BTreeMap::new();
            for (address, naming) in named {
                // The module's other names label functions the binary already
                // has, when nothing has named them.
                for (offset, name) in &naming.also {
                    let inner = address + u64::from(*offset);
                    let unnamed = binary.function_at_exact(inner).is_some_and(|func| {
                        func.name_is_generic() && self.name_facts_are_all_generic(func)
                    });
                    if unnamed {
                        proposals
                            .entry(inner)
                            .or_default()
                            .push(FlirtIdentification {
                                address: inner,
                                name: name.clone(),
                                library: naming.library.clone(),
                                module_length: naming.module_length,
                                module_offset: *offset,
                            });
                    }
                }
                proposals
                    .entry(address)
                    .or_default()
                    .push(FlirtIdentification {
                        address,
                        name: naming.name,
                        library: naming.library,
                        module_length: naming.module_length,
                        module_offset: 0,
                    });
            }
            for (address, proposed) in proposals {
                let first = &proposed[0];
                if proposed.iter().any(|p| p.name != first.name) {
                    disputed.insert(address);
                    continue;
                }
                // One record per address: the module that names it first.
                let record = proposed
                    .iter()
                    .find(|p| p.module_offset == 0)
                    .unwrap_or(first)
                    .clone();
                self.replace_generic_name_facts(address, record.name.clone());
                scan.matches.push(record);
            }
        }
        scan.matches.sort_by_key(|m| (m.address, m.module_offset));
        scan
    }
}

/// Whether the name Fission holds for a function or an import (`known`: a
/// loader name, demangled, or `dll!name`, or a FLIRT name as the file spells
/// it) is the one a FLIRT module's reference spells (`reference`, as the
/// signature maker wrote it, decorated).
pub(super) fn flirt_names_match(known: &str, reference: &str) -> bool {
    known == reference
        || fission_signatures::flirt::flirt_import_name_matches(reference, known)
        || known == fission_loader::loader::demangle::demangle(reference)
}
