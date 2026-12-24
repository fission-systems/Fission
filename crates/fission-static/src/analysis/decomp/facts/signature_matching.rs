//! FunctionDB, FKB, FID, and FLIRT signature matching into `FactStore`.

use super::*;
use crate::analysis::callgraph::CallGraph;
use crate::analysis::control_flow_facts::{decode_memory_context_for, function_max_bytes};
use crate::analysis::runtime_callback::{
    entry_register_namer, is_libc_start_main_symbol, runtime_callback_from_entry_pcode,
};
use crate::analysis::xrefs::XrefDatabase;
use fission_analysis_db::{
    CheckedProgramView, FactSource, ProgramJoinError, ProgramSnapshot, RejectedRow,
    SnapshotIntegrityIssue, SnapshotPublication, SymbolKind,
};
use fission_cspec::{infer_entry_register_param_arity, register_model_for_language};
use fission_knowledge::provenance::knowledge_provenance_enabled;
use fission_knowledge::{
    FKB_SOURCE, FissionKnowledge, KnowledgeKind, KnowledgeProvenance, KnowledgeRecord,
    KnowledgeStatus, LEGACY_FUNCTIONDB_SOURCE,
};
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::types::{
    DwarfFrameBase, DwarfFunctionInfo, InferredFieldInfo, InferredTypeInfo, PdbFunctionInfo,
};
use fission_signatures::fidbf::{FidRelationContext, FidbfDatabase};
use fission_signatures::functiondb::{FunctionDatabase, discover_function_databases};
use fission_signatures::{FidDatabaseSet, fid::FidDatabase};
use fission_sleigh::runtime::{
    DecodeContract, DecodeStopReason, DecodedPcodeFunction, RuntimeSleighFrontend,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Generous upper bound on a single function's instruction count for FID
/// hashing -- mirrors `fission_decompiler::fid`'s decode safety valve, not a
/// tuning knob.
pub(super) const FID_INSTRUCTION_LIMIT: usize = 4000;

#[derive(Debug, Clone, Copy)]
struct HashedFidFunction {
    address: u64,
    full_hash: u64,
    specific_hash: u64,
    code_unit_count: u16,
    eligible_for_name: bool,
}

impl FactStore {
    /// Run exact Ghidra-style FID matching when sufficient decoded instruction
    /// metadata is available.
    ///
    /// The previous prologue byte-pattern matcher is intentionally not used here:
    /// approximate pattern hits must not be promoted to `StrongFid`. Nor is
    /// the older `fission_signatures::fid` hash/decoder pipeline -- it
    /// computed a non-standard digest (byte-order and extra-mixing
    /// deviations from Ghidra's real `FNV1a64MessageDigest`) over a
    /// hand-rolled x86 decoder that never captured register operands at
    /// all, so it could never actually match a real `.fidbf` database's
    /// hashes. Hashing here instead goes through
    /// `fission_sleigh::runtime::RuntimeSleighFrontend::fid_full_hash`,
    /// validated byte-for-byte against real Ghidra 12.0.4 output (see
    /// `PROJECT.md`'s FID entries) -- the same primitive `fission_cli
    /// identify` uses.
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

    pub(super) fn ingest_signature_matches(&mut self, binary: &LoadedBinary) {
        // FID matching needs an actual FID database for the target CPU.
        // `PathConfig::get_preferred_fid_paths`/`non_x86_fid_files` cover
        // x86, ARM, AArch64, MIPS, PowerPC, SPARC, SuperH4, avr8, pa-risc,
        // and 68000 (the processors with both compiler-ID and library-ID
        // databases in the installed FID corpus). This gate skips the
        // per-function CFG-build-and-hash loop for other processors.
        let arch = binary.arch_spec.to_lowercase();
        let is_covered = arch.contains("x86")
            || arch.contains("x64")
            || arch.contains("amd64")
            || arch.contains("arm")
            || arch.contains("aarch64")
            || arch.contains("mips")
            || arch.contains("powerpc")
            || arch.contains("ppc")
            || arch.contains("sparc")
            || arch.contains("superh")
            || arch.contains("sh4")
            || arch.contains("avr")
            || arch.contains("pa-risc")
            || arch.contains("parisc")
            || arch.contains("68000")
            || arch.contains("coldfire")
            || arch.contains("m68k");
        if !is_covered {
            return;
        }

        let compiler_id = binary.get_ghidra_compiler_id();
        let processor = binary.architecture.as_ref().map(|a| a.processor.as_str());
        let db_set = FidDatabaseSet::discover_for_load_spec(
            binary.sleigh_language_id(),
            compiler_id.as_deref(),
            Some(&binary.format),
            binary.is_64bit,
            processor,
        );

        let mut databases = db_set.databases;
        databases.extend(Self::discover_library_fid_databases(binary));

        if databases.is_empty() {
            return;
        }

        self.ingest_signature_matches_with_databases(binary, &databases);
    }

    /// Load FID databases for statically linked third-party libraries the DIE
    /// (Detect-It-Easy) engine recognizes in this binary. The installed FID
    /// corpus provides `sigmoid-openssl-*`, `SDL-el-*`, `qt5-el7-*`, and
    /// `libsodium-*` databases, resolved by `PathConfig::get_library_fid_paths`.
    ///
    /// DIE's whole-binary "this binary contains OpenSSL" signal doesn't say
    /// WHICH functions are OpenSSL's -- that's exactly what FID hash
    /// matching against a real OpenSSL-build FID database answers, at the
    /// same per-function granularity as the MSVC/GCC-runtime FID matching
    /// above. Low-confidence detections are excluded (a single weak
    /// indicator isn't worth the extra database scan); see
    /// `die_engine.rs`'s confidence-scoring fix for why that threshold
    /// matters here.
    fn discover_library_fid_databases(binary: &LoadedBinary) -> Vec<FidDatabase> {
        let paths = &*fission_core::PATHS;
        if !paths.has_any_library_fid_database(binary.is_64bit) {
            return Vec::new();
        }
        let detection = fission_loader::detect(binary);
        let mut databases = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for lib in detection.detections.iter().filter(|d| {
            d.detection_type == fission_loader::DetectionType::Library
                && d.confidence >= fission_loader::Confidence::Medium
        }) {
            for path in paths.get_library_fid_paths(binary.is_64bit, &lib.name) {
                if !seen.insert(path.clone()) {
                    continue;
                }
                // Same preference as `discover_for_load_spec`: packed tables
                // answer from an index, the `.fidbf` has to be built first.
                if let Some(lazy) =
                    fission_signatures::fidbf::fpk_store::LazyFidDatabase::open(&path)
                {
                    databases.push(FidDatabase::Lazy(lazy));
                } else if let Ok(db) = fission_signatures::fidbf::parse_fidbf(&path) {
                    databases.push(FidDatabase::Eager(Box::new(db)));
                }
            }
        }
        databases
    }

    /// The per-function decode/hash/lookup loop, split out from
    /// [`Self::ingest_signature_matches`] so tests can exercise it against a
    /// synthetic, in-memory database instead of needing a real
    /// bundled `.fidbf` file whose exact hash happens to match a real
    /// compiled binary (FID hashes are extremely build-specific -- see
    /// `PROJECT.md`'s FID entries for how brittle a real end-to-end match
    /// is to prove without knowing a database's exact source toolchain).
    pub(super) fn ingest_signature_matches_with_databases(
        &mut self,
        binary: &LoadedBinary,
        databases: &[FidDatabase],
    ) {
        let diag = std::env::var_os("FISSION_FID_DIAG").is_some();
        let Some(load_spec) = binary.load_spec() else {
            if diag {
                eprintln!("[FID-DIAG] stop: no load_spec");
            }
            return;
        };
        if diag {
            eprintln!(
                "[FID-DIAG] language_id={} databases={} functions={}",
                load_spec.pair.language_id.as_str(),
                databases.len(),
                binary.functions.len()
            );
        }
        let Ok(frontend) = RuntimeSleighFrontend::new_for_load_spec(load_spec) else {
            if diag {
                eprintln!("[FID-DIAG] stop: frontend construction failed");
            }
            return;
        };
        let Some(register_model) = register_model_for_language(load_spec.pair.language_id.as_str())
        else {
            if diag {
                eprintln!("[FID-DIAG] stop: no register model for language");
            }
            return;
        };
        let resolve_register_offset = |name: &str| -> Option<i64> {
            register_model
                .lookup_name(name)
                .map(|(offset, _size)| offset as i64)
        };

        // Parallelized: each candidate needs its own full CFG-building decode
        // (`lift_raw_pcode_function_with_context_and_memory_context`) to
        // compute its FID hash, and on a binary with thousands of functions
        // lacking a strong name (no import/export/PDB match) this loop was
        // the actual bottleneck behind a session's first decompile call --
        // which lazily builds this `FactStore` -- taking several minutes on
        // a real sqlite3.dll (8000+ functions), confirmed via `FISSION_
        // PREVIEW_DIAG`'s per-function `[CFG-DIAG] start entry=...` log
        // firing thousands of times sequentially before the actual decompile
        // pipeline was ever reached. Same fix shape as the shared-returns
        // validation loop in `discover.rs`: one fresh local cache per
        // candidate, decode+hash+lookup done in parallel, only the final
        // `ingest_name_fact` mutation stays sequential.
        use rayon::prelude::*;
        let n_decoded = std::sync::atomic::AtomicUsize::new(0);
        let n_hashed = std::sync::atomic::AtomicUsize::new(0);
        // Explicit preparation keeps trace ownership local and avoids initializing
        // global CF state from inside the parallel candidate iterator.
        let prepared = crate::analysis::control_flow_facts::prepare_fid(binary);
        // The xref index's reading of the sweep the facts were built from; the
        // relation context below builds the index from it.
        let code_scan = prepared.code_scan;
        let decode_seeds = std::sync::Mutex::new(prepared.seeds);
        // Decode and hash each address once: the loader keeps every entry that
        // claims an address (an ELF symbol and its `.eh_frame` FDE), and the
        // decode and hash depend only on the address. Each entry still gets
        // its own row below, since naming eligibility is per entry.
        let entries = crate::analysis::distinct_code_entries(binary);
        let hash_rows: HashMap<u64, (u16, u64, u64)> = entries
            .par_iter()
            .filter_map(|&index| {
                let func = &binary.functions[index];
                let diag_start = std::time::Instant::now();
                // Same decode-mode question every other path answers with
                // `decode_context_for_address`: a bare even address in a
                // Thumb-only image is still Thumb. Lifting with `None` here
                // read every Cortex-M function as ARM -- and because this
                // sweep *caches* its decode for the decompile pipeline, the
                // misread became what got decompiled, whatever context the
                // pipeline had computed for itself.
                let address_state = frontend.normalize_low_bit_code_address(func.address);
                let decode_address = address_state.address;
                let context_override = crate::analysis::decode_context_for_address(
                    binary,
                    &frontend,
                    func.address,
                    address_state.context_override,
                );
                let max_bytes = function_max_bytes(binary, decode_address, 4096);
                let bytes = binary.view_bytes(decode_address, max_bytes)?;
                let memory_context = decode_memory_context_for(binary, decode_address, max_bytes);
                let contract = DecodeContract::decomp_function(FID_INSTRUCTION_LIMIT);
                let seed = decode_seeds.lock().expect("FID decode seeds poisoned").remove(&func.address);
                let decoded = Arc::new(
                    frontend
                        .lift_raw_pcode_function_with_seed(
                            bytes,
                            decode_address,
                            contract,
                            &memory_context,
                            context_override,
                            seed,
                        )
                        .ok()?,
                );
                // Share this decode with the main decompile pipeline when it
                // reached the same DecodeContract kind (decomp_function,
                // stop_at_indirect_branch=false) this call itself used and
                // ran to full completion -- see `get_cached_decoded_function`
                // for the exact safety argument. Caching regardless of
                // whether a FID signature match is ultimately found below:
                // the decode itself is equally reusable either way.
                self.cache_decoded_function_if_complete_with_context(
                    func.address,
                    context_override,
                    &decoded,
                );
                if diag {
                    let elapsed = diag_start.elapsed();
                    if elapsed.as_millis() > 200 {
                        eprintln!("[FID-DIAG] decode addr=0x{:x} elapsed={:?} max_bytes={} instructions={}", func.address, elapsed, max_bytes, decoded.instructions.len());
                    }
                }

                if diag {
                    n_decoded.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                let Some((_full_count, full_hash, _specific_count, specific_hash)) =
                    frontend.fid_hashes(&decoded.instructions, &resolve_register_offset)
                else {
                    return None;
                };
                if diag {
                    n_hashed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }

                Some((func.address, (_full_count, full_hash, specific_hash)))
            })
            .collect();
        let hashed_functions: Vec<HashedFidFunction> = binary
            .functions
            .iter()
            .filter(|func| !func.is_import)
            .filter_map(|func| {
                let &(code_unit_count, full_hash, specific_hash) = hash_rows.get(&func.address)?;
                Some(HashedFidFunction {
                    address: func.address,
                    full_hash,
                    specific_hash,
                    code_unit_count,
                    // Preserve the old naming policy: loader exports and PDB
                    // facts remain authoritative, but their hashes still
                    // participate in relation context for neighbouring FID
                    // candidates.
                    eligible_for_name: !func.is_export
                        && !self.pdb_functions.contains_key(&func.address),
                })
            })
            .collect();

        drop(decode_seeds);

        // Relation records are keyed by a candidate function id and a
        // neighbouring function's FID full hash, and every candidate is
        // scored with them (Ghidra's `FidProgramSeeker` does the same). Build
        // the canonical static call graph only when some function has a
        // candidate that could be returned; a binary no database knows keeps
        // its previous cost. Each lookup loads the candidates under one
        // hash, which the matching below asks for again, so the question is
        // put to the functions in parallel like the matching itself.
        let needs_relation_context = hashed_functions.par_iter().any(|function| {
            function.eligible_for_name
                && databases
                    .iter()
                    .any(|db| db.has_eligible_candidate(function.full_hash, function.specific_hash))
        });
        let call_graph = needs_relation_context.then(move || {
            let xrefs = XrefDatabase::build_from_binary_or_scan(binary, code_scan);
            CallGraph::build_from_binary_xrefs(binary, &xrefs, 0x40)
        });
        let hash_by_address: HashMap<u64, (u64, u16)> = hashed_functions
            .iter()
            .map(|function| {
                (
                    function.address,
                    (function.full_hash, function.code_unit_count),
                )
            })
            .collect();

        let matches: Vec<(u64, String)> = hashed_functions
            .par_iter()
            .filter(|function| function.eligible_for_name)
            .filter_map(|function| {
                let (children, parents) = if let Some(graph) = call_graph.as_ref() {
                    let children = graph
                        .callees_of(function.address)
                        .iter()
                        .filter_map(|edge| hash_by_address.get(&edge.addr).copied())
                        .collect::<Vec<_>>();
                    let parents = graph
                        .callers_of(function.address)
                        .iter()
                        .filter_map(|edge| hash_by_address.get(&edge.addr).copied())
                        .collect::<Vec<_>>();
                    (children, parents)
                } else {
                    (Vec::new(), Vec::new())
                };
                let context = FidRelationContext {
                    children: &children,
                    parents: &parents,
                };
                let best_match = databases
                    .iter()
                    .flat_map(|db| {
                        db.identify_by_hashes_with_relations(
                            function.full_hash,
                            function.specific_hash,
                            context,
                        )
                    })
                    .max_by(|a, b| a.score.total_cmp(&b.score))?;

                Some((function.address, best_match.name))
            })
            .collect();

        if diag {
            eprintln!(
                "[FID-DIAG] decoded={} hashed={} matched={}",
                n_decoded.load(std::sync::atomic::Ordering::Relaxed),
                n_hashed.load(std::sync::atomic::Ordering::Relaxed),
                matches.len()
            );
        }

        for (address, name) in matches {
            // Ingest matched name fact with tiered priority: FactProvenance::StrongFid
            self.ingest_name_fact(address, name, FactProvenance::StrongFid);
        }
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
    /// names symbols, exports and PDB data give are the starting point, FID
    /// matching is not applied. This is the naming `decomp` applies for a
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
