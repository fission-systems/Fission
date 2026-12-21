use super::*;
use crate::{
    CallEdgeKind, CallEffectSummarySource, CallTargetProvenance, CallTargetRef,
    NirCallEffectSummary,
};
use fission_core::core::ghidra_no_return::{
    binary_format_to_ghidra_format, ghidra_no_return_index,
};
use fission_loader::loader::LoadedBinary;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum CandidateClass {
    Import,
    Fact,
    ExportThunk,
    ExportThunkTarget,
    Export,
    Direct,
    Global,
}

impl CandidateClass {
    fn rank(self) -> u8 {
        match self {
            CandidateClass::Import => 7,
            CandidateClass::ExportThunk | CandidateClass::ExportThunkTarget => 6,
            CandidateClass::Export => 5,
            CandidateClass::Fact => 4,
            CandidateClass::Direct => 3,
            CandidateClass::Global => 2,
        }
    }

    fn provenance(self) -> CallTargetProvenance {
        match self {
            CandidateClass::Import => CallTargetProvenance::Import,
            CandidateClass::Fact => CallTargetProvenance::Fact,
            CandidateClass::ExportThunk => CallTargetProvenance::Export,
            CandidateClass::ExportThunkTarget => CallTargetProvenance::ExportThunkTarget,
            CandidateClass::Export => CallTargetProvenance::Export,
            CandidateClass::Direct => CallTargetProvenance::Direct,
            CandidateClass::Global => CallTargetProvenance::Global,
        }
    }

    fn edge_kind(self) -> CallEdgeKind {
        match self {
            CandidateClass::Import => CallEdgeKind::Import,
            CandidateClass::Direct => CallEdgeKind::Direct,
            _ => CallEdgeKind::Reference,
        }
    }

    fn confidence(self) -> u8 {
        match self {
            CandidateClass::Import | CandidateClass::Fact => 255,
            CandidateClass::ExportThunk | CandidateClass::ExportThunkTarget => 240,
            CandidateClass::Export => 232,
            CandidateClass::Direct => 224,
            CandidateClass::Global => 192,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CallTargetCandidate {
    symbol: String,
    class: CandidateClass,
}

#[derive(Debug, Default)]
pub(super) struct CallTargetIndex {
    candidates: BTreeMap<u64, Vec<CallTargetCandidate>>,
}

#[derive(Debug, Default)]
pub(super) struct ResolvedCallTargetIndex {
    pub(super) call_target_refs: HashMap<u64, CallTargetRef>,
    pub(super) ambiguous_call_targets: HashSet<u64>,
}

impl CallTargetIndex {
    pub(super) fn add(&mut self, address: u64, name: &str, class: CandidateClass) {
        let sanitized = sanitize_nir_symbol_name(name);
        if sanitized.is_empty() || is_generic_loader_symbol(&sanitized) {
            return;
        }
        self.candidates
            .entry(address)
            .or_default()
            .push(CallTargetCandidate {
                symbol: sanitized,
                class,
            });
    }

    pub(super) fn finish(self) -> ResolvedCallTargetIndex {
        let mut resolved = ResolvedCallTargetIndex::default();
        for (address, mut candidates) in self.candidates {
            candidates.sort_by(|left, right| {
                right
                    .class
                    .rank()
                    .cmp(&left.class.rank())
                    .then_with(|| left.symbol.cmp(&right.symbol))
            });
            let Some(best) = candidates.first() else {
                continue;
            };
            let best_rank = best.class.rank();
            let same_rank_symbols = candidates
                .iter()
                .filter(|candidate| candidate.class.rank() == best_rank)
                .map(|candidate| candidate.symbol.as_str())
                .collect::<BTreeSet<_>>();
            if same_rank_symbols.len() > 1 {
                resolved.ambiguous_call_targets.insert(address);
                continue;
            }
            resolved.call_target_refs.insert(
                address,
                CallTargetRef {
                    address: Some(address),
                    symbol: best.symbol.clone(),
                    provenance: best.class.provenance(),
                    edge_kind: best.class.edge_kind(),
                    confidence: best.class.confidence(),
                },
            );
        }
        resolved
    }
}

pub(super) fn is_generic_loader_symbol(name: &str) -> bool {
    let stripped = name.strip_prefix('_').unwrap_or(name);
    is_generic_symbol_with_prefix(stripped, "sub_")
        || is_generic_symbol_with_prefix(stripped, "FUN_0x")
        || is_generic_symbol_with_prefix(stripped, "FUN_")
        || is_generic_symbol_with_prefix(stripped, "ltmp")
        || is_generic_symbol_with_prefix(stripped, "tmp_")
}

pub(super) fn is_generic_symbol_with_prefix(name: &str, prefix: &str) -> bool {
    let Some(rest) = name.strip_prefix(prefix) else {
        return false;
    };
    !rest.is_empty() && rest.chars().all(|ch| ch.is_ascii_hexdigit())
}

pub(super) fn build_nir_call_effect_summaries(
    call_target_refs: &HashMap<u64, CallTargetRef>,
    binary: &LoadedBinary,
) -> HashMap<String, NirCallEffectSummary> {
    let ghidra_format = binary_format_to_ghidra_format(&binary.format);
    let compiler_key = ghidra_no_return_compiler_key(binary);
    let no_return_idx = ghidra_no_return_index();

    let mut result: HashMap<String, NirCallEffectSummary> = HashMap::new();

    for (&address, target_ref) in call_target_refs {
        let library_name: Option<&str> = binary
            .function_at_exact(address)
            .and_then(|f| f.external_library.as_deref());

        let may_exit = ghidra_format.and_then(|fmt| {
            if no_return_idx.is_no_return(fmt, compiler_key, library_name, &target_ref.symbol) {
                Some(true)
            } else {
                None
            }
        });

        let source = if may_exit.is_some() {
            Some(CallEffectSummarySource::GhidraNoReturnData)
        } else {
            Some(CallEffectSummarySource::CallTargetRef)
        };

        let entry = result
            .entry(target_ref.symbol.clone())
            .or_insert(NirCallEffectSummary {
                reads_memory: None,
                writes_memory: None,
                escapes_args: None,
                may_call_unknown: None,
                may_exit,
                modified_argument_register_slots: None,
                source,
            });
        // Upgrade to may_exit=true if a later address for the same symbol name provides evidence.
        if entry.may_exit.is_none() && may_exit.is_some() {
            entry.may_exit = may_exit;
            entry.source = source;
        }
    }

    // What the binary's own fixpoint proved, under the name the renderer
    // will call it by. A local `report-and-die` helper has no import symbol
    // and no `CallTargetRef`, so nothing above ever reaches it -- and on a
    // stripped binary that helper is every `exit` wrapper the program has.
    record_transitive_no_return(
        &mut result,
        call_target_refs,
        fission_static::analysis::noreturn::no_return_functions_for(binary),
    );

    result
}

/// Record `may_exit` for functions the whole-binary fixpoint proved no-return.
///
/// The renderer looks a callee up by the name it prints, which is the resolved
/// call-target symbol when one exists and `sub_<addr>` otherwise. Keying only
/// the generic form left a symbol-named helper (`die`) unrecognised while the
/// identical function in a stripped build (`sub_401146`) was recognised, so
/// the same code rendered differently depending on whether its name survived.
pub(super) fn record_transitive_no_return(
    result: &mut HashMap<String, NirCallEffectSummary>,
    call_target_refs: &HashMap<u64, CallTargetRef>,
    addresses: impl IntoIterator<Item = u64>,
) {
    for address in addresses {
        let generic = format!("sub_{address:x}");
        let named = call_target_refs
            .get(&address)
            .map(|target_ref| target_ref.symbol.clone())
            .filter(|symbol| *symbol != generic);
        for key in std::iter::once(generic).chain(named) {
            let entry = result.entry(key).or_default();
            if entry.may_exit.is_none() {
                entry.may_exit = Some(true);
                entry.source = Some(CallEffectSummarySource::TransitiveNoReturnAnalysis);
            }
        }
    }
}

pub(super) fn ghidra_no_return_compiler_key(binary: &LoadedBinary) -> Option<&'static str> {
    let lang = binary
        .identity_report
        .as_ref()?
        .summary
        .likely_language
        .as_deref()?;
    match lang.to_ascii_lowercase().as_str() {
        "go" | "golang" => Some("golang"),
        "rust" => Some("rustc"),
        _ => None,
    }
}
