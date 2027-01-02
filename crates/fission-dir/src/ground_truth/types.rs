use fission_decompiler::PrintedGlobal;
use fission_loader::loader::LoadedBinary;
use fission_midend_core::ir::NirType;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::call_sites::MachineFlow;
use crate::emu_driver::{FrameExclusionAudit, MemoryAccessAudit};
use crate::initial_state::{InitialStateIdentity, InitialStatePolicy, StateAdmissibility};
use crate::product::{
    AssuranceContractError, AssuranceReport, CallComparisonKind, CallObservation,
    DirCounterexample, EvidenceStrength, FoundationIdentity, MemoryComparisonKind,
    ObservationScope, UnresolvedEffect, UnresolvedEffectKind, ValidationAssumption,
    ValidationBudget, ValidationEvidence, ValidationVerdict,
};
use crate::report::VerifyOutcome;

/// Divergent runs a function is checked until.
pub(super) const MAX_REPORTED_DIVERGENCES: usize = 3;

/// Maximum representative non-divergent witnesses retained in a [`GroundTruthReport`].
pub(super) const MAX_SAMPLE_WITNESSES: usize = 8;

/// Maximum synthetic unmapped addresses sampled per interpreter run.
pub(super) const MAX_INTERP_SYNTHETIC_SAMPLES: usize = 16;

/// Runs a synthetic suite attempts before it stops because every one of them
/// ran a step budget out.
///
/// A run that exhausts the emulator's or the interpreter's budget is Unknown
/// and costs the whole budget, so a function that never finishes (an entry
/// point that calls `exit`, a loop over a sampled count) spends the suite's
/// entire CPU on runs that cannot say anything. The first runs are the ones
/// most likely to finish -- the uniform and edge runs fix every word to 0, 1,
/// -1 or a small count -- so when those and the drawn runs after them all ran
/// out, the suite stops and reports the runs it did not attempt
/// ([`GroundTruthDenominators::budget_stopped_runs`]). The uniform and edge
/// runs ([`crate::initial_state::EDGE_RUNS`]) plus 48 drawn runs, so an input
/// that finishes one drawn run in sixteen is still seen with probability
/// above 95% (1 - (15/16)^48, about 95.5%). Keeping the 48 drawn runs when #2073
/// added two uniform runs is why this is not a fixed multiple of EDGE_RUNS.
pub const BUDGET_STOP_RUNS: usize = crate::initial_state::EDGE_RUNS as usize + 48;

/// What the comparison needs from outside the two trees and the emulator.
#[derive(Debug, Clone, Default)]
pub struct Grounding {
    /// How the function's machine code calls out and where it runs
    /// ([`crate::call_sites`]). `None` refuses every call: the old tier.
    pub flow: Option<MachineFlow>,
    /// Why `flow` is `None`, when a decode was attempted.
    pub flow_error: Option<String>,
    /// The globals the printed code declares, with their addresses.
    pub globals: HashMap<String, u64>,
    /// Their declared types: the width of every load and store.
    pub global_types: HashMap<String, NirType>,
    /// Declared globals the printed code cannot be tied to one address --
    /// several loader symbols share the name.
    pub ambiguous_globals: BTreeSet<String>,
    /// Each stack slot's offset from the canonical frame address, by name,
    /// as the decompiler placed it. A body that takes the address of a local
    /// missing here is refused.
    pub frame_offsets: BTreeMap<String, i64>,
    /// The address ranges the loaded image covers.
    pub image: Vec<std::ops::Range<u64>>,
    /// Those of them a callee may write.
    pub writable: Vec<std::ops::Range<u64>>,
    /// Callees whose prototype the printed code declares rather than
    /// recovered: an argument that differs at a call to one is a difference,
    /// at any other a suspect.
    pub declared_callees: BTreeSet<String>,
    /// The binary's debug info declares the function `void`; see
    /// `PreHirHirPair::debug_info_declares_void`. Only then is the return
    /// register left out of the comparison.
    pub debug_info_declares_void: bool,
    /// An explicit built-in int return in the binary's debug information.
    /// Inferred types and aliases are not independent width evidence.
    pub debug_info_declares_int: bool,
}

impl Grounding {
    /// Everything [`check_ground_truth_with`] can use for the function at
    /// `address`: its machine control flow, and the globals its printed code
    /// declares (`printed`, from the decompile that produced the tree).
    ///
    /// The global set is the printer's, not a guess from names: a builder
    /// temporary can be spelled like an address (`tmp_1a004`), and a local
    /// can shadow a symbol, and only the printer's declarations say which
    /// names are file-scope storage in the text being checked.
    pub fn for_function(
        binary: &LoadedBinary,
        address: u64,
        pair: &crate::decompile::PreHirHirPair,
    ) -> Self {
        let printed: &[PrintedGlobal] = &pair.globals;
        let frame_offsets = pair.frame_offsets.clone();
        let (flow, flow_error) = match crate::call_sites::call_sites(binary, address) {
            Ok(flow) => (Some(flow), None),
            Err(err) => (None, Some(format!("{err:#}"))),
        };
        let sections = &binary.inner().sections;
        let mut grounding = Self {
            flow,
            flow_error,
            frame_offsets,
            declared_callees: pair.declared_callees.clone(),
            debug_info_declares_void: pair.debug_info_declares_void,
            debug_info_declares_int: matches!(
                pair.debug_info_return_type.as_deref(),
                Some("int" | "signed int" | "unsigned int")
            ),
            image: sections
                .iter()
                .filter(|s| s.virtual_size > 0)
                .map(|s| s.virtual_address..s.virtual_address.saturating_add(s.virtual_size))
                .collect(),
            writable: sections
                .iter()
                .filter(|s| s.virtual_size > 0 && s.is_writable)
                .map(|s| s.virtual_address..s.virtual_address.saturating_add(s.virtual_size))
                .collect(),
            ..Self::default()
        };
        for global in printed {
            grounding
                .global_types
                .insert(global.name.clone(), global.ty.clone());
            match global.address {
                Some(address) => {
                    grounding.globals.insert(global.name.clone(), address);
                }
                None => {
                    grounding.ambiguous_globals.insert(global.name.clone());
                }
            }
        }
        grounding
    }
}

/// Explicit declaration of what one concrete verification run checks and what
/// effects lie outside its oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConcreteObservationScope {
    pub return_bits: u32,
    pub return_value_checked: bool,
    pub exit_kind_checked: bool,
    pub callee_saved_checked: bool,
    pub memory_comparison: MemoryComparisonKind,
    pub call_comparison: CallComparisonKind,
    pub traps_and_faults_checked: bool,
    pub unsupported_effects: Vec<String>,
}

impl ConcreteObservationScope {
    #[must_use]
    pub fn for_function(return_bits: u32, return_value_checked: bool) -> Self {
        Self {
            return_bits,
            return_value_checked,
            exit_kind_checked: true,
            callee_saved_checked: true,
            memory_comparison: MemoryComparisonKind::FinalStateOutsideExcludedFrame,
            call_comparison: CallComparisonKind::OrderedTrace,
            traps_and_faults_checked: true,
            unsupported_effects: vec![
                "floating-point and vector registers outside modeled integer ABI slots".to_string(),
                "host syscalls, I/O, randomness, clocks, and concurrency/interleaving".to_string(),
                "intermediate store ordering inside identically-ending non-overlapping writes"
                    .to_string(),
                "memory a stubbed callee reads through its pointer arguments at the time of \
                 the call (escaped frame objects are compared by their final contents; one \
                 bounded only by an inferred extent needs the whole private frame to agree)"
                    .to_string(),
            ],
        }
    }

    #[must_use]
    pub fn to_product_scope(&self) -> ObservationScope {
        ObservationScope {
            return_value: self.return_value_checked,
            return_bits: Some(self.return_bits),
            exit_kind: self.exit_kind_checked,
            callee_saved: self.callee_saved_checked,
            live_out_locations: Vec::new(),
            memory_ranges: Vec::new(),
            calls: CallObservation::TypedEffects,
            memory_comparison: Some(self.memory_comparison),
            call_comparison: Some(self.call_comparison),
            traps: self.traps_and_faults_checked,
            unsupported_effects: self.unsupported_effects.clone(),
        }
    }
}

/// How one side of a concrete run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminationKind {
    Returned,
    NoReturnCall(u64),
    HitBudget,
    ProcessExited,
    LeftDecodedCode(u64),
    Fault(String),
    Trap(String),
    UndefinedRead(String),
    Unsupported(String),
}

impl TerminationKind {
    #[must_use]
    pub fn is_trap_or_fault(&self) -> bool {
        matches!(
            self,
            Self::HitBudget | Self::ProcessExited | Self::Fault(_) | Self::Trap(_)
        )
    }
}

/// Role of a [`ConcreteWitness`] within [`GroundTruthReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessKind {
    AgreedSample,
    Divergence,
    Suspect,
    Unknown,
    AsymmetricFault,
    SkippedHarnessError,
    SkippedInterpreterError,
}

/// Summary of call-stub behavior active during a concrete run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubSummary {
    pub calls_intercepted: usize,
    pub call_sites: Vec<u64>,
    pub clobbers_enabled: bool,
}

/// Detailed witness for an individual concrete execution, preserving exact
/// initial state, admissibility classification, stub summary, and audits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConcreteWitness {
    pub kind: WitnessKind,
    pub initial_state: InitialStateIdentity,
    pub args: Vec<i64>,
    pub stub_summary: StubSummary,
    pub frame_audit: Option<FrameExclusionAudit>,
    pub memory_audit: Option<MemoryAccessAudit>,
    pub machine_termination: TerminationKind,
    pub hir_termination: TerminationKind,
    pub prehir_termination: Option<TerminationKind>,
    pub machine_return: Option<i64>,
    pub hir_return: Option<i64>,
    pub prehir_return: Option<i64>,
    pub detail: Option<String>,
}

/// Complete denominator accounting across all planned concrete runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GroundTruthDenominators {
    pub planned_runs: usize,
    pub attempted_runs: usize,
    pub checked_runs: usize,
    pub agreed_runs: usize,
    pub diverged_runs: usize,
    pub suspect_runs: usize,
    pub native_admissible_runs: usize,
    pub synthetic_model_runs: usize,
    pub unknown_runs: usize,
    pub skipped_interpreter_errors: usize,
    pub skipped_emulator_errors: usize,
    pub asymmetric_fault_runs: usize,
    pub unjustified_frame_runs: usize,
    /// Runs left unknown because the machine broke the ABI contract the tree
    /// implies (a callee-saved register changed across the return).
    pub abi_violation_runs: usize,
    pub prehir_skipped_runs: usize,
    /// Planned runs never attempted because every run attempted before them
    /// exhausted a step budget ([`BUDGET_STOP_RUNS`]). Zero unless the suite
    /// stopped early; then `attempted_runs + budget_stopped_runs ==
    /// planned_runs` and nothing was checked.
    pub budget_stopped_runs: usize,
}

impl GroundTruthDenominators {
    /// Why these counts do not add up, or `None` when every attempted run
    /// sits in exactly one terminal bucket and every checked run in exactly
    /// one verdict bucket.
    #[must_use]
    pub fn consistency_error(&self) -> Option<String> {
        let terminal = self.checked_runs
            + self.unknown_runs
            + self.skipped_interpreter_errors
            + self.skipped_emulator_errors;
        if self.attempted_runs != terminal {
            return Some(format!(
                "attempted {} != checked + unknown + skipped ({terminal})",
                self.attempted_runs
            ));
        }
        let verdicts =
            self.agreed_runs + self.diverged_runs + self.suspect_runs + self.asymmetric_fault_runs;
        if self.checked_runs != verdicts {
            return Some(format!(
                "checked {} != agreed + diverged + suspect + asymmetric ({verdicts})",
                self.checked_runs
            ));
        }
        if self.agreed_runs != self.native_admissible_runs + self.synthetic_model_runs {
            return Some(format!(
                "agreed {} != native {} + synthetic {}",
                self.agreed_runs, self.native_admissible_runs, self.synthetic_model_runs
            ));
        }
        if self.unjustified_frame_runs + self.abi_violation_runs > self.unknown_runs {
            return Some(format!(
                "unjustified-frame {} + abi-violation {} exceed unknown {}",
                self.unjustified_frame_runs, self.abi_violation_runs, self.unknown_runs
            ));
        }
        if self.attempted_runs > self.planned_runs {
            return Some(format!(
                "attempted {} > planned {}",
                self.attempted_runs, self.planned_runs
            ));
        }
        if self.budget_stopped_runs > 0 {
            if self.attempted_runs + self.budget_stopped_runs != self.planned_runs {
                return Some(format!(
                    "attempted {} + budget-stopped {} != planned {}",
                    self.attempted_runs, self.budget_stopped_runs, self.planned_runs
                ));
            }
            if self.checked_runs > 0 || self.unknown_runs != self.attempted_runs {
                return Some(format!(
                    "stopped on budgets with {} checked and {} unknown of {} attempted",
                    self.checked_runs, self.unknown_runs, self.attempted_runs
                ));
            }
        }
        None
    }
}

/// Explicit, non-overstated input case for native-admissible verification.
#[derive(Debug, Clone, Copy)]
pub struct AdmissibleCase<'a> {
    pub args: &'a [u64],
    pub initial_memory: &'a [(u64, u8)],
}

/// Classification of the evidence behind one concrete ground-truth verdict:
/// how much of the agreement rests on native-admissible execution versus a
/// synthetic model (lazy/seeded memory or stubbed calls).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SamplingEvidenceClass {
    /// No run agreed yet (diverged, suspect, inconclusive, or unsupported).
    None,
    /// Every agreeing run was classified `NativeAdmissible`.
    NativeAdmissibleOnly,
    /// Agreeing runs are a mix of native-admissible and synthetic-model runs.
    Mixed,
    /// Every agreeing run used the synthetic model (no native-admissible run).
    SyntheticModelOnly,
}

impl SamplingEvidenceClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::NativeAdmissibleOnly => "native_admissible_only",
            Self::Mixed => "mixed",
            Self::SyntheticModelOnly => "synthetic_model_only",
        }
    }
}

/// Structured native/synthetic split for one concrete report so automated
/// consumers do not have to recover it from the aggregate agreement count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SamplingEvidenceSummary {
    pub native_admissible_agreements: usize,
    pub synthetic_model_agreements: usize,
    pub class: SamplingEvidenceClass,
}

/// One independently reported equivalence relation in the decompile pipeline:
/// machine -> HIR, machine -> PreHIR, and PreHIR -> HIR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroundTruthRelationVerdict {
    /// The relation agreed on every checked run.
    Equivalent { checked: usize },
    /// At least one recorded witness diverges for this relation.
    Diverged { witnessed: usize, checked: usize },
    /// The relation was not established (partial/skipped evaluations or
    /// recovered-prototype uncertainty).
    Inconclusive { checked: usize, reason: String },
    /// The tier could not run this relation at all.
    Unsupported { reason: String },
}

/// Separate stage-relation verdicts for one concrete ground-truth suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroundTruthRelationReport {
    pub machine_to_hir: GroundTruthRelationVerdict,
    pub machine_to_prehir: GroundTruthRelationVerdict,
    pub prehir_to_hir: GroundTruthRelationVerdict,
}

/// Audited concrete verification report preserving denominators, policy, scope,
/// assumptions, unresolved effects, and native-vs-synthetic witnesses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroundTruthReport {
    pub outcome: VerifyOutcome,
    pub policy: InitialStatePolicy,
    pub observation_scope: ConcreteObservationScope,
    pub denominators: GroundTruthDenominators,
    pub assumptions: Vec<ValidationAssumption>,
    pub unresolved_effects: Vec<UnresolvedEffect>,
    pub witnesses: Vec<ConcreteWitness>,
}

impl GroundTruthReport {
    #[must_use]
    pub fn native_admissible_divergences(&self) -> Vec<&ConcreteWitness> {
        self.witnesses
            .iter()
            .filter(|w| {
                matches!(
                    w.kind,
                    WitnessKind::Divergence | WitnessKind::AsymmetricFault
                ) && w.initial_state.admissibility == StateAdmissibility::NativeAdmissible
            })
            .collect()
    }

    #[must_use]
    pub fn synthetic_divergences(&self) -> Vec<&ConcreteWitness> {
        self.witnesses
            .iter()
            .filter(|w| {
                matches!(
                    w.kind,
                    WitnessKind::Divergence | WitnessKind::AsymmetricFault
                ) && w.initial_state.admissibility == StateAdmissibility::SyntheticModel
            })
            .collect()
    }

    /// Sampled agreements using native-admissible inputs.
    #[must_use]
    pub fn native_admissible_agreements(&self) -> usize {
        self.denominators.native_admissible_runs
    }

    /// Sampled agreements using synthetic inputs.
    #[must_use]
    pub fn synthetic_agreements(&self) -> usize {
        self.denominators.synthetic_model_runs
    }

    /// Structured split of agreement evidence by execution admissibility.
    #[must_use]
    pub fn sampling_evidence_summary(&self) -> SamplingEvidenceSummary {
        let native = self.denominators.native_admissible_runs;
        let synthetic = self.denominators.synthetic_model_runs;
        let class = match (native, synthetic) {
            (0, 0) => SamplingEvidenceClass::None,
            (_, 0) => SamplingEvidenceClass::NativeAdmissibleOnly,
            (0, _) => SamplingEvidenceClass::SyntheticModelOnly,
            _ => SamplingEvidenceClass::Mixed,
        };
        SamplingEvidenceSummary {
            native_admissible_agreements: native,
            synthetic_model_agreements: synthetic,
            class,
        }
    }

    /// Report the three pipeline equivalence relations independently so a
    /// missing PreHIR evaluation is not hidden inside a Machine<->HIR
    /// agreement (and the layer where a semantic loss first appears is
    /// visible).
    #[must_use]
    pub fn relation_report(&self) -> GroundTruthRelationReport {
        let checked = self.denominators.checked_runs;
        let skipped = self.denominators.prehir_skipped_runs;
        let skipped_reason = || {
            format!(
                "PreHIR could not evaluate {skipped} of {checked} checked run(s); only the \
                 HIR side was checked against the machine"
            )
        };
        let prehir_verdict = |bad: usize| -> GroundTruthRelationVerdict {
            if bad > 0 {
                GroundTruthRelationVerdict::Diverged {
                    witnessed: bad,
                    checked,
                }
            } else if skipped > 0 {
                GroundTruthRelationVerdict::Inconclusive {
                    checked: checked.saturating_sub(skipped),
                    reason: skipped_reason(),
                }
            } else {
                GroundTruthRelationVerdict::Equivalent { checked }
            }
        };
        match &self.outcome {
            VerifyOutcome::Equivalent { .. } => {
                let machine_to_prehir = if skipped == 0 {
                    GroundTruthRelationVerdict::Equivalent { checked }
                } else {
                    GroundTruthRelationVerdict::Inconclusive {
                        checked: checked.saturating_sub(skipped),
                        reason: skipped_reason(),
                    }
                };
                GroundTruthRelationReport {
                    machine_to_hir: GroundTruthRelationVerdict::Equivalent { checked },
                    machine_to_prehir: machine_to_prehir.clone(),
                    prehir_to_hir: machine_to_prehir,
                }
            }
            VerifyOutcome::Diverged(divergences) => {
                let mut hir_bad = 0usize;
                let mut prehir_bad = 0usize;
                let mut cross_bad = 0usize;
                for divergence in divergences {
                    let detail_is_hir = divergence
                        .detail
                        .as_deref()
                        .is_some_and(|d| d.starts_with("hir:"));
                    let detail_is_prehir = divergence
                        .detail
                        .as_deref()
                        .is_some_and(|d| d.starts_with("prehir:"));
                    let hir_diff = detail_is_hir
                        || matches!(
                            (divergence.hir_result, divergence.emulator_result),
                            (Some(hir), Some(machine)) if hir != machine
                        );
                    let prehir_diff = detail_is_prehir
                        || matches!(
                            (divergence.prehir_result, divergence.emulator_result),
                            (Some(prehir), Some(machine)) if prehir != machine
                        );
                    let cross_diff = hir_diff
                        || prehir_diff
                        || matches!(
                            (divergence.prehir_result, divergence.hir_result),
                            (Some(prehir), Some(hir)) if prehir != hir
                        );
                    hir_bad += usize::from(hir_diff);
                    prehir_bad += usize::from(prehir_diff);
                    cross_bad += usize::from(cross_diff);
                }
                let machine_to_hir = if hir_bad > 0 {
                    GroundTruthRelationVerdict::Diverged {
                        witnessed: hir_bad,
                        checked,
                    }
                } else {
                    GroundTruthRelationVerdict::Equivalent { checked }
                };
                let prehir_to_hir = if cross_bad > 0 {
                    GroundTruthRelationVerdict::Diverged {
                        witnessed: cross_bad,
                        checked,
                    }
                } else {
                    prehir_verdict(0)
                };
                GroundTruthRelationReport {
                    machine_to_hir,
                    machine_to_prehir: prehir_verdict(prehir_bad),
                    prehir_to_hir,
                }
            }
            VerifyOutcome::Suspect(suspects) => {
                let reason = suspects
                    .first()
                    .and_then(|s| s.detail.clone())
                    .unwrap_or_else(|| "recovered callee prototype mismatch".to_string());
                let verdict = GroundTruthRelationVerdict::Inconclusive { checked, reason };
                GroundTruthRelationReport {
                    machine_to_hir: verdict.clone(),
                    machine_to_prehir: verdict.clone(),
                    prehir_to_hir: verdict,
                }
            }
            VerifyOutcome::Inconclusive { reason } => {
                let verdict = GroundTruthRelationVerdict::Inconclusive {
                    checked,
                    reason: reason.clone(),
                };
                GroundTruthRelationReport {
                    machine_to_hir: verdict.clone(),
                    machine_to_prehir: verdict.clone(),
                    prehir_to_hir: verdict,
                }
            }
            VerifyOutcome::Unsupported(reason) => {
                let verdict = GroundTruthRelationVerdict::Unsupported {
                    reason: reason.to_string(),
                };
                GroundTruthRelationReport {
                    machine_to_hir: verdict.clone(),
                    machine_to_prehir: verdict.clone(),
                    prehir_to_hir: verdict,
                }
            }
        }
    }

    /// Project this concrete report into the canonical DIR [`AssuranceReport`]
    /// contract. Sampled concrete passes NEVER claim `Universal` or
    /// `Conditional` proof; they project strictly to `EvidenceStrength::Traces`
    /// (`AssuranceBand::TraceValidated`).
    pub fn to_assurance_report(
        &self,
        foundation: FoundationIdentity,
    ) -> Result<AssuranceReport, AssuranceContractError> {
        let scope = self.observation_scope.to_product_scope();
        let budget = ValidationBudget {
            max_traces: Some(self.denominators.planned_runs as u64),
            ..ValidationBudget::default()
        };
        match &self.outcome {
            VerifyOutcome::Equivalent { checked } => {
                let mut unresolved = self.unresolved_effects.clone();
                unresolved.push(UnresolvedEffect {
                    kind: UnresolvedEffectKind::PathBudget,
                    description: format!(
                        "concrete sampling covers {} checked trace(s) ({} native-admissible, \
                         {} synthetic-model, {} unknown, {} skipped-interp, {} skipped-emu) \
                         and is not a universal equivalence proof",
                        checked,
                        self.denominators.native_admissible_runs,
                        self.denominators.synthetic_model_runs,
                        self.denominators.unknown_runs,
                        self.denominators.skipped_interpreter_errors,
                        self.denominators.skipped_emulator_errors,
                    ),
                });
                if self.denominators.synthetic_model_runs > 0 {
                    unresolved.push(UnresolvedEffect {
                        kind: UnresolvedEffectKind::Environment,
                        description: format!(
                            "{} of {} agreeing trace(s) are SyntheticModel execution (lazy/seeded \
                             memory or stubbed calls), not native-admissible execution; {} are \
                             native-admissible",
                            self.denominators.synthetic_model_runs,
                            checked,
                            self.denominators.native_admissible_runs,
                        ),
                    });
                }
                AssuranceReport::new(
                    foundation,
                    scope,
                    ValidationVerdict::Equivalent,
                    ValidationEvidence {
                        strength: EvidenceStrength::Traces,
                        budget,
                        explored_paths: 0,
                        executed_traces: *checked as u64,
                        assumptions: self.assumptions.clone(),
                        unresolved_effects: unresolved,
                        counterexample: None,
                        detail: format!(
                            "agreed on {checked}/{} planned concrete runs ({} native-admissible, \
                             {} synthetic-model)",
                            self.denominators.planned_runs,
                            self.denominators.native_admissible_runs,
                            self.denominators.synthetic_model_runs,
                        ),
                    },
                )
            }
            VerifyOutcome::Diverged(divergences) => {
                let first = &divergences[0];
                let counterexample = DirCounterexample {
                    inputs: first
                        .args
                        .iter()
                        .enumerate()
                        .map(|(i, val)| (format!("arg_{i}"), *val as u64))
                        .collect(),
                    foundation_observation: format!(
                        "emulator_ret={:?}, detail={}",
                        first.emulator_result,
                        first.detail.as_deref().unwrap_or("none"),
                    ),
                    candidate_observation: format!(
                        "hir_ret={:?}, prehir_ret={:?}",
                        first.hir_result, first.prehir_result,
                    ),
                };
                AssuranceReport::new(
                    foundation,
                    scope,
                    ValidationVerdict::Counterexample,
                    ValidationEvidence {
                        strength: EvidenceStrength::None,
                        budget,
                        explored_paths: 0,
                        executed_traces: self.denominators.checked_runs as u64,
                        assumptions: self.assumptions.clone(),
                        unresolved_effects: self.unresolved_effects.clone(),
                        counterexample: Some(counterexample),
                        detail: first
                            .detail
                            .clone()
                            .unwrap_or_else(|| "concrete divergence observed".to_string()),
                    },
                )
            }
            VerifyOutcome::Suspect(suspects) => AssuranceReport::new(
                foundation,
                scope,
                ValidationVerdict::Inconclusive,
                ValidationEvidence {
                    strength: EvidenceStrength::None,
                    budget,
                    explored_paths: 0,
                    executed_traces: self.denominators.checked_runs as u64,
                    assumptions: self.assumptions.clone(),
                    unresolved_effects: self.unresolved_effects.clone(),
                    counterexample: None,
                    detail: suspects
                        .first()
                        .and_then(|s| s.detail.clone())
                        .unwrap_or_else(|| "recovered callee prototype mismatch".to_string()),
                },
            ),
            VerifyOutcome::Inconclusive { reason } => AssuranceReport::new(
                foundation,
                scope,
                ValidationVerdict::Inconclusive,
                ValidationEvidence {
                    strength: EvidenceStrength::None,
                    budget,
                    explored_paths: 0,
                    executed_traces: self.denominators.checked_runs as u64,
                    assumptions: self.assumptions.clone(),
                    unresolved_effects: self.unresolved_effects.clone(),
                    counterexample: None,
                    detail: reason.clone(),
                },
            ),
            VerifyOutcome::Unsupported(reason) => AssuranceReport::new(
                foundation,
                scope,
                ValidationVerdict::Unsupported,
                ValidationEvidence {
                    strength: EvidenceStrength::None,
                    budget,
                    explored_paths: 0,
                    executed_traces: self.denominators.checked_runs as u64,
                    assumptions: self.assumptions.clone(),
                    unresolved_effects: self.unresolved_effects.clone(),
                    counterexample: None,
                    detail: reason.to_string(),
                },
            ),
        }
    }
}
