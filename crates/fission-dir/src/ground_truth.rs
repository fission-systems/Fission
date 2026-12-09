//! Emulator-grounded ground truth: compares PreHIR's and HIR's concrete
//! evaluation ([`crate::eval`]) against what the real machine code, run
//! through the real [`fission_emulator::Emulator`] via
//! [`crate::emu_driver::EmulatorHarness`], actually returns for the same
//! concrete arguments.
//!
//! This is the tier [`crate::diff`] can never provide on its own: PreHIR and
//! HIR are both decompiler-derived, so a bug shared by both structuring
//! stages (the exact same wrong logic surviving the PreHIR->HIR conversion)
//! would make them agree with each other while both disagreeing with the
//! real machine. A three-way result -- `{emulator, dir_eval, hir_eval}` --
//! catches that class of bug.

use fission_emulator::GuestTrap;
use fission_emulator::pcode::page_map::PageFault;
use fission_loader::loader::LoadedBinary;
use fission_midend_core::ir::{HirFunction, NirBindingOrigin, NirType};
use fission_midend_prehir::PreHirFunction;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::call_sites::MachineFlow;
use crate::emu_driver::{
    CallOutcome, CallStub, EmulatorHarness, EscapedFramePointer, FrameExclusionAudit,
    FrameExclusionJustification, FrameExclusionSpec, MemoryAccessAudit, ObservedCall, StubbedEnd,
    read_pointer,
};
use crate::eval::{
    CallEvent, Run as InterpRun, UndefinedRead, World, hir_addressed_locals, hir_free_names,
    hir_local_addresses_reach_frame, hir_mentioned_names, hir_read_unassigned_locals, normalize,
    prehir_addressed_locals, prehir_local_addresses_reach_frame, prehir_read_unassigned_locals,
    run_hir, run_prehir, width_of,
};
use crate::initial_state::{
    InitialState, InitialStateIdentity, InitialStatePolicy, RunPlan, StateAdmissibility,
};
use crate::product::{
    AssumptionKind, AssuranceContractError, AssuranceReport, CallObservation, DirCounterexample,
    EvidenceStrength, FoundationIdentity, ObservationScope, UnresolvedEffect, UnresolvedEffectKind,
    ValidationAssumption, ValidationBudget, ValidationEvidence, ValidationVerdict,
};
use crate::report::{Divergence, UnsupportedReason, VerifyOutcome};
use fission_decompiler::PrintedGlobal;

/// Divergent runs a function is checked until.
const MAX_REPORTED_DIVERGENCES: usize = 3;

/// Maximum representative non-divergent witnesses retained in a [`GroundTruthReport`].
const MAX_SAMPLE_WITNESSES: usize = 8;

/// Maximum synthetic unmapped addresses sampled per interpreter run.
const MAX_INTERP_SYNTHETIC_SAMPLES: usize = 16;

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

/// How external memory effects are compared in concrete ground-truth checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryComparisonKind {
    /// Final written byte states agree across all addresses outside the audited
    /// private stack frame exclusion, plus the full extent of every frame
    /// object whose address escaped (returned, stored, passed to a callee, or
    /// received as an input) and whose bounds are known. A frame address with
    /// no known bounding object makes the run inconclusive instead of being
    /// compared over a guessed window. Intermediate write order is not
    /// enforced.
    FinalStateOutsideExcludedFrame,
}

/// How stubbed callee invocations are compared in concrete ground-truth checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallComparisonKind {
    /// Ordered call sequence, instruction sites, and argument widths/values agree.
    OrderedTrace,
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
            exit_kind: self.exit_kind_checked,
            live_out_locations: Vec::new(),
            memory_ranges: Vec::new(),
            calls: CallObservation::TypedEffects,
            traps: self.traps_and_faults_checked,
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

/// Run `prehir`, `hir` and the real machine code from the same initial
/// states (`plan`) and compare what each returns. Calls are refused; see
/// [`check_ground_truth_with`] for the tier that stubs them.
pub fn check_ground_truth(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &PreHirFunction,
    hir: &HirFunction,
    plan: &RunPlan,
) -> VerifyOutcome {
    check_ground_truth_with(harness, address, prehir, hir, plan, &Grounding::default())
}

/// Run [`check_ground_truth_report`] and return only its [`VerifyOutcome`].
pub fn check_ground_truth_with(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &PreHirFunction,
    hir: &HirFunction,
    plan: &RunPlan,
    grounding: &Grounding,
) -> VerifyOutcome {
    check_ground_truth_report(harness, address, prehir, hir, plan, grounding).outcome
}
/// Why a run that went past something nothing answers says nothing about the
/// function, naming what it went past.
fn unanswered_reason(unanswered: &BTreeMap<String, u64>) -> String {
    let named: Vec<String> = unanswered
        .iter()
        .map(|(name, count)| format!("{name} x{count}"))
        .collect();
    format!(
        "the machine ran past something nothing in the environment answers ({}); each ran as a \
         no-op returning 0, so what the run computed after it is not evidence about the function",
        named.join(", ")
    )
}

/// The first difference between the calls the machine made *before* it reached
/// anything nothing answers (`machine`, already cut to that prefix) and the
/// same calls of either tree. Only those calls are the function's own
/// computation: the count of calls after the made-up value, and every value
/// computed from it, are not compared.
fn prefix_call_difference(
    hir: &Result<InterpRun, anyhow::Error>,
    prehir: &Result<InterpRun, anyhow::Error>,
    machine: &[ObservedCall],
    declared: &BTreeSet<String>,
    suspect: &mut Option<String>,
) -> Option<String> {
    [("hir", hir), ("prehir", prehir)]
        .into_iter()
        .find_map(|(side, run)| {
            let run = run.as_ref().ok()?;
            compare_calls(
                side,
                &run.calls[..machine.len().min(run.calls.len())],
                machine,
                declared,
                suspect,
            )
        })
}

/// Audited version of [`check_ground_truth_with`]: preserves initial-state
/// policy, exact observation scope, full run denominators, and native-vs-
/// synthetic witness separation.
pub fn check_ground_truth_report(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &PreHirFunction,
    hir: &HirFunction,
    plan: &RunPlan,
    grounding: &Grounding,
) -> GroundTruthReport {
    run_ground_truth_suite(
        harness,
        address,
        prehir,
        hir,
        grounding,
        InitialStatePolicy::synthetic_default(),
        RunSuiteKind::SyntheticPlan(plan),
    )
}

/// Check one explicit [`AdmissibleCase`] under strict native memory and
/// permission enforcement (`lazy_memory = None`, no synthetic call stubs).
pub fn check_admissible_case(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &PreHirFunction,
    hir: &HirFunction,
    case: &AdmissibleCase<'_>,
    grounding: &Grounding,
) -> GroundTruthReport {
    run_ground_truth_suite(
        harness,
        address,
        prehir,
        hir,
        grounding,
        InitialStatePolicy::native_admissible(),
        RunSuiteKind::NativeCase(case),
    )
}

enum RunSuiteKind<'a> {
    SyntheticPlan(&'a RunPlan),
    NativeCase(&'a AdmissibleCase<'a>),
}

fn push_witness_bounded(
    witnesses: &mut Vec<ConcreteWitness>,
    non_error_samples: &mut usize,
    witness: ConcreteWitness,
) {
    match witness.kind {
        WitnessKind::Divergence | WitnessKind::Suspect | WitnessKind::AsymmetricFault => {
            witnesses.push(witness);
        }
        _ => {
            if *non_error_samples < MAX_SAMPLE_WITNESSES {
                *non_error_samples += 1;
                witnesses.push(witness);
            }
        }
    }
}

fn is_interp_runtime_trap(msg: &str) -> bool {
    is_interp_arithmetic_trap(msg) || msg.contains("load from unmapped address")
}

/// Explicit C types can survive as annotations even when the tree stores
/// their values as integers or has not recovered the return value.
fn is_floating_abi_type(ty: &NirType, declared: Option<&str>) -> bool {
    matches!(ty, NirType::Float { .. })
        || matches!(
            declared.map(str::trim),
            Some("float" | "double" | "long double")
        )
}

/// An integer division or remainder by zero in the tree. Natively the
/// machine's divide instruction traps too (x86 `#DE`), but the emulator's
/// p-code division does not raise it, so the machine side of such a run is
/// not evidence either way.
fn is_interp_arithmetic_trap(msg: &str) -> bool {
    msg.contains("division by zero") || msg.contains("modulo by zero")
}

/// The interpreter's own step or call budget ran out: a resource limit, not a
/// termination behaviour of the tree.
fn is_interp_budget(msg: &str) -> bool {
    msg.contains("did not finish within") || msg.contains("more than ")
}

fn classify_interp_err(err: &anyhow::Error) -> TerminationKind {
    if let Some(undef) = err.downcast_ref::<UndefinedRead>() {
        return TerminationKind::UndefinedRead(undef.to_string());
    }
    let msg = err.to_string();
    if is_interp_budget(&msg) {
        TerminationKind::HitBudget
    } else if is_interp_runtime_trap(&msg) {
        TerminationKind::Trap(msg)
    } else {
        TerminationKind::Unsupported(msg)
    }
}

fn classify_machine_err(err: &anyhow::Error, strict_native: bool) -> (TerminationKind, bool) {
    if let Some(trap) = err.downcast_ref::<GuestTrap>() {
        return (TerminationKind::Trap(trap.to_string()), true);
    }
    if let Some(fault) = err.downcast_ref::<PageFault>() {
        // In strict native mode every mapping/permission fault is a genuine
        // fault event; in synthetic mode a PageFault reflects the emulator
        // page map's unmappable boundary (such as the top page) unless the
        // tree also trapped.
        return (TerminationKind::Fault(fault.to_string()), strict_native);
    }
    let msg = err.to_string();
    if msg.contains("p-code budget") {
        // A step budget is a resource limit, not a fault of the code.
        return (TerminationKind::HitBudget, true);
    }
    let is_arith_or_fault =
        msg.contains("divide") || msg.contains("division") || msg.contains("fault");
    (
        TerminationKind::Fault(msg),
        strict_native || is_arith_or_fault,
    )
}

/// Why a run whose two sides ended as `machine` and `hir` is neither agreement
/// nor a counterexample, or `None` when the endings can be compared.
///
/// A step budget on either side is a resource limit, not a termination
/// behaviour. An integer division by zero traps natively on the machine as
/// well, but the emulator's p-code division does not raise it, so a tree trap
/// there has no machine counterpart to compare against.
fn unknown_termination_reason(machine: &TerminationKind, hir: &TerminationKind) -> Option<String> {
    if machine.is_trap_or_fault() && hir.is_trap_or_fault() {
        return Some(format!(
            "both sides trapped/terminated abnormally: machine={machine:?}, hir={hir:?}"
        ));
    }
    if *machine == TerminationKind::HitBudget {
        return Some(format!(
            "the machine did not finish within the emulator budget (hir={hir:?}); a budget \
             is not a termination difference"
        ));
    }
    if *hir == TerminationKind::HitBudget {
        return Some(format!(
            "the tree did not finish within the interpreter budget (machine={machine:?}); a \
             budget is not a termination difference"
        ));
    }
    if let TerminationKind::Trap(msg) = hir
        && is_interp_arithmetic_trap(msg)
    {
        return Some(format!(
            "hir trapped ({msg}); the emulator does not raise the machine's divide trap, so \
             machine={machine:?} is not comparable"
        ));
    }
    None
}

fn build_report_assumptions(
    policy: &InitialStatePolicy,
    grounding: &Grounding,
) -> Vec<ValidationAssumption> {
    let mut assumptions = vec![ValidationAssumption {
        kind: AssumptionKind::CallingConvention,
        description: "Integer argument slots and return register follow target ABI calling \
                      convention; floating-point/vector ABI functions are refused."
            .to_string(),
    }];
    if policy.lazy_memory_enabled {
        assumptions.push(ValidationAssumption {
            kind: AssumptionKind::Memory,
            description: "Unmapped memory reads/writes use deterministic `InitialState` lazy \
                          pages, and the image's writable zero-initialized memory (`.bss`, up \
                          to 256 KiB) holds pseudo-random bytes in odd-numbered runs \
                          (`SyntheticModel` unless accesses stay strictly inside mapped \
                          image/stack/scratch and leave that memory untouched)."
                .to_string(),
        });
    } else {
        assumptions.push(ValidationAssumption {
            kind: AssumptionKind::Memory,
            description: "Strict `PageMap` permissions enforced (`lazy_memory = None`); only \
                          mapped image, stack, and explicit scratch buffers are accessible."
                .to_string(),
        });
    }
    if policy.stubbed_calls_enabled
        && grounding
            .flow
            .as_ref()
            .is_some_and(|f| !f.calls.is_empty() || !f.tail_jumps.is_empty())
    {
        assumptions.push(ValidationAssumption {
            kind: AssumptionKind::ExternalCall,
            description: "Direct calls and tail jumps are intercepted by deterministic `CallStub` \
                          models rather than executing callee machine code."
                .to_string(),
        });
    }
    assumptions
}

fn run_ground_truth_suite(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &PreHirFunction,
    hir: &HirFunction,
    grounding: &Grounding,
    policy: InitialStatePolicy,
    suite: RunSuiteKind<'_>,
) -> GroundTruthReport {
    let planned_runs = match suite {
        RunSuiteKind::SyntheticPlan(plan) => plan.runs,
        RunSuiteKind::NativeCase(_) => 1,
    };
    let return_bits = width_of(&hir.return_type).clamp(1, 64);
    // A function the binary's debug info declares `void` has no result: the
    // machine's return register holds whatever the last instruction left, and
    // PreHIR, built before the declaration applied, still returns it.
    let returns_nothing = crate::diff::declared_void(hir, grounding.debug_info_declares_void);
    let declares_value = !returns_nothing
        && (!matches!(hir.return_type, NirType::Unknown)
            || !matches!(prehir.return_type, NirType::Unknown));
    let observation_scope = ConcreteObservationScope::for_function(return_bits, declares_value);
    let assumptions = build_report_assumptions(&policy, grounding);

    let early_unsupported = |reason: UnsupportedReason, extra_effect: Option<UnresolvedEffect>| {
        let mut unresolved = Vec::new();
        if let Some(effect) = extra_effect {
            unresolved.push(effect);
        }
        GroundTruthReport {
            outcome: VerifyOutcome::Unsupported(reason),
            policy: policy.clone(),
            observation_scope: observation_scope.clone(),
            denominators: GroundTruthDenominators {
                planned_runs,
                ..GroundTruthDenominators::default()
            },
            assumptions: assumptions.clone(),
            unresolved_effects: unresolved,
            witnesses: Vec::new(),
        }
    };

    if is_floating_abi_type(&hir.return_type, hir.surface_return_type_name.as_deref())
        || hir
            .params
            .iter()
            .any(|p| is_floating_abi_type(&p.ty, p.surface_type_name.as_deref()))
        || is_floating_abi_type(
            &prehir.return_type,
            prehir.surface_return_type_name.as_deref(),
        )
        || prehir
            .params
            .iter()
            .any(|p| is_floating_abi_type(&p.ty, p.surface_type_name.as_deref()))
    {
        return early_unsupported(
            UnsupportedReason::Construct("floating-point ABI in ground-truth"),
            Some(UnresolvedEffect {
                kind: UnresolvedEffectKind::UnsupportedOpcode,
                description: "floating-point parameter or return ABI is not modeled".to_string(),
            }),
        );
    }

    if let Some(name) = hir_mentioned_names(hir)
        .into_iter()
        .find(|name| grounding.ambiguous_globals.contains(name))
    {
        return early_unsupported(
            UnsupportedReason::Harness(format!(
                "global '{name}' names several objects; the text does not say which"
            )),
            Some(UnresolvedEffect {
                kind: UnresolvedEffectKind::MemoryAlias,
                description: format!("global '{name}' resolved ambiguously across symbols"),
            }),
        );
    }

    let mut free = hir_free_names(hir);
    free.extend(
        hir.locals
            .iter()
            .filter(|local| local.initializer.is_none())
            .map(|local| local.name.clone()),
    );
    free.extend(
        prehir
            .locals
            .iter()
            .filter(|local| local.initializer.is_none())
            .map(|local| local.name.clone()),
    );
    free.sort();
    free.dedup();
    free.retain(|name| !grounding.globals.contains_key(name));
    let slot_bits = harness.pointer_bits();
    let slots = param_slots(hir.params.iter().map(|p| (p.name.as_str(), p.origin)));
    let prehir_slots = param_slots(prehir.params.iter().map(|p| (p.name.as_str(), p.origin)));
    let slot_count = slots
        .iter()
        .chain(&prehir_slots)
        .max()
        .map_or(0, |&s| s + 1);

    let hir_local_offsets = match frame_offsets(
        &frame_resident_locals(
            hir_addressed_locals(&hir.body, &hir.locals),
            hir_local_addresses_reach_frame(&hir.body, &hir.locals),
            hir.locals.iter().map(|local| local.name.as_str()),
            &grounding.frame_offsets,
        ),
        &grounding.frame_offsets,
    ) {
        Ok(offsets) => offsets,
        Err(reason) => {
            return early_unsupported(
                UnsupportedReason::Interpreter(format!("hir: {reason}")),
                None,
            );
        }
    };
    let prehir_local_offsets = frame_offsets(
        &frame_resident_locals(
            prehir_addressed_locals(&prehir.body, &prehir.locals),
            prehir_local_addresses_reach_frame(&prehir.body, &prehir.locals),
            prehir.locals.iter().map(|local| local.name.as_str()),
            &grounding.frame_offsets,
        ),
        &grounding.frame_offsets,
    );
    // Locals the tree reads and never writes, at frame slots that may lie
    // above the entry stack pointer: the caller's bytes (the return-address
    // word, stack arguments), which each run's machine state defines.
    let hir_inbound_offsets =
        frame_slots_of(hir_read_unassigned_locals(hir), &grounding.frame_offsets);
    let prehir_inbound_offsets = frame_slots_of(
        prehir_read_unassigned_locals(prehir),
        &grounding.frame_offsets,
    );

    let empty_flow = MachineFlow::default();
    let flow = grounding.flow.as_ref().unwrap_or(&empty_flow);
    let no_return_sites: BTreeSet<u64> = flow
        .calls
        .iter()
        .filter(|(_, next)| next.is_none())
        .map(|(site, _)| *site)
        .collect();
    let no_placed: HashMap<u64, u8> = HashMap::new();
    let norm = |v: i64| normalize(mask_to_width(v as u64, return_bits), &hir.return_type);

    let mut divergences = Vec::new();
    let mut suspects = Vec::new();
    let mut denominators = GroundTruthDenominators {
        planned_runs,
        ..GroundTruthDenominators::default()
    };
    let mut unresolved_effects = Vec::new();
    let mut witnesses = Vec::new();
    let mut non_error_samples = 0usize;
    let mut first_interpreter_error: Option<String> = None;
    let mut first_unknown: Option<String> = None;
    let mut unobserved_stack_argument_runs = 0usize;
    let mut first_emulator_error: Option<String> = None;

    let strict_native = matches!(suite, RunSuiteKind::NativeCase(_));
    // Runs that ended Unknown because a step budget ran out on either side.
    let mut budget_unknown_runs = 0usize;

    // A run that handed the machine unextended narrow arguments, and what
    // the suite held before it: if it ends in a difference, that difference
    // is withdrawn into an unresolved run (see `demote_unextended_run`).
    let mut unextended_pending: Option<UnextendedRun> = None;
    let mut unextended_ran = false;
    let unextended_param = hir
        .params
        .iter()
        .any(|p| crate::initial_state::is_extended_narrow(&p.ty));

    for run_idx in 0..=planned_runs {
        if let Some(pending) = unextended_pending.take() {
            demote_unextended_run(
                pending,
                &mut divergences,
                &mut witnesses,
                &mut denominators,
                &mut first_unknown,
            );
        }
        if run_idx == planned_runs {
            break;
        }
        if divergences.len() >= MAX_REPORTED_DIVERGENCES {
            break;
        }
        if !strict_native
            && denominators.attempted_runs >= BUDGET_STOP_RUNS
            && budget_unknown_runs == denominators.attempted_runs
        {
            denominators.budget_stopped_runs = planned_runs - run_idx;
            break;
        }
        denominators.attempted_runs += 1;
        if unextended_param
            && matches!(suite, RunSuiteKind::SyntheticPlan(_))
            && crate::initial_state::runs_unextended(run_idx as u32)
        {
            unextended_ran = true;
            unextended_pending = Some(UnextendedRun {
                denominators,
                divergences: divergences.len(),
                witnesses: witnesses.len(),
            });
        }
        let unextended = unextended_pending.is_some();

        let (raw_slots, seed_opt, run_opt, state_opt, image_slice) = match suite {
            RunSuiteKind::SyntheticPlan(plan) => {
                let state = InitialState::new(plan.seed, run_idx as u32);
                let raw: Vec<u64> = (0..slot_count)
                    .map(|slot| match slots.iter().position(|&s| s == slot) {
                        Some(i) if unextended => {
                            state.argument_word_unextended(slot, &hir.params[i].ty, slot_bits)
                        }
                        Some(i) => state.argument_word(slot, &hir.params[i].ty, slot_bits),
                        None => state.argument_word(slot, &NirType::Unknown, slot_bits),
                    })
                    .collect();
                (
                    raw,
                    Some(plan.seed),
                    Some(run_idx as u32),
                    Some(state),
                    &[][..],
                )
            }
            RunSuiteKind::NativeCase(case) => {
                let mut raw = vec![0u64; slot_count.max(case.args.len())];
                for (i, &slot) in slots.iter().enumerate() {
                    if let Some(&arg) = case.args.get(i) {
                        raw[slot] = arg;
                    }
                }
                if case.args.len() > slots.len() {
                    for (i, &arg) in case.args.iter().enumerate() {
                        raw[i] = arg;
                    }
                }
                (raw, None, Some(0), None, case.initial_memory)
            }
        };

        let args: Vec<i64> = slots
            .iter()
            .zip(&hir.params)
            .map(|(&slot, p)| tree_argument(raw_slots.get(slot).copied().unwrap_or(0), &p.ty))
            .collect();
        let prehir_args: Vec<i64> = prehir_slots
            .iter()
            .zip(&prehir.params)
            .map(|(&slot, p)| tree_argument(raw_slots.get(slot).copied().unwrap_or(0), &p.ty))
            .collect();

        let setup_res = match &state_opt {
            Some(state) => harness.begin_run(address, &raw_slots, state),
            None => harness.begin_native_run(address, &raw_slots),
        };
        if let Err(err) = setup_res {
            let msg = format!("call setup failed: {err}");
            first_emulator_error.get_or_insert_with(|| msg.clone());
            denominators.skipped_emulator_errors += 1;
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::SkippedHarnessError,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary: StubSummary {
                        calls_intercepted: 0,
                        call_sites: Vec::new(),
                        clobbers_enabled: false,
                    },
                    frame_audit: None,
                    memory_audit: None,
                    machine_termination: TerminationKind::Fault(msg.clone()),
                    hir_termination: TerminationKind::Unsupported("not executed".to_string()),
                    prehir_termination: None,
                    machine_return: None,
                    hir_return: None,
                    prehir_return: None,
                    detail: Some(msg),
                },
            );
            continue;
        }

        let bound = harness.registers(&free);
        let below_entry = match harness.frame_below_entry() {
            Ok(range) => range,
            Err(err) => {
                first_emulator_error.get_or_insert_with(|| format!("call setup failed: {err}"));
                denominators.skipped_emulator_errors += 1;
                continue;
            }
        };
        let (cfa, frame) = match (harness.cfa(), harness.frame_range()) {
            (Ok(cfa), Ok(frame)) => (cfa, frame),
            (Err(err), _) | (_, Err(err)) => {
                first_emulator_error.get_or_insert_with(|| format!("call setup failed: {err}"));
                denominators.skipped_emulator_errors += 1;
                continue;
            }
        };

        let place = |offsets: &[(String, i64)]| -> HashMap<String, u64> {
            offsets
                .iter()
                .map(|(name, offset)| (name.clone(), cfa.wrapping_add_signed(*offset)))
                .collect()
        };
        let entry_sp = below_entry.end;
        let place_inbound = |offsets: &[(String, i64)]| -> Vec<(String, i64)> {
            offsets
                .iter()
                .filter(|(_, offset)| cfa.wrapping_add_signed(*offset) >= entry_sp)
                .cloned()
                .collect()
        };
        let mut hir_locals = place(&hir_local_offsets);
        hir_locals.extend(place(&place_inbound(&hir_inbound_offsets)));
        let prehir_locals = prehir_local_offsets.as_deref().map(|offsets| {
            let mut placed = place(offsets);
            placed.extend(place(&place_inbound(&prehir_inbound_offsets)));
            placed
        });
        let tls = harness
            .registers(&["fs_offset".to_string()])
            .first()
            .map(|(_, base)| *base as u64)
            .filter(|base| *base != 0)
            .map(|base| base..base.saturating_add(0x1000));
        let objects: BTreeMap<u64, u64> = hir_locals
            .iter()
            .filter_map(|(name, addr)| {
                let ty = &hir.locals.iter().find(|l| &l.name == name)?.ty;
                Some((*addr, type_bytes(ty)?))
            })
            .chain(grounding.globals.iter().filter_map(|(name, addr)| {
                Some((*addr, type_bytes(grounding.global_types.get(name)?)?))
            }))
            .collect();
        // Objects of known extent a frame address can designate: the tree's
        // addressed locals where the decompiler placed them, and the caller
        // memory an explicit case declares. Every byte of one whose address
        // escapes is observable; nothing else in the frame is assumed to be.
        let mut known_objects: Vec<KnownObject> = hir_locals
            .iter()
            .filter_map(|(name, addr)| {
                let ty = &hir.locals.iter().find(|l| &l.name == name)?.ty;
                let size = type_bytes(ty).filter(|size| *size > 0)?;
                Some(KnownObject {
                    extent: *addr..addr.saturating_add(size),
                    declared: false,
                })
            })
            .collect();
        known_objects.extend(
            declared_objects(image_slice)
                .into_iter()
                .map(|extent| KnownObject {
                    extent,
                    declared: true,
                }),
        );

        let interp_synthetic_reads = RefCell::new(Vec::<u64>::new());
        let interp_read_seeded = std::cell::Cell::new(false);
        let initial_mem_map: HashMap<u64, u8> = image_slice.iter().copied().collect();
        let eval_tree_side = |baseline_src: &EmulatorHarness, is_prehir: bool| {
            let backing = |addr: u64| -> Option<u8> {
                if let Some(byte) = baseline_src.baseline_byte(addr) {
                    if baseline_src.seeded_byte(addr).is_some() {
                        interp_read_seeded.set(true);
                    }
                    return Some(byte);
                }
                if let Some(&byte) = initial_mem_map.get(&addr) {
                    return Some(byte);
                }
                if let Some(state) = &state_opt {
                    let mut log = interp_synthetic_reads.borrow_mut();
                    if log.len() < MAX_INTERP_SYNTHETIC_SAMPLES && !log.contains(&addr) {
                        log.push(addr);
                    }
                    Some(state.memory_byte(addr))
                } else {
                    None
                }
            };
            let call_return_fn = state_opt.as_ref().map(|s| move |n: usize| s.call_result(n));
            let call_effects_state = state_opt.as_ref();
            let call_effects = call_effects_state.map(|state| CallEffects {
                state,
                objects: &objects,
                frame: &frame,
                tls: tls.as_ref(),
                grounding,
            });
            let call_writes_fn = call_effects
                .as_ref()
                .map(|eff| move |n: usize, c_args: &[u64]| eff.writes(n, c_args));
            let call_return_ref: Option<&dyn Fn(usize) -> u64> =
                match (&grounding.flow, &call_return_fn) {
                    (Some(_), Some(f)) => Some(f),
                    _ => None,
                };
            let call_writes_ref: Option<&dyn Fn(usize, &[u64]) -> Vec<(u64, u8)>> = call_writes_fn
                .as_ref()
                .map(|f| f as &dyn Fn(usize, &[u64]) -> Vec<(u64, u8)>);
            if is_prehir {
                match &prehir_locals {
                    Ok(locals) => run_prehir(
                        &prehir.body,
                        &prehir.params,
                        &prehir.locals,
                        &prehir_args,
                        &World {
                            image: image_slice,
                            bound: &bound,
                            backing: Some(&backing),
                            globals: Some(&grounding.globals),
                            global_types: Some(&grounding.global_types),
                            call_return: call_return_ref,
                            no_return_sites: Some(&no_return_sites),
                            local_addresses: Some(locals),
                            call_writes: call_writes_ref,
                            undefined_frame: Some(&below_entry),
                        },
                    ),
                    Err(reason) => Err(anyhow::anyhow!("prehir: {reason}")),
                }
            } else {
                run_hir(
                    &hir.body,
                    &hir.params,
                    &hir.locals,
                    &args,
                    &World {
                        image: image_slice,
                        bound: &bound,
                        backing: Some(&backing),
                        globals: Some(&grounding.globals),
                        global_types: Some(&grounding.global_types),
                        call_return: call_return_ref,
                        no_return_sites: Some(&no_return_sites),
                        local_addresses: Some(&hir_locals),
                        call_writes: call_writes_ref,
                        undefined_frame: Some(&below_entry),
                    },
                )
            }
        };

        let hir_r = eval_tree_side(harness, false);
        // `interp_synthetic_reads` is shared with the PreHIR evaluation below,
        // so `interp_used_synthetic` is read only after PreHIR has run.

        let hir_term = match &hir_r {
            Ok(run) if run.ended_in_no_return => TerminationKind::NoReturnCall(
                run.calls.last().and_then(|c| c.site).unwrap_or_default(),
            ),
            Ok(_) => TerminationKind::Returned,
            Err(err) => classify_interp_err(err),
        };

        // Unsupported interpreter constructs cannot meaningfully compare against
        // machine execution; record denominator & sample cleanly without evaluating PreHIR or the emulator.
        if let TerminationKind::Unsupported(msg) = &hir_term {
            let detail_msg = format!("hir: {msg}");
            first_interpreter_error.get_or_insert_with(|| detail_msg.clone());
            denominators.skipped_interpreter_errors += 1;
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::SkippedInterpreterError,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![format!("hir unsupported: {msg}")],
                    },
                    args,
                    stub_summary: StubSummary {
                        calls_intercepted: 0,
                        call_sites: Vec::new(),
                        clobbers_enabled: false,
                    },
                    frame_audit: None,
                    memory_audit: None,
                    machine_termination: TerminationKind::Unsupported(
                        "skipped before run".to_string(),
                    ),
                    hir_termination: hir_term,
                    prehir_termination: None,
                    machine_return: None,
                    hir_return: None,
                    prehir_return: None,
                    detail: Some(detail_msg),
                },
            );
            continue;
        }

        // If HIR hit the step budget, `unknown_termination_reason` classifies this
        // run as `Unknown` regardless of machine outcome, so skip PreHIR and the emulator.
        if !strict_native && hir_term == TerminationKind::HitBudget {
            let msg = "the tree did not finish within the interpreter budget (machine=Skipped); a \
                 budget is not a termination difference"
                .to_string();
            denominators.unknown_runs += 1;
            budget_unknown_runs += 1;
            first_unknown.get_or_insert_with(|| msg.clone());
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Unknown,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary: StubSummary {
                        calls_intercepted: 0,
                        call_sites: Vec::new(),
                        clobbers_enabled: false,
                    },
                    frame_audit: None,
                    memory_audit: None,
                    machine_termination: TerminationKind::Unsupported(
                        "skipped: hir hit budget".to_string(),
                    ),
                    hir_termination: hir_term,
                    prehir_termination: None,
                    machine_return: None,
                    hir_return: None,
                    prehir_return: None,
                    detail: Some(msg),
                },
            );
            continue;
        }

        // Prepare call stub and execute the real emulator even when HIR trapped
        // or hit UndefinedRead so asymmetric traps/faults are caught.
        let stub_result_state = state_opt;
        let zero_stub = |_: usize| 0u64;
        let state_stub_ret = |n: usize| stub_result_state.map_or(0, |s| s.call_result(n));
        let state_stub_clobber =
            |n: usize, index: usize| stub_result_state.map_or(0, |s| s.call_clobber(n, index));
        let state_call_effects = state_opt.as_ref().map(|state| CallEffects {
            state,
            objects: &objects,
            frame: &frame,
            tls: tls.as_ref(),
            grounding,
        });
        let stub_writes = |n: usize, c_args: &[u64]| -> Vec<(u64, u8)> {
            state_call_effects
                .as_ref()
                .map_or_else(Vec::new, |eff| eff.writes(n, c_args))
        };
        let stub = if state_opt.is_some() {
            CallStub {
                result: &state_stub_ret,
                clobber: Some(&state_stub_clobber),
                writes: &stub_writes,
            }
        } else {
            CallStub::returning(&zero_stub)
        };

        let machine = match harness.run_prepared(flow, &stub) {
            Ok(run) => run,
            Err(err) => {
                let (m_term, treat_as_fault) = classify_machine_err(&err, strict_native);
                if treat_as_fault {
                    // A fault after a value the environment made up may be
                    // that value's doing: not an asymmetric fault. What the
                    // machine did ahead of that value is still its own, and the
                    // failed run kept those calls.
                    let unanswered = harness.last_run_unanswered().clone();
                    if !unanswered.is_empty() {
                        let (failed_calls, trusted) = harness.last_failed_run_calls();
                        let failed_calls = failed_calls.to_vec();
                        let trusted = trusted.min(failed_calls.len());
                        let prehir_r = eval_tree_side(harness, true);
                        let interp_used_synthetic = !interp_synthetic_reads.borrow().is_empty();
                        let mut prefix_suspect = None;
                        let prefix_diff = prefix_call_difference(
                            &hir_r,
                            &prehir_r,
                            &failed_calls[..trusted],
                            &grounding.declared_callees,
                            &mut prefix_suspect,
                        );
                        let hir_ret = hir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
                        let prehir_ret = prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
                        let prehir_term = Some(match &prehir_r {
                            Ok(run) if run.ended_in_no_return => TerminationKind::NoReturnCall(
                                run.calls.last().and_then(|c| c.site).unwrap_or_default(),
                            ),
                            Ok(_) => TerminationKind::Returned,
                            Err(err) => classify_interp_err(err),
                        });
                        let stub_summary = StubSummary {
                            calls_intercepted: failed_calls.len(),
                            call_sites: failed_calls.iter().map(|c| c.site).collect(),
                            clobbers_enabled: state_opt.is_some(),
                        };
                        if let Some(detail) = prefix_diff {
                            let detail = format!(
                                "{detail} (before the machine reached anything nothing answers; \
                                 it then stopped with {m_term:?})"
                            );
                            denominators.checked_runs += 1;
                            denominators.diverged_runs += 1;
                            divergences.push(Divergence {
                                run: run_opt,
                                args: args.clone(),
                                prehir_result: prehir_ret,
                                hir_result: hir_ret,
                                emulator_result: None,
                                detail: Some(detail.clone()),
                            });
                            witnesses.push(ConcreteWitness {
                                kind: WitnessKind::Divergence,
                                initial_state: InitialStateIdentity {
                                    seed: seed_opt,
                                    run: run_opt,
                                    pointer_bits: slot_bits,
                                    raw_slots,
                                    admissibility: if strict_native && !interp_used_synthetic {
                                        StateAdmissibility::NativeAdmissible
                                    } else {
                                        StateAdmissibility::SyntheticModel
                                    },
                                    admissibility_reasons: vec![detail.clone()],
                                },
                                args,
                                stub_summary,
                                frame_audit: None,
                                memory_audit: None,
                                machine_termination: m_term,
                                hir_termination: hir_term,
                                prehir_termination: prehir_term,
                                machine_return: None,
                                hir_return: hir_ret,
                                prehir_return: prehir_ret,
                                detail: Some(detail),
                            });
                            continue;
                        }
                        let msg = format!(
                            "{}; the machine then stopped with {m_term:?}",
                            unanswered_reason(&unanswered)
                        );
                        denominators.unknown_runs += 1;
                        if m_term == TerminationKind::HitBudget
                            || hir_term == TerminationKind::HitBudget
                        {
                            budget_unknown_runs += 1;
                        }
                        first_unknown.get_or_insert_with(|| msg.clone());
                        push_witness_bounded(
                            &mut witnesses,
                            &mut non_error_samples,
                            ConcreteWitness {
                                kind: WitnessKind::Unknown,
                                initial_state: InitialStateIdentity {
                                    seed: seed_opt,
                                    run: run_opt,
                                    pointer_bits: slot_bits,
                                    raw_slots,
                                    admissibility: StateAdmissibility::Unknown,
                                    admissibility_reasons: vec![msg.clone()],
                                },
                                args,
                                stub_summary,
                                frame_audit: None,
                                memory_audit: None,
                                machine_termination: m_term,
                                hir_termination: hir_term,
                                prehir_termination: prehir_term,
                                machine_return: None,
                                hir_return: hir_ret,
                                prehir_return: prehir_ret,
                                detail: Some(msg),
                            },
                        );
                        continue;
                    }
                    if let Some(msg) = unknown_termination_reason(&m_term, &hir_term) {
                        denominators.unknown_runs += 1;
                        if m_term == TerminationKind::HitBudget
                            || hir_term == TerminationKind::HitBudget
                        {
                            budget_unknown_runs += 1;
                        }
                        first_unknown.get_or_insert_with(|| msg.clone());
                        push_witness_bounded(
                            &mut witnesses,
                            &mut non_error_samples,
                            ConcreteWitness {
                                kind: WitnessKind::Unknown,
                                initial_state: InitialStateIdentity {
                                    seed: seed_opt,
                                    run: run_opt,
                                    pointer_bits: slot_bits,
                                    raw_slots,
                                    admissibility: StateAdmissibility::Unknown,
                                    admissibility_reasons: vec![msg.clone()],
                                },
                                args,
                                stub_summary: StubSummary {
                                    calls_intercepted: 0,
                                    call_sites: Vec::new(),
                                    clobbers_enabled: state_opt.is_some(),
                                },
                                frame_audit: None,
                                memory_audit: None,
                                machine_termination: m_term,
                                hir_termination: hir_term,
                                prehir_termination: None,
                                machine_return: None,
                                hir_return: None,
                                prehir_return: None,
                                detail: Some(msg),
                            },
                        );
                        continue;
                    }
                    let prehir_r = eval_tree_side(harness, true);
                    let interp_used_synthetic = !interp_synthetic_reads.borrow().is_empty();
                    if hir_r.is_ok() && prehir_r.is_err() {
                        denominators.prehir_skipped_runs += 1;
                    }
                    let prehir_term = Some(match &prehir_r {
                        Ok(run) if run.ended_in_no_return => TerminationKind::NoReturnCall(
                            run.calls.last().and_then(|c| c.site).unwrap_or_default(),
                        ),
                        Ok(_) => TerminationKind::Returned,
                        Err(err) => classify_interp_err(err),
                    });
                    denominators.checked_runs += 1;
                    denominators.asymmetric_fault_runs += 1;
                    let detail = format!(
                        "asymmetric fault: machine terminated with {m_term:?} while hir \
                         terminated with {hir_term:?}"
                    );
                    let hir_ret = hir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
                    let prehir_ret = prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
                    divergences.push(Divergence {
                        run: run_opt,
                        args: args.clone(),
                        prehir_result: prehir_ret,
                        hir_result: hir_ret,
                        emulator_result: None,
                        detail: Some(detail.clone()),
                    });
                    witnesses.push(ConcreteWitness {
                        kind: WitnessKind::AsymmetricFault,
                        initial_state: InitialStateIdentity {
                            seed: seed_opt,
                            run: run_opt,
                            pointer_bits: slot_bits,
                            raw_slots,
                            admissibility: if strict_native && !interp_used_synthetic {
                                StateAdmissibility::NativeAdmissible
                            } else {
                                StateAdmissibility::SyntheticModel
                            },
                            admissibility_reasons: vec![detail.clone()],
                        },
                        args,
                        stub_summary: StubSummary {
                            calls_intercepted: 0,
                            call_sites: Vec::new(),
                            clobbers_enabled: state_opt.is_some(),
                        },
                        frame_audit: None,
                        memory_audit: None,
                        machine_termination: m_term,
                        hir_termination: hir_term,
                        prehir_termination: prehir_term,
                        machine_return: None,
                        hir_return: hir_ret,
                        prehir_return: prehir_ret,
                        detail: Some(detail),
                    });
                    continue;
                }
                tracing::debug!("emulator run {run_idx} failed: {err}");
                let msg = format!("call failed: {err}");
                first_emulator_error.get_or_insert_with(|| msg.clone());
                denominators.skipped_emulator_errors += 1;
                push_witness_bounded(
                    &mut witnesses,
                    &mut non_error_samples,
                    ConcreteWitness {
                        kind: WitnessKind::SkippedHarnessError,
                        initial_state: InitialStateIdentity {
                            seed: seed_opt,
                            run: run_opt,
                            pointer_bits: slot_bits,
                            raw_slots,
                            admissibility: StateAdmissibility::Unknown,
                            admissibility_reasons: vec![msg.clone()],
                        },
                        args,
                        stub_summary: StubSummary {
                            calls_intercepted: 0,
                            call_sites: Vec::new(),
                            clobbers_enabled: state_opt.is_some(),
                        },
                        frame_audit: None,
                        memory_audit: None,
                        machine_termination: m_term,
                        hir_termination: hir_term,
                        prehir_termination: None,
                        machine_return: None,
                        hir_return: hir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                        prehir_return: None,
                        detail: Some(msg),
                    },
                );
                continue;
            }
        };

        let stub_summary = StubSummary {
            calls_intercepted: machine.calls.len(),
            call_sites: machine.calls.iter().map(|c| c.site).collect(),
            clobbers_enabled: state_opt.is_some(),
        };

        let (machine_term, machine_ret, ended_in_noreturn) = match &machine.end {
            StubbedEnd::Returned(raw) => (TerminationKind::Returned, Some(*raw), false),
            StubbedEnd::NoReturnCall(site) => (TerminationKind::NoReturnCall(*site), None, true),
            StubbedEnd::LeftDecodedCode(pc) => {
                let msg = format!("machine ran {pc:#x}, outside the decoded function");
                first_emulator_error.get_or_insert_with(|| msg.clone());
                denominators.skipped_emulator_errors += 1;
                push_witness_bounded(
                    &mut witnesses,
                    &mut non_error_samples,
                    ConcreteWitness {
                        kind: WitnessKind::SkippedHarnessError,
                        initial_state: InitialStateIdentity {
                            seed: seed_opt,
                            run: run_opt,
                            pointer_bits: slot_bits,
                            raw_slots,
                            admissibility: StateAdmissibility::Unknown,
                            admissibility_reasons: vec![msg.clone()],
                        },
                        args,
                        stub_summary,
                        frame_audit: Some(machine.frame_audit),
                        memory_audit: Some(machine.memory_audit),
                        machine_termination: TerminationKind::LeftDecodedCode(*pc),
                        hir_termination: hir_term,
                        prehir_termination: None,
                        machine_return: None,
                        hir_return: hir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                        prehir_return: None,
                        detail: Some(msg),
                    },
                );
                continue;
            }
            StubbedEnd::Other(CallOutcome::HitBudget) => (TerminationKind::HitBudget, None, false),
            StubbedEnd::Other(CallOutcome::ProcessExited) => {
                if let Some(sig) = machine.exit_signal {
                    (TerminationKind::Fault(format!("signal {sig}")), None, false)
                } else {
                    (TerminationKind::ProcessExited, None, false)
                }
            }
            StubbedEnd::Other(other) => (TerminationKind::Fault(format!("{other:?}")), None, false),
        };

        // Under synthetic `lazy_memory`, `SIGSEGV` (`signal 11`) occurs when a
        // synthetic pointer lands in the emulator's unmappable boundary page
        // (e.g. `u64::MAX`), whereas strict native mode treats every memory
        // fault as a first-class asymmetric fault unless HIR also faulted.
        let synthetic_segfault_skip =
            !strict_native && machine.exit_signal == Some(11) && !hir_term.is_trap_or_fault();
        if synthetic_segfault_skip {
            let msg =
                format!("synthetic unmappable page signal (SIGSEGV) during run {run_idx}; skipped");
            first_emulator_error.get_or_insert_with(|| msg.clone());
            denominators.skipped_emulator_errors += 1;
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::SkippedHarnessError,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: None,
                    machine_return: None,
                    hir_return: hir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                    prehir_return: None,
                    detail: Some(msg),
                },
            );
            continue;
        }

        // Terminations that say nothing about the tree: both sides stopped
        // abnormally, a budget ran out, or the tree traps where the emulator
        // does not model the machine's trap.
        if let Some(msg) = unknown_termination_reason(&machine_term, &hir_term) {
            denominators.unknown_runs += 1;
            if machine_term == TerminationKind::HitBudget || hir_term == TerminationKind::HitBudget
            {
                budget_unknown_runs += 1;
            }
            first_unknown.get_or_insert_with(|| msg.clone());
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Unknown,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: None,
                    machine_return: machine_ret.map(|raw| norm(raw as i64)),
                    hir_return: hir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                    prehir_return: None,
                    detail: Some(msg),
                },
            );
            continue;
        }

        let prehir_r = eval_tree_side(harness, true);
        // Either evaluator may have read synthetic memory.
        // A run that seeded zero-initialized image memory is a model of a
        // program that has already written its globals, not a native start,
        // once anything it did reads or writes those bytes.
        let touched_seeded = harness.seeded_zero_init()
            && (interp_read_seeded.get()
                || machine.read_seeded_zero_init
                || machine
                    .all_writes
                    .keys()
                    .any(|a| harness.seeded_byte(*a).is_some())
                || [hir_r.as_ref().ok(), prehir_r.as_ref().ok()]
                    .into_iter()
                    .flatten()
                    .any(|run| run.writes.keys().any(|a| harness.seeded_byte(*a).is_some())));
        let interp_used_synthetic = !interp_synthetic_reads.borrow().is_empty() || touched_seeded;
        if hir_r.is_ok() && prehir_r.is_err() {
            denominators.prehir_skipped_runs += 1;
        }
        let prehir_term = Some(match &prehir_r {
            Ok(run) if run.ended_in_no_return => TerminationKind::NoReturnCall(
                run.calls.last().and_then(|c| c.site).unwrap_or_default(),
            ),
            Ok(_) => TerminationKind::Returned,
            Err(err) => classify_interp_err(err),
        });

        // A run that went past something nothing answers (a userop, an HLE
        // stub, a syscall) went on with a zero the environment made up. What
        // the machine did after that -- what it returned, wrote, called with,
        // how it ended -- may be that zero's doing, so none of it is a
        // verdict. What it did *before* is its own: a call the machine made
        // ahead of the first such value, with arguments the tree does not
        // pass, is a difference the made-up value cannot explain.
        if !machine.unanswered.is_empty() {
            let trusted = machine.calls_before_unanswered.min(machine.calls.len());
            let mut prefix_suspect = None;
            let prefix_diff = prefix_call_difference(
                &hir_r,
                &prehir_r,
                &machine.calls[..trusted],
                &grounding.declared_callees,
                &mut prefix_suspect,
            );
            let emulator_val = machine_ret.map(|raw| norm(raw as i64));
            let hir_val = hir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
            let prehir_val = prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
            if let Some(detail) = prefix_diff {
                let detail =
                    format!("{detail} (before the machine reached anything nothing answers)");
                denominators.checked_runs += 1;
                denominators.diverged_runs += 1;
                divergences.push(Divergence {
                    run: run_opt,
                    args: args.clone(),
                    prehir_result: prehir_val,
                    hir_result: hir_val,
                    emulator_result: emulator_val,
                    detail: Some(detail.clone()),
                });
                let (admissibility, reasons) = classify_run_admissibility(
                    strict_native,
                    &machine.calls,
                    &machine.memory_audit,
                    &machine.frame_audit,
                    interp_used_synthetic,
                    false,
                );
                witnesses.push(ConcreteWitness {
                    kind: WitnessKind::Divergence,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility,
                        admissibility_reasons: reasons,
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: emulator_val,
                    hir_return: hir_val,
                    prehir_return: prehir_val,
                    detail: Some(detail),
                });
                continue;
            }
            let msg = unanswered_reason(&machine.unanswered);
            denominators.unknown_runs += 1;
            first_unknown.get_or_insert_with(|| msg.clone());
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Unknown,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: emulator_val,
                    hir_return: hir_val,
                    prehir_return: prehir_val,
                    detail: Some(msg),
                },
            );
            continue;
        }

        // Handle non-normal machine termination (`ProcessExited`, `Fault`).
        if machine_term.is_trap_or_fault() {
            // Machine faulted/exited while HIR finished normally (or read
            // undefined): explicit asymmetric termination divergence.
            denominators.checked_runs += 1;
            denominators.asymmetric_fault_runs += 1;
            let hir_ret = hir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
            let prehir_ret = prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm);
            let detail = format!(
                "asymmetric termination: machine stopped with {machine_term:?} while hir \
                 finished with {hir_term:?}"
            );
            divergences.push(Divergence {
                run: run_opt,
                args: args.clone(),
                prehir_result: prehir_ret,
                hir_result: hir_ret,
                emulator_result: None,
                detail: Some(detail.clone()),
            });
            let (admissibility, reasons) = classify_run_admissibility(
                strict_native,
                &machine.calls,
                &machine.memory_audit,
                &machine.frame_audit,
                interp_used_synthetic,
                false,
            );
            witnesses.push(ConcreteWitness {
                kind: WitnessKind::AsymmetricFault,
                initial_state: InitialStateIdentity {
                    seed: seed_opt,
                    run: run_opt,
                    pointer_bits: slot_bits,
                    raw_slots,
                    admissibility,
                    admissibility_reasons: reasons,
                },
                args,
                stub_summary,
                frame_audit: Some(machine.frame_audit),
                memory_audit: Some(machine.memory_audit),
                machine_termination: machine_term,
                hir_termination: hir_term,
                prehir_termination: prehir_term,
                machine_return: None,
                hir_return: hir_ret,
                prehir_return: prehir_ret,
                detail: Some(detail),
            });
            continue;
        }

        // HIR trapped while machine returned cleanly -> asymmetric trap divergence!
        if let TerminationKind::Trap(msg) = &hir_term {
            denominators.checked_runs += 1;
            denominators.asymmetric_fault_runs += 1;
            let emulator_val = machine_ret.map(|raw| norm(raw as i64));
            let detail = format!("asymmetric trap: hir trapped ({msg}) while machine returned");
            divergences.push(Divergence {
                run: run_opt,
                args: args.clone(),
                prehir_result: prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                hir_result: None,
                emulator_result: emulator_val,
                detail: Some(detail.clone()),
            });
            let (admissibility, reasons) = classify_run_admissibility(
                strict_native,
                &machine.calls,
                &machine.memory_audit,
                &machine.frame_audit,
                interp_used_synthetic,
                false,
            );
            witnesses.push(ConcreteWitness {
                kind: WitnessKind::AsymmetricFault,
                initial_state: InitialStateIdentity {
                    seed: seed_opt,
                    run: run_opt,
                    pointer_bits: slot_bits,
                    raw_slots,
                    admissibility,
                    admissibility_reasons: reasons,
                },
                args,
                stub_summary,
                frame_audit: Some(machine.frame_audit),
                memory_audit: Some(machine.memory_audit),
                machine_termination: machine_term,
                hir_termination: hir_term,
                prehir_termination: prehir_term,
                machine_return: emulator_val,
                hir_return: None,
                prehir_return: prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                detail: Some(detail),
            });
            continue;
        }

        let tree_undefined = hir_r
            .as_ref()
            .err()
            .and_then(|err| err.downcast_ref::<UndefinedRead>())
            .cloned();
        match (&tree_undefined, machine.undefined_frame_read) {
            (Some(read), Some(at)) => {
                denominators.unknown_runs += 1;
                let msg = format!(
                    "hir: {read}; the machine read frame byte {at:#x}, which nothing wrote"
                );
                first_unknown.get_or_insert_with(|| msg.clone());
                push_witness_bounded(
                    &mut witnesses,
                    &mut non_error_samples,
                    ConcreteWitness {
                        kind: WitnessKind::Unknown,
                        initial_state: InitialStateIdentity {
                            seed: seed_opt,
                            run: run_opt,
                            pointer_bits: slot_bits,
                            raw_slots,
                            admissibility: StateAdmissibility::Unknown,
                            admissibility_reasons: vec![msg.clone()],
                        },
                        args,
                        stub_summary,
                        frame_audit: Some(machine.frame_audit),
                        memory_audit: Some(machine.memory_audit),
                        machine_termination: machine_term,
                        hir_termination: hir_term,
                        prehir_termination: prehir_term,
                        machine_return: machine_ret.map(|raw| norm(raw as i64)),
                        hir_return: None,
                        prehir_return: prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                        detail: Some(msg),
                    },
                );
                continue;
            }
            (Some(read), None) => {
                denominators.checked_runs += 1;
                denominators.diverged_runs += 1;
                let emulator_val = machine_ret.map(|raw| norm(raw as i64));
                let detail = format!("hir: {read}; the machine read only what the run defined");
                divergences.push(Divergence {
                    run: run_opt,
                    args: args.clone(),
                    prehir_result: None,
                    hir_result: None,
                    emulator_result: emulator_val,
                    detail: Some(detail.clone()),
                });
                let (admissibility, reasons) = classify_run_admissibility(
                    strict_native,
                    &machine.calls,
                    &machine.memory_audit,
                    &machine.frame_audit,
                    interp_used_synthetic,
                    false,
                );
                witnesses.push(ConcreteWitness {
                    kind: WitnessKind::Divergence,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility,
                        admissibility_reasons: reasons,
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: emulator_val,
                    hir_return: None,
                    prehir_return: None,
                    detail: Some(detail),
                });
                continue;
            }
            (None, _) => {}
        }

        // The return location is every register the ABI returns the value in,
        // at the width the tree declares. A tree that returns two words reads
        // the pair; a tree that returns one word cannot be told apart from a
        // lost high half when the machine changed the high register.
        let wide_return = matches!(
            hir.return_type,
            NirType::Int { bits, .. } if bits > slot_bits
        );
        let machine_ret = match (machine_ret, machine.return_pair) {
            (Some(_), Some(pair)) if wide_return => Some(pair.low | (pair.high << slot_bits)),
            (primary, _) => primary,
        };
        let word_target = slot_bits == 32;
        let return_width_unresolved = if ended_in_noreturn || !declares_value {
            None
        } else if wide_return && machine.return_pair.is_none() {
            Some(format!(
                "the tree returns {return_bits} bits on a {slot_bits}-bit target whose ABI table \
                 names no register pair for a wide return; the machine's value is not comparable"
            ))
        } else if !wide_return && word_target && harness.wide_return_registers().is_none() {
            // Fail closed: a 32-bit convention the table has no pair for may
            // still return two words, and the tree's width cannot say.
            Some(format!(
                "the tree returns {return_bits} bits on a 32-bit target whose ABI table names no \
                 register pair; whether the machine returned a second word is not known, so the \
                 return width is unresolved"
            ))
        } else if let (false, Some(pair), Some([_, high])) = (
            wide_return,
            machine.return_pair,
            harness.wide_return_registers(),
        ) && pair.high != pair.high_at_entry
        {
            Some(format!(
                "the tree returns {return_bits} bits but the machine left `{high}`, the high \
                 half of the return location, at {:#x} (entry {:#x}); a dropped high half and a \
                 scratch register are indistinguishable from one function, so the return width \
                 is unresolved",
                pair.high, pair.high_at_entry
            ))
        } else if let Some(raw) = machine_ret.filter(|&raw| {
            !wide_return
                && matches!(hir.return_type, NirType::Int { .. } | NirType::Bool)
                && !return_register_extends_cleanly(raw, return_bits, slot_bits)
        }) {
            Some(format!(
                "the tree returns {return_bits} bits but the machine left {raw:#x} in the \
                 return register, with bits above the result that are neither zero nor \
                 its sign extension; a function that returns a wider value and one that \
                 returns an int and leaves its input in the high half are indistinguishable \
                 from the register, so the return width is unresolved"
            ))
        } else {
            None
        };

        let hir_run = hir_r.as_ref().expect("handled interpreter errors above");
        let prehir_run = prehir_r.as_ref().ok();
        let emulator_val = machine_ret.map(|raw| norm(raw as i64));
        let prehir_val = prehir_run.and_then(|run| run.ret).map(norm);
        let hir_val = hir_run.ret.map(norm);

        let mut detail = None;
        let mut suspect: Option<String> = None;
        let mut frame_obs =
            bound_escaped_frame_objects(&machine.frame_audit, &known_objects, &machine.all_writes);
        let baseline = |a: u64| {
            harness
                .baseline_byte(a)
                .or_else(|| initial_mem_map.get(&a).copied())
                .or_else(|| state_opt.map(|s| s.memory_byte(a)))
        };

        let sides = std::iter::once(("hir", hir_run)).chain(prehir_run.map(|run| ("prehir", run)));
        for (side, run) in sides {
            if detail.is_some() {
                break;
            }
            let obs_tree = observable_tree_writes(&machine.frame_audit.spec, run);
            detail = compare_calls(
                side,
                &run.calls,
                &machine.calls,
                &grounding.declared_callees,
                &mut suspect,
            )
            .or_else(|| {
                (run.ended_in_no_return != ended_in_noreturn).then(|| {
                    if ended_in_noreturn {
                        format!(
                            "{side}: the machine stopped at a call that does not return; the tree went on"
                        )
                    } else {
                        format!(
                            "{side}: the tree stopped at a call that does not return; the machine went on"
                        )
                    }
                })
            })
            .or_else(|| compare_writes(side, &obs_tree, &machine.writes, &no_placed, baseline))
            .or_else(|| {
                compare_escaped_objects(
                    side,
                    &run.writes,
                    &machine.all_writes,
                    &frame_obs.observable,
                    baseline,
                    &mut frame_obs.unbounded,
                )
            });
        }

        let returns_value =
            !returns_nothing && (declares_value || hir_val.is_some() || prehir_val.is_some());
        // A wide tree against a machine that gave no pair has no value to
        // compare; the run is decided below as an unresolved width.
        let return_comparable = !(wide_return && machine.return_pair.is_none());
        let return_differs = !ended_in_noreturn
            && return_comparable
            && returns_value
            && (hir_val != emulator_val || prehir_run.is_some() && prehir_val != emulator_val);

        if return_differs || detail.is_some() {
            denominators.checked_runs += 1;
            denominators.diverged_runs += 1;
            divergences.push(Divergence {
                run: run_opt,
                args: args.clone(),
                prehir_result: prehir_val,
                hir_result: hir_val,
                emulator_result: emulator_val,
                detail: detail.clone(),
            });
            let (admissibility, reasons) = classify_run_admissibility(
                strict_native,
                &machine.calls,
                &machine.memory_audit,
                &machine.frame_audit,
                interp_used_synthetic,
                false,
            );
            witnesses.push(ConcreteWitness {
                kind: WitnessKind::Divergence,
                initial_state: InitialStateIdentity {
                    seed: seed_opt,
                    run: run_opt,
                    pointer_bits: slot_bits,
                    raw_slots,
                    admissibility,
                    admissibility_reasons: reasons,
                },
                args,
                stub_summary,
                frame_audit: Some(machine.frame_audit),
                memory_audit: Some(machine.memory_audit),
                machine_termination: machine_term,
                hir_termination: hir_term,
                prehir_termination: prehir_term,
                machine_return: emulator_val,
                hir_return: hir_val,
                prehir_return: prehir_val,
                detail,
            });
            continue;
        }

        // The machine stub observes only ABI argument registers. Do not
        // count a run as agreed when an argument may live on the stack.
        // In a stack-only convention a tree claiming zero arguments is
        // not independent evidence that the actual call has no arguments.
        let stack_args_unresolved = unobserved_call_arguments("hir", &hir_run.calls, &machine.calls)
            .or_else(|| {
                prehir_run.and_then(|run| {
                    unobserved_call_arguments("prehir", &run.calls, &machine.calls)
                })
            });
        if stack_args_unresolved.is_some() {
            unobserved_stack_argument_runs += 1;
        }

        // Preserve observed differences and suspects, noting the scope gap.
        let suspect = suspect.map(|mut msg| {
            if let Some(width) = &return_width_unresolved {
                msg.push_str(&format!("; the return width is also unresolved: {width}"));
            }
            if let Some(stack) = &stack_args_unresolved {
                msg.push_str(&format!("; {stack}"));
            }
            msg
        });
        if let Some(suspect_msg) = suspect {
            denominators.checked_runs += 1;
            denominators.suspect_runs += 1;
            if suspects.len() < MAX_REPORTED_DIVERGENCES {
                suspects.push(Divergence {
                    run: run_opt,
                    args: args.clone(),
                    prehir_result: prehir_val,
                    hir_result: hir_val,
                    emulator_result: emulator_val,
                    detail: Some(suspect_msg.clone()),
                });
            }
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Suspect,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::SyntheticModel,
                        admissibility_reasons: vec![suspect_msg.clone()],
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: emulator_val,
                    hir_return: hir_val,
                    prehir_return: prehir_val,
                    detail: Some(suspect_msg),
                },
            );
            continue;
        }

        // Every other comparison above agreed. A missing call-argument
        // or return observation is still undecided, not sampled agreement.
        if let Some(msg) = stack_args_unresolved.or(return_width_unresolved) {
            denominators.unknown_runs += 1;
            first_unknown.get_or_insert_with(|| msg.clone());
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Unknown,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: machine_ret.map(|raw| norm(raw as i64)),
                    hir_return: hir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                    prehir_return: prehir_r.as_ref().ok().and_then(|r| r.ret).map(norm),
                    detail: Some(msg),
                },
            );
            continue;
        }

        // Frame exclusion must be justified before counting a positive pass as
        // agreed: an escape it cannot account for, or a frame address no
        // object of known extent bounds, leaves the frame observable beyond
        // what was compared.
        let mut frame_reasons = match &machine.frame_audit.justification {
            FrameExclusionJustification::Unjustified { reasons } => reasons.clone(),
            _ => Vec::new(),
        };
        frame_reasons.extend(frame_obs.unbounded.iter().cloned());
        // A callee escape bounded only by an extent the decompiler inferred:
        // the extent may be too small, and the callee reaches whatever the
        // object really is. Justify agreement by the frame range instead --
        // every byte of the private frame must agree -- or do not agree.
        if frame_reasons.is_empty() && !frame_obs.inferred_only.is_empty() {
            let sides =
                std::iter::once(("hir", hir_run)).chain(prehir_run.map(|run| ("prehir", run)));
            for (side, run) in sides {
                if let Some(diff) = frame_wide_difference(
                    side,
                    &machine.frame_audit.spec,
                    &run.writes,
                    &machine.all_writes,
                    baseline,
                ) {
                    frame_reasons.push(format!(
                        "{} bounded only by the decompiler's inferred extent, and the private \
                         frame beyond what was compared differs: {diff}",
                        frame_obs.inferred_only.join(", ")
                    ));
                    break;
                }
            }
        }
        if !frame_reasons.is_empty() {
            let reasons = &frame_reasons;
            denominators.unknown_runs += 1;
            denominators.unjustified_frame_runs += 1;
            let msg = format!("unjustified frame exclusion: {}", reasons.join("; "));
            first_unknown.get_or_insert_with(|| msg.clone());
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Unknown,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: reasons.clone(),
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: emulator_val,
                    hir_return: hir_val,
                    prehir_return: prehir_val,
                    detail: Some(msg),
                },
            );
            continue;
        }

        // The tree is a C function: it cannot leave a callee-saved register
        // changed. A machine run that does broke the ABI the comparison
        // assumes, so it is not agreement (and, with the callee-saved set
        // taken from the calling-convention table rather than the binary,
        // not a proven counterexample either).
        if !machine.frame_audit.clobbered_callee_saved.is_empty() {
            denominators.unknown_runs += 1;
            denominators.abi_violation_runs += 1;
            let msg = format!(
                "ABI violation: callee-saved register(s) changed across the return: {}",
                machine.frame_audit.clobbered_callee_saved.join(", ")
            );
            first_unknown.get_or_insert_with(|| msg.clone());
            push_witness_bounded(
                &mut witnesses,
                &mut non_error_samples,
                ConcreteWitness {
                    kind: WitnessKind::Unknown,
                    initial_state: InitialStateIdentity {
                        seed: seed_opt,
                        run: run_opt,
                        pointer_bits: slot_bits,
                        raw_slots,
                        admissibility: StateAdmissibility::Unknown,
                        admissibility_reasons: vec![msg.clone()],
                    },
                    args,
                    stub_summary,
                    frame_audit: Some(machine.frame_audit),
                    memory_audit: Some(machine.memory_audit),
                    machine_termination: machine_term,
                    hir_termination: hir_term,
                    prehir_termination: prehir_term,
                    machine_return: emulator_val,
                    hir_return: hir_val,
                    prehir_return: prehir_val,
                    detail: Some(msg),
                },
            );
            continue;
        }

        let (admissibility, reasons) = classify_run_admissibility(
            strict_native,
            &machine.calls,
            &machine.memory_audit,
            &machine.frame_audit,
            interp_used_synthetic,
            machine.undefined_frame_read.is_some(),
        );
        denominators.checked_runs += 1;
        denominators.agreed_runs += 1;
        match admissibility {
            StateAdmissibility::NativeAdmissible => denominators.native_admissible_runs += 1,
            StateAdmissibility::SyntheticModel => denominators.synthetic_model_runs += 1,
            StateAdmissibility::Unknown => {}
        }
        push_witness_bounded(
            &mut witnesses,
            &mut non_error_samples,
            ConcreteWitness {
                kind: WitnessKind::AgreedSample,
                initial_state: InitialStateIdentity {
                    seed: seed_opt,
                    run: run_opt,
                    pointer_bits: slot_bits,
                    raw_slots,
                    admissibility,
                    admissibility_reasons: reasons,
                },
                args,
                stub_summary,
                frame_audit: Some(machine.frame_audit),
                memory_audit: Some(machine.memory_audit),
                machine_termination: machine_term,
                hir_termination: hir_term,
                prehir_termination: prehir_term,
                machine_return: emulator_val,
                hir_return: hir_val,
                prehir_return: prehir_val,
                detail: None,
            },
        );
    }

    if unobserved_stack_argument_runs > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::Environment,
            description: format!(
                "{} run(s) had unobserved stack call arguments; the stubs only observe integer argument registers",
                unobserved_stack_argument_runs,
            ),
        });
    }
    if denominators.skipped_emulator_errors > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::Environment,
            description: format!(
                "{} of {} planned runs hit harness/mapping limits{}",
                denominators.skipped_emulator_errors,
                denominators.planned_runs,
                first_emulator_error
                    .as_deref()
                    .map(|e| format!(" (first: {e})"))
                    .unwrap_or_default()
            ),
        });
    }
    if denominators.skipped_interpreter_errors > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::Other,
            description: format!(
                "{} of {} planned runs hit unsupported interpreter constructs{}",
                denominators.skipped_interpreter_errors,
                denominators.planned_runs,
                first_interpreter_error
                    .as_deref()
                    .map(|e| format!(" (first: {e})"))
                    .unwrap_or_default()
            ),
        });
    }
    if denominators.prehir_skipped_runs > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::Other,
            description: format!(
                "PreHIR could not evaluate {} of {} runs (HIR still checked against machine)",
                denominators.prehir_skipped_runs, denominators.planned_runs
            ),
        });
    }
    if denominators.unjustified_frame_runs > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::MemoryAlias,
            description: format!(
                "{} of {} planned run(s) had unjustified private-frame exclusion (returned/stored \
                 frame pointer, frame address with no known bounding object, SP delta, or \
                 boundary overlap)",
                denominators.unjustified_frame_runs, denominators.planned_runs
            ),
        });
    }
    if denominators.abi_violation_runs > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::Environment,
            description: format!(
                "{} of {} planned run(s) changed a callee-saved register across the return",
                denominators.abi_violation_runs, denominators.planned_runs
            ),
        });
    }
    if denominators.budget_stopped_runs > 0 {
        unresolved_effects.push(UnresolvedEffect {
            kind: UnresolvedEffectKind::PathBudget,
            description: format!(
                "stopped after {} run(s) that all exhausted a step budget; {} of {} planned \
                 run(s) were not attempted",
                denominators.attempted_runs,
                denominators.budget_stopped_runs,
                denominators.planned_runs
            ),
        });
    }
    debug_assert_eq!(
        denominators.consistency_error(),
        None,
        "ground-truth denominators must partition the attempted runs"
    );

    let outcome = if !divergences.is_empty() {
        VerifyOutcome::Diverged(divergences)
    } else if !suspects.is_empty() {
        VerifyOutcome::Suspect(suspects)
    } else if denominators.checked_runs == 0 && denominators.unknown_runs > 0 {
        let stopped = if denominators.budget_stopped_runs > 0 {
            format!(
                "; stopped early, {} of {} planned runs not attempted after every run \
                 exhausted a step budget",
                denominators.budget_stopped_runs, denominators.planned_runs
            )
        } else {
            String::new()
        };
        VerifyOutcome::Inconclusive {
            reason: format!(
                "no run could be decided (both sides read state nothing defined, frame exclusion was unjustified, a budget ran out, or the return width/call arguments were unresolved), in {} runs; first: {}{stopped}",
                denominators.unknown_runs,
                first_unknown.unwrap_or_default()
            ),
        }
    } else if denominators.checked_runs == 0 {
        if denominators.skipped_emulator_errors > 0 {
            VerifyOutcome::Unsupported(UnsupportedReason::Harness(
                first_emulator_error.unwrap_or_default(),
            ))
        } else {
            VerifyOutcome::Unsupported(UnsupportedReason::Interpreter(
                first_interpreter_error.unwrap_or_else(|| "no runs".to_string()),
            ))
        }
    } else if denominators.checked_runs < denominators.planned_runs {
        VerifyOutcome::Inconclusive {
            reason: format!(
                "partial sampled agreement: {} of {} planned runs checked ({} unknown, {} interpreter errors, {} emulator errors){}",
                denominators.checked_runs,
                denominators.planned_runs,
                denominators.unknown_runs,
                denominators.skipped_interpreter_errors,
                denominators.skipped_emulator_errors,
                first_unknown
                    .as_deref()
                    .map(|why| format!("; first unknown: {why}"))
                    .unwrap_or_default(),
            ),
        }
    } else if unextended_param && matches!(suite, RunSuiteKind::SyntheticPlan(_)) && !unextended_ran
    {
        // A short plan (`--runs` small) can end before any run leaves a
        // narrow argument's high bits as the caller had them; then nothing
        // here could tell a narrowed parameter from a real one.
        VerifyOutcome::Inconclusive {
            reason: format!(
                "the argument width is unresolved: the tree has a parameter narrower than 32 \
                 bits and none of the {} planned runs left its high bits unextended",
                denominators.planned_runs
            ),
        }
    } else {
        VerifyOutcome::Equivalent {
            checked: denominators.checked_runs,
        }
    };

    GroundTruthReport {
        outcome,
        policy,
        observation_scope,
        denominators,
        assumptions,
        unresolved_effects,
        witnesses,
    }
}

fn classify_run_admissibility(
    strict_native: bool,
    calls: &[ObservedCall],
    memory_audit: &MemoryAccessAudit,
    frame_audit: &FrameExclusionAudit,
    interp_used_synthetic: bool,
    machine_undefined_read: bool,
) -> (StateAdmissibility, Vec<String>) {
    let mut synthetic_reasons = Vec::new();
    if memory_audit.used_synthetic_memory() {
        synthetic_reasons.push(format!(
            "emulator accessed {} synthetic/unmapped page(s)",
            memory_audit.total_synthetic_pages
        ));
    }
    if interp_used_synthetic {
        synthetic_reasons.push(
            "run used bytes from the synthetic InitialState: lazy memory, or the seeded zeros \
             of the image's zero-initialized data"
                .to_string(),
        );
    }
    if !calls.is_empty() {
        synthetic_reasons.push(format!(
            "{} call(s) intercepted via deterministic CallStub",
            calls.len()
        ));
    }
    if !frame_audit.aliased_input_addrs.is_empty() {
        synthetic_reasons.push(format!(
            "input pointer(s) {:#x?} designate storage below the entry stack pointer, where no \
             live caller object can be natively",
            frame_audit.aliased_input_addrs
        ));
    }
    if machine_undefined_read {
        synthetic_reasons.push("machine read undefined private frame bytes".to_string());
    }

    if !synthetic_reasons.is_empty() {
        return (StateAdmissibility::SyntheticModel, synthetic_reasons);
    }
    let mut notes = vec![if strict_native {
        "strict native run: mapped pages only, no lazy memory, no call stubs, balanced SP/ABI"
            .to_string()
    } else {
        "run accessed mapped image/stack only with no stubbed calls or lazy unmapped pages"
            .to_string()
    }];
    if let FrameExclusionJustification::RequiresObjectBounds { count } = frame_audit.justification {
        notes.push(format!(
            "{count} private-frame pointer escape(s), each compared over its bounding object"
        ));
    }
    (StateAdmissibility::NativeAdmissible, notes)
}

/// An object whose extent is known: declared by an explicit case's caller
/// memory, or inferred by the decompiler (an addressed local where it placed
/// it).
#[derive(Debug, Clone, PartialEq, Eq)]
struct KnownObject {
    extent: std::ops::Range<u64>,
    declared: bool,
}

/// Frame storage an escaped frame address can reach, bounded by objects of
/// known extent.
#[derive(Debug, Default)]
struct EscapedFrameObservation {
    /// The full extent of every frame object an escaped address designates,
    /// directly or through pointers stored inside such an object. Both sides'
    /// final bytes there are compared.
    observable: Vec<KnownObject>,
    /// Escaped frame addresses no known object bounds. Their reach into the
    /// frame cannot be derived, so a run with any is not agreement.
    unbounded: Vec<String>,
    /// Escapes to a callee (or arriving as an input) bounded only by extents
    /// the decompiler inferred. The extent may be too small, so agreement
    /// needs the whole private frame to agree; see
    /// [`frame_wide_difference`].
    inferred_only: Vec<String>,
}

/// Bound every frame address in `audit`'s escapes by the objects in
/// `known_objects` that contain it (an interior pointer reaches the whole
/// object, negative offsets included; a one-past-the-end pointer reaches the
/// object it ends). Pointers the machine left inside a bounded object are
/// followed too: whoever receives the object receives them.
///
/// No fixed window is assumed after an address: without a known object the
/// address is reported unbounded instead.
fn bound_escaped_frame_objects(
    audit: &FrameExclusionAudit,
    known_objects: &[KnownObject],
    machine_all_writes: &BTreeMap<u64, u8>,
) -> EscapedFrameObservation {
    let spec = &audit.spec;
    let mut out = EscapedFrameObservation::default();
    let mut pending: Vec<(String, u64)> = audit
        .escaped_frame_pointers
        .iter()
        .map(|esc| {
            let how = match esc {
                EscapedFramePointer::Returned(_) => "returned",
                EscapedFramePointer::StoredExternally { .. } => "stored",
                EscapedFramePointer::PassedToCall { .. } => "callee-argument",
                EscapedFramePointer::AliasedInput { .. } => "input-argument",
            };
            (how.to_string(), esc.pointer())
        })
        .collect();
    let mut seen_pointers = BTreeSet::new();
    let mut seen_objects = BTreeSet::new();
    while let Some((how, ptr)) = pending.pop() {
        if !seen_pointers.insert(ptr) {
            continue;
        }
        let containing: Vec<&KnownObject> = known_objects
            .iter()
            .filter(|object| object.extent.contains(&ptr) || object.extent.end == ptr)
            .collect();
        if containing.is_empty() {
            out.unbounded.push(format!(
                "{how} frame address {ptr:#x} lies in no frame object of known extent"
            ));
            continue;
        }
        // Returned and stored escapes never count as agreement anyway.
        if how != "returned" && how != "stored" && !containing.iter().any(|o| o.declared) {
            out.inferred_only
                .push(format!("{how} frame address {ptr:#x}"));
        }
        for object in containing {
            let extent = &object.extent;
            if !seen_objects.insert((extent.start, extent.end)) {
                continue;
            }
            out.observable.push(object.clone());
            // Only pointers wholly inside the object: bytes past its end
            // belong to something else and only make up a spurious value.
            if extent.end - extent.start < spec.pointer_size {
                continue;
            }
            let last_start = extent.end - spec.pointer_size;
            for (&at, _) in machine_all_writes.range(extent.start..=last_start) {
                if let Some(target) = read_pointer(
                    machine_all_writes,
                    at,
                    spec.pointer_size as u8,
                    audit.endian,
                ) && spec.in_private_frame(target)
                    && !extent.contains(&target)
                {
                    pending.push((format!("held-in-object@{at:#x}"), target));
                }
            }
        }
    }
    out
}

/// The first private-frame byte whose final value differs between the tree
/// and the machine, either side's untouched bytes read from `baseline`.
fn frame_wide_difference(
    side: &str,
    spec: &FrameExclusionSpec,
    tree_writes: &BTreeMap<u64, u8>,
    machine_all_writes: &BTreeMap<u64, u8>,
    baseline: impl Fn(u64) -> Option<u8>,
) -> Option<String> {
    for region in [spec.private_below.clone(), spec.abi_home_space.clone()] {
        for (&addr, &value) in machine_all_writes.range(region.clone()) {
            if !spec.in_private_frame(addr) {
                continue;
            }
            let tree_value = tree_writes.get(&addr).copied().or_else(|| baseline(addr));
            if tree_value != Some(value) {
                return Some(format!(
                    "{side}: frame byte at {addr:#x} is {} in the tree, machine stored \
                     {value:#04x}",
                    tree_value.map_or("unmapped".to_string(), |v| format!("{v:#04x}"))
                ));
            }
        }
        for (&addr, &value) in tree_writes.range(region) {
            if !spec.in_private_frame(addr) || machine_all_writes.contains_key(&addr) {
                continue;
            }
            let machine_value = baseline(addr);
            if machine_value != Some(value) {
                return Some(format!(
                    "{side}: tree stored {value:#04x} at frame byte {addr:#x}, machine left {}",
                    machine_value.map_or("unmapped".to_string(), |v| format!("{v:#04x}"))
                ));
            }
        }
    }
    None
}

/// Contiguous runs of caller memory an explicit case declares: each is an
/// object whose extent the case states.
fn declared_objects(initial_memory: &[(u64, u8)]) -> Vec<std::ops::Range<u64>> {
    let addrs: BTreeSet<u64> = initial_memory.iter().map(|(addr, _)| *addr).collect();
    let mut out: Vec<std::ops::Range<u64>> = Vec::new();
    for addr in addrs {
        match out.last_mut() {
            Some(run) if run.end == addr => run.end = addr.saturating_add(1),
            _ => out.push(addr..addr.saturating_add(1)),
        }
    }
    out
}

fn observable_tree_writes(spec: &FrameExclusionSpec, run: &InterpRun) -> BTreeMap<u64, u8> {
    run.writes
        .iter()
        .filter(|(addr, _)| !spec.is_excluded(**addr))
        .map(|(addr, val)| (*addr, *val))
        .collect()
}

/// Compare both sides' final bytes over every escaped frame object.
///
/// A byte the tree stored that differs from the machine's is a divergence:
/// the decompiled program writes its own object, whose address escaped,
/// differently. A byte only the machine stored is a divergence when the
/// object's extent was declared by the caller; inside an extent the
/// decompiler inferred it may equally be machine-private state (a saved
/// register, a spill) the inferred extent over-covers, so it is recorded in
/// `unknown` and the run cannot count as agreement.
fn compare_escaped_objects(
    side: &str,
    tree_writes: &BTreeMap<u64, u8>,
    machine_all_writes: &BTreeMap<u64, u8>,
    objects: &[KnownObject],
    baseline: impl Fn(u64) -> Option<u8>,
    unknown: &mut Vec<String>,
) -> Option<String> {
    let declared = |addr: u64| {
        objects
            .iter()
            .any(|object| object.declared && object.extent.contains(&addr))
    };
    let mut reported_machine_only = false;
    for object in objects {
        let range = object.extent.clone();
        for (&addr, &value) in machine_all_writes.range(range.clone()) {
            match tree_writes.get(&addr) {
                Some(&tree_value) if tree_value != value => {
                    return Some(format!(
                        "{side}: escaped frame object byte at {addr:#x} is {tree_value:#04x} in \
                         the tree, machine stored {value:#04x}"
                    ));
                }
                Some(_) => {}
                None => {
                    let untouched = baseline(addr);
                    if untouched == Some(value) {
                        continue;
                    }
                    let msg = format!(
                        "{side}: escaped frame object byte at {addr:#x}: machine stored \
                         {value:#04x}, the tree left it {}",
                        untouched.map_or("unmapped".to_string(), |v| format!("{v:#04x}"))
                    );
                    if declared(addr) {
                        return Some(msg);
                    }
                    if !reported_machine_only {
                        reported_machine_only = true;
                        unknown.push(format!(
                            "{msg} (a dropped store, or machine-private state inside the \
                             object's inferred extent)"
                        ));
                    }
                }
            }
        }
        for (&addr, &value) in tree_writes.range(range) {
            if machine_all_writes.contains_key(&addr) {
                continue;
            }
            let untouched = baseline(addr);
            if untouched != Some(value) {
                return Some(format!(
                    "{side}: tree stored {value:#04x} in escaped frame object at {addr:#x}, \
                     machine left {}",
                    untouched.map_or("unmapped".to_string(), |v| format!("{v:#04x}"))
                ));
            }
        }
    }
    None
}

/// Why a register-only call observation cannot establish argument agreement.
fn unobserved_call_arguments(
    side: &str,
    calls: &[CallEvent],
    machine: &[ObservedCall],
) -> Option<String> {
    for (n, (call, observed)) in calls.iter().zip(machine).enumerate() {
        if observed.args.is_empty() || call.args.len() > observed.args.len() {
            return Some(format!(
                "{side}: call #{n} ({}) at {:#x} has unobserved stack arguments \
                 ({} tree arguments, {} observed argument registers); call arity and stack values are unresolved",
                call.target,
                observed.site,
                call.args.len(),
                observed.args.len(),
            ));
        }
    }
    None
}

/// The first way `calls` (what one tree did) differs from `machine`'s, or
/// `None`. Both sides stop at a call that does not return, so the sequences
/// are compared whole.
///
/// An argument that differs at a call whose callee is not in `declared` is
/// not a difference by itself: the decompiler recovered that prototype, and
/// it may be the prototype that is wrong. The first such one goes to
/// `suspect`, and the comparison goes on.
fn compare_calls(
    side: &str,
    calls: &[CallEvent],
    machine: &[ObservedCall],
    declared: &BTreeSet<String>,
    suspect: &mut Option<String>,
) -> Option<String> {
    for (n, observed) in machine.iter().enumerate() {
        let Some(call) = calls.get(n) else {
            return Some(format!(
                "{side}: machine call #{n} at {:#x} is missing from the tree",
                observed.site
            ));
        };
        if call.site.is_some_and(|site| site != observed.site) {
            return Some(format!(
                "{side}: call #{n} is {} at {:#x}, machine called at {:#x}",
                call.target,
                call.site.unwrap_or_default(),
                observed.site
            ));
        }
        for (i, (value, bits)) in call.args.iter().zip(&call.arg_bits).enumerate() {
            let Some(raw) = observed.args.get(i) else {
                break;
            };
            let bits = (*bits).clamp(1, 64);
            if !argument_matches(*value, bits, *raw) {
                let difference = format!(
                    "{side}: call #{n} ({}) argument {i} is {:#x}, machine passed {:#x}",
                    call.target,
                    mask_to_width(*value as u64, bits),
                    mask_to_width(*raw, bits)
                );
                if declared.contains(&call.target) {
                    return Some(difference);
                }
                suspect.get_or_insert(difference);
            }
        }
    }
    if calls.len() > machine.len() {
        let extra = &calls[machine.len()];
        return Some(format!(
            "{side}: tree calls {} ({} calls) where the machine made {}",
            extra.target,
            calls.len(),
            machine.len()
        ));
    }
    None
}

/// Whether the tree's argument `value` (declared `bits` wide) is what the
/// machine passed in a register holding `raw`.
///
/// Compared at the tree's width, with one allowance: a 32-bit value the
/// machine wrote with a 32-bit move has its upper half zeroed, while the tree
/// may carry the same int sign- or zero-extended to 64 bits. A callee taking
/// an `int` sees the same argument either way, and without its prototype the
/// two cannot be told apart, so that pair is not called a difference.
fn argument_matches(value: i64, bits: u32, raw: u64) -> bool {
    if mask_to_width(value as u64, bits) == mask_to_width(raw, bits) {
        return true;
    }
    let low = value as u64 & 0xffff_ffff;
    bits > 32
        && raw >> 32 == 0
        && raw == low
        && (value as u64 == low || value == i64::from(low as u32 as i32))
}

/// The first byte stored differently, or `None`. A byte one side stored and
/// the other did not is compared against what the other holds there.
fn compare_writes(
    side: &str,
    tree: &BTreeMap<u64, u8>,
    machine: &BTreeMap<u64, u8>,
    placed: &HashMap<u64, u8>,
    baseline: impl Fn(u64) -> Option<u8>,
) -> Option<String> {
    let untouched = |addr: u64| placed.get(&addr).copied().or_else(|| baseline(addr));
    for (addr, value) in machine {
        let tree_value = tree.get(addr).copied().or_else(|| untouched(*addr));
        if tree_value != Some(*value) {
            return Some(format!(
                "{side}: byte at {addr:#x} is {} in the tree, machine stored {value:#04x}",
                tree_value.map_or("unmapped".to_string(), |v| format!("{v:#04x}"))
            ));
        }
    }
    for (addr, value) in tree {
        if machine.contains_key(addr) {
            continue;
        }
        let machine_value = untouched(*addr);
        if machine_value != Some(*value) {
            return Some(format!(
                "{side}: tree stored {value:#04x} at {addr:#x}, machine left {}",
                machine_value.map_or("unmapped".to_string(), |v| format!("{v:#04x}"))
            ));
        }
    }
    None
}

/// The longest run of bytes a stub writes from one argument.
const MAX_STUB_OBJECT: u64 = 256;

/// How far past an argument that points at no known object a stub writes.
const STUB_WINDOW: u64 = 16;

/// Bytes a value of `ty` occupies, when its declaration says.
fn type_bytes(ty: &NirType) -> Option<u64> {
    match ty {
        NirType::Aggregate { size, .. } => Some(u64::from(*size)),
        NirType::Unknown => None,
        other => Some(u64::from(width_of(other).div_ceil(8))),
    }
}

/// What a stand-in for a callee writes, the same on both sides of a check.
///
/// A callee may write the image's writable data and the memory it was given
/// pointers to. So each call rewrites every printed global in writable data,
/// the object an argument points at when the tree knows it (a local whose
/// address is passed, a global), and a small window behind an argument that
/// points elsewhere outside the image, the frame and thread-local storage.
/// Never the frame beyond a known object: the function's other locals live
/// there, and a callee writing them would be a broken program, not a model
/// of one. Never the thread block: the stack canary is there.
///
/// A value the decompiled code keeps from before a call that the machine
/// reloads after it then differs.
struct CallEffects<'a> {
    state: &'a InitialState,
    objects: &'a BTreeMap<u64, u64>,
    frame: &'a std::ops::Range<u64>,
    tls: Option<&'a std::ops::Range<u64>>,
    grounding: &'a Grounding,
}

impl CallEffects<'_> {
    fn off_limits(&self, addr: u64) -> bool {
        self.frame.contains(&addr)
            || self.tls.is_some_and(|tls| tls.contains(&addr))
            || self.grounding.image.iter().any(|r| r.contains(&addr))
    }

    fn writes(&self, n: usize, args: &[u64]) -> Vec<(u64, u8)> {
        let mut out = Vec::new();
        let mut write = |addr: u64| out.push((addr, self.state.call_memory_byte(n, addr)));
        for (name, addr) in &self.grounding.globals {
            let writable = self.grounding.writable.iter().any(|r| r.contains(addr));
            if let (true, Some(size)) = (
                writable,
                self.grounding.global_types.get(name).and_then(type_bytes),
            ) {
                (0..size.min(MAX_STUB_OBJECT)).for_each(|i| write(addr.wrapping_add(i)));
            }
        }
        for &arg in args {
            if let Some(&size) = self.objects.get(&arg) {
                let in_image = self.grounding.image.iter().any(|r| r.contains(&arg));
                let writable = self.grounding.writable.iter().any(|r| r.contains(&arg));
                if !in_image || writable {
                    (0..size.min(MAX_STUB_OBJECT)).for_each(|i| write(arg.wrapping_add(i)));
                }
                continue;
            }
            for i in 0..STUB_WINDOW {
                let addr = arg.wrapping_add(i);
                if self.off_limits(addr) {
                    break;
                }
                write(addr);
            }
        }
        out
    }
}

/// The locals of a tree that live in the machine's frame: those whose address
/// it takes and, when a pointer derived from one can reach the slots beside it
/// (`&local_18 + i * 4`), every declared local with a placed slot. A pointer
/// into the frame reads and writes the same bytes the tree's other names stand
/// for, so none of them can be a private variable.
fn frame_resident_locals<'a>(
    mut addressed: Vec<String>,
    pointers_reach_frame: bool,
    declared: impl Iterator<Item = &'a str>,
    slots: &BTreeMap<String, i64>,
) -> Vec<String> {
    if pointers_reach_frame {
        for name in declared {
            if slots.contains_key(name) && !addressed.iter().any(|a| a == name) {
                addressed.push(name.to_string());
            }
        }
    }
    addressed
}

/// The placed frame slot of each of `names` that has one.
fn frame_slots_of(names: Vec<String>, slots: &BTreeMap<String, i64>) -> Vec<(String, i64)> {
    names
        .into_iter()
        .filter_map(|name| {
            let offset = *slots.get(&name)?;
            Some((name, offset))
        })
        .collect()
}

/// The offset from the canonical frame address of each local in
/// `addressed`, as the decompiler placed its stack slot; or why one of them
/// has no place in the frame.
fn frame_offsets(
    addressed: &[String],
    slots: &BTreeMap<String, i64>,
) -> Result<Vec<(String, i64)>, String> {
    addressed
        .iter()
        .map(|name| {
            slots
                .get(name)
                .map(|offset| (name.clone(), *offset))
                .ok_or_else(|| {
                    format!("the address of '{name}' is taken, and it has no placed stack slot")
                })
        })
        .collect()
}

/// Slots past this are not a parameter list the decompiler means; such a
/// tree is checked with its parameters in order.
const MAX_PARAM_SLOT: usize = 16;

/// The argument slot (0-based: registers, then stack words) each parameter
/// of `params` arrives in. A tree that drops a parameter its body never
/// reads keeps the rest where the ABI put them: `f(param_1, param_3)` reads
/// its second parameter from the third slot, not the second. The slot is
/// the binding's `ParamIndex` origin, else the 1-based slot the decompiler
/// names it after (`param_3`); a list where either is missing or repeats,
/// or reaches past [`MAX_PARAM_SLOT`], is taken in order.
fn param_slots<'a>(
    params: impl ExactSizeIterator<Item = (&'a str, Option<NirBindingOrigin>)>,
) -> Vec<usize> {
    let count = params.len();
    let slot_of = |(name, origin): (&str, Option<NirBindingOrigin>)| match origin {
        Some(NirBindingOrigin::ParamIndex(i)) => Some(i),
        _ => name
            .strip_prefix("param_")
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|n| n.checked_sub(1)),
    };
    let slots: Option<Vec<usize>> = params.map(slot_of).collect();
    let mut seen = [false; MAX_PARAM_SLOT];
    match slots {
        Some(slots)
            if slots.iter().all(|&slot| {
                seen.get_mut(slot)
                    .is_some_and(|used| !std::mem::replace(used, true))
            }) =>
        {
            slots
        }
        _ => (0..count).collect(),
    }
}

/// The register word `raw` as a tree parameter of type `ty` receives it, by
/// C conversion: an integer is truncated to its width; a `bool` is the byte
/// the ABI gives it (a byte compared with zero, as a callee that tests the
/// whole byte does), so a byte the caller left at 2..255 is true.
fn tree_argument(raw: u64, ty: &NirType) -> i64 {
    match ty {
        NirType::Bool => i64::from(raw & 0xff != 0),
        _ => normalize(raw as i64, ty),
    }
}

/// What the suite held before a run that handed the machine unextended
/// narrow arguments, to withdraw that run's difference if it ends in one.
struct UnextendedRun {
    denominators: GroundTruthDenominators,
    divergences: usize,
    witnesses: usize,
}

/// A run whose narrow arguments carried unextended high bits ends in a
/// difference: a tree that wrongly narrows a parameter the machine reads
/// whole, and a callee that is right but relies on the caller extending a
/// narrow argument to 32 bits (an x86-64 and AArch64 convention some
/// toolchains assume, the ABI document does not promise), look the same.
/// The difference is not called a divergence and the run is unresolved, so
/// the function cannot be Equivalent on the strength of the extended runs
/// alone. The runs that extend the arguments still decide Diverged.
fn demote_unextended_run(
    pending: UnextendedRun,
    divergences: &mut Vec<Divergence>,
    witnesses: &mut [ConcreteWitness],
    denominators: &mut GroundTruthDenominators,
    first_unknown: &mut Option<String>,
) {
    if divergences.len() == pending.divergences {
        return;
    }
    let why = divergences
        .get(pending.divergences)
        .and_then(|d| d.detail.clone())
        .unwrap_or_else(|| "the return value differed".to_string());
    let msg = format!(
        "with the high bits of a narrow argument left as the caller had them the machine and \
         the tree differ ({why}); a tree that narrows a parameter the machine reads whole and a \
         callee that relies on the caller's 32-bit extension are indistinguishable, so the \
         argument width is unresolved"
    );
    divergences.truncate(pending.divergences);
    *denominators = pending.denominators;
    denominators.unknown_runs += 1;
    first_unknown.get_or_insert_with(|| msg.clone());
    for witness in witnesses.iter_mut().skip(pending.witnesses) {
        if matches!(
            witness.kind,
            WitnessKind::Divergence | WitnessKind::AsymmetricFault
        ) {
            witness.kind = WitnessKind::Unknown;
            witness.initial_state.admissibility = StateAdmissibility::Unknown;
            witness.initial_state.admissibility_reasons = vec![msg.clone()];
            witness.detail = Some(msg.clone());
        }
    }
}

/// Whether the return register `raw` holds a value the tree's `return_bits`
/// width covers, as a caller that reads only that many bits sees it: the bits
/// above the result are all zero or all copies of the result's top bit.
///
/// The tree's declared width decides what the comparison reads, so a tree
/// that wrongly narrows a 64-bit return to `int` would otherwise agree with
/// every run: both sides are masked to 32 bits before they are compared.
/// Garbage above the result is legitimate for a genuine `int` function (it
/// is the caller's input left in the register), so it cannot be a divergence
/// either; it makes the width undecided instead.
///
/// Only a result of at least 32 bits is checked: a 32-bit write defines the
/// whole low half of the register, but a narrower result (`setcc %al`,
/// `movb`) may be written alone and leaves the rest as the caller had it, so
/// nothing can be said about those bits. A tree at least as wide as the slot
/// has nothing above to read.
fn return_register_extends_cleanly(raw: u64, return_bits: u32, slot_bits: u32) -> bool {
    if return_bits < 32 || slot_bits <= return_bits || slot_bits > 64 {
        return true;
    }
    let slot_mask = if slot_bits == 64 {
        u64::MAX
    } else {
        (1u64 << slot_bits) - 1
    };
    let above = (raw & slot_mask) >> return_bits;
    let all_ones = (1u64 << (slot_bits - return_bits)) - 1;
    let sign = (raw >> (return_bits - 1)) & 1;
    above == 0 || (sign == 1 && above == all_ones)
}

/// Truncate `raw` to its low `bits` bits (unsigned) before handing off to
/// [`normalize`] for sign-extension per the function's declared return
/// type -- the emulator's return register can carry garbage in the high
/// bits above the function's actual declared return width.
fn mask_to_width(raw: u64, bits: u32) -> i64 {
    if bits >= 64 {
        raw as i64
    } else {
        (raw & ((1u64 << bits) - 1)) as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audit_with(escaped: Vec<EscapedFramePointer>) -> FrameExclusionAudit {
        let spec = FrameExclusionSpec::from_abi(0x7fff_0000, 8, false, 8, 6, &[]);
        FrameExclusionAudit {
            spec,
            endian: fission_emulator::arch::Endianness::Little,
            excluded_write_bytes: 0,
            caller_stack_write_addrs: Vec::new(),
            aliased_input_addrs: Vec::new(),
            escaped_frame_pointers: escaped,
            boundary_overlaps: Vec::new(),
            sp_delta: Some(0),
            clobbered_callee_saved: Vec::new(),
            justification: FrameExclusionJustification::JustifiedPrivateFrame,
        }
    }

    fn inferred(extent: std::ops::Range<u64>) -> KnownObject {
        KnownObject {
            extent,
            declared: false,
        }
    }

    #[test]
    fn escaped_interior_pointer_reaches_the_whole_object_both_directions() {
        let entry = 0x7fff_0000u64;
        let object = inferred(entry - 0x200..entry - 0x100);
        let audit = audit_with(vec![EscapedFramePointer::Returned(entry - 0x180)]);
        let obs =
            bound_escaped_frame_objects(&audit, std::slice::from_ref(&object), &BTreeMap::new());
        assert_eq!(obs.observable, vec![object]);
        assert!(obs.unbounded.is_empty());
    }

    #[test]
    fn one_past_the_end_pointer_reaches_the_object_it_ends() {
        let entry = 0x7fff_0000u64;
        let object = inferred(entry - 0x40..entry - 0x20);
        let audit = audit_with(vec![EscapedFramePointer::PassedToCall {
            call_index: 0,
            site: 0x1000,
            ptr: object.extent.end,
        }]);
        let obs =
            bound_escaped_frame_objects(&audit, std::slice::from_ref(&object), &BTreeMap::new());
        assert_eq!(obs.observable, vec![object]);
    }

    #[test]
    fn overlapping_objects_are_all_observable() {
        let entry = 0x7fff_0000u64;
        let wide = inferred(entry - 0x100..entry - 0x80);
        let narrow = inferred(entry - 0xc0..entry - 0xb8);
        let audit = audit_with(vec![EscapedFramePointer::Returned(entry - 0xbc)]);
        let obs =
            bound_escaped_frame_objects(&audit, &[wide.clone(), narrow.clone()], &BTreeMap::new());
        assert_eq!(obs.observable.len(), 2);
        assert!(obs.observable.contains(&wide) && obs.observable.contains(&narrow));
    }

    #[test]
    fn escaped_address_outside_known_objects_is_unbounded_not_windowed() {
        let entry = 0x7fff_0000u64;
        let audit = audit_with(vec![EscapedFramePointer::StoredExternally {
            at: 0x60_0000,
            target: entry - 0x300,
        }]);
        let obs = bound_escaped_frame_objects(
            &audit,
            &[inferred(entry - 0x40..entry - 0x20)],
            &BTreeMap::new(),
        );
        assert!(obs.observable.is_empty());
        assert_eq!(obs.unbounded.len(), 1);
    }

    #[test]
    fn frame_pointer_held_in_an_escaped_object_is_followed() {
        let entry = 0x7fff_0000u64;
        let outer = inferred(entry - 0x40..entry - 0x20);
        let inner = inferred(entry - 0x100..entry - 0xc0);
        let held = entry - 0xf0;
        let writes: BTreeMap<u64, u8> = held
            .to_le_bytes()
            .iter()
            .enumerate()
            .map(|(i, b)| (outer.extent.start + i as u64, *b))
            .collect();
        let audit = audit_with(vec![EscapedFramePointer::PassedToCall {
            call_index: 0,
            site: 0x1000,
            ptr: outer.extent.start,
        }]);
        let obs = bound_escaped_frame_objects(&audit, &[outer.clone(), inner.clone()], &writes);
        assert!(obs.observable.contains(&outer) && obs.observable.contains(&inner));
        // An unbounded pointer held inside the object is reported, not ignored.
        let obs = bound_escaped_frame_objects(&audit, std::slice::from_ref(&outer), &writes);
        assert_eq!(obs.unbounded.len(), 1, "{obs:?}");
    }

    #[test]
    fn escaped_object_differences_by_provenance() {
        let base = 0x7fff_0000u64 - 0x40;
        let machine: BTreeMap<u64, u8> = [(base, 0x2a)].into_iter().collect();
        let zero = |_: u64| Some(0u8);
        // Machine-only store in an inferred extent: unknown, not a divergence.
        let mut unknown = Vec::new();
        let objects = [inferred(base..base + 8)];
        assert_eq!(
            compare_escaped_objects(
                "hir",
                &BTreeMap::new(),
                &machine,
                &objects,
                zero,
                &mut unknown
            ),
            None
        );
        assert_eq!(unknown.len(), 1);
        // Machine-only store in a declared caller object: divergence.
        let mut unknown = Vec::new();
        let declared = [KnownObject {
            extent: base..base + 8,
            declared: true,
        }];
        assert!(
            compare_escaped_objects(
                "hir",
                &BTreeMap::new(),
                &machine,
                &declared,
                zero,
                &mut unknown
            )
            .is_some()
        );
        // Tree stored a different value: divergence even in an inferred extent.
        let tree: BTreeMap<u64, u8> = [(base, 0x2b)].into_iter().collect();
        assert!(
            compare_escaped_objects("hir", &tree, &machine, &objects, zero, &mut Vec::new())
                .is_some()
        );
        // Tree stored where the machine left the byte: divergence.
        let tree: BTreeMap<u64, u8> = [(base + 4, 0x01)].into_iter().collect();
        assert!(
            compare_escaped_objects(
                "hir",
                &tree,
                &BTreeMap::new(),
                &objects,
                zero,
                &mut Vec::new()
            )
            .is_some()
        );
        // Agreement.
        let mut unknown = Vec::new();
        assert_eq!(
            compare_escaped_objects("hir", &machine, &machine, &objects, zero, &mut unknown),
            None
        );
        assert!(unknown.is_empty());
    }

    #[test]
    fn frame_wide_difference_sees_bytes_past_an_inferred_extent() {
        let spec = FrameExclusionSpec::from_abi(0x7fff_0000, 8, false, 8, 6, &[]);
        let zero = |_: u64| Some(0u8);
        let past = spec.entry_sp - 0x40;
        let machine: BTreeMap<u64, u8> = [(past, 0x2a)].into_iter().collect();
        assert!(frame_wide_difference("hir", &spec, &BTreeMap::new(), &machine, zero).is_some());
        assert_eq!(
            frame_wide_difference("hir", &spec, &machine, &machine, zero),
            None
        );
        // Bytes above the private frame are not part of this check.
        let caller: BTreeMap<u64, u8> = [(spec.entry_sp + 0x10, 1)].into_iter().collect();
        assert_eq!(
            frame_wide_difference("hir", &spec, &BTreeMap::new(), &caller, zero),
            None
        );
    }

    #[test]
    fn callee_escape_bounded_only_by_inferred_extent_is_flagged() {
        let entry = 0x7fff_0000u64;
        let object = inferred(entry - 0x40..entry - 0x20);
        let audit = audit_with(vec![EscapedFramePointer::PassedToCall {
            call_index: 0,
            site: 0x1000,
            ptr: object.extent.start,
        }]);
        let obs =
            bound_escaped_frame_objects(&audit, std::slice::from_ref(&object), &BTreeMap::new());
        assert_eq!(obs.inferred_only.len(), 1);
        let declared = KnownObject {
            extent: object.extent.clone(),
            declared: true,
        };
        let obs = bound_escaped_frame_objects(&audit, &[declared], &BTreeMap::new());
        assert!(obs.inferred_only.is_empty());
    }

    #[test]
    fn declared_case_memory_forms_contiguous_objects() {
        let mem = [(0x10, 0u8), (0x11, 0), (0x13, 0), (0x12, 0), (0x20, 0)];
        assert_eq!(declared_objects(&mem), vec![0x10..0x14, 0x20..0x21]);
    }

    #[test]
    fn a_return_register_is_clean_when_its_high_half_is_zero_or_the_sign_extension() {
        let clean = |raw, bits, slot| return_register_extends_cleanly(raw, bits, slot);
        assert!(clean(0x0000_0000_8000_0005, 32, 64));
        assert!(clean(0xffff_ffff_8000_0005, 32, 64), "sign extension");
        assert!(clean(0x0000_0000_0000_0005, 8, 64));
        // The 64-bit argument handed back whole: neither extension.
        assert!(!clean(0x0000_0001_0000_0005, 32, 64));
        assert!(
            !clean(0xffff_ffff_0000_0005, 32, 64),
            "ones above a clear sign bit"
        );
        assert!(!clean(0x8000_0000_0000_0005, 32, 64));
        // A byte or halfword result may be written alone (`setcc %al`): not checked.
        assert!(clean(0x0000_0001_1234_5605, 8, 64));
        assert!(clean(0xffff_ffff_0000_0001, 1, 64));
        // A tree as wide as the register, or a 32-bit register, has no high half.
        assert!(clean(0x0000_0001_0000_0005, 64, 64));
        assert!(clean(0x8000_0005, 32, 32));
    }

    #[test]
    fn denominator_consistency_flags_an_uncounted_divergence() {
        let ok = GroundTruthDenominators {
            planned_runs: 2,
            attempted_runs: 2,
            checked_runs: 1,
            diverged_runs: 1,
            unknown_runs: 1,
            abi_violation_runs: 1,
            ..GroundTruthDenominators::default()
        };
        assert_eq!(ok.consistency_error(), None);
        let missing = GroundTruthDenominators {
            diverged_runs: 0,
            ..ok
        };
        assert!(missing.consistency_error().is_some());
    }

    #[test]
    fn a_budget_stop_must_account_for_every_planned_run() {
        let stopped = GroundTruthDenominators {
            planned_runs: 256,
            attempted_runs: 64,
            unknown_runs: 64,
            budget_stopped_runs: 192,
            ..GroundTruthDenominators::default()
        };
        assert_eq!(stopped.consistency_error(), None);
        // Runs neither attempted nor reported as stopped.
        let lost = GroundTruthDenominators {
            budget_stopped_runs: 100,
            ..stopped
        };
        assert!(lost.consistency_error().is_some());
        // A stop is only for suites where nothing was checked.
        let checked = GroundTruthDenominators {
            checked_runs: 1,
            agreed_runs: 1,
            synthetic_model_runs: 1,
            unknown_runs: 63,
            ..stopped
        };
        assert!(checked.consistency_error().is_some());
    }

    #[test]
    fn budgets_and_unmodeled_divide_traps_are_not_comparable() {
        use TerminationKind as T;
        assert!(unknown_termination_reason(&T::HitBudget, &T::Returned).is_some());
        assert!(unknown_termination_reason(&T::Returned, &T::HitBudget).is_some());
        assert!(
            unknown_termination_reason(&T::Returned, &T::Trap("interp: division by zero".into()))
                .is_some()
        );
        assert!(
            unknown_termination_reason(
                &T::Returned,
                &T::Trap("interp: load from unmapped address 0x0".into())
            )
            .is_none()
        );
        assert!(unknown_termination_reason(&T::ProcessExited, &T::Returned).is_none());
        assert!(unknown_termination_reason(&T::Fault("x".into()), &T::Trap("y".into())).is_some());
    }

    fn slots_of(params: &[(&str, Option<NirBindingOrigin>)]) -> Vec<usize> {
        param_slots(params.iter().copied())
    }

    #[test]
    fn a_dropped_parameter_leaves_the_rest_in_their_slots() {
        assert_eq!(slots_of(&[("param_1", None), ("param_3", None)]), [0, 2]);
        assert_eq!(
            slots_of(&[
                ("fd", Some(NirBindingOrigin::ParamIndex(1))),
                ("param_4", None)
            ]),
            [1, 3]
        );
        // Explicit ABI slots survive changes in the declaration's order.
        assert_eq!(
            slots_of(&[
                ("second", Some(NirBindingOrigin::ParamIndex(1))),
                ("first", Some(NirBindingOrigin::ParamIndex(0))),
            ]),
            [1, 0]
        );
        assert_eq!(slots_of(&[("param_3", None), ("param_1", None)]), [2, 0]);
        // Missing, duplicate and out-of-range evidence uses the positional fallback.
        assert_eq!(slots_of(&[("argc", None), ("argv", None)]), [0, 1]);
        assert_eq!(slots_of(&[("param_3", None), ("param_3", None)]), [0, 1]);
        assert_eq!(slots_of(&[("param_40", None)]), [0]);
    }

    /// `compare_calls` with every callee's prototype declared: an argument
    /// difference is a difference.
    fn declared_compare(calls: &[CallEvent], machine: &[ObservedCall]) -> Option<String> {
        let declared = calls.iter().map(|c| c.target.clone()).collect();
        compare_calls("hir", calls, machine, &declared, &mut None)
    }

    /// At a call whose prototype was recovered, a differing argument is a
    /// suspect and the rest of the sequence is still compared: a call that is
    /// missing afterwards is a difference outright.
    #[test]
    fn an_argument_at_a_recovered_prototype_is_a_suspect() {
        let tree = [event(0x10, &[1]), event(0x20, &[2])];
        let mut suspect = None;
        let none = BTreeSet::new();
        assert_eq!(
            compare_calls(
                "hir",
                &tree,
                &[observed(0x10, &[9]), observed(0x20, &[2])],
                &none,
                &mut suspect
            ),
            None
        );
        assert!(suspect.is_some_and(|s| s.contains("argument 0")));
        let mut suspect = None;
        assert!(
            compare_calls(
                "hir",
                &tree[..1],
                &[observed(0x10, &[9]), observed(0x20, &[2])],
                &none,
                &mut suspect
            )
            .is_some_and(|d| d.contains("missing from the tree"))
        );
    }

    fn event(site: u64, args: &[i64]) -> CallEvent {
        CallEvent {
            site: Some(site),
            target: format!("sub_{site:x}"),
            args: args.to_vec(),
            arg_bits: vec![32; args.len()],
        }
    }

    fn observed(site: u64, args: &[u64]) -> ObservedCall {
        ObservedCall {
            site,
            args: args.to_vec(),
        }
    }

    #[test]
    fn stack_arguments_are_not_a_successful_register_only_comparison() {
        // i386: no argument registers, even if the tree dropped every arg.
        for args in [&[7_i64, 8][..], &[][..]] {
            let tree = [event(0x10, args)];
            let machine = [observed(0x10, &[])];
            assert_eq!(declared_compare(&tree, &machine), None);
            assert!(
                unobserved_call_arguments("hir", &tree, &machine)
                    .is_some_and(|reason| reason.contains("unobserved stack arguments"))
            );
        }

        // Win64: a fifth tree argument is unresolved despite four matches.
        let tree = [event(0x10, &[1, 2, 3, 4, 5])];
        let machine = [observed(0x10, &[1, 2, 3, 4])];
        assert_eq!(declared_compare(&tree, &machine), None);
        assert!(unobserved_call_arguments("hir", &tree, &machine).is_some());

        let register_only = [event(0x10, &[1, 2, 3, 4])];
        assert_eq!(
            unobserved_call_arguments("hir", &register_only, &machine),
            None
        );
        assert_eq!(unobserved_call_arguments("hir", &[], &[]), None);
        assert!(declared_compare(&tree, &[observed(0x10, &[9, 2, 3, 4])]).is_some());
    }

    #[test]
    fn matching_calls_agree_and_register_garbage_above_the_width_is_ignored() {
        let tree = [event(0x10, &[5, -1])];
        let machine = [observed(0x10, &[0xdead_0000_0005, 0xffff_ffff, 0x77])];
        assert_eq!(declared_compare(&tree, &machine), None);
    }

    #[test]
    fn a_32_bit_argument_extended_to_64_by_the_tree_is_the_same_argument() {
        // `read(-1, ..)`: the tree's int argument sign-extended, the machine's
        // `mov edi, -1` zero-extended.
        let tree = [CallEvent {
            arg_bits: vec![64],
            ..event(0x10, &[-1])
        }];
        assert_eq!(
            declared_compare(&tree, &[observed(0x10, &[0xffff_ffff])]),
            None
        );
        // A different low half is still a different argument, and a 64-bit
        // value the machine really passed in full is compared in full.
        assert!(declared_compare(&tree, &[observed(0x10, &[0xffff_fffe])]).is_some());
        let wide = [CallEvent {
            arg_bits: vec![64],
            ..event(0x10, &[0x1_0000_0001])
        }];
        assert!(declared_compare(&wide, &[observed(0x10, &[0x1])]).is_some());
    }

    #[test]
    fn a_call_the_tree_dropped_or_an_argument_it_changed_is_reported() {
        let machine = [observed(0x10, &[5]), observed(0x20, &[6])];
        let dropped = [event(0x10, &[5])];
        assert!(
            declared_compare(&dropped, &machine)
                .unwrap()
                .contains("missing")
        );
        let changed = [event(0x10, &[5]), event(0x20, &[7])];
        assert!(
            declared_compare(&changed, &machine)
                .unwrap()
                .contains("argument 0")
        );
        let extra = [event(0x10, &[5]), event(0x20, &[6]), event(0x30, &[1])];
        assert!(declared_compare(&extra, &machine).is_some());
    }

    #[test]
    fn a_store_the_tree_dropped_or_invented_is_reported() {
        let baseline = |addr: u64| (addr < 0x2000).then_some(0u8);
        let machine: BTreeMap<u64, u8> = [(0x1000, 7)].into_iter().collect();
        let same: BTreeMap<u64, u8> = [(0x1000, 7)].into_iter().collect();
        assert_eq!(
            compare_writes("hir", &same, &machine, &HashMap::new(), baseline),
            None
        );
        let dropped = BTreeMap::new();
        assert!(compare_writes("hir", &dropped, &machine, &HashMap::new(), baseline).is_some());
        let invented: BTreeMap<u64, u8> = [(0x1000, 7), (0x1004, 1)].into_iter().collect();
        assert!(compare_writes("hir", &invented, &machine, &HashMap::new(), baseline).is_some());
        // Storing the value already there is no difference.
        let redundant: BTreeMap<u64, u8> = [(0x1000, 7), (0x1004, 0)].into_iter().collect();
        assert_eq!(
            compare_writes("hir", &redundant, &machine, &HashMap::new(), baseline),
            None
        );
    }

    #[test]
    fn ground_truth_report_projects_to_trace_validated_never_proven() {
        let foundation = FoundationIdentity {
            model_version: 1,
            function_address: 0x1000,
            block_count: 1,
            op_count: 2,
            digest: 0x1234,
        };
        let report = GroundTruthReport {
            outcome: VerifyOutcome::Equivalent { checked: 16 },
            policy: InitialStatePolicy::synthetic_default(),
            observation_scope: ConcreteObservationScope::for_function(32, true),
            denominators: GroundTruthDenominators {
                planned_runs: 16,
                attempted_runs: 16,
                checked_runs: 16,
                agreed_runs: 16,
                synthetic_model_runs: 12,
                native_admissible_runs: 4,
                ..GroundTruthDenominators::default()
            },
            assumptions: build_report_assumptions(
                &InitialStatePolicy::synthetic_default(),
                &Grounding::default(),
            ),
            unresolved_effects: Vec::new(),
            witnesses: Vec::new(),
        };
        let assurance = report
            .to_assurance_report(foundation)
            .expect("assurance projection");
        assert!(!assurance.is_proven());
        assert!(!assurance.is_unconditionally_proven());
        assert!(assurance.is_sampled_only());
        assert!(assurance.is_trace_only());
        assert_eq!(
            assurance.band(),
            crate::product::AssuranceBand::TraceValidated
        );
        assert_eq!(report.native_admissible_agreements(), 4);
        assert_eq!(report.synthetic_agreements(), 12);
    }
}
