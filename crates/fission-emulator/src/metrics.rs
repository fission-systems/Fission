//! Runtime telemetry for emulator quality and coverage.

use fission_pcode_ir::ir::PcodeOpcode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Counters collected during a sandbox / emulation run.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EmulatorMetrics {
    /// Guest instructions retired (same as `Emulator::inst_count` at end of run).
    pub instructions: u64,
    /// Always 0: blocks were compiled by a JIT the emulator no longer has.
    /// Kept so the v1 JSON report keeps its shape.
    pub tbs_compiled: u64,
    /// Block cache hits: a block run without decoding it again.
    pub tbs_cache_hits: u64,
    /// Always 0 (JIT block chaining); kept for the v1 JSON report.
    pub hard_chains: u64,
    /// Always 0 (JIT block chaining); kept for the v1 JSON report.
    pub soft_chains: u64,
    /// CallOther dispatches by userop name.
    pub userops: BTreeMap<String, u64>,
    /// Linux syscalls by number.
    pub syscalls: BTreeMap<u64, u64>,
    /// Linux syscalls by the number used by the guest ABI, before translation.
    /// `syscalls` remains keyed by the emulator's canonical x86-64 table.
    #[serde(default)]
    pub guest_syscalls: BTreeMap<u64, u64>,
    /// P-code opcodes the evaluator met and does not implement (run as no-ops).
    pub unimplemented_opcodes: BTreeMap<String, u64>,
    /// Missing libc / Win32 HLE procedures (name → count). Fake-success returns 0.
    #[serde(default)]
    pub hle_misses: BTreeMap<String, u64>,
    /// `CALLOTHER` names no environment answered (name → count).
    ///
    /// Under `UnansweredUseropPolicy::ContinueAsZero` (not the default; the DIR
    /// harness uses it) the run goes on with an output of zero, so an
    /// unanswered userop is a wrong value the run never mentions beyond this
    /// counter. The default, `Fail`, stops instead. On a
    /// Cortex-M image that is every `bx`: `setISAMode` is the single most
    /// common userop in the benchmark corpus.
    #[serde(default)]
    pub unhandled_userops: BTreeMap<String, u64>,
    /// `CALLOTHER`s that ran with a symbolic or tainted input while a shadow mode was on, so the
    /// output's (or the effect's) dependency on that input was dropped (name → count). In
    /// symbolic mode also every other p-code op with no symbolic model, under its opcode's name.
    ///
    /// The userop's concrete answer is written either way; no shadow model relates it to its
    /// inputs, so a symbolic or taint consumer downstream sees a constant (symbolic) or an
    /// untainted value (taint) where the real dependency exists. Count only: the run is not
    /// changed or stopped. A non-empty map means symbolic or taint results are incomplete at
    /// those userops. A supervisor call names no operands, so it is counted under
    /// `"<name> [registers] nr=<number>"` when any register of the syscall ABI was shadowed
    /// (an upper bound: the handler may read fewer than six, and one that never returns, such as
    /// `exit`, loses nothing by it).
    #[serde(default)]
    pub shadow_dependencies_dropped: BTreeMap<String, u64>,
    /// Unimplemented Linux syscall numbers (fake RAX=0 path).
    #[serde(default)]
    pub unknown_syscalls: BTreeMap<u64, u64>,
    /// Decode / fetch failures.
    pub decode_errors: u64,
    /// PageFault / memory errors.
    pub memory_faults: u64,
    /// Exit reason (human string).
    pub exit_reason: Option<String>,
    /// Guest PC when the run loop last stopped (budget / halt / gate).
    #[serde(default)]
    pub stop_pc: u64,
    /// Persistent register-cache hits (MachineState::reg_cache).
    #[serde(default)]
    pub reg_cache_hits: u64,
    /// Persistent register-cache misses.
    #[serde(default)]
    pub reg_cache_misses: u64,
    /// Shadow/taint propagations whose varnode width exceeded the modeled byte cap
    /// (`MAX_SHADOW_BYTES`), leaving upper bytes unmodeled (explicitly incomplete).
    #[serde(default)]
    pub shadow_width_truncations: u64,
}

impl EmulatorMetrics {
    pub fn note_unimplemented(&mut self, op: PcodeOpcode) {
        *self
            .unimplemented_opcodes
            .entry(format!("{op:?}"))
            .or_insert(0) += 1;
    }

    pub fn note_shadow_width_truncation(&mut self) {
        self.shadow_width_truncations = self.shadow_width_truncations.saturating_add(1);
    }

    pub fn note_userop(&mut self, name: &str) {
        *self.userops.entry(name.to_string()).or_insert(0) += 1;
    }

    pub fn note_syscall(&mut self, num: u64) {
        *self.syscalls.entry(num).or_insert(0) += 1;
    }

    pub fn note_guest_syscall(&mut self, num: u64) {
        *self.guest_syscalls.entry(num).or_insert(0) += 1;
    }

    pub fn note_unhandled_userop(&mut self, name: &str) {
        *self.unhandled_userops.entry(name.to_string()).or_insert(0) += 1;
    }

    pub fn note_shadow_dependency_dropped(&mut self, userop: &str) {
        *self
            .shadow_dependencies_dropped
            .entry(userop.to_string())
            .or_insert(0) += 1;
    }

    pub fn note_hle_miss(&mut self, name: &str) {
        *self.hle_misses.entry(name.to_string()).or_insert(0) += 1;
    }

    pub fn note_unknown_syscall(&mut self, num: u64) {
        *self.unknown_syscalls.entry(num).or_insert(0) += 1;
    }

    /// Top-N unimplemented opcodes by count (descending).
    pub fn top_unimplemented(&self, n: usize) -> Vec<(String, u64)> {
        let mut v: Vec<_> = self
            .unimplemented_opcodes
            .iter()
            .map(|(k, c)| (k.clone(), *c))
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }

    pub fn hle_miss_total(&self) -> u64 {
        self.hle_misses.values().sum()
    }

    /// Misses recorded for one stub name.
    ///
    /// A nested dispatch can record a miss while an outer stub is still
    /// running, so correlating an attempt with the *global* total attributes
    /// the inner miss to the outer stub. Compare this name's count instead.
    pub fn hle_miss_count(&self, name: &str) -> u64 {
        self.hle_misses.get(name).copied().unwrap_or(0)
    }

    pub fn unknown_syscall_total(&self) -> u64 {
        self.unknown_syscalls.values().sum()
    }

    /// One-line summary for logs.
    pub fn summary_line(&self) -> String {
        let top = self
            .top_unimplemented(5)
            .into_iter()
            .map(|(k, c)| format!("{k}={c}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "inst={} cache_hits={} decode_err={} mem_fault={} unimplemented=[{}] hle_miss={} unk_sys={} exit={:?}",
            self.instructions,
            self.tbs_cache_hits,
            self.decode_errors,
            self.memory_faults,
            top,
            self.hle_miss_total(),
            self.unknown_syscall_total(),
            self.exit_reason
        )
    }

    /// Total count of unimplemented-opcode events observed at compile time.
    pub fn unimplemented_total(&self) -> u64 {
        self.unimplemented_opcodes.values().sum()
    }

    /// Distinct unimplemented opcode kinds.
    pub fn unimplemented_kinds(&self) -> usize {
        self.unimplemented_opcodes.len()
    }

    /// Budget gate: fail if too many unimplemented events or kinds.
    ///
    /// Returns `Ok(())` when within budget, else an error with a short report.
    pub fn check_unimplemented_budget(
        &self,
        max_events: u64,
        max_kinds: usize,
    ) -> Result<(), String> {
        let events = self.unimplemented_total();
        let kinds = self.unimplemented_kinds();
        if events <= max_events && kinds <= max_kinds {
            return Ok(());
        }
        let top = self
            .top_unimplemented(8)
            .into_iter()
            .map(|(k, c)| format!("{k}={c}"))
            .collect::<Vec<_>>()
            .join(", ");
        Err(format!(
            "unimplemented opcode budget exceeded: events={events} (max {max_events}), kinds={kinds} (max {max_kinds}); top=[{top}]"
        ))
    }

    /// Budget gate for fake-success HLE / unknown syscalls.
    pub fn check_hle_budget(
        &self,
        max_hle_misses: u64,
        max_unknown_syscalls: u64,
    ) -> Result<(), String> {
        let hle = self.hle_miss_total();
        let unk = self.unknown_syscall_total();
        if hle <= max_hle_misses && unk <= max_unknown_syscalls {
            return Ok(());
        }
        let top_hle: Vec<_> = self
            .hle_misses
            .iter()
            .map(|(k, c)| format!("{k}={c}"))
            .take(8)
            .collect();
        Err(format!(
            "HLE quality budget exceeded: hle_misses={hle} (max {max_hle_misses}), unknown_syscalls={unk} (max {max_unknown_syscalls}); hle_top=[{}]",
            top_hle.join(", ")
        ))
    }

    /// Combined opcode + HLE budget (all must pass).
    pub fn check_quality_budget(
        &self,
        max_unimpl_events: u64,
        max_unimpl_kinds: usize,
        max_hle_misses: u64,
        max_unknown_syscalls: u64,
    ) -> Result<(), String> {
        self.check_unimplemented_budget(max_unimpl_events, max_unimpl_kinds)?;
        self.check_hle_budget(max_hle_misses, max_unknown_syscalls)?;
        Ok(())
    }
}

/// Budget evaluation embedded in a sandbox metrics JSON report.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BudgetReport {
    pub max_events: u64,
    pub max_kinds: usize,
    pub events: u64,
    pub kinds: usize,
    #[serde(default)]
    pub max_hle_misses: u64,
    #[serde(default)]
    pub hle_misses: u64,
    #[serde(default)]
    pub max_unknown_syscalls: u64,
    #[serde(default)]
    pub unknown_syscalls: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Optional quality budgets for sandbox runs.
///
/// `(max_unimpl_events, max_unimpl_kinds, max_hle_misses, max_unknown_syscalls)`.
/// Use `u64::MAX` / large kinds to disable a sub-gate.
pub type QualityBudget = (u64, usize, u64, u64);

/// One thing the run attempted in modeled guest state.
///
/// Both a rendered compatibility line and structured metadata: the line is what
/// a person reads quickly, while the fields distinguish raw/canonical IDs,
/// bounded entry arguments, task identity, modeled-guest vs zero effect scope,
/// and correlated completion outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorEventReport {
    #[serde(default)]
    pub event_id: u64,
    #[serde(default)]
    pub task_id: u64,
    pub pc: u64,
    /// `"syscall"` or `"hle"`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_abi: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_number: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_args: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<crate::observe::SyscallArg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<crate::observe::CallOutcome>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub completion_omitted: bool,
    pub line: String,
}

/// What the run attempted, and how much of the binary it touched.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BehaviorReport {
    pub events: Vec<BehaviorEventReport>,
    /// Attempt events past the log's cap. Non-zero means `events` is a prefix.
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub dropped: u64,
    /// Completion outcomes omitted because their attempt was dropped or absent.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub dropped_completions: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg_policy: Option<crate::observe::BehaviorArgPolicy>,
    /// Present only when coverage was asked for -- it costs a call per block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<CoverageReport>,
    /// Present only when taint was asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub taint: Option<TaintReport>,
}

/// Untrusted input reaching somewhere worth reporting.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaintReport {
    /// What the run treated as untrusted input.
    pub sources: Vec<String>,
    pub hits: Vec<TaintHitReport>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub hits_dropped: u64,
    /// False when one or more proven control scopes exceeded the bounded
    /// tracker. This is specifically a retention signal, not a claim that all
    /// execution semantics were modeled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_tracking_complete: Option<bool>,
    /// Number of proven scope activations omitted at the active-scope cap.
    #[serde(default)]
    pub control_scopes_dropped: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaintHitReport {
    pub pc: u64,
    /// Whether this sink was reached through a value or a controlled path.
    #[serde(default)]
    pub kind: crate::taint::TaintDependencyKind,
    pub sink: String,
    pub detail: String,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageReport {
    /// Entry addresses executed (distinct VAs).
    pub blocks_executed: usize,
    /// Instruction count exposed for backward compatibility: in `ExactInstruction`
    /// mode this equals `retired_instructions`; in `BlockEntry` mode this is
    /// the coarse `entered_block_instructions` upper bound (see `mode`,
    /// `retirement_data_available`, and `scope_note`).
    pub instructions_executed: usize,
    /// Bytes covered (`retired_bytes` in `ExactInstruction`, `entered_block_bytes`
    /// in `BlockEntry`).
    pub bytes_covered: u64,
    /// Entry addresses of the blocks that ran, in address order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<u64>,
    /// Granularity mode used to collect this report.
    #[serde(default)]
    pub mode: crate::observe::CoverageMode,
    /// Whether per-instruction attempt/fault/retirement hooks ran.
    #[serde(default)]
    pub retirement_data_available: bool,
    /// Explicit epistemic contract: unobserved code may still be reachable along untaken paths.
    #[serde(default)]
    pub absence_does_not_prove_unreachability: bool,
    /// Number of distinct code revisions translated in view of the observer.
    #[serde(default)]
    pub blocks_translated: usize,
    /// Number of distinct code revisions whose block entry executed.
    #[serde(default)]
    pub blocks_entered: usize,
    /// Alias of `blocks_entered` highlighting revision separation.
    #[serde(default)]
    pub code_revisions_entered: usize,
    /// Distinct `(pc, len, revision)` entries translated.
    #[serde(default)]
    pub translated_instructions: usize,
    /// Distinct instruction VAs belonging to entered blocks across revisions.
    #[serde(default)]
    pub entered_block_instructions: usize,
    /// Bytes covered across entered blocks (upper bound).
    #[serde(default)]
    pub entered_block_bytes: u64,
    /// Distinct `(pc, len, revision)` instructions whose execution started (`ExactInstruction` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempted_instructions: Option<usize>,
    /// Distinct `(pc, len, revision)` instructions that retired cleanly (`ExactInstruction` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_instructions: Option<usize>,
    /// Distinct `(pc, len, revision)` instructions that faulted before retiring (`ExactInstruction` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub faulted_instructions: Option<usize>,
    /// Bytes of retired instructions (`ExactInstruction` mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_bytes: Option<u64>,
    /// True when record storage hit `Coverage::max_records`.
    #[serde(default)]
    pub truncated: bool,
    /// Number of new revision records dropped because `truncated` was true.
    #[serde(default)]
    pub dropped_records: u64,
    /// Human-readable qualification of scope, mode, and limitations.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope_note: String,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Exact captured guest console bytes. Kept separate from host diagnostics and
/// protocol stdout; byte arrays preserve non-UTF-8 output without coercion.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuestOutputReport {
    pub stdout: Option<Vec<u8>>,
    pub stderr: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_error: Option<String>,
}

/// Serializable sandbox run summary for CLI `--json` / automation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SandboxMetricsReport {
    pub binary: String,
    pub format: String,
    pub halt_requested: bool,
    pub pc: u64,
    pub metrics: EmulatorMetrics,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget: Option<BudgetReport>,
    /// What the run did, when anything was watching. Absent keeps the report
    /// byte-identical to what it was before observation existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behavior: Option<BehaviorReport>,
    /// The guest's own exit status (`exit`/`exit_group`'s argument, or
    /// `main`'s return value via the `__libc_start_main` stub), when the run
    /// ended that way. `Emulator::run()` has captured this correctly since
    /// the debug-session watchpoint work, but nothing downstream ever read
    /// it: a crackme's whole verdict is normally its exit code, and the
    /// report -- and the CLI process's own exit status -- said nothing about
    /// it regardless of `halt_requested` being `true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u32>,
    /// The signal that terminated the guest, when one did. `exit_code` is then
    /// absent, and a plain `halt` exit reason reads `signal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_output: Option<GuestOutputReport>,
    /// What a symbolic exploration (`--sym-explore`) found, when one ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbolic: Option<SymbolicExploreReport>,
    /// The machine after a time-travel seek (`--ttd-seek`), when one ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttd_state: Option<MachineStateReport>,
    /// Reasons the run's verdict may not be the program's. Absent when there
    /// are none, so a clean run's report is unchanged. Same element shape as
    /// the `--contract v1` envelope's `warnings`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<ReportWarning>,
}

/// One reason a sandbox verdict may be wrong.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportWarning {
    /// Stable identifier, e.g. `hle_miss`.
    pub code: String,
    pub message: String,
}

impl ReportWarning {
    /// Warning code for a run that called libc / Win32 functions the
    /// emulator has no model for.
    pub const HLE_MISS: &'static str = "hle_miss";

    /// The warning for `metrics.hle_misses`, or `None` when nothing missed.
    ///
    /// An unmodelled function returns a synthetic 0 and the run carries on,
    /// so the exit code and output after it can be the emulator's, not the
    /// program's: a `memcmp` that answers 0 makes every compare "equal".
    pub fn for_hle_misses(hle_misses: &BTreeMap<String, u64>) -> Option<Self> {
        if hle_misses.is_empty() {
            return None;
        }
        let calls = hle_misses
            .iter()
            .map(|(name, count)| format!("{name} x{count}"))
            .collect::<Vec<_>>()
            .join(", ");
        Some(Self {
            code: Self::HLE_MISS.into(),
            message: format!(
                "the guest called functions the emulator does not model ({calls}); each returned \
                 a synthetic 0, so the exit code and output may not be what the program would \
                 produce"
            ),
        })
    }
}

/// The outcome of a symbolic exploration: how far it went, how many states
/// ended in each stash, and the states worth acting on -- each with the
/// inputs that drive execution down its path.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SymbolicExploreReport {
    pub steps: u64,
    pub max_steps: u64,
    /// State count per stash (`active`, `found`, `avoid`, `deadended`, `unsat`, ...).
    pub stashes: BTreeMap<String, usize>,
    /// States that reached a `--find` address.
    pub found: Vec<ExploredStateReport>,
    /// States whose path ended (exit, error or no further symbolic branch).
    pub deadended: Vec<ExploredStateReport>,
    /// Forced-PC forks that could not be replayed and were parked without
    /// being explored or reported as found. Empty when every fork replayed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified: Vec<ExploredStateReport>,
    /// States left out of `found`/`deadended`/`unverified` because of the report's cap.
    pub omitted: usize,
    /// Counts of exploration outcomes/failure reasons observed by the manager.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reasons: BTreeMap<String, usize>,
    /// Forks whose solver model took their path when run from the start.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub replay_successes: u64,
    /// Forks no replay took, parked in `unverified`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub replay_fallbacks: u64,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// One explored state.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExploredStateReport {
    pub pc: u64,
    /// Instructions executed when the state stopped.
    pub step: u64,
    /// Branch constraints on its path.
    pub constraints: usize,
    /// Values that drive execution down this path; `None` when the solver
    /// found the path unsatisfiable or could not decide.
    pub inputs: Option<Vec<SolvedInputReport>>,
}

/// One symbolic input and its solved value.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SolvedInputReport {
    pub name: String,
    pub value: u64,
}

/// Registers and requested memory of the machine at one execution step.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachineStateReport {
    pub step: u64,
    pub pc: u64,
    /// General-purpose registers, the stack pointer and the program counter.
    pub registers: BTreeMap<String, u64>,
    pub memory: Vec<MemoryReadReport>,
}

/// Bytes read from guest memory, or why they could not be.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryReadReport {
    pub address: u64,
    pub size: usize,
    /// Lower-case hex, two digits per byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SandboxMetricsReport {
    pub fn from_run(
        binary: impl Into<String>,
        format: impl Into<String>,
        halt_requested: bool,
        pc: u64,
        metrics: EmulatorMetrics,
        budget: Option<(u64, usize)>,
    ) -> Self {
        // Backward-compatible: opcode-only budget disables HLE gates (MAX).
        let quality = budget.map(|(e, k)| (e, k, u64::MAX, u64::MAX));
        Self::from_run_quality(binary, format, halt_requested, pc, metrics, quality)
    }

    pub fn from_run_quality(
        binary: impl Into<String>,
        format: impl Into<String>,
        halt_requested: bool,
        pc: u64,
        metrics: EmulatorMetrics,
        budget: Option<QualityBudget>,
    ) -> Self {
        let budget = budget.map(|(max_events, max_kinds, max_hle, max_unk)| {
            let events = metrics.unimplemented_total();
            let kinds = metrics.unimplemented_kinds();
            let hle_misses = metrics.hle_miss_total();
            let unknown_syscalls = metrics.unknown_syscall_total();
            match metrics.check_quality_budget(max_events, max_kinds, max_hle, max_unk) {
                Ok(()) => BudgetReport {
                    max_events,
                    max_kinds,
                    events,
                    kinds,
                    max_hle_misses: max_hle,
                    hle_misses,
                    max_unknown_syscalls: max_unk,
                    unknown_syscalls,
                    ok: true,
                    error: None,
                },
                Err(error) => BudgetReport {
                    max_events,
                    max_kinds,
                    events,
                    kinds,
                    max_hle_misses: max_hle,
                    hle_misses,
                    max_unknown_syscalls: max_unk,
                    unknown_syscalls,
                    ok: false,
                    error: Some(error),
                },
            }
        });
        let warnings = ReportWarning::for_hle_misses(&metrics.hle_misses)
            .into_iter()
            .collect();
        Self {
            binary: binary.into(),
            format: format.into(),
            halt_requested,
            pc,
            metrics,
            budget,
            behavior: None,
            exit_code: None,
            signal: None,
            guest_output: None,
            symbolic: None,
            ttd_state: None,
            warnings,
        }
    }

    pub fn with_symbolic(mut self, report: SymbolicExploreReport) -> Self {
        self.symbolic = Some(report);
        self
    }

    pub fn with_ttd_state(mut self, report: MachineStateReport) -> Self {
        self.ttd_state = Some(report);
        self
    }

    /// Records the guest's exit status. See the field doc comment on
    /// `exit_code` for why this needs a caller at all: `Emulator` already
    /// knows it, but nothing was asking.
    pub fn with_exit_code(mut self, exit_code: Option<u32>) -> Self {
        self.exit_code = exit_code;
        self
    }

    /// Records the signal that killed the guest. A more specific exit reason
    /// (`memory_fault`, a budget) is kept.
    pub fn with_signal(mut self, signal: Option<i32>) -> Self {
        self.signal = signal;
        if signal.is_some() && self.metrics.exit_reason.as_deref() == Some("halt") {
            self.metrics.exit_reason = Some("signal".into());
        }
        self
    }

    /// How the guest ended, when that is worth saying after its own output:
    /// a signal, or a non-zero exit status.
    pub fn abnormal_end(&self) -> Option<String> {
        if let Some(signal) = self.signal {
            let name = match signal {
                4 => " (SIGILL)",
                5 => " (SIGTRAP)",
                6 => " (SIGABRT)",
                7 => " (SIGBUS)",
                8 => " (SIGFPE)",
                9 => " (SIGKILL)",
                11 => " (SIGSEGV)",
                15 => " (SIGTERM)",
                _ => "",
            };
            return Some(format!("guest terminated by signal {signal}{name}"));
        }
        self.exit_code
            .filter(|code| *code != 0)
            .map(|code| format!("guest exited with status {code}"))
    }

    /// Attach the existing guest VFS console capture, without consuming it.
    /// Unavailable descriptors are reported as capture failures, never as
    /// an empty successful result.
    pub fn with_guest_output(mut self, vfs: &crate::os::vfs::SimVFS) -> Self {
        let capture = |fd| -> (Option<Vec<u8>>, Option<String>) {
            let result = vfs
                .file_size(fd)
                .ok_or_else(|| anyhow::anyhow!("guest console fd {fd} unavailable"))
                .and_then(|len| Ok(vfs.peek(fd, 0, len)?));
            match result {
                Ok(bytes) => (Some(bytes), None),
                Err(error) => (None, Some(error.to_string())),
            }
        };
        let (stdout, stdout_error) = capture(1);
        let (stderr, stderr_error) = capture(2);
        self.guest_output = Some(GuestOutputReport {
            stdout,
            stderr,
            stdout_error,
            stderr_error,
        });
        self
    }

    /// Attach what the observers saw. Built from the observers rather than
    /// from the emulator, so it is available after the run has ended.
    pub fn with_behavior(
        mut self,
        log: &crate::observe::BehaviorLog,
        coverage: Option<&crate::observe::Coverage>,
    ) -> Self {
        use crate::observe::BehaviorEvent;
        let events = log
            .events
            .iter()
            .map(|e| {
                let line = e.render();
                match e {
                    BehaviorEvent::Syscall {
                        event_id,
                        task_id,
                        pc,
                        guest_abi,
                        raw_number,
                        canonical_number,
                        number,
                        name,
                        args,
                        detail,
                        outcome,
                    } => BehaviorEventReport {
                        event_id: *event_id,
                        task_id: *task_id,
                        pc: *pc,
                        kind: "syscall".into(),
                        guest_abi: guest_abi.map(str::to_string),
                        raw_number: Some(*raw_number),
                        canonical_number: *canonical_number,
                        number: Some(*number),
                        name: name.map(|n| n.to_string()),
                        raw_args: args.to_vec(),
                        args: detail.clone(),
                        outcome: outcome.clone(),
                        completion_omitted: outcome.is_none(),
                        line,
                    },
                    BehaviorEvent::Hle {
                        event_id,
                        task_id,
                        pc,
                        name,
                        args,
                        outcome,
                    } => BehaviorEventReport {
                        event_id: *event_id,
                        task_id: *task_id,
                        pc: *pc,
                        kind: "hle".into(),
                        guest_abi: None,
                        raw_number: None,
                        canonical_number: None,
                        number: None,
                        name: Some(name.clone()),
                        raw_args: args.to_vec(),
                        args: Vec::new(),
                        outcome: outcome.clone(),
                        completion_omitted: outcome.is_none(),
                        line,
                    },
                }
            })
            .collect();
        self.behavior = Some(BehaviorReport {
            events,
            dropped: log.dropped,
            dropped_completions: log.dropped_completions,
            arg_policy: Some(log.arg_policy()),
            coverage: coverage.map(|c| {
                let attempted = c.attempted_instructions().map(|v| v.len());
                let retired = c.retired_instructions().map(|v| v.len());
                let faulted = c.faulted_instructions().map(|v| v.len());
                let entered_revs = c.entered_code_revisions().len();
                let retired_bytes = c.retired_bytes();
                CoverageReport {
                    blocks_executed: c.blocks.len(),
                    instructions_executed: c.executed_instructions().len(),
                    bytes_covered: c.bytes_covered(),
                    blocks: c.blocks.keys().copied().collect(),
                    mode: c.mode(),
                    retirement_data_available: c.retirement_data_available(),
                    absence_does_not_prove_unreachability: true,
                    blocks_translated: c.block_revisions.len(),
                    blocks_entered: entered_revs,
                    code_revisions_entered: entered_revs,
                    translated_instructions: c.translated_instructions().len(),
                    entered_block_instructions: c.entered_block_instruction_pcs().len(),
                    entered_block_bytes: c.entered_block_bytes(),
                    attempted_instructions: attempted,
                    retired_instructions: retired,
                    faulted_instructions: faulted,
                    retired_bytes,
                    truncated: c.truncated,
                    dropped_records: c.dropped_records,
                    scope_note: c.scope_note().to_string(),
                }
            }),
            taint: None,
        });
        self
    }

    /// Attach what the taint layer saw, when it was on.
    pub fn with_taint(mut self, taint: &crate::taint::TaintState) -> Self {
        let report = TaintReport {
            sources: taint.sources().iter().map(|s| s.label.clone()).collect(),
            hits: taint
                .hits
                .iter()
                .map(|h| TaintHitReport {
                    pc: h.pc,
                    kind: h.kind,
                    sink: h.sink.clone(),
                    detail: h.detail.clone(),
                    sources: h.sources.clone(),
                })
                .collect(),
            hits_dropped: taint.hits_dropped,
            control_tracking_complete: Some(taint.control_tracking_complete()),
            control_scopes_dropped: taint.control_scopes_dropped(),
        };
        match self.behavior.as_mut() {
            Some(behavior) => behavior.taint = Some(report),
            None => {
                self.behavior = Some(BehaviorReport {
                    taint: Some(report),
                    ..Default::default()
                })
            }
        }
        self
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn budget_ok(&self) -> bool {
        self.budget.as_ref().map(|b| b.ok).unwrap_or(true)
    }
}

#[cfg(test)]
mod end_of_run_tests {
    use super::*;

    fn halted() -> SandboxMetricsReport {
        let metrics = EmulatorMetrics {
            exit_reason: Some("halt".into()),
            ..Default::default()
        };
        SandboxMetricsReport::from_run("a", "ELF64", true, 0, metrics, None)
    }

    #[test]
    fn a_guest_killed_by_a_signal_is_not_an_ordinary_halt() {
        let report = halted().with_exit_code(None).with_signal(Some(6));
        assert_eq!(report.signal, Some(6));
        assert_eq!(report.metrics.exit_reason.as_deref(), Some("signal"));
        assert_eq!(
            report.abnormal_end().as_deref(),
            Some("guest terminated by signal 6 (SIGABRT)")
        );
    }

    #[test]
    fn a_clean_exit_says_nothing_and_a_failing_one_names_its_status() {
        let clean = halted().with_exit_code(Some(0)).with_signal(None);
        assert_eq!(clean.metrics.exit_reason.as_deref(), Some("halt"));
        assert_eq!(clean.abnormal_end(), None);
        let failed = halted().with_exit_code(Some(3)).with_signal(None);
        assert_eq!(
            failed.abnormal_end().as_deref(),
            Some("guest exited with status 3")
        );
    }
}
