//! The fuzzing loop: pick, mutate, execute, keep what found new edges.
//!
//! Every budget is counted in executions and guest instructions, never in
//! wall-clock time, so the same seed, inputs and budgets give the same
//! corpus, the same crashes and the same report on any machine. Wall time
//! is measured and reported, and decides nothing.

use crate::coverage::GlobalCoverage;
use crate::harness::{
    CrashContext, CrashSignature, ExecStatus, FuzzTarget, Harness, HarnessOptions, HarnessSpec,
};
use crate::minimize::minimize;
use crate::mutate::{havoc, random_input};
use crate::rng::Rng;
use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Whether new coverage decides what is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Feedback {
    /// Inputs that reach new edges join the corpus and are mutated further.
    Coverage,
    /// The corpus is the seeds, forever: mutation without feedback.
    None,
    /// No mutation either: fresh uniform random inputs. The honest baseline.
    Random,
}

/// Everything that decides a run's result.
#[derive(Debug, Clone)]
pub struct FuzzConfig {
    pub seed: u64,
    /// Executions for the search, not counting seeds or minimization.
    pub max_execs: u64,
    /// The timeout: guest instructions one execution may retire.
    pub max_inst_per_exec: u64,
    pub max_input_len: usize,
    pub feedback: Feedback,
    pub map_size_log2: u32,
    pub dictionary: Vec<Vec<u8>>,
    /// Initial inputs; one 16-byte zero input when empty.
    pub seeds: Vec<Vec<u8>>,
    /// Executions each crash's minimization may spend.
    pub minimize_execs: u64,
    /// Stop the search at the first crash.
    pub stop_on_crash: bool,
    /// Run the program to this address before the checkpoint.
    pub snapshot_at: Option<u64>,
    /// Input-to-state replacement from the operands of the comparisons an
    /// input made (cmp-log), run once on every input admitted to the corpus.
    /// Applies to [`Feedback::Coverage`] and [`Feedback::None`]; uniform
    /// random inputs mutate nothing.
    pub cmplog: bool,
    /// Executions one input's cmp-log stage may spend.
    pub cmplog_execs: u64,
    /// Whether the guest may open host files it was not given. `Deny` leaves
    /// it only the binary and the fuzz input.
    pub host_files: fission_emulator::os::vfs::HostFiles,
}

impl Default for FuzzConfig {
    fn default() -> Self {
        Self {
            seed: 0,
            max_execs: 100_000,
            max_inst_per_exec: 100_000,
            max_input_len: 4096,
            feedback: Feedback::Coverage,
            map_size_log2: 16,
            dictionary: Vec::new(),
            seeds: Vec::new(),
            minimize_execs: 4096,
            stop_on_crash: false,
            snapshot_at: None,
            cmplog: true,
            cmplog_execs: 256,
            host_files: fission_emulator::os::vfs::HostFiles::Allow,
        }
    }
}

fn hex(v: u64) -> String {
    format!("0x{v:x}")
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// FNV-1a, for content-addressed file names. Not a security boundary.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3)
    })
}

/// An input as the report shows it.
#[derive(Debug, Clone, Serialize)]
pub struct InputReport {
    pub len: usize,
    pub hex: String,
    /// Where it was written, when an output directory was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

impl InputReport {
    fn new(bytes: &[u8], file: Option<&Path>) -> Self {
        Self {
            len: bytes.len(),
            hex: hex_bytes(bytes),
            file: file.map(|p| p.display().to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FaultReport {
    pub signal: Option<i32>,
    pub address: Option<String>,
    pub access: Option<&'static str>,
    pub mapped: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrashReport {
    pub id: String,
    pub kind: crate::harness::CrashKind,
    pub pc: String,
    /// Search execution (1-based) that first produced it.
    pub found_at_exec: u64,
    pub input: InputReport,
    pub minimized: InputReport,
    /// Executions minimization spent.
    pub minimize_execs: u64,
    /// Whether the minimized input still crashed the same way on replay.
    pub reproduced: bool,
    pub fault: FaultReport,
    /// The last block entry PCs before the crash, oldest first.
    pub pc_trace: Vec<String>,
    pub registers: BTreeMap<String, String>,
    pub stack_pointer: String,
    /// Pointer-sized words from the stack pointer up.
    pub stack: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoverageReport {
    /// Distinct edge-map indices any execution reached.
    pub edges: usize,
    pub map_size: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorpusReport {
    pub entries: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimingReport {
    /// Informational: wall time decides nothing.
    pub wall_seconds: f64,
    pub execs_per_second: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BudgetReport {
    pub max_execs: u64,
    pub max_inst_per_exec: u64,
    pub max_input_len: usize,
    pub minimize_execs: u64,
}

/// The `fission_cli fuzz` result.
#[derive(Debug, Clone, Serialize)]
pub struct FuzzReport {
    pub schema: &'static str,
    pub binary: String,
    pub harness: HarnessSpec,
    pub seed: u64,
    pub feedback: Feedback,
    /// Whether the cmp-log (input-to-state) stage ran.
    pub cmplog: bool,
    pub budget: BudgetReport,
    /// Executions run: seeds, search and cmp-log (not minimization).
    pub execs: u64,
    /// Of `execs`, those the cmp-log stage spent.
    pub cmplog_execs: u64,
    /// Guest instructions retired over the search.
    pub instructions: u64,
    pub coverage: CoverageReport,
    pub corpus: CorpusReport,
    pub crashes: Vec<CrashReport>,
    /// Executions that spent their whole instruction budget.
    pub timeouts: u64,
    /// Executions the emulator stopped for reasons of its own, by message
    /// (not findings about the target).
    pub emulator_stops: BTreeMap<String, u64>,
    /// Search execution at which the first crash was found.
    pub first_crash_at_exec: Option<u64>,
    pub timing: TimingReport,
}

pub const REPORT_SCHEMA: &str = "fission.fuzz.v1";

struct Found {
    signature: CrashSignature,
    input: Vec<u8>,
    found_at_exec: u64,
}

/// The search's state between executions.
struct Search<'a, T: FuzzTarget> {
    config: &'a FuzzConfig,
    harness: T,
    rng: Rng,
    global: GlobalCoverage,
    corpus: Vec<Vec<u8>>,
    /// Comparison operands seen by cmp-log, as tokens for havoc.
    auto_dictionary: std::collections::BTreeSet<Vec<u8>>,
    dictionary: Vec<Vec<u8>>,
    found: Vec<Found>,
    timeouts: u64,
    emulator_stops: BTreeMap<String, u64>,
    execs: u64,
    instructions: u64,
    cmplog_execs: u64,
    /// Executions the seeds took; the search budget starts after them.
    seed_execs: u64,
    /// Corpus entries admitted whose cmp-log stage has not run yet.
    pending_i2s: Vec<usize>,
}

/// Most distinct emulator-stop messages a report keeps. A message can carry a
/// guest address, so without a cap the map can grow by one entry per execution.
const EMULATOR_STOP_MESSAGES: usize = 64;
/// Counts the stops past that cap.
const OTHER_EMULATOR_STOPS: &str = "other emulator stops";

fn count_emulator_stop(stops: &mut BTreeMap<String, u64>, message: String) {
    let kept = stops.len() - usize::from(stops.contains_key(OTHER_EMULATOR_STOPS));
    let key = if stops.contains_key(&message) || kept < EMULATOR_STOP_MESSAGES {
        message
    } else {
        OTHER_EMULATOR_STOPS.to_string()
    };
    *stops.entry(key).or_default() += 1;
}

/// Most tokens cmp-log adds to the dictionary.
const AUTO_DICTIONARY_CAP: usize = 256;
/// Most input positions one comparison operand is replaced at.
const I2S_POSITIONS: usize = 8;

impl<T: FuzzTarget> Search<'_, T> {
    fn search_done(&self) -> bool {
        self.config.stop_on_crash && !self.found.is_empty()
    }

    /// Fold one execution's outcome in. Returns whether the input was
    /// admitted to the corpus.
    fn record(&mut self, input: &[u8], status: ExecStatus, is_seed: bool) -> bool {
        self.instructions += self.harness.last_instructions();
        let novelty = self.global.merge(self.harness.edges());
        match status {
            ExecStatus::Ok => {}
            ExecStatus::Timeout => self.timeouts += 1,
            ExecStatus::EmulatorStop(message) => {
                count_emulator_stop(&mut self.emulator_stops, message);
            }
            ExecStatus::Crash(signature) => {
                if !self.found.iter().any(|f| f.signature == signature) {
                    self.found.push(Found {
                        signature,
                        input: input.to_vec(),
                        found_at_exec: self.execs,
                    });
                }
                return false;
            }
        }
        let keep = match self.config.feedback {
            Feedback::Coverage => is_seed || novelty.is_new(),
            Feedback::None | Feedback::Random => is_seed,
        };
        if keep {
            self.corpus.push(input.to_vec());
        }
        keep
    }

    /// Redqueen's input-to-state idea, without its colorization: run the
    /// input once recording comparisons, and wherever one operand's bytes
    /// occur in the input, try the other operand there instead. A magic
    /// value compared one byte (or one word) at a time is found in a handful
    /// of executions instead of 256 per byte.
    fn input_to_state(&mut self, input: &[u8]) -> Result<()> {
        if self.config.feedback == Feedback::Random || self.budget_left() == 0 {
            return Ok(());
        }
        self.execs += 1;
        self.cmplog_execs += 1;
        let (status, cmps) = self.harness.exec_cmplog(input)?;
        // Same input, same path: its coverage is already merged.
        drop(status);
        let mut candidates: Vec<Vec<u8>> = Vec::new();
        for cmp in &cmps {
            let width = (cmp.size as usize).clamp(1, 8);
            for (from, to) in [(cmp.a, cmp.b), (cmp.b, cmp.a)] {
                for little in [true, false] {
                    if width == 1 && !little {
                        continue;
                    }
                    let encode = |v: u64| -> Vec<u8> {
                        if little {
                            v.to_le_bytes()[..width].to_vec()
                        } else {
                            v.to_be_bytes()[8 - width..].to_vec()
                        }
                    };
                    let (pattern, replacement) = (encode(from), encode(to));
                    if self.auto_dictionary.len() < AUTO_DICTIONARY_CAP
                        && replacement.iter().any(|&b| b != 0)
                        && self.auto_dictionary.insert(replacement.clone())
                    {
                        self.dictionary.push(replacement.clone());
                    }
                    let positions = input
                        .windows(width)
                        .enumerate()
                        .filter(|(_, w)| *w == pattern.as_slice())
                        .map(|(at, _)| at)
                        .take(I2S_POSITIONS);
                    for at in positions {
                        let mut candidate = input.to_vec();
                        candidate[at..at + width].copy_from_slice(&replacement);
                        if !candidates.contains(&candidate) {
                            candidates.push(candidate);
                        }
                    }
                }
            }
        }
        let cap = self.config.cmplog_execs.min(self.budget_left()) as usize;
        for candidate in candidates.into_iter().take(cap) {
            if self.search_done() {
                break;
            }
            self.execs += 1;
            self.cmplog_execs += 1;
            let status = self.harness.exec(&candidate)?;
            // Admitted candidates get their own stage later, from the main
            // loop's queue: recursing here would let one input's stage
            // spend the whole budget depth-first.
            if self.record(&candidate, status, false) {
                self.pending_i2s.push(self.corpus.len() - 1);
            }
        }
        Ok(())
    }

    fn budget_left(&self) -> u64 {
        self.config
            .max_execs
            .saturating_sub(self.execs.saturating_sub(self.seed_execs))
    }
}

/// Fuzz `binary` and return the report. With `out_dir`, the corpus goes to
/// `out_dir/corpus/` and each crash's input and minimized input to
/// `out_dir/crashes/`.
pub fn fuzz(
    binary: &Path,
    spec: HarnessSpec,
    config: &FuzzConfig,
    out_dir: Option<&Path>,
) -> Result<FuzzReport> {
    let harness = Harness::build(
        binary,
        spec.clone(),
        &HarnessOptions {
            max_inst_per_exec: config.max_inst_per_exec,
            max_input_len: config.max_input_len,
            snapshot_at: config.snapshot_at,
            map_size_log2: config.map_size_log2,
            edge_coverage: true,
            cmplog: false,
            host_files: config.host_files,
        },
    )?;
    run_search(
        harness,
        &binary.display().to_string(),
        spec,
        config,
        out_dir,
    )
}

fn run_snapshot_image(
    image: crate::winsnap::SnapImage,
    source_path: &Path,
    target_modules: Vec<String>,
    files: Vec<(String, Vec<u8>)>,
    config: &FuzzConfig,
    out_dir: Option<&Path>,
) -> Result<FuzzReport> {
    use crate::winsnap::{WinSnapHarness, WinSnapOptions};
    let harness = WinSnapHarness::build(
        &image,
        &WinSnapOptions {
            max_inst_per_exec: config.max_inst_per_exec,
            target_modules,
            map_size_log2: config.map_size_log2,
            files,
            ..WinSnapOptions::default()
        },
    )?;
    let spec = HarnessSpec::Snapshot {
        entry: u64::from(image.entry),
        target_modules: harness.target_modules().to_vec(),
    };
    run_search(
        harness,
        &source_path.display().to_string(),
        spec,
        config,
        out_dir,
    )
}

/// Fuzz a Windows process snapshot (`FSNP`, see [`crate::winsnap`]): the
/// same search, report and output directory as [`fuzz`], with the snapshot's
/// path as `binary` and a `snapshot` harness. `target_modules` and `files`
/// are [`crate::winsnap::WinSnapOptions`]'s; the snapshot's entry module is
/// always a target.
pub fn fuzz_snapshot(
    snapshot: &Path,
    target_modules: Vec<String>,
    files: Vec<(String, Vec<u8>)>,
    config: &FuzzConfig,
    out_dir: Option<&Path>,
) -> Result<FuzzReport> {
    let image = crate::winsnap::SnapImage::load(snapshot)?;
    run_snapshot_image(image, snapshot, target_modules, files, config, out_dir)
}

/// Fuzz a user-mode 32-bit x86 Windows minidump (`MDMP`, see [`crate::minidump`])
/// using the same snapshot harness and search as [`fuzz_snapshot`].
pub fn fuzz_minidump(
    minidump: &Path,
    opts: &crate::minidump::MinidumpOptions,
    target_modules: Vec<String>,
    files: Vec<(String, Vec<u8>)>,
    config: &FuzzConfig,
    out_dir: Option<&Path>,
) -> Result<FuzzReport> {
    let data = std::fs::read(minidump)
        .with_context(|| format!("failed to read minidump {}", minidump.display()))?;
    let image = crate::minidump::snapshot_from_minidump(&data, opts)?;
    run_snapshot_image(image, minidump, target_modules, files, config, out_dir)
}

/// The search over one loaded target.
fn run_search<T: FuzzTarget>(
    harness: T,
    binary: &str,
    spec: HarnessSpec,
    config: &FuzzConfig,
    out_dir: Option<&Path>,
) -> Result<FuzzReport> {
    // Measured from here: loading the image and the Sleigh language is a
    // one-off, not a cost of the search.
    let started = std::time::Instant::now();
    let max_len = match harness.input_capacity() {
        Some(cap) => config.max_input_len.min(cap),
        None => config.max_input_len,
    }
    .max(1);
    let mut harness = harness;
    let map_size = harness.edges().map_size();
    let mut search = Search {
        config,
        harness,
        rng: Rng::new(config.seed),
        global: GlobalCoverage::new(map_size),
        corpus: Vec::new(),
        auto_dictionary: std::collections::BTreeSet::new(),
        dictionary: config.dictionary.clone(),
        found: Vec::new(),
        timeouts: 0,
        emulator_stops: BTreeMap::new(),
        execs: 0,
        instructions: 0,
        cmplog_execs: 0,
        seed_execs: 0,
        pending_i2s: Vec::new(),
    };

    let seeds = if config.seeds.is_empty() {
        vec![vec![0u8; 16.min(max_len)]]
    } else {
        config
            .seeds
            .iter()
            .map(|s| s[..s.len().min(max_len)].to_vec())
            .collect()
    };
    for seed in seeds {
        search.execs += 1;
        search.seed_execs += 1;
        let status = search.harness.exec(&seed)?;
        if search.record(&seed, status, true) && config.cmplog {
            search.pending_i2s.push(search.corpus.len() - 1);
        }
        if search.search_done() {
            break;
        }
    }
    if search.corpus.is_empty() {
        // Every seed crashed: mutate from nothing.
        search.corpus.push(Vec::new());
    }

    while search.budget_left() > 0 && !search.search_done() {
        if let Some(index) = search.pending_i2s.pop() {
            let input = search.corpus[index].clone();
            search.input_to_state(&input)?;
            continue;
        }
        let input = match config.feedback {
            Feedback::Random => random_input(&mut search.rng, max_len),
            Feedback::Coverage | Feedback::None => {
                let parent = &search.corpus[search.rng.below_usize(search.corpus.len())];
                let mut child = parent.clone();
                havoc(
                    &mut search.rng,
                    &mut child,
                    max_len,
                    &search.dictionary,
                    &search.corpus,
                );
                child
            }
        };
        search.execs += 1;
        let status = search.harness.exec(&input)?;
        if search.record(&input, status, false) && config.cmplog {
            search.pending_i2s.push(search.corpus.len() - 1);
        }
    }
    let search_seconds = started.elapsed().as_secs_f64();

    let Search {
        mut harness,
        global,
        corpus,
        found,
        timeouts,
        emulator_stops,
        execs,
        instructions,
        cmplog_execs,
        ..
    } = search;

    // Outputs.
    let corpus_dir = out_dir.map(|d| d.join("corpus"));
    let crash_dir = out_dir.map(|d| d.join("crashes"));
    if let Some(dir) = &corpus_dir {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        for entry in &corpus {
            let path = dir.join(format!("{:016x}", fnv1a(entry)));
            std::fs::write(&path, entry).with_context(|| format!("write {}", path.display()))?;
        }
    }
    if let Some(dir) = &crash_dir {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }

    let mut crashes = Vec::new();
    for (n, f) in found.iter().enumerate() {
        let (minimized, spent) =
            minimize(&mut harness, &f.input, &f.signature, config.minimize_execs)?;
        let (status, context) = harness.replay_context(&minimized)?;
        let reproduced = matches!(&status, ExecStatus::Crash(s) if *s == f.signature);
        let id = format!(
            "crash-{:03}-{}-{:x}",
            n,
            serde_json::to_value(f.signature.kind)?
                .as_str()
                .unwrap_or("crash"),
            f.signature.pc
        );
        let (input_file, min_file) = match &crash_dir {
            Some(dir) => {
                let a = dir.join(format!("{id}.input"));
                let b = dir.join(format!("{id}.min"));
                std::fs::write(&a, &f.input)?;
                std::fs::write(&b, &minimized)?;
                (Some(a), Some(b))
            }
            None => (None, None),
        };
        crashes.push(crash_report(
            id,
            f,
            &minimized,
            spent,
            reproduced,
            context,
            input_file.as_deref(),
            min_file.as_deref(),
        ));
    }

    let first_crash_at_exec = found.iter().map(|f| f.found_at_exec).min();
    let report = FuzzReport {
        schema: REPORT_SCHEMA,
        binary: binary.to_string(),
        harness: spec,
        seed: config.seed,
        feedback: config.feedback,
        cmplog: config.cmplog && config.feedback != Feedback::Random,
        budget: BudgetReport {
            max_execs: config.max_execs,
            max_inst_per_exec: config.max_inst_per_exec,
            max_input_len: max_len,
            minimize_execs: config.minimize_execs,
        },
        execs,
        cmplog_execs,
        instructions,
        coverage: CoverageReport {
            edges: global.edges(),
            map_size: 1usize << config.map_size_log2,
        },
        corpus: CorpusReport {
            entries: corpus.len(),
            dir: corpus_dir.map(|d| d.display().to_string()),
        },
        crashes,
        timeouts,
        emulator_stops,
        first_crash_at_exec,
        timing: TimingReport {
            wall_seconds: search_seconds,
            execs_per_second: if search_seconds > 0.0 {
                execs as f64 / search_seconds
            } else {
                0.0
            },
        },
    };
    if let Some(dir) = out_dir {
        let path: PathBuf = dir.join("report.json");
        std::fs::write(&path, serde_json::to_vec_pretty(&report)?)
            .with_context(|| format!("write {}", path.display()))?;
    }
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn crash_report(
    id: String,
    f: &Found,
    minimized: &[u8],
    spent: u64,
    reproduced: bool,
    context: CrashContext,
    input_file: Option<&Path>,
    min_file: Option<&Path>,
) -> CrashReport {
    CrashReport {
        id,
        kind: f.signature.kind,
        pc: hex(f.signature.pc),
        found_at_exec: f.found_at_exec,
        input: InputReport::new(&f.input, input_file),
        minimized: InputReport::new(minimized, min_file),
        minimize_execs: spent,
        reproduced,
        fault: FaultReport {
            signal: context.fault.signal,
            address: context.fault.address.map(hex),
            access: context.fault.access,
            mapped: context.fault.mapped,
        },
        pc_trace: context.pc_trace.into_iter().map(hex).collect(),
        registers: context
            .registers
            .into_iter()
            .map(|(name, value)| (name, hex(value)))
            .collect(),
        stack_pointer: hex(context.stack_pointer),
        stack: context.stack.into_iter().map(hex).collect(),
    }
}

#[cfg(test)]
mod emulator_stop_tests {
    use super::*;

    #[test]
    fn distinct_emulator_stop_messages_are_capped() {
        let mut stops = BTreeMap::new();
        for pc in 0..1000u32 {
            count_emulator_stop(&mut stops, format!("stopped at {pc:#x}"));
        }
        // A message already kept still counts under its own name.
        count_emulator_stop(&mut stops, "stopped at 0x0".to_string());
        assert_eq!(stops.len(), EMULATOR_STOP_MESSAGES + 1);
        assert_eq!(stops["stopped at 0x0"], 2);
        assert_eq!(
            stops[OTHER_EMULATOR_STOPS],
            1000 - EMULATOR_STOP_MESSAGES as u64
        );
    }
}
