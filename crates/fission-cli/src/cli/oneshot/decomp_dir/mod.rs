//! `decomp-dir`: decompile every program under a folder in one process.
//!
//! Each binary goes through the `execute_command` path `decomp` uses. What
//! this adds is a scheduler that keeps a few binaries in flight under one
//! limit on renders, a journal of what is in flight, and a summary. The
//! journal is also how a hang or a crash is located: what was in flight when a
//! run died is rendered alone by the next one, and left out once it has died
//! alone.

pub(crate) mod journal;
mod progress;
pub(crate) mod scan;
mod scheduler;

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use fission_loader::loader::{LoadedBinary, companions};
use serde::Serialize;

use self::journal::{
    Beside, FileRow, History, Journal, Record, RunEndReason, Status, Unit, UnitRef, replay,
};
use self::progress::{InFlight, phase_name};
use self::scan::{FileClass, ScanEntry, check_output_location, hex_sha256, output_path, scan};
use self::scheduler::{MAX_FILES_IN_FLIGHT, schedule};
use super::execute_command_with;
use super::rust_decomp::hooks::{
    DecompHooks, FunctionCounts, Phase, RenderGate, RenderPermit, UnitGuard, tagged_hash,
};
use super::rust_decomp::{resolve_decomp_stack_size_bytes, resolve_resource_limits};
use crate::cli::args::{DecompDirArgs, OneShotArgs};

/// How often the progress line is printed.
const PROGRESS_EVERY: Duration = Duration::from_secs(10);

/// Set by Ctrl+C and SIGTERM.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// What every file of a run shares.
struct Run {
    journal: Journal,
    jobs: usize,
    gate: Arc<RenderGate>,
    /// One render at a time, so a death is that render's.
    probe_gate: Arc<RenderGate>,
    /// Why the run is stopping. Set once; every file in flight reads it.
    stopped: OnceLock<String>,
    in_flight: InFlight,
    /// Set with the run's last record; nothing may follow it.
    ended: Mutex<bool>,
}

impl Run {
    fn new(journal: Journal, jobs: usize) -> Self {
        Self {
            journal,
            jobs,
            gate: RenderGate::new(jobs),
            probe_gate: RenderGate::new(1),
            stopped: OnceLock::new(),
            in_flight: InFlight::default(),
            ended: Mutex::new(false),
        }
    }

    fn record(&self, record: &Record) {
        let ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        if !*ended {
            self.append(record);
        }
    }

    /// Write the run's last record.
    fn end(&self, reason: RunEndReason) {
        let mut ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        self.append(&Record::RunEnd { reason });
        *ended = true;
    }

    fn append(&self, record: &Record) {
        // Without the journal a crash could not be located.
        if let Err(error) = self.journal.append(record) {
            self.stop(format!("cannot write the journal; stopping: {error}"));
        }
    }

    /// The first reason wins. Renders that have not started never will, so
    /// files in flight end and are not recorded.
    fn stop(&self, why: String) {
        let _ = self.stopped.set(why);
        self.gate.close();
        self.probe_gate.close();
    }

    fn check(&self) -> Result<()> {
        match self.stopped.get() {
            Some(why) => Err(anyhow!("{why}")),
            None => Ok(()),
        }
    }
}

/// What earlier runs say about one file.
#[derive(Default)]
struct Suspicion {
    /// The process died in this stage, alone: the file is not run.
    crashed_stage: Option<Phase>,
    /// The process died rendering these, alone: they are left out.
    crashed_functions: BTreeSet<u64>,
    /// In flight with other work when a run died: rendered alone first.
    suspect_functions: BTreeSet<u64>,
    /// Stages in flight when a run died: the whole file runs alone.
    suspect_stages: Vec<Phase>,
}

impl Suspicion {
    fn of(history: &History, file: &str, hash: &str) -> Self {
        let mut suspicion = Suspicion::default();
        let mine = |unit: &&UnitRef| unit.file == file && unit.hash == hash;
        for unit in history.crashed.iter().filter(mine) {
            match unit.unit {
                Unit::Phase(phase) => suspicion.crashed_stage = Some(phase),
                Unit::Function(address) => {
                    suspicion.crashed_functions.insert(address);
                }
            }
        }
        for unit in history.suspects.iter().filter(mine) {
            match unit.unit {
                Unit::Phase(phase) => suspicion.suspect_stages.push(phase),
                Unit::Function(address) => {
                    suspicion.suspect_functions.insert(address);
                }
            }
        }
        suspicion
    }
}

/// The hooks of one file's `decomp`.
struct FileHooks {
    run: Arc<Run>,
    file: String,
    hash: String,
    /// No other file is run beside it, so a death in one of its stages is
    /// that stage's.
    alone: bool,
    /// Functions to leave out.
    excluded: BTreeSet<u64>,
    /// A probe renders these functions and no other.
    only: Option<BTreeSet<u64>>,
    counts: Mutex<FunctionCounts>,
    beside: Mutex<Option<Vec<Beside>>>,
}

impl FileHooks {
    fn new(run: &Arc<Run>, file: String, hash: &str) -> Self {
        Self {
            run: Arc::clone(run),
            file,
            hash: hash.to_string(),
            alone: false,
            excluded: BTreeSet::new(),
            only: None,
            counts: Mutex::default(),
            beside: Mutex::default(),
        }
    }

    fn unit(&self, unit: Unit, name: &str) -> UnitGuard {
        let (run, file, hash) = (Arc::clone(&self.run), self.file.clone(), self.hash.clone());
        // Functions render one at a time only in a probe. A render abandoned
        // at its deadline may still be running, and could be what dies.
        let one_at_a_time = match unit {
            Unit::Phase(_) => self.alone,
            Unit::Function(_) => self.only.is_some(),
        };
        let solo = one_at_a_time && run.in_flight.is_idle();
        run.record(&Record::Start {
            file: file.clone(),
            hash: hash.clone(),
            unit,
            solo,
        });
        run.in_flight.start(&file, unit, name);
        #[cfg(debug_assertions)]
        test_fault(&file, unit);
        UnitGuard::new(move || {
            run.in_flight.end(&file, unit);
            run.record(&Record::End { file, hash, unit });
        })
    }

    fn counted(&self) -> FunctionCounts {
        *self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn read_beside(&self) -> Option<Vec<Beside>> {
        self.beside
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

/// The fault the crash and hang tests ask a debug build for: the unit named by
/// `FISSION_DECOMP_DIR_TEST_ABORT` or `_HANG` (`<file>:<0xaddress or stage>`)
/// dies, or never ends, once its start is journaled.
#[cfg(debug_assertions)]
fn test_fault(file: &str, unit: Unit) {
    let named = |variable: &str| {
        std::env::var(variable).is_ok_and(|value| {
            value.rsplit_once(':').is_some_and(|(of, what)| {
                of == file
                    && match unit {
                        Unit::Function(address) => what == format!("{address:#x}"),
                        Unit::Phase(phase) => what == phase_name(phase),
                    }
            })
        })
    };
    if named("FISSION_DECOMP_DIR_TEST_ABORT") {
        std::process::abort();
    }
    while named("FISSION_DECOMP_DIR_TEST_HANG") {
        std::thread::park();
    }
}

impl DecompHooks for FileHooks {
    fn acquire(&self) -> Option<RenderPermit> {
        if self.only.is_some() {
            self.run.probe_gate.acquire()
        } else {
            self.run.gate.acquire()
        }
    }

    fn phase(&self, phase: Phase) -> UnitGuard {
        self.unit(Unit::Phase(phase), "")
    }

    fn function(&self, address: u64, name: &str) -> UnitGuard {
        self.unit(Unit::Function(address), name)
    }

    fn includes(&self, address: u64) -> bool {
        match &self.only {
            Some(only) => only.contains(&address),
            None => !self.excluded.contains(&address),
        }
    }

    /// A probe has to render, not print a kept row.
    fn keeps_rows(&self) -> bool {
        self.only.is_none()
    }

    fn counts(&self, counts: FunctionCounts) {
        *self.counts.lock().unwrap_or_else(PoisonError::into_inner) = counts;
    }

    fn loaded(&self, binary: &LoadedBinary) {
        let beside: Option<Vec<Beside>> = companions::candidates(binary)
            .into_iter()
            .map(|path| {
                Some(Beside {
                    sha256: file_sha256(&path),
                    path: path.into_os_string().into_string().ok()?,
                })
            })
            .collect();
        *self.beside.lock().unwrap_or_else(PoisonError::into_inner) = beside;
    }

    fn cache_tag(&self) -> Option<String> {
        Some(self.file.clone())
    }

    fn diagnostic(&self, line: &str) {
        eprintln!("{}: {line}", self.file);
    }

    fn diagnostic_object(&self, mut object: serde_json::Value) {
        if let Some(fields) = object.as_object_mut() {
            fields.insert("binary".to_string(), self.file.clone().into());
        }
        eprintln!("{object}");
    }
}

#[derive(Serialize)]
struct SkippedFile {
    path: String,
    reason: String,
}

/// A render abandoned at its deadline that had not ended when the run did.
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct StillRunning {
    path: String,
    address: String,
}

/// Work that was in flight when an earlier run died and, run alone by this
/// one, did not end the process.
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct NotReproduced {
    path: String,
    /// A function's address or a stage's name.
    unit: String,
}

#[derive(Serialize)]
struct Summary<'a> {
    results: &'a [FileRow],
    skipped: &'a [SkippedFile],
    still_running: &'a [StillRunning],
    not_reproduced: &'a [NotReproduced],
}

pub(crate) fn run_decomp_dir(args: DecompDirArgs) -> Result<()> {
    let mut logging =
        fission_core::logging::LoggingOptions::from_config(&fission_core::CONFIG.logging);
    logging.level = "warn".to_string();
    fission_core::logging::init_with_options(logging);

    check_output_location(&args.dir, &args.output)?;
    let entries = scan(&args.dir, &args.skip)?;
    warn_unmatched_skips(&args, &entries);
    std::fs::create_dir_all(&args.output)
        .with_context(|| format!("cannot create {}", args.output.display()))?;

    let (journal, mut records) = Journal::open(&args.output.join("journal.jsonl"))?;
    if args.force {
        journal.truncate().context("cannot clear the journal")?;
        records.clear();
    }
    let build = build_hash()?;
    let options = options_key(&args);
    let history = replay(&records, &build, &options);
    let jobs = args.jobs.unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
    });
    let run = Arc::new(Run::new(journal, jobs));
    run.record(&Record::RunStart {
        build: build.clone(),
        options,
    });
    run.check()?;

    let mut skipped = Vec::new();
    let mut attempted = Vec::new();
    for entry in &entries {
        if let FileClass::Skipped(reason) = &entry.class {
            let path = label(&entry.rel);
            report(&args, &format!("skipped  {path}  ({reason})"));
            skipped.push(SkippedFile {
                path,
                reason: reason.clone(),
            });
        } else {
            attempted.push(entry);
        }
    }
    // Analysis that runs on the shared pool is bounded by `--jobs` too. A
    // process that already built it keeps the one it has.
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs)
        .build_global();
    // Where there is no signal to catch, the default ends the process, which
    // a later run reads as a crash and clears by running the work alone.
    if crate::cli::interrupt::set_flag_on_interrupt(&INTERRUPTED).is_ok() {
        let _ = crate::cli::interrupt::also_flag_on_terminate();
    }
    let (results, not_reproduced) = decompile_all(&run, &args, &attempted, &history, &build)?;
    let still_running = still_running(&run);
    run.end(RunEndReason::Done);
    run.check()?;

    let summary = Summary {
        results: &results,
        skipped: &skipped,
        still_running: &still_running,
        not_reproduced: &not_reproduced,
    };
    let text = serde_json::to_string_pretty(&summary)? + "\n";
    let path = args.output.join("summary.json");
    write_whole(&path, text.as_bytes())
        .with_context(|| format!("cannot write {}", path.display()))?;
    if args.json {
        io::stdout().write_all(text.as_bytes())?;
    }

    // Under a contract the supervisor reads the rows and decides.
    let all_failed = !results.is_empty()
        && results
            .iter()
            .all(|row| matches!(row.status, Status::Failed | Status::Crashed));
    if all_failed && !crate::cli::contract::is_child() {
        bail!("every binary failed to decompile; see {}", path.display());
    }
    Ok(())
}

/// An attempted file and what is suspected of it.
struct Work<'a> {
    /// Its place in the summary.
    at: usize,
    entry: &'a ScanEntry,
    suspicion: Suspicion,
}

/// One row per entry, in the order of `entries`, and what did not fail when
/// run alone. What was in flight when an earlier run died goes first, one thing
/// at a time.
fn decompile_all(
    run: &Arc<Run>,
    args: &DecompDirArgs,
    entries: &[&ScanEntry],
    history: &History,
    build: &str,
) -> Result<(Vec<FileRow>, Vec<NotReproduced>)> {
    let stack_bytes = resolve_decomp_stack_size_bytes();
    let mut printed = Instant::now();
    let mut tick = || {
        if INTERRUPTED.load(Ordering::Relaxed) {
            interrupt(run, args, entries);
        }
        if printed.elapsed() >= PROGRESS_EVERY {
            complain(&run.in_flight.line(entries.len()));
            printed = Instant::now();
        }
    };

    // Largest first: what takes longest should not start last.
    let mut work: Vec<Work> = entries
        .iter()
        .enumerate()
        .map(|(at, &entry)| Work {
            at,
            entry,
            suspicion: Suspicion::of(history, &label(&entry.rel), &entry.hash),
        })
        .collect();
    work.sort_by_key(|work| (std::cmp::Reverse(work.entry.size), work.at));
    #[cfg(debug_assertions)]
    if std::env::var_os("FISSION_DECOMP_DIR_TEST_ORDER").is_some_and(|order| order == "reverse") {
        work.reverse();
    }

    // One run per file: the gate already renders one function at a time, and
    // loading a large program again for each would make recovery slow.
    let probes: Vec<(&ScanEntry, &BTreeSet<u64>)> = work
        .iter()
        .filter(|work| work.suspicion.crashed_stage.is_none())
        .filter(|work| !work.suspicion.suspect_functions.is_empty())
        .map(|work| (work.entry, &work.suspicion.suspect_functions))
        .collect();
    schedule(
        probes,
        &run.probe_gate,
        1,
        |(entry, _)| entry.hash.clone(),
        stack_bytes,
        |&(entry, functions)| {
            if let Err(error) = probe(run, args, entry, functions) {
                run.stop(format!("{error:#}"));
            }
        },
        &mut tick,
    );
    run.check()?;

    let each = |work: &Work| {
        let row = one_file(run, args, work.entry, &work.suspicion, history, build);
        match &row {
            Ok(row) => report(args, &status_line(row)),
            Err(error) => run.stop(format!("{error:#}")),
        }
        run.in_flight.file_done();
        forget(work.entry);
        (work.at, row.ok())
    };
    let mut suspects = suspects(&work);
    let (alone, together): (Vec<Work>, Vec<Work>) = work
        .into_iter()
        .partition(|work| !work.suspicion.suspect_stages.is_empty());
    let same_content = |work: &Work| work.entry.hash.clone();
    let mut done = schedule(
        alone,
        &run.gate,
        1,
        same_content,
        stack_bytes,
        &each,
        &mut tick,
    );
    run.check()?;
    // One abandoned and still running has not been cleared.
    suspects.retain(|(path, unit)| !run.in_flight.is_running(path, *unit));
    let mut survived: Vec<NotReproduced> = suspects
        .into_iter()
        .map(|(path, unit)| NotReproduced {
            path,
            unit: match unit {
                Unit::Function(address) => format!("{address:#x}"),
                Unit::Phase(phase) => phase_name(phase).to_string(),
            },
        })
        .collect();
    survived.sort();
    // Said before the rest is run: what takes several things at once to die
    // may die again.
    tell(&survived, history.crashed.is_empty());
    done.extend(schedule(
        together,
        &run.gate,
        // `--jobs` also bounds how many programs are held in memory.
        MAX_FILES_IN_FLIGHT.min(run.jobs),
        same_content,
        stack_bytes,
        &each,
        &mut tick,
    ));
    run.check()?;
    done.sort_by_key(|(at, _)| *at);
    let rows = done.into_iter().filter_map(|(_, row)| row).collect();
    Ok((rows, survived))
}

/// Everything this run runs alone to see whether it kills the process.
fn suspects(work: &[Work]) -> Vec<(String, Unit)> {
    let mut found = Vec::new();
    for work in work {
        if work.suspicion.crashed_stage.is_some() {
            continue;
        }
        let path = label(&work.entry.rel);
        let functions = work.suspicion.suspect_functions.iter();
        let stages = work.suspicion.suspect_stages.iter();
        found.extend(
            functions
                .map(|&address| Unit::Function(address))
                .chain(stages.map(|&phase| Unit::Phase(phase)))
                .map(|unit| (path.clone(), unit)),
        );
    }
    found
}

/// Say on stderr that `survived` ran alone. `nothing_died` is whether no death
/// has been reproduced so far.
fn tell(survived: &[NotReproduced], nothing_died: bool) {
    if survived.is_empty() {
        return;
    }
    for unit in survived {
        complain(&format!(
            "ran alone without dying: {} {}",
            unit.path, unit.unit
        ));
    }
    if nothing_died {
        complain(
            "nothing that was in flight when an earlier run died fails alone; if it dies again, \
             the cause takes several things at once (memory, for one): lower --jobs or --skip \
             the largest files",
        );
    }
}

/// Drop what a finished file left in process-wide state.
fn forget(entry: &ScanEntry) {
    fission_decompiler::forget_thumb_call_targets(&tagged_hash(&entry.hash, &label(&entry.rel)));
}

/// Ctrl+C or SIGTERM: say what was in flight, end the journal so that none of
/// it is condemned, and leave.
fn interrupt(run: &Run, args: &DecompDirArgs, entries: &[&ScanEntry]) -> ! {
    run.stop("interrupted".to_string());
    complain("interrupted");
    for unit in run.in_flight.snapshot() {
        complain(&format!(
            "still in flight: {} {} {}s",
            unit.file,
            unit.what,
            unit.age.as_secs()
        ));
        if let Some(entry) = entries.iter().find(|entry| label(&entry.rel) == unit.file) {
            let address = match unit.unit {
                Unit::Function(address) => Some(address),
                Unit::Phase(_) => None,
            };
            let command = reproduce_command(args, &entry.path, address);
            complain(&format!("    reproduce: {command}"));
        }
    }
    run.end(RunEndReason::Interrupted);
    for entry in entries {
        let output = output_path(&args.output, &entry.rel, args.json);
        let _ = std::fs::remove_file(temporary_path(&output));
    }
    let _ = std::fs::remove_file(probe_output(args));
    std::process::exit(130)
}

/// A line on stderr that, unlike `eprintln!`, a closed pipe does not turn into
/// a panic.
fn complain(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

/// Renders abandoned at their deadline and not ended since.
fn still_running(run: &Run) -> Vec<StillRunning> {
    let mut found: Vec<StillRunning> = run
        .in_flight
        .snapshot()
        .into_iter()
        .filter_map(|unit| match unit.unit {
            Unit::Function(address) => Some(StillRunning {
                path: unit.file,
                address: format!("{address:#x}"),
            }),
            Unit::Phase(_) => None,
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

/// Render the functions of one file that were in flight when a run died, one
/// at a time and with nothing else rendering. Surviving clears them; what is
/// printed is thrown away.
fn probe(
    run: &Arc<Run>,
    args: &DecompDirArgs,
    entry: &ScanEntry,
    functions: &BTreeSet<u64>,
) -> Result<()> {
    run.check()?;
    let file = label(&entry.rel);
    let temporary = probe_output(args);
    let hooks = Arc::new(FileHooks {
        alone: true,
        only: Some(functions.clone()),
        ..FileHooks::new(run, file.clone(), &entry.hash)
    });
    let cli = file_args(args, &entry.path, &temporary);
    // A failure it reports is the file's to report when it is run.
    let _ = guard_panic(|| execute_command_with(&cli, Some(hooks as _)));
    let _ = std::fs::remove_file(&temporary);
    forget(entry);
    run.check()?;
    // Also those the run never reached, but not one abandoned at its deadline
    // and still running: that one may yet end the process.
    for &address in functions {
        let unit = Unit::Function(address);
        if !run.in_flight.is_running(&file, unit) {
            run.record(&Record::End {
                file: file.clone(),
                hash: entry.hash.clone(),
                unit,
            });
        }
    }
    run.check()
}

/// Where a probe's output goes before it is thrown away: beside nothing that
/// could stand in its way.
fn probe_output(args: &DecompDirArgs) -> PathBuf {
    temporary_path(&args.output.join("probe"))
}

fn create_parent(path: &Path) -> Result<()> {
    let parent = path.parent().context("an output has a folder")?;
    std::fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))
}

/// Decompile one program, or reuse what an earlier run wrote for it.
fn one_file(
    run: &Arc<Run>,
    args: &DecompDirArgs,
    entry: &ScanEntry,
    suspicion: &Suspicion,
    history: &History,
    build: &str,
) -> Result<FileRow> {
    run.check()?;
    let file = label(&entry.rel);
    let output = output_path(&args.output, &entry.rel, args.json);
    let database = database_digest(args, &entry.path);
    // The file on disk must still be the one this row describes: a later run
    // over other content or options writes to the same path. A file the
    // process has died in gets a row that says so, and one with a suspect
    // stage has to be run to clear it.
    if suspicion.crashed_stage.is_none()
        && suspicion.crashed_functions.is_empty()
        && suspicion.suspect_stages.is_empty()
        && let Some(known) = history.ok.get(&(file.clone(), entry.hash.clone()))
        && known.database == database
        && known.beside.as_ref().is_some_and(|files| {
            files
                .iter()
                .all(|file| file_sha256(Path::new(&file.path)) == file.sha256)
        })
        && known.output_sha256.is_some()
        && known.output_sha256 == file_sha256(&output)
    {
        return Ok(known.clone());
    }

    let started = Instant::now();
    let mut row = FileRow {
        path: file.clone(),
        status: Status::Failed,
        functions_total: 0,
        functions_failed: 0,
        functions_timed_out: 0,
        output: None,
        output_sha256: None,
        database,
        beside: None,
        hash: entry.hash.clone(),
        build: build.to_string(),
        elapsed_ms: 0,
        error: None,
        crashed_functions: Vec::new(),
        reproduce: Vec::new(),
    };
    if let FileClass::Unloadable(reason) = &entry.class {
        row.error = Some(reason.clone());
    } else if let Some(phase) = suspicion.crashed_stage {
        row.status = Status::Crashed;
        row.error = Some(format!(
            "the process died in its {} stage in an earlier run",
            phase_name(phase)
        ));
        row.reproduce = vec![reproduce_command(args, &entry.path, None)];
    } else {
        let temporary = temporary_path(&output);
        let hooks = Arc::new(FileHooks {
            alone: !suspicion.suspect_stages.is_empty(),
            excluded: suspicion.crashed_functions.clone(),
            ..FileHooks::new(run, file, &entry.hash)
        });
        let cli = file_args(args, &entry.path, &temporary);
        let outcome = create_parent(&output).and_then(|()| {
            guard_panic(|| execute_command_with(&cli, Some(Arc::clone(&hooks) as _)))
        });
        if let Err(stopped) = run.check() {
            let _ = std::fs::remove_file(&temporary);
            return Err(stopped);
        }
        let counts = hooks.counted();
        row.beside = hooks.read_beside();
        row.functions_total = counts.total;
        row.functions_failed = counts.failed;
        row.functions_timed_out = counts.timed_out;
        let failing = counts.failed + counts.timed_out;
        let published = match outcome {
            // `decomp` calls this a failure too, but says so only outside a
            // contract.
            Ok(()) if counts.total > 0 && failing == counts.total => {
                row.error = Some("every function failed to decompile".to_string());
                Ok(None)
            }
            Ok(()) => publish(&temporary, &output).map(Some),
            Err(error) => Err(error),
        };
        match published {
            Ok(Some(sha256)) => {
                row.status = if failing > 0 || !suspicion.crashed_functions.is_empty() {
                    Status::Partial
                } else {
                    Status::Ok
                };
                row.output = Some(format!(
                    "files/{}.{}",
                    row.path,
                    if args.json { "json" } else { "c" }
                ));
                row.output_sha256 = Some(sha256);
            }
            Ok(None) => {}
            Err(error) if disk_full(&error) => {
                let _ = std::fs::remove_file(&temporary);
                return Err(error.context("the output disk is full; stopping"));
            }
            // Anything else is this file's failure and no other's.
            Err(error) => row.error = Some(format!("{error:#}")),
        }
        let _ = std::fs::remove_file(&temporary);
        leave_out(args, entry, &suspicion.crashed_functions, &mut row);
    }
    if row.output.is_none() {
        // What an earlier run wrote no longer describes this input.
        let _ = std::fs::remove_file(&output);
    }
    row.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    run.record(&Record::Result(row.clone()));
    run.check()?;
    Ok(row)
}

/// Move what was written to `temporary` into place; its SHA-256.
fn publish(temporary: &Path, output: &Path) -> Result<String> {
    let bytes =
        std::fs::read(temporary).with_context(|| format!("cannot read {}", temporary.display()))?;
    std::fs::rename(temporary, output)
        .with_context(|| format!("cannot write {}", output.display()))?;
    Ok(hex_sha256(&bytes))
}

/// The SHA-256 of a regular file; none when there is no such file to read.
fn file_sha256(path: &Path) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    std::fs::read(path).ok().map(|bytes| hex_sha256(&bytes))
}

/// Say in `row` which functions were left out, and how to see each die.
fn leave_out(
    args: &DecompDirArgs,
    entry: &ScanEntry,
    functions: &BTreeSet<u64>,
    row: &mut FileRow,
) {
    if functions.is_empty() {
        return;
    }
    row.crashed_functions = functions.iter().map(|at| format!("{at:#x}")).collect();
    row.error.get_or_insert_with(|| {
        format!(
            "left out {} function(s) the process died rendering in an earlier run",
            functions.len()
        )
    });
    row.reproduce = std::iter::once(None)
        .chain(functions.iter().copied().map(Some))
        .map(|address| reproduce_command(args, &entry.path, address))
        .collect();
}

/// The `decomp` that does to `binary`, or to one function of it, what this run
/// did.
fn reproduce_command(args: &DecompDirArgs, binary: &Path, address: Option<u64>) -> String {
    let mut command = vec!["fission_cli".to_string()];
    if args.load.no_analysis_db {
        command.push("--no-db".to_string());
    }
    for path in &args.load.library_paths {
        command.push(format!("--library-path {}", quoted(path)));
    }
    if args.no_unpack {
        command.push("--no-unpack".to_string());
    }
    command.push("decomp".to_string());
    command.push(quoted(binary));
    command.push(match address {
        Some(address) => format!("--addr {address:#x}"),
        None if args.json => "--all --json".to_string(),
        None => "--project".to_string(),
    });
    command.join(" ")
}

/// `path` as one word of a command line.
fn quoted(path: &Path) -> String {
    let text = path.display().to_string();
    let plain = |c: char| {
        c.is_ascii_alphanumeric() || "_-./+=,@:".contains(c) || (cfg!(windows) && c == '\\')
    };
    if !text.is_empty() && text.chars().all(plain) {
        text
    } else if cfg!(windows) {
        format!("\"{text}\"")
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

/// The `decomp <file> --project` (or `--all --json`) that `run` asks for.
fn file_args(run: &DecompDirArgs, file: &Path, out: &Path) -> OneShotArgs {
    OneShotArgs {
        binary: file.to_path_buf(),
        decomp_all: true,
        project: !run.json,
        json: run.json,
        output: Some(out.to_path_buf()),
        decomp_jobs: run.jobs,
        timeout_ms: run.timeout_ms,
        work_limits: run.work_limit.clone(),
        no_warnings: run.no_warnings,
        include_nonuser_functions: run.include_nonuser_functions,
        no_stats: run.no_stats,
        library_paths: run.load.library_paths.clone(),
        no_analysis_db: run.load.no_analysis_db,
        no_unpack: run.no_unpack,
        ..OneShotArgs::default()
    }
}

/// A panic while loading, discovering or assembling fails that file only.
fn guard_panic(run: impl FnOnce() -> Result<()>) -> Result<()> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).unwrap_or_else(|payload| {
        let message = payload
            .downcast_ref::<&str>()
            .map(|text| (*text).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        Err(anyhow!("the decompiler panicked: {message}"))
    })
}

/// Results are reused only between runs of the same executable.
fn build_hash() -> Result<String> {
    let path = std::env::current_exe().context("cannot name the running executable")?;
    let bytes = std::fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(hex_sha256(&bytes))
}

/// Every option that changes what is written.
fn options_key(args: &DecompDirArgs) -> String {
    format!(
        "{:?}",
        (
            args.json,
            resolve_resource_limits(&args.work_limit),
            args.no_warnings,
            args.include_nonuser_functions,
            args.no_stats,
            &args.load.library_paths,
            args.load.no_analysis_db,
            args.no_unpack,
            fission_core::resource_roots::user_signature_dirs(),
            fission_core::resource_roots::cli_resource_bundle_root(),
        )
    )
}

/// The saved decisions `decomp` would apply to `binary`, by content.
fn database_digest(args: &DecompDirArgs, binary: &Path) -> Option<String> {
    if args.load.no_analysis_db {
        return None;
    }
    let bytes = std::fs::read(fission_project::Project::default_path(binary)).ok()?;
    Some(hex_sha256(&bytes))
}

/// `rel` as the rows and the journal name it: `/`-separated, and distinct
/// even for names that are not UTF-8.
fn label(rel: &Path) -> String {
    rel.components()
        .map(|part| {
            let part = part.as_os_str();
            match part.to_str() {
                Some(text) => text.to_string(),
                None => part.as_encoded_bytes().escape_ascii().to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn warn_unmatched_skips(args: &DecompDirArgs, entries: &[ScanEntry]) {
    for skip in &args.skip {
        let wanted: PathBuf = skip
            .components()
            .filter(|part| !matches!(part, Component::CurDir))
            .collect();
        if !entries.iter().any(|entry| entry.rel.starts_with(&wanted)) {
            eprintln!(
                "warning: --skip {} matches nothing under {}",
                skip.display(),
                args.dir.display()
            );
        }
    }
}

/// One line per file, on stderr when stdout is the summary.
fn report(args: &DecompDirArgs, line: &str) {
    if args.json {
        eprintln!("{line}");
    } else {
        // A closed pipe must not end the run.
        let _ = writeln!(io::stdout(), "{line}");
    }
}

fn status_line(row: &FileRow) -> String {
    let status = match row.status {
        Status::Ok => "ok",
        Status::Partial => "partial",
        Status::Failed => "failed",
        Status::Crashed => "crashed",
    };
    let mut line = format!("{status:<8} {}", row.path);
    if let Some(output) = &row.output {
        line.push_str(&format!("  -> {output}"));
    }
    if row.functions_failed + row.functions_timed_out > 0 {
        line.push_str(&format!(
            "  ({} functions failed, {} timed out)",
            row.functions_failed, row.functions_timed_out
        ));
    }
    if let Some(error) = &row.error {
        line.push_str(&format!("  ({error})"));
    }
    for command in &row.reproduce {
        line.push_str(&format!("\n    reproduce: {command}"));
    }
    line
}

/// `<output>.partial-<pid>`, beside the output so the rename stays on one
/// file system.
fn temporary_path(output: &Path) -> PathBuf {
    let mut path = output.as_os_str().to_os_string();
    path.push(format!(".partial-{}", std::process::id()));
    PathBuf::from(path)
}

/// Write `bytes` so that the file, once there, is complete.
fn write_whole(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = temporary_path(path);
    std::fs::write(&temporary, bytes)?;
    std::fs::rename(&temporary, path)
}

fn disk_full(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::StorageFull)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stopped_run_stays_stopped() {
        let out = fission_util::tempdir::tempdir().unwrap();
        let (journal, _) = Journal::open(&out.path().join("journal.jsonl")).unwrap();
        let run = Run::new(journal, 1);
        run.stop("disk gone".to_string());
        assert!(run.check().is_err());
        // Every file in flight has to see it, not only the first to ask.
        assert!(run.check().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_reproduce_command_keeps_a_path_in_one_word() {
        assert_eq!(
            quoted(Path::new("/a/lib-1.0/libx.so")),
            "/a/lib-1.0/libx.so"
        );
        assert_eq!(quoted(Path::new("/a b/c")), "'/a b/c'");
        assert_eq!(quoted(Path::new("it's")), r"'it'\''s'");
    }

    #[test]
    fn a_panic_becomes_that_files_error() {
        let error = guard_panic(|| panic!("boom {}", 7)).unwrap_err();
        assert!(error.to_string().ends_with("panicked: boom 7"), "{error}");
        guard_panic(|| Ok(())).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn names_that_are_not_utf8_keep_distinct_labels() {
        use std::os::unix::ffi::OsStrExt;
        let of = |name: &[u8]| label(&Path::new("lib").join(std::ffi::OsStr::from_bytes(name)));
        assert_eq!(of(b"a b.so"), "lib/a b.so");
        assert_ne!(of(b"n\xff"), of(b"n\xfe"));
    }
}
