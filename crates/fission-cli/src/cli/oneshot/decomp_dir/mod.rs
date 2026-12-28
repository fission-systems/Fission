//! `decomp-dir`: decompile every program under a folder in one process.
//!
//! Each binary goes through the `execute_command` path `decomp` uses. What
//! this adds is a scheduler that keeps a few binaries in flight under one
//! limit on renders, a journal of what is in flight, and a summary.

pub(crate) mod journal;
pub(crate) mod scan;
mod scheduler;

use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;

use self::journal::{FileRow, History, Journal, Record, RunEndReason, Status, Unit, replay};
use self::scan::{FileClass, ScanEntry, check_output_location, hex_sha256, output_path, scan};
use self::scheduler::{MAX_FILES_IN_FLIGHT, schedule};
use super::execute_command_with;
use super::rust_decomp::hooks::{
    DecompHooks, FunctionCounts, Phase, RenderGate, RenderPermit, UnitGuard, tagged_hash,
};
use super::rust_decomp::{resolve_decomp_stack_size_bytes, resolve_resource_limits};
use crate::cli::args::{DecompDirArgs, OneShotArgs};

/// What every file of a run shares.
struct Run {
    journal: Journal,
    gate: Arc<RenderGate>,
    /// Why the run is stopping. Set once; every file in flight reads it.
    stopped: OnceLock<String>,
}

impl Run {
    fn record(&self, record: &Record) {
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
    }

    fn check(&self) -> Result<()> {
        match self.stopped.get() {
            Some(why) => Err(anyhow!("{why}")),
            None => Ok(()),
        }
    }
}

/// The hooks of one file's `decomp`.
struct FileHooks {
    run: Arc<Run>,
    file: String,
    hash: String,
    counts: Mutex<FunctionCounts>,
}

impl FileHooks {
    fn unit(&self, unit: Unit) -> UnitGuard {
        let (run, file, hash) = (Arc::clone(&self.run), self.file.clone(), self.hash.clone());
        run.record(&Record::Start {
            file: file.clone(),
            hash: hash.clone(),
            unit,
            solo: false,
        });
        UnitGuard::new(move || run.record(&Record::End { file, hash, unit }))
    }

    fn counted(&self) -> FunctionCounts {
        *self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl DecompHooks for FileHooks {
    fn acquire(&self) -> Option<RenderPermit> {
        self.run.gate.acquire()
    }

    fn phase(&self, phase: Phase) -> UnitGuard {
        self.unit(Unit::Phase(phase))
    }

    fn function(&self, address: u64, _name: &str) -> UnitGuard {
        self.unit(Unit::Function(address))
    }

    fn counts(&self, counts: FunctionCounts) {
        *self.counts.lock().unwrap_or_else(PoisonError::into_inner) = counts;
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

#[derive(Serialize)]
struct StillRunning {
    path: String,
    address: String,
}

#[derive(Serialize)]
struct Summary<'a> {
    results: &'a [FileRow],
    skipped: &'a [SkippedFile],
    still_running: &'a [StillRunning],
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
    let run = Arc::new(Run {
        journal,
        gate: RenderGate::new(jobs),
        stopped: OnceLock::new(),
    });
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
    let results = decompile_all(&run, &args, &attempted, &history, &build)?;
    run.record(&Record::RunEnd {
        reason: RunEndReason::Done,
    });
    run.check()?;

    let summary = Summary {
        results: &results,
        skipped: &skipped,
        still_running: &[],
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

/// One row per entry, in the order of `entries`.
fn decompile_all(
    run: &Arc<Run>,
    args: &DecompDirArgs,
    entries: &[&ScanEntry],
    history: &History,
    build: &str,
) -> Result<Vec<FileRow>> {
    // Largest first: what takes longest should not start last.
    let mut work: Vec<(usize, &ScanEntry)> = entries.iter().copied().enumerate().collect();
    work.sort_by_key(|(at, entry)| (std::cmp::Reverse(entry.size), *at));
    #[cfg(debug_assertions)]
    if std::env::var_os("FISSION_DECOMP_DIR_TEST_ORDER").is_some_and(|order| order == "reverse") {
        work.reverse();
    }
    let mut done = schedule(
        work,
        &run.gate,
        MAX_FILES_IN_FLIGHT,
        |(_, entry)| entry.hash.clone(),
        resolve_decomp_stack_size_bytes(),
        |(at, entry)| {
            let row = one_file(run, args, entry, history, build);
            match &row {
                Ok(row) => report(args, &status_line(row)),
                Err(error) => run.stop(format!("{error:#}")),
            }
            fission_decompiler::forget_thumb_call_targets(&tagged_hash(
                &entry.hash,
                &label(&entry.rel),
            ));
            (*at, row.ok())
        },
        || {},
    );
    run.check()?;
    done.sort_by_key(|(at, _)| *at);
    Ok(done.into_iter().filter_map(|(_, row)| row).collect())
}

/// Decompile one program, or reuse what an earlier run wrote for it.
fn one_file(
    run: &Arc<Run>,
    args: &DecompDirArgs,
    entry: &ScanEntry,
    history: &History,
    build: &str,
) -> Result<FileRow> {
    run.check()?;
    let file = label(&entry.rel);
    let output = output_path(&args.output, &entry.rel, args.json);
    let database = database_digest(args, &entry.path);
    // The file on disk must still be the one this row describes: a later run
    // over other content or options writes to the same path.
    if let Some(known) = history.ok.get(&(file.clone(), entry.hash.clone()))
        && known.database == database
        && std::fs::read(&output).is_ok_and(|bytes| known.output_sha256 == Some(hex_sha256(&bytes)))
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
        hash: entry.hash.clone(),
        build: build.to_string(),
        elapsed_ms: 0,
        error: None,
        crashed_functions: Vec::new(),
        reproduce: Vec::new(),
    };
    if let FileClass::Unloadable(reason) = &entry.class {
        row.error = Some(reason.clone());
    } else {
        let parent = output.parent().context("an output has a folder")?;
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
        let temporary = temporary_path(&output);
        let hooks = Arc::new(FileHooks {
            run: Arc::clone(run),
            file,
            hash: entry.hash.clone(),
            counts: Mutex::default(),
        });
        let cli = file_args(args, &entry.path, &temporary);
        let outcome = guard_panic(|| execute_command_with(&cli, Some(Arc::clone(&hooks) as _)));
        if let Err(stopped) = run.check() {
            let _ = std::fs::remove_file(&temporary);
            return Err(stopped);
        }
        let counts = hooks.counted();
        row.functions_total = counts.total;
        row.functions_failed = counts.failed;
        row.functions_timed_out = counts.timed_out;
        let failing = counts.failed + counts.timed_out;
        match outcome {
            // `decomp` calls this a failure too, but says so only outside a
            // contract.
            Ok(()) if counts.total > 0 && failing == counts.total => {
                row.error = Some("every function failed to decompile".to_string());
            }
            Ok(()) => {
                let bytes = std::fs::read(&temporary)
                    .with_context(|| format!("cannot read {}", temporary.display()))?;
                std::fs::rename(&temporary, &output)
                    .with_context(|| format!("cannot write {}", output.display()))?;
                row.status = if failing > 0 {
                    Status::Partial
                } else {
                    Status::Ok
                };
                row.output = Some(format!(
                    "files/{}.{}",
                    row.path,
                    if args.json { "json" } else { "c" }
                ));
                row.output_sha256 = Some(hex_sha256(&bytes));
            }
            Err(error) if disk_full(&error) => {
                let _ = std::fs::remove_file(&temporary);
                return Err(error.context("the output disk is full; stopping"));
            }
            Err(error) => row.error = Some(format!("{error:#}")),
        }
        let _ = std::fs::remove_file(&temporary);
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
        let run = Run {
            journal,
            gate: RenderGate::new(1),
            stopped: OnceLock::new(),
        };
        run.stop("disk gone".to_string());
        assert!(run.check().is_err());
        // Every file in flight has to see it, not only the first to ask.
        assert!(run.check().is_err());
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
