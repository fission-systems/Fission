//! `verify` over several functions: one at a time, or on `--jobs` workers.
//!
//! A function is verified from decompile to verdict on one worker: its
//! PreHIR is not `Send`, and every call restores the emulator's baseline, so
//! no function sees another's state. Each worker has the emulator harness the
//! sequential path would build. The rows are therefore exactly the sequential
//! rows; only the wall time changes. A row waits in a buffer until every
//! earlier function has printed, so a long function holds back the lines after
//! it but never reorders them.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;

use anyhow::Result;
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_static::analysis::decomp::facts::FactStore;

use super::{VerifyTotals, load, verify_function_value, verify_harness};
use crate::cli::args::VerifyArgs;

/// The most workers a batch starts without `--jobs`: the machine-wide build
/// and test jobs setting, so a shared machine stays usable.
const DEFAULT_VERIFY_JOBS: usize = 4;

/// One function's finished row, or the error that stopped it.
type Row = Result<serde_json::Map<String, serde_json::Value>>;

/// Verify `functions`, printing a row per function when `batch` or `--json`,
/// and add what the summary counts to `totals`.
pub(super) fn run(
    args: &VerifyArgs,
    binary: &LoadedBinary,
    facts: &FactStore,
    functions: &[FunctionInfo],
    batch: bool,
    totals: &mut VerifyTotals,
) -> Result<()> {
    match jobs(args, functions.len()) {
        1 => sequential(args, binary, facts, functions, batch, totals),
        jobs => parallel(args, binary, facts, functions, jobs, totals),
    }
}

/// Whether the batch may spread over workers: a single function, `--mutate`
/// and `--cross-check-oracle` (their kill and oracle totals are not merged
/// across workers) run on one thread.
fn may_spread(args: &VerifyArgs, functions: usize) -> bool {
    functions >= 2 && !args.mutate && !args.cross_check_oracle
}

/// `--jobs`, else the available cores (at most [`DEFAULT_VERIFY_JOBS`]).
fn requested_jobs(args: &VerifyArgs) -> usize {
    match args.jobs {
        Some(jobs) => jobs.get(),
        None => std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(DEFAULT_VERIFY_JOBS),
    }
}

/// How many functions to verify at once, never more than there are functions.
pub(super) fn jobs(args: &VerifyArgs, functions: usize) -> usize {
    if may_spread(args, functions) {
        requested_jobs(args).min(functions)
    } else {
        1
    }
}

fn sequential(
    args: &VerifyArgs,
    binary: &LoadedBinary,
    facts: &FactStore,
    functions: &[FunctionInfo],
    batch: bool,
    totals: &mut VerifyTotals,
) -> Result<()> {
    let mut harness = verify_harness(args, || {
        load::load_execution_image(&args.binary, &args.load)
    });
    for func in functions {
        let out = verify_function_value(args, binary, facts, func, batch, &mut harness, totals)?;
        if batch || args.json {
            println!("{}", serde_json::Value::Object(out));
        }
    }
    Ok(())
}

/// The functions the workers share: the next one to claim, and whether an
/// error ended the batch.
struct Queue<'a> {
    functions: &'a [FunctionInfo],
    next: AtomicUsize,
    stop: AtomicBool,
}

impl Queue<'_> {
    fn claim(&self) -> Option<(usize, &FunctionInfo)> {
        if self.stop.load(Ordering::Relaxed) {
            return None;
        }
        let index = self.next.fetch_add(1, Ordering::Relaxed);
        self.functions.get(index).map(|func| (index, func))
    }
}

/// One worker: claim functions until none are left, verifying each with an
/// emulator of its own.
fn work(
    args: &VerifyArgs,
    binary: &LoadedBinary,
    facts: &FactStore,
    queue: &Queue<'_>,
    rows: &mpsc::Sender<(usize, Row)>,
) -> VerifyTotals {
    let mut harness = verify_harness(args, || {
        load::load_execution_image(&args.binary, &args.load)
    });
    let mut mine = VerifyTotals::default();
    while let Some((index, func)) = queue.claim() {
        let row = verify_function_value(args, binary, facts, func, true, &mut harness, &mut mine);
        if row.is_err() {
            queue.stop.store(true, Ordering::Relaxed);
        }
        if rows.send((index, row)).is_err() {
            break;
        }
    }
    mine
}

/// Rows in the order the functions were given, whatever order they finish.
#[derive(Default)]
struct InOrder {
    pending: BTreeMap<usize, Row>,
    printed: usize,
    error: Option<anyhow::Error>,
}

impl InOrder {
    fn push(&mut self, index: usize, row: Row) {
        self.pending.insert(index, row);
        while let Some(row) = self.pending.remove(&self.printed) {
            self.print(row);
            self.printed += 1;
        }
    }

    fn print(&mut self, row: Row) {
        match row {
            Ok(out) => println!("{}", serde_json::Value::Object(out)),
            Err(err) => {
                self.error.get_or_insert(err);
            }
        }
    }
}

fn parallel(
    args: &VerifyArgs,
    binary: &LoadedBinary,
    facts: &FactStore,
    functions: &[FunctionInfo],
    jobs: usize,
    totals: &mut VerifyTotals,
) -> Result<()> {
    let queue = Queue {
        functions,
        next: AtomicUsize::new(0),
        stop: AtomicBool::new(false),
    };
    let (sender, receiver) = mpsc::channel();
    let mut ordered = InOrder::default();
    let worker_totals = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..jobs)
            .map(|_| {
                let sender = sender.clone();
                let queue = &queue;
                scope.spawn(move || work(args, binary, facts, queue, &sender))
            })
            .collect();
        drop(sender);
        for (index, row) in receiver {
            ordered.push(index, row);
        }
        workers
            .into_iter()
            .map(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect::<Vec<_>>()
    });
    for mine in worker_totals {
        totals.merge(mine);
    }
    ordered.error.map_or(Ok(()), Err)
}
