//! `verify` over several functions: one at a time, or on `--jobs` workers.
//!
//! A function is verified from decompile to verdict on one worker: its
//! PreHIR is not `Send`, and every call restores the emulator's baseline, so
//! no function sees another's state. Each worker has the emulator harness the
//! sequential path would build. The rows are therefore exactly the sequential
//! rows; only the wall time changes. A row waits in a buffer until every
//! earlier function has printed, so a long function holds back the lines after
//! it but never reorders them. Workers claim at most [`LEAD_PER_WORKER`]
//! functions each ahead of the next row to print, so the buffer stays bounded.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, PoisonError, mpsc};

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

/// What every function of the batch is verified against.
#[derive(Clone, Copy)]
pub(super) struct Context<'a> {
    pub(super) args: &'a VerifyArgs,
    pub(super) binary: &'a LoadedBinary,
    pub(super) facts: &'a FactStore,
}

/// Verify `functions`, printing a row per function when `batch` or `--json`,
/// and add what the summary counts to `totals`.
pub(super) fn run(
    ctx: Context<'_>,
    functions: &[FunctionInfo],
    batch: bool,
    totals: &mut VerifyTotals,
) -> Result<()> {
    match jobs(ctx.args, functions.len()) {
        1 => sequential(ctx, functions, batch, totals),
        jobs => parallel(ctx, functions, jobs, totals),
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
    ctx: Context<'_>,
    functions: &[FunctionInfo],
    batch: bool,
    totals: &mut VerifyTotals,
) -> Result<()> {
    let Context {
        args,
        binary,
        facts,
    } = ctx;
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

/// Functions a worker may claim ahead of the next row to print, per worker.
/// A buffered row is a few KB of JSON, so a full window is a few MB: the
/// buffer is bounded by the worker count, not by the batch. It is wide enough
/// that one slow function (a budget-exhausting `memset`) does not stall the
/// others; 8 per worker measurably did.
const LEAD_PER_WORKER: usize = 256;

/// Where the batch stands: the next function to claim and how many rows are
/// already printed.
struct Progress {
    next: usize,
    printed: usize,
}

/// The functions the workers share, and whether an error ended the batch.
struct Queue<'a> {
    functions: &'a [FunctionInfo],
    lead: usize,
    progress: Mutex<Progress>,
    moved: Condvar,
    stop: AtomicBool,
}

impl<'a> Queue<'a> {
    fn new(functions: &'a [FunctionInfo], jobs: usize) -> Self {
        Self {
            functions,
            lead: jobs * LEAD_PER_WORKER,
            progress: Mutex::new(Progress {
                next: 0,
                printed: 0,
            }),
            moved: Condvar::new(),
            stop: AtomicBool::new(false),
        }
    }

    /// The next function, once it is at most `lead` ahead of the rows printed.
    /// The row that holds printing back was claimed earlier, so the wait ends.
    fn claim(&self) -> Option<(usize, &'a FunctionInfo)> {
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        while !self.stopped() && progress.next < self.functions.len() {
            if progress.next < progress.printed + self.lead {
                let index = progress.next;
                progress.next += 1;
                return Some((index, &self.functions[index]));
            }
            progress = self
                .moved
                .wait(progress)
                .unwrap_or_else(PoisonError::into_inner);
        }
        None
    }

    /// Rows `0..printed` are out; workers may claim further ahead.
    fn printed(&self, printed: usize) {
        self.progress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .printed = printed;
        self.moved.notify_all();
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// End the batch: no worker claims another function.
    fn halt(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.moved.notify_all();
    }
}

/// Halts the batch if its worker unwinds, so the others do not wait for a row
/// that will never arrive.
struct HaltOnPanic<'q, 'a>(&'q Queue<'a>);

impl Drop for HaltOnPanic<'_, '_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.halt();
        }
    }
}

/// One worker: claim functions until none are left, verifying each with an
/// emulator of its own.
fn work(ctx: Context<'_>, queue: &Queue<'_>, rows: &mpsc::Sender<(usize, Row)>) -> VerifyTotals {
    let Context {
        args,
        binary,
        facts,
    } = ctx;
    let mut harness = verify_harness(args, || {
        load::load_execution_image(&args.binary, &args.load)
    });
    let _halt = HaltOnPanic(queue);
    let mut mine = VerifyTotals::default();
    while let Some((index, func)) = queue.claim() {
        let row = verify_function_value(args, binary, facts, func, true, &mut harness, &mut mine);
        if row.is_err() {
            queue.halt();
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
    ctx: Context<'_>,
    functions: &[FunctionInfo],
    jobs: usize,
    totals: &mut VerifyTotals,
) -> Result<()> {
    let queue = Queue::new(functions, jobs);
    let (sender, receiver) = mpsc::channel();
    let mut ordered = InOrder::default();
    let worker_totals = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..jobs)
            .map(|_| {
                let sender = sender.clone();
                let queue = &queue;
                scope.spawn(move || work(ctx, queue, &sender))
            })
            .collect();
        drop(sender);
        for (index, row) in receiver {
            ordered.push(index, row);
            queue.printed(ordered.printed);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn functions(count: usize) -> Vec<FunctionInfo> {
        (0..count)
            .map(|index| FunctionInfo {
                address: index as u64,
                ..Default::default()
            })
            .collect()
    }

    #[test]
    fn claims_stop_a_window_ahead_of_the_rows_printed_and_resume_when_one_prints() {
        let functions = functions(LEAD_PER_WORKER + 4);
        let queue = Queue::new(&functions, 1);
        let window = queue.lead;
        let (claimed, resumed) = std::thread::scope(|scope| {
            let (sender, receiver) = mpsc::channel();
            let queue = &queue;
            let worker = scope.spawn(move || {
                while let Some((index, _)) = queue.claim() {
                    sender.send(index).unwrap();
                }
            });
            let first: Vec<usize> = (0..window)
                .map(|_| receiver.recv_timeout(Duration::from_secs(5)).unwrap())
                .collect();
            // Row 0 is still running: nothing past the window is claimed.
            assert!(
                receiver.recv_timeout(Duration::from_millis(200)).is_err(),
                "a worker ran past the window while row 0 was unprinted"
            );
            queue.printed(1);
            let next = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            queue.halt();
            worker.join().unwrap();
            (first, next)
        });
        assert_eq!(claimed, (0..window).collect::<Vec<_>>());
        assert_eq!(resumed, window);
    }

    #[test]
    fn halting_wakes_a_worker_that_waits_for_the_window() {
        let functions = functions(LEAD_PER_WORKER + 4);
        let queue = Queue::new(&functions, 1);
        for _ in 0..queue.lead {
            assert!(queue.claim().is_some());
        }
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| queue.claim().is_none());
            std::thread::sleep(Duration::from_millis(100));
            queue.halt();
            assert!(waiting.join().unwrap());
        });
    }
}
