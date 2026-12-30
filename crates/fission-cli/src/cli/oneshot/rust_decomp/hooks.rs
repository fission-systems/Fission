//! What a process that hosts several `decomp`s needs from each of them: one
//! limit on renders, a record of what is in flight, and a way to leave
//! functions out. `decomp` itself passes no hooks.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};

/// The content hash a hosted file is cached under.
pub(crate) fn tagged_hash(hash: &str, tag: &str) -> String {
    format!("{hash}+{tag}")
}

/// A stage of one binary's run that is not a single function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    Load,
    Discover,
    Facts,
    Assemble,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FunctionCounts {
    /// Functions the output has a row for.
    pub(crate) total: u64,
    /// Rows that report a failure other than a timeout.
    pub(crate) failed: u64,
    pub(crate) timed_out: u64,
}

/// Runs its closure when dropped. A unit a process dies inside is never
/// dropped, which is how a crash is told from an end.
pub(crate) struct UnitGuard(Option<Box<dyn FnOnce() + Send>>);

impl UnitGuard {
    pub(crate) fn none() -> Self {
        Self(None)
    }

    pub(crate) fn new(end: impl FnOnce() + Send + 'static) -> Self {
        Self(Some(Box::new(end)))
    }
}

impl Drop for UnitGuard {
    fn drop(&mut self) {
        if let Some(end) = self.0.take() {
            end();
        }
    }
}

struct GateState {
    idle: usize,
    waiting: usize,
    peak: usize,
    closed: bool,
}

/// The most renders inside their deadline at once, across every batch that
/// shares the gate.
pub(crate) struct RenderGate {
    permits: usize,
    state: Mutex<GateState>,
    changed: Condvar,
}

/// One render's place in the gate, given back on drop.
pub(crate) struct RenderPermit(Arc<RenderGate>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GateSnapshot {
    pub(crate) idle: usize,
    pub(crate) waiting: usize,
    /// The most permits ever out at once.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) peak: usize,
}

impl RenderGate {
    pub(crate) fn new(permits: usize) -> Arc<Self> {
        let permits = permits.max(1);
        Arc::new(Self {
            permits,
            state: Mutex::new(GateState {
                idle: permits,
                waiting: 0,
                peak: 0,
                closed: false,
            }),
            changed: Condvar::new(),
        })
    }

    /// Wait for a permit; `None` once the gate is closed.
    pub(crate) fn acquire(self: &Arc<Self>) -> Option<RenderPermit> {
        let mut state = self.lock();
        state.waiting += 1;
        while state.idle == 0 && !state.closed {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.waiting -= 1;
        if state.closed {
            return None;
        }
        state.idle -= 1;
        state.peak = state.peak.max(self.permits - state.idle);
        Some(RenderPermit(Arc::clone(self)))
    }

    /// Let no further render start, and wake everything waiting to.
    pub(crate) fn close(&self) {
        self.lock().closed = true;
        self.changed.notify_all();
    }

    pub(crate) fn snapshot(&self) -> GateSnapshot {
        let state = self.lock();
        GateSnapshot {
            idle: state.idle,
            waiting: state.waiting,
            peak: state.peak,
        }
    }

    fn lock(&self) -> MutexGuard<'_, GateState> {
        // A render that panics holds no lock; the counts stay consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for RenderPermit {
    fn drop(&mut self) {
        self.0.lock().idle += 1;
        self.0.changed.notify_one();
    }
}

pub(crate) trait DecompHooks: Send + Sync {
    fn acquire(&self) -> Option<RenderPermit>;

    fn phase(&self, _phase: Phase) -> UnitGuard {
        UnitGuard::none()
    }

    /// Called on the thread that renders the function.
    fn function(&self, _address: u64, _name: &str) -> UnitGuard {
        UnitGuard::none()
    }

    /// Whether to render the function at `address` at all.
    fn includes(&self, _address: u64) -> bool {
        true
    }

    /// Whether rows may be read from and written to the analysis cache.
    fn keeps_rows(&self) -> bool {
        true
    }

    fn counts(&self, _counts: FunctionCounts) {}

    /// The program as loaded, before anything reads it.
    fn loaded(&self, _binary: &fission_loader::loader::LoadedBinary) {}

    /// Keeps this file's cache entries apart from those of another file with
    /// the same bytes.
    fn cache_tag(&self) -> Option<String> {
        None
    }

    /// A line `decomp` would print on stderr.
    fn diagnostic(&self, line: &str) {
        eprintln!("{line}")
    }

    /// A JSON diagnostic `decomp` would print on stderr, one object per line.
    fn diagnostic_object(&self, object: serde_json::Value) {
        eprintln!("{object}")
    }
}

pub(crate) type Hooks = Option<Arc<dyn DecompHooks>>;

/// Print `line` through the hooks, or on stderr as `decomp` does.
pub(crate) fn say(hooks: &Hooks, line: &str) {
    match hooks {
        Some(hooks) => hooks.diagnostic(line),
        None => eprintln!("{line}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn the_gate_never_hands_out_more_than_its_permits() {
        let gate = RenderGate::new(2);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let _permit = gate.acquire().expect("open gate");
                    std::thread::sleep(Duration::from_millis(20));
                });
            }
        });
        let snapshot = gate.snapshot();
        assert_eq!((snapshot.peak, snapshot.idle, snapshot.waiting), (2, 2, 0));
    }

    /// Hooks that leave one address out and record the rest.
    struct Watching {
        gate: Arc<RenderGate>,
        left_out: Option<u64>,
        stages: Arc<Mutex<Vec<(Phase, bool)>>>,
        rendered: Mutex<Vec<u64>>,
        counts: Mutex<Vec<FunctionCounts>>,
    }

    impl Watching {
        fn new(left_out: Option<u64>) -> Arc<Self> {
            Arc::new(Self {
                gate: RenderGate::new(2),
                left_out,
                stages: Arc::default(),
                rendered: Mutex::default(),
                counts: Mutex::default(),
            })
        }
    }

    impl DecompHooks for Watching {
        fn acquire(&self) -> Option<RenderPermit> {
            self.gate.acquire()
        }

        fn phase(&self, phase: Phase) -> UnitGuard {
            let stages = Arc::clone(&self.stages);
            stages.lock().unwrap().push((phase, true));
            UnitGuard::new(move || stages.lock().unwrap().push((phase, false)))
        }

        fn function(&self, address: u64, _name: &str) -> UnitGuard {
            self.rendered.lock().unwrap().push(address);
            UnitGuard::none()
        }

        fn includes(&self, address: u64) -> bool {
            Some(address) != self.left_out
        }

        fn counts(&self, counts: FunctionCounts) {
            self.counts.lock().unwrap().push(counts);
        }
    }

    /// The rows of `decomp --all --json` on the fixture, without what records
    /// time.
    fn decomp_all(hooks: Option<Arc<Watching>>) -> Vec<serde_json::Value> {
        let out = fission_util::tempdir::tempdir().unwrap();
        let path = out.path().join("out.json");
        let cli = crate::cli::args::OneShotArgs {
            binary: concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/typedb_project_x86_64.so"
            )
            .into(),
            decomp_all: true,
            json: true,
            no_stats: true,
            no_analysis_db: true,
            output: Some(path.clone()),
            ..Default::default()
        };
        crate::cli::oneshot::execute_command_with(&cli, hooks.map(|hooks| hooks as _)).unwrap();
        let mut rows: Vec<serde_json::Value> =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        for row in &mut rows {
            row.as_object_mut()
                .unwrap()
                .retain(|key, _| !key.ends_with("_sec") && !key.ends_with("_ms"));
        }
        rows
    }

    #[test]
    fn a_hosted_decomp_reports_its_stages_and_leaves_functions_out() {
        let alone = decomp_all(None);
        assert!(alone.len() > 1);

        let all = Watching::new(None);
        assert_eq!(decomp_all(Some(Arc::clone(&all))), alone);
        // The second `load` covers what is read beside the program and the
        // checks made on it, after discovery.
        let expected: Vec<(Phase, bool)> = [
            Phase::Load,
            Phase::Discover,
            Phase::Load,
            Phase::Facts,
            Phase::Assemble,
        ]
        .into_iter()
        .flat_map(|phase| [(phase, true), (phase, false)])
        .collect();
        assert_eq!(*all.stages.lock().unwrap(), expected);
        assert_eq!(all.rendered.lock().unwrap().len(), alone.len());
        assert_eq!(all.counts.lock().unwrap()[0].total, alone.len() as u64);

        let text = alone[0]["address"].as_str().unwrap();
        let address = u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap();
        let without = Watching::new(Some(address));
        assert_eq!(decomp_all(Some(Arc::clone(&without))), alone[1..]);
        assert!(!without.rendered.lock().unwrap().contains(&address));
        assert_eq!(
            without.counts.lock().unwrap()[0].total,
            alone.len() as u64 - 1
        );
    }

    #[test]
    fn closing_the_gate_wakes_waiters_with_none() {
        let gate = RenderGate::new(1);
        let held = gate.acquire().expect("open gate");
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| gate.acquire().is_none());
            let started = Instant::now();
            while gate.snapshot().waiting == 0 {
                assert!(started.elapsed() < Duration::from_secs(10), "no waiter");
                std::thread::yield_now();
            }
            gate.close();
            assert!(waiter.join().expect("waiter"));
        });
        drop(held);
        assert!(gate.acquire().is_none());
    }
}
