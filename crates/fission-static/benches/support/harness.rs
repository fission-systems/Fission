//! A small in-house benchmark harness (replaces the `criterion` dev-dependency).
//!
//! `cargo bench -p fission-static` passes `--bench`, which measures: each
//! benchmark is calibrated to an iteration count that takes about
//! [`TARGET_SAMPLE`], then sampled `sample_size` times, and the per-iteration
//! minimum / median / maximum are printed. Without `--bench` (for example
//! `cargo test --benches`) every routine runs once, as a smoke test.
//!
//! A positional argument filters benchmarks by substring of `group/id`.

use std::fmt::Display;
use std::time::{Duration, Instant};

pub use std::hint::black_box;

const DEFAULT_SAMPLE_SIZE: usize = 30;
const TARGET_SAMPLE: Duration = Duration::from_millis(5);

pub struct Criterion {
    measure: bool,
    filter: Option<String>,
}

impl Criterion {
    pub fn from_args() -> Self {
        Self::from_arg_list(std::env::args().skip(1))
    }

    pub fn from_arg_list(args: impl IntoIterator<Item = String>) -> Self {
        let mut measure = false;
        let mut filter = None;
        for arg in args {
            if arg == "--bench" {
                measure = true;
            } else if !arg.starts_with('-') && filter.is_none() {
                filter = Some(arg);
            }
        }
        Self { measure, filter }
    }

    pub fn benchmark_group(&mut self, name: impl Into<String>) -> BenchmarkGroup<'_> {
        BenchmarkGroup {
            criterion: self,
            name: name.into(),
            sample_size: DEFAULT_SAMPLE_SIZE,
        }
    }
}

pub struct BenchmarkId(String);

impl BenchmarkId {
    pub fn from_parameter(parameter: impl Display) -> Self {
        Self(parameter.to_string())
    }
}

pub struct BenchmarkGroup<'a> {
    criterion: &'a Criterion,
    name: String,
    sample_size: usize,
}

impl BenchmarkGroup<'_> {
    pub fn sample_size(&mut self, n: usize) -> &mut Self {
        self.sample_size = n.max(1);
        self
    }

    pub fn bench_with_input<I: ?Sized>(
        &mut self,
        id: BenchmarkId,
        input: &I,
        mut f: impl FnMut(&mut Bencher, &I),
    ) -> &mut Self {
        let full = format!("{}/{}", self.name, id.0);
        if let Some(filter) = &self.criterion.filter
            && !full.contains(filter.as_str())
        {
            return self;
        }
        if !self.criterion.measure {
            let mut b = Bencher::new(1);
            f(&mut b, input);
            println!("{full}: ok");
            return self;
        }
        // Calibrate: double the iteration count until one sample is long enough.
        let mut iters = 1u64;
        loop {
            let mut b = Bencher::new(iters);
            f(&mut b, input);
            if b.elapsed >= TARGET_SAMPLE || iters >= 1 << 30 {
                break;
            }
            iters *= 2;
        }
        let mut per_iter = Vec::with_capacity(self.sample_size);
        for _ in 0..self.sample_size {
            let mut b = Bencher::new(iters);
            f(&mut b, input);
            per_iter.push(b.elapsed.as_secs_f64() * 1e9 / iters as f64);
        }
        let s = Summary::of(&mut per_iter);
        println!(
            "{full:<48} time: [{} {} {}]  ({} samples x {iters} iters)",
            fmt_ns(s.min),
            fmt_ns(s.median),
            fmt_ns(s.max),
            self.sample_size
        );
        self
    }

    pub fn finish(self) {}
}

pub struct Bencher {
    iters: u64,
    elapsed: Duration,
}

impl Bencher {
    pub fn new(iters: u64) -> Self {
        Self {
            iters,
            elapsed: Duration::ZERO,
        }
    }

    pub fn iter<R>(&mut self, mut routine: impl FnMut() -> R) {
        let start = Instant::now();
        for _ in 0..self.iters {
            black_box(routine());
        }
        self.elapsed = start.elapsed();
    }

    pub fn elapsed(&self) -> Duration {
        self.elapsed
    }
}

#[derive(Debug, PartialEq)]
pub struct Summary {
    pub min: f64,
    pub median: f64,
    pub max: f64,
}

impl Summary {
    /// Sorts `samples` in place. Panics on an empty slice.
    pub fn of(samples: &mut [f64]) -> Self {
        samples.sort_by(f64::total_cmp);
        let n = samples.len();
        let median = if n % 2 == 1 {
            samples[n / 2]
        } else {
            (samples[n / 2 - 1] + samples[n / 2]) / 2.0
        };
        Self {
            min: samples[0],
            median,
            max: samples[n - 1],
        }
    }
}

pub fn fmt_ns(ns: f64) -> String {
    if ns >= 1e9 {
        format!("{:.3} s", ns / 1e9)
    } else if ns >= 1e6 {
        format!("{:.3} ms", ns / 1e6)
    } else if ns >= 1e3 {
        format!("{:.3} us", ns / 1e3)
    } else {
        format!("{ns:.1} ns")
    }
}
