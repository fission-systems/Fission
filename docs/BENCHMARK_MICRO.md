# Crate microbenchmarks

Every workspace package (including `xtask`) ships a standalone,
zero-extra-dependency benchmark target named for what it measures
([ADR 0029](adr/0029-standard-crate-layout.md)): `[[bench]] harness = false`,
one of `throughput`, `latency`, `scaling`, `allocation`, `memory`,
`cold_start` or `parallelism`. Today most crates have one target,
`benches/throughput.rs`, that times micro cases, scales the main operation and
counts allocations (`crates/fission-sleigh/specs/` follows the same pattern);
`fission-static` has `benches/scaling.rs`, which runs its cases across input
sizes through the harness in `benches/common/mod.rs`. They
complement [FreshBench](BENCHMARK_FRESHBENCH.md): FreshBench measures the
output-changing decompiler path on real binaries, while these targets measure
one crate's hot functions in isolation with synthetic inputs.

## Running

```bash
cargo bench --profile quick-release -p <crate> --bench <name>   # e.g. throughput
```

Use the same profile on both sides of a comparison. `quick-release` is the
development loop (`-O3`, no LTO, 16 codegen units); a claim about shipped code
needs `release` builds. Do not compare results across profiles or machines.

A `throughput` binary has three kinds of output:

- `<case>` lines report `iters`, mean, p50, p95, min in ns and ops/s.
- `scaling_<case>_n<size>` lines repeat one operation across synthetic input
  sizes, so growth can be checked for superlinear behaviour.
- `alloc_<case>` lines report average `allocs/op`, `bytes/op` and `deallocs/op`
  from a counting `GlobalAlloc` wrapper around the system allocator.

`fission-static`'s `scaling` target prints min / median / max per
iteration for each `group/id` instead, plus `alloc_<case>` lines. Its PE
loading cases are conditional: they run only when
`FISSION_BENCH_PE_CORPUS` names an existing directory with `small`/`medium`/
`large` subdirectories, and are skipped otherwise. They are never synthesized
from repository fixtures.


### Workspace runner

`cargo xtask bench` discovers bench targets from locked Cargo metadata, including
nested workspace members and `xtask` itself. It does not depend on a hard-coded
crate list or add a Rust dependency.

```bash
cargo xtask bench --list
cargo xtask bench -p fission-knowledge -p xtask --repeat 3
cargo xtask bench --profile quick-release --repeat 3 --jobs 2
cargo xtask bench --profile release --out target/microbench/release-baseline
```

Without package filters the runner selects all workspace bench targets; the
default is one repetition, two Cargo build jobs, and the `quick-release`
profile. `--jobs` controls compilation concurrency (1–4), not the number of
simultaneous benchmarks or threads inside a benchmark. Targets execute
sequentially in sorted package/target order, repeated for each round. Missing
bench targets are reported rather than silently excluded. Cargo enables a
target's declared required features when necessary.

Each run creates a new directory, by default
`target/microbench/<unix-ms>-<pid>/`. An existing output directory is rejected:

- `manifest.json`: schema version, commit and dirty status, Cargo/Rust versions,
  host CPU/OS/architecture when available, profile, jobs, repeats, and target plan.
- `summary.json`: each target/repetition's status, exit code, command wall
  time (including possible Cargo compilation), log paths, notes and measurements.
- `results.csv`: long-format rows keyed by package, target, repetition, case,
  kind and metric, with a status on every row.
- `logs/`: separate raw stdout and stderr for every completed command.

Reports are checkpointed after each command. Failed commands, malformed or
duplicate measurement rows, missing measurements and pending runs are distinct
from successful measurements; any partial metrics from a failed command retain
that failure status. The command returns nonzero if a selected package lacks a
bench, or a command fails or produces invalid/no measurement rows. The optional
static PE corpus cases are explicitly noted when absent, without treating them
as a required synthetic benchmark.

Throughput, allocation and sampled-scaling rows preserve their original
statistical meanings: for instance, static scaling reports a sample median,
not an invented p95. Units are normalized to nanoseconds, operations/second
and allocation counters. The runner does not yet measure peak RSS, hash executables, control CPU
affinity, or impose per-target timeouts. Do not treat command wall time as per-case latency. The existing
noise/repetition guidance below still applies. Run full sweeps on an
appropriately provisioned machine, not concurrently with other heavy builds.

### Validate and compare baselines

```bash
cargo xtask bench validate target/microbench/base
cargo xtask bench diff target/microbench/base target/microbench/head --threshold 5
```

Validation requires a complete successful target/repetition matrix. It reparses
each raw stdout log and checks normalized measurements against summary.json
and results.csv. Missing logs, duplicate or missing runs, failed commands and
inconsistent measurements are errors. This is a consistency check, not
cryptographic attestation.

Comparison outputs JSON with per-metric min, median and max across repetitions,
percentage change (null for a nonzero head over a zero baseline), and a
classification. Clean worktrees, matching profile, recorded host properties,
toolchain, target plan, build jobs and exact case/metric sets are required.
Reports using the optional PE corpus are rejected because corpus identity is
not yet recorded. Matching recorded host properties do not prove identical
machines or load.

A regression/improvement candidate requires at least three repetitions per
side, nonoverlapping observed ranges in the relevant direction, and a median
change at or above the threshold (default 5%). A zero-to-nonzero change in an
allocation metric has no finite percentage; nonoverlapping observations can
still be flagged. Iteration, sample and deallocation counts are diagnostic.
Overlapping observations are inconclusive, not evidence of equivalence.
The diff command is informational, not a statistical significance test or a CI
performance gate. Use repeated alternating base/head runs to confirm candidates.

### Gate, history and report

```bash
cargo xtask bench gate target/microbench/base target/microbench/head --threshold 5
cargo xtask bench history target/microbench/base target/microbench/head
cargo xtask bench report target/microbench/head
```

The gate checks primary p50, p95, sampled median, throughput and allocation
metrics. It exits nonzero for regression candidates, unresolved adverse
median changes at the threshold, fewer than three repetitions per side,
incompatible or invalid input, and identical measurement run identities.
A successful `no_candidate` result is not proof of equivalent performance.
The gate prints JSON; it does not install or modify a GitHub Actions workflow.

History accepts explicit, validated run directories, rejects duplicate
measurement identities and incompatible reports, and sorts by measurement
start time. Report and history output retain the manifest, observed values
and per-series min/median/max, not an average across unlike benchmark cases.
They are local JSON exports, not a FreshBench ingestion protocol.

## Methodology

- Inputs are constructed in code in the benchmark process. Benchmarks never
  reference the repository `benchmark/` corpus or read the tested crate's
  production fixtures. The knowledge resolver uses its existing tiny synthetic
  test generation for verified FPK2 lookups; query inputs are constructed in
  code, and opening the generation is excluded from warm-query timings.
- Setup runs before the measured closure. Warmup runs first, then each sample
  is timed separately; iteration counts are fixed per case and chosen so the
  target runs in a few seconds.
- Timing cases wrap the measured call in `std::hint::black_box` so the compiler
  cannot remove the work. Allocation cases read the counters before and after
  one call and report the difference divided by iterations.
- The counting allocator is installed in the benchmark executable only. Its
  atomic counter updates add overhead to every allocation in the process,
  including timing-only cases; comparisons must use the same build of the
  benchmark target.
- Benchmarks are not correctness tests, and their numbers are not benchmark
  findings for a decompiler change. Correctness is decided by `verify`, and
  decompiler quality comparisons follow [ADR 0019](adr/0019-freshbench-is-the-benchmark.md).

## Distinguishing noise from regressions

A single run's p50 and p95 are order statistics from that run, not confidence
intervals. Real wall-clock noise comes from the shared host, CPU frequency and
scheduler state, and cache warmth. To judge a change:

1. Record the commit, profile, benchmark binary sha256, host and load, and run
   the same target in the same environment.
2. Run base and head on the same machine and inputs, alternating A/B/A/B
   rather than all-base then all-head.
3. Treat allocation counts as the primary low-noise signal: `allocs/op` and
   `bytes/op` are deterministic for a fixed input and iteration count. A
   change in them is meaningful once repeated runs agree.
4. For timing, compare repeated runs' medians and run-to-run spread first. A
   single-run difference inside the observed spread, or a difference that
   disappears when the order is reversed, is noise. Only claim a regression or
   improvement when the separation repeats across runs and spans the likely
   review threshold; report the raw numbers and spreads, not just a ratio.

## Limitations

- Synthetic inputs exercise the shapes the author expects, not the distribution
  of real binaries or user requests.
- There is no process isolation, CPU pinning, cache flushing or statistical
  significance test in the harness. It measures a shared machine in ordinary
  conditions.
- A benchmark covers one or a few paths of a crate, not its full end-to-end
  cost; it says nothing about decompiler output quality or semantic correctness.
- The counting allocator sees allocator calls only, not peak resident memory,
  mmap-backed allocations inside dependencies, or OS page faults.
