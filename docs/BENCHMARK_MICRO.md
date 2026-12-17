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
