# Performance baseline: how to take decompiler numbers worth comparing

**Last verified:** 2026-12-15

This page is the protocol for any claim that the decompiler got faster or
leaner. It covers runtime and memory of `fission_cli decomp`; build time and
build disk are in [BUILD_PERFORMANCE.md](BUILD_PERFORMANCE.md). Correctness
comes first: a speed-up that changes output is a behavior change and needs
`fission_cli verify` evidence like any other (AGENTS.md, "Correctness first").

## Rules

1. **Baseline before change.** No optimization lands without a before run
   taken with the same protocol. No baseline, no claim.
2. **Choose the target from a profile**, not from intuition: the pass table
   below, `pcode-stages --addr` for one function's phases, or a sampling
   profiler. Say which one picked the target.
3. **Output must not move.** Compare output hashes first
   (`freshbench sweep diff`, or `code` per address). Rows whose text changed
   are a behavior change, not a speed-up.
4. **No corpus-specific tuning.** A change that only pays off on the
   measured rows is metric-fitting (AGENTS.md, ADR 0007).
5. **No micro-optimization that costs clarity** unless the profile shows the
   hot spot and the gain is measured.
6. **Label every number** measured (command + data) or estimated (assumptions).

## Taking a run

Wall time on the shared development Mac depends on what else is running, so
claims are measured off it: the Azure VM (`fission-vm`) or a GitHub runner
(`cargo xtask remote`). The Mac is fine for spotting a hot spot.

```bash
# Two builds, two target dirs; record each binary's hash with its commit.
CARGO_TARGET_DIR=target-before cargo build --profile quick-release -p fission-cli   # at the base commit
CARGO_TARGET_DIR=target-after  cargo build --profile quick-release -p fission-cli   # at the head commit
sha256sum target-before/quick-release/fission_cli target-after/quick-release/fission_cli  # must differ

# Same input, same flags, same environment. Repeat each side at least 3 times
# and keep the median run.
/usr/bin/time -v target-before/quick-release/fission_cli decomp "$BIN" --all --benchmark \
    -o before.json 2> before.time        # macOS: /usr/bin/time -l
/usr/bin/time -v target-after/quick-release/fission_cli decomp "$BIN" --all --benchmark \
    -o after.json 2> after.time

python3 scripts/report/decomp_latency.py after.json --before before.json \
    --time-log after.time --before-time-log before.time --json-out summary.json
```

Checked on 2026-12-15 against the v1.1.0 release binary
(`decomp crates/fission-sleigh/fixtures/a64_csel_select.so --all --benchmark`):
the report reads that output as is. That run is a format check, not a baseline.

`--benchmark` turns the persistent analysis cache off
([ANALYSIS_CACHE.md](ANALYSIS_CACHE.md)). A comparison that runs a command
without it sets `FISSION_BENCHMARK_NO_CACHE=1` on both sides: otherwise every
run after the first times a lookup, not the analysis.

Record next to the numbers: both commits and binary hashes, the input set,
the machine (CPU, cores, RAM), the worker count (`_meta.worker_count`) and the
load average at the start of each run.

## What the report measures

| Metric | Source | Note |
|---|---|---|
| total wall time, CPU time, effective parallelism | `_meta.wall_clock_sec`, `_meta.cpu_total_sec`, `_meta.effective_parallelism` | whole run, all functions |
| functions, failures | `functions[]` | a failure is an `error` record or an assembly fallback |
| per-function mean, P50/P95/P99, max | `functions[].decomp_sec` | nearest-rank percentiles |
| phase time (sum, P95) | `preview_build_stats` durations, made disjoint | `build`, `structuring`, `normalize`, `render`; the raw fields nest: `build_duration_ms` contains `structuring_duration_ms` and `normalize_duration_ms` |
| top normalize passes | `preview_build_stats.pass_metrics` | summed over functions; times nest (a stage pass such as `merge` includes the passes it runs), so rows do not add up to a phase |
| peak RSS | `/usr/bin/time` log | whole process |

With `--before`, per-function rows cover only the functions both runs
decompiled (matched by address); the report says how many differ. Throughput
is functions / wall time; thread scaling is the same run at several worker
counts (`FISSION_RUST_DECOMP_WORKERS`), reported as a table, not one number.

Not covered here: allocation counts (use a heap profiler on one function),
cache hit rates, lock contention, JSON serialization cost and binary size.
Each needs its own measurement when a change targets it.

## Reporting

A performance PR states the before and after medians, the spread of the
repeats, the machine, and the output-hash comparison. A slowdown found in
passing is reported, not hidden. Regression detection in CI is not wired up
yet: CI runners are too noisy for wall-time gates, so a future gate should use
deterministic work counters (`fission_core::work_budget` units,
`NirBuildStats::fixpoint_metrics` rounds) rather than seconds.
