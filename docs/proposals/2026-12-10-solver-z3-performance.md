# Solver performance baseline — 2026-12-10

Measured on the maintainer's shared Mac16,8 (ARM64, 14 CPU cores, 24 GiB),
Rust 1.100.0, release build, Z3 4.13.0 ARM64 executable (direct binary,
not the pyenv shim), sequential subprocesses, Cargo -j4. Base commit
`82a3f8e54ce6db04ade7273b4dcb6e0b96b098ff`. Wall time includes process
launch; Fission's solve_us includes registration, lowering, SAT and model
publication, not parsing or printing. Peak RSS is from /usr/bin/time.
Fission AIG nodes and Z3 SAT variable counts are different representations.
Z3 does not expose isolated bit-blast time through these CLI statistics.
Submillisecond CPU times are below /usr/bin/time's resolution.

## Corpus provenance and limits

- Synthetic regression: 29 files, three trials each.
- Generated microbenchmarks: 21 files, three trials each, pinned FP inputs
  and scalarized packed SIMD lane semantics (not ISA execution or direct
  PackedVector API performance). These are diagnostic microbenchmarks only.
- Official [SMT-LIB 2025 release](https://zenodo.org/records/16740866):
  QF_FP (MD5 b7f9786b5317d7be8a185c861088f504, 40,406 files) and QF_BVFP
  (MD5 75e1d63fdd2dea8d95b46691130b0e35, 17,250 files). Both complete
  archives verified. Deterministically select 3 files per logic/status/size
  stratum, by lowest SHA-256 of archive member name, sizes up to 64KiB.
  36 unmodified inputs, one run, 1-second wall cutoff.
- Official [SMT-COMP 2025 single-query archive](https://zenodo.org/records/16887742):
  bounded HTTP range bytes 0–4194303/4524415293. Prefix SHA-256
  `07d83bb1399f22e1da9025b2db11802fe9019eaa9f746edf322cf9bf524a37e6`.
  681 QF_ABV SMT2 headers observed, only complete members considered.
  Two per size/status stratum, using the companion BenchExec expected verdict.
  Eight unmodified inputs, one run, 1-second wall cutoff. Prefix is not the
  full archive and does not represent all logics or the competition.

## Baseline vs Z3

| Workload | Trials | Fission SAT / UNSAT / timeout / parse error | Z3 SAT / UNSAT / timeout / UNKNOWN | Paired decisions / disagreements |
|---|---:|---|---|---|
| Regression | 87 | 48 / 39 / 0 / 0 | 48 / 39 / 0 / 0 | 87 / 0 |
| SMT-LIB FP + BVFP | 36 | 11 / 5 / 13 / 7 | 14 / 9 / 9 / 4 | 16 / 0 |
| SMT-COMP QF_ABV prefix | 8 | 2 / 3 / 0 / 3 | 4 / 4 / 0 / 0 | 5 / 0 |
| FP/SIMD micro | 63 | 48 / 15 / 0 / 0 | 48 / 15 / 0 / 0 | 63 / 0 |

Regression median cold-process wall: 6.38 vs 9.59ms; median peak RSS
2.70 vs 24.12MB. On SMT-LIB sample Fission solved 16/36 vs Z3 23/36.
Three official QF_ABV parser errors: two array equality, one expansion
budget. Seven SMT-LIB parser errors: five define-sort, one parameterized
define-fun, one expansion budget. No claim of competition qualification,
speed superiority, or agreement on undecided cases.

Microbench Fission medians (microseconds): FP16 add 651, sub 659, mul 690,
div 1249, sqrt 598, float-to-int 260. Packed BV lane multiply 128/256/512
bits: 2605/5058/9764us, roughly 19985/39973/79949 AIG nodes; corresponding
add 282/507/943us. Z3 median cold wall for 512-bit multiply 7.05ms;
these are not the same timing boundary.

## Conflict analysis optimization

Observed heavy official BVFP inputs: up to 9,200 conflicts, 73,144 AIG
nodes, ~3.4ms lowering versus ~706ms solve; profiling showed ~82ms conflict
analysis. Reason clause Vec cloning and a fresh full-sized seen array for
every conflict were removed. Reuse touched marks, clearing lower-level
learned variables, and copy individual literals. Profiling is opt-in.

Same instrumented release code, baseline with original Vec allocation and
clone restored versus candidate. Warm each binary once; alternate order
over five repetitions for each of four official queries. Both binaries ran
on the same shared host and produced identical verdict, conflicts, AIG
nodes and reason literal count in all 20 pairs. Sequential non-interleaved
measurements were noisy, so only this interleaved comparison is used.

| Member-name hash prefix | Solve us before → after | Analysis ms before → after | Conflicts |
|---|---:|---:|---:|
| 000866380e44 | 164072 → 160681 | 13.060 → 10.002 | 1813 |
| 0059025c8101 | 741294 → 708629 | 85.949 → 67.457 | 9200 |
| 010d9eab0c2f | 189377 → 184057 | 20.218 → 15.441 | 2983 |
| 0157bea41b6f | 136970 → 134522 | 9.408 → 7.328 | 1108 |

Analysis medians fell 21.5–23.6%; whole-query medians fell 1.8–4.4%.
Peak RSS medians fell 0.1–1.5%. Small sample; no claim of general speedup.

## Reproduction

```sh
cargo build --release -j4 -p fission-solver --example solve_smt2
Z3="$(pyenv which z3)" # or the absolute compiled Z3 executable
python3 scripts/quality/solver_perf_sample.py sample QF_FP.tar.zst QF_BVFP.tar.zst
python3 scripts/quality/solver_perf_sample.py competition-sample competition-prefix.gz --prefix --per-stratum 2
python3 scripts/quality/solver_perf_workloads.py micro
python3 scripts/quality/solver_perf.py measure sample --runner target/release/examples/solve_smt2 --z3 "$Z3" --repeat 1 --timeout 1 --out results.jsonl
python3 scripts/quality/solver_perf.py summary results.jsonl
python3 scripts/quality/solver_perf.py ab hot --baseline /path/to/baseline-solve --candidate /path/to/candidate-solve --repeat 5 --timeout 3 --out ab.jsonl
```

Run only a bounded sample on the shared Mac. Full competition sweeps belong
on the approved remote runner. Separate unknown, timeout and parse error.

Result JSONL SHA-256 (local run artifacts):
- SMT-LIB: 414418308067bb5735ed29028d9e92f9be26ba30c17f8c54730f94f0e2f5222d
- regression: 3dbcd15adecd7efbbbcb64cf94f9d09df49e21b42311d331af1c068fd3ca589c
- micro: a6dd451e55837c639cbce9049def2dd70036d63a5d2b704a72710b6e06a2cf81
- competition: 7a43db05085f2e55add9d44bb572d36ddb8ad7b7ee0fc61a78f18330c029bc7b
- A/B: 652427c48c8008e77ab4c575fac759823e1b7cfee1bf174b192ce364807df1d3
