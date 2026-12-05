# Emulator: Cranelift JIT vs p-code interpreter (2026-12-02)

**Question.** Should `fission-emulator` keep its Cranelift JIT, or run on the
p-code interpreter alone?

**Decision.** Remove the JIT. With a decoded-block cache (#1605), the
interpreter costs 1.08x the JIT's CPU over the whole verify gate (1.14x
retired instructions). On the most emulation-bound fixtures it costs 1.49x.
On short `sandbox`/`call`/`quotient` runs it is as fast or faster. `verify`
gives the same verdict on all 180 gate functions.

Cranelift cost:

- 29 packages;
- 17% of a clean build's CPU;
- 2.7 MB of a stripped binary;
- all of the emulator's `unsafe`;
- the ability to build `fission-emulator` for `wasm32`.

**Threshold.** Remove the JIT if, on real workloads, the interpreter is
within 2x end-to-end on every workload class and within 1.5x over the verify
gate as a whole. The verify gate is the only place emulator speed costs CI
time (about 3 min on a hosted runner). Both conditions held: the worst
fixture is 1.49x CPU and the gate as a whole is 1.08x.

## How it was measured

- **Host.** Apple Silicon (aarch64) macOS with 14 cores, shared with other
  sessions; the load average was 16-30 throughout. Wall time is therefore
  noisy. The numbers below are **retired instructions** and **user CPU** from
  `/usr/bin/time -l` of the CLI process, which other load inflates much less.
- **Binary.** `cargo build --profile quick-release -p fission-cli` (`-O3`,
  no LTO). One binary runs both engines: the JIT by default, and the
  interpreter with `FISSION_EMU_INTERP=1`, the switch `main` already had.
- **Base.** `main` at 5062e8d88 plus #1605 and #1606. That base includes
  #1565, which keeps the verify harness's block cache hot across calls and
  added the musl -O2 fixtures to the gate.
- **Repetitions.** Each verify fixture ran twice per engine, interleaved as
  JIT, interpreter, JIT, interpreter. "Spread" is the larger of the two
  engines' max/min instruction ratio across reps.
- **No native execution.** Every guest instruction was emulated.

## 1. The interpreter as it was

`main` already had a complete interpreter. It was wired in as the JIT's
fallback, for single-stepping, for budget tails, and for `--interp`.

It decoded and lifted every block every time it ran it. Every decode also
walked the language's whole userop table to merge it into `userop_map`, and a
`sample` profile put 86% of the interpreter's time in that walk.

On `verify --tier ground-truth` of `ground_truth_fixture.elf` (before #1565),
the JIT used 46 s of CPU. The interpreter was killed after 37.5 min of CPU,
more than 48x as much.

## 2. Interpreter changes

**#1605:**

- A decoded-block cache: blocks are flattened once into a `PreparedBlock`
  and invalidated like the JIT's compiled blocks.
- SMC invalidation for interpreter writes, including a `COPY` into a RAM
  varnode.
- The userop table is merged once per table instead of once per decode.
- A multiply-rotate hasher for the cache maps.
- Dead value ops are skipped, with fault barriers.
- Symbolic shadow for the ops only the JIT modelled (section 5).

**#1606:** memory accesses named directly by a varnode are reported to
observers (section 5).

## 3. Results

### `fission_cli verify --tier ground-truth`, every verify-gate fixture

| Fixture | JIT user s | Interp user s | CPU ratio | Instr ratio | Spread | Records identical |
|---|---:|---:|---:|---:|---:|---|
| ground_truth_fixture.elf | 11.04 | 11.10 | 1.01 | 1.00 | 0.2% | 21/21 |
| metamorphic_x64_layout.elf | 5.54 | 5.56 | 1.01 | 1.00 | 0.2% | 8/8 |
| metamorphic_x64_o2.elf | 5.57 | 5.50 | 0.99 | 1.00 | 0.1% | 7/7 |
| metamorphic_aarch64_layout.elf | 6.53 | 5.70 | 0.87 | 1.00 | 0.0% | 8/8 |
| metamorphic_aarch64_o2.elf | 5.85 | 6.03 | 1.03 | 1.00 | 0.1% | 7/7 |
| metamorphic_x64_o0.elf | 2.20 | 1.97 | 0.90 | 1.00 | 0.3% | 7/7 |
| metamorphic_aarch64_o0.elf | 1.87 | 1.88 | 1.01 | 1.00 | 0.2% | 7/7 |
| ground_truth_fixture_o0.elf | 1.89 | 1.88 | 0.99 | 1.00 | 0.1% | 3/3 |
| metamorphic_host_gcc13_x64_o2.elf | 8.61 | 12.65 | 1.47 | 1.88 | 0.1% | 16/16 |
| metamorphic_host_gcc13_x64_layout.elf | 8.46 | 12.60 | 1.49 | 1.88 | 0.1% | 17/17 |
| x64_stale_arg_register.elf | 0.23 | 0.23 | 1.02 | 1.03 | 1.0% | 3/3 |
| a64_csel_select.so | 0.32 | 0.39 | 1.22 | 1.29 | 2.0% | 5/5 |
| x64_pie_relative_switch.elf | 0.17 | 0.17 | 1.00 | 0.99 | 1.3% | 1/1 |
| x64_dense_switch_300.so | 0.25 | 0.26 | 1.02 | 1.00 | 0.1% | 1/1 |
| riscv64_llvm_local_labels.elf | 0.01 | 0.01 | 1.00 | 0.99 | 1.6% | 3/3 |
| indirect_dispatch_x64.elf | 0.20 | 0.19 | 0.97 | 0.95 | 2.5% | 6/6 |
| indirect_dispatch_aarch64.elf | 0.26 | 0.26 | 1.00 | 0.99 | 0.2% | 6/6 |
| x64_rfc_auth_o2.elf (musl -O2) | 30.13 | 31.10 | 1.03 | 1.04 | 0.0% | 26/27 |
| x64_xor_gate_o2.elf (musl -O2) | 30.00 | 31.29 | 1.04 | 1.04 | 0.1% | 26/27 |
| **Total** | **119.1** | **128.8** | **1.08** | **1.14** | | **178/180** |

**Verdicts.** All 180 functions have the same category on both engines.

The two records that differ are `memcpy` in the two musl fixtures. Both
engines give the same category and the same counterexample runs; one run is
classed "native-admissible" under the JIT and "synthetic" under the
interpreter. The cause is on the JIT side. It never reported reads wider than
8 bytes to observers (`jit_read_bytes` had no `notify_mem`), so it missed
`memcpy`'s 16-byte SSE loads into lazily modelled memory. The interpreter
reports every `LOAD`, so its classification is the accurate one.

The verify gate itself (`scripts/ci/verify_gate.py run`, then `check`) on the
JIT-free binary reports 180 functions in 19 fixtures, no new divergence, and
all 30 baseline entries reproducing. The JIT binary gets the same result.

**Where the time goes.** These are `sample` profiles of the first 8 s of the
ground-truth phase:

| Fixture | Engine | Emulator | Decompiled-side evaluator (`fission_dir::eval`) |
|---|---|---:|---:|
| metamorphic_host_gcc13_x64_o2.elf | JIT | 99.6% | 0.0% |
| | interpreter | 97.8% | 0.0% |
| x64_rfc_auth_o2.elf | JIT | 3.3% | 94.7% |
| | interpreter | 17.3% | 80.6% |
| ground_truth_fixture.elf | JIT | 0.0% | 99.8% |
| | interpreter | 0.0% | 99.6% |

Most fixtures spend their time in the PreHIR/HIR evaluator, where the engine
does not matter (1.00x instructions). The two gcc13 fixtures are pure
emulation, and they show what the JIT was worth on real guest code: 1.88x
fewer instructions and 1.5x less CPU. Those two fixtures are about 15% of the
gate's CPU.

**After review.** The per-hit update of `latest_block_revisions` hashed with
SipHash, which cost 12% of an emulation-bound run (a review measured #1607 at
3% more instructions than `main`'s interpreter path). With that map on the
cache's `PcHasher`, `metamorphic_host_gcc13_x64_o2.elf` measures (2 reps,
spread under 0.1%):

| | Instructions | User CPU |
|---|---:|---:|
| JIT (`main` 06604f067) | 189.5 G | 8.49 s |
| Interpreter, `main` | 356.7 G | 12.53 s |
| Interpreter, this PR before the fix | 368.0 G | 13.08 s |
| Interpreter, this PR | 309.4 G | 10.43 s |

That is 1.63x the JIT's instructions and 1.23x its CPU on the most
emulation-bound fixture, down from 1.88x and 1.49x in the table above, with
identical records (16/16).

### Short CLI runs (5 repetitions each, medians)

| Workload | JIT user s | Interp user s | Instr ratio | Output |
|---|---:|---:|---:|---|
| `sandbox x64_static_printf_malloc.elf` | 0.46 | 0.18 | 0.36 | identical except JIT block counters |
| `sandbox x64_dyn_printf_malloc.elf` | 0.17 | 0.16 | 0.96 | identical except JIT block counters |
| `sandbox aarch64_control_flow.elf` | 0.27 | 0.23 | 0.82 | identical except JIT block counters |
| `sandbox x64_mingw_control_flow.exe` | 0.23 | 0.18 | 0.73 | identical except JIT block counters |
| `call --name widen --arg 5` | 0.16 | 0.16 | 1.00 | identical |
| `call --name sum_bytes` | 0.16 | 0.16 | 1.01 | identical |
| `quotient --name auth_step` | 0.98 | 0.98 | 1.00 | identical |
| `quotient --name counter_step` | 0.18 | 0.18 | 0.99 | identical |

"JIT block counters" are `tbs_compiled`, `hard_chains` and `tbs_cache_hits`.
These runs are too short to repay Cranelift's compile cost, so the
interpreter wins them.

### Before #1565 (for the record)

Before #1565, the verify harness flushed the block cache twice per call. That
hurt both engines, and the JIT more, because it recompiled every block of
every call. On that base (`main` 4c05821eb), the gate's 17 fixtures took:

- JIT: 186.9 s of CPU;
- interpreter: 220.8 s of CPU (1.18x CPU, 1.30x instructions; worst fixture
  1.55x).

All 126 functions had identical records.

## 4. What Cranelift cost

| | With JIT | Without | Change |
|---|---:|---:|---:|
| `Cargo.lock` packages | 366 | 337 | -29 |
| Direct dependencies of the workspace | | | -5 (`cranelift-{codegen,frontend,jit,module,native}`) |
| Clean `quick-release` build of `fission-cli`, wall | 66.0 s | 56.3 s | -15% |
| Same build, CPU (user+sys) | 595 s | 495 s | -17% |
| Same build, target directory | 917 MB | 736 MB | -20% |
| `fission_cli` (quick-release) | 41.57 MB | 37.96 MB | -3.6 MB (-8.7%) |
| `fission_cli` (quick-release, stripped) | 31.42 MB | 28.76 MB | -2.7 MB (-8.5%) |
| `unsafe` mentions in `fission-emulator/src` | 124 | 1 (a test) | the crate is `forbid(unsafe_code)` outside tests |
| `fission-emulator/src` | | | -7.8k / +1.1k lines |

The two clean builds ran back to back on the same loaded machine. Each built
a `git archive` tree in a fresh target directory. In an earlier clean build's
`--timings`, `cranelift-codegen` alone took 92.5 s of CPU and sat on the
critical path in front of `fission-emulator`.

**Hosts.** Every current release target is a Cranelift host: `x86_64` and
`aarch64` Linux and macOS, `aarch64-linux-android`, and `x86_64` Windows. So
the JIT blocked no shipped archive. It did block or degrade two other kinds
of host:

- **`wasm32-wasip1`.** `cargo check -p fission-emulator --target
  wasm32-wasip1` fails on `main` inside `region`, the memory-protection crate
  that cranelift-jit uses. It succeeds without the JIT.
- **32-bit and other non-Cranelift hosts** (i686, armv7, riscv32, ppc64,
  loongarch64). Cranelift has no backend for them, so the emulator fell back
  to the interpreter at run time and those hosts ran the less-tested engine.

## 5. Parity gaps found while making the interpreter the only engine

Each item below is now the interpreter's behaviour, with a test that fails
without it:

- **Memory named directly by a varnode was invisible to observers (#1606).**
  A RIP-relative store lifts to a `COPY` into a RAM varnode, but the
  interpreter reported only `LOAD`/`STORE`. `verify` therefore saw the machine
  leave globals untouched, which gave three false divergences on the musl
  fixtures.
- **Symbolic shadow (#1605).** The JIT built expressions for `BOOL_AND/OR/XOR`,
  `PTRSUB`, `FLOAT_NAN`, the float rounding ops and `INT2FLOAT`/`FLOAT2FLOAT`.
  The interpreter cleared their output's shadow instead.
- **Dead-op elimination was not fault-safe in the JIT.** It treated only
  control flow as a barrier. So when a load between two flag writes faulted,
  the first write stayed skipped as "overwritten later" and the guest saw a
  stale flag. The interpreter's version (#1605) treats every op that can fault
  as a barrier.
- **Unimplemented-opcode reporting.** The JIT counted `CPOOLREF` and `NEW` as
  lowered to nothing; the interpreter returned a stub value silently. The
  interpreter now counts them.
- **#1598.** Its gaps (ZEXT/SEXT shadow, stale unique shadow) were JIT-side.

The JIT/interpreter differential tests are replaced by golden tests:

- `interpreter_golden.rs` pins exit codes, retired counts, PC-trace
  fingerprints, syscall traces and coverage.
- `taint_through_memory.rs` and the converted vector, SIMD and float tests
  pin the values both engines agreed on before the JIT went.

The interpreter-vs-host-CPU `native_differential` is unchanged.

## 6. What stays for compatibility

- `sandbox --interp` is accepted and ignored, and is hidden from `--help`.
- `metrics.tbs_compiled`, `hard_chains` and `soft_chains` stay in the v1 JSON
  report and are always 0. `tbs_cache_hits` now counts block-cache hits.
- `FISSION_EMU_INTERP` is no longer read.

## Caveats

- One host (aarch64 macOS) and the quick-release profile were measured. An
  x86-64 host was not measured.
- The machine was shared and loaded. Instruction counts are the most robust
  figures and user CPU the next best. Wall time is reported only for the
  clean builds.
- The interpreter loses most on the emulation-bound gcc13 fixtures (1.5x CPU).
  If emulation-heavy workloads grow, for example long `sandbox` runs of real
  programs, the next speed-ups are evaluator dispatch and avoiding per-op
  `Evaluator` construction, not a second engine.
