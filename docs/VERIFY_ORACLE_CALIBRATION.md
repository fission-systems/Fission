# Verification Oracle Calibration & Dependency Matrix

Because no single verifier in `fission-dir` is a universal correctness oracle
([ADR 0017](adr/0017-ghidra-is-not-an-oracle.md),
[ADR 0018](adr/0018-decbench-is-not-a-correctness-oracle.md)), Fission tracks
shared dependencies across tiers explicitly and calibrates every comparison
boundary with injected faults (#1254).

## Oracle Dependency Matrix

| Lane | ISA Spec | Lifter | Evaluator | Comparator / Scope | Independent of Fission Lift | Common-Mode Blind Spots |
|---|---|---|---|---|---|---|
| `concrete_prehir_hir` | Shared (`cspec`/SLEIGH) | Shared (`PreHIR -> HIR`) | Shared (`fission-dir/src/eval.rs`) | `diff_prehir_hir_detailed` over sampled inputs (`proved == false`) | No | Shared wrong lift or shared wrong eval; non-sampled inputs |
| `ground_truth_emulator` | Shared (`cspec`/SLEIGH) | Emulator (p-code interpreter) vs PreHIR/HIR | `fission-emulator` vs `eval.rs` | `check_ground_truth_with` over `InitialState` runs | No | Shared SLEIGH defects; host/hardware differences outside HLE |
| `symbolic_prehir_hir` | Shared (`cspec`/SLEIGH) | Shared (`PreHIR/HIR -> lower_sym`) | `fission-solver` + differential `z3` | `check_symbolic_equivalence` over modeled acyclic domain | No | Shared wrong PreHIR/HIR semantics; loops/memory writes/conditional calls (reads, and calls as opaque events both sides make alike, are modelled) |
| `native_replay_fixture` | Independent host compiler/ABI | Compiled machine binary vs emulator/HIR/Python | Host CPU vs emulator vs `run_hir` vs `python3` | `scripts/test/replay_fixture.py` `classify_observation` | Yes | Limited to fixed fixture functions and sampled inputs; a replayed witness must match fixture/source/flags/ABI; revision/SLEIGH differences are reported as provenance |
| `native_differential` verify-gate source | Independent (host CPU) | One instruction at a time: SLEIGH lift + interpreter vs the CPU | `fission-emulator` interpreter vs host CPU | `crates/fission-emulator/tests/native_differential/` (`gate.rs`): every distinct encoding in `.github/verify-gate/manifest.txt` fixtures of x86-64/AArch64, random states, per-instruction masks | Yes, for the instructions it compares | Branches, calls, returns, absolute/PC-relative accesses not compared; random states, not `verify`'s; RISC-V/i386 rows have no runner. Design for the rest: [proposal](proposals/2026-12-08-independent-lift-oracle-for-verify.md) |

## Calibration Controls

- **Python replay / harness matrix (offline on any OS):**
  ```bash
  python3 scripts/test/replay_fixture.py --calibrate
  python3 -m unittest discover -s scripts/test -p 'test_*.py' -v
  ```
  Exercises positive agreement (`proved=false`), shared wrong lift (`emulator == hir != native`),
  HIR value/store/outside-write/Python-export corruption, missing observation, truncated trace,
  asymmetric timeout, native harness failure (even when `emulator == hir`), lanes that are all
  identically truncated or errored, and witness identity: `fixture_sha256`, `source_sha256`,
  `abi` and `compiler_flags` mismatches are rejected, while `sleigh_manifest_sha256` and
  `fission_revision` mismatches replay and are reported as provenance (rejected only with
  `--strict-revision`; see [VERIFY_REPLAY.md](VERIFY_REPLAY.md)). A witness whose stored
  observations are inconclusive (runner crash, truncated trace, pre-#1254 shape) stays replayable.

  The report's denominators carry two false-pass counts. `false_passes` is what the current
  classifier waves through and must be 0. It is computed with the code under test, so on its own
  it cannot tell old code from new. `legacy_false_passes` is the same controls scored by the
  pre-#1254 lane-equality `agrees()` (kept as `legacy_agrees`, calibration only) and must be
  above 0: it is the evidence that the matrix can fail a weaker comparator. `--calibrate` exits
  non-zero if either condition breaks.

- **Native differential (instruction level, x86-64 and AArch64 hosts):**
  `a_corrupted_lift_is_caught`, `a_mask_hides_only_undefined_flags` (masks
  hide exactly the manual's undefined flags) and
  `the_gate_source_catches_an_injected_lift_bug` (every state on which a
  corrupted lift of a gate encoding is observable is caught) in
  `crates/fission-emulator/tests/native_differential/main.rs`.

- **Rust comparator & CLI serialization matrix:**
  - `crates/fission-dir/tests/integration/oracle_calibration.rs`
  - `verify_fields_tests` in `crates/fission-cli/src/cli/oneshot/mod.rs`
