# FVI-16 P-code Conformance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Compare the FVI-15 Lean model with the production P-code interpreter on the same programs.

**Architecture:** Python generates programs and an oracle. A Rust integration test and a Lean script each answer the same input file. A runner joins the three streams and checks the reviewed theorem statements.

**Tech Stack:** Lean 4.36.0, Rust workspace toolchain, Python 3.10+ standard library.

**Spec:** [design](../specs/2026-12-21-fvi16-pcode-conformance-design.md)

## Global Constraints

- No new dependency in Rust, Lean or Python. Product builds stay Lean-free.
- Axioms: `propext`, `Quot.sound`, `Classical.choice` only.
- Solver registry stays at 221 targets, 208 theorem records, 44 F3 targets.
- Emulator integration tests are modules of `tests/integration/main.rs`.
- Widths 1–8 bytes, both byte orders, default seed 504.

## Review Focus

- A program line with no windows or no operations: reject it, never pass it.
- A backend that prints fewer rows than the input: the run errors.
- A slot at the edge of the flat register file: outside the compared domain, pinned separately.
- A constant whose payload is wider than its operand: truncated the same way everywhere.
- A Rust fault that is not a page fault: the adapter panics instead of printing a stop.

## Wire format

Input: `id endian pages windows ops`. `endian` is `le` or `be`. `pages` is
`-` or `page=perm,...` with `perm` in `n r w rw` (`n` mapped without access).
`windows` is `space:offset:hex,...` with `space` in `r u m`. `ops` is
`;`-separated `copy:N:dst:src`, `add:N:dst:a:b`, `load:N:dst:ptr`,
`store:N:ptr:src`. Slots are `r<offset>` or `u<offset>`, constants `i<u64>`,
pointers decimal. Output: `id completed stop hex,...` with `stop` one of
`ok`, `r@addr`, `w@addr` and one hex string per window in input order.

### Task 1: Big-endian write at the end of a space

**Files:** Modify `crates/fission-emulator/src/pcode/eval.rs` (`write_varnode_u64` and its unit tests).

- [x] Test `big_endian_write_ends_at_the_top_of_a_space`: COPY of `0x1122334455667788` to the last eight bytes of register and RAM space reads back big-endian. It panics before the fix with `attempt to add with overflow`.
- [x] Compute the offset as `vn.offset + (u64::from(vn.size) - size as u64)`.

### Task 2: First refused byte and observation in Lean

**Files:** Create `formal/FissionFormal/PCode/Observe.lean`, `formal/Tests/PCodeObserve.lean`. Modify `formal/Tests.lean`.

**Produces:** `refused : Layout → Access → Loc → Nat → Option Nat`, `Outcome {state, completed, stop, refused}`, `observe : Layout → State → List Instr → Outcome`, theorems `refused_spec`, `check_denied`, `observe_run`, `observe_prefix`, `observe_complete`, `observe_refused`.

- [x] State and prove the six theorems. Add boundary examples in the test module. `lake build` passes with the namespace audit.

### Task 3: Vectors, oracle and controls

**Files:** Create `formal/conformance/pcode_vectors.py`, `formal/conformance/test_pcode.py`.

**Produces:** `generate(seed) -> list[Program]`, `Program.wire(i) -> str`, `simulate(program, mutant=None) -> (completed, stop, windows)`, `claims_of(program) -> set[str]`.

- [x] Tests: same seed reproduces, different seed differs, every operation × width × byte order appears, every claim has success and, where it has faults, refused rows, each mutant is told apart.

### Task 4: Rust and Lean adapters

**Files:** Create `crates/fission-emulator/tests/integration/formal_pcode.rs`, `formal/conformance/PCodeObserve.lean`. Modify `tests/integration/main.rs`.

- [x] Rust `observe(line)` runs `Emulator::interpret_translation_block` and, separately, `Evaluator::step` per operation. Both must agree, and a refused step must leave the whole `MachineState` equal.
- [x] Rust tests: fixed smoke lines, the documented differences, and the ignored exporter `export_pcode_programs` reading `FISSION_FVI_DIR`.

### Task 5: Runner and reviewed claims

**Files:** Create `formal/conformance/pcode_run.py`, `formal/conformance/PCodeTheorems.lean`, `formal/conformance/pcode_claims.json`. Test in `test_pcode.py`.

- [x] `run(output, seed, timeout, report)` as in `run.py`. A changed theorem statement gives status `stale` and writes `proposed_claims.json`. Levels appear only in a passing report.

### Task 6: xtask, CI and guides

**Files:** Modify `xtask/formal.py`, `xtask/src/formal.rs`, `xtask/test_formal.py`, `scripts/ci/formal.sh`, `scripts/ci/test_formal_ci.py`, `formal/README.md`, `formal/conformance/README.md`, `xtask/FORMAL.md`, `formal/registry/review.json` (source digest only).

- [x] `cargo xtask formal conformance --suite pcode`. CI runs it when formal or emulator inputs changed, when the diff is unknown, and always on nightly and release.
- [x] Refresh the solver source digest and confirm targets and theorems are unchanged.
- [ ] Full run, hand mutations on both sides, preflight, push, draft PR.
