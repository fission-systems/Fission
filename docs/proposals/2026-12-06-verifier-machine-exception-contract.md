# Verifier machine-exception contract

## 1. Baseline Row Anchor

- Binary: synthetic x86-64 ELF constructed in `crates/fission-dir/tests/integration/ground_truth_admissibility.rs`.
- Function: the temporary IDIV reproducer (its label is not a production condition).
- Address: `TEST_CODE_VADDR` in that integration test.
- Corpus row or benchmark command: none; this is a verifier/emulator contract issue.
- Current output summary: x86 `idiv` with a zero divisor raises `#DE`, but the emulator runs through the SLEIGH `INT_SDIV`/`INT_SREM` outputs, writes zero, reaches `ret`, and reports a native-admissible return of zero. A deliberately wrong HIR that returns zero is reported `Equivalent { checked: 1 }`.
- Semantic cases passed / total: one synthetic native-admissible case, falsely agreed (1/1).
- Failure category: emulator / machine-execution semantics.
- Relevant benchmark/static/readability observations: none.

## 2. Owner Proof

- [x] SLEIGH/raw p-code:
- [ ] Builder/materialize:
- [ ] Normalize:
- [ ] Structuring:
- [ ] Type/data recovery:
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence:

```text
crates/fission-sleigh/specs/languages/x86/ia.sinc:3631-3655
  IDIV forms compute quotient/remainder with SLEIGH s/ and s% operations;
  the rules do not branch to a divide-error outcome for a zero divisor.

crates/fission-emulator/src/pcode/eval.rs:414-417,963-1002
  INT_SDIV and INT_SREM write zero when their divisor is zero.

crates/fission-dir/src/ground_truth.rs:676-677,735-750
  A HIR arithmetic trap is treated as uncomparable when the emulator fails to
  raise the machine trap. That guard does not run when a wrong HIR returns 0.

Temporary fail-without-fix probe (removed after measurement):
  x86 bytes 89 f8 99 f7 fe c3 (mov eax,edi; cdq; idiv esi; ret), args [10,0],
  compared against a wrong HIR returning the constant 0. Expected non-equivalence
  assertion failed with Equivalent { checked: 1 }.
  Report: checked=1, agreed=1, native_admissible=1, unknown=0;
  machine_termination=Returned, machine_return=0, hir_return=0,
  prehir_return=0, sp_delta=0, no unresolved effects.
```

Intel specifies `#DE` when `IDIV` has a zero divisor
([Intel IDIV reference](https://intel.github.io/SDM/instruction/IDIV.html)). ARM A64 `UDIV` defines a zero result for a zero divisor
([Arm UDIV reference](https://support.arm.com/documentation/ddi0602/2022-03/Base-Instructions/UDIV--Unsigned-Divide-?lang=en)), so changing generic P-Code divide-by-zero to always fault would be incorrect.

A separate temporary `UD2` probe confirmed that it can produce `machine_termination=Returned` and `machine_return=0`, but the verifier marks it `Inconclusive`: the run leaves SP shifted by -8, and the frame audit records `unjustified_frame_runs=1`. Therefore the proposed UD2-to-sentinel false-equivalence does **not** reproduce on the current verifier and is not part of this design request.

## 3. Generality / Invariant Proof

Production behavior must depend on explicit ISA semantics, never function names, addresses, binary ids, fixture names, compiler labels, or corpus rows.

Generalized rule:

```text
Generic P-Code division by zero has no universal architectural outcome. An ISA
whose instruction faults must express that condition in its SLEIGH semantics
and deliver a typed fault through the emulator/verifier boundary before the
result is written or execution continues. An ISA whose instruction defines a
zero result keeps that result. A verifier must never call a wrong returning
HIR equivalent to a machine run that should have faulted.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] The verifier consumes a typed runtime outcome, without an ISA-specific verdict branch.
- [x] ISA-specific conditions live in SLEIGH.
- [x] The emulator's exception outcome is shared across architectures.
- [ ] Synthetic tests cover both an ISA that faults and an ISA that defines zero.

Comparable coverage:

- x86 `DIV`/`IDIV` zero divisor raises `#DE`.
- ARM A64 `UDIV` zero divisor returns zero.
- x86 quotient overflow also raises `#DE` and should use the same fault outcome.
- Synthetic fail-without-fix test: x86 `IDIV` with divisor zero compared against a constant-zero HIR must not return `Equivalent`; with nonzero divisor and matching HIR, it must remain equivalent.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: x86 SLEIGH instruction semantics; `fission-emulator` P-Code runtime and outcome; `fission-dir` ground-truth classification.
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [ ] Def-use / reaching-definition fact
  - [ ] Type constraint / calling-convention fact
  - [ ] Memory alias / stack-slot fact
  - [x] P-code semantic contract
  - [ ] None; owner-local rule is justified
- Why extending that owner is sufficient, or why a new pass/helper is needed: SLEIGH needs to express x86's architecture-specific divide fault, and the current emulator result channel needs a typed non-returning fault carrying kind and guest PC. The verifier can then map that outcome to its existing fault termination path.
- If adding a new pass/helper/metric, why existing shared analysis cannot express the invariant: this is dynamic instruction/termination semantics, not a static analysis fact.
- Possible interaction with existing normalize/structuring/materialize passes: none.
- New or changed owner-to-owner dependency:
  - [x] Existing migration debt only
  - [ ] New dependency justified below:
- Telemetry impact, if any: include exception kind and guest PC in the ground-truth witness; no aggregate metric is required.
- Known cases that must not change: ARM UDIV-zero result remains zero; nonzero x86 division remains unchanged; `HitBudget` stays a resource-limit outcome; the UD2 probe remains `Inconclusive` until its separate frame-audit question is resolved.

## 5. Validation Matrix

- [ ] Targeted regression:
  - Command: `cargo nextest run -p fission-dir --test integration ground_truth_admissibility`
  - Expected signal: the zero-divisor false-equivalence probe fails before the fix, and after the fix the machine side is a fault while the wrong HIR returns normally; matching nonzero division still agrees.
- [ ] Emulator test:
  - Command: `cargo nextest run -p fission-emulator`
  - Expected signal: typed divide-fault outcomes preserve the guest PC and exception kind.
- [ ] Cross-ISA regression:
  - Command: targeted ARM A64 UDIV-zero emulator fixture/test.
  - Expected signal: the architecture-defined zero result remains zero.
- [ ] Crate-level gate:
  - Command: `cargo nextest run -p fission-dir -p fission-emulator`
  - Expected signal: no new harness misclassification; existing denominators reconcile.
- [ ] Verify gate:
  - Command: base and candidate `scripts/ci/verify_gate.py run/check/delta`, using separate `CARGO_TARGET_DIR` builds and recording each binary SHA-256.
  - Expected signal: inspect every changed verdict; no new divergence beyond baseline.
- [ ] Mutation gate:
  - Command: `fission_cli verify --mutate` on the gate's 13 x86-64 fixtures with `--tier all --mutate-sites 2 --runs 64`.
  - Expected signal: kill counts do not drop below the current measured baseline; report numerators and denominators for every tier.
- [ ] Negative control: remove the architecture-specific fault path and rerun the zero-divisor probe; it must again report the false `Equivalent { checked: 1 }`.

## Decision needed

Generic P-Code division-by-zero cannot be assigned one universal outcome. Add an explicit architecture-specific x86 divide-fault path in SLEIGH and a typed exception outcome through `fission-emulator` and `fission-dir`; preserve ARM's specified zero result. Do not rely on the current HIR-trap-only inconclusive guard: the measured wrong-HIR counterexample returns normally and passes it.
