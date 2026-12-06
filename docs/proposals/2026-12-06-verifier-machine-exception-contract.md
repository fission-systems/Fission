# Verifier machine-exception contract

## 1. Baseline Row Anchor

- Binary: synthetic x86-64 ELF constructed in `crates/fission-dir/tests/integration/ground_truth_admissibility.rs`.
- Function: `idiv_zero` (test fixture label only; production logic must not branch on it).
- Address: `TEST_CODE_VADDR` in that integration test.
- Corpus row or benchmark command: none; this is a harness contract issue, not a decompiler-quality tuning task.
- Current output summary: the emulator's machine execution can report a normal return for an x86 instruction that raises an architectural exception. An incorrect tree returning that same value can therefore agree with the emulator.
- Semantic cases passed / total: not measured in this proposal.
- Failure category: emulator / machine-execution harness.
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
crates/fission-sleigh/specs/languages/x86/ia.sinc:5054-5057
  UD2 computes target = invalidInstructionException(); goto [target].

crates/fission-emulator/src/os/env.rs:84-105
  The default userop dispatcher leaves callother_result at its default zero
  and returns Continue for an unhandled userop. Linux and Windows dispatchers
  likewise return Continue for unmatched userops (`os/linux/mod.rs` and
  `os/windows/hle.rs`).

crates/fission-emulator/src/interp.rs:831-859
  CallOther invokes the OS dispatcher and writes its data result. Continue
  resumes the p-code block, so the UD2 branch can target address zero.

crates/fission-emulator/src/core.rs:3350-3372
  run_until_pc checks the stop address before executing the next instruction
  and returns RunOutcome::Returned when PC equals the stop address.

crates/fission-dir/src/emu_driver.rs:29,1385-1410
  The verifier uses address zero as SENTINEL_RET and maps RunOutcome::Returned
  to a normal function return.

crates/fission-emulator/src/pcode/eval.rs:414-417,963-1002
  Integer divide/remainder by zero currently writes zero. This is valid for
  some ISAs (for example ARM UDIV) but not x86 DIV/IDIV.
```

The x86 SLEIGH rule's `invalidInstructionException` operation is currently
consumed as an ordinary value-returning userop. This allows the exception
target to alias the verifier's return sentinel. Intel specifies `#DE` for
DIV/IDIV with a zero divisor ([Intel instruction references](https://intel.github.io/SDM/instruction/IDIV.html)); ARM specifies a zero result for
UDIV by zero ([Arm A64 UDIV reference](https://support.arm.com/documentation/ddi0602/2022-03/Base-Instructions/UDIV--Unsigned-Divide-?lang=en)). Generic P-Code divide-by-zero cannot be changed to a universal trap. The verifier already makes a faithful HIR arithmetic trap inconclusive when the emulator fails to raise the machine trap, but that guard does not prevent a wrong HIR that returns zero from agreeing with an x86 emulator run that also returned zero.

## 3. Generality / Invariant Proof

Production condition must be based on an explicit exception outcome from the
guest execution contract, not on function names, addresses, binary ids, fixture
names, or corpus rows.

Generalized rule:

```text
An architectural exception raised during guest execution is a non-returning
machine outcome. It must carry an exception/fault kind and guest PC through the
emulator-to-verifier boundary. A userop used by a language specification to
compute an exception target cannot fall back to an ordinary zero value. P-Code
arithmetic with undefined operands is only a machine exception when the ISA's
SLEIGH semantics explicitly say so; ISAs that define a result (such as ARM
UDIV by zero) keep that result.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] Production decision is driven by typed exception semantics, not an ISA-specific verifier branch.
- [x] ISA-specific exception conditions and encodings live in SLEIGH.
- [x] Emulator outcome and verifier classification are shared across all ISAs.
- [ ] Synthetic tests cover distinct ISA rules without relying on compiler tuples or function names.

Comparable coverage:

- x86 `UD2` (`invalidInstructionException`) and `DIV`/`IDIV` divide error (`#DE`).
- ARM `UDIV` with a zero divisor returns zero under the architecture rule.
- Any other architecture exception userop must become a typed non-returning outcome rather than an ordinary return.
- Synthetic invariant test: drive an explicit exception userop whose target value would equal the configured stop PC; assert the emulator reports an exception and the verifier never counts a normal return.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: `fission-emulator` interpreter and OS userop dispatch; `fission-dir` translates run outcomes into verification termination kinds.
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [ ] Def-use / reaching-definition fact
  - [ ] Type constraint / calling-convention fact
  - [ ] Memory alias / stack-slot fact
  - [x] P-code semantic contract
  - [ ] None; owner-local rule is justified
- Why extending that owner is sufficient, or why a new pass/helper is needed: the emulator currently has only `Returned`, generic `Halted`, and process-exit outcomes; none carries a guest architectural exception kind and PC. Add a typed exception outcome at the emulator boundary, preserve it through `run_until_pc`, and map it to `TerminationKind::Fault` in `fission-dir`.
- If adding a new pass/helper/metric, why existing shared analysis cannot express the invariant: this is runtime termination behavior, not a static analysis fact.
- Possible interaction with existing normalize/structuring/materialize passes: none.
- New or changed owner-to-owner dependency:
  - [x] Existing migration debt only
  - [ ] New dependency justified below:
- Telemetry impact, if any: exception kind and guest PC should be retained in the ground-truth witness so a fault is auditable; no new aggregate metric is needed.
- Known cases that must not change: ARM UDIV/SDIV cases whose architecture defines zero on divide-by-zero; genuine normal returns to the harness stop address; `HitBudget` remains a resource-limit outcome; unsupported userops remain unsupported rather than being relabeled as exceptions.

## 5. Validation Matrix

- [ ] Targeted invariant test:
  - Command: `cargo nextest run -p fission-dir --test integration ground_truth_admissibility`
  - Expected signal: x86 UD2 and divide-error cases are never classified as normal machine returns; an incorrect HIR returning zero diverges from the machine exception; faithful trapping HIR remains inconclusive only when an exception is genuinely not modeled.
- [ ] Emulator test:
  - Command: `cargo nextest run -p fission-emulator`
  - Expected signal: explicit exception userops return a typed exception outcome before executing the target address; ordinary returning userops preserve existing behavior.
- [ ] Cross-ISA regression:
  - Command: add a checked-in ARM UDIV-zero emulator fixture/test and run the targeted emulator test.
  - Expected signal: architecture-defined zero result remains zero and does not become an exception.
- [ ] Crate-level gate:
  - Command: `cargo nextest run -p fission-dir -p fission-emulator`
  - Expected signal: no new harness misclassification; existing ground-truth reports retain checked/unknown denominators.
- [ ] Verify gate:
  - Command: base and candidate `scripts/ci/verify_gate.py run/check/delta` with separate `CARGO_TARGET_DIR` builds and recorded binary SHA-256.
  - Expected signal: inspect every changed verdict; no new divergence beyond baseline.
- [ ] Mutation gate:
  - Command: `fission_cli verify --mutate` on the gate's 13 x86-64 fixtures with `--tier all --mutate-sites 2 --runs 64`.
  - Expected signal: kill counts do not drop below the supplied baseline; report ground-truth, concrete, and symbolic numerators and denominators.
- [ ] Before production code: fail-without-fix negative control that restores the zero-valued exception result and observes the UD2-to-sentinel false-return regression; restore the fix and rerun.

## Decision needed

The current guest execution API does not distinguish an architectural fault from
an ordinary stop with enough detail for the verifier to make a sound comparison.
Add an explicit typed exception outcome (including kind and guest PC) across
the emulator and verifier boundary. Do not solve this by globally trapping on
P-Code divide-by-zero or by reserving a magic target address: both break
architectures whose semantics differ and leave the exception contract implicit.
