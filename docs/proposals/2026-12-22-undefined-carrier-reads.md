# Reads of carriers no path defines

Fill-in of [`DECOMPILER_CHANGE_PROPOSAL.md`](../templates/DECOMPILER_CHANGE_PROPOSAL.md).
All numbers are MEASURED on quick-release builds of the same base commit.

## 1. Baseline Row Anchor

- Binary: `crates/fission-emulator/fixtures/compress_o2_stripped.elf`, function `0x1004120`.
- Command: `fission_cli verify <binary> --addr 0x1004120`.
- Output before: the quotient carrier was read without any assignment, and the
  divisor was printed as an unrelated fourth parameter.
- Semantic cases: 0 of 271 comparable (concrete), 0 of 32 (ground truth). No
  tier could judge the function, so the defect was invisible to `verify`.
- Failure category: missing assignment, wrong operand.
- Population: 435 of 1,300 functions in 58 checked-in fixtures read some local
  before anything defines it (411 on every path, 24 on some paths).

## 2. Owner Proof

- [x] Builder/materialize: the scalar SSA plan refused the return register of
  every function with a call. Its legacy lookup then produced a read that one
  incoming path does not define, the plan's initialization check failed, and
  the whole function lost its value names.
- [x] Structuring: guarded-tail promotion replaced the reads behind a join with
  a merge variable assigned in the two arms of the promoted `if`, although other
  jumps also enter that join. `verify_guarded_tail_trial` counts those jumps
  (`outside_refs`), but nothing acted on the count.
- [x] Verification: nothing reported an undefined read as a finding.

## 3. Generality / Invariant Proof

- A Return's implicit read is answered by the plan only if a value the scalar
  SSA models is the last writer of the register on every path to it. A register
  whose Return merges a call result with a modeled value stays out of the plan.
- A merge variable may replace a read only if the promoted `if` runs before
  every such read, and each copied expression still has the value the binding
  holds. Otherwise the reads keep the original name. Promotion itself does not
  need the merge: `if (c) goto L; middle; L:` and `if (!c) { middle } L:` leave
  every name with the same value.

Neither condition names an ISA, a calling convention, a function or an address.
The structuring tests are synthetic trees; the admission tests are synthetic
p-code diamonds.

## 4. Risk And Ownership Check

- Both rules stay in their existing owners; no new pass and no new dependency.
- The guarded-tail rule only withholds a renaming, so promotion counts and
  control flow are unchanged.
- The undefined-read check is a new module of `fission-dir`, the verification
  tool. It reads the printed HIR and changes no output.
- Four admission tests asserted that the storage is absent from the plan. They
  now assert the property behind it: the Return does not read the value from
  before the call.

## 5. Validation Matrix

- [x] Targeted tests: each new test fails with its guard disabled.
- [x] Crate suites (`fission-dir`, `-midend-normalize`, `-midend-structuring`,
  `-pcode`, `-cli`): 4,703 passed.
- [x] Focused row: no undefined read, three parameters, divisor from
  `param_3`. Checked by hand against the disassembly. The tiers still give no
  verdict: 128-bit values and the unrecovered `fprintf` stream argument stop
  them.
- [x] Undefined reads over the 58 fixtures: 435 to 431 functions, none new.
- [x] Verify gate: no per-function change across 718 tier results; no
  equivalent result lost; the 25 baseline divergences reproduce.
- [ ] FreshBench sample set: not run.

## 6. AI Review / Prompt Firewall

- [x] No other model was asked for implementation advice.

## 7. Review Notes

- [x] No binary, function, address or corpus guard in production code.
- [x] No quality claim: this is a correctness fix, and the 431 remaining
  functions are separate defects (unrecovered register parameters,
  callee-saved entry values and further missing merges) or entry values that
  have not been classified yet.
