# Imported pointer global type recovery (#2365)

## 1. Baseline Row Anchor

- Binary: local macOS `/bin/ls`; reproducer: a small C program with a global string pointer and calls to `open`, `read`, `close`, and `strcmp`.
- Function: `/bin/ls` `sub_10000071c`; reproducer `check`.
- Address: `/bin/ls` `0x10000071c`; reproducer `0x1000004f8`.
- Corpus row or benchmark command: real-binary `fission_cli decomp <binary> --addr <address> --json`, CLI built from `origin/main` at `92fac05643d7bb054776014b969a6f32c72820d1`.
- Current output summary: `secret` prints as `unsigned long long`; imported `read`, `close`, and `strcmp` get prototypes inferred from machine values. With the source headers prepended, Clang reports 5 conflicting declaration errors and 2 pointer-type diagnostics for `check`.
- Semantic cases passed / total: not measured; this issue concerns emitted C types and declarations, not execution semantics.
- Relevant benchmark/static/readability observations: against an untouched CLI built from the same `origin/main` at `f42d06175`, among the first 20 non-empty `/bin/ls` functions, 7 have 13 pointer/integer diagnostics before this change; 1 unrelated `warnx` diagnostic remains after it (Clang, `-Wall -Wextra -Wconversion`).

## 2. Owner Proof

- [ ] SLEIGH/raw p-code:
- [ ] Builder/materialize:
- [ ] Normalize:
- [ ] Structuring:
- [x] Type/data recovery:
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence:

```text
fission-decompiler/src/facts/facts.rs::build_nir_import_call_prototype_summaries
reads the known API signature but currently stores None for every imported
parameter pointee and surface type. render/layered/externs.rs emits a database
signature only for known variadic APIs, so fixed APIs are redeclared from
observed call values. render/layered/global_decls.rs seeds every 8-byte global
from its size as unsigned 64-bit and has no typed imported-argument evidence
with which to refine that fallback.
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
When an imported callee has a trusted API signature, use its declared return
and parameter types for the emitted declaration and its pointer parameter
constraints when recovering a global passed directly at that call site. At a
trusted imported pointer-parameter boundary, preserve the recovered argument
value and make a mismatched pointer conversion explicit in emitted C. A
byte-size-only global type remains a fallback; conflicting use constraints
must not be silently resolved by iteration order.
```

ISA-agnostic check:

- [x] Production condition is not gated only on one calling convention / ISA enum.
- [x] ISA-specific data remains in the signature database and target ABI layout.
- [x] Synthetic regression will state the call and global type constraints without compiler-specific names.

Comparable coverage:

- Similar shape 1: a pointer-valued global passed to an imported `strcmp`/`open` call.
- Similar shape 2: a pointer argument to an imported `read` destination and its exact declaration.
- Synthetic invariant test: imported pointer-valued global passed to a trusted `strcmp` import, plus exact POSIX prototypes for `open`, `read`, and `close`.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: import prototype facts in `fission-decompiler`; file-scope declaration inference and C extern emission in `fission-pcode/src/render/layered/`.
- Shared analysis/substrate candidate:
  - [x] Type constraint / calling-convention fact
- Why extending that owner is sufficient: the signature database already carries the imported function types; the missing behavior is preserving and consuming those facts rather than creating a new source of API signatures.
- If adding a new pass/helper/metric, why existing shared analysis cannot express the invariant: no new pass or metric is planned.
- Possible interaction with existing normalize/structuring/materialize passes: call argument HIR and control flow should remain unchanged; only imported declarations and global C declaration types should refine.
- New or changed owner-to-owner dependency:
  - [x] None
- Telemetry impact, if any: none.
- Known cases that must not change: unknown callees, internal functions, globals with conflicting constraints, and pointer-valued globals used only as integers without type evidence.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command: focused `fission-pcode` layered type/global test and `fission-decompiler` imported-signature summary test.
  - Expected signal: exact API prototypes and consistent pointer global declarations; tests fail when either source of evidence is removed.
- [x] Crate-level gate:
  - Command: `cargo nextest run -p fission-decompiler` and `cargo nextest run -p fission-pcode`.
  - Expected signal: pass.
- [x] Focused real-binary row:
  - Command: rerun the `check` and `/bin/ls` addresses above with caches disabled where supported.
  - Result: against an untouched CLI built from the same `origin/main` (`f42d06175`), compiling the generated function with its source headers and Fission typedef prelude went from 4 conflicting external prototypes and 1 pointer-to-integer error (plus 1 pointer warning) to no conflicting prototypes, no errors, and 1 remaining incompatible-pointer warning on the recovered stack buffer passed to the second `strcmp` call.
- [x] Smoke or automation sample:
  - Command: rerun the first-20-functions `/bin/ls` compile probe.
  - Result: against an untouched CLI built from the same `origin/main` (`f42d06175`), the same first 20 non-empty `/bin/ls` functions improved from 13 pointer/integer diagnostics across 7 functions to 1 diagnostic in 1 function. Six functions' `strcoll` argument errors/warnings are removed by explicit casts at trusted import boundaries. The remaining diagnostic is a `warnx` function-pointer/integer mismatch, outside the pointer-parameter cases fixed here.
- [x] Reproducer compile check:
  - Command: compile the generated minimal `check` function with its source headers and `clang -fsyntax-only -Wall -Wextra -Wconversion`.
  - Result: no conflicting declarations and no incompatible pointer or pointer/integer diagnostics. Remaining signedness and unused-value warnings are outside this issue's reported pointer diagnostics.
- [ ] Known separate limitation:
  - The static fixture's `undefined16 *` / `struct s16 *` aggregate mismatches still reproduce; their pointer element types come from aggregate layout recovery and are not changed by imported API boundary typing.
- [x] Optional related checks:
  - Command: `cargo check -p fission-pcode && cargo check -p fission-decompiler`.
  - Result: `cargo check -p fission-pcode` and `cargo check -p fission-decompiler` passed.
- [ ] Boundary audit, if a new pass/helper/dependency was added:
  - Command: `scripts/check/owner_boundaries.sh`.
  - Expected signal: pass.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No
- Ghidra guidance confirmed:
  - [x] No Ghidra output-style guidance requested.
- Unseen or synthetic validation evidence:
- Synthetic invariant tests fail on the unmodified `origin/main` implementation because imported API parameter surfaces are absent, pointer globals remain unsigned integers, and fixed imported APIs are redeclared from machine arguments. They pass with this change.

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed as intended design constraint.
- The change does not claim semantic improvement from dashboard or benchmark-only edits:
  - [x] Confirmed.
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] No new metric or pass planned.
- Local validation on 2026-12-14, after merging `origin/main` at `428b225629ad`: `cargo fmt --all --check`; full `cargo nextest run -p fission-pcode` (1,856 passed, 3 skipped); `cargo check -p fission-pcode` and `cargo check -p fission-decompiler`; selected-crate Clippy; `cargo xtask preflight --fast` (9 checks passed); CLI quick-release build; minimal reproducer Clang check; matched first-20 `/bin/ls` probe; negative control confirmed the regression test fails without integer-address casting. Fast preflight skips full nextest, doctests, and optional-feature suites.
- Remaining gate: inspect CI on the pushed PR head. Aggregate-layout pointer mismatches remain a separate limitation for follow-up.
