# Decompiler Change Proposal: independent-bank scalar float entry parameter promotion

> Superseded in part by
> [float entry values decided by the builder](2026-12-22-float-entry-values-from-the-builder.md):
> an unassigned local with a register's name is no longer taken as evidence of
> a parameter.

## 1. Baseline Row Anchor

- Binary: local FreshBench M1 sample row `armv7-gcc-O0 / milgra__sov / _fbbuild__draw`
- Function: `round_to_int`
- Address: `0x24008` (Thumb entry low bit `0x24009`)
- Corpus row or benchmark command:
  `fission_cli --no-db decomp <binary> --addr 0x24009 --json --no-warnings`
- Current output summary: `uint sub_24009(void)` with an uninitialized `double d0;`
  local and `params_truth=1, params_output=0, params_right=0`.
  Source signature: `int32_t round_to_int(double val)`.
- Semantic cases passed / total: not measured for this row; local
  FreshBench sample baseline is 904 scored rows, 181 perfect GED, mean 65.12.
- Failure category: ARMv7 hard-float double entry argument lost as an
  uninitialized register-named local; signature prints `(void)`.
- Relevant benchmark/static/readability observations: `d0` is read at entry on
  the O0 spill path (`vstr.64 d0,[r7]`) and the return uses `r0`, so the missing
  double formal is independent of the integer return chain.

## 2. Owner Proof

- [ ] SLEIGH/raw p-code: p-code carries the ARM VFP register bytes correctly.
  `vstr.64 d0,[r7]` lifts to `Store` of REGISTER varnode `(offset=0x300, size=8)`;
  the following load/spill round-trip is visible in raw p-code.
- [ ] Builder/materialize: builder materializes the entry read as a local binding
  named `d0` because `AbiState::param_slot_for_varnode` only maps integer
  parameter slots.
- [x] Normalize: `entry_param_promotion` owns direct entry-register read
  promotion. It currently only promotes the integer bank, or float registers
  that share integer slot indices via Win64 `<group>`; independent-bank float
  carriers are never named as formals.
- [ ] Structuring:
- [ ] Type/data recovery: the body already proves the local is `double` via
  float arithmetic; the missing signature fact is the ABI entry-carrier proof.
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence:

```text
raw-pcode 0x24009 ops:
  9  Store  <- #3, s2:0x65a00:4, s4:0x300:8   ; spill d0 to the frame
 11  Load   s4:0x338:8 <- #3, s2:0x65a00:4   ; reload into d7
 13  FloatAdd s4:0x338:8 <- ...              ; float arithmetic proves width

decomp (before):
  uint sub_24009(void) {
      ...
      double d0;
      ...
      *(unsigned long long *)(sp) = d0;
      __value = *(double *)(sp) + ...;
  }

ARM.cspec default proto declares s0..s15 as ungrouped metatype="float"
pentries and r0..r3 as integer pentries: two independent register banks.
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
An unassigned scalar float hardware register that is read in the function body
and whose binding's scalar width matches a declared ABI float parameter carrier
is an entry parameter. In an independent-bank ABI, the float carrier bank is
separate from the integer slot list; its used carrier groups are ordered by
bank position (not address: a big-endian register file is laid out at
decreasing addresses) and assigned the next formal parameter indices after the
existing formals. Overlapping register aliases (s0/d0, or qN/dN/sN) of the same
bytes are one parameter group. Aliases share bytes, not values, so the formal
takes the group's widest width and only reads of that width are renamed to it;
a narrower alias read (`s0` beside `d0`) stays a register read. Aggregate/vector-width register
saves are not claimed as scalar formals, and an integer-typed candidate is
promoted only when its uses are direct copies/stores/call arguments rather than
typed expressions.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] Production condition is not gated only on one calling convention / ISA enum;
  the bank-splitting rule is shared, and the per-ABI carrier naming table lives
  with the existing ABI register tables in `fission-midend-core::abi_param`.
- [x] ISA-specific data lives in cspec / register namer / CC tables / SLEIGH, not
  a forked copy of the control-structure rule.
- [x] Synthetic test states the register/body shape without requiring a compiler
  tuple or function name.

Comparable coverage:

- Similar shape 1: x86-64 SysV `double f(double x)` reading `xmm0_qa` directly.
- Similar shape 2: AArch64 AAPCS64 scalar `s0`/`d0` from an independent q-register bank.
- Synthetic invariant test: unassigned `d0` read in body promotes to a `double`
  formal; an assigned `d0` does not; overlapping `s0`/`d0` aliases collapse to
  one formal of the wider width and `s0` is left unrenamed; big-endian ARM
  formals follow bank order and `d0` resolves to its low-address pair; mixed integer + float registers keep integer parameter numbering
  stable.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior:
  `fission-midend-normalize::types::entry_param_promotion` plus
  `fission-midend-core::abi_param`.
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [x] Def-use / reaching-definition fact (unassigned local read = entry value)
  - [x] Type constraint / calling-convention fact (cspec float carrier offsets)
  - [ ] Memory alias / stack-slot fact
  - [ ] P-code semantic contract
  - [ ] None; owner-local rule is justified
- Why extending that owner is sufficient, or why a new pass/helper is needed:
  entry-param promotion already owns entry hardware-register locals and writes
  formal bindings with `ParamIndex` origin; extending its ABI helper to resolve
  independent float carriers is enough, with no new pass or dependency.
- If adding a new pass/helper/metric, why existing shared analysis cannot express
  the invariant: no new pass or metric; one carrier-resolution helper in the
  existing ABI table module.
- Possible interaction with existing normalize/structuring/materialize passes:
  only functions with unassigned scalar float-register reads can change; integer
  promotion and grouped Win64 behavior stay unchanged.
- New or changed owner-to-owner dependency:
  - [x] None
  - [ ] Existing migration debt only
  - [ ] New dependency justified below:
- Telemetry impact, if any: existing `entry_param_promotions` counter only.
- Known cases that must not change: assigned/written float locals, aggregate or
  vector-width register saves, integer-typed candidates used in expressions,
  integer parameter numbering, Win64 `<group>` slot pairing, non-declared
  carrier banks.
- Known limits surfaced by the local sample: aggregate params passed in several
  scalar float registers surface as several scalar formals (for example a
  `ku_rect_t` pair appears as seven recovered scalar carriers), and the x86
  `pic_set_apin` float argument still prints as `double` due to the existing
  local type chain. No GED change is claimed.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command:
    - `cargo test -p fission-midend-core --lib --locked` (61 passed)
    - `cargo test -p fission-midend-normalize --lib --locked` (1,035 passed)
    - `cargo test -p fission-pcode --lib --locked entry_param_promotion`
      (8 passed)
  - Expected signal: independent-bank carrier mapping, alias grouping,
    aggregate/variadic-save rejection, integer-expression rejection, and
    promotion tests pass.
- [ ] Crate-level gate:
  - Command: `cargo nextest run -p fission-midend-core -p fission-midend-normalize -p fission-pcode`
  - Expected signal: no regressions. Not run as nextest; the cargo test runs
    above covered the two full library suites and the focused pcode tests.
- [x] Focused benchmark row:
  - Command: decompile the row binary at `0x24009` with the quick-release CLI
  - Actual result: `uint sub_24009(void)` with local `double d0` becomes
    `uint sub_24009(double param_1)`; `params_output` 0 -> 1,
    `params_right` 0 -> 1, `types.perfect` false -> true, locals 8 -> 7, GED
    9 -> 9.
- [x] Smoke or automation sample:
  - Command: local FreshBench M1 sample before/after (`--jobs 2`, local macOS;
    not an official ranking)
  - Actual result: 904 scored rows unchanged at 181 perfect / mean GED 65.12.
    Seven rows changed: `params_output` 2,526 -> 2,546, `params_right`
    1,372 -> 1,375, `types.perfect` 276 -> 278, `locals_output`
    60,878 -> 60,858. `round_to_int` and ARM `ku_view_layout` became type-perfect;
    no `params_right` row decreased and no output was lost. Changed rows:
    `pic_set_apin`, `ku_rect_equals`, `ku_text_align_glyphs`, ARM
    `ku_view_layout` (O0 and Os), `round_to_int`, `ku_rect_is`.
- [x] Optional related checks:
  - Command:
    `cargo test -p fission-cli --test integration --locked decomp_arm_hard_float_param_cli`
    (1 passed) and `cargo test -p fission-cli --test integration --locked decomp_`
    (45 passed)
  - Negative control: disabling the new float-promotion call makes
    `arm_hard_float_scalar_entry_parameters_are_recovered` fail with
    `uint round_to_int(void)` / local `double d0`; restoring it passes.
  - Clippy:
    `cargo clippy -p fission-midend-core -p fission-midend-normalize --all-targets --locked --no-deps -- -D warnings -A clippy::style -A clippy::complexity`
    and the `fission-pcode`/`fission-cli` `--tests` equivalent passed.
  - Format: `cargo fmt --all -- --check` passed.
- [x] Boundary audit, if a new pass/helper/dependency was added:
  - Command: `python3 scripts/audit/nir_boundary_scan.py --root .`
  - Actual result: 0 violations, 83 existing migration-debt entries; no new
    dependency. `python3 scripts/test/no_benchmark_fixture_refs_in_crates.py`
    passed.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No
  - [ ] Yes, using `docs/templates/AI_DECOMPILER_REVIEW_PROMPT.md`
- Information exposed in the AI prompt:
  - [x] Structural failure pattern only
  - [x] Owner evidence only
  - [x] Invariant candidates only
  - [x] Validation matrix only
- Redaction confirmed:
  - [x] Function names removed
  - [x] Addresses removed
  - [x] Binary paths removed
  - [x] Corpus row ids removed
  - [x] Compiler tuple / row-identifying labels removed
- Ghidra guidance confirmed:
  - [x] Correctness/reference use only; no output-style mimicry request
- Unseen or synthetic validation evidence:
  - Patch validation pool command/result: not run.
  - Synthetic invariant test command/result: recorded in section 5 after implementation.

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed
- The change does not claim semantic improvement from dashboard or benchmark-only
  edits:
  - [x] Confirmed
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed
