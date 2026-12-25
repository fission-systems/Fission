# Unsigned operations on signed values

## 1. Baseline Row Anchor

- Binary: x86-64 and AArch64 objects built with `gcc -O1` / `-O2` from
  synthetic sources (shifts, divisions, remainders and comparisons of unsigned
  values whose variables are also read as signed). Not a corpus row.
- Function: synthetic probes.
- Address: not applicable.
- Corpus row or benchmark command: `fission_cli decomp <obj> --all --json`, then
  each printed function is compiled with `gcc` and compared with its source on
  4000 inputs including negative values.
- Current output summary: the printed C applies an arithmetic shift, a signed
  division or a signed comparison where the machine code is unsigned, for
  example `a1 + a2 >> 4` with `long long` parameters.
- Semantic cases passed / total: see the pull request.
- Failure category: silent wrong output.
- Relevant benchmark/static/readability observations: present in `v1.2.0` too.

## 2. Owner Proof

- [ ] SLEIGH/raw p-code:
- [x] Builder/materialize: `INT_DIV` / `INT_REM` operand views.
- [x] Normalize: constant-division recovery.
- [ ] Structuring:
- [ ] Type/data recovery:
- [x] Printer: the C spelling of `Shr`, `Lt`, `Le`, `Gt`, `Ge`.
- [ ] Benchmark/automation:

Evidence:

```text
PreHIR: xVar2 = param_1 + param_2;  xVar2 >>= 4;     (long long xVar2)
Print:  (a1 + a2 >> 4)                                arithmetic in C

PreHIR: xVar5 = xVar1 / 7;                            (long long xVar1)
Source: (unsigned long long)p[0] / 7
```

`Shr` and `Lt`/`Le`/`Gt`/`Ge` name the unsigned operation by themselves, so the
tree is right and only its C spelling is not: the printer already owns the same
job for `SLt` and friends (`operand_casts`).

`Div` and `Mod` are one operator for both signednesses, so the operand views are
the only statement of it (`PreHirBinaryOp::reads_operand_domain`). Both
creators omitted the view when the binding read as unsigned at that moment, and
type recovery typed the binding signed afterwards. The printer cannot recover
this without guessing, so the creators state it.

## 3. Generality / Invariant Proof

Generalized rule:

```text
A printed operand of an unsigned operation that C would evaluate as signed, and
that can be negative, is cast to the unsigned type of its width. A stage that
creates an unsigned Div/Mod states the unsigned view of its operands whatever
the bindings read as at that moment.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] Production condition is not gated only on one calling convention / ISA enum.
- [x] ISA-specific data lives in cspec / register namer / CC tables / SLEIGH.
- [x] Synthetic test states the shape without a compiler tuple or function name.

Comparable coverage:

- Similar shape 1: signed comparisons already cast unsigned operands.
- Similar shape 2: the Go, Rust, Python and LLVM IR emitters already treat
  `Shr` and `Lt` as unsigned.
- Synthetic invariant test: `render/printer/signedness_tests.rs`.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: the printer's
  `operand_casts`, the builder's `coerce_signedness_sensitive_operand`.
- Shared analysis/substrate candidate:
  - [x] P-code semantic contract
- Why extending that owner is sufficient, or why a new pass/helper is needed:
  no new pass. `render/printer/signedness.rs` holds the C typing rules both
  printers need.
- Possible interaction with existing normalize/structuring/materialize passes:
  remainder recombination strips width-preserving casts, so it still matches.
  Casts under `Div`/`Mod` are kept by cast cleanup already.
- New or changed owner-to-owner dependency:
  - [x] None
- Telemetry impact, if any: none.
- Known cases that must not change: arithmetic shifts, signed comparisons and
  divisions, float comparisons, operands that are already unsigned or cannot be
  negative, shifts whose shifted-in bits are truncated away.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command: `cargo nextest run -p fission-pcode signedness`
  - Expected signal: fails without the change, passes with it.
- [x] Crate-level gate:
  - Command: `cargo nextest run -p fission-pcode -p fission-decompiler -p fission-midend-normalize`
  - Expected signal: no failures.
- [ ] Focused benchmark row:
  - Command: none, no M2 corpus is frozen.
  - Expected row-level improvement: none claimed.
- [x] Smoke or automation sample:
  - Command: `decomp --all --json` on system binaries, before and after.
  - Expected no-regression signal: every changed line is a needed unsigned view,
    or the compound spelling of the same expression.
- [ ] Optional related checks:
  - Command:
  - Expected signal:
- [ ] Boundary audit, if a new pass/helper/dependency was added: not applicable.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed
- The change does not claim semantic improvement from dashboard or benchmark-only
  edits:
  - [x] Confirmed
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed
