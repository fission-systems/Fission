# Callotherfixup identity-copy bodies are decompiler NOPs

## 1. Baseline Row Anchor

- Binary: FreshBench M1 sample `armv7-clang-O0 / bstansell__conserver /
  conserver__conserver` (stripped); target `DestroyStrings`
- Function: `DestroyStrings`
- Address: `0x1f6ac` (`128684`, Thumb request `0x1f6ad`)
- Corpus row or benchmark command:
  `freshbench sample run <m1-sample-data> --sample corpus/m1/sample.jsonl --work <run> --tool fission --fission-cli <quick-release> --jobs 2`
- Current output summary (before): the output declares and calls
  `extern unsigned long long setISAMode(unsigned char);` and prints
  `setISAMode(1);` inside the loop, although the source only calls
  `DestroyString(allStrings)`. FreshBench GED 3.0, tags `over_noded`,
  `extra_return`, `extra_calls`, nodes `4 -> 5`.
- Current output summary (after): 412 bytes (was 530), no `setISAMode`
  declaration or call; tags `over_noded`, `extra_return`; GED stays 3.0.
- Semantic cases passed / total: n/a in this loop (the change removes a
  decoder-only CALLOTHER from decompiler p-code; the emulator still executes
  the real userop, and the CLI regression test pins the emitted contract).
- Failure category: `fission-cspec` `<callotherfixup>` body recognition; no-op
  userop left in p-code and printed as an opaque call.
- Relevant benchmark/static/readability observations:
  - Local M1 sample (not an official ranking, current main plus PR-01 base):
    168 scored rows print `setISAMode`, 2,429 occurrences in total;
    176 rows changed code after the fix (168 lose `setISAMode`; 8 same-size
    changes from the surrounding output rewrite).
  - Across the sample, `extra_calls` tags fell `411 -> 312`;
    changed-row code bytes fell `1,420,758 -> 1,348,840` (`-5.1%`).
  - Recovery counters moved slightly favorably (calls matched `2900 -> 2902`,
    call-args matched `2689 -> 2703`, strings matched `940 -> 977`).
  - GED perfect stayed `181/904`; mean GED went `65.12 -> 65.20` (a slight
    CFG-shape movement, not a correctness claim). Type-perfect moved
    `276 -> 275` while arity stayed `646`.
  - Local `fission_cli` probe on `arm_mixed_mode.elf` (`thumb_c` at
    `0x201f4`, `thumb_d` at `0x20248`) shows `setISAMode` before and none
    after; `decomp_arm_userop_noop_cli` pins this.

## 2. Owner Proof

- [ ] SLEIGH/raw p-code:
- [ ] Builder/materialize:
- [ ] Normalize:
- [ ] Structuring:
- [ ] Type/data recovery:
- [ ] Printer:
- [x] Benchmark/automation:

Evidence:

```text
ARM.cspec (also ARM_apcs/ARM_win/ARM_v45 and every MIPS cspec) declares:
  <callotherfixup targetop="setISAMode">
    <pcode incidentalcopy="true">
      <input name="newTB"/>
      <!-- NOP -->
      <body><![CDATA[ r0 = r0; ]]></body>
    </pcode>
  </callotherfixup>
Xtensa.cspec uses the same identity-copy spelling for rotateRegWindow /
restoreRegWindow: t0 = t0;

fission-cspec/src/lib.rs previously only treated an empty <body> as a noop
(body_is_empty), so ResolvedCspec::callother_noops() omitted setISAMode.
fission-decompiler render_finish copies callother_noops into
NirRenderOptions.cspec_callother_noops; fission-pcode cfg::without_callother_noops
drops only listed output-less CALLOTHERs before the builder. Unlisted, the
userop reached the builder as an opaque call and the printer emitted
extern setISAMode(...) / setISAMode(1).
```

## 3. Generality / Invariant Proof

Generalized rule: A `.cspec` `<callotherfixup>` body has no modeled effect when
its p-code statements are empty (ignoring XML/CDATA/`#` comments) or consist
only of identity register copies (`reg = reg;` / `reg:size = reg:size;`).
Such a userop is a decompiler NOP and is dropped, output-less only, before
the builder, exactly as an empty callotherfixup body is. Any effectful body
(`tmpptr:4 = 0;`, `r0 = r1;`, mixed bodies) stays opaque and is not
interpreted. The emulator is unchanged and still executes the real userop.

ISA-agnostic check (ADR 0009):

- [x] Production condition is not gated only on one calling convention / ISA
      enum: the parser matches spec XML shape, no userop names or ISAs.
- [x] ISA-specific data lives in the `.cspec` files, not a forked control rule.
- [x] Synthetic test states the p-code shape without a compiler tuple or
      function name; a second test resolves real ARM/MIPS/Xtensa specs.

Comparable coverage:
- Similar shape 1: ARM `setISAMode` `r0 = r0;` (before: fake extern call)
- Similar shape 2: MIPS `setISAMode` `v0 = v0;` and Xtensa `rotateRegWindow` /
  `restoreRegWindow` `t0 = t0;` (same noop detector)
- Synthetic invariant test: `only_a_no_effect_callotherfixup_body_is_a_decompiler_noop`;
  real-spec test: `upstream_decoder_only_userops_resolve_as_decompiler_noops`;
  end-to-end CLI test: `decomp_arm_userop_noop_cli`.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior:
  `fission-cspec` `CspecCallOtherFixup` / `ResolvedCspec::callother_noops`,
  already consumed by `fission-decompiler` and `fission-pcode`
  `without_callother_noops`.
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [ ] Def-use / reaching-definition fact
  - [ ] Type constraint / calling-convention fact
  - [ ] Memory alias / stack-slot fact
  - [x] P-code semantic contract: `.cspec` callotherfixup identity-copy body
- Why extending that owner is sufficient: no new pass; the existing no-op
  stripping path already handles removal and branch retargeting.
- Possible interaction with existing normalize/structuring/materialize passes:
  Removing an opaque no-op can expose more normal expression/argument
  recovery; effectful userops remain unchanged.
- New or changed owner-to-owner dependency: none.
- Telemetry impact, if any: none.
- Known cases that must not change: outputless detection remains; effectful
  callotherfixups (tricore save/restore, xtensa swap) stay opaque; x87
  `x87CheckPending` behavior unchanged; emulator userop execution unchanged.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command: `cargo test -p fission-cspec --lib --locked only_a_no_effect_callotherfixup_body_is_a_decompiler_noop`
  - Expected signal: pass; identity-copy bodies are noops, effectful bodies are not.
- [x] Crate-level gate:
  - Command: `cargo test -p fission-cspec --lib --locked`
  - Expected signal: 129 passed (includes real ARM/MIPS/Xtensa spec resolution).
- [x] Existing pcode regression:
  - Command: `cargo test -p fission-pcode --lib --locked callotherfixup`
  - Expected signal: pass.
- [x] Focused benchmark row:
  - Command: local FreshBench sample row `DestroyStrings` before/after.
  - Expected signal: no `setISAMode` declaration/call; GED unchanged at 3.0;
    code bytes 530 -> 412.
- [x] Smoke or automation sample:
  - Command: local `freshbench sample run` before/after on M1 sample.
  - Expected signal: 168 rows lose all 2,429 `setISAMode` occurrences; no
    failures; `extra_calls` 411 -> 312; GED perfect 181 -> 181, mean 65.12
    -> 65.20 (reported, not claimed as improvement).
- [x] End-to-end CLI test:
  - Command: `cargo test -p fission-cli --test integration --locked decomp_arm_userop_noop_cli`
  - Expected signal: `thumb_c` and `thumb_d` print no `setISAMode`.
- [x] Negative control:
  - Command: `cargo test -p fission-cspec --lib --locked upstream_decoder_only_userops_resolve_as_decompiler_noops`
    with identity-copy recognition disabled.
  - Result: failed with `ARM.cspec should mark setISAMode as a decompiler
    no-op; got []`; restored and passed.
- [ ] Boundary audit, if a new pass/helper/dependency was added: n/a; no new
  pass/helper/dependency.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice? [x] No
- Ghidra guidance confirmed: the change implements Ghidra's documented
  `<callotherfixup>` contract (identity-copy body is a NOP), not output-style
  mimicry.

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  [x] Confirmed — `body_is_noop` only recognizes generic identity register
  copies; userop names live only in tests/data.
- The change does not claim semantic improvement from dashboard or
  benchmark-only edits: [x] Confirmed — it removes an invalid emitted extern
  call; GED movement is reported honestly.
- Any new metric/pass/helper does not duplicate an existing owner: [x] Confirmed
  — extends `fission-cspec`'s existing callotherfixup parser and existing
  `cspec_callother_noops` path.
