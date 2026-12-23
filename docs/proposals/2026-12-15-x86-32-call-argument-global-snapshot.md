# Preserve x86-32 call arguments loaded from globals

## 1. Baseline Row Anchor

- Binary: locally assembled minimal x86-32 PE reproducer (ignored under `target/`)
- Function: synthetic non-entry function `_func`
- Address: `0x401000`
- Corpus row or benchmark command: issue #2177 scenario; CLI `decomp ... --addr 0x401000 --no-header`
- Current output summary: retains the global write but passes its new value as the first argument: `tmp_404000 = ecx; sub_401014(tmp_404000, 1);`
- Semantic cases passed / total: `verify --tier ground-truth --runs 64 --seed 7` checked 0/64; a direct call target is unsupported by this synthetic fixture
- Failure category: call-argument value changes between the push and call
- Relevant benchmark/static/readability observations: no benchmark claim; raw p-code and issue expected output anchor the behavior

## 2. Owner Proof

- [ ] SLEIGH/raw p-code:
- [x] Builder/materialize:
- [ ] Normalize:
- [ ] Structuring:
- [ ] Type/data recovery:
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence:

```text
Raw p-code reads RAM[0x404000] into a unique varnode, then stores that value
to the stack argument slot, then writes ECX to RAM[0x404000], then calls.
The mechanical preview already prints the later RAM write but lowers the
recovered call argument as tmp_404000, so the wrong value is introduced in
builder/materialize and call-argument recovery before final presentation.
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
A stack argument store captures its value at the store instruction. If the
stored value was loaded from global memory and that memory is rewritten before
the call, materialize a value snapshot at its definition so call recovery
cannot re-read the global after the write.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] This is scoped to x86-32 stack-argument reconstruction, which owns the
      relevant push/stack-slot ABI fact; it does not fork a shared CFG rule.
- [x] No address, binary, symbol, function name, or corpus row condition.
- [x] The synthetic test asserts the def-use and memory-write ordering.

Comparable coverage:

- Similar shape 1: existing `def_reads_global_written_before_use` snapshot logic
  for ordinary later uses of values loaded from mapped globals.
- Similar shape 2: existing x86-32 push recovery detects memory rewritten
  between push and call, but does not preserve the loaded value in the output.
- Synthetic invariant test: `x86_32_call_argument_loaded_from_global_keeps_pre_store_value`

## 4. Risk And Ownership Check

- Existing pass/owner: `PreviewBuilder::maybe_materialize_output_stmt` plus x86-32 call argument recovery.
- Shared analysis/substrate candidate:
  - [x] Def-use / reaching-definition fact
  - [x] Memory alias / stack-slot fact
- Why extending that owner is sufficient: call argument recovery already identifies the push/store and whether a mapped global read is rewritten before the call; materialization can preserve that definition as a local snapshot.
- If adding a new pass/helper/metric: no new pass, dependency, or metric; use a builder-local helper if the current APIs do not expose the combined fact.
- Possible interaction with existing passes: may retain one temporary that was previously elided for a push-fed call argument.
- New or changed owner-to-owner dependency:
  - [x] None
- Telemetry impact: none
- Known cases that must not change: unaffected call arguments, loads with no intervening clobber, and stack stores not recovered as call arguments.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command: `cargo nextest run -p fission-pcode x86_32_call_argument_loaded_from_global_keeps_pre_store_value`
  - Expected signal: preserve the global assignment and pass a snapshot of its pre-write value
- [ ] Crate-level gate:
  - Command: `cargo nextest run -p fission-pcode`
  - Expected signal: all tests pass
- [ ] Focused benchmark row:
  - Command: none; correctness issue, no quality claim
  - Expected row-level improvement: n/a
- [ ] Smoke or automation sample:
  - Command: rebuild CLI and decompile the synthetic PE at `0x401000`
  - Expected no-regression signal: output snapshots before the global write and uses that snapshot in the call
- [ ] Optional related checks:
  - Command: `cargo check -p fission-pcode`, affected-crate Clippy, targeted doctests if touched
  - Expected signal: pass
- [ ] Boundary audit:
  - Command: `scripts/check/owner_boundaries.sh`
  - Expected signal: pass if the helper changes owner boundaries

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No
  - [ ] Yes, using `docs/templates/AI_DECOMPILER_REVIEW_PROMPT.md`
- Information exposed in the AI prompt: n/a
- Redaction confirmed: n/a
- Ghidra guidance confirmed: n/a
- Unseen or synthetic validation evidence:
  - Patch validation pool command/result: n/a
  - Synthetic invariant test: see targeted command above

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed by proposed rule
- The change does not claim semantic improvement from dashboard or benchmark-only edits:
  - [x] Confirmed
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed; extend the existing materialization and call recovery owners
