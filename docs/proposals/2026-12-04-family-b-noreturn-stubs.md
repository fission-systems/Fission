# Decompiler Change Proposal — Preserve proven termination at call sites

## 1. Baseline Row Anchor

Family B in [#1549](https://github.com/fission-systems/Fission/issues/1549)
includes `exit` at `0x1001851` in `x64_rfc_auth_o2.elf` and at
`0x1001828` in `x64_xor_gate_o2.elf`, both in
`crates/fission-causal/testdata/`.
The [hosted semantic gate](https://github.com/fission-systems/Fission/actions/runs/47284490972)
at `5d0c6e24296454f956f3baf8dea782868704ce02` measured
`Diverged` after 3/256 planned comparisons on each row. It attempted
221 runs and skipped 218 on each row after the machine left decoded
code. The CLI SHA-256 is
`69a5ecc5091cdf92d9190f4b21e58f03913947bdbe96a1522e74d195fea301b4`.

For input 16, the gate's machine run and PreHIR each report return
value 8 and HIR reports no return value. In a replay without call
stubs, the exact same CLI reports `process_exited` with no return
value on both fixtures:

```sh
fission_cli call <fixture> --addr <entry> --arg 16 --max-inst 250 --json
```

Using the same CLI and input, appending `--stub-calls 0x5a` or
`--stub-calls 0xa5` makes both fixtures report `returned` with the
selected stub value. The trace records the terminal call with first
argument `0x10`, at `0x1001867` and `0x100183e` respectively. A normal
return control, `ground_truth_fixture.elf` at `0x2014e0` with inputs
`1, 2, 3`, still returns `0x2` without stubs. All these replays use
Fission's emulator. They use fixed entry state instead of the gate's
seeded scratch state.

## 2. Owner Proof

In both binaries, `exit` saves its input and calls a local `_Exit`.
Its last machine instruction is that call, immediately before the
callee's entry. The callee sign-extends the status, requests
`exit_group`, and falls back to an infinite loop around an `exit`
syscall. This is executable evidence that the final callee cannot
return to the caller's next instruction. There is no normal return in
the caller's raw disassembly.

`fission-dir/src/call_sites.rs` classifies a stubbed call as no-return
using independently collected scoped call-site evidence or the callee's
entry in the static no-return set. `emu_driver.rs` stops a stubbed run
at a proved no-return call and ordinarily synthesizes a result and
fall-through for other calls. The stub return values and recorded call
sites prove that the final transfer reaches the returning-stub path.
The exact CLI's raw p-code for the callee in each image has an entry
block flowing to a self-loop. Both contain syscall `CallOther` ops and
neither contains a `Return`. The remaining classification question is
whether the corresponding callee fact is absent from the static
no-return set or lost while forming the call site's flow. A second
mismatch is visible in exploratory PreHIR, which renders the final call
as a value-returning expression. Typed call lowering and static exit
facts need to agree on termination even when a printed prototype has no
result.

## 3. Generality / Invariant Proof

When independently proved call-target flow cannot return to the
caller, the verifier must compare arrival at that call, its argument
carriers and prior observable effects. It must neither synthesize a
continuation nor demand a normal return value. When flow is unresolved,
retain the explicit unsupported or inconclusive reason. A call in the
last decoded block, a symbol's spelling, and an absent return register
value by themselves establish no no-return fact.

Use CFG reachability and proven callee termination in the existing
static owner. Syscall identity and process-exit semantics come from the
guest platform ABI. The comparison rule itself is ISA-independent.

## 4. Risk And Ownership Check

Extend or repair the shared static no-return facts if the callee is
absent from them. If that evidence is already present, follow its use
through machine-flow decoding and stub handling before changing the
decompiler's typed call surface. The machine observation needs its
own source of evidence, so a mistaken tree annotation cannot make the
machine oracle terminate early. Preserve the distinction among
process exit, trap, ordinary return and unknown decode or budget stop.

## 5. Validation Matrix

- [ ] Record machine-flow classifications and stub sites for the three
  hosted witnesses in each fixture. Verify the final call is reached
  with the intended argument before drawing a verdict.
- [ ] Exercise a distinct terminating callee, an exit syscall that can
  fall through in the active guest model, and a returning callee with a
  live continuation. Check ordinary call return values and observable
  effects across all cases.
- [ ] Drop or replace the final call and require divergence on a
  checked path. Remove the fix and confirm the targeted test fails on
  the terminal-edge invariant.
- [ ] Run the touched crate preflight and exact gate/check/delta.
  Rerun the 13-fixture mutation cohort. Remove the two entries only when
  there is affirmative machine-grounded evidence that the comparisons
  preserve termination and prior effects.

## 6. AI Review / Prompt Firewall

No external model or reference decompiler was used.
