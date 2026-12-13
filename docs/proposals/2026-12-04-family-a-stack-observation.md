# Decompiler Change Proposal — Preserve stack definitions along verified paths

## 1. Baseline Row Anchor

These are the five non-TLS Family A entries in
[#1549](https://github.com/fission-systems/Fission/issues/1549).
The exact commit is `5d0c6e24296454f956f3baf8dea782868704ce02`.
A quick-release macOS CLI, SHA-256
`d0a022077e405f70437ddd1d0e6f9db02083e71980a1516e3105d0083db7df0d`,
reproduced the same categories as the
[hosted semantic gate](https://github.com/fission-systems/Fission/actions/runs/47284490972).

| Fixture | Address / name | Ground truth | First discrepancy |
| --- | --- | --- | --- |
| `ground_truth_fixture.elf` | `0x201560` / `pick_local` | Diverged, 4/256 checked | Unwritten frame byte on index 3 |
| `ground_truth_fixture.elf` | `0x201590` / `pass_local` | Diverged, 3/256 checked | Read of `local_c` after the call |
| `metamorphic_aarch64_o0.elf` | `0x21025c` / `u32_branch_mix` | Diverged, 17/256 checked | Unwritten result on input `(255, 16)` |
| `metamorphic_aarch64_o0.elf` | `0x2103e4` / `diag_narrow_param_mix` | Diverged, 17/256 checked | Unwritten result on input `(255, 16)` |
| `indirect_dispatch_x64.elf` | `0x1001270` / `_start` | Diverged, 3/256 checked | Entry stack word read as `local_0` |

For each row, replay with `fission_cli verify <fixture> --addr <entry>
--tier ground-truth --json`. Compare `raw-pcode` and `decomp --prehir`;
the owner trace uses `FISSION_PREVIEW_DIAG=1`.

## 2. Owner Proof

**AArch64 paths.** Both machine branches write the same four-byte
stack slot before the common return load. In `u32_branch_mix` the
stores are at `0x2102bc` and `0x2102d8`, followed by the load at
`0x2102e0`. In `diag_narrow_param_mix` the stores are at
`0x210440` and `0x210458`, followed by the load at `0x210460`.
Raw p-code retains both stores and the same graph in both cases.
The false edge starts at an empty forwarding block, proceeds to a
store-bearing block, and then reaches the join.

The builder trace probes the false path with the short-circuit OR
rule, then proceeds to lower the true path and accepts the
conditional candidate. The trace lowers the forwarding block but
never lowers the false path's store-bearing block. In
`fission-midend-structuring/src/linear_body.rs`,
`lower_linear_body_with_depth_detailed` can return an empty body
at the successor of a trivial forwarding block if that successor
can eventually reach the requested exit. That result ends before the
store-bearing successor is consumed. In `conditionals/short_circuit.rs`,
`try_lower_short_circuit_or_with_first` takes the empty result as
evidence that the false arm may be omitted. For a join, it consumes
through the declared join regardless of the earlier end index returned
for the false arm. Both final trees assign `local_4` only in the
true arm.

Independent, non-stubbed emulator calls with arguments `(254, 16)`
and `(255, 16)` return respectively `0x653dc569` and `0x13a5d`
on the first function, `0x653dc569` and `0xeeaa15` on the second.

**Indexed frame load.** `pick_local` stores four 32-bit words at
adjacent addresses and reads one at a masked index with byte stride 4.
The exact CLI's emulator returns 5, 7, 12 and 2 for indices 0 through 3
with data arguments 5 and 7. The builder trace uses the address of
`local_18` plus a dynamic byte displacement. The other words become
independent scalars in both trees. DIR places only explicitly
addressed locals in byte memory, so scalar assignments to the adjacent
words cannot populate the bytes reached by that indexed load.
The representation must preserve a single storage object for
overlapping and jointly addressable accesses, along with the original
byte offset from the base. A verifier-only fix would leave the emitted
pointer expression and separate objects inconsistent.

**Reload across a call.** In `pass_local`, the store, address passed
to the callee, and post-call load all use `[rsp+4]`: there is no
caller stack-pointer adjustment between them. The builder's store
and address materialization both use `local_4`. The post-call
load is already `local_c` in the builder trace. The frame offsets
attached by the CLI differ by 8 bytes. The first observed discrepancy
is the builder's stack address resolution, before normalization.
The raw call subtracts 8 from RSP and stores the return address at
that transient coordinate. `builder/entry_analysis.rs` accumulates
that subtraction in the legacy entry-operation delta table. The
separate frame-coordinate analysis already proves and undoes a
return-address push for caller-clean ABIs, but the stack resolver
prefers that table only when shared frame backing is present.
The 8-byte shift is consistent with resolving the reload through the
legacy table. Reuse the existing caller-clean proof for scalar-backed
locals too, with a control for a call that really changes the caller
stack. Keep return-address stores at their own transient coordinate.

The `pass_local` store/reload trace and CFA-offset mismatch also
reproduce on `1622f3170dcfdf90a6fe1b916ff036b4352a2af9` with
quick-release CLI SHA-256
`e8a118203c86b6dda573fe89c9db4b62a2a18fa463fef800295488180c5cfcc4`.

**Process entry.** `_start` reads the word at the initial stack
pointer before aligning it and calling `fixture_main`. The builder
already replaces this with a local-frame read. At process entry the
platform defines that word. The verify function harness instead uses
an ordinary call setup with a return sentinel on targets that return
through the stack. A grounded entry-state contract must distinguish
the two contexts.

## 3. Generality / Invariant Proof

A conditional arm is effect-free only if its complete path reaches
the requested join without effects. A forwarding block is individually
effect-free and gives no evidence about the remaining arm. Canonical
frame offsets describe the stack state at the access site; returning
calls preserve the caller's frame identity. Dynamic and fixed accesses
to the same frame bytes must share storage, regardless of recovered
binding names. Process-entry words come from the platform entry ABI.
None of these depend on a fixture name or address.

## 4. Risk And Ownership Check

Review the linear-body result contract in `fission-midend-structuring`
so consumers can distinguish a complete arm from a continuation still
to be lowered. Audit other users of the same result and preserve
effects and external entries. For stack identity, reuse the builder's
stack-coordinate table and shared frame-backing owner. Do not add a
parallel stack layout in DIR. The entry-state case requires an
explicit contract spanning the loader's entry facts, ABI and verifier.

## 5. Validation Matrix

- [ ] Exercise an empty forwarding block before a store-bearing arm,
  an entirely empty forwarding chain, and an external entry into an
  arm. Require both stores and branch results on the real AArch64
  rows, plus a comparable shape on an independent program.
- [ ] For indexed stack memory, compare all four reads and distinct
  store widths, then add an adjacent-object negative control.
- [ ] For post-call reload, have the stub change the referenced bytes
  and require the reload to see that change through the same slot.
  The ordinary returning-call control must preserve its ABI state.
- [ ] For process entry, seed an actual entry layout and separately run
  an ordinary function with a stack return address.
- [ ] Disable each fix and reproduce the corresponding failure.
  Then run preflight, exact gate/check/delta and the mutation cohort.
  Remove only rows with affirmative comparable evidence.

## 6. AI Review / Prompt Firewall

No external model or reference decompiler was used.
