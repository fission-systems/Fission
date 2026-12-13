# Decompiler Change Proposal — Carry the incoming address into instruction loops

## 1. Baseline Row Anchor

Family B in [#1549](https://github.com/fission-systems/Fission/issues/1549).
`memset` in `crates/fission-causal/testdata/x64_rfc_auth_o2.elf` at
`0x1001880` and `x64_xor_gate_o2.elf` at `0x1001858`.
The [hosted semantic gate](https://github.com/fission-systems/Fission/actions/runs/47284490972)
at `5d0c6e24296454f956f3baf8dea782868704ce02` measured
`Diverged` on 27/256 planned ground-truth comparisons in each image.
CLI SHA-256
`69a5ecc5091cdf92d9190f4b21e58f03913947bdbe96a1522e74d195fea301b4`.

The return pointer agrees in the three reported witnesses, while
the final byte at the indicated offset differs.

| Count | Filler | Destination low 4 bits | Witness offset | Machine byte | HIR byte |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 32767 | 12 | 8 | 32752 | `0x0c` | `0x19` |
| 127 | 0 | 4 | 116 | `0x00` | `0x3f` |
| 128 | 40 | 1 | 112 | `0x28` | `0x93` |

Reproduce with `fission_cli verify <fixture> --addr <entry> --tier
ground-truth --json`. The witnesses are offsets relative to the raw
destination word from the gate. No fixture executes on the host.

## 2. Owner Proof

In the first binary, the bulk path initially stores to the final eight
bytes. The unaligned path starting at `0x100192e` calculates an
alignment delta, writes the first sixteen bytes, subtracts the delta
from RCX, advances RDI by the same delta, and joins the bulk loop
before the count is divided by eight. The raw p-code preserves the
RDI advance as operation 341 at `0x100193f` (64-bit addition and
register write). The decoder splits the string instruction into a
test/header and a body with a back edge.

On the exact hosted CLI, `FISSION_PREVIEW_DIAG=1` reports the RDI
advance for this operation as a materialized temporary and reports
`MissingMergeBinding` at the string loop. The diagnostic replay was
`fission_cli decomp <fixture> --addr 0x1001880 --prehir --json`.
In normalized PreHIR and printed HIR, the alignment path reduces
the count but the loop starts with the original pointer:

```text
raw, unaligned incoming edge: RCX -= delta; RDI += delta
normalized PreHIR:            rcx -= delta; goto count_and_loop
loop store base:              original destination
```

With forward direction and a missing update, the bulk stores span
`[0, 8 * floor((count - delta) / 8))` instead of beginning at
`delta`, where `delta = (-destination) & 15`. The prefix and
final eight-byte stores leave a gap before the tail. The three
observed offsets are in the respective gaps
`[32752,32759)`, `[112,119)`, and `[112,120)`. This interval
calculation localizes the tested discrepancy to the lost incoming
address. It does not exclude additional differences in the emitted
loop.

The first observed missing handoff is at the
`fission-pcode` builder's materialization and merge boundary.
The attempted binding has the intended value, while the final body
does not carry it into the consumer. Before changing code, establish
which CFG and reaching-definition facts are visible at the loop header
and whether the binding is unused before or after normalization.

## 3. Generality / Invariant Proof

The first memory operation reached through a loop entry must consume
the pointer definition from the executed incoming edge. An induction
value at a back edge does not replace the distinct initial value of a
loop reached through another predecessor. Parallel values, including
the narrowed count and address on this path, must preserve their
edge association.

This is a CFG and scalar SSA obligation. Instruction-local repeated
operations are represented as CFG loops. Their step and memory effects
come from p-code, so the invariant does not depend on the x86 string
instruction. Both measured binaries share a library routine. An
independent non-library fixture with the same join shape remains
needed.

## 4. Risk And Ownership Check

Diagnose the existing scalar SSA emission and edge storage admission
before adding any recovery rule. A legacy temporary for each reaching
definition is insufficient unless the consumer reads a shared binding
with the correct edge semantics. Model and transport the live-in on
all CFG edges or fail closed. Do not use an instruction name, address
or buffer alignment as lowering policy. Preserve effects on both the
zero-trip exit and the back edge.

## 5. Validation Matrix

- [ ] Compare the builder's pre-normalization graph and statements against
  the normalized snapshots to find the first dropped edge binding.
- [ ] Include aligned, unaligned, one-iteration and zero-iteration paths.
  Use nonuniform initial memory, exercise the failing byte intervals,
  and check overwrite bounds and the return pointer separately.
- [ ] Add an independent fixture with a branch-specific pointer update
  feeding a loop; include an unknown-direction or reverse-step negative
  control. Revert the fix to show the focused regression fails.
- [ ] Run touched crate preflight, the exact gate/check/delta, and the
  13-fixture mutation cohort. Remove the two entries only after
  comparable machine-grounded memory checks resolve the failures.

## 6. AI Review / Prompt Firewall

No external model or reference decompiler was used.
