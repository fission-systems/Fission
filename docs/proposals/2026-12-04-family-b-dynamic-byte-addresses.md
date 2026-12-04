# Decompiler Change Proposal — Preserve dynamic byte addresses through normalization

## 1. Baseline Row Anchor

Family B in [#1549](https://github.com/fission-systems/Fission/issues/1549).
`crates/fission-dir/testdata/metamorphic_host_gcc13_x64_layout.elf`,
`layout_shift_anchor_pad` at `0x1370`. The
[hosted semantic gate](https://github.com/fission-systems/Fission/actions/runs/47284490972)
on commit `5d0c6e24296454f956f3baf8dea782868704ce02` measured
`Diverged` on 3/256 planned ground-truth comparisons using CLI SHA-256
`69a5ecc5091cdf92d9190f4b21e58f03913947bdbe96a1522e74d195fea301b4`.

| Input word | Emulator | PreHIR and HIR | ELF bytes at stride 8 | ELF bytes at stride 1 |
| --- | ---: | ---: | ---: | ---: |
| `0` | 1066825054 | 1136045586 | 1066825054 | 1136045586 |
| `0xffffffff` | 1532246613 | 3705952626 | 1532246613 | 3705952626 |
| `1` | 2499524871 | 2435889298 | 2499524871 | 2435889298 |

Reproduce with `fission_cli verify <fixture> --addr 0x1370 --tier
ground-truth --json`. For the independent data check, read 128 bytes
starting at ELF address `0x20c0` (see `llvm-objdump -s -j .rodata`).
Start with `acc = input ^ 0xa5a55a5a`. For `n = 0..3`, read the
little-endian 32-bit word at `base + ((input + n) & 15) * stride`, and
set `acc = (acc * 1664525 + word) mod 2^32`. Using stride 4 produced
neither observed value for any of the three inputs. The fixture was
executed only through Fission's emulator.

## 2. Owner Proof

The machine operand is `[RCX + RDX*8]` at `0x1393`, with a 4-byte
read. The decoded p-code emits `IntMult(RDX, 8)`, adds RCX, and loads
four bytes from the sum. A separate exploratory run, using CLI SHA-256
`97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6`
with unrecorded source revision, reproduced all three witnesses.
The diagnostic `FISSION_PREVIEW_DIAG=1 FISSION_PREVIEW_DIAG_ADDR=0x1370
fission_cli decomp <fixture> --addr 0x1370 --prehir --json` reports
the builder materializing both operations:

```text
op_seq=52  xVar32 = Mul(xVar19, 8)
op_seq=53  xVar33 = Add(xVar15, xVar32)
```

The normalized PreHIR and printed HIR both instead use
`xVar33 = xVar15 + (unsigned long long)xVar19`, where `xVar15` is
a `void *`. The evaluator's binary addition sums byte addresses.
The shared PreHIR/HIR loss occurs after materialization and by the
normalization snapshot.

The candidate rewrite is
`fission-midend-normalize/src/memory/ptr_arith/pointer_offsets.rs`
(`try_recover_ptr_arith`, Pattern 1), which converts a byte displacement
to an element count. It can infer a pointee size from the multiplier
and put that type on the result without putting unit-bearing evidence
on the operator or its input. Later passes can change recovered pointer
types. This rewrite has the mechanism for the observed loss. The first
individual pass that triggers it on the fixture has not yet been
confirmed with a pass-level negative control.

## 3. Generality / Invariant Proof

For raw pointer arithmetic, preserve the effective byte displacement
at target address width and preserve the original load/store width
independently. A recovered pointee type can change without changing
either quantity. Any element-index rewrite needs an explicit and stable
stride and must preserve how the index was widened or truncated.
Dynamic byte offsets cannot rely on a general pointer-valued
`Binary::Add` silently changing units between interpretation and
rendering.

The contract applies across ISAs. Read target address width from existing
layout facts and load/store width from p-code. Related controls include
the existing recovered 4-byte typed index and an explicit byte-cast with
a sub-element offset. Comparable real rows on a second program and mixed
optimization levels have yet to be established.

## 4. Risk And Ownership Check

Keep memory address recovery in `fission-midend-normalize` and reuse
the existing pointer layout and typed access facts. Decide whether to
preserve dynamic displacements as explicit address-width arithmetic
through PreHIR and HIR, or use an IR address form that carries an
expression in byte units. Constant `PtrOffset` already means bytes,
while `Index` reads memory at the stride implied by its element type.
An expression form must give normalization, rendering and both
interpreters the same semantics when stride differs from access width.
Avoid applying global interpreter scaling to currently byte-based
addition sites. A validation pass must distinguish ordinary integer
addition, byte offsets and typed indexes before any contract migration.

## 5. Validation Matrix

- [ ] Trace the first changing normalization pass on both the real row
  and a test with a 4-byte load every 8 bytes. Revert the owner change
  and verify the targeted assertion fails on its computed address.
- [ ] Check stride equal to access width, a byte-offset control, a
  mixed-width dynamic displacement, and a negative or wrapping input
  at each supported target pointer width. Include a case where later
  inference changes the recovered pointer type.
- [ ] Compare addresses on both loads and stores. Change the stride in a
  negative control and require verification to detect the resulting
  change even if final return and declared pointee type stay the same.
- [ ] Run the targeted nextest, touched crate suites, format, clippy
  and the p-code/decompiler build check. Record exact binaries, compare
  gate/check/delta and the 13-fixture mutation cohort, and remove the
  row only after the original three witnesses agree with the machine.
- [ ] Diagnose and validate the other Family B entries independently.
  This proposal covers the measured stride-loss row.

## 6. AI Review / Prompt Firewall

No external model or reference decompiler was used.
