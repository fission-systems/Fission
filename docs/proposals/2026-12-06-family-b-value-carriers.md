# Decompiler Change Proposal — Preserve value identity across register writes

## 1. Baseline Row Anchor

Family B in [#1549](https://github.com/fission-systems/Fission/issues/1549).
Exact measured base `1622f3170dcfdf90a6fe1b916ff036b4352a2af9`, quick-release
CLI SHA-256 `e8a118203c86b6dda573fe89c9db4b62a2a18fa463fef800295488180c5cfcc4`.
All counts below denote checked runs out of 256 planned, using
`verify <fixture> --addr <address> --tier ground-truth --json`.

| Fixtures | Row | Verdict | First relevant witness |
| --- | --- | --- | --- |
| `metamorphic_host_gcc13_x64_o2.elf` and `metamorphic_host_gcc13_x64_layout.elf` | `diag_multi_slot_buf` at `0x1440` and `0x1470` | Diverged, 7/256 each | Run 7, byte at `0x8002` is `0x5a` on the machine and `0xa5` in HIR |
| `x64_rfc_auth_o2.elf` and `x64_xor_gate_o2.elf` | `__copy_tls` at `0x1001629` and `0x1001600` | Diverged, 4/256 each | Run 2, both sides return zero and the machine writes `0x01` at `0x8`, while the tree reports `0x00` |
| Same musl fixtures | `memcpy` at `0x1001a00` and `0x10019e0` | Diverged, 4/256 each | Input `(1, 1, 1)`, machine returns 1 and both trees return no value |
| Same musl fixtures | `__init_tp` at `0x10015c3` and `0x100159a` | Diverged, 4/256 each | Run 16, byte at the input pointer differs even though all three sides return -1 |
| Host GCC O2 and layout variants above | `main` at `0x10c0` | Diverged, 256/256 checked each | Run 21, the tree reads unwritten frame byte `0x7fffffffee1f` after the machine returns 0 |

## 2. Owner Proof

**Partial-register carrier.** The machine loads byte 0 into EAX, XORs
AL with byte 2, then XORs EAX with 90. The raw p-code has one
8-bit XOR and one 32-bit XOR. On the O2 fixture the builder trace
for op 71 emits `uVar11 = low8(uVar11) ^ xVar53`. At op 110 it
then emits `uVar11 = zext(low8(uVar11) ^ xVar53) ^ 90`. The
second statement recomputes the narrow update with its already-updated
destination. The same duplication appears in normalized PreHIR and HIR.
The source and disassembly require the output byte to be
`b0 ^ b2 ^ 0x5a`; the two tree XORs cancel `b2` and leave
`b0 ^ 0x5a`. On the measured witness, the stored and returned byte
both change from `0x5a` to `0xa5`. This discrepancy originates in
builder expression recovery/materialization. The exact fallback path is
a remaining check. `try_finish_zero_extended_partial` re-lowers a
narrow definition and is a candidate to inspect because re-lowering
a definition and reading its current storage have different meaning.
The tree also recomputes a high-byte add across a register shift.
Treat that as a separate negative control when changing value identity.

**Wide TLS pointer and branch effects.** The machine computes the
thread pointer in 64-bit R14, then has both paths converge at two
stores before returning it. The raw p-code and disassembly retain
the full width and both stores. Both trees narrow the carrier to
a 32-bit `int`. They also emit a direct return following a
null-list test, bypassing the common stores. The run-2 witness
demonstrates the missing common store independently of the width loss:
both sides' observed pointer result is zero. Establish the first
stage that deletes the store before choosing a return-join fix,
and check a separate input with nonzero upper pointer bits.

**Result also used as store address.** In `memcpy`, the machine
copies the destination to RAX at entry, uses it to address the copy
stores, and keeps it through the small-copy and general returns.
After three byte stores on the one-byte path, both trees emit a bare
return, even though the builder trace recovers a live RAX value for
a different epilogue. A use of a register in a store does not consume
its result. Check the return live-in and the exact admission path for
the small-copy exit. The early and late copies share the same ABI
result carrier.

**Syscall result.** In `__init_tp`, the machine sets EAX to 218,
executes a syscall, and stores the resulting EAX at offset 48.
Both trees store the syscall number, which is the pre-effect value.
The raw syscall lowers as a user operation. An external effect must
supply the result and clobber facts before the builder can recover
the subsequent read. This is independently visible in the tree.
The gate's first byte witness is an earlier store at the input
pointer on a return-minus-one path and does not establish that this
syscall caused that witness. Record a success-path machine witness
and isolate the earlier discrepancy before attempting baseline
removal.

**Frame-pointer register with a local address.** In the two host
`main` rows, current main preserves the old early return of 2.
The remaining witness takes the eight-argument path. The machine
executes `lea rbp, [rsp + 20]` at `0x1123`, then fills four bytes
at `[rbp + rbx]` in the loop at `0x1158`. Later loads at the
formatting join read those same four bytes. The builder's traced
assignment for the loop store uses `stack_frame + 80 + index`.
At the join it uses correct offsets including `stack_frame + 23`.
Both trees keep this contradiction. The first wrong value is the
address addition in the builder, before the store is emitted. Both
raw p-code dumps give the same reaching-definition proof:

| Block | P-code | Address evidence |
| --- | --- | --- |
| `0x110f` | 159–160 | Add `0x14` to RSP, then copy the result to RBP. The builder also materializes this definition as `stack_frame + 20`. |
| `0x1147` | 205 | Call through the PLT. The active SysV x86-64 ABI preserves RBP. |
| `0x1147` | 206–209 | Multiply RBX by one, add RBP to that index, then store through the resulting address. The builder's materialization trace first substitutes `stack_frame + 80` for RBP at op 207. |
| `0x1147 → 0x1147` | Backedge | The loop has no overlapping RBP write. Its two predecessors are itself and `0x110f`. Both paths therefore carry the same RBP definition. |

The builder lowers the operands of op 207 separately in
`lower_binary_op`. With stack-frame backing present,
`lower_varnode_inner` tries `fixed_frame_address_for_varnode` before
normal register value recovery. The frame resolver accepts the ABI
frame-register name and returns the nominal RBP frame bias before
consulting the reaching definition. This accounts for the wrong base
in the dynamic addition, even though the index stays correct. The
register's frame identity and resolved byte coordinate must instead
follow the current definition, using callee-save and loop-edge
evidence where present. A conventional frame pointer and a conflicting
reaching definition at a join are required controls. The resolver is shared by fixed loads,
stores and call arguments.

**Measured owner control.** From base `1622f3170`, a diagnostic
quick-release build (CLI SHA-256
`969f08fe4589755d5ba991a4f2fba338acfbb357273382a08c065f36193165d8`)
logged the early substitution in `lower_varnode_inner` and allowed
bypassing it for bare frame registers. At op 207 in both binaries,
the log observed frame size 88, pointer size 8 and nominal bias 0,
giving the substituted offset 80. With the bypass, the tree defined
`rbp = stack_frame + 20` before the loop and stored through
`rbp + index`. Both original and bypass runs checked 256/256 inputs
and diverged once. The original reads unwritten byte
`0x7fffffffee1f` at run 21. In the bypass, the read succeeds and both
trees return -890936745 while the machine returns 0. Other call
arguments also retain the nominal offset 80. This bypass is a
diagnostic control. The two baseline entries remain.

**Return carrier on the formatting edge.** Both exact raw lifts
clear EAX after the formatting call at `0x11b3`. Ops 311–312
compute zero and zero-extend it to RAX before the jump to the common
epilogue. The original builder trace materializes both ops into
`uVar133`. The bypass output still goes to the common return with
the preceding helper result in the return binding that feeds
`local_60` at the formatting join. The machine returns the
post-call zero. The next owner proof needs to follow the return
binding on the formatting-to-epilogue edge and preserve the
separate explicit return of 2. The return mismatch is independent
of which base the input-byte loop uses. The concrete failing witness
remains run 21 on both fixtures.

## 3. Generality / Invariant Proof

A register read must use the exact definition and lane written along
the executed path. Materializing a mutable register binding commits
the value at that point. A later projection can read the committed
value or reconstruct it from immutable incoming pieces, without
evaluating the same update using the post-update binding. A reached
return observes the ABI-live value from each predecessor regardless of
earlier reads, and may not bypass memory effects at the join. Calls
and syscall user operations also create typed result and clobber
definitions for their active ABI. A register known to serve as an
ABI frame pointer can carry another value after a write. Stack
identity then follows the actual reaching address expression.

## 4. Risk And Ownership Check

The partial-register problem needs stable value ownership across
emission and expression reconstruction. Prefer extending the
existing scalar-SSA covered definitions and projections. A stricter
condition on the legacy nearest-definition lookup still leaves the
consumer and materialized binding inconsistent.

The missing neutral/early return and syscall effects need independent
controls before choosing fixes. Use the builder's existing return
and side-effect ownership, and get architectural result and clobber
facts from the ABI or user-operation owner. Preserve genuine void and
no-return procedures.

## 5. Validation Matrix

- [ ] Compare low-byte update followed by a wider read with a case that
  preserves nonzero upper bytes, and a case where an intervening
  write invalidates an old high-lane read. Require both memory and
  return values to agree on the real rows.
- [ ] Check a branch with no loop iteration, above-32-bit pointers,
  and retained writes before the return. Exercise zero-, small- and
  large-copy paths and verify both the original destination result
  and the memory effects.
- [ ] Check a repurposed frame register and a conventional frame pointer.
  Compare dynamic stores and fixed loads through both carriers by
  canonical frame byte offset.
- [ ] Exercise distinct syscall input/result words and an unchanged
  register control with typed ABI evidence. Tie the TLS verification
  witness to the offending store before changing the baseline.
- [ ] Remove each fix and verify its test fails, then run touched
  crate preflight, exact gate/check/delta and the 13-fixture mutation
  cohort. Leave unresolved checks and their denominators visible.

## 6. AI Review / Prompt Firewall

No external model or reference decompiler was used.
