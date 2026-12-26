# Reads of register storage that several writes make up

## 1. Baseline Row Anchor

- Binary: probe objects assembled or compiled for this change (x86-64 with
  SSE4.1/AVX, AArch64 with NEON), not a corpus row. No M2 corpus is frozen.
- Function: one probe per shape (halves, lanes, byte over word, merge at a
  join, loop, in-place vector arithmetic, intrinsics).
- Corpus row or benchmark command: `fission_cli decomp <probe.elf> --addr <a>`,
  and a differential run of each decompiled function against the machine code it
  came from on random inputs (native on x86-64, `qemu-aarch64` for AArch64).
- Current output summary: a vector written per lane or in halves and then read
  whole decompiles to one of the writes. Examples: `movsd` + `movhps` + a
  16-byte store prints `*v1 = *v2`; `_mm_max_epi32` of two loads prints
  `*a1 = *a3`; `_mm_unpacklo_epi8` prints a plain copy; AArch64
  `fmov d0; mov v0.d[1]; str q0` stores an unassigned value;
  `add v0.4s, v0.4s, v1.4s` chains each lane's sum into the next.
- Semantic cases passed / total: see the pull request.
- Failure category: silently wrong output (dropped bytes).
- Relevant benchmark/static/readability observations: the raw p-code is correct.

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
Load   v0[0:16] <- [x1]
Load   v1[0:16] <- [x2]
IntAdd v0[0:4]  <- v0[0:4], v1[0:4]
IntAdd v0[4:4]  <- v0[4:4], v1[4:4]     reads bytes the Load wrote
...
Store  [x0]     <- v0[0:16]             reads bytes four operations wrote
```

Scalar SSA (`fission-midend-ssa`) already gives every byte range of each operand
its reaching definition. The builder looks one definition up per varnode
(`lookup_def_site` and the rules above it), so the other ranges are dropped, or a
later write of one lane answers for another.

## 3. Generality / Invariant Proof

Generalized rule:

```text
An operand of register or temporary storage is composed from its reaching
definitions when
  (a) its byte ranges come from more than one write. A join whose every path
      brings all the ranges from one write is still one value and is not
      composed (scalar SSA splits its phis at every access boundary), or
  (b) it is a proper part of one operation's output, and a write to the rest of
      that output can lie between the operation and the read.
Each range is read from a copy of its defining operation's value made before
that operation, from the variable a join carries (Sreedhar method I), from a
constant, or from the parameter that holds the caller's bytes. A range in the
low part of an extension wider than 16 bytes (the zero extension of a vector to
its full register) is read from a copy of the extension's source. Bytes above a
narrow write that zero-extends, where the p-code leaves the extension implicit,
are zero, as the builder already rules elsewhere (`register_key_zero_extends`).
A write that a branch inside its own instruction can skip is readable only by a
read in the same guarded region.

A range none of these can spell makes the whole read an unrecovered value,
except where the rules that follow one definition keep answering as before:
several writes make up the read but at most one of them put a non-zero value
there, or a call result or guarded write no wider than a register word is named
by its own owner.

No expression takes the bytes of a floating-point number: the casts and
divisions that slice an integer convert it. A range whose value is one (the
result of a float operation, or anything computed or copied from it) cannot be
spelled. A read with an observed range made from what a float register held on
entry, or from what a call left in one, is left to the previous rules instead:
those rules name such a value and the parameter it is, so giving the read up
would drop both, and scalar SSA does not model the call's write.

A range the caller left that nothing uses is zero. What stays in an argument
register at a return is not a use: reading it would give the function a
parameter it does not take.

A user operation replaces only its output, so it does not stand between a
write and a read, and its own result is copied from the variable it binds,
since lowering it again would run it twice. A lane copied from a temporary that
the same instruction filled by another copy is read from that earlier copy.

Only observed bytes count (`builder/ssa_observed_bytes.rs`). A byte of a read is
observed when, followed forward through copies, extensions and arithmetic, it
reaches a store, a load address, a branch, a call, a userop, memory, or a
register the callee or the caller reads. A read with no observed byte is not
composed, and bytes that cannot be spelled but are never observed neither make
a read unrecovered nor, on their own, make it composed.

The copies lower the defining operations again, so composing is all or nothing:
every register or temporary read those operations make, transitively, is either
one the single-definition rules print right (one write of exactly those bytes,
or of the register word they are the low end of) or is composed too. If any of them is neither, the read is left to the
previous rules. `x = x` copies, which those rules skip, are looked through. A
composed value nothing reads is removed together with every temporary that
copies it or carries an unrecovered value.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] Production condition is not gated only on one calling convention / ISA enum.
- [x] ISA-specific data lives in cspec / register namer / CC tables / SLEIGH.
      The one target fact used is byte order, which places a range in a value.
- [x] Synthetic test states the CFG/dataflow shape without requiring a compiler
      tuple or function name.

Comparable coverage:

- Similar shape 1: x86-64 halves, lanes and byte-over-word writes.
- Similar shape 2: AArch64 lane inserts and in-place lane arithmetic.
- Synthetic invariant tests: `midend/tests/lane_writes.rs` (which reads the
  plan takes over) and `midend/tests/lane_exec.rs`, which evaluates the printed
  tree on concrete inputs and fails on a read of a variable the path has not
  assigned.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: the same-block piece
  reassembly in `builder/expr/value_recovery.rs` (2 to 8 pieces, one block, no
  call). It still answers where it applies.
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [x] Def-use / reaching-definition fact
  - [ ] Type constraint / calling-convention fact
  - [ ] Memory alias / stack-slot fact
  - [ ] P-code semantic contract
  - [ ] None; owner-local rule is justified
- Why extending that owner is sufficient, or why a new pass/helper is needed:
  the plan is made once in the builder prelude from the scalar SSA the builder
  already holds (`builder/ssa_composed_reads.rs`), so each definition knows
  whether a later read needs its value. No new analysis and no second fact map.
- Possible interaction with existing normalize/structuring/materialize passes:
  the copies are ordinary assignments; normalize may inline them. A block that
  gains a copy is no longer empty, so structuring may fold it differently. Rules
  that follow one definition must not answer a planned read (aggregate store
  recovery now checks this).
- New or changed owner-to-owner dependency:
  - [x] None
- Telemetry impact, if any: none.
- Known cases that must not change: exact reads of one definition; reads of a
  call result, a guarded (`cmov` body) write or an instruction-internal loop,
  which keep their existing owners.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command: `cargo nextest run -p fission-pcode lane_writes`
  - Expected signal: each composed read keeps every written byte. The tests of
    the fix fail on the previous tree; the tests of its limits (joins, guarded
    regions, one scalar in a cleared register, sub-range reads, extension
    sources) each fail when their rule is removed.
- [x] Crate-level gate:
  - Command: `cargo nextest run -p fission-pcode -p fission-midend-core -p fission-midend-prehir`
  - Expected signal: pass.
- [ ] Focused benchmark row:
  - Command: none; no M2 corpus is frozen.
- [x] Smoke or automation sample:
  - Command: `fission_cli decomp --all` on system binaries, before and after.
  - Expected no-regression signal: no new failures; every changed function is a
    composed read.
- [x] Optional related checks:
  - Command: differential execution of the probe functions.
  - Expected signal: no differing trial where the output is expressible.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No (the change was written by an AI agent from the repository itself).

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed
- The change does not claim semantic improvement from dashboard or benchmark-only
  edits:
  - [x] Confirmed
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed

## Not covered

- Return values and call arguments built from several writes are recovered
  elsewhere and can still drop a partial write.
- A range written by a floating-point operation prints as unrecovered: PreHIR
  has no bit reinterpretation to take a lane of a float-typed value.
- A read made from a float register's entry value or from a float call result
  keeps the previous rules. They can print one write of several, and after a
  call they can take a lane from the value moved in before it.
- A vector value printed as a 128-bit integer cannot be checked by
  `fission_cli verify`, whose interpreter holds 64-bit values.
- A register holding one float value and zeros, stored whole, still prints a
  numeric conversion into the wide store (wrong before and after this change).
- Aggregate-typed 16-byte values are still printed as `struct` in integer
  expressions.
- Exchanging two bytes of a register inside a loop (`xchg al, ah`) still prints
  a program that loses one of them, as before this change.
- A read whose copies would need a part the plan cannot spell keeps the
  previous rules, which can still print one write of several.
- A part copied from a register with no name on entry (the upper half of a
  float parameter) is printed as a variable nothing assigns.
