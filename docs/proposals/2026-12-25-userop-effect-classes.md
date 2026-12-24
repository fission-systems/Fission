# Userop effect classes: user operations that are not calls

Template: [`docs/templates/DECOMPILER_CHANGE_PROPOSAL.md`](../templates/DECOMPILER_CHANGE_PROPOSAL.md).

## 1. Baseline Row Anchor

- Binaries: four probe objects compiled for this change: `clang -O2 -msse4.2 -c`
  of C and `clang -c` of hand-written x86-64 assembly; `aarch64-linux-gnu-gcc
  -O2 -c` of C and `aarch64-linux-gnu-as -march=armv8.1-a` of assembly. The C
  functions each compute a value around one `lock`ed update, `xchg`, `crc32`,
  `pshufb`, `dmb`, `prfm`, `yield`, `tbl` or `uqsub`; the assembly functions
  are the same shapes without compiler help.
- Command: `fission_cli decomp --all <object>`, CLI built from `df8ba9b00`
  (origin/main before this change).
- Corpus row or benchmark command: none (FreshBench: not measured, no M2 corpus
  frozen yet).
- Current output summary (wrong rows):

  | Probe | Baseline output |
  |---|---|
  | x86 `lea rax,[rdi+rsi]; lock inc` | `void`: return value lost |
  | x86 `xchg` after the sum | `void`: return value lost |
  | x86 `crc32`, `pshufb` after the sum | `void`: return value lost; the XMM parameters of `pshufb` lost |
  | x86 `ret_crc` (C) | `void ret_crc(...)`: `return *p * 3` lost |
  | x86 arguments, then `lock inc`, then `call` | `sink()`: both arguments lost |
  | x86 arguments, then `pshufb`, then `call` | `sink()`: both arguments lost |
  | AArch64 `dmb`, `prfm`, `yield` after the sum | `void`: return value lost |
  | AArch64 arguments, then `dmb`, then `bl` | `sink()`: both arguments lost |
  | AArch64 `ret_prfm`, `ret_tbl`, `ret_umin` (C) | `void`: return value lost |

- Semantic cases passed / total: not measured. `fission_cli verify` gives no
  evidence here: a userop call has no origin and the interpreter refuses it,
  and the emulator treats `lock` and barriers as no-ops.
- Failure category: wrong output (lost return value, lost call arguments).

## 2. Owner Proof

- [x] Builder/materialize: call recovery, return recovery and the callee
  analyses take every `CALLOTHER` for a call.
- The classification is per-ISA data, owned by `fission-sleigh` next to the
  `.sla` tables that declare the names (ADR 0009).

Evidence:

```text
PcodeOpcode::is_call() == Call | CallInd | CallOther
val_dmb: INT_ADD x0, x0, x1 ; CALLOTHER DataMemoryBarrier(2, 3) ; RETURN x30
  -> void val_dmb(...) { DataMemoryBarrier(2, 3); return; }
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
A user operation is classed per (processor family, name), from its spec uses:
  Value:   computes its output and does nothing else; no memory, other
           register or flag read or written; no control transfer (FP status
           flags ignored, as for plain float p-code).
  Ordered: writes only its declared output and reads only its inputs; no flag
           or stack-pointer write; never transfers or exits control; may read
           or write memory, or order accesses.
A Value operation is a ValueUserOp. An Ordered one stays CALLOTHER (every
memory-barrier site treats it as before); only sites that treat a call as
clobbering registers or ending an argument/return scan skip it. Every other
name is a call.
```

A Value operation's p-code inputs do not always determine its value. The
AArch64 SVE operations take neither the element size nor `/z` against `/m`
predication as an input (the spec exports the same register for every
arrangement), so `add z0.b, z0.b, z1.b` and the `.d` form lift to the same
`SVE_add`. A `ValueUserOp` must therefore never be value-numbered, CSE'd or
merged by its name and inputs; nothing does today. The printed names lose the
same information as before this change.

Because an Ordered operation no longer clobbers registers, a value can now be
carried across one. A global is still memory, so two checks that counted only
`CALL`/`CALLIND` as a possible global write also count an Ordered operation:
a value stored to a global before it is read again after it, not forwarded.

A structurer may replace an edge into a shared return block with `return X`.
That guard relied on the operation counting as a call, so it names Ordered
operations: without it a barrier, `UNLOCK` or cache write in the block was
dropped from the output.

ISA-agnostic check (ADR 0009):

- [x] Production condition is not gated on one calling convention or ISA.
- [x] ISA-specific data lives in `fission-sleigh`.
- [x] Synthetic tests state the dataflow shape.

Comparable coverage:

- Shape 1: value computed, user operation, `ret` (x86 and AArch64).
- Shape 2: arguments staged, user operation, `call` (x86 and AArch64).
- Synthetic invariant tests: `crates/fission-pcode/src/midend/tests/userop_classes.rs`,
  `crates/fission-sleigh/tests/integration/userop_classes.rs`.

Lists (x86: 687 value, 26 ordered; AArch64: 235 value, 140 ordered) come from a
reading of the specs. Names whose spec use drops an input or the old
destination, writes a register or flag the p-code does not declare, or that a
`.cspec` drops as a `<callotherfixup>` no-op (`x87CheckPending`) are not
listed. Also not listed: x86 `segment` (descriptor tables in 16-bit protected
mode), x86 `vstmxcsr_avx` (`VSTMXCSR` stores MXCSR, which its use does not
pass) and AArch64 `AT_*` (address translation writes `PAR_EL1`).

## 4. Risk And Ownership Check

- Existing pass that owns it: `midend/pure_userops.rs` (value operations).
- Shared substrate: `fission_pcode_ir::UseropClass` and
  `clobbers_call_registers`, carried as `NirRenderOptions::userop_classes`.
- New dependency: `fission-midend-core` -> `fission-pcode-ir` (the leaf), for
  the class type in the render options.
- Risk: a name listed in the wrong class hides a clobber or a control
  transfer. Guards: explicit lists (never prefixes), a test that every listed
  name exists in its family's compiled table and that every use of a value name
  has an output, and negative tests for `rdtscp`, `cpuid`, `syscall`, `swi`,
  software breakpoints and `SVE_ptest`.
- Known cases that must not change: an unlisted or other-family name renders
  byte-for-byte as before.

## 5. Validation Matrix

- [x] Targeted invariant tests:
  `cargo nextest run -p fission-pcode userop` and
  `cargo nextest run -p fission-sleigh --test integration userop_classes`.
- [x] Crate-level gates: `cargo nextest run` for `fission-pcode`,
  `fission-decompiler`, `fission-sleigh`, `fission-pcode-ir`,
  `fission-midend-core`, `fission-midend-ssa`.
- [x] Before/after on the probes (below).

Result on the probes (same objects, CLI built with this change):

| Probe | Baseline | With this change |
|---|---|---|
| x86 `ret_crc` (C) | `void`; `*p * 3` lost | `v1 = *a1 * 3; *a2 = crc32(*a2, 5); return v1;` |
| x86 asm `lock inc`, `xchg`, `crc32`, `pshufb` after the sum | `void` | `return a1 + a2;` |
| x86 asm arguments, `lock inc` / `pshufb`, `call` | `sink()` | `sink(5, 7)` |
| AArch64 `ret_prfm`, `ret_tbl` (C) | `void` | `return a2 + 2;`, `return a1 + a2;` |
| AArch64 asm `dmb`, `prfm`, `yield`, `ldaxr`/`stlxr` after the sum | `void` | `return a1 + a2;` (the sum is computed before the loop) |
| AArch64 asm arguments, `dmb`, `bl` | `sink()` | `sink(5, 7)` |

Every other line of the probes' output is unchanged, apart from the types that
follow from the recovered values.

Readability regression, not fixed here. A function with an Ordered operation is
now admitted to scalar SSA emission as a call-free one is, and some such shapes
read worse than on base: a loop around `rdtsc`, `clflush` or `dmb`, and AArch64
`ldxr`/`stxr` loops, gain temporaries and zero-extension chains, split a 64-bit
induction variable or pointer parameter into 32-bit halves, and lose the
pointer type (`unsigned long long a1` for `int * a1`). Review measured that
disabling the Ordered class restores base output on five such shapes, and that
restoring the barrier in `ssa_op_is_call_barrier` alone restores the pointer
type for the compare-exchange loop only. The outputs read as equivalent; that
is not measured. The barrier is not restored, because an Ordered operation does
keep the registers. The cause in SSA emission is not identified.

Still wrong, by design or outside this change:

- AArch64 `ret_umin` (C) stays `void`, and `uqsub` keeps the assembly probe
  `void`: `NEON_umin` (the D form leaves the upper half unmodelled) and
  `NEON_uqsub` (sets `FPSR.QC`) are in neither class.
- XMM and vector parameters that are only read by a user operation are not
  recovered (`val_pshufb` prints uninitialised locals), as before.
- The `arg_pshufb` probe prints a store through `rdx` as `sink = ...`, as
  before.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice? An AI agent implemented the
  change from the design; no external advice prompt was sent.

## 7. Review Notes

- [x] Production code contains no hardcoded binary, function, address or corpus
  guards.
- [x] No semantic improvement is claimed from dashboard or benchmark edits.
- [x] No new pass duplicates an existing owner.
