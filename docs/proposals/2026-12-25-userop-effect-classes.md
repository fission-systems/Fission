# Userop effect classes: user operations that are not calls

Template: `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md`.

## 1. Baseline Row Anchor

- Binaries: four probe objects compiled for this change: `clang -O2 -msse4.2 -c`
  of C and `clang -c` of hand-written x86-64 assembly; `aarch64-linux-gnu-gcc
  -O2 -c` of C and `aarch64-linux-gnu-as -march=armv8.1-a` of assembly. The C
  functions each compute a value around one `lock`ed update, `xchg`, `crc32`,
  `pshufb`, `dmb`, `prfm`, `yield`, `tbl` or `uqsub`; the assembly functions
  are the same shapes without compiler help.
- Command: `fission_cli decomp --all <object>`, CLI built from `e3b5641da`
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
Both stay CALLOTHER. Only sites that end the scan for a returned value, or
take a call for something that destroys a register value, skip a classed one;
the checks for a possible global write count an Ordered one. What a call is
passed is recovered as before: every CALLOTHER ends those scans. Every other
name is a call.
```

A Value operation's p-code inputs do not always determine its value. The
AArch64 SVE operations take neither the element size nor `/z` against `/m`
predication as an input (the spec exports the same register for every
arrangement), so `add z0.b, z0.b, z1.b` and the `.d` form lift to the same
`SVE_add`. Such an operation must therefore never be value-numbered, CSE'd or
merged by its name and inputs; nothing does today. The printed names lose the
same information as before this change.

Because an Ordered operation no longer clobbers registers, a value can now be
carried across one. A global is still memory, so two checks that counted only
`CALL`/`CALLIND` as a possible global write also count an Ordered operation:
a value stored to a global before it is read again after it, not forwarded.

A structurer may replace an edge into a shared return block with `return X`.
That guard relied on the operation counting as a call, so it names classed
operations: without it a barrier, `UNLOCK` or cache write in the block was
dropped from the output.

Scalar SSA emission does not read the classes: every `CALLOTHER`, classed ones
included, stays a barrier to admission (a storage live across one, or a return
register merged with what one "returns", stays off the plan). The classes
answer what call and return recovery need. Admitting storages across a classed
operation is a separate change of how a function prints, and it printed loops
wrong or worse (section 5).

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

- Existing passes that own it: builder return recovery
  (`PreviewBuilder::clobbers_call_registers`); the argument scans keep their
  own reading (`ends_argument_reach`, and a stop at any control-flow op).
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
| x86 asm arguments, `lock inc` / `pshufb`, `call` | `sink()` | `sink()` (unchanged) |
| AArch64 `ret_prfm`, `ret_tbl` (C) | `void` | `return a2 + 2;`, `return a1 + a2;` |
| AArch64 asm `dmb`, `prfm`, `tbl` after the sum | `void` | `return a1 + a2;` |
| AArch64 asm arguments, `dmb`, `bl` | `sink()` | `sink()` (unchanged) |

Every other line of these four objects' output is unchanged, apart from the
temporaries and types that follow from the recovered values.

### Emission path, tried and withdrawn

Two earlier forms of this change reached scalar SSA emission, and both were
withdrawn after execution differentials found functions that behave like their
source on `main` and not with the change:

- Admitting registers across an Ordered operation: loops around `rdtsc`,
  `clflush` and `dmb`, and AArch64 `ldxr`/`stxr` loops, read worse.
- Rewriting Value operations to `ValueUserOp`, which emission treats as
  arithmetic: `crc32` loops reached emission and printed a lane of the checksum
  from an unassigned local, a parameter declared 32 bits wide under a shift of
  its upper half, or a zero-extended result returned as `int`. The changes to
  lane admission and width evidence that answered the first two printed, on
  AArch64 gcc -O1 and without any user operation, a zero extension as a signed
  remainder of a `long long`. All of it is reverted.

Improving those loops is a change to emission, not to the classes.

### Argument recovery, tried and withdrawn

An earlier form also read a call's arguments past a classed operation. A
differential over calls, which counts the arguments of every printed call,
found functions right on `main` and not with that form:

- 32-bit x86: the `[esp]` that `lock or [esp], 0` rewrites (GCC's memory
  fence) was passed as an argument, or in place of one.
- x86-64: a `push` that only aligns the stack became a ninth argument.
- AArch64: the argument registers are where the function computes, so a call
  that takes nothing was passed a value computed before a barrier.

The register, stack, reaching-definition and stack-address scans, and a
callee's register write set, therefore read every `CALLOTHER` as before.

### Execution differential

Each function is built by gcc and clang for x86-64 and AArch64, decompiled by
`main` at 1f242b6eb and by this change merged with it, and the printed C is
compiled with stubs and run against the original object code on 600 random
inputs. -O1, -O2 and -Os (plus -O3 for the flush sets).

| Set | Instances | `main` right | This change right | Right on `main`, not here |
|---|---|---|---|---|
| 64-bit parameter, upper half read, `crc32` and plain, loop and straight line | 864 | 437 | 437 | 0 |
| Fence, prefetch, flush, pause and locked update around values and calls | 660 | 213 | 283 | 0 |
| 70 `crc32` loop shapes | 840 | 567 | 570 | 0 |
| The same with plain arithmetic, first 36 shapes | 432 | 323 | 323 | 0 |
| 12 `clflush`/barrier accumulators | 192 | 93 | 130 | 0 |
| The same without the operation | 192 | 145 | 145 | 0 |

Calls around user operations: C functions that call 0 to 9 arguments around
atomics, fences, prefetches and (per ISA) `mfence`, `rdtsc`, `crc32`, `yield`,
`dsb`, built by gcc and clang for x86-64, 32-bit x86 (PIC and not, with a
frame pointer) and AArch64 (LL/SC and LSE) at -O1, -O2 and -Os. The printed C
is linked with the callees and run on 600 random inputs, and every printed
call must have its callee's argument count.

| Set | Instances | `main` right | This change right | Right on `main`, not here |
|---|---|---|---|---|
| Calls after a classed operation | 1152 | 807 | 810 | 0 |
| The same, with the parameters also stored first | 1152 | 880 | 884 | 0 |
| The same, with the parameters stored after the call | 1152 | 917 | 922 | 0 |
| Callees that perform a classed operation | 266 | 164 | 164 | 0 |

Still wrong, by design or outside this change:

- A call after a classed operation loses the arguments staged before it, as on
  `main`.
- Loops around a classed operation go to the legacy path as on `main`, with its
  defects (a lane read from an unassigned local among them).
- Upper-half bits moved into a call's argument register are not width evidence
  (`g(a >> 32)` prints with a 32-bit `a`), as on `main`.
- AArch64 `ret_umin` (C) stays `void`, and `uqsub` keeps the assembly probe
  `void`: `NEON_umin` (the D form leaves the upper half unmodelled) and
  `NEON_uqsub` (sets `FPSR.QC`) are in neither class.
- XMM and vector parameters that are only read by a user operation are not
  recovered (`val_pshufb` prints uninitialised locals), as before.

One type defect found on the way stays fixed here: a byte pointer with `+`
already written on it was retyped to `int *` by a later four-byte access, and
the same text then reached four times as far. TypeFlow now keeps the one-byte
element.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice? An AI agent implemented the
  change from the design; no external advice prompt was sent.

## 7. Review Notes

- [x] Production code contains no hardcoded binary, function, address or corpus
  guards.
- [x] No semantic improvement is claimed from dashboard or benchmark edits.
- [x] No new pass duplicates an existing owner.
