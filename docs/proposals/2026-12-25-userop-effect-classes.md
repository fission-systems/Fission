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

Scalar SSA emission does not read the classes: every `CALLOTHER`, ordered ones
included, stays a barrier to admission (a storage live across one, or a return
register merged with what one "returns", stays off the plan). The classes
answer what call and return recovery need. Admitting storages across an ordered
operation is a separate change of how a function prints, and it printed loops
worse (section 5). A Value operation is a `ValueUserOp`, which emission treats
as arithmetic, as it already treated Fission's own value operations.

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

Every other line of these four objects' output is unchanged, apart from the
temporaries and types that follow from the recovered values.

### Emission path

As first written, this change also let scalar SSA emission admit registers
across an Ordered operation, since the operation keeps them. Loops around
`rdtsc`, `clflush` and `dmb`, and AArch64 `ldxr`/`stxr` loops, then read worse
than on `e3b5641da`: temporaries and zero-extension chains, a 64-bit induction
variable or pointer parameter split into 32-bit halves, `unsigned long long a1`
for `int * a1`. Admission (`ssa_op_is_call_barrier` and
`values_crossing_barriers`) therefore counts every `CALLOTHER` again, as on
`e3b5641da`; only call and return recovery read the classes.

Measured on 24 loop functions (11 x86-64, 13 AArch64), each built by gcc and
clang at -O1 and -O2, 96 instances. Every printed function is compiled and run
against its C source on 600 random inputs, with user operations as
single-threaded stubs.

| CLI | Instances that behave like the source |
|---|---|
| `e3b5641da` | 81 of 96 |
| This change, admission also reading the classes | 95 of 96 |
| This change | 91 of 96 |

The 81 includes one accidental pass (`clflush_sum` at gcc -O1 prints a third
parameter whose register happens to hold the sum). Among these 24 loops, every
instance this change prints wrong is also wrong on `e3b5641da`. That does not
hold for loops that use only part of a result (see "Partial-register loops"). Keeping the barrier gives up four
instances that admission printed correctly: a nested `ldxr`/`stxr` loop that
loses its sum (AArch64 gcc -O1), and three unrolled x86-64 clang -O2 loops that
read an uninitialised remainder index or counter. Those are defects of the
legacy path, which `e3b5641da` takes for the same functions.

Where the loop probes still print differently from `e3b5641da`:

- Wrong there, right now: AArch64 gcc `atomic_add` and `atomic_add64` (printed
  `void`), `loop_dmb` and -O2 `sum_counted` (lost sum), x86-64 gcc `loop_lock`
  (lost sum) and `clflush_sum` (lost sum), x86-64 clang -O2 `crc_loop` (crash).
- The early `return;` in `cas` is now `return 0;`.
- AArch64 `lock_take`, `void` in the source, now returns its pointer, which
  `x0` still holds.
- Worse: loops around `crc32`, a Value operation and so ordinary arithmetic to
  emission, print longer on clang. At -O1, x86-64 splits the 32-bit checksum
  into halves (17 to 22 lines) and AArch64 gains a `bool` snapshot and copies
  (19 to 28). The x86-64 -O2 loop, which crashes on `e3b5641da`, is now correct
  and much harder to read. SSA emission does the same to call-free code on
  `e3b5641da` (the x86-64 loop with `xor` in place of `crc32` splits the same
  halves), so the weakness is in emission and is not fixed here. Keeping Value
  operations off the path as well would bring back the -O2 crash.

### Partial-register loops

Admitting Value operations into emission let loops that use only part of a
result reach a defect of emission: the read of the low part cuts the register
in two lanes, the upper lane's entry value is only carried, and the lane was
refused because nothing consumes it. The whole register then went to the legacy
path, which read an unassigned local. Call-free code had the same defect
(`c = c * 33 ^ a[i]; return (uint16_t)c;`). A lane inside the low 32 bits is
now admitted whether or not it is consumed.

Emitting more functions also reached a type defect: a byte pointer with `+`
already written on it was retyped to `int *` by a later four-byte access, and
the same text then reached four times as far. TypeFlow now keeps the one-byte
element.

Measured against `fcd4666c1` with the same method as above, on 2064 instances
(x86-64 and AArch64, gcc and clang, -O1, -O2 and -Os, plus -O3 for the last
row):

| Loop set | Instances | `fcd4666c1` | With this change |
|---|---|---|---|
| 70 `crc32` loop shapes | 840 | 555 | 758 |
| The same with plain arithmetic | 840 | 616 | 705 |
| 12 `clflush`/barrier accumulators | 192 | 93 | 130 |
| The same without the operation | 192 | 143 | 147 |

No instance that behaves like its source on `fcd4666c1` stops doing so.

### Upper-half bits moved into a returned or stored value

A later review found a 64-bit parameter carried through a `crc32` loop declared
32 bits wide while its upper half was still read (`a >> 32` of a `uint`). The
parameter's width evidence did not count a shift that moves upper-half bits
into the return register or a stored value; the call that `crc32` used to be
taken for had hidden this. Call-free arithmetic had the same defect on `main`.
Such a bit found below bit 32 of a stored value, or of the return register
where a `Return` sees it, is now a use. Only queries whose bits all start in
the upper half use the rule.

17 shapes of `uint64_t f(uint64_t a, uint8_t *b, uint32_t n)`, built by gcc and
clang for x86-64 and AArch64 at -O1, -O2 and -Os (204 instances), run on 600
inputs each against `main` at c3eb81a1d:

| Loop body | `main` right | Before the fix | With the fix |
|---|---|---|---|
| `crc32` | 100 | 107 | 151 |
| Plain arithmetic | 68 | 74 | 133 |

Before the fix five instances right on `main` were wrong. Two still are
(x86-64 gcc): a `crc32` loop followed by a select of the low byte (-O2) prints
`(int)(char)v` for a zero-extended byte, as `main` does for the same function
with plain arithmetic; and at -Os a zero-extended 32-bit result is now returned
as `int`, so a caller that reads all 64 bits sign-extends it.

Upper-half bits moved into a call's argument register are still not evidence, on
`main` and here (`g(a >> 32)` prints with a 32-bit `a`).

Still wrong, by design or outside this change:

- A pointer walk whose end pointer prints as `int *` subtracts a byte count
  from it (`v3 -= v2`). `fcd4666c1` prints this for the walk without any user
  operation; a `clflush` accumulator now reaches it because its sum is no
  longer lost.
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
