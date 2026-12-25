# Decompiler Change Proposal: an extended narrow integer is not an address root

Status: **ported to `main` as its own change; results on `main` in section 8.**
Follows `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006). First written
2026-12-21 on the branch of #2689 (commit 8ba452567). Every number in sections 1
and 8 was measured again on 2026-12-25 against `main` at c3eb81a1d.

## 0. The change in one paragraph

`apply_address_contributor_param_pointer_types` (type inference) turns a
parameter into a pointer when it is the base of an address. Looking for the
base of `*(a + b)` it may descend into either side, through a cast, and it
already refuses a cast *to* fewer bits than a pointer: `(int)p` is no address.
It did not refuse a cast that widens a value narrower than a pointer:
`(long)p` with `p` an `int` is the same value as `(long)(int)p`, a sign-extended
32-bit index (`movsxd`), but the first was taken for an address root and the
second was not. The change: a cast whose operand is an integer narrower than a
pointer does not lead to an address root either.

## 1. Baseline Row Anchor

- Binary: libretro-fceumm, gcc -O1, x86-64, stripped, from the retired FreshBench
  M1 corpus (`gcc-O1/libretro__libretro-fceumm/fceumm_libretro.so`). It is used
  as an input for `verify` here, not for a benchmark score.
- `verify --tier ground-truth --runs 32` on `main`, checked runs in parentheses:

| Address | Default | `FISSION_FCS=1` | Forced FCS |
|---|---|---|---|
| `0xd1c52` | `equivalent` (32) | `equivalent` (32) | `diverged` (7) |
| `0xb06c6` | `equivalent` (32) | `equivalent` (32) | `diverged` (20) |

  Forced FCS is `FISSION_FCS=1 FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1
  FISSION_EXPERIMENTAL_STRUCTURING_FORCE=FCS`.
- The defect is not limited to FCS. On `main`'s default path `0xcdf4d`, whose
  machine code is `mov edi, edi; lea rax, [table]; mov [rax+rdi], sil`, prints
  `long long f(uchar * a1, uchar a2)` and indexes with all 64 bits of `a1`;
  `diverged` (5).

## 2. Owner Proof

Traced on the branch of #2689 (2026-12-21; not repeated on `main`) with
throw-away prints of the parameter's type and a count of the
`(i64)(i32)param_1` pattern after every normalize pass, in both arms:

```text
                          control              forced FCS
proto_recovery            param_1: i32         param_1: i32
type_early (1st type_inference)
                          param_1 -> uchar *   param_1: i32
subflow_pruning_early     keeps the (int)      drops 4 `(int)`: param_1 is i32,
                          (param_1 is 64-bit)  so (long)(int)p == (long)p
cast_elision (2nd type_inference)
                                               param_1 -> uchar *
```

- `subflow_pruning_early` (`idioms/subflow.rs`, rule B "redundant double
  casts") is right at the moment it runs: with `param_1: int`,
  `(long)(int)param_1` is `(long)param_1`.
- What breaks it is the later retype. `Var(param_1)` reads the argument at the
  parameter's declared width (the verify interpreter normalizes each argument
  to its parameter's type), so making `param_1` a 64-bit pointer changes what
  every use already in the body reads. The machine indexes with
  `movsxd rax, edi`; the tree, without the `(int)`, with all 64 bits.
- Why the second type pass retypes it: printing the address expressions that
  record `param_1` as a root shows `*(xVar77 + (long)param_1)`. Both sides look
  like integers, so the collector tries each as the base, descends through
  `(long)` and reaches `param_1`. With the `(int)` in place the existing
  narrow-cast check stops it, which is why the control (whose first pass had
  already made `param_1` a pointer from another use) and the pre-drop body agree.

- [x] Type/data recovery: `fission-midend-normalize`,
      `types/type_infer/pointer_roles.rs`, `record_param_pointer_from_address_expr`.
- [ ] Structuring: FCS only changes the order of the bodies, which decides
      whether the first type pass sees the parameter as a pointer before
      `subflow_pruning_early` runs.

## 3. Generality / Invariant Proof

```text
(I4) A value narrower than a pointer, extended to pointer width, is an index,
     not an address: `(long)p` and `(long)(int)p` with `p` an `int` are equal
     and must give the same answer to "is p an address root". A cast to fewer
     bits than a pointer already gave "no"; a cast whose operand is an integer
     narrower than a pointer now gives "no" too.
```

The operand's width is read from the binding's type for a variable and from
`expr_type` otherwise; `pointer_bits` is the function's (`is_64bit`).

Which casts count: any cast whose operand is an integer narrower than a pointer,
signed or unsigned, whatever the target type (`(long)`, `(ulong)`, `(uchar *)`).
The operand decides, because the bits above it are already gone. A cast of a
pointer-width value, including a change of sign, is followed as before.

Can a real pointer be refused? Only where the cast's operand is narrower than a
pointer: a binding typed narrower than a pointer that is dereferenced only under a
cast, or a narrow expression inside the address (a 32-bit `a1 - 24576`). In both
the body reads only the narrow part, because the upper bits are already gone. In
the 49 functions that change on the default path (section 8) every parameter that
lost a pointer type was read and is an index or a value.

On targets with 64-bit registers and 32-bit pointers (AArch64 ILP32, arm64_32,
MIPS n32), `pointer_bits` follows the container: a 32-bit ELF or Mach-O loads with
`is_64bit` false, so it is 32 and a 32-bit `p` is still followed. This is read
from the code, not measured. x32 does not load at all.

32-bit targets: `pointer_bits` is 32, so an `int` cast is followed as before and
only a 16-bit or narrower operand is refused.

**Not covered.** (I4) holds only where the cast is written inside the address.
A parameter reached through a temporary (`t = p % 4; *(base + t)`) goes through
`collect_first_def_param_roots` or the address-provenance closure. Neither looks
at widths or at the operation, and they still promote it: see section 8,
"What is left".

- [x] Not gated on an ISA or calling convention (`pointer_bits` is the
      target's).
- [x] No ISA-specific data.
- [x] The test states the shape without a compiler tuple or name.

Not done, and why: making every retype of a parameter keep its width (refuse
`int` -> 64-bit pointer outright) breaks three existing tests that encode a
real repair: a parameter typed `u32` from 32-bit uses and then loaded through
directly (`p = param_1; *p`) is a pointer, and the narrow type was the error.
(I4) only removes a root that never was evidence.

## 4. Risk And Ownership Check

- Existing owner: `record_param_pointer_from_address_expr`. Extended; no new
  pass.
- Substrate: [x] binding types and `expr_type`, already read there.
- Interaction: `subflow_pruning_early` rule B is unchanged; it is correct
  given the type it sees. The ordering it depends on (no later pass widens a
  parameter on evidence a dropped cast would have blocked) is what (I4)
  restores for this route.
- New owner-to-owner dependency: [x] None. Telemetry: none.
- Must not change: a parameter loaded through directly, or through a cast of
  pointer width of a pointer-width value; any 32-bit target where `int` is
  pointer width (`bits < pointer_bits` is false there).

## 5. Validation Matrix

- [x] Targeted tests: `sign_extended_int_parameter_index_stays_an_integer`, and
      `extended_index_is_judged_by_the_pointer_width_of_the_target` (signed and
      unsigned, 16 and 32 bits, both pointer widths; a pointer-width value under
      a cast is still an address root). Negative control: with `main`'s
      `pointer_roles.rs` both fail with `Ptr(u8)` against `i32`.
- [x] Crate gate: `cargo nextest run -p fission-midend-normalize -p
      fission-pcode`; fmt; clippy on `fission-midend-normalize`.
- [x] Anchors: both `diverged` -> `equivalent` under forced FCS.
- [x] Correctness: output before/after in three modes, `verify` on every function
      that differs. Stop: any newly `diverged` or `suspect`.
- [ ] FreshBench: not measured, no M2 corpus frozen yet.

## 6. AI Review / Prompt Firewall

- [x] No other model consulted. Nothing sent outside.
- [x] No Ghidra output used.

## 7. Review Notes

- [x] No binary/function/address guard in production code.
- [x] No improvement claimed from a benchmark.
- [x] No new metric or pass.

## 8. Result

Measured 2026-12-25. Before is `main` at c3eb81a1d, after is that commit with
this change; both `quick-release` builds from a macOS runner, cache off
(`FISSION_BENCHMARK_NO_CACHE=1`). Verdicts are `verify --tier ground-truth
--runs 32`, checked runs in parentheses.

**Output.** Functions whose JSON row differs:

| Set | Functions | Default | `FISSION_FCS=1` | Forced FCS |
|---|---|---|---|---|
| 12 x86-64 binaries | 13,166 | 49 | 49 | 51 |
| CI sample (27 binaries; `code` compared) | 3,252 | 2 | 2 | 2 |
| 12 armv7 and 2 AArch64 binaries | 9,317 | 0 | 0 | 0 |

**Verdicts of the functions that differ**, x86-64 set:

| Before -> after | Default | `FISSION_FCS=1` | Forced FCS |
|---|---|---|---|
| `diverged` -> `equivalent` | 15 | 15 | 17 |
| `suspect` -> `equivalent` | 2 | 2 | 2 |
| `diverged` -> `inconclusive` | 4 | 4 | 4 |
| `diverged` in both | 3 | 3 | 2 |
| unchanged, not `diverged` | 25 | 25 | 26 |

No function is newly `diverged` or `suspect`, and none loses `equivalent`. The
two CI-sample functions are `unsupported` on both sides.

- Every "after" `equivalent` above has 32 of 32 runs checked. The four
  `inconclusive` are thin: simavr clang -O0 `0x12a80`, `0x144d0`, `0xe770`
  (18 checked, 14 emulator errors) and fceumm clang -O3 `0xf43a0` (8 checked;
  20 under forced FCS).
  They are not claimed as repaired.
- Still `diverged` on the default path, for reasons this change does not touch:
  fceumm clang -O3 `0xae280` (32; a call is missing from the tree), gcc -O1
  `0x8c1a9` (3) and `0xc056d` (8; wrong return value on some paths). The
  results compared are the same before and after.
- Read against the disassembly: gcc -O1 `0x64e3c`, `0x8c1a9`, `0xb06c6`,
  `0xcdf4d`, clang -O3 `0x666c0`, `0x8f900`, apulse clang -O1 `0xed80`, simavr
  clang -O0 `0x12a80`. Each takes the parameter from a 32-bit or 8-bit register
  and uses it as an index.

**What is left.** A throwaway build printed every narrow parameter the pass still
makes a pointer, default path, x86-64 set: 186 functions, reached without a cast
or through a temporary. This includes real pointers whose narrow type was the
error. `verify` on them: 91 `diverged`, 8 `suspect`, 48 `inconclusive`, 21
`equivalent`, 18 `unsupported`. Most of the 91 have not been attributed; many
report unrelated causes such as undeclared variables. One was read: fceumm clang
-O3 `0x631d0` (`suspect`) makes its `uint` parameter a pointer through
`v2 = a1 % 4` and then passes all 64 bits on, where the machine passes
`mov edi, ebx`. That is the same defect by another route, unchanged by this
change, and needs its own.

Tests: 3,270 passed, 3 skipped (`fission-midend-normalize`, `fission-pcode`).

Not run: other ISAs, native replay, the workspace-wide test and clippy runs, and
CPU time.
