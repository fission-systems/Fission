# Decompiler Change Proposal: return types from the assignments that reach the return

Status: **ported to `main` as its own change; results in section 8.** Follows
`docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006). Row 4 of the pull
request table for `docs/proposals/2026-12-25-fcs-linear-planner.md`. Ported from
2936b9e46, d3c9b27d5, d141f16f1, ca5fdc9b9, d351332e4 and the return-type part of
ac2f0b750 on the branch of #2689; section 3 marks what this change adds to them.

## 0. The change in one paragraph

`rederive_return_type` gives a function whose return type is unknown the type
its returned values agree on. Two of its inputs depended on the order of the
text. `defs` keeps one assignment per variable, the textually first, so
`return x` was typed by an assignment that need not reach it. And a returned
literal voted with the width of the register it was written to, so among
`return 4294967295` and `return (int)x` the first one written decided. Swapping
two `if` arms changed the return type. Now `return x` is typed by the
assignments that reach it when the first-assignment reading disagrees with
itself, and a literal limits the type (it must fit) instead of voting for it.

## 1. Baseline Row Anchor

- Binary: iotkit-embedded, clang -O2, x86-64, stripped, from the retired
  FreshBench M1 corpus (`clang-O2-noinline/aliyun__iotkit-embedded/`). It is an
  input for `verify` here, not for a benchmark score.
- Function `0xce20`. The machine code returns `mov eax, 0xfffffffe` on one path
  and `sbb eax, eax` on the other: 32 bits, -2, -1 or 0.
- `main` prints `unsigned long long f(...)`, and `verify --tier ground-truth
  --runs 32` gives `diverged` (12 runs checked).
- After: `int f(...)` with `v3 = -2; ... return v3;`, `equivalent` (32).

`verify` masks the machine value to the declared width, so it cannot see a
return type that is too narrow. The evidence for this change is therefore the
comparison of every changed return type in section 8, not the verdicts.

## 2. Owner Proof

- [x] Type/data recovery: `fission-midend-normalize`,
      `types/type_infer/return_type.rs`, with the new
      `types/type_infer/reaching_returns.rs` as its reaching-assignment fact.
- [ ] Structuring only decides the order of the arms, which must not matter.

```text
x = f();            // 64-bit placeholder type of the call
...
x = (byte)load;     // the only assignment that reaches
return x;           // defs["x"] is the call: typed u64
```

## 3. Generality / Invariant Proof

```text
(R1) The return type is a function of the values returned, not of the order in
     which the returns or the assignments are written.
(R2) Dropping a vote may narrow the type only if every returned value is shown
     to fit, and never below the 32 bits a register return has.
```

From the source commits:

1. `return x` is typed by the assignments that reach it when they agree on one
   type, but only where the first-assignment reading gives more than one type.
2. A zero-extending self-view `x = (ulong)x` counts as the value it carries.
3. A literal does not vote when the other returns settle the type; the type is
   raised until it holds every literal. `mov rax, -1` needs 64 bits.
4. A pointer overwritten by a non-zero literal is not a pointer return.

Added here, each because the ported code alone gave a wrong type on a real or a
compiled function:

5. **Shown to fit.** Where a literal is wider than the type the other returns
   settle on, every returned value must be shown to fit. A call result is not
   (its type is the call site's placeholder), nor is a parameter's entry value.
   The ported code returned one byte of a call result on armv7. Without that
   proof the type is as wide as the widest literal, whichever return comes
   first, and `narrow_zero_extended_return_width` leaves it so. The pass runs
   many times per function, so that step asks the question again instead of
   relying on the first run. Without this `alph_decode` in fceumm (`0xf9b31`)
   returned a `malloc` result as `int`.
6. **32-bit floor.** A byte or a flag beside a wider literal gives `int`, as
   sub-register evidence already does in `narrow_zero_extended_return_width`.
   The proof of rule 5 reads the body, and a body can be wrong: on armv7
   ion-c `0x35420` it returns a byte where the machine returns a call result
   (on `main` too).
7. **Disagreeing returns.** A byte voted for first is raised to a 32-bit or
   wider type another return hands back.
8. **Signedness.** A literal with bit 31 set makes a 32-bit result signed:
   `int`, printed as `return -5`. `main` already reads 32-bit register images
   this way.
9. **A byte beside a 64-bit image settles nothing.** `return *p` with `return
   0xffffffff` may be a 64-bit function, so the literal keeps its vote.
10. **Signed self-views count.** `x = (long)x` sets the upper bits, so only an
    unsigned one is ignored.
11. **Literal-only returns.** `return x` that only 32-bit literals reach is
    32-bit evidence when one is negative. A small literal alone may be an
    address, so it counts only beside a signed 32-bit return.
12. **The body follows the type.** When rule 8 picks `int`, the returned
    temporary is narrowed with it, as `main` does when it picks `int` later.
    Without this, mingw output gained `(uint)(ulong)` casts.
13. **Zero extension stays one.** That narrowing rewrote `(ulong)byte` to
    `(int)byte`, which in this IR means a sign extension, and printed
    `(int)(char)*p` for `movzx`. The defect is on `main`; the cast now stays
    unsigned when its operand has fewer than 32 bits.

ISA-agnostic check (ADR 0009):

- [x] No calling convention, ISA, address, name or path in any condition.
- [x] The tests state the dataflow shape only.

## 4. Risk And Ownership Check

- Existing owner: `return_type.rs`. No new pass, metric or dependency.
- `returned_var_writes` already collects assignments for widening and gives up
  on `break`, `continue` and `goto`. `reaching_returns.rs` answers a different
  question (which of them reach one `return`, through loops). Merging the two is
  left for later, because it would change the widening rule as well.
- Known limits:
  - The builder types a 32-bit register write as a 64-bit constant, so
    `mov eax, 0xffffffff` in a `long long` function and `return -1` in an `int`
    function look the same. Beside another 32-bit value it is read as `int`.
    `main` cuts such a `long long` function to `uint` and prints 4294967295,
    the right value; this change prints `int` and -1, the wrong one (`b4` in
    section 8). The two sources give the same instructions.
  - For rule 9 the vote still follows the order of the returns, as on `main`.
  - A body with `goto`, or a variable with an entry value or a taken address,
    keeps the first-assignment reading, and so do returns that agree on it.
  - The width of a call result stays unknown, so a type can stay too wide.

## 5. Validation Matrix

- [x] A test per rule in `types/type_infer.rs` and `reaching_returns.rs`, each
      shown to fail with its rule switched off (section 8).
- [x] `cargo nextest run -p fission-midend-normalize -p fission-pcode
      -p fission-decompiler`
- [x] Every changed return type compared with DWARF; those narrower than DWARF
      read against the disassembly.
- [x] `verify` before and after on every changed function.

## 6. AI Review / Prompt Firewall

- [x] No other model consulted. Nothing sent outside.
- [x] No Ghidra output used.

## 7. Review Notes

- [x] No hardcoded binary, function, address or corpus guard.
- [x] No quality, similarity or readability claim.

## 8. Results

Base: `main` at 0a1fe3992, which has #3008 and #3012. `quick-release` builds of
both, no cache. Inputs are stripped binaries of the retired M1 corpus, used for
comparison and `verify` only: 12 x86-64 (13,166 functions) and the ARM and
AArch64 set (9,317). FreshBench: not measured, no M2 corpus frozen yet.

### Return types against DWARF

| Was -> is | x86-64 | ARM, AArch64 |
|---|---:|---:|
| code changed | 342 | 127 |
| return type changed | 303 | 89 |
| narrower than DWARF -> exact | 6 | 5 |
| narrower -> same width, other sign or kind | 18 | 5 |
| wider -> exact | 54 | 0 |
| wider -> same width | 6 | 0 |
| wider -> wider | 44 | 6 |
| same width -> exact | 27 | 17 |
| same width -> same width | 4 | 3 |
| exact -> same width, other sign or kind | 9 | 0 |
| exact -> wider | 29 | 9 |
| same width -> wider | 29 | 4 |
| same width -> narrower | 1 | 0 |
| `void` in DWARF | 76 | 33 |
| no DWARF, or other | 0 | 7 |

The one type now narrower than DWARF is `readInt` in iotkit (`0x1bb00`, `uint` to
`ushort`, `int` in DWARF). The machine ends in `movzwl %ax, %eax`, so 16 bits
hold what it returns.

58 x86-64 functions and 13 ARM ones became wider than DWARF: 38 of the x86-64
ones are 64-bit now, because the body does not show that a returned value fits
less. The others return a byte or `bool` and are `int` or `uint`.

### A compiled test source

27 small functions, 28 builds (756 functions; x86-64, x86, ARM, AArch64, RISC-V,
MIPS and mingw):

| | main | this change |
|---|---:|---:|
| return type narrower than the source | 136 | 111 |
| ... of which narrowed by this change | | 0 |
| 32-bit images printed as `42949xxxxx` | 229 | 198 |
| casts in the mingw builds | 299 | 296 |

Four `long long` functions that `main` already cuts to `uint` are `int` now. In
`b4` (three of the four) the source returns `0xffffffff`, and `-1` replaces the
right value (section 4).

### `verify --tier ground-truth --runs 32`, changed functions, default mode

| Was -> is | x86-64 | ARM, AArch64 | CI sample |
|---|---:|---:|---:|
| functions | 343 | 135 | 96 |
| `diverged` -> `equivalent` | 3 | 0 | 0 |
| `inconclusive` -> `equivalent` | 1 | 0 | 0 |
| `diverged` -> `inconclusive` | 5 | 0 | 1 |
| `equivalent` -> `inconclusive` | 3 | 0 | 0 |
| `equivalent` -> `diverged` | 1 | 0 | 0 |
| `inconclusive` -> `diverged` | 2 | 0 | 0 |
| same verdict | 328 | 135 | 95 |

- To `equivalent`, 32 runs checked each: conserver `0x409290`, iotkit `0xce20`,
  simavr-gcc `0x29ad2`, tinypki `0xb330`.
- `equivalent` -> `diverged`: fceumm-clang `0x94d10` (32 runs to 18), `void` in
  DWARF. `main` declared a byte, and `verify` masked the machine value to it. At
  register width it shows that the body gives 1 where the machine leaves
  4294967041.
- `equivalent` -> `inconclusive`: fceumm-gcc `0x6eea9`, `0xa9b26` and `0xdbbc2`
  (32 runs to 23 or 24) are `void` too. At the wider type some runs depend on
  unknown register bits.
- `inconclusive` -> `diverged`: fceumm-clang `0xa44d0` (1 run to 3) and `0xd3ce0`
  (31 to 3, `void`). The body sign-extends a 32-bit value, and the 64-bit type
  shows it.

With FCS forced (334, 122 and 71 functions; `0x1bb00` is again the only narrower
type), five x86-64 functions become `equivalent` and eight lose it:

- `diverged` -> `equivalent`, 32 runs each: tinypki `0x8db0`, fceumm-gcc
  `0xbde06` and `0xe6d00`, the three rows the FCS plan names.
  `inconclusive` -> `equivalent`: fceumm-clang `0xc7b70` and `0xe6380`.
  `diverged` -> `inconclusive`: picsim `0x244a0` and `0x2ae00`, and one function
  of the CI sample.
- `equivalent` -> `diverged`: `0x94d10`. `inconclusive` -> `diverged`: `0xa44d0`
  and `0xd3ce0`. All three as above.
- `equivalent` -> `inconclusive`, seven in fceumm-gcc. `0x7884a`, `0x933ea`,
  `0xa9b26` and `0xb160c` are `void` in DWARF. `0x80282`, `0x8da31` and
  `0x8dac5` return `uint8_t` and are now `int` or `uint`: wider than needed, so
  register bits the source does not define are compared.

The candidate mode of FCS was measured on an earlier version of this change only.
There it gave the same verdict changes as the default.

### Tests

- `cargo nextest run -p fission-midend-normalize -p fission-pcode
  -p fission-decompiler`: 3,663 passed, 3 skipped. Clippy is clean for the crate.
- `scripts/ci/verify_gate.py`, 63 fixtures: no new divergence, all 54 baseline
  entries reproduce.
- Each rule was switched off in turn (31 variants) and at least one test failed
  each time; with all rules on, none failed.
- CPU for the 12 x86-64 binaries, one run each on a loaded machine: 196.6 s
  before, 196.7 s after. That shows no large cost and no more.
