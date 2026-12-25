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
(R2) A return type is never narrower than a value shown, or possible, at a
     return: if a value's width is not known, dropping a vote may not narrow.
```

From the source commits:

1. `return x` is typed by the assignments that reach it when they agree on one
   type, but only where the first-assignment reading gives more than one type.
2. A zero-extending self-view `x = (ulong)x` counts as the value it carries.
3. A literal does not vote when the other returns settle the type; the type is
   raised until it holds every literal. `mov rax, -1` needs 64 bits.
4. A pointer overwritten by a non-zero literal is not a pointer return.

Added here, each because the ported code alone gave a wrong type on a real or
a compiled function:

5. **Signedness.** A literal with bit 31 set makes a 32-bit result signed: `int`,
   printed as `return -5`. `main` already reads 32-bit register images this way
   (`narrow_zero_extended_return_width`).
6. **A byte beside a 64-bit literal settles nothing.** `return *p` with
   `return 0xffffffff` may be a 64-bit function, so the literal keeps its vote.
7. **Shown to fit.** Where the type would be narrower without the literals'
   vote, every returned value must be shown to fit. A call result is not (its
   type is the call site's placeholder), nor is a parameter's entry value. The
   ported code returned one byte of a call result on armv7.
8. **Untyped returns.** Beside a return of unknown type literals keep their vote.
9. **No cut by the first vote.** When the returns disagree and the reaching
   reading made the first one narrower, it is raised to a 32-bit value another
   return hands back.
10. **Signed self-views count.** `x = (long)x` sets the upper bits, so only an
    unsigned one is ignored.
11. **Literal-only returns.** `return x` that only 32-bit literals reach is
    32-bit evidence when one is negative. A small literal alone may be an
    address, so it counts only beside a signed 32-bit return.
12. **The body follows the type.** When rule 5 picks `int`, the returned
    temporary is narrowed with it, as `main` does when it picks `int` later.
    Without this, mingw output gained `(uint)(ulong)` casts.
13. **Zero extension stays one.** That narrowing rewrote `(ulong)byte` to
    `(int)byte`, which in this IR means a sign extension, and printed
    `(int)(char)*p` for `movzx`. The defect is on `main`; the cast now stays
    unsigned when it widens fewer than 32 bits.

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
    function look the same. Beside another 32-bit value it is read as `int`, as
    on `main`.
  - A body with `goto`, or a variable with an entry value or a taken address,
    keeps the first-assignment reading.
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

- Was another AI model asked for implementation advice? No.

## 7. Review Notes

- [x] No hardcoded binary, function, address or corpus guard.
- [x] No quality, similarity or readability claim.

## 8. Results

RESULTS
