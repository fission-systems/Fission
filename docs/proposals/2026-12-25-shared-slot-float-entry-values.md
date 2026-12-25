# Decompiler Change Proposal: shared-slot float arguments decided by the builder

Extends
[float entry values decided by the builder](2026-12-22-float-entry-values-from-the-builder.md)
to the ABIs that pair float and integer registers slot by slot (Win64, MIPS64),
and removes the last path that made a float formal from a register's name.
This follows `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md`.

## 1. Baseline Row Anchor

- Binaries: Win64 DLLs and MIPS64 objects built from small C functions with
  clang 18 (`--target=x86_64-pc-windows-msvc` and `lld-link`;
  `--target=mips64-linux-gnuabi64`).
- Command: `fission_cli decomp <binary> --all`, at `e3b5641da`.
- Current output summary:

```text
movups (%rdx),%xmm0 ; movups %xmm0,(%rcx)   ->  *a1 = a1;
mulss %xmm1,%xmm0                           ->  float v1; return v1 * a1;
movd %xmm0,%eax                             ->  uint sf_bits(double a1) { uint v1 = (uint)a1; ...
swc1 $f12,0($a1)                            ->  void sf_store(double a1, uint *a2) { *a2 = a1; ...
```

- Semantic cases passed / total: `verify --tier ground-truth` reports the Win64
  16-byte copy `diverged`; it returns `unsupported` for floating-point trees.
- Failure category: a parameter printed where the machine reads another value,
  value conversions of bit patterns, lost float parameters.

## 2. Owner Proof

- [x] Normalize: `entry_param_promotion` renamed any body read spelled like
  slot `i`'s float register to `param_(i+1)`. The name says nothing about
  whose value the register holds: a lane-written XMM0 that was not composed
  reached the pass as `xmm0_qa` and became the integer destination pointer.
- [x] Builder/materialize: `entry_float_reads` rejected shared-slot ABIs, so
  there was no proof-based reading to use instead. Store lowering typed a
  stored entry value by its size alone, because a variable carries no type
  there.

## 3. Generality / Invariant Proof

```text
A float formal comes from a proof about bytes, never from a register name.
A read of the low-order bytes of slot i's float register that no write or call
on any path from the entry has replaced is the caller's argument i: the first
bytes of the register on a little-endian target, the last on a big-endian one.
This holds for a low lane taken out of a statement that moves the whole
register.

The slot is the position of the formal. An argument arrives in one register of
its slot, except that a callee declared variadic on Win64 finds a
floating-point one in both. Only there is an integer formal of the slot that
the body uses the float argument too, and the float read a view of its
storage; elsewhere such a formal is another argument and the read stays
unrecovered. An integer formal that only holds its slot open (the integer side
makes one for every slot before a stack parameter; nothing reads or writes it
and nothing declares its type) is the float argument, and takes the float
type. A formal narrower than the read does not hold the value, and the read
stays unrecovered.

A read of the bits is a load from the formal's storage, not a conversion. A
store of the number is typed as the number. An integer stored through a float
pointer stays an integer, unless it is a stack argument, whose class no
register settles; where C would convert either of them, the printer names the
type of the access.

A value returned in a float register that is still an argument, moved there
through integer registers, is the number (in a function of one block, where it
is the only value returned).

A read nothing proves stays an unassigned local: an honest unknown.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] No rule is gated on one ISA. The registers, their widths and the pairing
  come from the cspec; the endianness from the target. The one ISA table added
  is the spelling of the MIPS64 float register file in
  `fission-midend-core::abi_param`, next to the x86, AArch64 and ARM ones.
- [x] Tests state p-code shapes for Win64 and MIPS64 of both endians.

Comparable coverage:

- Similar shape 1: the independent float banks (SysV AMD64, AAPCS64, ARM).
- Similar shape 2: Alpha also pairs the classes slot by slot.
- Synthetic invariant test: `entry_float_reads` and `float_bank` unit tests.

## 4. Risk And Ownership Check

- Existing owners, extended: `entry_float_reads` (the proof), `float_bank` (the
  formals), `abi_param` (the carrier geometry), `type_flow` (what a store
  types), the printer (the type of a store's target). No new pass.
- New or changed owner-to-owner dependency: none.
- Telemetry impact: none.
- Known cases that must not change: independent float banks, integer formals.
  Four changes reach other ABIs on purpose: entry values read only inside a
  loop or a `switch` were not seen, so their formals were lost; a store of an
  entry value takes the value's float type; a float pointer no longer types
  the integer stored through it; and a store that C would convert names its
  access type. The MIPS64 integer argument registers are corrected to their
  eight-byte offsets (`a0` to `a7` at `0x20` to `0x58`); the table had 32-bit
  offsets, which read `a2` as the first parameter.
- Known limits:
  - A read that needs more than the low lane stays unrecovered and prints as an
    unassigned local: `movmskps`, a vector assembled by lane instructions
    (`unpcklpd` then `movaps`), a 16-byte copy.
  - A skipped slot gets no placeholder formal, as for integer registers.
  - One pointer variable gets one element type, so a load of the other class
    through it can still convert.
  - A MIPS64 variadic callee prints the argument registers it saves as
    parameters.
  - A value moved through integer registers and returned in a float register by
    a function of several blocks still prints with an integer return type.
  - An outgoing floating-point call argument is taken from the integer register
    of its slot, as before; on MIPS64 the corrected offsets now let such a
    function body mention that register, and the float parameter of the slot
    then stays unrecovered.

## 5. Validation Matrix

Before is `origin/main` at `56bafe964`; after is this change merged with it. Both
`quick-release`.

Differential execution: each decompiled function is compiled beside its source
and both are called through the source's prototype (`ms_abi` on x86-64 for
Win64, `qemu-mips64` and `qemu-mips64el` for MIPS64), 400 inputs each, argument
registers poisoned before every call, results compared bit for bit. 243 checks:
Win64 at O0 to O2, x86-64 SysV at O2, MIPS64 of both endians at O2, including
stack arguments after float arguments, stores through float pointers and bit
moves.

| | before | after |
|---|---:|---:|
| equal, with the source's return type class | 68 | 128 |
| the same, but the text reads an unassigned local | 4 | 6 |
| equal only under another return type (can pass on a leftover register) | 25 | 26 |
| differ | 114 | 60 |
| crash or time out | 13 | 12 |
| does not compile | 8 | 0 |
| does not link (calls an intrinsic or an unknown symbol) | 11 | 11 |

- No function equal before is unequal after.
- Two results are worse in the table's terms, both already wrong before. An
  x86-64 vectorized loop printed with an exit test that compares the counter
  with itself returned wrong values and now does not terminate: it multiplies
  by the recovered parameter instead of an unassigned local. A MIPS64EL sum
  printed with an integer return of an unassigned local differed on 43 of 400
  inputs and now on all 400; its only text change is `double a3` to
  `float a3`, the source's type.
- Unrecovered wide reads: `movmskps` of a float argument reads all 16 bytes of
  XMM0, so those functions print an unassigned `undefined16` where they printed
  a `double` parameter (the source takes `float`). Two CRT functions of the
  PE fixtures assemble two `double` arguments into one register by lane
  instructions; they printed one `undefined16` parameter, which the ABI cannot
  pass, and now print an unassigned local.
- `verify --tier ground-truth` on a Win64 caller of functions that take stack
  arguments after float ones: no function reads an undefined value (nine did
  before the last four commits of this change).
- `verify` gate: no new divergence, all 54 baseline entries reproduce, and no
  function of 498 changes its ground-truth category or its count of undefined
  reads.
- `decomp --all`: none of the 63 gate fixtures differ. System `libm` builds,
  counting locals that are read and never assigned: x86-64 1900 before and
  1752 after (879 functions, none has more), AArch64 unchanged (2 of 831
  differ), MIPS64 1582 before and 1531 after (554 functions; 38 have more,
  mostly where a value conversion of a bit pattern or a mis-numbered register
  had hidden an unknown; only a sample was read). No function lost a parameter.
  On MIPS64 13 functions of several blocks print an integer return type where
  they printed `double`; the one inspected shifted and masked a `double` before
  and did not compile.
- Each new test failed without the code it covers, except the negative controls
  `a_shared_slot_register_name_alone_is_not_a_formal`,
  `a_read_of_r8_does_not_put_a_float_argument_in_an_integer_formal` and
  `a_declared_formal_the_body_never_mentions_keeps_its_type`.
- Not run: the FreshBench sample set (no M2 corpus is frozen).

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice? No. The change was written
  by an AI agent working in the repository.

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards:
  - [x] Confirmed
- The change does not claim semantic improvement from dashboard or benchmark-only
  edits:
  - [x] Confirmed
- Any new metric/pass/helper does not duplicate an existing owner:
  - [x] Confirmed
