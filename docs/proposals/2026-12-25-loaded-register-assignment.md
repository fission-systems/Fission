# Decompiler Change Proposal: keep the load a later read names

Template: `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006).

## 1. Baseline Row Anchor

- Binary: synthetic x86-64 and x86-32 code (the tests), and system binaries
  decompiled whole with `decomp --all` for the differential.
- Function: any that loads memory into a register, writes memory (a store or a
  call), and reads the register afterwards.
- Current output summary: the load is dropped and the later read names a local
  that nothing assigns. `mov rbx, [rdi]; call f; mov rax, rbx` prints
  `return v1;` with `v1` never assigned. The same happens with a plain store in
  place of the call. A linked-list walk (`x = *p; *p = 0; p = x`) prints
  `p = v2;` with `v2` never assigned.
- Failure category: silent wrong output (a value disappears).
- History: `git bisect --first-parent` names the merge of #2580 as the first bad
  commit. v1.2.0 and earlier print the value for these shapes, except a load
  tested after a store, which was already wrong there.

## 2. Owner Proof

- [x] Builder/materialize.

Evidence:

```text
snapshot_name_for_loaded_register names a read after a memory write as the
copy's binding. maybe_materialize_output_stmt drops that copy as
"representative_downgrade" or as consumer-free, so the binding it named is
never assigned.
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
A register copy of a load is assigned where it is when its loaded bytes are
read, explicitly or by a call's argument registers or a return's result
register, after a memory write in the same block. In a block that ends in a
conditional or indirect branch, the order of the read and the write does not
matter, because the condition is printed at the branch. The read lowering uses
the binding the assignment made, including a parameter's name.
```

Scalar-SSA plan admission is deliberately not changed. A first version let the
new assignments satisfy the plan's initialization check, which admitted plans
for functions that had none before; some of those plans lost call arguments.
`prepare_checked_ssa_emission` now asks for the plan without the assignments
and keeps the lowering that has them.

ISA-agnostic check (ADR 0009):

- [x] Not gated on a calling convention or ISA.
- [x] ISA data comes from the register namer and cspec (argument and return
      registers) and from SLEIGH.
- [x] Synthetic tests state the dataflow shape.

Comparable coverage: a call, a store to the same address, a store through
another pointer, two calls, a narrow and a high-half read, a test before and
after the store, a loop that loads into a parameter's register, x86-32.

## 4. Risk And Ownership Check

- Existing owner: the materializer's `statement_is_required` (already keeps a
  statement that a lowered read or the branch names).
- Shared substrate: def-use and register byte ranges inside one block.
- Why extending that owner is sufficient: a later read naming the load is one
  more reason the statement is required.
- New dependency: none.
- Telemetry impact: none.
- Known cases that must not change: a load with no memory write before its use
  stays inline; a zeroing idiom and a read of rewritten bytes are not reads of
  the load.

Known gaps, printed the same way before this change:

- A partial register write between the load and the read (`mov bl, 1`) is
  dropped: the read is printed as the whole loaded value.
- A function without a scalar-SSA plan can still print a store of a register
  that is reassigned later with the new value (`*p = p` in a list reversal).

Known side effect, new with this change:

- A local that stands for one register in a function without a plan now takes
  the type of the assigned load. In coreutils `cat`, `main` uses one register
  for a loaded stream and for a byte pointer: the local is typed `FILE *`, and
  a byte load through it prints as `*p` without a cast. The values are right;
  the type and that spelling are not.

## 5. Validation Matrix

The pull request records the commands and their results.

## 6. AI Review / Prompt Firewall

- [x] No external model was asked for implementation advice.

## 7. Review Notes

- [x] No function, address, binary or corpus guard in production code.
- [x] No improvement claim from dashboard or benchmark-only edits.
- [x] No duplicate owner.
