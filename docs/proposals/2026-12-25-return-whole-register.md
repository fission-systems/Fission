# Decompiler Change Proposal: return the whole register on each edge

Template: `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006). One of the
loop-free repairs that `2026-12-25-fcs-linear-planner.md`, section 8, lists.

## 1. Baseline Row Anchor

- Row: `gcc-O1/libretro-fceumm/fceumm_libretro.so` at `0x89985`, forced FCS.
- Current output summary: `mov eax, edi; shr al, 2; je ret` returns only the
  8-bit `al`; the other edge into the same `ret` returns 32 bits.
- Failure category: wrong value (the upper bits are lost).
- Measurements: in the pull request.

## 2. Owner Proof

- [x] Builder/materialize: `lower_return_join_expr_for_predecessor`, which gives
      an edge into a shared `ret` its value, lowers the last write to the return
      register at that write's own width.

```text
edge A:  eax = edi;  al = al >> 2          -> returned al (8 bits)
edge B:  eax = ...                         -> returned eax (32 bits)
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
When another edge into the same return writes more of the return register than
this edge's last write does, this edge returns the wider register too, if every
path to the edge writes all of it with no call after that write.

Without that condition the bits around the last write are what a callee or the
caller left (`call f; mov al, 9`). No source return can name them, and the edge
keeps returning the narrow value.
```

```text
When those bits are zero on every path (`movzx eax, [m]; add al, 3`), the
narrow value already is the whole one and is returned as before. Copies and
zero extensions of such a value count as zero too.
```

```text
A write that its own block can skip (`cmove eax, esi`) is not on every path.

The wider value is returned only when every byte of it names the scalar SSA
value that reaches the edge (`ssa_emitted_read`). Any other lowering may read
the older bits from a variable that the last write has replaced, or call them
zero; the edge then keeps returning the narrow value.
```

- [x] Not gated on a calling convention, ISA, name, address or binary.
- [x] The return registers come from the register namer; the width limit is one
      register (`pointer_size`), so register pairs are not touched.
- [x] Synthetic tests state the CFG and dataflow shape.

## 4. Risk And Ownership Check

- Existing owner: the per-edge return value above. No new pass.
- Shared substrate: the lifted CFG's predecessors (`heritage_predecessors`), not
  the structuring CFG, which has irreducible edges removed.
- New dependency: none. Telemetry impact: none.
- Known cases that must not change: an edge that ends in a call and a narrow
  write; register pairs; edges that all write the same width.
- Known limits, unchanged: a narrow write whose register the function writes
  only on some paths, or only before a call, stays narrow, and so does an edge
  whose older bits have no SSA variable of their own. A function that
  returns a byte but used the whole register as scratch before writing `al` now
  returns the scratch bits around it, as the machine does. That is harder to
  read, and nothing in the function tells it apart from the anchor row.
- Interaction: return type inference reads the returned expressions, so a wider
  returned value can widen the inferred return type.

## 5. Validation Matrix

- Tests in `builder/materialize/fcs_host_tests.rs`, one per rule. The pull
  request lists which rules each one fails without.
- `verify --tier ground-truth` on every function whose output changes, default
  and forced FCS. Commands and results are in the pull request.
- FreshBench: not measured, no M2 corpus frozen yet.

## 6. AI Review / Prompt Firewall

- [x] No external model was asked for implementation advice.

## 7. Review Notes

- [x] No function, address, binary or corpus guard in production code.
- [x] No improvement claim from dashboard or benchmark-only edits.
- [x] No duplicate owner.
