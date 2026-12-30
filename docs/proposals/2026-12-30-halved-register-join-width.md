# Decompiler Change Proposal: join a halved register at its whole width

Template: `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006). Follows
Fission#3193, whose faithful printing made the narrowing visible.

## 1. Baseline Row Anchor

- Rows: `m2-go` `aarch64-gc-default/projectdiscovery__mapcidr` at `0x424060`;
  `m2-c` `marcobambini__gravity` `object_load`, `aarch64-gcc-O2` at `0x415980`
  and `aarch64-gcc-Os` at `0x4123f4`.
- Current output summary: a pointer loaded on one of two paths prints as
  `(unsigned long long)(uint)(c ? *p : *q)`.
- Failure category: wrong value (the upper 32 bits are lost).
- Measurements: in the pull request.

## 2. Owner Proof

- [x] Builder/materialize: `synthesize_explicit_merge_bindings_for_block`.

```text
rax is read as 32 and as 64 bits  -> two 4-byte SSA storages, two phis
both phi operands                 -> one 8-byte write of rax per predecessor
variable made from each phi       -> 4 bytes, assigned the 8-byte value
read of rax behind the join       -> (u64) of the low variable
```

SSA emission declines such a register when its entry value is observable or
when it is live across a call, so these variables come from the merge synthesis.

## 3. Generality / Invariant Proof

Generalized rule:

```text
A variable that stands for a register read of N bytes holds N bytes. Where the
two half phis of an 8-byte register take, from every predecessor, the same
operation, and that operation writes the whole register with a load or a copy
of a constant or of a load result, the join chooses that value once, 8 bytes
wide. Each half is taken from it, and a whole read in the join block reads it.
```

```text
Each half keeps four bytes of its own. The parameter the merge rules would name
the half after takes the whole value, and a later read of the low bytes of the
register narrows the parameter before computing from it. In FCS the statement
that gives the parameter that value counts as a write of it at the head of the
block, so reads of its entry value are repaired.
```

```text
A computed value is not joined this way. Its lowered expression can be narrower
or signed while the halves hide it, and a signed 32-bit result would extend its
sign over a register whose upper half the machine zeroed.
```

- [x] Not gated on a calling convention, ISA, name, address or binary.
- [x] ISA data: the call-clobber test is the existing ABI one, and the half at
      the lower storage offset is the upper one on a big-endian target.
- [x] Synthetic tests state the CFG and dataflow shape.

## 4. Risk And Ownership Check

- Existing owner: the explicit merge synthesis. No new pass.
- The carrier is kept apart from `explicit_merge_bindings` on purpose: predecessor
  renaming reads that map and would rename whole writes into the join variable,
  and later reads of those writes would lose them.
- Widening the half bindings themselves was tried first and rejected for that
  reason and for sign extension.
- New dependency: none. Telemetry impact: none.
- Known cases that must not change: a 32-bit write on one edge; an update in
  place on one edge; a whole join the scan already built.
- Known limits, unchanged: a computed, copied or zero-extended value on an edge
  still joins as two halves; joins with more than two predecessors; a whole read
  in a block the join only dominates; a read after a call that may replace the
  register.
- Known limit for a join in a parameter register: a parameter typed as 32 bits
  is not widened by the value it takes, so it keeps the low half.
- Longer term: a builder that names values, not storages, has no halves to
  rejoin. This repair is local to the current builder.
