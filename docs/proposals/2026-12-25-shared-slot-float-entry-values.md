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
  there was no proof-based reading to use instead.

## 3. Generality / Invariant Proof

```text
A float formal comes from a proof about bytes, never from a register name.
A read of the low-order bytes of slot i's float register that no write or call
on any path from the entry has replaced is the caller's argument i: the first
bytes of the register on a little-endian target, the last on a big-endian one.

The slot is the position of the formal. A slot the integer side already holds
(a variadic callee finds a floating-point argument in both registers) keeps its
formal, and the float read is a view of that storage. A formal narrower than
the read does not hold the value, and the read stays unrecovered.

A read of the bits is a load from the formal's storage, not a conversion.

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
  formals), `abi_param` (the carrier geometry). No new pass.
- New or changed owner-to-owner dependency: none.
- Telemetry impact: none.
- Known cases that must not change: independent float banks, integer formals.
  One change reaches them on purpose: entry values read only inside a loop or a
  `switch` were not seen, and their formals were lost.
- Known limits: 16-byte and upper-lane reads stay unrecovered, so `movd`,
  `movq` and vector arguments print as honest unknowns; a skipped slot gets no
  placeholder formal, as for integer registers.

## 5. Validation Matrix

Filled in the pull request.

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
