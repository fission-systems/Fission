# A relocation names only its own instruction's link-time access

Filled from `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006).

## 1. Baseline Row Anchor

- Binary: a C file of small accessor functions, compiled with
  `clang -O2 -fno-pic -ffreestanding -fno-inline` and linked with
  `ld.lld --emit-relocs` (x86-64, AArch64, RISC-V 64). The control is the same
  objects linked without `--emit-relocs`.
- Function: `*p = v; sink();`, `*p += v; sink();`, `tbl[i & 7]`,
  `*p = &counter; *p == &counter`, `return counter + 1`.
- Address: n/a (synthetic probe; no corpus row).
- Corpus row or benchmark command:
  `fission_cli verify <elf> --addresses-file <funcs> --tier ground-truth`.
- Current output summary: with retained relocations the accessed location takes
  the next instruction's symbol (`sink = a2;`), an indexed access loses its
  index (`return &tbl;`), and a relocated immediate renames the destination
  (`counter = &counter;`). Without retained relocations the same code reads
  `*a1 = a2;`.
- Semantic cases passed / total (x86-64, `--emit-relocs`): `diverged` for seven
  of nine functions; the control has one `diverged` (an unrelated defect in a
  value held across a call).
- Failure category: silent wrong output (lost pointer, lost index, wrong
  destination).
- Relevant benchmark/static/readability observations: every relocatable
  object, kernel module and `--emit-relocs` image is affected. Fully linked
  images without retained relocations are not.

## 2. Owner Proof

- [ ] SLEIGH/raw p-code:
- [x] Builder/materialize: relocation attribution in
  `crates/fission-pcode/src/midend/builder/memory/stack_slots/globals_and_literals.rs`.
- [ ] Normalize:
- [ ] Structuring:
- [ ] Type/data recovery:
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence:

```text
raw p-code:  Store <- const(ram), RDX, value        (movups %xmm0,(%rdx), 3 bytes)
             Call                                   R_X86_64_PLT32 sink at +4
output:      sink = pshufb(v1, v2); sink();
```

`relocation_name_for_pcode_op` accepts any named relocation up to
`min(pointer_size, 4)` bytes past the op's address, without the instruction's
extent, and `try_global_memory_lvalue` returns it before looking at the pointer
operand.

## 3. Generality / Invariant Proof

Generalized rule:

```text
A relocation patches bytes of one instruction and describes one link-time
operand. It may name a p-code Load or Store only if
  (a) its site lies inside that op's instruction,
  (b) the accessed address is fixed at link time: a constant, or a constant
      offset from a thread or segment base register; and
  (c) a load yields the symbol's address only when the accessed location is not
      the symbol itself (a GOT or literal slot). A direct access reads or
      writes the symbol.
```

(a) uses the next p-code instruction address as the extent, bounded by the
longest instruction a relocation can lie inside. (c) is a separate commit: the
location is the symbol when the accessed address lies in it and is neither an
import slot nor code.

Two further conditions keep a name from changing what the code does:

- A thread or segment relative access is named only when the symbol is a global
  symbol. A TLS symbol is not one, and presentation deletes a store to a name it
  does not declare.
- A symbol without a size (an undefined one) covers an offset only while the
  address stays outside every mapped section, so a GOT slot is not read as part
  of it.

ISA-agnostic check (ADR 0009):

- [x] Production condition is not gated on one calling convention or ISA.
- [x] ISA-specific data (which registers are thread or segment bases) lives in
  the register namer (`fission-cspec`).
- [x] Synthetic tests state the p-code shape without a compiler tuple or
  function name.

Comparable coverage:

- Similar shape 1: x86-64 `*p = v; call` (3-byte store, relocation at +4).
- Similar shape 2: AArch64/RISC-V `str; bl` (the next instruction is exactly 4
  bytes on).
- Synthetic invariant test:
  `crates/fission-pcode/src/midend/tests/relocation_attribution.rs`.

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: the accessor above;
  nothing downstream can recover the lost pointer.
- Shared analysis/substrate candidate:
  - [x] Def-use / reaching-definition fact (`resolve_global_address`)
  - [ ] CFG / dominance / postdominance fact
  - [ ] Type constraint / calling-convention fact
  - [ ] Memory alias / stack-slot fact
  - [ ] P-code semantic contract
- Why extending that owner is sufficient: the decision needs only the op's
  address, its pointer's definitions and the relocation sites.
- Possible interaction with existing passes: stack-slot lowering runs first and
  is unchanged.
- New or changed owner-to-owner dependency:
  - [x] None
- Telemetry impact: none.
- Known cases that must not change: the PPC `@l` field at instruction + 2, call
  targets named by relocation, literal-pool and GOT-slot loads, segment-relative
  per-CPU accesses.
- Names that become visible pointer arithmetic instead (not corruption):
  accesses through a register-based link-time base (i386 GOT in `ebx`, MIPS and
  RISC-V `gp`, PowerPC `r2`/`r13`), which need a relocation kind from the
  loader.
- Not covered: the order of a global read and a later `Store` to it.
  Materialization does not count a `Store` as a write to a global, so
  `old = x; x = v; return old;` can print `x = v; return x;`. A linked AArch64
  image without relocations already prints this; a relocated RISC-V load now
  reaches the same path.
- Not covered: undefined symbols sit 8 bytes apart in a loaded relocatable
  object, so an indexed access to `symbol + 8` that no longer takes the
  relocation's name can print the next symbol's name.
- Not covered: TLS variables print as thread-pointer offsets. Naming them needs
  the loader to carry `STT_TLS` symbols as storage, and in a relocatable object
  the unapplied TPOFF field leaves the offset at 0.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command: `cargo nextest run -p fission-pcode relocation_attribution`
  - Result: passes; each test fails without the condition it covers.
- [x] Crate-level gate:
  - Command: `cargo nextest run -p fission-pcode -p fission-cspec`
  - Result: 2220 passed, 3 skipped.
- [ ] Focused row:
  - Command: ground-truth verify of the `--emit-relocs` link and its control.
  - Result: the two links agree for every function but RISC-V `bump` (the
    order defect above).
- [x] Smoke sample:
  - Command: `decomp --all` on 59 relocatable objects (zstd, mimalloc, five
    kernel modules) before and after.
  - Result: 362 of 3221 functions differ, the same 940 decode errors. The
    differences were classified by script and sampled by hand, not each read.
- [x] Optional related checks:
  - Command: `scripts/ci/verify_gate.py run` and `check` against the base.
  - Result: no per-function change across 912 tier results.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No (the change is written by an AI agent from the repository itself).
- Unseen or synthetic validation evidence: the synthetic tests above.

## 7. Review Notes

- [x] No hardcoded binary/function/address/corpus guards.
- [x] No semantic claim from dashboard or benchmark-only edits.
- [x] No new metric or pass that duplicates an existing owner.
