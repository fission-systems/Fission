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
  accesses through a register-based link-time base that section 8 does not
  describe (MIPS and RISC-V `gp`, PowerPC `r2`/`r13`).
- Not covered: the order of a global read and a later `Store` to it.
  Materialization does not count a `Store` as a write to a global, so
  `old = x; x = v; return old;` can print `x = v; return x;`. A linked AArch64
  image without relocations already prints this; a relocated RISC-V load now
  reaches the same path.
- Remaining gaps after the relocation kinds are listed in section 8.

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

- [x] Relocation kinds (section 8), per target:
  - Command: two synthetic C sources (globals, arrays, structs, external
    symbols at offsets, thread-local variables, a call followed by an access),
    compiled by clang and gcc into 82 relocatable objects and linked images,
    decompiled with `decomp --all` by the base and by this change.
  - x86-64 and i386 ELF: the shapes in section 8 name the symbol the
    relocation names, at its offset.
  - RISC-V 32: table and external bases are kept.
  - RISC-V 64, AArch64, LoongArch, MIPS, PowerPC, ARM32: no operand kind beyond
    thread-local accesses; differences come from the attribution rule.
  - COFF x86/x86-64: no output difference. Mach-O: only the return-address
    push of an unapplied call and the attribution rule differ.
  - OMF: one of two loader fixtures differs; a call's return-address push
    printed as a write to the callee's name now prints as a store.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice?
  - [x] No (the change is written by an AI agent from the repository itself).
- Unseen or synthetic validation evidence: the synthetic tests above.

## 7. Review Notes

- [x] No hardcoded binary/function/address/corpus guards.
- [x] No semantic claim from dashboard or benchmark-only edits.
- [x] No new metric or pass that duplicates an existing owner.

## 8. Relocation Kinds

The attribution rule alone refuses names that the printed number cannot
replace: an i386 object's fields were never applied, an undefined symbol plus
an offset lands in the next symbol's slot, and a thread- or GOT-relative field
is added to a base that exists only at run time. The loader therefore records
what each relocated instruction field refers to
(`fission_loader::loader::types::RelocationOperand`: kind, addend, field
value), and the builder names the access from the relocation's own symbol
(`builder/memory/stack_slots/relocated_operand.rs`):

| Kind | Relocations | The builder |
|---|---|---|
| `Absolute` | x86-64 `64`/`32`/`32S`, i386 `32` | names the constant equal to the field |
| `PcRelative` | x86-64 `PC32` | names the direct memory operand the field forms |
| `GotRelative`, `GotBase` | i386 `GOTOFF`, `GOTPC` | drops the GOT base from the address sum |
| `GotSlot` | x86-64 `GOTPCREL*`, i386 `GOT32*`, `TLS_GOTIE` | names a load through a register |
| `ThreadOffset` | x86-64 `TPOFF*`, i386 `TLS_LE` | drops the thread base from the address sum |
| `ThreadAccess` | RISC-V `TPREL_LO12`, PowerPC `TPREL16_LO` | names the access |
| `UnappliedLow` | RISC-V 32 `LO12` | adds the symbol to what the instruction computes |

The loader also applies `R_386_32`, `PC32`, `PLT32` and `GOTOFF` to i386
objects, gives their undefined symbols 32-bit addresses, and recovers the
`TLS_LE` addends of a linked i386 image from the symbol table.

A relocatable object's COMMON symbols have no section, and their `st_value` is
an alignment. The loader gives each one a slot of `st_size` bytes after the
image, next to the slots of the undefined symbols, and the builder names an
access only when the name has a declared address; otherwise the address stays
as it is.

Not covered:

- Thread-local variables of another module reached through their GOT slot
  (initial-exec) and ARM literal-pool TLS offsets are not named.
- x86-64 GOT slots read by a RIP-relative load are not named; they print as
  reads of an unassigned temporary, as before.
- Outside x86 and x86-64 ELF, an access to an undefined symbol at an offset can
  still print the symbol 8 bytes further on.
- RISC-V PC-relative (`auipc`) globals are not resolved.
- Mach-O, COFF and OMF record no operand kinds.
- i386 position-independent code keeps the `get_pc_thunk` result in the
  address of a file-static variable.
- A local-dynamic TLS access loses its `DTPOFF` offset.
- Mach-O arm64 GOT loads of several globals can print as one variable.
