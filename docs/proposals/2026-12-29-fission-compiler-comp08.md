# Fission Compiler — COMP-08 Instruction Templates

**Status:** Implemented, 2026-12-30 (see Results). Approved by the owner, 2026-12-29; amendments 1-7 at the end, found while planning, approved 2026-12-30.
**Related:** [COMP-07](2026-12-29-fission-compiler-comp07.md) (the search encoder this builds on; this document changes one of its rules), [COMP-06](2026-12-27-fission-compiler-comp06.md), ADR 0009 (ISA-agnostic rules), ADR 0029 (crate layout)

## Intent

Under COMP-07 the RV64I and AArch64 backends ask for each instruction the way
SLEIGH prints it, and the encoder searches the constructors for bytes and reads
them back. That removed the hand-written encoders and made emission far slower.

Measured with `quick-release` on the shared dev Mac, warm `.sla` cache,
compiling one small C function to an ELF object:

| | Hand encoders | COMP-07 |
|---|---|---|
| AArch64 object | 11.5 µs | 7.0–7.3 ms (68 instructions, about 108 µs each) |
| RV64 object | 29.6 µs | about 1.1 ms (71 instructions, about 16 µs each) |
| First compile in a process, AArch64 | not measured | 85–108 ms, of which `Encoder::new` is about 70–90 ms |
| First compile in a process, RV64 | not measured | 14–19 ms, of which `Encoder::new` is about 4–5 ms |

Which constructors encode an instruction is the same for every instruction of
one form; only the operand values change. This design finds it once, ahead of
time, records it as a **template**, and decodes every word each template can
produce before the table is committed. The table is generated code, not a cache
of results: a first run is as fast as any other.

## Goals

- The two backends emit an instruction by checking operand values and placing
  bits. Compiling searches nothing and loads no SLEIGH spec.
- The same bytes as today: golden objects and every-form fixtures unchanged.
- Every word a template can produce has been decoded and reads back as its
  request.
- The search encoder stops returning bytes for an alias that means something
  else (first piece of work).

## Non-goals

- Templates for x86 or any variable-length ISA, for forms the backends do not
  use, or for AArch64 logical immediates.
- Instruction selection from semantics (the next compiler stage).
- Making the search encoder faster. It stays as the template generator and as
  the public API for any language.
- Decoder changes.

## Anti-goals

The work has failed, even if tests pass, when:

- `fission-sleigh` gains an ISA name, an instruction name or a per-ISA branch;
- anyone writes a bit position by hand: a template's bits come from generation;
- the run time can produce a word that the proof did not decode;
- generation narrows a domain or drops a form without failing;
- the compiler falls back from a template to the search.

## Change to COMP-07's guarantee

COMP-07 says the work has failed if the encoder "can return bytes it has not
read back through the decoder". For templated forms this is replaced by:

> Every word the template can produce was decoded and checked before the table
> was committed, and the run time produces only words of that set.

The search encoder keeps its per-call read-back. The owner approved this change
on 2026-12-29. The replacement does not by itself cover other instruction
addresses, a spec that disagrees with the hardware, or a decoder that changes
after generation; each has its own check below.

## Design

### 1. Aliases are declared, not listed by name

A listed alias mnemonic is accepted today without looking at its operands, and
`ldr` lists itself. Reproduced:

| Request | Listed alias | Returned bytes read as |
|---|---|---|
| `ldr x1, [xzr]` (also `str`) | `ldr` | `ldr x1, [sp]` |
| `add x1, xzr, #0` | `mov` | `mov x1, sp` |
| `add sp, xzr, #0` and `add xzr, sp, #0` | `mov` | `mov sp, sp` |

The compiler passes none of these, so its output is correct today.

An accepted alias becomes data: a mnemonic, an operand rendering that refers to
the request's operands by position, and the required value of each operand it
drops — for example `mv {0}, {1}` when operand 2 is 0. The normal decoder's
text must equal either the plain rendering of the request or a declared alias
whose requirements the request meets. The same text comparison applies when the
normal decoder picks the requested constructors (today only the forced read is
compared). `InstructionRequest::accept_aliases` changes from names to these
declarations.

A weaker rule, "every register and number shown was asked for", is not enough:
the third row passes it.

### 2. Form declarations (`fission-compiler`)

One list per target, read by both the backend and the generator. A form has a
mnemonic, a syntax, a domain for each operand (register names; or an integer
range with a stride; or a branch target) and its accepted aliases.

A domain is the whole register class as the tables name it and the whole range
of the field, so that later register allocation needs no new table. It is
narrower only in two cases:

- another value means another instruction (for example `lsb` other than 0 in
  `ubfx`, or a width that reads as `sxtb`);
- the backend passes a relocation placeholder that the linker fills in (`bl`,
  `adrp`, `auipc`), where the domain is that one value.

Narrowing is written in the declaration; generation never does it. Where the
operand's class changes the encoding — `sp` against `x0`–`x30`/`xzr`, `MOVZ`
by halfword, `[x]` against `[x, #imm]` — these are separate forms, so one form
has one template. A feasibility probe counted 90 mnemonic/syntax shapes (52
AArch64, 38 RV64), five of which need splitting this way; the list itself gives
the real count.

### 3. Template and interpreter (`fission-sleigh`, ISA-independent)

A template is a fixed 32-bit word plus, for each operand, how its value becomes
bits:

- a register: name to number, placed in a field;
- an integer: range, stride and bias (for example width − 1), placed in one or
  more bit runs, possibly inverted;
- an address: a base (the instruction address, or its page), a scale, and bit
  runs.

Encoding checks the value against the operand's domain, places it, then reads
the field back into a value and compares it with the request. Any mismatch is
an error naming the operand. There is no other logic, and this interpreter is
the only producer of templated words: the generator and the proof call it too.

A form that needs any other kind of rule fails generation.

### 4. Generation

Input: the form list and the embedded spec. The search encoder supplies the
word for a base request; probing other values finds the bits each operand
moves. Generation fails on a bit the tables leave undecided, on operands that
interact, and on a value in a domain that no rule explains.

Output: Rust source checked into `fission-compiler`, with a header recording
the spec digests and the resolved default context words. The output depends
only on the declarations. The generator reads the embedded spec without the
cached runtime frontend (the `.sla` image may be cached, and is checked against
its pinned digest) and refuses a spec root override (`FISSION_SLEIGH_SPEC_DIR`,
`FISSION_RESOURCE_ROOT`), so neither a stale cache nor another `.pspec` can
shape the table.

### 5. Proof

For every request in the full product of a form's domains, with `word` the
interpreter's result:

1. the normal decoder reads it with length 4 and reads nothing past byte 4;
2. its text equals the plain rendering of the request, or a declared alias
   whose requirements the request meets;
3. its constructor tree equals the tree recorded for the value's region, and a
   representative request of each region gives the same bytes from the search
   encoder.

Text and constructors come from the same decode. Regions exist because special
values select other constructors: register 31 or 0, offset 0, and some link
registers (about 3–9 % of words in the forms measured; inferred from mismatch
counts, not inspected one by one).

A word that fails to decode, or reads as anything undeclared, fails the run.
Nothing narrows a domain automatically.

#### Addresses

`b`, `bl`, `cbz`, `cbnz`, `adrp`, `beq`, `bne`, `bltu` and `jal` print an
address. Enumeration runs at one address and covers every field value. Other
addresses rest on an argument, not on enumeration:

- the generator checks that the spec's expression is `inst_start + E` or
  `(inst_start & ~0xfff) + E` with `E` independent of the address;
- the run time computes `target − base(address)` with wrapping arithmetic and
  refuses unless the field reproduces that difference exactly;
- extreme fields are decoded at 0, 4, 0xffc, 0x1000, 2^31, 2^32, near 2^63 and
  near 2^64. (Near 2^63 the decoder's checked arithmetic returns an error.)

#### Against a second assembler

The proof is relative to the spec's disassembly. For boundary and random words
of every template, `llvm-mc` assembles the text the normal decoder printed, and
the bytes must equal the word. The only rewriting is for address operands, which
the tables print as absolute addresses and `llvm-mc` takes as offsets.

Comparing with `llvm-objdump` output instead would need a hand-written
expectation per form, because the two spell aliases differently (`cset` against
`csinc`, `mul` against `madd`, `cc` against `lo`). `llvm-mc` accepts the tables'
spellings: with LLVM 22.1.8, all 1,076 words of today's every-form fixtures
assembled back to the same bytes. If `llvm-mc` picks another encoding for some
word, the check fails and the case is examined; it is not skipped.

Today's test compares only mnemonics and skips when the tool is missing. In the
CI job below the tool is required. Neither check is a proof about hardware.

### 6. Cost and CI

Measured on the dev Mac, one thread: decoding a word and getting its text and
constructors from one pass takes 1.65–2.86 µs, with no decoder change. With the
domains of section 2 there are about 2.9 × 10^8 words (arithmetic over the
probed forms, not counted by a generator), `b`, `lui` and `jal` being the
largest. Extrapolated to a 4-vCPU runner: about 5–11 minutes with four
processes, plus perhaps 20–30 % for the text comparison. Threads sharing one
frontend scale poorly (1.4–2.2× at four), so the proof shards by process.
Nothing was timed on a runner.

Before the rest of the proof machinery is built, one real shard is timed on a
runner. That needs the branch pushed, so the builder asks the owner first. If
the whole proof cannot finish within about 30 minutes with a job matrix, this
design returns to the owner.

- **Every PR (cheap):** the header's digests and context match the current
  ones; each template is re-decoded at its domain edges and a fixed sample;
  every form the backends emit has a template; the byte fixtures are unchanged.
- **Path-filtered job that blocks merging,** when the decoder crates, the
  specs, the form list, the generator, the interpreter or the table change:
  regenerate and require an identical table, run the whole proof, run the
  second-assembler check.

### 7. Compiler changes

- The backends call templates. `backend/native/sleigh.rs` and its process-wide
  `Encoder` go away.
- An error still names the instruction, the operands and the address.
- A user's spec override no longer affects what the compiler emits. Under
  COMP-07 an override that changed the tables made encoding fail on the digest
  check, and one that changed only the default context (`.pspec`) could change
  the bytes.

## Approaches considered

| Approach | AArch64 object | Cold start | Cost |
|---|---|---|---|
| Tune the search | about 3–4 ms (estimate), at best about 3× | unchanged | No design change |
| **Templates, proven at generation** (chosen by the owner) | about 5 µs of encoding (arithmetic from a 71–82 ns prototype) | no spec load | No read-back at run time; a long proof job |
| Templates, one decode per instruction | about 0.2–0.3 ms (arithmetic) | spec load (about 12 ms) | Keeps a run-time check, weak for aliases |
| Learn templates in process at first use | — | 126 ms to derive 52 forms, more than a whole object today | Rejected |

## Decisions taken by the author

For the owner to check:

- The table is generated Rust source checked into `fission-compiler`; the
  interpreter and the proof live in `fission-sleigh`.
- Form domains are whole register classes and field ranges, narrowed only as
  section 2 says.
- The proof job blocks merging and runs only on the paths listed above.
- `llvm-mc` is required in that job.
- The compiler stops honouring spec overrides for emission.
- The speed target below.

## Done when

- The alias requests above are errors, and the all-language encoder sweep has
  no language worse than before.
- Golden objects and every-form fixtures are byte-identical; the native
  execution tests pass.
- The whole proof passes, and each gate has been seen to fail: a changed table
  bit, a wrong alias declaration, a changed spec digest.
- Warm object time and first compile in a fresh process are reported before and
  after for both targets. Target: a warm object within twice the hand
  encoders' time (AArch64 23 µs, RV64 60 µs), and no SLEIGH spec load during a
  compile.
- The sample sweep that `AGENTS.md` and the frozen M2 corpora require runs
  before the pull request.

## Results

Measured on 2026-12-30 with `quick-release` on the shared dev Mac (load about
19), compiling one small C function to an ELF object. The hand encoders' times
are those of *Intent*.

| Mean | Hand encoders | COMP-07 | Templates |
|---|---|---|---|
| AArch64 object | 11.5 µs | 6.9 ms | 22.5 µs (p50 19.5 µs) |
| RV64 object | 29.6 µs | 1.08 ms | 18.2 µs (p50 18.0 µs) |
| First compile in a process, AArch64 | not measured | 85.7 ms | 0.1 ms |
| First compile in a process, RV64 | not measured | 14.1 ms | 0.1 ms |

The tables hold 57 AArch64 and 38 RV64I forms. The proof covers 289,418,403
words in 32 shards, and 292 more across the address space; `llvm-mc` 22.1.8
assembled 25,151 printed instructions to the same words. CI splits the proof
over two `ubuntu-24.04` runners: in run 52691149595 each half passed in 255 s of
tests (about 7 minutes a job, with the build), the tables were what generation
writes, and `llvm-mc` 18.1.3 agreed.

Decompiler output is unchanged: the FreshBench m2-go (208 rows) and m2-c (1,448
rows) sample sweeps gave identical output on every row at the merge base
`79bebebcb` and at `10e9559c5`. The encoder sweep over every language is no
worse in any language than before the templates.

## Limits

- "Proof" means exhaustive over words at one address, relative to the spec and
  this decoder. It is not a proof about hardware or about every address.
- Fixed-width ISAs only.
- A new form needs generation and a proof run before the compiler can emit it.

## Left to the builder

Module layout, how the table is written in Rust, how shards are started, the
probing strategy, how regions are discovered, and test organization under
ADR 0029.

## Amendments

Found while writing the implementation plan. Where they differ from the text
above, they replace it.

1. **The search encoder accepts by text (section 1).** `add x1, sp, xzr` and
   `ubfx x0, xzr, #0, #8` are refused today although the normal decoder prints
   exactly the request: other constructors read the same text. Such a reading
   is accepted, but only when no other candidate is, so every byte returned
   today is returned unchanged. A declared alias is accepted as listed aliases
   are today.
2. **A third narrowing (section 2).** A value whose request another form
   already covers is excluded: `mov x9, #0, LSL #16` and the two higher
   halfwords all read `mov x9, #0x0`, so those forms start at h = 1.
3. **An integer domain is a list of ranges** (sections 2 and 3): `sbfx` widths
   skip 8, 16 and 32, which read as `sxtb`, `sxth` and `sxtw`.
4. **A condition across operands makes separate forms** (section 2): `add` and
   `sub` with an `sp` source are their own forms. The count is 57 AArch64 and
   38 RV64 forms.
5. **A region's constructors are those the normal decoder binds** (section 5),
   which do not list replaced wrappers. That keeps "no decoder change"; the
   decoder gains one read-only entry point that reports them with the text and
   how far it read.
6. **The generator and the proof are library code in `fission-sleigh`, run as
   ignored tests in `fission-compiler`**, which owns the form lists.
7. **`llvm-mc` in CI is 18.1.3.** The 1,076-word evidence in section 5 is from
   22.1.8; the first CI run is the evidence for 18.1.3.

Added while implementing:

8. **Numbers make regions too** (section 5; the owner's decision, 2026-12-30):
   a number that binds other constructors than most values of its operand, such
   as the width 1 of `sbfx`, has a region of its own.
9. **A region is held to one representative** (section 5; the builder's call):
   the constructors recorded for it are those of a fixed tuple, not of the first
   word a shard meets.
10. **`lsb` is 0 for another reason** (section 2): `lsb` other than 0 in `sbfx`
    or `ubfx` is not another instruction. The `imms` field holds
    `lsb + width - 1`, one field for two operands, which a per-operand template
    cannot express.
