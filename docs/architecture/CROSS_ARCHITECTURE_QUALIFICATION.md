# Cross-Architecture Qualification Program (CAQP)

CAQP is an evidence and reporting program for Fission's SLEIGH-backed
architectures. It does not add a second lifter or a second test framework. It
extends the assets and probes Fission already maintains into one explicit
per-entry qualification statement:

- which capability was checked (decode, lift, decompile, execution,
  verification, or matrix qualification);
- which command, fixture, or oracle produced the result;
- which results are mechanical evidence and which come from an independent
  oracle;
- what is skipped, refused, or still marked `xfail`.

The program is deliberately conservative. Decoding, lifting, decompiling, and
running a fixture are different claims, and none of them proves a later claim.
Ghidra output, Unlace expectations, and FreshBench scores are not correctness
oracles (ADR 0017, ADR 0019). The primary product priority remains x86/x86-64
source-semantic correctness; non-mainstream architectures still use the same
owner rules and evidence rules as the main pipeline.

## Existing assets

CAQP treats these checked-in sources as canonical. A report should read them
rather than keep a parallel list of architectures or fixtures.

| Asset | Role in CAQP |
|---|---|
| [`crates/fission-sleigh/fixtures/unlace_processors/rows.json`](https://github.com/fission-systems/Fission/blob/main/crates/fission-sleigh/fixtures/unlace_processors/rows.json) | Raw-image smoke rows: mapped function address, language, entry, optional `emulate` intent, and `xfail` markers. Each row is a qualification case. |
| [`crates/fission-sleigh/fixtures/unlace_processors/README.md`](https://github.com/fission-systems/Fission/blob/main/crates/fission-sleigh/fixtures/unlace_processors/README.md) | Provenance, fixture rules, and the three existing row checks (a), (b), and (c). |
| [`crates/fission-sleigh/specs/ghidra_language_manifest.json`](https://github.com/fission-systems/Fission/blob/main/crates/fission-sleigh/specs/ghidra_language_manifest.json) | Language/entry inventory (`.slaspec` / `.sla`, variants, processors). |
| [`crates/fission-sleigh/specs/compiled.sha256`](https://github.com/fission-systems/Fission/blob/main/crates/fission-sleigh/specs/compiled.sha256) | Pinned digest of each compiled `.sla` element stream. |
| [`crates/fission-sleigh/specs/executable-imported-entries.txt`](https://github.com/fission-systems/Fission/blob/main/crates/fission-sleigh/specs/executable-imported-entries.txt) | Per-entry production promotion list for imported processors, each line naming its execution-oracle test. |
| [`crates/fission-emulator/tests/integration/imported_elf_oracles.rs`](https://github.com/fission-systems/Fission/blob/main/crates/fission-emulator/tests/integration/imported_elf_oracles.rs) | Execution-oracle regression suite referenced by the promotion list. |
| `fission_cli` (`info`, `disasm`, `raw-pcode`, `decomp`, `call`, `verify`) | Observable CLI contract and probes; `raw-pcode` shows lifted p-code before the midend, and `verify` reports per-tier verdicts with run counts. |
| `cargo nextest run -p fission-slacomp`, `-p fission-sleigh-specs` | Spec compilation and pinned-digest checks. |

The existing row checks map directly to CAQP levels:

- `fission-sleigh` `runtime::unlace_processor_smoke_tests`: decode/lift plus
  rejection of `unimpl` constructors on reachable instructions (row check (a)).
- `fission-cli` `unlace_processor_smoke_cli::decomp_shard_*`: `decomp --json`
  envelope check for executable candidates and refusal of compile-only ids
  (row check (b)).
- `fission-cli` `unlace_processor_smoke_cli::emulated_rows_match_their_documented_intent`:
  `call` matches a fixture's documented intent (row check (c)). This is
  mechanical evidence only and promotes nothing.

## Qualification profiles

Profiles keep unlike execution models from being scored as if they were the
same ISA class. A profile changes the oracle and matrix requirements, not the
honesty rule: a pass in one profile never counts as a pass in another.

| Profile | Scope | Matrix requirements | Primary oracle expectations |
|---|---|---|---|
| `cpu` (default) | General-purpose CPU, MCU, and DSP instruction sets and raw firmware targets | ISA/variant × ABI/cspec × endian × address width/word size × optimization level × fixture provenance | External CPU execution/reference simulator or ISA manual vectors; entry promotion requires L5 |
| `gpu` | GPU/shader and accelerator targets: seeded with `AMDGPU`, `RadeonF32`, `VideoCore4` | Same axes; kernel/shader entry conventions and memory model are profile-specific; workgroup/device state replaces ordinary process state when applicable | Device/reference compiler/runtime or validated shader ISA model; define what cannot be executed outside the device and never present a manual-only result as execution |
| `vm-bytecode` | Bytecode and virtual-machine targets: seeded with `Wasm`, `EVM`, `CIL`, `CPython`, `Lua`, `JavaCard`, `MULTOS`, `V8Ignition`, `eBPF`, `sBPF`, `CHIP8`, `EBC` | Same axes plus VM/version variant and host-boundary model | Reference interpreter/VM or normative bytecode semantics; host-interaction effects and unsupported runtime services must be named |

Profile membership is an explicit input to the matrix report. New processors
must be assigned to a profile in the report, not inferred from the processor
name. A GPU or VM result is reported in its own rows and totals and is never
folded into the CPU qualification total.

## Evidence levels L0–L7

These levels are CAQP evidence levels. They are not the L0–L3 CI/release gate
names in [`CI_RELEASE_GATES.md`](../CI_RELEASE_GATES.md). A row's highest
satisfied level requires every lower level to pass as well.

| Level | Capability | Evidence / probe | Pass rule | What it does not prove |
|---|---|---|---|---|
| L0 | Registered | Language/entry in `ghidra_language_manifest.json` and a row mapping or recorded skip; `fission-slacomp` and `fission-sleigh-specs`; loader/relocation evidence recorded separately from decode evidence | Spec compiles, digest matches `compiled.sha256`, entry has an explicit row/profile status, and the loader record names the format, mapped entry, relocation outcome, and test/command | Nothing about decoding or semantics; loader/relocation evidence is not inferred from a successful decode |
| L1 | Decode | `fission_cli disasm --language <id> --base <base> <image> --addr <addr>`; row check (a) decode portion | Every reachable target instruction decodes; no `DecodeNoMatch` or out-of-range probe error | Operands, p-code semantics, or control flow correctness |
| L2 | Lift | `fission_cli raw-pcode`; row check (a) lift portion | P-code lifts for reachable instructions without unsupported templates; no reachable instruction selects an `unimpl` constructor; flow kind and references agree with the decoded flow | That the p-code is architecturally correct |
| L3 | Decompile | `fission_cli decomp --json`; row check (b) | For an `executable_candidate`, `ok` with non-empty code; for a compile-only id, refusal as not lift-ready | Semantic equivalence, readability, or presentation quality |
| L4 | Mechanical fixture execution | `fission_cli call` on a row's `emulate` cases; row check (c) | Every documented case returns the declared value; a row with no `emulate` cases is `na`, never an L4 pass | Independent correctness; this is another project's stated intent and is not an oracle |
| L5 | Independent behavior oracle | An execution/reference oracle test (for example `imported_elf_oracles.rs`, `QEMU`, `Unicorn`, a reference simulator, or hand-checked ISA manual vectors); promotion line in `executable-imported-entries.txt` | Oracle registers/flags/memory match for the recorded cases; the entry is promoted only with its own oracle line | Decompiler output correctness. L5 is per-entry for the recorded oracle cases; a promotion line does not make every fixture or row in that entry L5-passing |
| L6 | Decompiler semantic verification | `fission_cli verify --tier concrete`, `--tier ground-truth`, or `--tier symbolic`; record verdict, checked counts/denominators, seed, and tier | The chosen tier reports `Equivalent` with a non-zero checked denominator and no unresolved `Diverged`; report `Inconclusive`/`Unsupported` explicitly instead of counting as pass | Absence of all bugs; the `ground-truth` tier executes machine code in Fission's emulator, so it complements but does not replace L5 |
| L7 | Matrix qualification | A CAQP matrix report generated from the canonical assets plus L1–L6 probe results | All required cells for the profile reach their target levels; no unresolved `xfail` in the cell; outputs are deterministic; commands, artifacts, and remaining limitations are recorded | A single row, fixture, or profile's result never implies another profile's L7 |

`xfail` is an open failure at its level: it must keep failing until the owner
fix is landed and the marker is removed. `skip` records why a row is outside
the matrix and is never counted as coverage. `refused` for a compile-only id
is the required L3 gate behavior, not a decompilation pass. `na` means the
level has no applicable evidence for that row (for example L4 without an
`emulate` case); L5 remains `unknown` unless the specific row/case has an
oracle record, even when the entry is promoted for another oracle case.

## Combination matrix

A matrix cell is the intersection of the profile and coverage axes:

- **profile**: `cpu`, `gpu`, `vm-bytecode`, or a new explicit profile;
- **ISA/language**: language id (`processor:endian:size:variant`) and entry
  (`processor/entry`);
- **ABI/cspec**: compiler spec or calling convention when the language has one;
  otherwise `default` or `na`;
- **endianness** and **address width / word size**: from the language id and
  the compiled SLA default space (word-addressed targets need the word size
  recorded separately);
- **compiler/toolchain**: compiler name and version (and target triple when
  applicable), or `hand-assembled`/`manual-listing` when no compiler produced
  the bytes;
- **binary format**: `raw`, `ELF`, `PE`, `Mach-O`, or another loader format;
- **optimization level**: `O0`, `O1`, `O2`, `O3`, `Os`, `Oz`, or `na` for
  hand-assembled/raw manual fixtures and source-free images;
- **fixture provenance**: `manual-listing`, `hand-assembled`, `tool-built`,
  `compiled-source`, or another recorded source;
- **loader/relocation record**: format, image base/entry, relocation handling
  and the independent loader test or command; recorded separately from L1/L2
  decode evidence.

Each matrix row should have the following logical record (a generator can emit
one JSON object per row):

```json
{
  "profile": "cpu",
  "language": "StarCore:LE:32:SC140",
  "entry": "StarCore/sc140",
  "processor": "StarCore",
  "endian": "LE",
  "address_bits": 32,
  "word_size": 2,
  "abi": "default",
  "compiler": "hand-assembled",
  "format": "raw",
  "opt_level": "na",
  "provenance": "manual-listing",
  "loader": {
    "evidence": ["raw loader integration test"],
    "relocations": "na"
  },
  "row_id": "starcore_call_decompiles",
  "level": 3,
  "verdict": "pass",
  "evidence": ["rows", "check(a)", "check(b)"],
  "xfail": null,
  "not_run": ["L4: no emulate case", "L5: no per-case oracle", "L6: verify not run"]
}
```

The example's highest supported level is L3: `rows` plus checks (a) and
(b) prove decode/lift and decompile-envelope success, not L4–L6. A record
claiming L6 must include `fission_cli verify` output (tier, verdict, checked
counts/denominators, seed), and a row claiming L5 must name its oracle case;
an entry-level propagation line in `executable-imported-entries.txt` does not
upgrade unrelated rows to L5.

Cell verdicts are `pass`, `fail`, `xfail`, `skip`, `refused`, `na`, or
`unknown`. A cell is only `pass` at a level when every required row in it passes
that level and all lower levels. A missing axis value is `unknown`, not pass.
The report should include totals by profile and by level so a passing row cannot
be mistaken for a qualified architecture.

## Loader and relocation evidence

Loader behavior is a separate evidence surface from SLEIGH decode/lift. A
matrix record must name:

- the loaded format (`raw`, `ELF`, `PE`, `Mach-O`, etc.) and image base/entry;
- the loader test or command that maps the image (for example the loader
  crate's format tests, an ELF/PE fixture test, or a CLI `info` record);
- whether relocations were applied, skipped, or not applicable, and the
  evidence for that outcome.

A successful decode at an address never substitutes for this record: a raw
image can decode without loader mapping tests, and a relocated ELF can decode
at the wrong address if relocation/mapping evidence is missing.

## Intake and promotion workflow

1. **Reproduce the failure.** Use a checked-in row/fixture or a real-binary
   command; record the exact language, base, address, command, and observed
   error. Keep the test independent of function names, addresses, or benchmark
   rows.
2. **Fix the owner.** Decode/context defects belong in `fission-sleigh` or
   `fission-emulator`; control-flow target facts in `fission-pcode-ir` or
   `fission-pcode`; spec defects in the SLEIGH module with a recorded re-apply
   patch and updated digest. Do not paper over a decode/CFG defect in the
   printer or CLI.
3. **Pin the regression.** Add a test that fails for the stated reason without
   the fix (or remove the row's `xfail` marker only after the independent
   check passes). Keep unrelated `xfail` markers untouched.
4. **Re-run the row checks.** Run `fission-sleigh` smoke checks, the matching
   `fission-cli` decomp/emulate checks, and the touched crate tests. Report
   commands, actual results, and checks not run.
5. **Promote an executable entry only with L5 evidence.** Add or update the
   oracle test in `imported_elf_oracles.rs`, then add the per-entry line to
   `executable-imported-entries.txt` and regenerate the manifest when needed.
   A row's mechanical `emulate` intent or a passing decompile is not enough.
6. **Verify before claiming correctness.** Use `fission_cli verify` with the
   recorded tier and run counts when the claim is about decompiled semantics;
   label `Inconclusive`/`Unsupported`/`Diverged` results and emulator gaps as
   limitations.
7. **Close the matrix cell.** Update the profile/level totals, record any
   `na`/`skip`/`not_run` fields, and only then claim L7 for that cell/profile.

## Baseline snapshot (2026-12-17)

This is an inventory snapshot of the current canonical files, not an L7 claim
and not a release qualification. The counts are reproducible from `rows.json`,
`executable-imported-entries.txt`, and the language manifest. The static
`python3 -m caqp report` run records L0 registration plus xfail/skip markers;
L1–L6 stay `unknown` until the existing checks are executed or evidence is
supplied, and loader evidence remains explicitly missing until recorded.

Raw-image row inventory (`rows.json`):

| Item | Count |
|---|---:|
| Total rows | 448 |
| Mapped to a Fission language | 304 |
| Skipped: container row, not a raw image | 100 |
| Skipped: no SLEIGH language in Fission | 26 |
| Skipped: TMS320C28 excluded by licence | 18 |
| Rows with remaining `xfail` markers | 15 (decode: 15, decomp: 10 on those rows) |
| Rows with `emulate` cases | 4 |

Mapped rows by profile (the profile split is the explicit seed above):

| Profile | Rows | Languages | Endian | Address width (rows) | Executable-entry lines |
|---|---:|---:|---|---|---:|
| `cpu` | 237 | 88 | BE 53 / LE 184 | 16: 63, 24: 13, 32: 108, 64: 53 | 215 |
| `gpu` | 42 | 9 | LE 42 | 64: 42 | 12 |
| `vm-bytecode` | 25 | 10 | BE 9 / LE 16 | 16: 5, 32: 18, 64: 2 | 17 |

`executable-imported-entries.txt` has 244 non-comment per-entry promotion
lines across 138 processors. Those lines record L5 execution-oracle promotion; they are not
blanket L7 qualification of the processor or profile. The remaining row
`xfail`s are outside the P0 set addressed by the current follow-up (x86,
PowerPC64LE Power10 prefixed forms, and MIPS R6 MSA); they stay visible as open
failures until their owner fixes land.

## Commands used by the program

```bash
cargo nextest run -p fission-slacomp
cargo nextest run -p fission-sleigh-specs
cargo nextest run -p fission-sleigh --lib unlace_processor_smoke
cargo nextest run -p fission-cli --test integration unlace_processor_smoke
cargo nextest run -p fission-emulator --test integration imported_elf_oracles
fission_cli --language <id> --base <base> disasm <image> --addr <addr>
fission_cli --language <id> --base <base> raw-pcode <image> --addr <addr>
fission_cli --language <id> --base <base> decomp <image> --addr <addr> --json
fission_cli verify <binary> --addr <addr> --tier ground-truth --json
```

The CAQP automation lives in `scripts/qualification/` and reuses these
existing checks rather than implementing a second test framework:

```bash
PYTHONPATH=scripts/qualification python3 -m caqp inventory
PYTHONPATH=scripts/qualification python3 -m caqp plan
PYTHONPATH=scripts/qualification python3 -m caqp report \
  --json /tmp/caqp.json --markdown /tmp/caqp.md
# optional: execute the existing checks and record their row/entry evidence
PYTHONPATH=scripts/qualification python3 -m caqp report --execute \
  --evidence-out /tmp/caqp-evidence.jsonl
python3 -m unittest discover -s scripts/qualification/tests -p 'test_*.py'
```

These are the existing probes; CAQP does not introduce a second semantic
oracle or treat benchmark metrics as qualification evidence.
