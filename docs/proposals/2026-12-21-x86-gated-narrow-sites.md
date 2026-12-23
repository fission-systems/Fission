# Decompiler Change Proposal: key the narrow x86 sites on x86 explicitly

Tracking: #2753 (zero x86 fallback, plan 1 task 7). Plan:
`docs/superpowers/plans/2026-12-21-multi-arch-no-x86-fallback-decompiler.md`.

## 1. Baseline Row Anchor

- Binary: no shipped fixture reaches these sites on a non-x86 target; each is latent. The
  anchors are synthetic: a MIPS function whose UNIQUE temporary sits at the x86 lifter's
  register base, an ARM32 call to a symbol named `__chkstk`, and an ARM64/ARM PE. The x86
  anchors are the PE fixtures in `crates/fission-fuzz/fixtures/` and
  `crates/fission-emulator/fixtures/` (x86-64 and i686).
- Function: any function on those targets.
- Corpus row or benchmark command: `fission_cli info <pe>`, `fission_cli decomp <elf|pe> --all`,
  `freshbench sample run`.
- Current output summary: five sites took x86 facts for every target.
  - Registers in the UNIQUE space: the x86 lifter places registers at `X86_REG_BASE`
    (`0xA860_0000`) in the UNIQUE space, and twelve builder sites plus the primary-return
    predicate named any UNIQUE varnode there `rax`/`esp`/... whatever the convention. On MIPS a
    temporary at that offset printed as `undefined esp; return esp;`
    (`unique_space_temp_is_not_named_as_x86_register_on_mips`, before the fix).
  - Alloca probe (`builder/entry_analysis.rs`): the `_alloca_probe` call fixup ran on every
    32-bit target (`if options.is_64bit { return }`), read the probe size from register offset 0
    as `eax`, and fell back to the x86 Windows names `_chkstk`/`_alloca_probe*` whenever the cspec
    listed none, which is every non-x86 cspec.
  - PDB registers (`loader/pdb_registers.rs`): CodeView register numbers were decoded with the
    AMD64 table for any 64-bit PE and the i386 table for any 32-bit one. CodeView numbers
    registers per machine, so an ARM64 PE's register-located symbols took AMD64 names.
  - PE target labels (`ir/options.rs`, `TargetProfile::from_format`): any 64-bit PE was
    `PeX64Auto` and worker-eligible, any 32-bit PE `PeX86PreviewOnly` with the PE x86
    structuring budget, ARM64 and ARM PE included.
  - `CallingConvention::default()` was `WindowsX64`: a value built without a convention got the
    Windows x64 ABI.
- Semantic cases passed / total: unchanged (section 5).
- Failure category: x86 fallback (architecture data assumed to be x86).

## 2. Owner Proof

- [ ] SLEIGH/raw p-code:
- [x] Builder/materialize: the UNIQUE-space register names go through the register namer, which
  answers only under an x86 convention; the alloca probe is keyed on `X86_32`.
- [ ] Normalize:
- [ ] Structuring:
- [ ] Type/data recovery:
- [ ] Printer:
- [x] Other owners: `fission-core` (`CallingConvention::is_x86`, the default), `fission-cspec`
  (the namer), `fission-midend-core` (`TargetProfile`), `fission-loader` (PDB register decoding).

Evidence:

```text
builder (before):   crate::arch::x86::unique_x86_register_name(vn.offset, vn.size)   // 12 sites, no convention check
register_model.rs:  hw_name_cow already checked `matches!(self.abi, WindowsX64 | SystemVAmd64 | X86_32)`;
                    is_primary_return_register did not
entry_analysis.rs:  if options.is_64bit { return HashSet::default(); }
                    probe_size = (!options.is_64bit && Call && ...)
                    cspec_alloca_probe_targets.is_empty() => FALLBACK_CHKSTK32_TARGETS
pdb_registers.rs:   let table = if is_64bit { REG_AMD64 } else { REG_X86 };
options.rs:         (true, FormatFamily::Pe, 64) => AdmissionClass::PeX64Auto,
calling_convention: #[default] WindowsX64,
```

## 3. Generality / Invariant Proof

Generalized rule:

```text
1. x86 facts are x86 facts: the x86 lifter's UNIQUE-space registers, the i386 alloca probe,
   the CodeView i386/AMD64 numberings and the PE x86 admission classes apply when the target
   is x86, and are "no fact" otherwise.
2. "Is x86" is one predicate, `CallingConvention::is_x86` (WindowsX64 | SystemVAmd64 | X86_32);
   the loader, which has no convention yet, reads the Ghidra language (`x86:` prefix).
3. A value built without a convention has none: `CallingConvention::default()` is `Generic`.
```

ISA-agnostic check ([ADR 0009](../adr/0009-isa-agnostic-semantic-rules.md)):

- [x] No new per-ISA list; the x86 conventions are named once, in `is_x86`.
- [x] The builder reaches the x86 names only through the namer
  (`x86_unique_register_name`, `is_x86_unique_stack_pointer`, `is_x86_unique_frame_pointer`).
- [x] Synthetic tests state each shape without a compiler tuple or function name.

Comparable coverage:

- Similar shape 1: the same UNIQUE varnode under `X86_32` (still `eax`, a return register) and
  `Mips32` (neither).
- Similar shape 2: an `__chkstk` call on i386 PE (still a probe) and on ARM32 (none).
- Similar shape 3: x86-64/i686 PE (still `PeX64Auto`/`PeX86PreviewOnly`, still decoded with the
  AMD64/i386 tables) and ARM64/ARM PE (`GenericPreviewOnly`, no register names).

## 4. Risk And Ownership Check

- Existing pass/owner that might already own this behavior: each site is changed in place.
- Shared analysis/substrate candidate:
  - [ ] CFG / dominance / postdominance fact
  - [ ] Def-use / reaching-definition fact
  - [x] Type constraint / calling-convention fact
  - [ ] Memory alias / stack-slot fact
  - [ ] P-code semantic contract
  - [ ] None; owner-local rule is justified
- New pass/helper/metric: `CallingConvention::is_x86`; three `RegisterNamer` methods;
  `pdb_registers::CodeViewRegisters` with `for_language`; a fourth `TargetProfile::from_format`
  argument, `is_x86_language`. No pass, no metric.
- New or changed owner-to-owner dependency:
  - [x] None.
- Telemetry impact: none.
- Known cases that must not change: every x86 and x86-64 path. Production options always carry a
  convention (`from_loaded_binary`), so the new default reaches only values built in code.
- Test fallout of the default: 101 unit tests built x86-64 PE options with
  `calling_convention: Default::default()` (or `MlilPreviewOptions::default()`) and relied on it
  being `WindowsX64`; their helpers now name `WindowsX64`. Two routing tests build a PE binary with
  no language; they now name `x86:LE:64:default`/`x86:LE:32:default`.
- `TargetProfile::from_options` reads the convention, not `language_id`: options built in code
  (tests, worker requests) leave the language unset but always carry a convention.
- `MlilPreviewOptions` deserializes a missing `calling_convention` as `Generic` now; the worker
  protocol always writes the field.

Known limits, left for later work:

- An ARM64/ARM PE's PDB loses register-located symbol names rather than gaining correct ones;
  CodeView's ARM64 and ARM numberings are not carried yet.
- The alloca probe's frame-size read stays an i386 Windows fact (the size register is `eax`). A
  cspec that names a probe for another processor still has its calls matched by name
  (`alloca_probe_fixup_call_addresses`, which only the stack-pointer walk reads), but its frame
  size is not read.

## 5. Validation Matrix

- [x] Targeted invariant test:
  - Command: `cargo nextest run -p fission-pcode -p fission-midend-core -p fission-loader -p fission-core -E 'test(/alloca_probe_is|unique_space_temp_is_not|arm64_pe|arm32_pe|x86_64_pe_is_still|the_default_convention_is_generic|only_the_three_x86_conventions/)'`.
  - Expected signal: all pass. With the five fixes reverted (the `is_64bit` gate, the
    unconditional fallback list, the unkeyed namer methods, `||` for `&&` in the PE class, an
    x86 numbering for every language, `#[default] WindowsX64`), seven fail:
    `alloca_probe_is_not_assumed_on_arm32`, `unique_space_temp_is_not_named_as_x86_register_on_mips`,
    `unique_space_temp_is_not_a_return_register_on_mips`, `arm64_pe_is_not_pe_x64_auto`,
    `arm32_pe_is_not_pe_x86_preview_only`, `arm64_pe_pdb_registers_are_not_decoded_as_amd64`,
    `the_default_convention_is_generic`; the x86 controls `alloca_probe_is_found_on_x86_32` and
    `x86_64_pe_is_still_pe_x64_auto` pass both ways.
- [x] Crate-level gate (MEASURED): `cargo nextest run -p fission-pcode` 1994 passed (after the
  helper edits); `-p fission-midend-normalize -p fission-midend-prehir -p fission-midend-core
  -p fission-midend-structuring -p fission-presentation -p fission-decompiler -p fission-loader
  -p fission-core -p fission-cspec` 2974 passed (after the routing-test edit), 3 skipped.
- [x] Focused rows (MEASURED, `decomp --all`, task 6's CLI against this change): all 32
  `multi_arch_{calls,core}_*_o2.elf` fixtures byte-identical; the 14 PE fixtures (x86-64 and
  i686) give byte-identical `info` and `decomp --all`.
- [x] Verify (MEASURED, all manifest fixtures, macOS, `verify_gate.py run` + `delta` against
  task 6's CLI): no per-function change across 912 tier results; `check`: no new divergence,
  all 52 baseline entries reproduce.
- [x] Smoke or automation sample (MEASURED, FreshBench sample set, 910 rows, task 6's CLI against
  this change): output changed on 0 of 910 functions; 0 regressed, 0 improved.
