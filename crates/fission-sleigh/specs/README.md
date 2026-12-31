# SLEIGH Specs Snapshot

This directory is the canonical checked-in SLEIGH spec source for Fission
([ADR 0022](../../../docs/adr/0022-one-binary-embedded-resources.md)). See
[`docs/SLEIGH_SPECS.md`](../../../docs/SLEIGH_SPECS.md) for the workflow guide on
writing, adapting, verifying, and changing SLEIGH processor modules. It is also the
`fission-sleigh-specs` crate (`Cargo.toml`, `build.rs`, `src/`), which compiles the
source into `fission_cli`.

- Specs: `languages/<Processor>/` (`.slaspec`, `.sinc`, `.cspec`, `.pspec`, `.ldefs`, ...)
- Manifest: `ghidra_language_manifest.json`
- Element-stream digests: `compiled.sha256` (see *Changing a spec*)
- Integrity manifest: `MANIFEST.sha256.json` (source provenance of every file)

There are no compiled `.sla` files here. They were Ghidra 12.2 Java-compiler snapshots
(release `ghidra_12.2_PUBLIC_20261016`, plus the local recompiles below) until Fission's own
compiler, `crates/fission-slacomp`, reproduced all 137 of them byte for byte (#1199); their
element-stream digests are pinned in `compiled.sha256`.

## Additional processors from Unlace

This snapshot adds 244 entry specs across 138 processor directories from
[`coleleavitt/unlace`](https://github.com/coleleavitt/unlace), commit
`d508b6c0c2fc5419b73e4b12c302378ce6160b34` (2026-12-04). Their source files and all
includes/processor metadata are under `languages/`; per-processor licenses and the filtered
upstream attributions are embedded under `crates/fission-resources/data/licenses/sleigh/unlace/`.

Before import, Fission's compiler built 254 of the 297 candidate entries; Unlace's separate
SLEIGH compiler built the same 254, and all 254 uncompressed element streams matched byte for
byte. The 43 entries Fission could not compile are omitted. H8's ten matching entries are also
omitted because that package is licensed under WTFPL. This compiler agreement pins reproducible
compiler output; it does not establish that an instruction's p-code matches hardware. An
imported entry is therefore `registered_compile_only` unless a committed execution oracle runs
its language.

Two policy files decide it, and manifest generation writes `runtime_status` from them
(`fission_sleigh_specs::is_executable_entry`):

- `compile-only-processors.txt`: imported processors none of whose entries has an oracle.
- `executable-imported-entries.txt`: the entries, as `<processor>/<entry_id>`, that an oracle in
  `crates/fission-emulator/tests/integration/imported_elf_oracles.rs` runs, each with its test.
  Promotion is per entry: the other entries of a listed processor stay compile-only. 244 entries
  across 138 processors are listed (see the file for the exact rows); the manifest has 394
  `executable_candidate` and 0 `registered_compile_only` entries. Some promoted entries have no
  loader opinion path and are reached only by naming the language explicitly (for example Alpha
  NT/VMS siblings, AMDGPU wave64 variants, PRU revisions V0-V3, xCORE XS1/XS2, and several raw
  bytecode/firmware targets).
- xCORE variants: `xCORE/xcore.opinion` keys on `e_machine` alone (203, or the pre-registration
  0xB49E) and selects XS3 for every xCORE ELF. XS1 and XS2 are executable entries now, but are
  selected only when the language is named explicitly; auto-selected XS1 or XS2 firmware is
  decoded and run as XS3. XS3 extends the XS2 ISA (`xcore.ldefs`); an instruction an older core
  encodes differently is not detected.
- AMDGPU variants: `AMDGPU/amdgpu.opinion` maps each listed `EF_AMDGPU_MACH` (low byte of
  `e_flags`) to its family and has no fallback, so MACH 0 or an unlisted value selects nothing.
  GFX9, GFX90A, GFX942, GFX10, GFX11 and GFX12 are executable entries (the GFX12 entry also takes
  gfx1250/gfx1251, MACH 0x49/0x5a). A GFX10 ELF always selects `GFX10` (wave32), never
  `GFX10-W64`: `e_flags` does not record the wave size (LLVM's `ELF.h` defines no wave-size bit
  in it), so a wave64 kernel is decoded and run as wave32 unless the W64 language is named
  explicitly.
- Local ELF opinions: `AMDGPU`, `ARC`, `Blackfin`, `CSKY` and `M32R` have no opinion in the
  Unlace snapshot; Fission wrote them. `e_machine` values come from binutils
  `include/elf/common.h`, `EF_AMDGPU_MACH` values from LLVM
  `llvm/include/llvm/BinaryFormat/ELF.h`, and the C-SKY `e_flags` fields (`CSKY_ABI_*`,
  `CSKY_ARCH_*`) from binutils `include/opcode/csky.h`, which is GPL and was read for those
  constant values only. Each file's `source_path` in `MANIFEST.sha256.json` pins the revision.
- ELF32 containers of 16-bit languages: only RL78 (`EM_RL78`) retries an ELFCLASS32 selection
  with 16-bit language facts. The other 16-bit processors whose Ghidra opinions name ELF32
  (AVR8, HC12/HCS12, HC05/HCS08, MSP430/MSP430X, M8C, CR16C) stay unselected: their opinions
  pick a default variant without reading the `e_flags` that tell variants apart.
- CSKY variants: `CSKY/csky.opinion` reads the ABI nibble (bits 31..28) and the CPU bits. ABIv1
  (`0x1`) selects v1; ck860 and ck810v select their own entries; any other `e_flags`, including an
  ABI nibble of 0, falls back to v2, so such an ELF runs as ABIv2 (little-endian only).
- PRU variants: TI and GNU PRU ELFs carry no core revision, so `PRU/pru.opinion` selects v4 for
  every PRU ELF; V0-V3 firmware is decoded as v4 unless its language is named explicitly (V4 is
  V3 plus the two TSEN words, reserved on V3).

To promote an entry, commit an oracle that runs its language, list the entry, regenerate the
manifest, and give the emulator an `ArchInfo` for it (a test checks every listed entry has both).
Compile-only limits runtime selection and execution, not distribution: every file under
`languages/`, compile-only processors included, is packed into the binary.

How the runtime gets a language:

1. The spec root is `FISSION_SLEIGH_SPEC_DIR`, else a `sleigh-specs/` under an explicit
   `--resource-root` / `FISSION_RESOURCE_ROOT`, else this tree as embedded in the binary:
   `build.rs` packs `languages/`, `ghidra_language_manifest.json` and `compiled.sha256` into
   one zstd archive (about 1.2 MB), and the first run unpacks it to
   `<cache>/sleigh-specs/<id>`; each process checks the unpacked files against the archive
   before using them and unpacks again if they differ. An installed bundle's `sleigh-specs/`
   is not used.
2. `fission-sleigh` compiles `languages/<arch>/<entry>.slaspec` with `fission-slacomp` on
   first use, checks the element stream against `compiled.sha256` as compiled into the binary
   (`include_str!`, not the spec root's copy), refuses it on a mismatch, and caches the image
   under `<cache>/sla/<source key>/`. A cached image is checked when it is resolved (once
   per process) and recompiled if it differs; the checked bytes are what is parsed, and the
   file is not read again. A root's `compiled/` directory (a bundle built before ADR 0022)
   is ignored. An entry with no digest (`Toy/`) has no compiled form. Only the `.sla` is
   pinned: an explicit override root's `.pspec`, `.cspec`, `.ldefs` and `.opinion` are used
   as given.
3. Files under `languages/` and the two top-level manifests are `-text` in `.gitattributes`,
   so a Windows checkout keeps them byte for byte.

Production lift uses those `.sla` images' ConstructTpl overlay; slaspec-only lift is not
supported. Vendor Ghidra installs are not required at runtime.

## Changing a spec: the digest manifest

`compiled.sha256` pins the SHA-256 of each entry's packed element stream: the bytes of a
compiled `<entry>.sla` after its `sla\x04` header, inflated. Compression is not covered. The
digests were recorded from the `.sla` files Ghidra's Java compiler built, not from Fission's
compiler. `cargo nextest run -p fission-slacomp` compiles every `languages/<entry>.slaspec` and
fails on any entry whose stream digest differs, printing the produced digest next to the
pinned one. The manifest lists exactly the non-`Toy/` sources. Existing production entries retain
their Ghidra-built reference digests; imported compile-only entries use digests agreed by the two
compilers above. The runtime refuses to lift from a compile that does not match its digest, and
compile-only entries cannot be selected for execution.

A line changes only with the source edit that causes it, in the same commit, and only this way:

1. The parent commit passes the test: on the unchanged source the compiler reproduces the
   current digest. This shows the compiler, not the edit, did not move.
2. Edit the source and run the test. It fails
   on exactly the entries the edit should change; copy each produced digest from the failure
   into `compiled.sha256`. An entry failing that the edit should not touch is a finding, not
   a digest to copy.
3. Add a row to the log below: date, entries, reason, PR.

A change to the compiler itself leaves every digest as it is. One that moves a digest is a
compiler bug unless it fixes a disagreement with the reference compiler, shown with evidence
and logged here.

| Date | Entries | Reason | PR |
|---|---|---|---|
| 2026-12-04 | all 137 | First recorded, from the checked-in `.sla` | #1715 |
| 2026-12-04 | none | The `.sla` files left the repository; the digests are unchanged | ADR 0022 step 2 |
| 2026-12-05 | `AARCH64/AARCH64`, `AARCH64/AARCH64BE`, `AARCH64/AARCH64_AppleSilicon` | Dedicated `MSR NZCV, Xt` and `MRS Xt, NZCV` constructors reading/writing `NG`/`ZR`/`CY`/`OV` (#1794) | #1872 |
| 2026-12-06 | `x86/x86`, `x86/x86-64` | MXCSR rounding and integer indefinite for VEX `VCVT*` (`avx.sinc`) and MMX `CVT*PI` (`ia.sinc`) (#1396); control: unchanged source reproduced both pinned digests first | #1631 |
| 2026-12-06 | `Loongarch/loongarch{32,64}_f{32,64}`, `PowerPC/ppc_64_{le,be}` | Fix LoongArch rotate/64-bit imm shift/`bstrins`; add Power ISA `isel` to `ppc_64_{le,be}` | #1921 |
| 2026-12-07 | `ARM/ARM6_{le,be}`, `ARM/ARM7_{le,be}`, `ARM/ARM8_{le,be}`, `ARM/ARM8m_{le,be}` | ARM32 `VCVT` float-to-integer constructors select the architectural saturating result instead of a raw `FLOAT_TRUNC` (F6.1.61) | #1996 |
| 2026-12-07 | `PowerPC/ppc_32_*` (10), `PowerPC/ppc_64_*` (8) | PowerPC `fctid[z]`/`fctiw[z]` select the saturating result and a NaN's most negative value instead of a raw `FLOAT_TRUNC` | #1996 |
| 2026-12-07 | `AARCH64/AARCH64`, `AARCH64/AARCH64BE`, `AARCH64/AARCH64_AppleSilicon` | Fused single-rounding `NEON_fpmuladd`/`NEON_fpmulsub` for scalar `FMADD`/`FMSUB`/`FNMADD`/`FNMSUB` and vector/by-element `FMLA`/`FMLS` (`AARCH64neon.sinc`, `AARCH64instructions.sinc`); control: unchanged source reproduced all 381 digests first | #1072 |
| 2026-12-10 | `x86/x86`, `x86/x86-64` | x87 physical tag fields, logical ST rotation and TOP/status preservation; unchanged source reproduced both pinned streams before recompilation | [stacked change](https://github.com/fission-systems/Fission/compare/feat/x87-arithmetic-control-context...feat/x87-physical-stack-state) |
| 2026-12-10 | `x86/x86`, `x86/x86-64` | x87 checked simple pushes and register/extended stores, deferred pending-stack-fault checks; both previous streams reproduced before modification | [stacked change](https://github.com/fission-systems/Fission/compare/feat/x87-physical-stack-state...feat/x87-stack-fault-delivery) |
| 2026-12-10 | `x86/x86`, `x86/x86-64` | MMX physical alias entry and destination high words for moves and basic packed integer arithmetic, EMMS | [stacked change](https://github.com/fission-systems/Fission/compare/feat/x87-fxsave-fxrstor...feat/x87-mmx-alias) |
| 2026-12-16 | `x86/x86`, `x86/x86-64` | x87 tag of a stored value written as `zext(!valid) * (2 - zext(zero))` instead of `2 - 2*zext(valid) - zext(zero)`: equal for every value (valid and zero exclude each other), but visibly never 3 (empty) to the decompiler's non-relational analysis; both previous streams reproduced before modification | #2301 |
| 2026-12-16 | `AARCH64/AARCH64`, `AARCH64/AARCH64BE`, `AARCH64/AARCH64_AppleSilicon` | AArch64 vector/FP fixes for BIF/BIT/BSL 64-bit zeroing, SABD `.4S` lane 2, FMOV half immediate and GPR↔H bit moves, FCVTXN round-to-odd, FJCVTZS NZCV, BFCVT/BFCVTN/BFCVTN2 BFloat16, and RMIF flag preservation (#1793, #1796–#1800, #1871); control: unchanged source reproduced all three pinned AARCH64 digests first | #2568 |
| 2026-12-16 | `x86/x86`, `x86/x86-64` | VEX.128 scalar FP arithmetic (`VADDSD`/`VADDSS`/`VMULSD`/`VMULSS`/`VSUBSD`/`VSUBSS`) now keeps SRC1 bits 127:64 (SD) / 127:32 (SS) per SDM Vol. 2A instead of zeroing them through a scalar `zext` (#1807); control: unchanged source reproduced both pinned x86 digests first | #2568 |
| 2026-12-17 | `Sparc/SparcV9_32`, `Sparc/SparcV9_64` | `save` spills `l2` from `l3` and `restore` reloads `l7` from `l6`'s slot, corrupting callee-saved `%l2`/`%l7` across register-window rotation | CAQP |
| 2026-12-22 | `Sparc/SparcV9_{32,64}` | Branch conditions read before the delay slot, `cas`/`casx` address, `fdtoi`/`fstox` destinations, `ldd`/`std` register pairs; control: unchanged source reproduced all 381 digests first, and no other digest moved | `apply_sparcv9_delay_slot_and_pairs.py` |
| 2026-12-22 | `RISCV/riscv.lp64d`, `RISCV/riscv.ilp32d`, `RISCV/andestar_v5` | `fmv.x.{w,d}`, `fcvt` rounding mode and saturation, `c.jalr ra`, Zba/Zbb/Zbs semantics; control: unchanged source reproduced all 381 digests first, and no other digest moved | `apply_riscv_float_moves_rounding_bitmanip.py` |
| 2026-12-22 | `Loongarch/loongarch{32,64}_f{32,64}` | Fused multiply-add addend, `sc.{w,d}` result, `bytepick.{w,d}`, `revh.{d,2w}`; control: unchanged source reproduced all 381 digests first, and no other digest moved | `apply_loongarch_fma_sc_bytepick.py` |
| 2026-12-22 | `PowerPC/ppc_32_*` (10), `PowerPC/ppc_64_*` (8) | `lwarx`/`ldarx` reservation and `stwcx.`/`stdcx.` result, `mfxer`/`mtxer` flags, little-endian `lhbrx`/`lwbrx`, OX in CR1; control: unchanged source reproduced all 381 digests first, and no other digest moved | `apply_ppc_reservation_xer_byte_reverse.py` |
| 2026-12-22 | `MIPS/*` (6) | `clz`/`clo` count the low word, `drotrv`, FP condition codes 1-7, `c.ueq`; control: unchanged source reproduced all 381 digests first, and no other digest moved | `apply_mips_word_count_and_fcc.py` |
| 2026-12-22 | `RISCV/*` (3), `Loongarch/*` (4), `PowerPC/ppc_*` (18), `MIPS/*` (6) | Fused multiply-add rounds once, RISC-V singles are NaN-boxed, float to integral rounds by the mode the manual names; control: no digest outside these 31 moved | `apply_fused_multiply_add_and_rounding.py` |
| 2026-12-22 | `Hexagon/hexagon` | The scalar core computes with the extended p-code operations instead of a user operation an instruction, and the wrong lifts that QEMU showed are fixed; control: no other digest moved | `apply_hexagon_lane_operations.py` |
| 2026-12-22 | `PowerPC/ppc_*` (18) | AltiVec computes with the extended p-code operations instead of a user operation an instruction, with the wrong ones fixed; control: no other digest moved | `apply_powerpc_altivec_operations.py` |
| 2026-12-22 | `PowerPC/ppc_*` (18) | The same for VSX and the ISA 2.05 to 3.0 instructions, which the two 64-bit default languages now decode; control: no other digest moved | `apply_powerpc_vsx_operations.py` |
| 2026-12-22 | `Loongarch/*` (4) | LSX and LASX compute with the extended p-code operations instead of a user operation an instruction, and scalar `fmax`/`fmin`, `fcmp.cne`, `ldle.d`, `movcf2gr`, `fclass` and `flogb` are fixed; control: no other digest moved | `apply_loongarch_vector_operations.py` |
| 2026-12-22 | `s390x/s390x` | Storage-to-storage and string instructions, the vector facility and the rounding of binary floating point compute with p-code and the extended operations instead of user operations; `VLM`/`VSTM` and `POPCNT` are fixed; control: no other digest moved | `apply_s390x_operations.py` |
| 2026-12-23 | `RISCV/riscv.lp64d`, `RISCV/riscv.ilp32d`, `RISCV/andestar_v5`, `PowerPC/ppc_64_isa_*` (6) | `fcvt.{w,wu,l,lu}.{s,d}` no longer spell saturation in p-code, so C casts decompile as casts; the 2026-12-22 `ldarx` no longer overrides the ISA variants' own; control: CI on the unchanged source passed with all 381 digests, and no other digest moved | `apply_riscv_float_moves_rounding_bitmanip.py`, `apply_ppc_reservation_xer_byte_reverse.py` |
| 2026-12-23 | `s390x/s390x` | The vector fused multiply-add and subtract take the third operand before the second, as the scalar forms do, so the right NaN is passed on; control: no other digest moved | `apply_s390x_operations.py` |
| 2026-12-23 | `Hexagon/hexagon` | 360 of HVX's 512 user operations, every integer, move, compare, shift, multiply and predicate form, compute with the extended p-code operations; vector alignment, `if (Ps) vcombine`, the carry forms, `vlut16`, `vshuffe` and others are fixed; control: no other digest moved | `apply_hexagon_hvx_operations.py` |
| 2026-12-23 | `Hexagon/hexagon` | a `.cur` or `.tmp` vector is a source of its packet's other vector instructions, and a `.new` store can write a `.tmp` one: a packet's vector work runs at its end, between the new sections FORWARD and RESTORE; control: no other digest moved | `apply_hexagon_hvx_forwarding.py` |
| 2026-12-23 | `x86/x86`, `x86/x86-64` | Decode gaps found against iced-x86 (`scripts/sleigh/apply_x86_decode_gaps.py`): `PREFETCHh` no longer shadowed by the reserved NOP, a REX before a REX is ignored, `x86-64` gains AMD FMA4 (`fma.sinc`), EVEX `VPBROADCAST{B,W,D,Q}` from a general register gets its source and semantics (`avx512.sinc`); unchanged source reproduced both pinned streams first. `x86/x86` moves only for the `ia.sinc` edits (it does not include `fma.sinc`) | #2592 |
| 2026-12-23 | `x86/x86`, `x86/x86-64` | Scalar VEX instructions ignore VEX.L (`VEX.LIG`, `avx.sinc`); AMD XOP vector instructions and the general-register XOP forms (TBM, `BEXTR` imm, LWP) (`8F` prefix in `ia.sinc`, new `xop.sinc` included by `x86-64.slaspec`, `scripts/sleigh/apply_x86_xop.py`). `x86/x86` moves only for the `ia.sinc`/`avx.sinc` edits (it does not include `xop.sinc`); the previous streams were reproduced before modification | #2592 |
| 2026-12-25 | `x86/x86`, `x86/x86-64` | Require `reg_opcode=0` on `:INC^lockx` m8/m16/m32/m64 (`lockable.sinc`, `scripts/sleigh/apply_x86_inc_reg_opcode.py`): FE /2-/7 and FF /7 are invalid (#UD) per Intel SDM Vol. 2 opcode map groups 4 and 5; closes `x86_64 accepts rexrex+inc` (#2888) and the `inc` / `i386 lock+*` baseline entries; no other digest moved | #2888 |
| 2026-12-25 | `AARCH64/AARCH64`, `AARCH64/AARCH64BE`, `AARCH64/AARCH64_AppleSilicon` | Advanced SIMD user ops pass the operands the instruction reads (accumulator, lane size, complex pair, the source of a scalar narrow) and name the right operation and destination; the by-element SUDOT/USDOT/BFDOT forms lift; control: the unchanged source passed all digests first and no other digest moved | `apply_aarch64_neon_operands.py` |
| 2026-12-25 | `AARCH64/AARCH64`, `AARCH64/AARCH64BE`, `AARCH64/AARCH64_AppleSilicon` | `SQABS` saturates (p-code for a scalar, the new `NEON_sqabs` user op for a vector); the fixed-point `.4H`/`.8H` `SCVTF`/`UCVTF` read their own shift and the fixed-point `UCVTF` passes `fbits` in 4 bytes; control: no other digest moved | `apply_aarch64_neon_sat_abs_int_to_fp.py` |
| 2026-12-25 | `AARCH64/AARCH64`, `AARCH64/AARCH64BE`, `AARCH64/AARCH64_AppleSilicon` | A user op writing a B, H, S, D or 64-bit vector destination (NEON and SVE), and the W-register destinations of the SVE scalar and FEAT_CSSC forms, zero the rest of the register as plain p-code forms do; control: no other digest moved | `apply_aarch64_userop_dest_zero_extend.py` |
| 2026-12-25 | `ARM/ARM6_{le,be}`, `ARM/ARM7_{le,be}`, `ARM/ARM8_{le,be}`, `ARM/ARM8m_{le,be}` | NEON saturating shifts lifted as plain shifts, half-precision and VFP fixed-point VCVT and `vcvt.f16.{s32,u32}` lifted wrongly; control: no other digest moved | `apply_arm_neon_shift_vcvt.py` |
| 2026-12-25 | `Hexagon/hexagon` | Circular addressing passes CS0/CS1 and computes the whole I increment; `decbin` writes P0; control: no other digest moved | `apply_hexagon_circular_and_decbin.py` |
| 2026-12-25 | `Sparc/SparcV9_{32,64}` | VIS reads and writes GSR, `pdist` reads rd, `edge*` set the condition codes, and the instructions with an integer destination (`alignaddr[l]`, `array*`, `edge*`, `fpcmp*`) discard a write to `%g0`; control: no other digest moved | `apply_sparc_vis_state.py` |
| 2026-12-25 | `MIPS/*` (6) | microMIPS `eret`/`eretnc`/`deret` were empty; control: no other digest moved | `apply_mips_micro_exception_return.py` |
| 2026-12-25 | `x86/x86`, `x86/x86-64` | EVEX memory destinations under an opmask store the enabled elements only (one `masked_store` or `compress_store` userop per vector instruction), the register forms and compressed displacements of those families that were wrong, register `VPCOMPRESSB/W`/`VPEXPANDB/W` that dropped their merge value and `VSQRTSD/SS/SH` that ignored `{z}` (`scripts/sleigh/apply_x86_evex_masked_stores.py`); control: unchanged source reproduced both pinned x86 digests first, and no other digest moved | `apply_x86_evex_masked_stores.py` |
| 2026-12-25 | `x86/x86`, `x86/x86-64` | VEX.256 `VAES*` and `VPCLMULQDQ` and AVX-IFMA `VPMADD52LUQ`/`VPMADD52HUQ`, which did not decode (`scripts/sleigh/apply_x86_vex_wide_crypto_ifma.py`); control: the preceding change's source reproduced both pinned x86 digests first, and no other digest moved | `apply_x86_vex_wide_crypto_ifma.py` |
| 2026-12-25 | `RISCV/riscv.lp64d`, `RISCV/riscv.ilp32d`, `RISCV/andestar_v5` | `fclass.{s,d,q}` and `fcvt.d.q` write their destination; `vsetvli`, `vsetivli` and `vsetvl` write `rd`, `vl`, `vtype` and `vstart` instead of being `unimpl` or undecoded; control: unchanged source reproduced all 381 digests first, and no other digest moved | `apply_riscv_fclass_and_vector_config.py` |
| 2026-12-29 | `MIPS/mips64be`, `MIPS/mips64le` | `dsllv`/`dsrlv`/`dsrav` shift by the low 6 bits of rs (MIPS64 Vol. II), not by the whole register; control: the unchanged source reproduced both pinned digests first, and only these two include the edited file | `apply_mips64_variable_shift_amount.py` |
| 2026-12-29 | `PA-RISC/pa-risc32be` | Delay-slot nullification reaches a taken branch target; `BV (RB)`/`BE`/`B,GATE` with `,N` no longer nullify the next address; add, `sub,b`, `add,c`, `ds` and signed-overflow conditions and carries (PA-RISC 1.1 Tables 5-3, 5-4); `movib`; FP base modification, indexed scaling, `fcpy`/unary precision, conversion widths, `fcmp` unordered; format 0x0E conversions to and from a double; `stbys`; writes to `r0` (`LDIL` included); 11-bit immediate without the trap-on-overflow opcode bit; `add,co` overflow and aliasing; digit, byte and halfword unit conditions; `uaddcm,tc` tests its result; cspec caller-saved registers and `r28:r29` return (`scripts/sleigh/apply_pa_risc_semantics.py`); executed against `qemu-hppa` (`fission-emulator` `parisc_linux`); control: the unchanged source reproduced the previous digest | #3208 |
| 2026-12-29 | `Alpha/*` (15) | `STL_C`/`STQ_C` write the lock flag (1) into `Ra`, per the Alpha Architecture Handbook; an `stq_c; beq` loop storing zero never exited. Control: unchanged source reproduced all 15 Alpha digests first. Re-apply with `scripts/sleigh/apply_alpha_store_conditional.py` | #3187 follow-up |
| 2026-12-30 | `ARC/arcompact_{be,le}`, `ARC/arcv2_{be,le}` | Delayed calls link to the address after the delay slot (`inst_next2` → `inst_next`); ARCv2 also gains `mpyd`/`mpydu` and `ldd`/`std` (not `std` of an immediate, which stays undecodable); control: unchanged source reproduced all four pinned digests first | `apply_arc_delayed_link_and_64bit.py` |
| 2026-12-30 | `AMDGPU/amdgcn_gfx*` (9), `sBPF/sbpf_v{1,2}`, `Hexagon/hexagon` | p-code for userops that had none: bit reverse (`lane_bit_reverse`) and find-first/last-bit (AMDGPU), `be64` (sBPF), `swiz` (Hexagon); control: unchanged source reproduced the twelve pinned digests first | `apply_byte_and_bit_userops.py` |
| 2026-12-30 | `ARM/*` (16) | M-profile: `LSR.W #32` shifted by 0, `MSR APSR_nzcvq` ORed the flags, `PRIMASK`/`FAULTMASK` read and wrote the inverted sense; `VFMA`/`VFMS`/`VFNMA`/`VFNMS` rounded twice; `VMLS`/`VNMLS` NaN sign; `VCVTR` truncated; only Thumb `LDREX` opened the exclusive monitor; `STLEX*` stored without checking or clearing it; little-endian `STLEXD` and big-endian `LDAEXD` swapped the register pair. Control: the unchanged source reproduced all 381 digests first | `apply_arm_mprofile_and_vfp.py` |
| 2026-12-30 | `RISCV/riscv.lp64d`, `RISCV/riscv.ilp32d`, `RISCV/andestar_v5` | `FMIN`/`FMAX`: canonical NaN for two NaNs, -0.0 below +0.0 (unprivileged ISA, "F"); same control | `apply_riscv_fmin_fmax.py` |
| 2026-12-30 | `Xtensa/xtensa_le`, `Xtensa/xtensa_be` | B4CONSTU entry 1 is 65536; `NSA` counts redundant sign bits; `RSR`/`WSR`/`XSR` of `SAR` and the loop registers reach the registers; same control | `apply_xtensa_constants_and_special_registers.py` |
| 2026-12-29 | `SuperH4/SuperH4_le`, `SuperH4/SuperH4_be` | Little-endian XF layout and `fipr`/`ftrv` element order, `frchg` bank exchange, `fschg`/`fpchg` pseudo bytes, fused `fmac`, `ldc Rm,SR` order, `mac.l`/`mac.w` operands, order and S=1 saturation, `mov` post-increment/pre-decrement with m == n, `lds`/`lds.l` to `FPSCR` exchanging the banks when FR changes (SH-4 Software Manual rev. 5.0); control: unchanged source reproduced both pinned digests first, and only these two include the edited file | `apply_superh4_fp_and_mac_semantics.py` |
| 2026-12-31 | `SuperH4/SuperH4_le`, `SuperH4/SuperH4_be` | `lds`/`lds.l` to `FPSCR` exchange the banks through the user operation `exchangeFPRbanks`, which the `.cspec` files make a decompiler no-op (the ABI keeps `FPSCR.FR` 0): with the exchange in the p-code every float register after a precision change was a choice of two banks. `mov.x @Rm+,Rn` and `mov.x Rm,@-Rn` keep the upstream p-code, with a constructor of their own for one register. No other digest moved | `apply_superh4_fp_and_mac_semantics.py`, `apply_superh4_fpr_bank_exchange_noop.py` |
| 2026-12-29 | `68000/68020`, `68000/68030`, `68000/68040`, `68000/CPU32`, `68000/coldfire` | Integer condition codes (CMP and X, shifts, rotates, ADDX/SUBX/NEGX, MUL.L and divide overflow), bit fields, the swapped memory indirect forms, BCD as p-code, FPU conditions and condition codes, FDSUB, FMOVE rounding, FINT and FINTRZ (including the sign of a zero result) and the 96-bit extended format (M68000 PRM; observed on qemu-m68k); control: the unchanged source reproduced all five pinned digests first, and no other digest moved | `apply_68000_integer_and_fpu_semantics.py` |
| 2026-12-31 | `68000/68020`, `68000/68030`, `68000/68040`, `68000/CPU32`, `68000/coldfire` | Same semantics in p-code a decompiler can read: the FPU condition codes are registers, `FINT`/`FINTRZ`/`FMOVE` round through `round_to_integral`, a divide's result goes through `division_result`, the 96-bit format through `m68k_memory_from_extended`/`m68k_extended_from_memory`, and a bit field with a constant offset and width is one shift and mask. No other digest moved | `apply_68000_integer_and_fpu_semantics.py` |
| 2026-12-29 | `MIPS/*` (6) | `recip`/`rsqrt` divide 1.0, `nmadd.s`/`nmsub.s` negate the sum, and the MIPS64 `ext`/`ins`/`wsbh` sign-extend their word; control: CI on the unchanged source passed all 381 digests, and only these 6 and the 4 below moved | `apply_mips_reciprocal_negation_word_results.py` |
| 2026-12-29 | `Loongarch/*` (4) | `movcf2fr` writes the whole register; control: as above | `apply_loongarch_movcf2fr.py` |
| 2026-12-29 | `MIPS/*` (6) | R6 `maddf`/`msubf`/`seleqz`/`selnez` decode with any `ft`, and `maddf`/`msubf` are fused; control: no digest outside these 6 moved | `apply_mips_r6_fp_ternary.py` |
| 2026-12-29 | `Loongarch/*` (4) | `fnmadd`/`fnmsub` and `vf`/`xvf` forms leave a NaN result unnegated; control: no digest outside these 4 moved | `apply_loongarch_fnmadd_nan.py` |
| 2026-12-30 | `STM8/STM8_{large,medium}`, `HCS08/{HC05,HC08,HCS08}`, `8051/{8051,80251,80390,cip-51,mx51}` | STM8 SBC carry, SUBW H, JRH/JRNH, indexed and indirect JP/CALL; HC08 BGE, CPHX direct, DAA, TPA; MCS-51 MOVX @Ri page from P2 direct 0x81 as SP and direct 0-7 as R0-R7. `HC05`, `80251`, `80390`, `cip-51` and `mx51` change only because lines moved (the unchanged source with blank lines at the same places gives the same digests); control: unchanged source reproduced all ten pinned digests first | `apply_stm8_carry_halfcarry_indirect_flow.py`, `apply_hcs08_branch_compare_adjust.py`, `apply_mcs51_movx_page.py` |
| 2026-12-30 | `Atmel/avr8`, `Atmel/avr8e`, `Atmel/avr8eind`, `Atmel/avr8xmega` | AVR8 return addresses are big-endian in data memory; `H` is computed; `ADIW` V uses the old pair; `LDS`/`STS` of the SPL, SPH and SREG data addresses reach them; `FMUL`/`FMULS`/`FMULSU` compute (and lose the `fracmul` name); `ELPM` decodes with a 2-byte PC, so `codebyte` is 3 bytes wide; control: the unchanged source reproduced the four pinned digests first, and only these four include the edited file | `apply_avr8_flags_stack_and_fmul.py` |
| 2026-12-30 | `6502/6502`, `6502/65c02`, `65816/65816`, `HuC6280/huc6280` | MOS 6502 family: ADC/SBC carry, overflow and decimal mode; JSR/RTS return address; TSB/TRB and BIT #imm flags; NMOS pointer wraps; 65816 compare carry, XBA, long and absolute jump targets, program bank (including the one native BRK/COP push), pushed M/X; control: unchanged source reproduced all four pinned digests first | #3306 |
| 2026-12-31 | `PowerPC/ppc_*` (18) | The negation of the scalar fused multiply-adds is the user operation `negate_unless_nan`, with the same results: spelled in p-code, C got an integer XOR of a float; control: the unchanged source reproduced these digests first, and no other digest moved | `apply_ppc_fused_negation_userop.py` |
| 2026-12-31 | `Sparc/SparcV9_{32,64}` | The saturated quotient of the 32-bit divides is the user operation `[signed_]saturating_divide`, with the same results: with branches inside the instruction, C got the overflow flag for a quotient; same control | `apply_sparc_saturating_divide.py` |
| 2026-12-31 | `Loongarch/*` (4), `MIPS/*` (6) | The negated fused forms (`fnmadd`, `fnmsub`, `vf`/`xvf`, `nmadd`, `nmsub`, `msubf`) name their sign change `negate_unless_nan` instead of testing for a NaN and flipping the sign bit, so the decompiler reads `-(a * b + c)`; control: the unchanged source reproduced these digests first | `apply_fused_negation_userop.py` |
| 2026-12-31 | `PA-RISC/pa-risc32be` | `FTEST` in the delay slot of a taken branch nullifies the branch target; same control | `apply_pa_risc_ftest_nullify.py` |
| 2026-12-31 | `ARM/*` (12, all but `ARM4_*` and `ARM5_*`) | `VCVT.U32.F32`, `VCVT.{S32,U32}.F64` and `VCVTR.{S32,U32}.F64` compute their result instead of calling a user op; `msr primask` and `msr faultmask` end at a label of the instruction; same control | `apply_arm_vfp_integer_conversions.py`, `apply_cortex_m_mask_exit_label.py` |
| 2026-12-31 | `PA-RISC/pa-risc32be` | An instruction that branches ends with its branch: the conditional branch of a delay slot, and `B`, `BV`, `BE` and `B,GATE` with `,N`; before, the lift read on after them and lost targets nothing else reached. A nullified branch sets `branchExecuted` to 0, and a nullified instruction skips to the next address instead of to its own end; same control | `apply_pa_risc_branch_is_last.py` |
| 2026-12-30 | `Atmel/avr8`, `Atmel/avr8e`, `Atmel/avr8eind`, `Atmel/avr8xmega` | A call pushes its return address one byte at a time instead of storing a byte-swapped 2- or 3-byte value, whose shifts and masks were printed before every call; the bytes stored are the same. Control: the unchanged source reproduced the pinned digests first, and no other digest moved | `apply_avr8_push_return_address_by_byte.py` |
| 2026-12-30 | `JVM/JVM` | `f2i`/`f2l`/`d2i`/`d2l` truncate toward zero instead of `round` to a float, and `fcmpg`/`dcmpg` give 1 on NaN (JVMS 6.5); control: the unchanged source reproduced the pinned digest first | `apply_jvm_float_semantics.py` |
| 2026-12-30 | `Dalvik/*` (11) | Shift counts masked to 5 or 6 bits, `neg-double` negates the register pair, `rem-float`/`rem-double` are the floating-point remainder, `cmpg-*` give 1 on NaN; control: the unchanged source reproduced all 11 pinned digests first | `apply_dalvik_arithmetic_semantics.py` |
| 2026-12-30 | `Z80/z80`, `Z80/z180` | `ADC HL` takes the carry-in and sets P/V; `ADC A,(IX/IY+d)` no longer reads `(HL)`; `INC r` keeps C; `CCF` sets H; `DAA` covers every input; `CPIR`/`CPDR` stop on a match; `RLC (IX+d)` sets P/V; `ADD IY,IY` adds IY, not IX; control: the unchanged source reproduced the pinned digests first | `apply_z80_carry_daa_cpir.py` |
| 2026-12-30 | `8085/8085` | `ADC`/`SBB` take the carry-in; P and AC are computed; `PUSH PSW`/`POP PSW` carry the flags; `DAA` is p-code; `STC` and the rotates keep AC; control: the unchanged source reproduced the pinned digests first | `apply_8085_flags_psw_daa.py` |
| 2026-12-30 | `Rabbit/rabbit{2000,3000,4000,6000}` | `PUSH AF` keeps the F bits no flag models; control: the unchanged source reproduced the pinned digests first | `apply_rabbit_f_register.py` |
| 2026-12-30 | `Z380/z380` | `JR cc` no longer takes opcodes `20`-`3F`; the missing base IX/IY instructions; `ADC`/`SBC` carry, half-carry and overflow; `RLC` clears H; `PUSH AF` keeps F bits 3 and 5; `DAA` is p-code; control: the unchanged source reproduced the pinned digests first | `apply_z380_decode_flags.py` |
| 2026-12-30 | `eZ80/ez80` | `ADC HL`/`SBC HL` take H from bit 11; `DAA` is p-code; control: the unchanged source reproduced the pinned digests first | `apply_ez80_hl_half_carry_daa.py` |
| 2026-12-30 | `M6800/*` (4) | `LSRD` shifts right, `ROR` is a logical rotate, shifts and rotates set V, `TST` clears C, `DAA` keeps a carry, `ABA` sets H, `TAP`/`TPA` condition-code bits, `MUL` carry, 68HC11 `BRSET` and `BSET`/`BCLR` flags; control: the unchanged source reproduced the pinned digests of every edited entry, and no other digest moved | `apply_m6800_family_flags_and_shifts.py` |
| 2026-12-30 | `FRV/frv` | A destination of `gr0` (and of its pair) is discarded; control as above | `apply_frv_gr0.py` |
| 2026-12-30 | `FRV/frv` | The nine condition-register logic operations compute in p-code; control as above | `apply_frv_cr_logic.py` |
| 2026-12-31 | `8085/8085` | The borrow of `SUB`/`SBB`/`CMP` is a comparison again, with the same values; control as above | `apply_8085_borrow_compare.py` |
| 2026-12-31 | `M6800/mc68hc11` | `BRSET` tests `(M & mask) == mask`, with the same values; control as above | `apply_m68hc11_brset_compare.py` |
| 2026-12-31 | `FRV/frv` | `movgs`/`movsg` of `ccr` and `cccr` reach the `icc`, `fcc` and `cc` registers; control as above | `apply_frv_ccr_moves.py` |
| 2026-12-30 | `6502/6502`, `6502/65c02`, `65816/65816`, `HuC6280/huc6280` | MOS 6502 family: ADC/SBC carry, overflow and decimal mode; JSR/RTS return address; TSB/TRB and BIT #imm flags; NMOS pointer wraps; 65816 compare carry, XBA, long and absolute jump targets, program bank, pushed M/X; control: unchanged source reproduced all four pinned digests first | #3306 |
| 2026-12-30 | `tricore/tricore` | 64-bit products (`mul`, `madd`, `msub` and their `.u`, `.q`, `.h` forms), 32-bit halfword products and rounding addends of the `.q` and `.h` forms, `msubms.h` wrote its accumulator, `or.{ge,lt,lt.u,ne}` RR compared D[a] with itself, `shuffle`; control: unchanged source reproduced the pinned digest first | `apply_tricore_wide_products_and_or_compare.py` |
| 2026-12-30 | `68000/*` (5; semantics change in `68000/coldfire` only) | ColdFire `rems.l`/`remu.l` leave Dx, `mvs`/`mvz`/`mov3q` set N and Z, `sats` picks by sign; control: unchanged source reproduced all five digests first | `apply_coldfire_rem_flags_sats.py` |
| 2026-12-30 | `SuperH/sh-{1,2,2a}` | `shad`/`shld` by zero, `shld` by -33 and below, `mac.w`/`mac.l` accumulate; control: unchanged source reproduced all three digests first | `apply_sh2_shift_and_mac.py` |
| 2026-12-30 | `PowerPC/ppc_*` (18 of 21; the three `isa_altivec` entries do not move) | SPE word lanes, `evcmp*`, `evmwsmi*`, `efscfui`/`evfscfui`, `brinc` on e500; 4xx 16x16 multiply and MAC semantics; control: unchanged source reproduced all 21 digests first | `apply_ppc_spe_lanes_and_compares.py`, `apply_ppc_halfword_multiply.py` |
| 2026-12-31 | `PowerPC/ppc_32_{be,le}` | Power ISA `isel`, which `gcc -mcpu=e500mc`, `e5500` and `e6500` emit in objects that load as `PowerPC:BE:32:default` | `apply_ppc32_isel.py` |

## Local deviations from upstream Ghidra 12.2

Upstream specs are not ground truth ([ADR 0017](../../../docs/adr/0017-ghidra-is-not-an-oracle.md)).
A semantic fix needs architecture-manual or native-execution evidence, a re-apply script,
a recompile control, and a test that fails with the upstream spec. Fission's own compiler
(`crates/fission-slacomp`, #1199) reproduced every Java-built `.sla` byte for byte before they
were removed, and needs no Ghidra install. To write one image, from the `.slaspec`'s directory:

```bash
cargo run --release -p fission-slacomp -- <entry>.slaspec /tmp/<entry>.sla
```

(`fission_slacomp` takes `sleigh`'s flags.) `cargo nextest run -p fission-slacomp`
recompiles every entry and fails on a stream that differs from `compiled.sha256`, so a source
edit without its digest update, or the reverse, fails there. The compiler ranks
decision-tree fields with fdlibm's `log`, which is what Java's `Math.log` returns: with the
host `log` of macOS, which rounds `ln(5/13)` one ulp differently, an exact entropy tie in
`ARM8_le`/`ARM8m_le` resolves to another field.

`languages/` is upstream `Ghidra/Processors/<P>/data/languages/` verbatim (without the
`.sla` files), except for the following. Re-apply them when upgrading;
each is recorded in `MANIFEST.sha256.json` (`source_path`).

The re-apply scripts form one ordered series, `scripts/sleigh/patches.toml`, run by
`cargo xtask sleigh-patches` (`scripts/sleigh/patch_series.py`). `apply` runs it in place on
a languages tree: on a fresh upstream tree when upgrading, then recompile and update the
digests as above. `replay` is the check: it applies the series to the pristine upstream
snapshot in git history (the parent of the first script's commit, named in `patches.toml`)
and requires the checked-in `languages/` back byte for byte, with every script a no-op on a
second run right after the first (a later patch may rewrite what an earlier one matched, so
the scripts are idempotent at their place in the series, not on the final tree). CI runs it
(`SLEIGH patch series replay`) for any change under `specs/` or `scripts/sleigh/`. A new
deviation adds its `apply_*.py` at the end of `patches.toml`; an edit made by hand to a spec
file without a script fails `replay`. Two companion scripts record edits that belong to a
deviation below but have no constructor text of their own: `apply_aarch64_fpmuladd_pcodeops.py`
(the `NEON_fpmuladd`/`NEON_fpmulsub` `define pcodeop`s) and `apply_x86_x87_cspec_facts.py`
(the `x86/*.cspec` additions).

- `ARM/{ARMt,ARMtTHUMB,ARMt_v6,ARMt_v45,ARMCortex,ARM_v45}.pspec`: `ISAModeSwitch` and
  `TB` are marked `hidden="true"`, so decoder-only interworking state never surfaces as
  decompiled assignments.
- `ARM/ARMTHUMBinstructions.sinc` (and the twelve compiled `ARM*.sla` with Thumb): the 16-bit
  `stmia Rn!, {list}` (STM T1) always writes the base back, adding 4 per listed register, as
  the ARMv7-M pseudocode's `wback = TRUE` does, and displays `Rn!` in every form. Upstream
  gave it LDM T1's `Rn_exclaim`/`Rn_exclaim_WB` pair, which skips the writeback when `Rn` is
  in the list. Re-apply with `scripts/sleigh/apply_thumb_stm_writeback.py`.
  Upstream: NationalSecurityAgency/ghidra#10273.
  `ARM8_le.sla` and `ARM8m_le.sla` as released are reproduced by no 12.2 compiler (Java on
  JDK 17 or 21, or native): the root `instruction` decision tree splits on different bits.
  The 14 other ARM `.sla` reproduce byte for byte, and lifting every 16-bit Thumb halfword
  plus 300,000 random Thumb-2 and 365,536 ARM words with the released and the recompiled
  ARM8 files gives identical p-code, so the checked-in ARM8 files are plain recompiles.
  The same file sets C from the shifter in the Thumb-2 `ands`/`bics`/`movs`/`mvns` with a
  modified immediate and `ands`/`mvns` with a shifted register, as `ThumbExpandImm_C`/`Shift_C`
  and `APSR.C = carry` define; upstream built `thSBIT_ZN` there and set only N and Z. They now
  build a new flag table, `thSBIT_SCZN`, whose `s` form also does `CY = shift_carry`, so the
  forms without S keep upstream's p-code exactly. Re-apply with
  `scripts/sleigh/apply_thumb2_logical_carry.py`. Upstream: NationalSecurityAgency/ghidra#10274.
- `x86/ia.sinc`, `x86/fma.sinc`, `x86/avx512.sinc` (and the two compiled `x86*.sla`): four decode gaps found by
  decoding system x86-64 libraries with Fission and iced-x86 side by side (about 2.5M instructions; lengths agreed
  on every compiler-emitted instruction). `PREFETCHNTA/T0/T1/T2` (`0F 18 /0..3`) were shadowed by the reserved
  `NOP rm32`; a REX followed by a REX failed to decode; AMD FMA4 was missing; and EVEX `VPBROADCAST{B,W,D,Q}` from a
  general register had no source operand and an empty pcodeop. Re-apply with
  `scripts/sleigh/apply_x86_decode_gaps.py`. Encodings are checked against GNU as/objdump and iced-x86; the FMA4
  semantics (scalar forms clear the destination above the result) follow the AMD APM and GCC's `fma4i_vmfmadd` and
  were not run on FMA4 hardware. Scalar VEX instructions (`VADDSD`, `VSQRTSS`, `VCOMISD`, `VCVTSI2SD`, ...) now ignore VEX.L, as the SDM's VEX.LIG
  says, through `avx.sinc` (same script). AMD XOP's vector instructions are new: the `8F` prefix goes in `ia.sinc`, the
  instructions in the generated `xop.sinc` (`scripts/sleigh/apply_x86_xop.py`; the encoding table is iced-x86's opcode
  info, checked against GNU as/objdump, because Ghidra has no XOP). `VPCMOV`, `VPROT*`/`VPSHL*`/`VPSHA*`, `VPCOM*`,
  `VPHADD*`/`VPHSUB*` and the lane-wise `VPMACSWW`/`VPMACSDD` have explicit p-code; `VPPERM`, `VFRCZ*` and the
  saturating or lane-selecting `VPMACS*`/`VPMADCS*` are opaque user ops that take every input. `VPCOM*` takes its
  predicate from imm8[2:0] (AMD APM Vol. 4); the upper bits are ignored, as Bochs does. The general-register
  XOP forms are explicit too: the nine TBM instructions (`BLCFILL`...`BLCI`; CF is the carry/borrow of the +1/-1 in
  the formula, ZF/SF from the result, OF cleared, taken from the AMD APM and not run on TBM hardware) and `BEXTR` with an
  immediate. LWP (`LLWPCB`, `SLWPCB`, `LWPINS`, `LWPVAL`) is opaque: the control block is machine state this spec
  does not model. The `8F` prefix sets `vexMode=3`, so a VEX `C4` prefix with the reserved maps 8-10 selects no XOP
  constructor. FMA4 and XOP p-code was not run on hardware; FMA4, like the FMA3 macros, rounds the product and the sum
  separately (#1809).
  Tests: `crates/fission-sleigh/tests/integration/x86_decode_gaps.rs`.
- `x86/x86-64-swift.cspec` and its `<compiler id="swift">` entry in `x86/x86.ldefs`:
  Ghidra 12.2 removed them (Swift moved to cspec extensions under
  `Ghidra/Features/Swift/data/extensions`). They are kept from 12.0.4 so Swift x86-64
  binaries still select a Swift calling-convention spec. Not yet migrated to the extension
  model.
- `AARCH64/AARCH64neon.sinc` (and the three compiled `AARCH64*.sla`): upstream lifts every
  FCVT{A,M,N,P,Z}{S,U} rounding mode to a bare `trunc`, so `fcvtms`/`fcvtps`/`fcvtns`/`fcvtas`
  behave like `fcvtzs`. Each mode now has its own display table and constructors:
  `trunc(floor(x))` for M, `trunc(ceil(x))` for P, `trunc(round(x))` for N and A, `trunc(x)`
  for Z. N and A are approximations (SLEIGH has only half-up `round`, no ties-to-even or
  ties-away), and saturation is unchanged. Re-apply with
  `scripts/sleigh/apply_aarch64_fcvt_rounding.py` (needs a `sleigh` compiler of the same
  Ghidra release), then update their digests in `compiled.sha256` and refresh `MANIFEST.sha256.json`.
  The same file also gives each FRINT{A,I,M,N,P,X,Z} mode its own semantics: upstream lifts
  all seven to `trunc`, a float-to-integer conversion, although FRINT yields a float. Now
  `floor` for M, `ceil` for P, `round` for A/I/N/X (approximations: no ties-to-even or
  ties-away, FPCR mode not modelled) and `int2float(trunc(x))` for Z (loses precision for
  magnitudes at or above 2^63). Re-apply with `scripts/sleigh/apply_aarch64_frint_rounding.py`.
  Then `scripts/sleigh/apply_aarch64_frint_exact.py` makes N, I, X and Z exact (#1064):
  ties to even for N and for I/X (FPCR.RMode = round to nearest, the default; other modes are
  not modelled), built from `floor`, the exact fraction `x - floor(x)` and an evenness test,
  and toward zero as `ceil` for negative and `floor` for positive operands, so -0.0 and
  magnitudes at or above 2^63 survive. A stays `round` (ties away from zero). It also gives
  FRINT32Z/FRINT32X/FRINT64Z/FRINT64X their FPRoundIntN semantics (the same roundings, and
  the most negative N-bit integer for a NaN, an infinity or an out-of-range result), with
  the rest of the register zeroed; upstream lifted them as `trunc`, integer bits (#1070).
  Evidence: an Apple M4 run natively (the native differential).
  Then `scripts/sleigh/apply_aarch64_fcvt_saturate.py` gives every FCVT{A,M,N,P,Z}{S,U} the
  Arm ARM FPToFixed semantics (#1056): each mode table is split into one table per mnemonic
  (`fcvt_vmnemonic_ms`, `..._mu`, ...) so S and U get their own constructors; the operand is
  rounded exactly (M `floor`, P `ceil`, Z by `trunc` itself, N ties to even and A ties away
  built from `floor` and the exact fraction), then saturated to the N-bit signed or unsigned
  range, with 0 for a NaN; the unsigned forms convert values at or above 2^(N-1) as
  `trunc(r - 2^(N-1)) ^ 2^(N-1)`. Half precision is widened to single first. The same script
  rewrites the fixed-point `fcvtz{s,u} Wd/Xd, Hn/Sn/Dn, #fbits` (scaled by 2^fbits as two
  exact power-of-two multiplications; upstream's half-precision FCVTZU multiplied by the
  integer fbits) and the scalar SIMD `fcvtz{s,u} Hd/Sd/Dd, #fbits` (upstream lifted `fcvtzs`
  as the user op `NEON_fcvtzs`, and the H and D forms of `fcvtzu` read the immediate through
  `Imm_shr_imm32`: wrong fbits and disassembly). The vector fixed-point forms, still the user
  ops `NEON_fcvtzs`/`NEON_fcvtzu`, are unchanged. Evidence: an Apple M4 run natively.
- `AARCH64/AARCH64neon.sinc` (and the three compiled `AARCH64*.sla`): the saturating and
  rounding NEON forms upstream lifts as plain p-code wrap and truncate. `SUQADD`, `SQNEG`,
  `SQDMULL`/`SQDMULL2`, `SQDMLAL`/`SQDMLAL2`, `SQDMLSL`/`SQDMLSL2` and the by-element
  `SQDMULH`/`SQRDMULH` now saturate as SatQ does (one saturation for the doubled product and
  one for the accumulation), `SQRDMULH` adds the rounding constant, and `SRSRA`/`URSRA` add
  bit `shift-1` of the operand (the rounding constant, without widening, so a shift of the
  full element width is right too). All sources are read before Vd is written (#1068, native
  evidence). Forms upstream lifts as `NEON_*` user ops are unchanged. Re-apply with
  `scripts/sleigh/apply_aarch64_neon_saturate.py`.
- `AARCH64/AARCH64neon.sinc` and `AARCH64/AARCH64instructions.sinc` (and the three compiled
  `AARCH64*.sla`): `FMLAL`/`FMLAL2`/`FMLSL`/`FMLSL2` accumulated with the integer `+`/`-`
  (adding float bit patterns) after a half-precision multiply; each lane is now
  `acc f+ (float2float(a) f* float2float(b))`, exact because a half-precision product fits in
  single precision, so it rounds once as FPMulAdd does (FMLSL negates the first element). Their
  by-element forms decoded the index as H:L instead of H:L:M (the `b_2223=2` rules of
  `vIndexHLM` and `Re_VPR128Lo.H.sel`, used by no other instruction). `SCVTF`/`UCVTF Hd, Rn,
  #fbits` converted to half precision (infinity above 65504) and divided by 2^fbits as a
  half-precision constant (infinity for fbits >= 16), giving NaN; they now convert through
  double and round once (a 64-bit source with more than 53 significant bits rounds twice).
  Evidence: an Apple M4 run natively; the native differential's `~fp16` entry hid these.
  The vector `FMLAL2`/`FMLSL2 .4S` forms also read the second source from Vm<63:0> instead of
  Vm<127:64> (upstream); the same script fixes that.
  Re-apply with `scripts/sleigh/apply_aarch64_fmlal_fp16_convert.py`.
- `AARCH64/AARCH64neon.sinc` (and the three compiled `AARCH64*.sla`): the scalar
  `FMSUB`/`FNMADD`/`FNMSUB` subtracted where FPMulAdd negates an operand (FPNeg), so a
  propagated NaN had the wrong sign; they and `FMADD` are now `addend f+ (element1 f*
  element2)` with the operand negated first. `FADDP .4H` put Vm's pairwise sums in the low
  lanes; Vn's come first. Evidence: an Apple M4 run natively (nightly size). Not modelled:
  the single rounding (#1072). Re-apply with `scripts/sleigh/apply_aarch64_fpneg_faddp.py`.
- `AARCH64/AARCH64neon.sinc` (and the three compiled `AARCH64*.sla`): scalar
  `FMADD`/`FMSUB`/`FNMADD`/`FNMSUB` (H, S, D) and widening `FMLAL`/`FMLAL2`/`FMLSL`/
  `FMLSL2` (vector and element `.2S`/`.4S`) model Arm ARM `FPProcessNaNs3`: signalling NaNs
  take priority over quiet NaNs in `addend`, `op1`, `op2` order (checking raw FP16 sNaN
  bit `0x0200` before widening) and are quieted; a quiet `addend` combined with an `inf * 0`
  product returns the default NaN (`#1397`, Apple M4 native differential).
  Re-apply with `scripts/sleigh/apply_aarch64_fpmuladd_nans3.py`.
- `AARCH64/AARCH64neon.sinc` and `AARCH64/AARCH64instructions.sinc` (and the three `AARCH64*`
  digests in `compiled.sha256`): scalar `FMADD`/`FMSUB`/`FNMADD`/`FNMSUB` (H, S, D; 12
  constructors) and vector/by-element `FMLA`/`FMLS` (scalar H/S/D and `.4H`/`.8H`/`.2S`/`.4S`/
  `.2D`; 26 constructors) evaluate fused single-rounding `NEON_fpmuladd` / `NEON_fpmulsub`
  userops instead of two-rounding `f*` + `f+`/`f-` (#1072; evidence: Apple M4 Pro native
  differential). Scalar `FMA` preserves its `FPNeg` and `FPProcessNaNs3` wrappers;
  `NEON_fpmuladd`/`NEON_fpmulsub` apply `FPNeg` (when negating `op1`), `FPProcessNaNs3`, and
  single-rounding IEEE-754 `mul_add` per lane. The vector rewrite also replaces upstream's
  wrong 32-bit lane widths on `.4H`/`.8H` `FMLA`/`FMLS` with `2:1` half-precision lanes and
  fixes vector `.2D` `FMLS` reading `Rd` instead of `Rm` as the second factor. Re-apply with
  `scripts/sleigh/apply_aarch64_fpmuladd_fused.py` (the two `define pcodeop`s in
  `AARCH64instructions.sinc` come from `apply_aarch64_fpmuladd_pcodeops.py`).
- `AARCH64/AARCH64neon.sinc` and `AARCH64/AARCH64instructions.sinc` (and the three
  `AARCH64*` digests in `compiled.sha256`): vector/FP fixes from the Apple M4 native
  differential — `BIF`/`BIT`/`BSL` 64-bit (`.8B`) forms zero bits 127:64 (`zext_zd`) (#1793);
  `SABD .4S` lane 2 reads `TMPQ2[64,32]` instead of `[94,32]` (#1800); `FMOV` vector
  `.4H`/`.8H` immediate uses the half-precision immediate expansion `NeonImm_fmov16`, and
  `FMOV` `W/X`↔`H` moves copy bits with `zext`/slice rather than `float2float` (#1799);
  `FCVTXN`/`FCVTXN2` use `NEON_fcvtxn` round-to-odd (#1797); `FJCVTZS` uses
  `NEON_fjcvtzs` and writes NZCV (`'0':Z:'00'`) (#1798); `BFCVT`/`BFCVTN`/`BFCVTN2` use
  BFloat16 `NEON_bfcvt`/`NEON_bfcvtn` with the operand roles fixed and write the `.4H`
  destination (#1796); and `RMIF`'s `set_NZCV` preserves each unselected flag instead of
  copying `NG` into ZR/CY/OV (#1871). Scalar `UCVTF Xn` forms that pass through
  `zext:9`/`int2float` keep the input's full signed width in the interpreter (#1800).
  Evidence: Apple M4 Pro `native_differential` curated/directed cases and the
  `aarch64_isa_semantics` integration tests. Re-apply with
  `scripts/sleigh/apply_aarch64_vector_fp_fixes.py`.
- `AARCH64/AARCH64neon.sinc` (and the three compiled `AARCH64*.sla`): the scalar
  `FMAX`/`FMIN`/`FMAXNM`/`FMINNM` (H, S, D) follow FPMax/FPMin/FPMaxNum/FPMinNum. Upstream
  copied Rn into Rd before comparing, so with Rd = Rm (`fmax d0, d1, d0`) the result was
  always Rn; it ignored a NaN in Rn (FMAX/FMIN must return a NaN) and returned a lone quiet
  NaN from FMAXNM (it must return the number), and FMINNM was the userop `NEON_fminnm`. They
  now copy both operands first, process NaNs as FPProcessNaNs does (signalling first, then
  op1, quieted), and combine the signs of two zeros (#1063, native evidence). Re-apply with
  `scripts/sleigh/apply_aarch64_fmax_fmin_scalar.py`.
- `AARCH64/AARCH64base.sinc` (and the three compiled `AARCH64*.sla`): the sign-extending byte
  and halfword loads into a `W` register (`ldrsb`/`ldrsh` in every addressing form,
  `ldursb`/`ldursh`, `ldtrsb`/`ldtrsh`) sign-extend to 32 bits and zero bits 63:32, as the
  Arm ARM's `X[t, 32] = SignExtend(data, 32)` does and an Apple M4 does when run natively.
  Upstream sign-extended them into all 64 bits, and zero-extended the `ldursb`/`ldtrsb`
  byte. Each of the eight `Rt_GPR32` constructors now lifts as
  `local tmp:4 = sext(*:N addr); Rt_GPR64 = zext(tmp);`; the `X` forms, `ldrsw` and
  `ldapursb`/`ldapursh` were already right. Re-apply with
  `scripts/sleigh/apply_aarch64_w_signed_loads.py`. Upstream: NationalSecurityAgency/ghidra#6471.
- `AARCH64/AARCH64base.sinc` (and the three compiled `AARCH64*.sla`): writes to a `W`
  register zero bits 63:32 of `X` (Arm ARM: the `X[]` setter stores `ZeroExtend(value, 64)`)
  in the forms upstream wrote as a bare `W` assignment, which kept the old upper half: the
  LSE atomics `LD{ADD,CLR,EOR,SET,SMAX,SMIN,UMAX,UMIN}` and `SWP` (byte, halfword and word,
  every ordering), `LDLARB`/`LDLARH`/`LDLAR`, `LDAPRB`/`LDAPRH`/`LDAPR` and `CAS`/`CASP`
  with `W` registers. Each now assigns `zext(...)` to the `X` register. Evidence: an Apple
  M4 run natively (the native differential, fission-systems/Fission#1067 and #1057).
  Re-apply with `scripts/sleigh/apply_aarch64_w_dest_zero_extend.py`.
  The same file compares the byte and halfword `LDSMAX`/`LDSMIN`/`LDUMAX`/`LDUMIN` at the
  element width (`Max(SInt(data), SInt(value))` over 8 or 16 bits); upstream compared the
  loaded element with the whole 32-bit `Ws`, so the stored maximum could be the register's
  low byte (#1069). Re-apply with `scripts/sleigh/apply_aarch64_lse_minmax_width.py`.
- `AARCH64/AARCH64base.sinc` (and the three compiled `AARCH64*.sla`): 64-bit `CASP`
  compares and stores the pair in register order (Rs/Rt at the lower address, Rs+1/Rt+1
  above it, in both byte orders, per the Arm ARM `CASP` pseudocode); upstream swapped them
  for little-endian, so a matching compare failed and no store happened (found by an Apple
  M4 run once Fission's attach-table holes were fixed, fission-systems/Fission#1391).
  Re-apply with `scripts/sleigh/apply_aarch64_casp_pair_order.py`.
- `AARCH64/AARCH64base.sinc` (and the three `AARCH64*` digests in `compiled.sha256`):
  `MSR NZCV, Xt` and `MRS Xt, NZCV` have dedicated constructors backed by the condition-flag
  varnodes `NG`/`ZR`/`CY`/`OV` (Arm ARM C5.2 NZCV: `MSR NZCV, Xt` sets `PSTATE.{N,Z,C,V}`
  from `Xt<31:28>` with `N=31, Z=30, C=29, V=28`; `MRS Xt, NZCV` returns them in bits `31:28`
  with all other bits zero). Upstream routed `nzcv` through the generic `CopReg` MSR/MRS
  constructors, which copied to/from an isolated `nzcv` pseudo-register that no flag reader
  or writer touches (#1794; evidence: Arm ARM C5.2 NZCV and native differential on an Apple
  M4 Pro). Other `CopReg` system-register accesses are unchanged. Re-apply with
  `scripts/sleigh/apply_aarch64_msr_mrs_nzcv.py`.
- `AARCH64/AARCH64ldst.sinc` (and the three compiled `AARCH64*.sla`): `LD1`..`LD4` and
  `LD1R`..`LD4R` with a 64-bit arrangement (`.8B/.4H/.2S/.1D`) zero bits 127:64 (and the SVE
  upper bits) of every destination, as `V[t, 64] = rval` does; upstream left them, marked
  `# neglected zexts`. The 41 constructors now call `zext_zd`, as the spec's other 64-bit
  SIMD results do (#1067, native evidence). Re-apply with
  `scripts/sleigh/apply_aarch64_ld_vpr64_zero_upper.py`.
- `x86/lockable.sinc` (and the compiled `x86.sla`, `x86-64.sla`): `XADD m, r` stores the
  sum before it writes the register, and reads the memory operand once (SDM: `TEMP := SRC +
  DEST; SRC := DEST; DEST := TEMP` with the address formed before execution). Upstream wrote
  the register first, so `xadd byte ptr [rbx], bh` stored through the updated RBX (#1053).
  `XCHG m32, r32` zero-extends the register into 64 bits (`check_Reg32_dest`), as every
  32-bit register write does in 64-bit mode (#1060). Re-apply with
  `scripts/sleigh/apply_x86_xadd_xchg_memory_forms.py`.
- `x86/ia.sinc` (both x86 entry streams): x87 non-faulting stack operations maintain
  the physical Tag Word using `(TOP + logical_index) & 7`; logical ST views rotate
  when TOP changes without discarding physical register bytes. Push and pop change
  the physical slot tag, FFREE uses its encoded index, result writers classify
  canonical ext80 payloads, and comparison preserves sticky status and TOP.
  The existing 28-byte FLDENV layout rotates the views to the restored TOP;
  FRSTOR loads logical ST values and synchronizes C0–C3. Re-apply with
  `scripts/sleigh/apply_x86_x87_stack_state.py`. This is not full stack-fault
  delivery, MMX aliasing, or coverage of alternate environment layouts.
- `x86/ia.sinc` (both x86 entries): checked simple pushes and register/extended
  stores preserve destination/TOP on unmasked stack faults, write indefinite
  results when masked, and expose pending exceptions through `x87CheckPending`
  on waiting instructions (not FN forms). Re-apply with
  `scripts/sleigh/apply_x86_x87_stack_faults.py` after the stack-state script.
  Arithmetic empty operands, composite pushes and narrow stores are not yet covered.
- `x86/ia.sinc` (both x86 entries): MMX physical alias entry for MOVD/MOVQ,
  MOVNTQ, MOVQ2DQ/MOVDQ2Q and basic packed add/subtract/bitwise operations.
  Entry rotates ST views to TOP=0, sets all physical tags valid, and writes
  0xffff into the destination high word; EMMS rotates to TOP=0 and empties tags.
  Re-apply using `scripts/sleigh/apply_x86_x87_mmx_alias.py` after stack faults.
  Remaining MMX and 3DNow constructors and exact memory-fault ordering are not covered.
- `x86/*.cspec` (all ten): two Fission additions read by `fission-cspec` for the decompiler;
  the lifted p-code and every digest are unchanged. A `<callotherfixup
  targetop="x87CheckPending">` with an empty body: Ghidra's contract, the decompiler sees
  nothing in place of the op (the emulator still executes it). A `<fission_register_state>`
  element (Fission's own, not a Ghidra element) with the x87 state the calling convention
  fixes: an empty stack with TOP 0 on entry, and after a call an empty stack or one or two
  return values (ST0, or ST0 and ST1). The decompiler proves the stack-fault checks above
  from it (`KnownBitsAnalysis` in `fission-pcode-ir`). Re-apply with
  `scripts/sleigh/apply_x86_x87_cspec_facts.py`.
- `x86/ia.sinc` (and the compiled `x86.sla`, `x86-64.sla`): `0x90` is a NOP, and `F3 90`
  PAUSE, only when REX.B is 0; with REX.B it is `xchg r8d, eax` (`90+rd`), and REX.W/R/X
  alone no longer turn it into a 32-bit `xchg eax, eax` that clears RAX[63:32] (#1059). A
  repeated `0x66` prefix keeps the operand-size override instead of toggling it back
  (`66 66 03 e8` is `add bp, ax`, #1061): the first one sets `prefix_66` and later ones
  match a constructor that changes nothing. `SHR` and `SHRD` leave OF alone when the masked
  count is 0 and set it per the SDM for a count of 1 (#1051); upstream's `shrflags`/
  `shrdflags` had the two cases swapped. `PUSHF`/`PUSHFD`/`PUSHFQ` store reserved bit 1 as 1
  (#1052). Evidence: an x86-64 host run natively (the native differential) and the SDM
  sections cited in the script, except for `F3 90` with REX.B, where host CPUs disagree:
  an Intel Xeon 6975P-C CI runner executes `f3 41 90` as PAUSE (RAX and R8 unchanged), while
  an AMD EPYC 7763 runner executes it as `xchg r8d, eax`. The spec follows the `90+rd`
  encoding (the AMD behaviour); the baseline marks that divergence `@host` (#1059).
  Re-apply with `scripts/sleigh/apply_x86_prefix_and_flag_fixes.py`.
- `x86/ia.sinc`, `x86/lockable.sinc`, `x86/avx.sinc` (and the compiled `x86.sla`, `x86-64.sla`): AF is set
  by every add/subtract form, as the carry or borrow out of bit 3 (SDM Vol. 1, 3.4.3.1);
  upstream never wrote it (#1048). `addflags`, `subflags`, `addCarryFlags`,
  `subCarryFlags` and `negflags` compute `AF = ((a ^ b ^ result) & 0x10) != 0` from their
  operands, and INC/DEC set it from the low nibble, so ADD, ADC, SUB, SBB, CMP, CMPS,
  SCAS, NEG, INC, DEC, XADD, CMPXCHG and CMPccXADD all write it. The SSE
  float-to-integer conversions `CVTSD2SI`/`CVTSS2SI`/`CVTPD2DQ`/`CVTPS2DQ`, the MMX forms
  `CVTPD2PI`/`CVTPS2PI`, and the scalar VEX forms `VCVTSD2SI`/`VCVTSS2SI` round to
  nearest with ties to even (MXCSR.RC = 00, the default; other modes are not modelled)
  instead of upstream's ties-away `round`, truncation, or missing `trunc` (`CVTPS2PI` and
  `VCVTSD2SI Reg64` wrote float bits into an integer register, #1049, #1396), and they and
  `CVTTSD2SI`/`CVTTSS2SI`/`CVTTPD2DQ`/`CVTTPS2DQ`/`CVTTPD2PI`/`CVTTPS2PI`/`VCVTTSD2SI`/
  `VCVTTSS2SI`/`VCVTTPD2DQ`/`VCVTTPS2DQ` return the integer indefinite (`0x80000000`,
  `0x8000000000000000`) for a NaN, an infinity or an out-of-range result (#1050, #1396).
  The rounding is built exactly from `floor`, as `apply_aarch64_frint_exact.py` does, and
  `VCVTSS2SI`/`VCVTTSD2SI`/`VCVTTSS2SI` `Reg32` also use `check_Reg32_dest` to zero-extend
  into 64 bits. The EVEX forms and userop-lifted `VCVTPS2DQ`/`VCVTPD2DQ` remain unchanged.
  Evidence: an x86-64 host run natively (the native differential) and the SDM sections
  cited in the script. Re-apply with `scripts/sleigh/apply_x86_af_and_cvt.py`.
- `x86/ia.sinc` (and the compiled `x86-64.sla`; `x86.sla` is unchanged): `EXTRACTPS` with a
  memory destination stores 32 bits. Upstream's 64-bit constructor took `rm64` for every
  ModRM destination, so `extractps qword ptr [rdi], xmm2, 2` also overwrote the four bytes
  after the destination. It now requires `mod=3` (`Rmr64`); memory forms use the `rm32`
  constructor (SDM Vol. 2A: `EXTRACTPS reg/m32, xmm1, imm8`). Evidence: the x86-64 native
  differential (#1355). Re-apply with `scripts/sleigh/apply_x86_extractps_memory_form.py`.
- `x86/avx.sinc` (and the compiled `x86.sla`, `x86-64.sla`): the VEX.128 scalar
  `VADDSD`/`VADDSS`/`VMULSD`/`VMULSS`/`VSUBSD`/`VSUBSS` constructors wrote only the
  scalar result and zero-extended it into the whole destination, dropping SRC1 bits
  127:64 (SD) or 127:32 (SS). SDM Vol. 2A gives `DEST[127:64] := SRC1[127:64]` (or
  `127:32` for SS) and zeroes bits above 128; they now copy those lanes from `vexVVVV`
  (#1807; evidence: x86-64 native differential and the `vector_userops` integration
  test). Re-apply with `scripts/sleigh/apply_x86_vex_scalar_preserve.py`.
- `AARCH64/AARCH64sve.sinc`, `AARCH64sve2.sinc` (new), `AARCH64base.sinc` and the three
  `AARCH64*.slaspec` (and the three compiled `AARCH64*.sla`), from comparing Kuna's fixes
  with the Arm ARM. SVE cannot run on the Apple M-series host of the native differential
  (no non-streaming SVE), so these follow the pseudocode and are checked by lift tests
  (`runtime/arm_state_semantics_tests.rs`): `CNTB/H/W/D` and the zeroing `LD1W {Zt.S}`
  (scalar plus immediate, scalar plus scalar) and `DUP Zd.S, Wn` no longer pass the old
  destination to their user op (it is not an input: `X[d] = count * imm`, Pg/Z zeroes);
  `WHILELO`/`WHILELS`/`WHILELT`/`WHILELE` set NZCV as `PredTest` does (N first lane
  active, Z none, C last lane not active, V clear; the active prefix is compared with the
  lane count. For LS/LE the pseudocode's `operand1 + 1` wraps at the scalar width, so with
  limit = UINT_MAX / INT_MAX every compare holds, every lane is active and NZCV = 1000)
  where upstream left the flags of an earlier instruction; SVE2 `EOR3` (`Zdn = Zdn ^ Zm ^ Zk`), absent from
  12.2, is a new constructor in `AARCH64sve2.sinc` (included after
  `AARCH64instructions.sinc`; only EOR3 so far). The `CASP` pair (64- and 32-bit) ending in
  XZR/WZR (`Rs` or `Rt` = 30) reads zero for `X[31]` and discards its writeback instead of using the
  `xzr` varnode as a register (an Apple M4 stores the new pair; upstream did not, found by
  a curated native-differential case). `AARCH64_base_PACoptions.sinc`: with ShowPAC=0 each
  `PAC*`/`AUT*` (register and Z forms), `*1716`, `XPACI` and `XPACD` copies its register
  onto itself instead of lifting no p-code, so a function whose only write to x0 is one
  no longer decompiles as `void f(void)`; a modelling choice (the PAC bits are not
  modelled; hardware changes the register), not a hardware result. Re-apply with
  `scripts/sleigh/apply_aarch64_sve_dataflow_and_while_flags.py`. Not changed: the B/H/D
  sizes of `DUP` and of every `LD1*` (and the `LD1W` gather and `.D` forms) keep their
  old-destination argument; the other `WHILE*`
  families (`WHILEGE`, SVE2) do not exist in 12.2.
- `AARCH64/AARCH64neon.sinc` (and the three `AARCH64*` digests in `compiled.sha256`):
  Advanced SIMD user ops have no p-code body, so their operand list is the only record of
  what the instruction reads (Arm ARM C7.2). `SDOT`, `UDOT`, `FCMLA`, `BFDOT` and the
  `.8H`/`.4S` `UQRSHRN2` read `Vd`; `SUDOT`, `USDOT` and `BFDOT` by element pass the
  4-byte element group (upstream passed a subtable with no export, so they did not lift)
  and their Q=0 forms write 64 bits; `FCMLA` passes its arrangement's lane size, and by
  element the whole complex pair; `URHADD .2S` passes 4; `UQRSHRN2 .4S`, `SQRSHRN .8B`,
  `SMAXP .16B` and `FMAXP Dd, Vn.2D` call their own user op; `SRHADD` writes `Vd`, not
  `Vn`; `FRSQRTS Hd` reads `Hm`; the scalar `SQSHRN`/`SQSHRUN` forms read `Vn`, not `Vd`;
  `URSHR Dd` takes the 64-bit shift immediate, so the emulator's `shift + 64` workaround
  is gone. Upstream has these too; the declarations of the user ops are unchanged.
  Re-apply with `scripts/sleigh/apply_aarch64_neon_operands.py`.
- `AARCH64/AARCH64neon.sinc` and `AARCH64/AARCH64instructions.sinc` (and the three
  `AARCH64*` digests in `compiled.sha256`): `SQABS` lifted as the wrapping `MP_INT_ABS`
  user op, so the most negative value stayed negative. A scalar form is now p-code that
  saturates and a vector form calls `NEON_sqabs` with the lane size (FPSR.QC is not
  modelled). The fixed-point `.4H`/`.8H` `SCVTF`/`UCVTF` read their shift with the 32-bit
  table and got `fbits + 16`, which the emulator handler undid; they use the 16-bit one,
  and the handler's workaround is gone. The fixed-point `UCVTF` forms passed `fbits` as
  one byte, the size of a lane size constant, so `ucvtf d0, d1, #2` read like a
  conversion of 2-byte lanes; it is 4 bytes, as for `SCVTF`. The conversions stay user
  ops: the decompiler does not put per-lane part writes back into the register, and it
  prints the p-code forms of the unsigned and fixed-point ones wrongly. Re-apply with
  `scripts/sleigh/apply_aarch64_neon_sat_abs_int_to_fp.py`.
- `AARCH64/AARCH64neon.sinc`, `AARCH64/AARCH64sve.sinc` and `AARCH64/AARCH64base.sinc` (and
  the three `AARCH64*` digests in `compiled.sha256`): a write of `V[d, width]` or
  `X[d, 32]` zero-extends into the whole register (Arm ARM), which plain p-code forms
  did and 446 user-op and CSSC constructors did not, so the old upper bits survived in
  the lift. Each now ends with `zext_zb`/`zext_zh`/`zext_zs`/`zext_zd` or `zext_rs`;
  `SQRDMLAH`/`SQRDMLSH`, whose one constructor covers several widths, are split on the
  size field or Q. 128-bit writes still leave the SVE bits 255:128 alone, in user-op and
  plain forms alike. Re-apply with `scripts/sleigh/apply_aarch64_userop_dest_zero_extend.py`.
- `ARM/ARM.sinc`, `ARMinstructions.sinc`, `ARMTHUMBinstructions.sinc`, `ARMneon.sinc` (and the
  sixteen compiled `ARM*.sla`): `VCMP`/`VCMPE` set C for unordered operands (FPCompare gives
  NZCV = 0011; upstream's `op2 f<= op1` is false for a NaN); scalar `VCVT` from a signed or
  unsigned 32-bit integer to single or double is `int2float` (upstream's user ops
  `VectorSignedToFloat`/`VectorUnsignedToFloat` are not evaluable; round to nearest, other
  FPSCR.RMode values are not modelled; the half-precision forms are unchanged); `MCR`,
  `MRC`, `MCR2`, `MRC2` (A32 and Thumb) pass the encoded CRn/CRm numbers instead of the
  never-written `cr0`..`cr15` registers; Thumb `MCRR`/`MCRR2`/`MRRC`/`MRRC2` stay available
  when `CDE` is defined (ARMv8-M), since CDE takes coprocessor field `0b1110`, not the
  `0b1100` of the 64-bit transfers; `MRS Rd, <banked register>` (A1, `SYSm = M:M1`) decodes
  as a user op `readBankedReg(SYSm)`; `MRS Rd, CPSR` returns GE<3:0> and the control bits
  (user op `readCPSRControl`) and `MSR CPSR_<fields>` writes GE, the control bits
  (`writeCPSRControl`) and, in the immediate form too, N Z C V Q; the A32 single-register
  `POP {pc}` (`ldr pc, [sp], #4`) is `return [pc]` (upstream: `goto [pc]`, decompiled as a
  call through the unassigned LR) unless `LRset` marks an indirect call. Evidence: Arm ARM
  pseudocode (A32/Thumb cannot run natively on the host); each has a lift test. Re-apply
  with `scripts/sleigh/apply_arm_architectural_state_and_coprocessor.py`. Not changed:
  `CDP`, `LDC`, `STC`, `MCRR` and `MRRC` still pass their `cr` pseudo-registers, and the
  Thumb A-profile `mrs Rd, apsr` keeps upstream's lift (only the A32 `MRS` was changed).
- `x86/ia.sinc`, `x86/avx512.sinc` (and the compiled `x86.sla`, `x86-64.sla`): seven lifts that
  disagree with the Intel SDM, found by triaging the fixes the Kuna decompiler made to its
  copy of the Ghidra specs against these 12.2 files (judged by what the instruction does, not
  by Kuna's text; two of Kuna's other fixes, GH-9184 and GH-8790's `0F 18`, 12.2 already has).
  (1) A REX prefix that a legacy prefix follows is ignored (SDM Vol. 2A, 2.2.1): upstream
  read the second prefix as the opcode, so `f3 48 67 ab` and `48 67 f3 48 a5` did not decode;
  an x86-64 constructor now undoes the REX (bits and operand size) and decodes on.
  (2) VMX instructions set CF and ZF from their status and clear the other arithmetic flags
  (SDM Vol. 3C, 31.2): INVEPT, INVVPID, VMCLEAR, VMLAUNCH, VMRESUME, VMPTRLD, VMWRITE, VMXOFF
  and VMXON return 0, 1 or 2 (VMsucceed, VMfailValid, VMfailInvalid) from their userop,
  VMREAD takes it from a new `vmx_status` userop, and VMPTRST stores the VMCS pointer to its
  operand (upstream passed the operand in and wrote nothing). (3) UIRET sets RSP to the third
  popped value (upstream popped into RSP and then added 8 to it) and TESTUI clears OF, SF, ZF,
  AF and PF. (4) `VGATHERPF{0,1}{D,Q}P{S,D}` take the VSIB operand VSCATTERPF already uses,
  so the ZMM/YMM index is named and no dword is loaded (upstream read the index as a general
  register); `z_vm64z` is defined in the 32-bit build for them. (5) BOUND checks its limits:
  it loads the two signed limits at the operand width and calls the side-effecting userops
  `x86_bound_check16`/`x86_bound_check32` (upstream lifted it to nothing). (6) RDTSC, RDPMC
  and XGETBV zero-extend EAX and EDX into RAX and RDX in 64-bit mode. (7) In the 32-bit build
  `rel16` truncates the target to 16 bits after a 0x66 prefix (SDM: `tempEIP AND 0000FFFFH`);
  the default-16-bit modes keep upstream's flat-address form (`protectedMode` is 0 in
  `x86.pspec`, so it cannot tell them apart), and x86-64 is unchanged. Not changed: `FIST`/
  `FISTP`/`FISTTP` still lift as `round`/`trunc` and ignore FPUControlWord.RC; modelling it
  needs a rewrite that restores `(int)x` for the round-toward-zero idiom, in the decompiler.
  Evidence: the SDM sections cited in the script and a before/after lift of the encodings in
  `crates/fission-sleigh/tests/integration/x86_kuna_parity.rs` (each test fails on the
  released `.sla`); 2,000,000 random strings per mode (x86-64 and x86-32) lifted with
  both specs differ only in the instructions above. Re-apply with `scripts/sleigh/apply_x86_kuna_parity.py`.
- `x86/avx512.sinc`, `x86/avx512_manual.sinc`, `x86/macros.sinc` (and the compiled `x86.sla`,
  `x86-64.sla`): EVEX memory destinations under an opmask write the enabled elements only (SDM
  Vol. 1, 15.6.1). Upstream stored every element of `VMOVDQ{A,U}*`, `VMOVS{D,H}`,
  `VPCOMPRESS*` and `VPMOVUSQD` destinations (or a userop's result, or what memory held), and
  merged the others by reading and rewriting the whole destination. Each of the 120
  constructors with an opmask and a memory destination is split: with `k0` it is what it was
  (except `VMOVSD`, `VPMOVUSQD m64` and `VPMOVQD xmm`, which were wrong), with a mask it reads
  no memory: a scalar stores its element under an intra-instruction branch, and more elements
  are one user operation, `masked_store` or `compress_store` (address, value, mask, element
  bytes; contract in `macros.sinc`), which the decompiler prints as one statement and
  `fission-emulator` expands into one guarded store per element. Both memory
  forms say `mod!=3`, because the split makes them overlap the register form of the opcode
  otherwise. The same script corrects the compressed displacements of `VPCOMPRESSB/W`,
  `VMOVSH` and `VEXTRACT*32X4/32X8/64X4`, and the register forms of these families that ignored
  the mask, decoded ZMM as XMM or wrote the wrong register or width. Register forms of
  `VPCOMPRESSB/W` and `VPEXPANDB/W` did not read their destination, so their userop now takes
  it (zero under `{z}`) after the mask, and `VSQRTSD/SS/SH` under `{z}` kept the old element
  instead of zeroing it. Truncations, compresses into registers, extracts and `VCVTPS2PH` still
  take their value from the userop, and register `VPCOMPRESS{D,Q,PS,PD}` still applies the mask
  by element position, which is right only for a full or empty mask. No AVX-512 hardware was
  available: the evidence is the SDM and the emulator tests `evex_masked_store`.
  Re-apply with `scripts/sleigh/apply_x86_evex_masked_stores.py`.
- `x86/ia.sinc`, `x86/pclmulqdq.sinc`, `x86/avx2.sinc` (and the compiled `x86.sla`, `x86-64.sla`):
  constructors for instructions that did not decode. VEX.256 `VAESENC`, `VAESENCLAST`,
  `VAESDEC` and `VAESDECLAST` run the 128-bit forms' userop on each lane; VEX.256
  `VPCLMULQDQ` multiplies both lanes in one loop; the VEX (AVX-IFMA) `VPMADD52LUQ` and
  `VPMADD52HUQ` (128 and 256 bits) add the low or high 52 bits of the 104-bit product to the
  destination (SDM Vol. 2C). All clear the register above the result. AES and carry-less
  multiply were compared with an x86-64 host run natively and the published vectors; no
  AVX-IFMA host was available, so `VPMADD52*` is checked against the SDM's operation. Re-apply
  with `scripts/sleigh/apply_x86_vex_wide_crypto_ifma.py`.
- `Loongarch/{loongarch32_instructions,loongarch64_instructions}.sinc` (and the four
  compiled `Loongarch/*.sla`): (1) `rotr.w`, `rotri.w`, `rotr.d` and `rotri.d` now use
  logical right shift (`>>`) and bitwise OR (`|`) instead of arithmetic right shift (`s>>`)
  and `+`, which corrupted MSB=1 operands. (2) `slli.d`, `srai.d` and `srli.d` mask the
  6-bit shift immediate with `& 0x3f` instead of `& 0x1f`, fixing 32..63-bit immediate shifts.
  (3) `bstrins.w` and `bstrins.d` insert `(RJ & mask) << lsb` into `RD[msb:lsb]` instead of
  upstream's `bstrpick` copy-paste that read `[msb:lsb]` into `RD[len-1:0]`. Evidence: the
  LoongArch Reference Manual Vol. 1 v1.10, 2.2.2.1-2.2.2.4 (`ROTR`/`ROTRI` rotate the 32- or
  64-bit value; the `.D` immediate shifts take a 6-bit `ui6`) and 2.2.3.8 (`BSTRINS.{W/D}`
  replace `rd[msb:lsb]` with the low bits of `rj`), and Fission's emulator on raw blobs
  (`fission_cli call`): `rotri.w` of `0x80000001` by 1 gives `0xffffffffc0000000` (upstream:
  `0x40000000`), `srli.d` of `1<<63` by 37 gives `0x4000000` (upstream shifted by 5),
  `bstrins.d a0, a1, 15, 8` with `a1 = 0xab` gives `0x111111111111ab11` (upstream cleared
  `a0[7:0]` instead). Re-apply with `scripts/sleigh/apply_loongarch_rotate_shift_bitfield_fixes.py`.
- `Loongarch/loongarch.dwarf` (new) and the four `<language>` entries of `Loongarch/loongarch.ldefs`:
  upstream Ghidra 12.2 ships no DWARF register mapping for LoongArch, so DWARF-described
  LoongArch binaries had no DWARF-to-register table. The file maps the LoongArch ELF psABI's
  DWARF numbering (0-31 the integer registers `zero`..`s8`, 32-63 `fa0`..`fs7`, CFA `sp` + 0)
  and each language names it with `<external_name tool="DWARF.register.mapping.file"/>`.
  No `.slaspec` changes, so `compiled.sha256` is unchanged. Re-apply with
  `scripts/sleigh/apply_loongarch_dwarf_register_mapping.py`.
- `PowerPC/ppc_64_{le,be}.slaspec` (and compiled `PowerPC/ppc_64_{le,be}.sla`): include the
  Power ISA `isel` constructor (identical to `quicciii.sinc`, which upstream includes only in
  `ppc_64_isa_*`) so default 64-bit PowerPC ELF selection decodes `clang -O2` `iselgt`
  instructions instead of failing with `DecodeNoMatch`. Evidence: Fission's emulator on a raw
  `cmpd r4, r5; iselgt r3, r4, r5; blr` blob returns the larger of `r4` and `r5` (7 for 7/3,
  9 for 2/9). Re-apply with `scripts/sleigh/apply_ppc64_isel.py`. The default 32-bit specs
  `ppc_32_{be,le}.slaspec` have it too (`scripts/sleigh/apply_ppc32_isel.py`).
- `ARM/ARMv8.sinc` and `ARM/ARMneon.sinc` (and the eight `ARM6`/`ARM7`/`ARM8`/`ARM8m` digests in
  `compiled.sha256`; `ARM4`/`ARM5` have no VFP): the `vcvt.{u32,s32}.{f32,f64}` constructors
  (`ARMv8.sinc`) and `vcvt<r>.s32.{f16,f32}` (`ARMneon.sinc`) select the result of Arm ARM F6.1.61
  `FPToFixed(.., FPRounding_ZERO)` themselves, as the AArch64 `# Fission: FPToFixed` blocks do:
  signed saturates to `0x80000000`/`0x7FFFFFFF` and a NaN is 0; unsigned is 0 for a NaN or a
  negative and `0xFFFFFFFF` at or above 2^32. Upstream wrote them as a raw `trunc`:
  `vcvt.u32.f32` as `zext(Sm f> 0) * trunc(Sm)` at four bytes, which leaves the signed range for
  every value in [2^31, 2^32) (3e9 depended on what an out-of-range `FLOAT_TRUNC` returned), and
  the f64 forms truncated to eight bytes and kept the low four (modular, not saturating).
  The unsigned f32 form subtracts 2^31 before the signed `trunc` and restores the bit. Not
  changed: the scalar `vcvt<r>.u32.{f16,f32,f64}` and `vcvt<r>.s32.f64` in `ARMneon.sinc` are user
  ops (`VectorFloatToUnsigned`/`VectorFloatToSigned`; the emulator has no handler, so they count as
  unhandled userops and leave 0), and the rounding mode `r` is still ignored by the signed forms.
  The `ARMv8.sinc` constructors exist only in the ARM8/ARM8m languages; ARM6/ARM7 move because of
  the `ARMneon.sinc` `s32.f16`/`s32.f32` edit. Evidence:
  `float_varnodes::arm32_vcvt_to_integer_saturates_per_the_manual` (emulator, ARM:LE:32:v8; first
  failure with the upstream spec: `vcvt.s32.f32 3e9`, got 3000000000, want 2147483647; the unsigned
  `vcvt.u32.f32 3e9` is right there only through the evaluator's low-bits mask). Re-apply with
  `scripts/sleigh/apply_arm_vcvt_to_int_guards.py`.
- `PowerPC/ppc_instructions.sinc` (and the 18 `PowerPC/ppc_*` digests in `compiled.sha256`):
  `fctid`, `fctidz`, `fctiw`, `fctiwz` and their `.` forms select the result themselves
  (`# Fission: FPToFixed`): saturate to the signed range of the result and a NaN gives the most
  negative value (`0x80000000` / `0x8000000000000000`; Power ISA Book I, floating-point convert
  to integer; the section number 4.6.7 was cited from memory and is not confirmed against the
  PDF). Upstream wrote `trunc(fB)`, and an arch-wide `FLOAT_TRUNC` rule cannot serve both these
  and the e500 SPE conversions (`efdctsiz` clips with an unsigned compare, so a NaN must be 0
  there). Known deviation kept: `fctid` and `fctiw` truncate (round toward zero) like the `z` forms
  and ignore FPSCR[RN], where hardware rounds per RN (to nearest by default: -2.9 gives -3); only
  the NaN and out-of-range results are guarded, and the test asserts rounding-sensitive rows for
  the `z` forms only. Not changed: `fctidu[z]`/`fctiwu[z]` (`FPRC.sinc`), whose out-of-range arithmetic is
  wrong (fission-systems/Fission#2009). Evidence: `float_varnodes::ppc_fcti_*` (emulator; the
  first fails with the upstream spec). Re-apply with `scripts/sleigh/apply_ppc_fcti_guards.py`.
- `Sparc/SparcV9.sinc` (and the compiled `Sparc/SparcV9_{32,64}`): the `save` macro spills
  local slot `+2` from `%l3` instead of `%l2`, and `restore` reloads `%l7` from `%l6`'s local
  slot (`+6`) instead of its own (`+7`). A plain SPARC leaf using `save`/`ret`/`restore` therefore
  returns with `%l2`/`%l7` changed (callee-saved ABI violation; see the emulator test
  `sparc_window_semantics::save_and_restore_preserve_callee_saved_locals`). Re-apply with
  `scripts/sleigh/apply_sparcv9_window_local_registers.py`.
- `Sparc/SparcV9.sinc`: `br{z,lez,lz,nz,gz,gez}` and the `cs`, `neg` and `vs` conditions are read
  before the delay instruction runs; `casa`/`casxa` with ASI 0x80 (`cas`, `casx`) use RS1 as the
  address instead of the user op `segment`; `fdtoi` writes a single and `fstox` a double register;
  `ldd`/`ldda`/`std`/`stda` move two words through the even/odd pair. Not changed: the quad
  conversions and the `%asi` form of `casa`. Re-apply with
  `scripts/sleigh/apply_sparcv9_delay_slot_and_pairs.py`.
- `RISCV/riscv.{table,rv32b,rv32d,rv32f,rv64b,rv64d,rv64f,rvc}.sinc`: `fmv.x.w`/`fmv.x.d` copy the
  register's bits; `fcvt.{w,wu,l,lu}.{s,d}` round as `rm` (or `frm`) says, the signed forms as a
  plain `trunc` and the unsigned ones as the user op `float_to_unsigned` (p-code has no unsigned
  `trunc`), so a C cast lifts to a conversion and the out-of-range result (saturation, NaN to the
  maximum) is the emulator's RISC-V rule (`TruncOverflow::SaturateNanMaximum`); `c.jalr`
  reads its target before writing `ra`; Zba, Zbb and Zbs have semantics and their ratified
  mnemonics instead of `unimpl`. Not changed: Zbc, the draft-only bit-manipulation instructions, and
  `fcsr`, which is not linked to `frm`. Re-apply with
  `scripts/sleigh/apply_riscv_float_moves_rounding_bitmanip.py`.
- `Loongarch/{loongarch_main,loongarch32_instructions,loongarch64_instructions}.sinc`: `f[n]madd`
  and `f[n]msub` add the register `fa` instead of its number; `sc.w`/`sc.d` write 1 to `rd` (the
  store is modelled as always succeeding); `bytepick.{w,d}`, `revh.d` and `revh.2w` select the
  manual's bytes. Re-apply with `scripts/sleigh/apply_loongarch_fma_sc_bytepick.py`.
- `PowerPC/{ppc_common,ppc_embedded,ppc_instructions}.sinc`: `lwarx` sets the reservation, `ldarx`
  exists beside `stdcx.` (only where `ppc_isa.sinc`, which has its own, is not included), and `stwcx.`/`stdcx.` store RS, set CR0 and clear the reservation;
  `mfxer`/`mtxer` read and write the SO, OV and CA flags; `lhbrx`/`lwbrx` reverse in little-endian
  mode too; the FP record forms put OX in CR1, not CR3. Not changed: arithmetic does not compute OV32
  and CA32. (`lbarx`/`lharx`/`stbcx.`/`sthcx.` became p-code with
  `apply_powerpc_vsx_operations.py`, below.) Re-apply with
  `scripts/sleigh/apply_ppc_reservation_xer_byte_reverse.py`.
- `MIPS/{mips,mips32Instructions,mips64Instructions,mipsfloat}.sinc`: `clz`/`clo` count in the low
  word; `drotrv` complements the shift against 64; `c.cond.{s,d}`, `bc1{f,t}[l]`, `mov{f,t}` use the
  FCSR bit of the condition code they name; `c.ueq` is true for unordered operands. Not changed:
  the paired-single forms and microMIPS. Re-apply with
  `scripts/sleigh/apply_mips_word_count_and_fcc.py`.

- The same four families, `{RISCV,Loongarch,PowerPC,MIPS}`: `f[n]m{add,sub}` round once, through the
  user operations `fused_multiply_add` and `fused_multiply_sub`; a RISC-V single written to a
  64-bit register sets its upper half; LoongArch `ftint*`/`frint`, MIPS `cvt.{w,l}`, `round.{w,l}`
  and `rint` (microMIPS too), and Power `fctid`/`fctiw` round through `floor`, `ceil`, `roundeven` or
  `round_to_integral(x, mode)`; `ftint*.l.s` and `trunc.l.s` write 64 bits, `ffint.s.l` reads its
  source. The emulator implements the four user operations for every ISA. Not changed: MIPS
  `[n]madd`/`[n]msub`, Power's sign of a NaN result of `fnm*`, and NaN2008 selected by FCSR. MIPS
  `rint` is checked by the compiler only: no Release 6 instruction decodes yet. Re-apply with
  `scripts/sleigh/apply_fused_multiply_add_and_rounding.py`.

  These are checked by `risc_isa_semantics` (emulator; every group fails with the previous spec), whose
  expected values also match QEMU 8.2.2. The section numbers in the script headers were cited from
  memory and are not confirmed against the PDFs.
- `Hexagon/{hexagon.slaspec,hexagon.sinc,hexagon_float.sinc}` and the new `hexagon_lanes.sinc`: the
  scalar core computes with Fission's extended p-code operations (ADR 0036) instead of a user
  operation for each instruction, and P3:0, the rounding half-word products, `extract`/`insert`,
  `tableidx*`, `packhl`, `mem{b,ub}h`, the float conversions and others are fixed (the script lists
  them). Checked against QEMU 8.2.2 only (`qemu_differential::hexagon`): the manual was not
  available. Not changed: `decbin`, `sfrecipa`, `sfinvsqrta`, `sffixup*`, the `:scale` products,
  `dfmpy{fix,ll,lh,hh}`, circular addressing and USR.OVF of vector saturation (`decbin`'s
  predicate and circular addressing were fixed later, below). Re-apply with
  `scripts/sleigh/apply_hexagon_lane_operations.py`.
- `PowerPC/{altivec,vsx,ppc_isa,FPRC,ppc_common,ppc_instructions}.sinc`, `ppc_64_{be,le}.slaspec` and
  the new `ppc_lanes.sinc`: AltiVec, VSX and the instructions since ISA 2.05 are p-code with Fission's
  extended operations (ADR 0036), and the 64-bit default languages, which every ppc64 ELF file loads
  as, decode VSX and those instructions. The scripts list what computed something else before.
  Checked against QEMU 8.2.2 in both byte orders (`qemu_differential::ppc64le`, `ppc64`) and, where
  the two differ, against the Power ISA 2.07 B; the ISA 3.0 instructions against QEMU only.
  Their encodings agree with llvm-mc and objdump (`decode_differential`), except the lines in its
  baseline: 213 `ppc64be rejects` lines are gone. Not changed: AES and decimal instructions, estimates, quad precision, `l[x]vl`/`st[x]vl`, and FPSCR and
  VSCR. Re-apply with `scripts/sleigh/apply_powerpc_altivec_operations.py`, then
  `apply_powerpc_vsx_operations.py`.
- `Loongarch/{lsx,lasx,loongarch_main,loongarch_float,loongarch_double,loongarch64_instructions}.sinc`:
  LSX and LASX are p-code with Fission's extended operations (ADR 0036) instead of a user operation
  for each instruction, loads and stores included; `f{max,min}[a]`, `fcmp.{cne,sne}`, `ldle.d`,
  `movcf2gr`, `fclass` and `flogb` are fixed. Checked against QEMU 8.2.2
  (`qemu_differential::loongarch64{,_lsx,_lasx}`), the only reference for the vector extensions, whose
  manual volume is not published; `vflogb` and mode 1 of `vldi` differ from it (`baseline.txt`). Not
  changed: `fscaleb`, `crc*`, `dbar`, the exception flags of FCSR, and which NaN an instruction
  passes on, which the emulator refuses to guess. Re-apply with
  `scripts/sleigh/apply_loongarch_vector_operations.py`.
- `s390x/s390x_{main,general,bfp,vector,hfpdec}.sinc` (not from Ghidra: see the provenance section):
  storage-to-storage moves of every length, strings, packed and zoned digits, the vector facility and
  the rounding and conversions of binary floating point are p-code with Fission's extended operations
  (ADR 0036) instead of user operations. `VLM`/`VSTM` move every register, `POPCNT` reads M3 where the
  encoding has it, base register 0 of a gather or scatter is no address, and the fused operations round
  once. Checked against QEMU 8.2.2 (`qemu_differential::s390x{,_vx}`) and, where the two differ,
  against SA22-7832-12. A storage move is a loop over its bytes, or for a length up to 32, and 40, 48,
  56 and 64, moves of up to 8 bytes. Those read before they write, which is wrong only where the
  operands overlap: it is known, and the loop taken, when both have the same base register, but not
  when they have different ones. Interruptible instructions run to completion. Not changed:
  `EX`/`EXRL`, quad precision, hexadecimal and decimal floating point, vector packed decimal, `CVB`,
  `CVDG`, the forms new in z17, the privileged instructions, and the rounding mode of the FPC register
  in arithmetic. Re-apply with `scripts/sleigh/apply_s390x_operations.py`.
- `Hexagon/{hexagon_hvx,hexagon_hvx2}.sinc` and the new `hexagon_hvx_lanes.sinc`: HVX computes with
  Fission's extended p-code operations (ADR 0036). What was wrong: aligned accesses were aligned to
  64 bytes, half a vector; `if (Ps) Vdd=vcombine(Vu,Vv)` tested the opposite; `vadd` and `vsub` with
  `Qx4:carry` called each other's neighbour and left `Qx4` as it was; `Qd.h=vshuffe(Qs.w,Qt.w)` was
  the byte form; two forms of `vlut16` accumulated; `valign4` did not end its packet;
  `vwhist128(#u1)` lost its immediate; and one name stood for operations to different float formats.
  Checked against QEMU 8.2.2 (`qemu_differential::hexagon_hvx`) and, where the two differ, against
  the V73 HVX manual, 80-N2040-54. Not changed: every
  floating-point form (QEMU 8.2.2 has none), histograms, scatter and gather, `vrmpy` by a register
  pair and `zextract`. Re-apply with `scripts/sleigh/apply_hexagon_hvx_operations.py`.
- `Hexagon/{hexagon.slaspec,hexagon.sinc,hexagon_hvx.sinc,hexagon_hvx2.sinc}`: `.cur` and `.tmp` vectors reach
  the packet's other instructions (80-N2040-54, 5.2), whose words come before the load. The end of a
  packet runs FORWARD (the register takes the loaded value), EXEC (the vector instructions read and
  compute) and RESTORE (a `.tmp` register takes back what it held), then the sections it had.
  Re-apply with `scripts/sleigh/apply_hexagon_hvx_forwarding.py`, after the script above.
- `ARM/{ARMneon,ARMv8}.sinc`: VQSHL and VQRSHL (register), VQSHL (immediate) and VQSHLU are
  saturating lane operations (ADR 0036). Upstream gave all but VQRSHL the user op of VSHL, so
  saturation was lost, and modelled VQRSHL (register) with the immediate tables, so its count came
  out of the instruction bits instead of `Vn` and the 8-bit forms with `Vn` below d8 did not decode.
  The half-precision fixed-point VCVT forms say their lane size, the VFP forms their half precision;
  every unsigned fixed to floating-point VFP form lifted in the other direction; the Q-register
  `.f16.{s16,u16}` patterns matched VSHR's opcode, so `vshr.{s,u}32 qd,qm,#imm` lifted as a
  conversion; and `vcvt.f16.{s32,u32}` converted only the low half of the integer. The Q-register
  saturating shifts make their all-ones lanes with `~` on a 16-byte zero: `sext(-1:8)` printed as
  a 64-bit mask, zero in the upper half. The saturating
  shifts and `vcvt.f16.{s32,u32}` are checked against qemu-arm 8.2 (`arm_neon_semantics`, its
  recorded values); the fixed-point VCVT forms are pinned by their lifted operands
  (`arm_spec_defects`), not executed. Not changed: FPSCR.QC, the rounding modes, `vrshl`/`vrshr`,
  whose user ops drop the signedness, and the fixed-point VCVT forms stay user ops the emulator does
  not execute. Re-apply with `scripts/sleigh/apply_arm_neon_shift_vcvt.py`.
- `Hexagon/{hexagon.sinc,hexagon.slaspec}`: `circularAdd` takes the circular start register
  (`circularAdd(Rx, inc, Mu, CSu)`, which the emulator now executes), the `++I:circ(Mu)` increment
  is the signed, scaled I of the PRM instead of its low byte, and `decbin` writes P0 through
  `decbinPredicate`. Circular addressing is checked against QEMU 8.2.2
  (`qemu_differential::hexagon`); the manual was not available. QEMU 8.2.2 writes P0 (0 or 1) on
  `decbin`; the emulator does not execute `decbin`, so the values are not compared. Re-apply with
  `scripts/sleigh/apply_hexagon_circular_and_decbin.py`.
- `Sparc/SparcVIS.sinc`: `alignaddr[l]` is p-code that writes GSR.align; `faligndata`,
  `fpack16`, `fpack32` and `fpackfix` take GSR, `pdist` takes the `rd` it adds to, and
  `edge{8,16,32}[l]` set icc and xcc. `faligndata` stays a user op, which the emulator executes:
  its p-code is a logical shift right of a doubleword, and the decompiler prints that as `>>` on a
  signed value. `alignaddr[l]`, `array{8,16,32}`, `edge*` and `fpcmp*` write their destination
  through `RD`, so a write to `%g0` is discarded (upstream wrote the `rd` field, which stored into
  it). The alignment instructions are checked against QEMU 8.2.2 (`qemu_differential::sparc64`);
  the state the others now name follows the VIS definitions of those instructions and nothing here
  executes them. The other VIS operations stay user ops. Re-apply with
  `scripts/sleigh/apply_sparc_vis_state.py`.
- `MIPS/mipsmicro.sinc`: microMIPS `eret`, `eretnc` and `deret`, which were empty, return through
  EPC or DEPC as the MIPS32 `eret` does. Re-apply with
  `scripts/sleigh/apply_mips_micro_exception_return.py`.
- `RISCV/riscv.{reg,table,rv32f,rv32d,rv32q,rvv}.sinc`: `fclass.{s,d,q}` write the one-bit class
  mask as p-code (a single that is not NaN-boxed is the canonical NaN) and `fcvt.d.q` writes a
  double; `vsetvli` and `vsetvl`, which were `unimpl`, and `vsetivli`, which had no constructor,
  write `rd`, `vl`, `vtype` and `vstart`. The granted length is implementation-defined, so it comes
  from the user operation `vsetvl(avl, vtype)`, and what `vtype` reads back (`vill` for an
  unsupported setting) from `vsetvl_vtype(vtype)`; the emulator answers as QEMU does
  (`vl = min(AVL, VLMAX)`, VLEN of the 256-bit vector registers, ELEN 64). The CSRs `vstart`, `vl`,
  `vtype` and `vlenb` are named. Checked against QEMU 8.2.2 (`qemu_differential::riscv64`;
  `risc_isa_semantics` holds the expected values); the manual was read from memory, not the PDF. Not changed: every other vector instruction
  is still `unimpl`; `riscv.rv32q.sinc` belongs to no language (every entry has `FPSIZE` 64) and
  does not compile with `FPSIZE` 128, so the two Q constructors are unchecked in context; only
  `fclass.s` among the single-precision instructions reads NaN boxing. Re-apply with
  `scripts/sleigh/apply_riscv_fclass_and_vector_config.py`.
- `PowerPC/ppc_64_le.cspec`: the ELFv2 stack arguments start at `r1+96` (32-byte linkage area
  plus the 64-byte parameter save area), not at the ELFv1 `r1+112`, so the ninth and later
  arguments are recovered. Checked against GCC 13 `powerpc64le` output run under QEMU. Re-apply
  with `scripts/sleigh/apply_ppc64le_elfv2_stack_args.py`.
- `MIPS/mipsfloat.sinc`, `MIPS/mipsmicro.sinc`: `recip`/`rsqrt` divide 1.0, not the integer 1;
  `nmadd.s`/`nmsub.s` negate the whole sum. `MIPS/mips32Instructions.sinc`: `ext`, `ins` and
  `wsbh` sign-extend their word on MIPS64. Re-apply with
  `scripts/sleigh/apply_mips_reciprocal_negation_word_results.py`.
- `MIPS/mipsfloat.sinc`: Release 6 `maddf`, `msubf`, `seleqz` and `selnez` no longer require
  `ft = $f0`, and `maddf`/`msubf` round once. Re-apply with
  `scripts/sleigh/apply_mips_r6_fp_ternary.py`.
- `Loongarch/{loongarch_float,loongarch_double,lsx,lasx}.sinc`: the negated fused multiply-adds
  do not flip the sign of a NaN result. Re-apply with
  `scripts/sleigh/apply_loongarch_fnmadd_nan.py`.
- `Loongarch/loongarch_float.sinc`: `movcf2fr` writes the whole register. Re-apply with
  `scripts/sleigh/apply_loongarch_movcf2fr.py`.
- `STM8/STM8.opinion`: written by Fission; `EM_STM8` (186, binutils `include/elf/common.h`)
  selects the medium model.
- `STM8/STM8.sinc`: `SBC` keeps the incoming carry, `SUBW` sets H from bit 7, `JRH`/`JRNH` test H,
  and indexed and indirect `JP`/`CALL` branch to the effective address instead of through the byte
  stored there. Checked against uCsim 4.2.0 (`sstm8`). Re-apply with
  `scripts/sleigh/apply_stm8_carry_halfcarry_indirect_flow.py`.
- `HCS08/HCS_HC.sinc`: `BGE` is no longer `BLT`, `CPHX opr8a` reads its operand once, `DAA` is
  p-code instead of two user operations, and `TPA` reads CCR bits 6 and 5 as 1. Re-apply with
  `scripts/sleigh/apply_hcs08_branch_compare_adjust.py`.
- `8051/8051_main.sinc`: in the MCS51 build, `MOVX @Ri` takes the high address byte from P2; in
  the one-byte-SP builds (MCS51, CIP51, 80390), direct address 0x81 is the `SP` register and direct
  addresses 0-7 are `R0`-`R7` (register bank 0).
  Re-apply with `scripts/sleigh/apply_mcs51_movx_page.py`.
- `6502/`, `65816/658xx*.sinc` and `HuC6280/huc6280.slaspec`
  (`scripts/sleigh/apply_mos6502_family.py`): upstream's 6502 `ADC` dropped the carry-in from
  C and copied C into V, `SBC` left C inverted, and `JSR` pushed the next instruction's
  address. Now C/V follow the manual, decimal mode is modelled (NMOS and 65C02 flags; the
  algorithms of B. Clark, "Decimal Mode"), `JSR`/`RTS` use the pushed `PC+2`, `PHP`/`BRK` push
  B, NMOS `JMP ($xxFF)` and zero-page pointers at `$FF` wrap, and 65C02 `TSB`/`TRB`/`BIT #`
  set the documented flags. The 65816 compares set carry unsigned, `XBA` swaps, direct
  `JMP`/`JML`/`JSR`/`JSL` branch to a constant target (not the offset of a temporary), and
  `PHP` pushes M/X as decoded. A native `PLP`/`RTI` that changes M or X still calls the
  unmodelled `unknown_native_status_pull`: the decoder cannot follow it. Evidence: cc65's
  `sim65` for 6502/65C02 arithmetic, the WDC manual for the rest; the HuC6280's V flag in
  decimal mode and the 65816 were not checked against a simulator.
  Tests: `crates/fission-emulator/tests/integration/mos6502_semantics.rs`.
- `6502/6502.cspec` and `HuC6280/huc6280.cspec`: a `<fission_register_state>` says that `D` is
  0 on entry and after a call, as every calling convention for these processors has it, so the
  decompiler does not print the decimal path of each `ADC` and `SBC`. A function that sets `D`
  itself keeps it. Re-apply with `scripts/sleigh/apply_mos6502_decimal_mode_facts.py`.
- `Atmel/avr8.sinc`: a return address is big-endian in data memory, and `CALL`, `RCALL`,
  `ICALL` and `EICALL` push it byte by byte, as the hardware does; `H`, the `V` of `ADIW`,
  `LDS`/`STS` of SPL, SPH and SREG, `FMUL*` and `ELPM` follow the AVR Instruction Set Manual.
  Re-apply with `scripts/sleigh/apply_avr8_flags_stack_and_fmul.py`, then
  `scripts/sleigh/apply_avr8_push_return_address_by_byte.py`. Checked with a program built by
  avr-gcc for a 2-byte and a 3-byte program counter: 1200 results of its lifted p-code equal
  those of simavr.
- `ARC/`: delayed calls link to the address after the delay slot, and ARCv2 has `mpyd`, `mpydu`,
  `ldd` and `std`. Re-apply with `scripts/sleigh/apply_arc_delayed_link_and_64bit.py`.
- `AMDGPU/amdgcn_gfx*`, `sBPF/sbpf_v{1,2}.slaspec` and `Hexagon/hexagon.sinc`: the bit reversals,
  the first-bit searches, `be64` and `swiz` are p-code instead of user operations without a
  meaning. `v_perm_b32` stays opaque. Re-apply with
  `scripts/sleigh/apply_byte_and_bit_userops.py`.
- `Toy/` is from the Ghidra source tree (it has no `data/languages` in the release) and
  has no compiled `.sla`.

Regenerate `ghidra_language_manifest.json` with
`cargo run --release -p fission-sleigh --example generate_sleigh_frontends`.
- PowerPC, RISC-V and SPARC float and integer results, checked against QEMU 8.2.2
  (`qemu_differential`). `scripts/sleigh/apply_ppc_fnm_nan_and_single_format.py`: the negated
  multiply-adds leave a QNaN result's sign (Power ISA 4.6.6.2, 7.6.3), and `lfs*`, `stfs*`,
  `lxssp*`, `stxssp*` move the single format through the user operations
  `ppc_double_from_single` and `ppc_single_from_double` instead of converting (4.6.2, 4.6.3).
  `scripts/sleigh/apply_riscv_fmin_fmax.py`: `fmin`/`fmax` order -0.0 below +0.0 and
  return the canonical NaN for two NaNs. `scripts/sleigh/apply_sparc_muldiv32_and_fsr.py`:
  `umulcc`/`smulcc` set xcc from the 64-bit product, the 32-bit divides saturate on overflow
  (V9 A.10), and `%fsr` loads and stores move 4 or 8 bytes, so `FSR.RD` can be set.
  On PowerPC `mtfsfi` also read its U field one bit off, and `mffscrni` swapped the two bits
  of RM, so neither set `FPSCR.RN`.
  `scripts/sleigh/apply_ppc_fused_negation_userop.py` and
  `scripts/sleigh/apply_sparc_saturating_divide.py` then state the NaN-preserving negation and
  the saturating quotient as the user operations `negate_unless_nan`, `saturating_divide` and
  `signed_saturating_divide`, which are `-x` and `a / b` to the decompiler.
