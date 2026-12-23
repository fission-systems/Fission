# Third-party material and provenance

This document identifies checked-in third-party data and optional reference trees, their licenses, whether they ship in release artifacts, and how to refresh them. Attributions that Apache-2.0 § 4(d) requires to travel with a distribution are collected in [`NOTICE`](./NOTICE).

Normative architecture remains [`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md). This file focuses on **license, source, scope, and update procedure**.

## How to contribute third-party updates

1. Prefer **upstream drops** over hand-edited vendor trees.
2. Document **version or snapshot date**, **license**, and **runtime vs reference-only** in this file (or linked manifest).
3. If you patch vendored sources, describe the patch (file list + rationale) in the PR and add a pointer under the block below.

---

## Ghidra distribution and Ghidra-derived data

| Item | Location | Upstream | License (summary) | Runtime vs reference |
|------|-----------|----------|-------------------|----------------------|
| Ghidra sources / build drops | local `vendor/ghidra/` | [Ghidra releases](https://github.com/NationalSecurityAgency/ghidra/releases) | Apache-2.0 (see vendor `LICENSE` trees) | **Reference** for algorithms, file formats, and Sleigh semantics; not linked as a whole into the Rust workspace. |
| Opinion files, no-return tables, DLL hints | [`crates/fission-resources/data/ghidra-data/`](./crates/fission-resources/data/ghidra-data/) (digests in its `MANIFEST.sha256.json`) | `Ghidra/Processors/*/data/languages/*.opinion` and `Ghidra/Features/Base/data/` of Ghidra 12.0.4; see the bundled [`NOTICE`](./crates/fission-resources/data/ghidra-data/NOTICE) | Apache-2.0 | **Runtime data** compiled into `fission_cli` ([ADR 0022](docs/adr/0022-one-binary-embedded-resources.md)). `utils/ghidra-data/` is the checked-in source tree until it is removed. |
| DLL export tables | [`crates/fission-resources/data/signatures/ordinals/ghidra_exports.fpk`](./crates/fission-resources/data/signatures/ordinals/) | Ghidra's `symbols/{win16,win32,win64}/*.exports`, packed by `repack_signatures pack-exports` (`crates/fission-signatures/src/regen/exports.rs`) | Apache-2.0 | **Runtime data** compiled into `fission_cli`. |
| Function signatures and struct layouts from Ghidra data type archives | [`crates/fission-resources/data/signatures/typeinfo/`](./crates/fission-resources/data/signatures/typeinfo/): `generic/`, `mac_10.9/`, `win32/win_api_signatures.fpk`, `win32/structures*.fpk` | Ghidra's `generic_clib`, `generic_clib_64`, `windows_vs12_32/64`, `mac_osx` and `rust-common` `.gdt` archives, via `repack_signatures gdt-signatures` (`crates/fission-signatures/src/regen/gdt/signatures.rs`, a port of the untracked `gdt_extract_signatures.py`), `repack_signatures gdt-structs` (`crates/fission-signatures/src/regen/gdt/structs.rs`), `repack_signatures merge-struct-widths` (`crates/fission-signatures/src/regen/struct_merge.rs`), `repack_signatures pack-structures` (`crates/fission-signatures/src/regen/structures.rs`) | Apache-2.0 | **Runtime data** compiled into `fission_cli`. The structures packs also merge phnt layouts (below) and an older `structures.json` base whose origin git does not record. |
| Go API snapshots | [`crates/fission-resources/data/signatures/typeinfo/golang/`](./crates/fission-resources/data/signatures/typeinfo/golang/) (`go.fn.fpk`, `go.ty.fpk`) | Ghidra's go-api-parser snapshots (`GoApiSnapshot`), packed per release by `repack_signatures pack-golang` (`crates/fission-signatures/src/regen/golang.rs`) and merged by `repack_signatures go-merge` | Apache-2.0 | **Runtime data** compiled into `fission_cli`. |
| Function-start patterns (`*_patterns.xml`, `*_prepatterns.xml`, `*patternconstraints.xml`) | [`crates/fission-resources/data/signatures/patterns/ghidra/`](./crates/fission-resources/data/signatures/patterns/ghidra/) | `Ghidra/Processors/<Arch>/data/patterns/` of a Ghidra release | Apache-2.0 | **Runtime data** compiled into `fission_cli` for function discovery ([ADR 0022](docs/adr/0022-one-binary-embedded-resources.md)). |
| Per-architecture DWARF register mapping tables (`*.dwarf`) | `crates/fission-sleigh/specs/languages/<Arch>/*.dwarf` | Ghidra processor specifications | Apache-2.0 | Checked-in language assets. See [the resource manifest](./docs/RESOURCES.md) for packaging. |
| Additional SLEIGH processor packages (244 entries, 138 processors) | New processor directories in `crates/fission-sleigh/specs/languages/`; Unlace's `LICENSE`, its `NOTICE` sections, per-package license copies and a per-processor `PROVENANCE.md` in `crates/fission-resources/data/licenses/sleigh/unlace/` (regenerate with `scripts/sleigh/gen_unlace_provenance.py`) | [`coleleavitt/unlace`](https://github.com/coleleavitt/unlace), snapshot `d508b6c0c2fc5419b73e4b12c302378ce6160b34` | Unlace is Apache-2.0 (its `LICENSE`); 62 processors also carry their own Apache-2.0, MIT, ISC or BSD text (VAX's is the BSD-3-Clause notice of the MAME opcode table, `VAX/LICENSE`); M6800 has a `NOTICE` section and no licence file; the other 75 have no licence or notice of their own in the snapshot. `PROVENANCE.md` quotes what each README says about the processor's origin. Where a README names GPL-licensed software (GNU binutils opcode tables, CGEN descriptions, GCC), it quotes the README's statement that no GPL text was copied or, where there is none, every sentence that names it. Such processors include promoted ones: NiosII (binutils `nios2` table, "read for encodings only; no text copied") and s390x (some rows' encodings "taken from the binutils `s390-opc.txt` table (opcode and format only)", with no statement about copying). Fission has not checked these statements. s390x also carries data its README says was extracted from LLVM's SystemZ TableGen records (Apache-2.0 with LLVM Exceptions); `NOTICE` lists it. Every imported processor, compile-only ones included, is packed into `fission_cli` (the specs build script embeds all of `crates/fission-sleigh/specs/languages/`): runtime status limits selection and execution, not distribution. H8 (WTFPL) and TMS320C28 (device-support license) are excluded. | 8 entries, one each of 8 processors, that an execution oracle committed in `crates/fission-emulator/tests/integration/imported_elf_oracles.rs` runs are `executable_candidate` (`crates/fission-sleigh/specs/executable-imported-entries.txt`); every other imported entry, including the other entries of those processors, is compile-only. Fission and Unlace produced byte-identical element streams for all 244 imported entries; this is compiler agreement, not hardware-semantic validation. |
| Processor smoke rows (test data) | [`crates/fission-sleigh/fixtures/unlace_processors/`](./crates/fission-sleigh/fixtures/unlace_processors/) (`rows.json`, the hex images with their instruction comments, and the raw-image fixtures with their assembler/C sources and READMEs; regenerate with `scripts/sleigh/gen_unlace_processor_smoke.py`) | [`coleleavitt/unlace`](https://github.com/coleleavitt/unlace) `crates/unlace-cli/tests/processors.toml` (blob `d63e0f979ebbbb3bff365de2911503f999c4e8d4`) and the `crates/unlace-cli/tests/fixtures/` files the imported rows use, at commit `d508b6c0c2fc5419b73e4b12c302378ce6160b34` (the spec snapshot) | Apache-2.0 (Unlace's `LICENSE`, embedded beside the spec import's NOTICE) | **Test data only**, not compiled into any binary. Data, not code: Unlace's `expect`/`forbid` strings (substrings of Unlace's own output) were not imported. The fixtures are hand-assembled or built by Unlace's author from the sources kept beside them; the H8, TMS320C28 and ESP32-S3 ROM rows were not imported. |

**Update procedure:** Replace the corresponding subtree with a fresh upstream extract; run the project’s documented validation (`cargo check` / targeted tests / smoke paths in [`docs/RELEASE.md`](docs/RELEASE.md)). Record the source version in this file and [`docs/RESOURCES.md`](./docs/RESOURCES.md).

**Local modifications:** If you must fork a sleigh `.slaspec` or data file, keep the diff minimal and cite the upstream version in the PR.

---

## Other compiled-in type and ordinal data

| Item | Location | Upstream | License (summary) | Runtime vs reference |
|------|-----------|----------|-------------------|----------------------|
| DLL ordinal tables | `crates/fission-resources/data/signatures/ordinals/ordinals.fpk` | RetDec's `x86_ordinals.json`, `arm_ordinals.json` (via `repack_signatures ordinals-extract`, packed by `repack_signatures pack-ordinals`; `crates/fission-signatures/src/regen/ordinals.rs`) | MIT (Avast Software) | **Runtime data** compiled into `fission_cli`. |
| WDK kernel prototypes | `crates/fission-resources/data/signatures/typeinfo/win32/wdk_signatures.fpk`, part of `ntoskrnl_signatures.fpk` | angr `procedures/definitions/wdk/*.json`, via `repack_signatures wdk-extract` (`crates/fission-signatures/src/regen/wdk.rs`; input: angr commit `8309c068584053db302ca575d0abb0ce6aa877c0`, the last one that has the JSON) and then `pack-text` | BSD-2-Clause | **Runtime data** compiled into `fission_cli`. The rest of `ntoskrnl_signatures` was hand-curated. |
| Native API struct layouts | merged into `crates/fission-resources/data/signatures/typeinfo/win32/structures*.fpk` | System Informer `phnt` headers (tag `v3.2.25011.2103`, the input of the layout calculator), via `repack_signatures phnt-structs` (`crates/fission-signatures/src/regen/phnt.rs`); the licence pin in the table below is `winsiderss/phnt@53fbbdc5` | MIT | **Runtime data** compiled into `fission_cli`. |
| Win32 enum groups | `crates/fission-resources/data/signatures/typeinfo/win32/enum_groups.json` | microsoft/win32metadata `generation/WinSDK/enums.json` (pin `d31cac6680cadbaf39045301128048baccec92d2`), via `repack_signatures enum-groups` (`crates/fission-signatures/src/regen/enum_groups.rs`); `autoPopulate` groups are filled from the Ghidra `windows_vs12_64.gdt` enum constants (`repack_signatures gdt-enums`, `crates/fission-signatures/src/regen/gdt/enums.rs`) | MIT (Microsoft) | **Runtime data** compiled into `fission_cli`. |
| `base_types.json`, `call_param_rules.json`, `call_param_rules_32.json` | `crates/fission-resources/data/signatures/typeinfo/win32/` | Written for Fission; git does not record an outside source | (Fission) | **Runtime data** compiled into `fission_cli`. |

The upstream licence texts of these four sources are compiled in verbatim under [`crates/fission-resources/data/licenses/`](./crates/fission-resources/data/licenses/), and `fission_cli resources notices` prints them. Each is the repository's `LICENSE` at a pinned commit:

| Source | Compiled-in text | Upstream file |
|---|---|---|
| RetDec (MIT) | `licenses/retdec/LICENSE` | [avast/retdec@`9450585772e6f1c18e5f0b2ad5518a18d6bce71e`](https://github.com/avast/retdec/blob/9450585772e6f1c18e5f0b2ad5518a18d6bce71e/LICENSE) |
| angr (BSD-2-Clause) | `licenses/angr/LICENSE` | [angr/angr@`5f8f072c8db1dac04cc8b2714dce73da77f67bf5`](https://github.com/angr/angr/blob/5f8f072c8db1dac04cc8b2714dce73da77f67bf5/LICENSE) |
| phnt (MIT) | `licenses/phnt/LICENSE` | [winsiderss/phnt@`53fbbdc5b5d2b08761db1c7b26bfa8c820924356`](https://github.com/winsiderss/phnt/blob/53fbbdc5b5d2b08761db1c7b26bfa8c820924356/LICENSE) |
| win32metadata (MIT) | `licenses/win32metadata/LICENSE` | [microsoft/win32metadata@`d31cac6680cadbaf39045301128048baccec92d2`](https://github.com/microsoft/win32metadata/blob/d31cac6680cadbaf39045301128048baccec92d2/LICENSE) |

The commits are the upstream default branches on 2026-12-04, when the texts were fetched, not the commits the data was extracted from (git does not record those). A licence change upstream would show as a diff when the texts are refreshed.

---

## SLEIGH compiler sources (`crates/fission-slacomp`)

| Item | Location | Upstream | License (summary) | Runtime vs reference |
|------|-----------|----------|-------------------|----------------------|
| SLEIGH compiler port | [`crates/fission-slacomp/src/`](./crates/fission-slacomp/src/) | kuna's `kuna-slacomp` with the parts of `kuna-sleigh`, `kuna-base` and `kuna-num` it uses (Noelo-Lab/kuna, commit `c6cf22c45f5eb608808e71d6f1e85ff59d243cfe`; per-file mapping in [`crates/fission-slacomp/README.md`](./crates/fission-slacomp/README.md)), itself a Rust port of Ghidra's C++ `slgh_compile`/`slghparse`/`slghscan` | Apache-2.0 (kuna's `NOTICE` carries Ghidra's) | Linked into `fission_cli` (ADR 0022): compiles `crates/fission-sleigh/specs/languages/**/*.slaspec` to `.sla` on first use. Folded into private modules and cut to what the compiler reaches; each file is marked as modified. |
| `log` | [`crates/fission-slacomp/src/sleigh/fdlibm_log.rs`](./crates/fission-slacomp/src/sleigh/fdlibm_log.rs) | fdlibm 5.3 `e_log.c` | fdlibm notice (free use, notice preserved in the file) | Build-time; ranks decision-tree fields as Java's `StrictMath.log` does. |
| zlib level-6 deflate | [`crates/fission-slacomp/src/base/deflate.rs`](./crates/fission-slacomp/src/base/deflate.rs) | zlib 1.3.1 `deflate.c`, `trees.c` | zlib license (notice preserved in the file; marked as an altered version) | Build-time; compresses `.sla` images byte for byte as zlib does. |

**Update procedure:** `cargo nextest run -p fission-slacomp` must report every checked-in `.sla` identical; a compiler change that alters one is a spec-output change and is reviewed as one.

---

## RetDec (reference)

| Item | Location | Upstream | License (summary) | Runtime vs reference |
|------|-----------|----------|-------------------|----------------------|
| RetDec 5.0 sources | local `vendor/retdec-5.0/` | [RetDec](https://github.com/avast/retdec) snapshot | MIT (see the upstream `LICENSE`) | **Reference-only** — invariants and comparison, not vendored into the Rust release binary as a submodule. |

Do **not** copy RetDec logic into production paths to “paper over” semantic gaps; follow [`AGENTS.md`](./AGENTS.md) ownership rules.

---

## Detect It Easy (signatures)

| Item | Location | Upstream | License (summary) | Runtime vs reference |
|------|-----------|----------|-------------------|----------------------|
| DiE database / rules (subtree) | [`crates/fission-resources/data/signatures/die/detect-it-easy/`](./crates/fission-resources/data/signatures/die/detect-it-easy/) | [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) | MIT (see bundled [`LICENSE`](./crates/fission-resources/data/signatures/die/detect-it-easy/LICENSE)) | **Runtime detector resource** where integrated; treat as versioned corpus data. |

**Update procedure:** Refresh the subtree from upstream, re-run signature/die integration tests if present, and note the upstream tag or commit in the PR.

---

## Cargo dependencies

Rust crates are declared in workspace `Cargo.toml` files. Automated update proposals may arrive via [Dependabot](.github/dependabot.yml); release hygiene is described in [`docs/RELEASE.md`](docs/RELEASE.md).

---

## Manifest companions

- [`docs/RESOURCES.md`](./docs/RESOURCES.md) — where each resource lives and how packed data is regenerated.
