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
| Bundled Ghidra opinion / specs (checked-in) | [`utils/ghidra-data/`](./utils/ghidra-data/) | Derived from Ghidra releases; see [`utils/ghidra-data/NOTICE`](./utils/ghidra-data/NOTICE) | Apache-2.0 (see NOTICE) | **Runtime data** consumed by loaders / sleigh / tooling as configured in this repo. |
| Function-start patterns (`*_patterns.xml`, `*_prepatterns.xml`, `*patternconstraints.xml`) | [`crates/fission-resources/data/signatures/patterns/ghidra/`](./crates/fission-resources/data/signatures/patterns/ghidra/) | `Ghidra/Processors/<Arch>/data/patterns/` of a Ghidra release | Apache-2.0 | **Runtime data** compiled into `fission_cli` for function discovery ([ADR 0022](docs/adr/0022-one-binary-embedded-resources.md)). |
| Per-architecture DWARF register mapping tables (`*.dwarf`) | `crates/fission-sleigh/specs/languages/<Arch>/*.dwarf` | Ghidra processor specifications | Apache-2.0 | Checked-in language assets. See [the resource manifest](./utils/MANIFEST.md) for packaging. |

**Update procedure:** Replace the corresponding subtree with a fresh upstream extract; run the project’s documented validation (`cargo check` / targeted tests / smoke paths in [`docs/RELEASE.md`](docs/RELEASE.md)). Record the source version in this file and [`utils/MANIFEST.md`](./utils/MANIFEST.md).

**Local modifications:** If you must fork a sleigh `.slaspec` or data file, keep the diff minimal and cite the upstream version in the PR.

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

- [`utils/MANIFEST.md`](./utils/MANIFEST.md) — role of each major `utils/` subtree.
