# Resources manifest

**Last verified:** 2026-12-05

This file was `utils/MANIFEST.md` until ADR 0032 moved it here. A checkout's `utils/` is no longer tracked: it holds only the gitignored `utils/source/`, the inputs for regenerating packed data. Everything the decompiler reads at runtime is compiled into `fission_cli` from the crates ([ADR 0022](adr/0022-one-binary-embedded-resources.md)). It is not a dumping ground for one-off binaries (see [`docs/MALWARE_SAMPLE_POLICY.md`](MALWARE_SAMPLE_POLICY.md)).

## Packed, not raw

Everything the decompiler loads at runtime is a **`.fpk`** — a sorted-record container with a sparse first-key index over independently compressed blocks (see [`crates/fission-signatures/src/fpk.rs`](https://github.com/fission-systems/Fission/blob/main/crates/fission-signatures/src/fpk.rs)). The upstream files those are built from live under `utils/source/`, which is **gitignored**: it is 491M and nothing reads it at runtime.

That split is what makes this tree committable at all — 156M tracked instead of ~570M — and committing it is the point. The previous arrangement downloaded a `fission-utils.tar.gz` bundle from an `assets-v*` release tag; that bundle silently diverged from the tree it claimed to mirror, and no one could see it because git did not track either side.

**Regenerating a `.fpk` requires `source/`.** Repopulate it from the release bundle or the upstream projects in [`THIRD_PARTY.md`](https://github.com/fission-systems/Fission/blob/main/THIRD_PARTY.md), run the relevant packer in [`scripts/`](https://github.com/fission-systems/Fission/tree/main/scripts) (or `cargo run --bin pack_fid`), and commit the resulting `.fpk`.

## Release packaging

- **SemVer releases** (`cd.yml`): platform archives hold `fission_cli` and its licence files, nothing from `utils/` (ADR 0022). Before 0.8.0 they also carried a resource bundle (`share/fission/`, `fission-resources.tar.gz`).
- **CI**: [`.github/actions/setup-utils`](https://github.com/fission-systems/Fission/tree/main/.github/actions/setup-utils) downloads nothing but the pinned FID archive. It verifies the checkout (the `.slaspec` count in `crates/fission-sleigh/specs` and the packed DIE corpus), so a partially-missing tree fails loudly instead of degrading one capability in silence.
- Policy detail: [`docs/CI_RELEASE_GATES.md`](CI_RELEASE_GATES.md) § Resource bundle (`utils/`) assets.

## Moved into the binary

Type libraries (`typeinfo/`, 8.6M), ordinal tables (`ordinals/`, 5.4M), the packed Detect It Easy corpus (`die/`, 0.13M) and the function-start patterns (`patterns/`, 0.2M: Ghidra's per-processor pattern XML and the MSVC x64 CRT table) live in [`crates/fission-resources/data/signatures/`](https://github.com/fission-systems/Fission/tree/main/crates/fission-resources/data/signatures) and are compiled into `fission_cli` ([ADR 0022](adr/0022-one-binary-embedded-resources.md)). A bundle on disk (`--resource-root`, an installed bundle) that carries one of these files still takes precedence; otherwise the embedded copy is used.

The SLEIGH spec source (`sleigh-specs/`, 29M with its compiled `.sla`) moved to [`crates/fission-sleigh/specs/`](https://github.com/fission-systems/Fission/tree/main/crates/fission-sleigh/specs) and is compiled in as well, about 1.2M zstd. The 12M of compiled `.sla` left the repository: Fission's own SLEIGH compiler builds each language from the source on first use and checks it against the element-stream digests pinned in [`compiled.sha256`](https://github.com/fission-systems/Fission/blob/main/crates/fission-sleigh/specs/compiled.sha256), which it reproduced byte for byte first. Release bundles no longer ship `sleigh-specs/`; a bundle that still has one (`--resource-root`, an older install) takes precedence.

The Ghidra data (`ghidra-data/`, the `.opinion` files, no-return lists and DLL hints with Ghidra's licence and notices) moved to [`crates/fission-resources/data/ghidra-data/`](https://github.com/fission-systems/Fission/tree/main/crates/fission-resources/data/ghidra-data), whose `MANIFEST.sha256.json` the binary checks its embedded copy against. The rest of the old `utils/ghidra-data` snapshot (parser profiles, per-processor pattern constraints, `functionTags.xml` and similar, 79 files) was read by nothing and was removed with it; each entry's Ghidra 12.0.4 source path is in that tree's last manifest, in git history before ADR 0022 step 5.

## Installed, not committed

The 228 FID packs (65M) are not in this repository. They live in [`fission-systems/fission-data`](https://github.com/fission-systems/fission-data) and are installed into the per-user bundle by `scripts/install-resources.sh` (or `.ps1`), pinned by version and SHA-256 in [`resources.lock`](https://github.com/fission-systems/Fission/blob/main/resources.lock). CI installs them in `setup-utils`. Tests that need them report them absent locally and fail under `FISSION_REQUIRE_TEST_INPUTS=1`.

## Major subtrees

| Path | Size | Role |
|------|------|------|
| `source/` | 491M | **Gitignored.** Raw upstream inputs (FIDB Java dumps, GDT archives, Ghidra exports) kept only to rebuild the packed artifacts above. |

Directory names are resolved in one place — [`crates/fission-core/src/core/resource_layout.rs`](https://github.com/fission-systems/Fission/blob/main/crates/fission-core/src/core/resource_layout.rs) — so moving a subtree is one edit, not a grep.

## Conventions

- Prefer **small, verifiable fixtures** over large opaque blobs.
- New runtime data arrives as a `.fpk` with its inputs under `source/`, never as a loose corpus.
- When importing upstream dumps, record **upstream URL + tag/commit** in [`THIRD_PARTY.md`](https://github.com/fission-systems/Fission/blob/main/THIRD_PARTY.md) and bump **Last verified** here.
- For DIE primitive gaps or unsupported detectors, coordinate metric naming with [`docs/QUALITY_METRICS.md`](QUALITY_METRICS.md) rather than inventing parallel JSON schemas.
