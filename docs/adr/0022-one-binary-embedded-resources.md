# ADR 0022: One binary — embedded resources, external FID, Rust-only packs

**Status:** Accepted
**Last verified:** 2026-12-03
**Related:** [ADR 0004](0004-die-as-detector-resource.md) (DIE is a detector
resource), [ADR 0005](0005-ghidra-reference-boundary.md) /
[ADR 0017](0017-ghidra-is-not-an-oracle.md) (Ghidra data is reference input),
`docs/RESOURCES.md` (formerly `utils/MANIFEST.md`; why `utils/` was committed)

## Context

The release archive is about 101 MB (v0.6.0). The CLI binary is about 28 MB of
that; the rest is `utils/`, shipped beside it and resolved at run time through
`PathConfig` (measured 2026-12-03):

| Tree | Size | What it buys |
|---|---|---|
| `sleigh-specs/` | 29 MB | Required. 12.1 MB of it is compiled `.sla`; the spec source (`.slaspec`, `.sinc`, `.cspec`, `.pspec`, `.ldefs`, `.opinion`) compresses to 1.1 MB |
| `signatures/fid/` | 65 MB | Function names in statically linked binaries only: 46 of 1,355 functions (3.4%) on a glibc 2.41 static binary, 0 on dynamic ones (all of FreshBench), for +1.7 s CPU and +270 MB per `decomp --all`. The databases are el6/el7-era glibc and 2012–2019 MSVC |
| `signatures/typeinfo/` | 8.6 MB | Win32/libc/Go API types |
| `signatures/ordinals/` | 5.4 MB | Import-by-ordinal names |
| `signatures/patterns/` | 0.2 MB | Function-start patterns; removing them changes 68–138 of 150 discovered addresses on stripped ARM |
| `signatures/die/` | 0.13 MB | Compiler/packer detection |
| `ghidra-data/` | 1.2 MB | Opinion files and `.exports` lists |

Four problems follow from shipping these as a directory:

- **Resolution is a moving part.** Run-time lookup has had real defects:
  - #1676: a kind missing from `--resource-root` was taken from the working
    directory.
  - #1673: an `.fpk` from a user directory could decode to gigabytes.
  - #1674: nothing checked the payload digests.
- **The packs cannot be rebuilt.** Regenerating any `.fpk` needs `utils/source/`
  (491 MB). That is gitignored and exists in no repository.
- **Two languages pack the data.** There are nine Python packers and
  extractors under `scripts/`, plus `pack_fid` in Rust.
- **FID dominates size for little effect.** It is 65 MB, and the effect above
  is small.

## Decision

1. **The default pipeline runs from one binary.**
   - Everything it needs is compiled into `fission_cli`:
     - SLEIGH spec source, compiled by Fission's own SLEIGH compiler (#1675) on
       first use and cached by content hash;
     - `ghidra-data`;
     - patterns;
     - DIE;
     - typeinfo;
     - ordinals.
   - The spec source moves into `fission-sleigh`.
   - Checked-in `.sla` files leave the repository once the compiler reproduces
     them byte for byte in CI.
2. **Embedded data is read in place.**
   - `FpkReader` gains a constructor over in-memory bytes, with the same
     validation as `open`.
   - A test checks every embedded pack's digests. This is the in-binary form
     of #1674.
3. **FID is external and optional.**
   - Packed FID databases, their upstream inputs and their packers live in a
     separate data repository. Its releases are versioned archives.
   - This repository pins the version and SHA-256 of the archive it was
     tested with.
   - `fission_cli resources install <archive>` verifies the archive and
     unpacks it into the per-user data directory.
   - The binary contains no network client. Fetching belongs to the user,
     their package manager, or a separate distribution package.
   - When no FID database applies, output says so. It does not silently omit
     names.
4. **Users can build FID databases from their own libraries.**
   - `fission_cli fid build <library>…` hashes the functions of static
     libraries or objects with symbols.
   - The hashing is the same as matching uses. The output is written as the
     same `.fn/.lib/.rel/.dom` packs.
   - This addresses the age of the shipped databases: a binary is best
     matched against the library version it was linked with.
5. **Packs are built and checked by Rust only.**
   - Packing, unpacking, verification and extraction move from `scripts/*.py`
     into Rust (`fission-signatures` binaries, or the data repository's own
     tool).
   - Python is not needed to build, read or verify any pack (open gap:
     `structures.fpk`'s `win32/structures.json` base is not committed; see step
     4 below).
6. **Resolution order, per resource kind:**
   1. `--resource-root` / `FISSION_RESOURCE_ROOT`
   2. the per-user installed bundle
   3. embedded data
   - A bundle supplies the kinds it has; a kind it lacks comes from the next
     source, never from the working directory (#1676).
   - `--signature-path` keeps adding user FID databases after the bundle's.
7. **`utils/` is removed** once the above have landed. The
   `setup-utils` action and the archive layout in `cd.yml` follow.

Not decided here: building a type library or adding IDA FLIRT/TIL (still
deferred); the name of the data repository and how its releases are hosted.

## Consequences

- The binary grows by about 16 MB of already-compressed data. The archive is
  expected to shrink to roughly a quarter of its size. Both numbers are to be
  measured on the PR that removes `utils/`, not taken from this estimate.
- Static-binary FID naming becomes opt-in. It is 0% on dynamically linked
  binaries either way.
- Each pack needs a parity check against the Python output it replaces before
  that script is deleted. That needs the upstream inputs, which is a reason to
  keep them in the data repository.
- Migration order. Each step is its own PR:
  1. `FpkReader` from bytes, then embed the small packs and `ghidra-data`.
  2. After #1675: move spec source into `fission-sleigh`, embed it, delete
     `.sla`.
  3. `fid build` from local libraries.
  4. Port the Python packers to Rust. **Ported; two reproducibility gaps open**: #2623 (`FPK1` writer and the
     round-trip gate over every shipped pack), #2624 (ordinals), #2625
     (exports), #2626 (golang), #2627 (wdk), #2628 (enum groups), #2629 (GDT
     reader and enums), #2630 (GDT structs and width merge), #2631 (GDT
     signatures), #2633 (phnt) and #2634 (structures; `scripts/fpk_pack.py`
     and `scripts/pack_structures.py` deleted). Open: the shipped signature
     packs `generic_clib`, `generic_clib_64`, `mac_osx` and `win_api` do not
     reproduce from the restored extractor (#2631); owner decision pending.
     Also open: `structures.fpk` cannot be regenerated with committed tools
     alone. Its `win32/structures.json` base (15,833 of 22,674 records)
     exists only inside the shipped pack, so the reconstruction used in #2634
     was taken from the shipped pack and its level-3 check is circular; and
     the step that zeroed the mac 64-bit fields is unrecorded.
     `pack-structures` therefore fails on a missing base unless
     `--allow-missing-base` is passed.
  5. Create the data repository, add `resources install`, stop shipping FID.
  6. Remove `utils/`.
