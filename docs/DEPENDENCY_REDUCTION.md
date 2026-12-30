# Dependency reduction plan

Status: plan, 2026-12-02. Owner: the dependency-reduction work stream.

Goal: keep Fission's external Rust dependencies to the minimum by replacing
them with in-house code, in that order: the cheapest and highest-yield ones
first. "Yield" here means packages that leave the resolved graph, not only
manifest lines.

## Baseline (measured)

Measured on `origin/main` at `0898fde4f` with `cargo metadata --locked`
(all targets, default features, dev-dependencies included in the resolve):

| Measure | Value |
|---|---:|
| Workspace crates (incl. `xtask`) | 29 |
| Resolved external packages | 284 |
| Of those, reachable through normal/build edges only | 258 |
| Direct normal/build dependencies (distinct names) | 52 |
| Direct dev-only dependencies | 3 (`criterion`, `insta`, `tempfile`) |
| With `--all-features` (adds `sentry`, `jemallocator`) | 390 resolved, 54 direct |
| Native C code built by default | `libmimalloc-sys`, `zstd-sys` |

`byteorder` is not a direct dependency at this commit (it only appears
transitively), and no lazy-init wrapper other than `once_cell` is declared.

How the columns below were measured (scripts are throwaway, the method is
reproducible):

- **Used by**: workspace crates whose manifest declares it (normal/build;
  dev shown separately).
- **Refs / files**: occurrences of `crate_name::` in `.rs` files under
  `crates/` and `xtask/`, plus derive/attribute uses for `serde`
  (`Serialize`/`Deserialize`), `thiserror` (`Error`), `rkyv` (`Archive`) and
  `clap` (`Parser`/`Subcommand`/`Args`/`ValueEnum`, `#[arg]`/`#[command]`).
  Macro-only uses (`bail!`, `.context(`, `info!`) are not in this column:
  `anyhow` has another ~890 and `tracing` ~27 such sites.
- **Pkgs in its closure**: packages reachable from it through normal/build
  edges.
- **Pkgs removed if dropped**: how many of the 284 resolved packages
  disappear when only this dependency is removed from every workspace
  manifest. A `0` means something else (often Cranelift, `criterion`, or
  `miette`) still pulls the same packages. The direct count still drops by
  one.

Size: **S** under a day with tests, **M** a few days, **L** a week or more,
**XL** a project of its own. Decisions: **replace** with in-house code,
**remove** (unused or no-op), **keep** (reason given), **defer** (worth
doing, low yield now), **decide** (the user's call; mostly XL or a
user-visible contract).

## Combined effect

Removals overlap, so the waves are counted together:

| After | Resolved external packages | Removed |
|---|---:|---:|
| Baseline | 284 | - |
| Wave A (all S items below) | 238 | 46 |
| Waves A + B | 178 | 106 |
| ... + `clap` | 164 | 120 |
| ... + `rkyv`, `pdb`, `zstd`, `rhai` | 106 | 178 |

Notable couplings:

- `criterion` (dev) also pulls `clap`: `criterion` + `clap` remove 34;
  adding `miette` makes it 49.
- `tracing-subscriber` + `tracing-appender` + `tracing-error` remove 17
  together; one at a time they remove fewer.
- Cranelift held `gimli`, `hashbrown`, `memmap2`, `smallvec`, `rustc-hash`,
  `log` and `regalloc2` in the graph. It was removed on 2026-12-02 (see
  "Removed" below); since then `rustc-hash`, `memmap2` and `gimli` are held
  only by Fission's own crates (plus `addr2line` for `gimli`), so replacing
  them removes the package. `smallvec` is still pulled by `rhai` and
  `tracing-subscriber`, `hashbrown` by `indexmap` and `rkyv`, `log` by
  `tracing-log`.

## Rules every replacement follows

1. Behavior and output stay byte-identical: decompiler output, the JSON
   contract, CLI help and text, cache and file formats. A format change
   (e.g. a bincode/rkyv cache) gets a version bump and an explicit
   invalidation, stated in the PR.
2. Tests for every replacement. A parser, codec or hash gets a differential
   test against the crate it replaces: the PR's first commit runs it with the
   old crate as a dev-dependency; the last commit freezes the old crate's
   answers as known-answer vectors and drops the dev-dependency, so the
   resolve really shrinks and the history shows both.
3. Written from the spec (FIPS 180-4, the BLAKE3 paper, RFC 1950/1951,
   XDG Base Directory, Win32 docs, ...). No code copied from `vendor/` or from
   the crate being replaced.
4. No C/C++ bindings, no new dependencies, not even smaller ones.
5. No performance regression: decompile speed and CI base-vs-head Ir (no
   changed output rows, no Ir change above noise). PRs that do not trigger
   the decompiler corpus get the `type:performance` label to run it.
6. The optional-feature builds CI checks keep working:
   `fission-dynamic --features interactive_runtime`,
   `fission-script --features emulator`,
   `fission-emulator --features jit`,
   `fission-emulator --features softfloat`,
   `fission-cli --no-default-features`.
7. One focused PR per dependency or small group, from `main`.

In-house code that several crates share (hasher, LRU, SHA-256, BLAKE3,
platform directories) lives in one new leaf crate with no dependencies,
`crates/fission-util`, so that `fission-pcode-ir` and the midend crates can
use it without pulling `fission-core`.

## Execution order

**Wave A, S items, by packages removed per unit of effort:**

1. A1: `criterion` (-20), `ctrlc` (-7), `sha2` (-6), `dirs` (-5).
2. A2: `insta` (-4), `metrics` (-2, no-op removal), `lru` (-1),
   `libloading` (-1).
3. A3, direct-edge only (the package stays because others use it):
   `once_cell`, `log`, `crc32fast`, `smallvec`, `crossbeam-channel`,
   `aho-corasick`, `rustc-hash`.

**Wave B, M items:** `miette` (-15), `tracing-appender` (-8) with
`tracing-error`, `toml` (-6), `blake3` (-5), `im` (-5), `windows` ->
`windows-sys` (-3), `nix` -> `libc` (-2), `flate2`, `quick-xml`, `bincode`,
`unicode-width` (after `miette`), `tempfile` (after `criterion` and `insta`).

**Wave C, L/XL or user decision:** `clap`, `rkyv`, `pdb`, `zstd`, `rhai`,
`tracing-subscriber`/`tracing`, `regex`, `indexmap`, `thiserror`, `anyhow`,
`gimli`, the demanglers, `memmap2`.

**Removed (2026-12-02):** Cranelift, with the emulator's JIT: the p-code
interpreter with a decoded-block cache was 1.08x the JIT's CPU over the verify
gate (1.5x on emulation-bound fixtures) and faster on short runs
(`docs/validation/2026-12-02-emulator-jit-vs-interpreter.md`). That took 29
packages out of `Cargo.lock`, `gimli` 0.33, `hashbrown` 0.16, `memmap2` 0.2
and `regalloc2` among them, so `memmap2` and `gimli` above are now held only
by Fission's own code.

**Keep:** `libc` and `windows-sys` (they are the OS ABI), `serde` and
`serde_json` (the JSON contract), `mimalloc` (measured 34-40% faster
decompile), `rayon` (perf-critical scheduler; revisit only with a measured
in-house pool).

## Decisions for the user

- `rhai`: an in-house scripting language breaks existing user scripts.
- `clap`: L; byte-identical help needs a full help snapshot first.
- `zstd` (native C): an in-house RFC 8878 decoder (L), or change the
  signature-pack format to in-house deflate and regenerate the packs.
- `tracing` / `tracing-subscriber`: replace the logging stack, or keep the
  facade.
- `sentry` (optional, off by default): 101 packages under
  `--all-features`. Keep as opt-in, or drop.
- `jemallocator` (optional, unused by any build): drop the feature?
- `mimalloc`, `rayon`, `serde`/`serde_json`, `cpp_demangle`,
  `msvc-demangler`: keep (reasons above and in the table).

## Per-dependency table

Sorted by wave, then by packages removed.

| Dependency | Used by | Refs / files | Pkgs in its closure | Pkgs removed if dropped | Size | Decision | Wave | Notes |
|---|---|---:|---:|---:|---|---|---|---|
| `criterion` 0.5.1 | (dev: static) | 1 / 1 | 90 | 20 | S | replace | A1 | One bench file. Small in-house timing harness (Instant + std::hint::black_box). Dev-only, but it is the largest single block in the resolve. |
| `ctrlc` 3.5.2 | cli | 1 / 1 | 12 | 7 | S | replace | A1 | One `set_handler` call. sigaction via libc (already a direct dep) on Unix, SetConsoleCtrlHandler declared directly on Windows. |
| `sha2` 0.10.9 | plugin, signatures | 2 / 2 | 10 | 6 | S | replace | A1 | Plugin hash verification and a pack test. SHA-256 from FIPS 180-4 with a differential test. |
| `dirs` 6.0.0 | core, plugin, static | 9 / 5 | 17 | 5 | S | replace | A1 | home/cache/config/data dirs. Small per-OS helper in a leaf crate following the XDG / Apple / Known-Folder rules. |
| `insta` 1.48.0 | (dev: pcode) | 1 / 1 | 37 | 4 | S | replace | A2 | One snapshot test. In-house `assert_snapshot` reading/writing a .snap file with an update env var. |
| `metrics` 0.24.6 | midend-core, pcode | 8 / 3 | 4 | 2 | S | remove | A2 | No recorder is installed anywhere, so every counter!/histogram! call is a no-op. NirBuildStats is the canonical telemetry contract (AGENTS.md: no parallel counters). |
| `libloading` 0.9.0 | plugin | 7 / 3 | 3 | 1 | S | replace | A2 | Plugin dlopen/dlsym. Use libc's dlopen on Unix and LoadLibraryW/GetProcAddress on Windows. |
| `lru` 0.18.2 | decompiler, static | 9 / 5 | 5 | 1 | S | replace | A2 | Five caches. Small in-house LRU with the same API subset. |
| `aho-corasick` 1.1.4 | static | 2 / 1 | 2 | 0 | S-M | replace | A3 | One builder call over fixed byte patterns; in-house Aho-Corasick automaton with a differential test. Removes no package alone (regex keeps it) until regex goes. |
| `crc32fast` 1.5.0 | loader | 1 / 1 | 2 | 0 | S | replace | A3 | One call (GNU debuglink CRC). Table CRC-32/IEEE, differential test. Package stays (flate2) until flate2 goes. |
| `crossbeam-channel` 0.5.15 | dynamic | 1 / 1 | 2 | 0 | S | replace | A3 | Windows native debugger only. std::sync::mpsc (same semantics for the one Sender/Receiver pair). Package stays via other users. |
| `log` 0.4.33 | signatures | 2 / 2 | 1 | 0 | S | replace | A3 | Two `log::warn!` calls; switch to `tracing::warn!` (already in the graph, and tracing-subscriber already bridges log records the same way). |
| `once_cell` 1.21.4 | midend-normalize, signatures, static | 2 / 2 | 2 | 0 | S | replace | A3 | Two `Lazy` statics -> std::sync::LazyLock; one manifest entry is unused. Package stays via others. |
| `rustc-hash` 2.1.2 | cspec, dir, midend-core, midend-normalize, midend-prehir, midend-structuring, pcode, pcode-ir, static | 30 / 23 | 1 | 0 | S | replace | A3 | FxHashMap/FxHashSet in 9 crates. In-house Fx-style hasher in a leaf crate. Removes no package (cranelift's regalloc2 keeps it); output identity checked on the base-vs-head corpus diff, speed on Ir. |
| `smallvec` 1.15.2 | sleigh | 6 / 2 | 1 | 0 | S | replace | A3 | Decision-probe buffers in the sleigh decoder (hot path). Tiny fixed-capacity inline vector; check Ir. |
| `miette` 7.6.0 | cli | 1 / 1 | 51 | 15 | M | replace | B | A single call: renders the top-level CLI error. Its stderr format (graphical theme, wrapping at 80 columns when not a TTY) must be reproduced byte-for-byte, with a differential test against miette. |
| `tracing-appender` 0.2.5 | core | 3 / 1 | 46 | 8 | M | replace | B | Daily rolling log file plus a background writer. In-house writer; UTC date computed from SystemTime. Removes the `time` crate family. |
| `toml` 1.1.2+spec-1.1.0 | core | 7 / 2 | 17 | 6 | M | replace | B | Config load and settings save. In-house TOML subset parser and writer for the two config types; `to_string_pretty` output must be byte-identical. |
| `blake3` 1.8.5 | causal, evidence, loader, project | 12 / 5 | 13 | 5 | M | replace | B | Digests are output-visible (evidence ids, project storage, loader binary hash), so the in-house version must be bit-exact BLAKE3 (written from the BLAKE3 spec, differential-tested). Portable code is slower than the SIMD crate: measure loader hashing Ir before merging. |
| `im` 15.1.0 | emulator | 4 / 1 | 14 | 5 | M | replace | B | Emulator memory/space maps use im::HashMap for O(1) snapshot clones. Replacement (copy-on-write page map) needs a snapshot-cost benchmark first. |
| `windows` 0.54.0 | dynamic | 57 / 14 | 12 | 3 | M | replace | B | Windows native debugger. Move to windows-sys, already in the graph. |
| `nix` 0.28.0 | dynamic | 49 / 1 | 5 | 2 | M | replace | B | ptrace debugger on Unix (49 refs, one file). Rewrite on libc. |
| `bincode` 1.3.3 | emulator, sleigh | 18 / 6 | 8 | 1 | M | replace | B | Sleigh frontend cache and decode seeds. In-house codec for the few cached types; the on-disk cache format changes, so bump the cache version and invalidate. |
| `flate2` 1.1.9 | signatures, sleigh | 12 / 5 | 6 | 1 | M | replace | B | zlib/raw-deflate decoding of .sla, FID and pack data. In-house inflate (RFC 1950/1951); encoders appear only in tests and the pack writer. Load-time Ir must be measured. |
| `quick-xml` 0.41.0 | signatures | 4 / 1 | 2 | 1 | M | replace | B | One parser of Ghidra pattern XML. Minimal in-house pull parser for elements, attributes and entities. |
| `tracing-error` 0.2.1 | core | 1 / 1 | 35 | 1 | S-M | replace | B | SpanTrace capture in one logging layer. |
| `tempfile` 3.27.0 | (dev: analysis-kernel, cli, core, loader, plugin, project, sleigh) | 81 / 28 | 24 | 0 | S-M | replace | B | 81 refs in 28 test files. In-house TempDir/NamedTempFile with Drop cleanup. Removes tempfile + fastrand once criterion/insta are gone. |
| `unicode-width` 0.2.0 | cli | 2 / 1 | 1 | 0 | M | replace | B | Column width of the `info` panel. Needs exact East Asian Width / emoji tables (generated from the Unicode Character Database, differential-tested over every code point). Package stays while miette's textwrap uses it, so do it after miette. |
| `rkyv` 0.8.18 | core, dynamic, loader, sleigh | 118 / 6 | 40 | 15 | L | replace | C | Zero-copy caches in core/dynamic/loader/sleigh (118 refs). In-house versioned binary format; cache version bump and invalidation. |
| `rhai` 1.25.1 | script | 22 / 5 | 47 | 12 | XL | decide | C | Rhai syntax is the user-facing scripting contract. An in-house language breaks existing scripts. |
| `zstd` 0.14.3 | signatures | 5 / 1 | 12 | 4 | L | decide | C | Signature pack (fpk) decompression; brings native C (zstd-sys). Either an in-house RFC 8878 decoder (L) or a pack format change to in-house deflate (format change, packs regenerated). |
| `pdb` 0.8.0 | loader | 47 / 1 | 24 | 3 | L | replace | C | PDB reader (one file, 47 refs). MSF + DBI/TPI streams from Microsoft's published format. |
| `cpp_demangle` 0.4.5 | loader | 2 / 1 | 2 | 1 | XL | keep | C | Itanium C++ demangling; output text is user-visible and the grammar is large. Keep unless the user wants an in-house demangler project. |
| `memmap2` 0.9.11 | signatures (loader dropped it: #1961) | 3 / 3 | 2 | 1 | M | defer | C | With Cranelift gone, replacing it now removes the package. Read-only mmap via libc / MapViewOfFile is easy but gains only one direct edge. |
| `msvc-demangler` 0.9.0 | loader | 8 / 2 | 2 | 1 | L | keep | C | MSVC demangling; user-visible text. Same reasoning as cpp_demangle. |
| `anyhow` 1.0.103 | causal, cli, core, cspec, dir, dynamic, emulator, loader, plugin, quotient, sleigh, solver, static | 381 / 133 | 1 | 0 | L | defer | C | Leaf crate (no transitive packages). ~1,270 uses in 13 crates; an in-house error+context type is mechanical but a very large diff for one package. |
| `clap` 4.6.1 | cli | 496 / 8 | 21 | 0 | L | decide | C | 496 derive/attr sites in fission-cli. `--help` and error text must stay byte-identical: needs a snapshot of every subcommand's help before replacement. Also pulled by criterion (dev), so removing criterion first is what makes clap's removal count. |
| `gimli` 0.32.3 | loader | 136 / 7 | 8 | 0 | L | defer | C | DWARF reader (136 refs). With Cranelift gone, replacing it now removes the package. |
| `indexmap` 2.14.0 | midend-core, midend-normalize, midend-prehir, midend-structuring, pcode | 36 / 13 | 5 | 0 | M | replace | C | Insertion-ordered maps in the midend; iteration order is output-visible. Removes no package (other users). |
| `rayon` 1.12.0 | decompiler, loader, static | 26 / 13 | 6 | 0 | - | keep | C | Work-stealing parallel iterators in decompile/loader/static. An in-house pool is L and perf-critical. Also pulled by criterion. |
| `regex` 1.12.4 | decompiler, loader, static | 26 / 4 | 5 | 0 | M | replace | C | Fixed patterns in four files -> hand-written matchers. Removes no package while tracing-subscriber's EnvFilter keeps regex-automata. |
| `rustc-demangle` 0.1.27 | loader | 1 / 1 | 1 | 0 | M | defer | C | Rust legacy + v0 (RFC 2603) demangling. Removes no package while other users remain. |
| `thiserror` 2.0.18 | analysis-kernel, core, dir, dynamic, emulator, evidence, midend-core, project, quotient, script, signatures | 41 / 21 | 6 | 0 | M | defer | C | 41 derives in 11 crates -> hand-written Display/Error impls. Removes no package while other crates use the same proc-macro stack. |
| `tracing` 0.1.44 | cli, core, decompiler, dir, emulator, loader, midend-core, midend-normalize, midend-prehir, midend-structuring, pcode, plugin, sleigh, solver, static | 341 / 60 | 11 | 0 | L | decide | C | 341 refs in 15 crates. The facade is small (tracing + tracing-core); keep it unless the subscriber side is replaced too. |
| `tracing-subscriber` 0.3.23 | core | 7 / 1 | 34 | 0 | L | decide | C | fmt + EnvFilter. Log line format must stay identical. 17 packages leave together with appender and error. |
| `sentry` 0.49.6 | cli | 0 / 0 | 208 | 101 | - | decide | - | Optional `sentry` feature, off by default and at run time (docs/TELEMETRY.md). 105 packages under --all-features. Keep as opt-in or drop: user call. |
| `cranelift-jit` 0.133.1 | emulator | 1 / 1 | 60 | 5 | XL | removed | - | Removed with the JIT (2026-12-02). |
| `jemallocator` 0.5.4 | cli | 6 / 3 | 33 | 2 | S | decide | - | Optional `allocator-jemallocator` feature that no build enables (mimalloc is the default). Allocator choice belongs to the decompile-speed work. |
| `mimalloc` 0.1.52 | cli | 6 / 3 | 10 | 2 | - | keep | - | Measured 34-40% faster whole-binary decompile (fission-cli Cargo.toml). An in-house allocator is XL. Last native C code besides zstd. |
| `cranelift-frontend` 0.133.1 | emulator | 2 / 1 | 38 | 1 | XL | removed | - | Removed with the JIT (2026-12-02). |
| `cranelift-codegen` 0.133.1 | emulator | 14 / 2 | 37 | 0 | XL | removed | - | Removed with the JIT (2026-12-02). |
| `cranelift-module` 0.133.1 | emulator | 4 / 2 | 39 | 0 | XL | removed | - | Removed with the JIT (2026-12-02). |
| `cranelift-native` 0.133.1 | emulator | 1 / 1 | 39 | 0 | XL | removed | - | Removed with the JIT (2026-12-02). |
| `libc` 0.2.186 | cli, decompiler, dynamic, emulator, plugin (dev: causal) | 272 / 18 | 1 | 0 | - | keep | - | The OS ABI itself. Replacing it means hand-written extern declarations per target; no package or risk reduction. |
| `serde` 1.0.228 | analysis-db, analysis-protocol, causal, cli, core, decompiler, dynamic, emulator, evidence, loader, midend-core, pcode, pcode-ir, plugin, project, quotient, script, signatures, sleigh, static | 811 / 111 | 7 | 0 | XL | keep | - | Derives on 111 files; the JSON contract is built on it. An in-house derive still needs syn/quote. |
| `serde_json` 1.0.150 | causal, cli, core, decompiler, dynamic, emulator, evidence, loader, pcode, pcode-ir, plugin, project, quotient, script, signatures, sleigh, static (dev: analysis-db, analysis-protocol, dir, midend-core, midend-normalize) | 671 / 150 | 11 | 0 | XL | keep | - | Byte-identical JSON (float formatting, escaping) across 150 files is the product contract. |
| `windows-sys` 0.61.2 | cli, decompiler | 4 / 2 | 2 | 0 | - | keep | - | Generated Win32 bindings; the Windows equivalent of libc. |

## Progress

Each merged PR adds a line here with its direct and resolved counts before and after.

| PR | Dependencies | Direct (normal) | Resolved external |
|---|---|---|---|
| (this plan) | - | 52 | 284 |
