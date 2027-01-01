# Fission CLI Reference

## Summary

`fission_cli` is the canonical headless product surface for Fission.

If you are evaluating Fission from the outside and want the shortest first-run path, start with [EVALUATION.md](./EVALUATION.md). This document remains the detailed command reference.

Run `fission_cli --help` for the installed command list and
`fission_cli <command> --help` for its options.

| Task | Commands |
|---|---|
| Inspect binaries | `info`, `list`, `disasm`, `strings`, `hex`, `search` |
| Inspect AI model files without loading them | `model` |
| Decompile and examine IR | `decomp`, `decomp-dir`, `runtime`, `raw-pcode`, `pcode-stages`, `pcode-topology`, `nir-stats` |
| Compile a strict C subset to P-code, LLVM IR, or a RV64I/AArch64 object | `compile` |
| Follow references and recognize functions | `xrefs`, `callgraph`, `leads`, `identify`, `similar` |
| Look up types, addresses and APIs | `types`, `whatis`, `api` |
| Run and verify behavior | `debug`, `sandbox`, `call`, `verify`, `boot` |
| Record runtime evidence | `evidence` |
| Experimental | `fuzz` |
| Save decisions and write a patched copy | `db`, `patch` |
| Automate and inspect the installation | `inventory`, `script`, `resources`, `languages`, `schema`, `skill`, `mcp` |

Every invocation names its command first: `fission_cli <command> <binary> ...`, optionally after global flags. The flat form (`fission_cli app.exe --info`) was removed before 1.0; see [Removed before 1.0](#removed-before-10).

---

## Build And Locate

Build the canonical binary:

```bash
cargo build -p fission-cli --release
```

The default output path is:

```bash
target/release/fission_cli
```

For local development:

```bash
cargo run -p fission-cli -- --help
```

---

## Command Model

### Human-facing commands

These are the commands most users should start with:

```bash
fission_cli info <binary>
fission_cli list <binary>
fission_cli disasm <binary> --addr <ADDR>   # or --name <NAME>
fission_cli decomp <binary> --addr <ADDR>
fission_cli strings <binary>
fission_cli hex <binary> --addr <ADDR>
fission_cli search <binary> --bytes <HEX>   # or --text, --value, --crypto
fission_cli patch <binary> --addr <ADDR> --bytes <HEX>
```

### Operator-oriented command

This command family is for automation, batch emitters, corpus curation, and offline reporting:

```bash
fission_cli inventory <SUBCOMMAND> ...
```

`inventory` is intentionally separated from the normal `decomp` path so the human-facing surface does not keep growing with batch-only flags.

### Repeated commands

A command that asks what an earlier run already answered, about the same program with the same binary, configuration and resources, prints the earlier answer: discovery and the program-wide facts for every command, each `decomp` row, and the output of `xrefs` and `callgraph`. The answers live in `<cache>/analysis` (`FISSION_ANALYSIS_CACHE_DIR` moves them). `FISSION_BENCHMARK_NO_CACHE=1` and `--benchmark` turn the cache off, and so does any other `FISSION_*` override, `--resource-root` or `--signature-path`. `--verbose` reports what was reused. What is keyed, what is never kept and what a reused answer does not repeat: [`ANALYSIS_CACHE.md`](ANALYSIS_CACHE.md).

---

## Runtime resources

Win32 typeinfo JSON, pattern signatures, and related assets resolve through **`fission_core::PATHS`** (`PathConfig::detect` in [`crates/fission-core/src/core/path_config.rs`](https://github.com/fission-systems/Fission/blob/main/crates/fission-core/src/core/path_config.rs), with bundle-root probing in [`resource_roots.rs`](https://github.com/fission-systems/Fission/blob/main/crates/fission-core/src/core/resource_roots.rs)). Function-start patterns, type libraries and ordinals are compiled into the binary (`resources status` reports them as `embedded:signatures/...`). A bundle root such as **`{bundle}/signatures/`** (`--resource-root`, an installed per-user bundle) that carries one of these files still takes precedence over the embedded copy.

The SLEIGH specs are compiled into the binary as well, together with the SHA-256 that `compiled.sha256` pins for each language's compiled `.sla` (its decode tables and p-code semantics).

- **Where things go.** On first use the spec source is unpacked to `<cache>/sleigh-specs/<id>`, and each language's `.sla` is compiled from it and cached under `<cache>/fission-sleigh/sla/`. `<cache>` is `fission/cache` in the platform cache directory: `~/Library/Caches` on macOS, `$XDG_CACHE_HOME` or `~/.cache` on Linux, `%LOCALAPPDATA%` on Windows. `FISSION_SLEIGH_CACHE_DIR` moves both (specs under `<dir>/specs`). When `CARGO_TARGET_DIR` is set (a development environment) and `FISSION_SLEIGH_CACHE_DIR` is not, the `fission-sleigh` part goes to `<CARGO_TARGET_DIR>/fission-sleigh` instead.
- **What is checked.** A `.sla` is checked against its pinned digest when it is resolved, once per process, and the checked bytes are what is parsed; the cached file is not read again. A cached `.sla` that does not match is compiled again. The unpacked tree is hashed against the embedded archive the first time, then given a stat stamp (each file's size, change time and inode on Unix; size and modification time on Windows), and later processes compare the stamp instead of hashing 16 MB again. A file whose size and stamped time both stay the same is not noticed. That happens with a same-size edit within one change-time granule on a coarse filesystem (HFS+, FAT, some NFS), or a same-size edit with its modification time put back on Windows. Only the files that are not `.sla` are exposed: `.pspec`, `.cspec`, `.ldefs`, `.opinion` and the language manifest. Every `.sla` is still checked against its digest.
- **Cost.** The first lift of a language costs about 2–3x the instructions of a cached one (x86-64 5.5G → 10.3G, AArch64 3.2G → 7.9G, Thumb 1.7G → 5.1G in the before/after measurement of ADR 0022 step 2; the largest spec, AndeStar, about 18G); later processes reuse the cache.
- **Unwritable cache.** Fission warns once and uses a private per-user temporary directory (mode 0700, checked to be owned by the user), or failing that a fresh one for the current process only, so every process then pays the first-use cost again.
- **Overrides.** Only an explicit override replaces the embedded specs: `FISSION_SLEIGH_SPEC_DIR`, or a `sleigh-specs/` directory under `--resource-root` / `FISSION_RESOURCE_ROOT`. A `sleigh-specs/` in an installed bundle (beside the binary or in the user data directory) is ignored. An override's `.sla` must still compile to the digest compiled into the binary, or the lift fails, so it cannot change how instructions decode or what p-code they lift to. Its other files are used as given: `.pspec` (context and register defaults), `.cspec` (calling conventions), `.ldefs` and `.opinion` (which language a binary gets) and the manifest.

The Ghidra data the pipeline reads (the `.opinion` files that map a format to a language, the no-return lists and DLL hints, with Ghidra's licence and notices) is compiled in too, under `embedded:ghidra-data`, and read in place. A `MANIFEST.sha256.json` beside it records each file's size and SHA-256; the first command that needs the data checks every embedded file against it, and a copy that fails counts as missing (below). `FISSION_GHIDRA_DATA_DIR`, or a bundle named with `--resource-root` / `FISSION_RESOURCE_ROOT` (its `ghidra-data/` directory, or the root itself when it holds `Ghidra/`), still takes precedence. An override that exists is used even when it is incomplete, and is then reported missing rather than passed over. An installed or per-user bundle found by probing does not take precedence, since it may be left over from an older release.

So `fission_cli` runs on its own ([ADR 0022](adr/0022-one-binary-embedded-resources.md)): copied anywhere, with no resource directory beside it and nothing in the environment, it decompiles exactly as it does in a checkout (CI checks this with `scripts/release/smoke_single_binary.sh`). Every install channel installs the binary and its licence files only: Homebrew, `install.sh`, an unpacked release archive, deb/rpm, AUR, Scoop, winget, the container image, Nix, `cargo install` and `cargo binstall`. Releases before 0.8.0 shipped `share/fission/` beside the binary and a separate `fission-resources.tar.gz`; neither exists any more. A bundle left over from one no longer supplies the SLEIGH specs or the Ghidra data unless it is named explicitly; `resource_manifest` below still reports it.

On Unix, `install.sh` stores immutable versioned generations under `<prefix>/lib/fission/releases/<generation>/` and flips `<prefix>/lib/fission/current` atomically after staging, archive safety checks, checksum/manifest checks, silent-downgrade guards (`--allow-downgrade` to override), and pre/post-activation health checks; already-running processes stay pinned to their generation while new invocations see `current`. Use `--rollback` to restore the previous generation, `--prune` to remove old generations beyond `--keep`, `--uninstall` to remove Fission-managed files (custom files a user kept under an older release's `<prefix>/share/fission` are preserved), or `FISSION_ARCHIVE=<path>` (`--require-checksum` to fail without `.sha256`) for offline installation. Windows remains documented as manual extraction of the release `.zip` archive.

### Overrides

| Mechanism | Notes |
|-----------|--------|
| **`--resource-root <DIR>`** | Global CLI flag (may appear **before** the subcommand). Stored via `fission_core::resource_roots::set_cli_resource_bundle_root` during canonical parsing. Must be applied **before the first read of `PATHS`** in-process (`PATHS` is lazily initialized once). |
| **`FISSION_RESOURCE_ROOT`** | Environment variable pointing at a bundle root directory (typically containing a `signatures` subdirectory). |
| **`--signature-path <DIR>`** | Global, repeatable. Adds a directory of IDA FLIRT `*.sig` files; the processor check still decides which apply to the program. |
| **`--library-path <DIR>`** | Global, repeatable. Directories searched (after the analysed file's own directory) for the DLLs a PE imports from, to name imports by ordinal; see [PE imports by ordinal](#pe-imports-by-ordinal). |
| **`FISSION_SIGNATURE_PATH`** | The same, as a platform path list (`:` on Unix, `;` on Windows), after any `--signature-path`. |

A directory named through `--signature-path` or `FISSION_SIGNATURE_PATH` must exist and be a directory; otherwise the command fails (`input_not_found`, exit 3 under `--contract v1`) instead of quietly searching less. `fission_cli resources status` lists each one with the number of IDA FLIRT `.sig` files found in it.

#### IDA FLIRT signatures

A `*.sig` file (extension compared without case) in a `--signature-path` or `FISSION_SIGNATURE_PATH` directory is read as an IDA FLIRT signature file, versions 5 to 10, compressed or not. Fission ships none: they are yours or IDA's, and `fission-data` carries no FLIRT data ([ADR 0033](adr/0033-flirt-signatures-from-user-paths.md)).

They name functions in whole-program runs (`decomp --all`, `inventory`), not in a single-function `decomp --addr`. What a `.sig` may and may not do:

- **Only functions nothing has named.** A function with a symbol, an export or a PDB name keeps it, and so does one a FunctionDB or FKB match named; the loader's address-made `FUN_0x…` / `sub_…` name does not count as a name. The FLIRT name ranks below every symbol-backed source.
- **x86 and x86-64 programs only.** A file for another processor is ignored.
- **One answer or none.** A function is named when the modules that match its start agree on one name, the module fits in the function (its length is at most the function's extent) and the signature maker did not mark the name as an unresolved collision. Two modules that disagree, or the placeholder name `?`, give no name: a prefix and a short CRC leave room for look-alikes, and the shortest library stubs share their bytes with unrelated ones. A module that is told apart from its siblings only by a global variable it reads cannot be checked (no name is known for the variable), so it is never accepted -- but it still counts: if it would match the function under a different name than the confirmed modules give, the function stays unnamed.
- **Referenced functions are confirmed, not assumed.** Some modules are told apart from their siblings only by what they call. Every reference is read from a decoded instruction (a byte pattern that merely looks like a `call`, such as the `E8` of `81 E8 imm32`, or a displacement followed by an immediate, is not one), so without a SLEIGH decoder for the program no reference is confirmed. Such a module matches when the `call rel32` / `jmp rel32` at each reference lands on a function that already carries exactly the name the module gives it (a demangled loader name counts as the decorated one), so naming runs in rounds (a callee named in one round confirms its callers in the next, at most eight rounds). A reference through an import slot (`call [mem]` / `jmp [mem]`, `FF 15` / `FF 25` with a 32-bit displacement) is confirmed against the loader's import table: the slot, read as an absolute address in 32-bit code and relative to the next instruction in 64-bit code, must be an import whose name is the one the module gives (`GetLastError`, or `__imp_GetLastError` as 64-bit signatures spell it). A reference to a global variable (`mov reg, [addr]`, `lea`, `push offset`) is confirmed only for the security cookie, whose address a PE declares in its load configuration: the module must say `___security_cookie` (32-bit signatures) or `__security_cookie` (64-bit ones) and the instruction must read that address, and a module that says the cookie while the instruction reads another variable, or says another variable while it reads the cookie, is rejected. A reference to any other variable, to a function nothing has named yet (it may be named in a later round), or to an import by ordinal is not confirmed, and that module does not match.
- **Applied last, within limits.** FLIRT runs after symbols, PDB names, ELF `main` recovery and user renames. A module's other public names label other functions only where every matching module agrees, the name is not `?`, and it lies inside the module; two sources that disagree about one address leave it unnamed. A `.sig` larger than 256 MiB (or inflating past it) is refused.
- **Names are as the file spells them**, decorated (`_strlen`, `?f@@YAXXZ`).
- **A file that cannot be read is reported**, as a `warn` log line naming the file and the reason; it is not skipped silently.
- **`identify` reports FLIRT in its own block.** With at least one readable `.sig` for the binary, `identify --json` adds `flirt: {signature_files, functions_matched, matches: [{address, fission_name, name, library, module_length, module_offset}]}` and `identify --function ADDR --json` adds `flirt: {matched, name, library, module_length, module_offset}` (`{matched: false}` when no `.sig` names it); the text output gains matching `flirt:` lines. It is what the `.sig` files name, only for functions neither a symbol nor a FunctionDB match has named, and it is counted apart from the `functiondb_*` fields. A `module_offset` other than 0 is a module's inner public name, at that many bytes from the function start. `fission_name` is the name Fission shows (`sub_<addr>` for an unnamed function). Without a readable `.sig` there is no `flirt` key.

After those, detection considers executable-adjacent paths (`fission-data`, `share/fission`, common Unix prefixes), user data directories (`XDG_DATA_HOME`, platform data dirs), then existing workspace discovery (`FISSION_ROOT`, or a checkout found upward from the working directory), then legacy CWD-relative search paths. Missing optional corpora keep prior **degraded** behavior (optional `None` paths); pipelines must not fail closed solely because type corpora are absent.

Two resources are **required**: the SLEIGH specs (a `sleigh-specs/` tree with `languages/` and either `compiled.sha256` or, in a bundle built before [ADR 0022](adr/0022-one-binary-embedded-resources.md) step 2, `compiled/`; only the source is used, and the digests come from the binary) and the Ghidra data (`ghidra-data/`, with `Ghidra/`). Both are compiled in, so one is missing only when an explicit override names an incomplete tree or the embedded Ghidra data fails its digest check. Without them the loader cannot pick a language and no function can be lifted, so discovery would keep only entry points and exports. Every command that loads a binary therefore checks for both first and fails with `resource_root_missing` (exit 6 under `--contract v1`, 1 otherwise), naming each missing resource and every bundle root it searched.

### Inspect resolution

```bash
fission_cli resources status
fission_cli resources status --json
fission_cli --resource-root /path/to/fission-data resources status --json
```

Use **`--json`** when automation needs stable fields (`required_resources`, `resource_roots`, `resources`).

`required_resources` lists `sleigh_specs` and `ghidra_data` with the directory each resolved to and whether it is `present`. When one is not, `resources status` still prints the full report and then exits non-zero, so an install or health check that runs it fails.

### Licences and notices

```bash
fission_cli resources notices
fission_cli resources notices --json
```

Prints Fission's `LICENSE` and `NOTICE`, then the licence, notice and disclaimer files of every third-party data set compiled into the binary (Ghidra's for `ghidra-data/`; RetDec's, angr's, phnt's and win32metadata's under `licenses/` for the ordinal and type data taken from them), each headed by its source (`embedded:<path>`). A `fission_cli` distributed on its own carries its attribution with it. `--json` emits `{"notices": [{"source", "text"}]}`.

`build` is the release this binary was built from: `version`, and `tag` and
`sha` for a release build (`null` otherwise; `fission_cli --version` prints
the same). `resource_manifest` says where the resources came from and, when a
bundle resolved, compares that with its `fission-resources.json`:

| `state` | Meaning |
|---|---|
| `embedded` | No bundle resolved: the binary reads the resources compiled into it. The normal state since ADR 0022: a directory with only `signatures/` is not a bundle |
| `match` | The manifest names this version, and the same tag and commit where both sides record them |
| `mismatch` | The bundle is from another version, tag or commit (`detail` says which) |
| `missing` | A bundle resolved but it has no manifest (custom resources, an old bundle) |
| `invalid` | The manifest is unreadable or has an unknown schema |

A bundle manifest also digests each resource directory; nothing hashes a
bundle at run time. The embedded Ghidra data is checked against its own
digests, once per process.

---

## Common Patterns

### Show binary metadata

```bash
fission_cli info app.exe
```

Optional inventories:

```bash
fission_cli info app.exe --sections
fission_cli info app.exe --imports
fission_cli info app.exe --exports
fission_cli info app.exe --imports --json
fission_cli info app.exe --detections
fission_cli info app.exe --detections --json
```

Use `info` when you want quick metadata and binary inventory without starting a decompilation workflow.

### Containers and members

```bash
fission_cli info libfoo.a --json                         # lists the members
fission_cli decomp libfoo.a --member foo.o --addr 0x0
fission_cli info app.zip --json
fission_cli decomp app.zip --member lib/arm64-v8a/libx.so --addr 0x1000
fission_cli decomp image.elf.gz --addr 0x401000          # gzip: one payload, no --member needed
```

A file that holds other files is not loaded as a program. `info` on it, with
no `--member`, lists the members, and `--member NAME[@N]` selects one, which
then loads as any other binary. The containers read this way are `ar`
archives (`.a`, `.rlib`, MSVC `.lib`), ZIP, gzip, xz (LZMA2, optionally behind
the x86 branch filter), 7z (Copy, LZMA, LZMA2, Deflate, x86 BCJ; encrypted
folders and other methods are listed and refused by name), Microsoft Cabinet
(stored and MSZIP folders; LZX, Quantum and multi-cabinet sets are listed and
refused by name), OLE compound files (`.msi`, `.doc`, ...: each stream is a
member, named by its path; Windows Installer packs a stream's name, and the
listing shows it as stored) and WebAssembly components (their core modules are
members named `moduleN`, `componentK/moduleN`). A gzip or xz file has one
payload, so `--member` is optional there. Other analysis commands on a container without `--member`
fail with a message naming the flag.

The listing's `format` says which container it is: `ar archive`, `ZIP
archive`, `gzip file`, `xz file`, `7z archive`, `cabinet`, `compound file` or
`WebAssembly component`. Before ZIP, gzip,
cabinet and component support, every listing said `ar archive`; a reader that
matched that string must accept the other values (`docs/schemas/cli-info-data.v1.schema.json`).
Each member row has `name`, `offset` (where its stored bytes begin), `size`
(its size once expanded) and `kind`. A compressed member is expanded only when
selected, checked against its CRC-32 or block checksums, and refused if it
expands past the size its header states or past 512 MiB.

### List discovered functions

```bash
fission_cli list app.exe
fission_cli list app.exe --json
fission_cli list app.exe --facts --json
```

Use `list` to discover candidate addresses before running targeted `disasm` or `decomp`.

In an image that holds code in two instruction sets (ARM and Thumb), a function that runs in the
alternate mode carries `"isa_mode": "thumb"` in the JSON. The field is absent for every other
function, so the output of every other binary is unchanged. Addresses never carry the mode bit;
`disasm`, `raw-pcode`, `decomp` and the other decoding commands read the mode from the function
itself. The loader takes it from ELF symbols (bit 0 of a function symbol, or a preceding `$t`
mapping symbol); a stripped image also gets it from
the Ghidra function-start patterns that set the Thumb context and from code pointers in data that
carry the Thumb bit. A Thumb function that has none of these is still decoded as ARM.

### Search for related functions across binaries

Build or refresh an offline index, then query it from another binary:

```bash
fission_cli similar build-v1.exe --update-index functions.json
fission_cli similar build-v2.exe --update-index functions.json
fission_cli similar query.exe --index functions.json --function 0x140001000 --top 15 --json
```

Cross-binary matches include a `score_explanation` with the score formula,
shared-fingerprint numerator, both vector norms, provenance status, and up to
five leading fingerprint contributions. Omitted contributions are summarized
so the numerator remains auditable. The family names (`local_operation`,
`refined_dataflow_operation`, `local_block`, and
`refined_control_flow_block`) identify extraction radii only; fingerprints
are opaque structural hashes, not semantic labels or proof that functions
implement the same behavior. Text output shows the three leading contributors.
The score is `sum(min(query_weight, candidate_weight)^2) /
(query_l2_norm * candidate_l2_norm)`; family labels are provenance only and do
not split a fingerprint's aggregate weight or score contribution.

Family provenance is optional additive metadata in index format v2. Existing
v2 indexes remain queryable; matches against documents without that metadata
report provenance as `unavailable` rather than inferring a family. The
persisted family tags are compactly packed and checksummed against the ordered
feature vector. The same-binary similarity JSON shape is unchanged.

### Disassemble by address

Instruction-window form:

```bash
fission_cli disasm app.exe --addr 0x140001000
fission_cli disasm app.exe --addr 0x140001000 --count 64
```

Full-function form:

```bash
fission_cli disasm app.exe --addr 0x140001000 --function
fission_cli disasm app.exe --addr 0x140001000 --function --json
```

A function the binary names can be selected by exact name instead of address,
the same way as `decomp --name`:

```bash
fission_cli disasm app.exe --name main
fission_cli disasm app.exe --name main --function
```

`--name` cannot be combined with `--addr`, and one of them is required. A name
that no discovered function has fails with `function_not_found`; a name that
stands for several addresses fails with `function_ambiguous` and lists them,
and you pass one with `--addr`. Stripped binaries have no names to select by;
use `list` and `--addr`.

Use `--function` when you want function boundaries instead of a fixed number of instructions.
With `--json`, `function.size_bytes` is the recorded extent as an integer (stated
by the file, or computed from control flow where every path is explained), or
`null` with `function.size_unknown_reason: "not_recorded"` when no extent was
recorded and the listing runs to the first return; `function.size` is the older
string form of the same value. An address no discovered function covers fails
with `function_not_found` under `--contract v1`.

### Decompile one function

```bash
fission_cli decomp app.exe --addr 0x140001000
```

A function the binary names can be selected by exact name instead of address:

```bash
fission_cli decomp app.exe --name main
```

`--name` cannot be combined with `--addr`. A name that no discovered function
has fails with `function_not_found`; a name that stands for several addresses
fails with `function_ambiguous` and lists them, and you pass one with `--addr`.
Stripped binaries have no names to select by; use `list` and `--addr`.

A function that only partly lifts (an instruction does not decode or has no
p-code semantics, or a decode limit ran out) still prints what was lifted, and
says so everywhere: a `WARNING: incomplete function` comment heads the code, a
warning goes to stderr, the `--json` row carries `incomplete_lift` (`cause`,
`address` when one instruction is to blame, `message`), and `--contract v1`
adds a `lift_incomplete` warning, which `--fail-on-partial` turns into
`partial_failure`. `verify` reports no tier of such a function as equivalent.

Common variants:

```bash
fission_cli decomp app.exe --addr 0x140001000 --ghidra-compat
fission_cli decomp app.exe --addr 0x140001000 --json
fission_cli decomp app.exe --addr 0x140001000 --output out.c
fission_cli decomp app.exe --addr 0x140001000 --timeout-ms 1500
```

### Decompile a bounded batch

```bash
fission_cli decomp app.exe --all --limit 10
fission_cli decomp app.exe --all --limit 10 --json
```

`--all` exists for bounded batch-style local runs. It is not the operator-grade inventory surface.

`--jobs N` sets the worker count for a batch (`--all`, `--project`,
`--addresses-file`). It takes precedence over `FISSION_RUST_DECOMP_WORKERS`
and is capped at the number of selected functions. A single-function target
(`--addr`, `--name`) has nothing to parallelize, so `--jobs` without a batch
selection is a usage error.

### Raw p-code

```bash
fission_cli raw-pcode app.exe --addr 0x140001000
fission_cli raw-pcode app.exe --addr 0x140001000 --json
fission_cli raw-pcode app.exe --addr 0x140001000 --optimize --json
```

`raw-pcode` prints the SLEIGH lift of the function at an address, before NIR,
as a diagnostic for lift parity. `--optimize` runs the `PcodeOptimizer` passes
over that lift first: the output is then no longer the raw lift. Text mode adds
`optimized=<rewrites>` to the header line; `--json` adds `optimized: true` and
`optimization_rewrites` (the rewrite count). Without `--optimize` neither key
is present.

### Extract strings

```bash
fission_cli strings app.exe
fission_cli strings app.exe --min-len 8
fission_cli strings app.exe --min-len 8 --json
```

### Read the bytes at an address

```bash
fission_cli hex app.exe --addr 0x140001000
fission_cli hex app.exe --addr 0x140001000 --count 128 --json
```

The address is a virtual address, the same one every other command speaks. An
address outside every mapped section is reported as an error
(`address_unmapped` under `--contract v1`) rather than guessed at from the
image base. A read stops at the end of the section it starts in: `--json`
reports `requested` beside `length` and adds a `truncated_at_section_end`
warning when fewer bytes were read than asked for.

### Find where something is

`search` answers the question that comes before an address: results are
addresses, so they feed straight into `hex`, `disasm`, and `xrefs`.

```bash
fission_cli search app.exe --bytes "48 8b ?? 24"     # ?? matches any byte
fission_cli search app.exe --text "license"
fission_cli search app.exe --value 0x140001000        # the binary's endianness
fission_cli search app.exe --bytes 5548 --section .text --limit 20
fission_cli search app.exe --crypto --xrefs           # known cipher/hash constants, by name
```

`--crypto` looks for the constants that ciphers, hashes and checksums cannot be
written without, and names the algorithm: the AES S-boxes and the `Te0`/`Td0`
T-tables, the CRC-32 / CRC-32C tables, SHA-256 and MD5 round constants, the
SHA-1 and MD5 initial states, ChaCha/Salsa20's `expand 32-byte k`, the Base64
alphabets, and a few distinctive words (the TEA delta, MT19937's constants,
RC5's `P32`). Each row adds `algorithm`, `constant`, `encoding` and `size` to
the usual `address` and `section`. With `--xrefs`, a constant lists the
functions that read it. A single 32-bit word that sits inside code (an
instruction operand) also lists the function that holds it.

It finds constants that are *present*. An implementation that computes its table
at run time, or splits a constant across instructions, has nothing to find, and a
hit says the bytes occur, not that the code is that algorithm: `0x6A09E667` is
also the high half of SHA-512's first state word. Tables are matched in either
byte order; a single word only in the binary's own. It combines with `--bytes`,
`--text` and `--value`.

### Change bytes

`patch` writes a modified **copy**; the input is never touched.

```bash
# Report the change and write nothing -- check it first
fission_cli patch app.exe --addr 0x140001760 --nop 5

# Write the patched copy
fission_cli patch app.exe --addr 0x140001760 --nop 5 --output patched.exe
fission_cli patch app.exe --addr 0x140001760 --bytes "31 c0 c3" --output patched.exe
```

See [Patch Command](#patch-command) for the flags and for what `patch` refuses.

### Load a raw image

Firmware, shellcode and memory dumps have no container header to detect an
architecture from. `--base` loads the whole file as one executable section
mapped at that address; `--language` says what it holds, and `--entry` (default:
the base) seeds the first function. Both are global, so they go before the
subcommand like `--language`:

```bash
fission_cli languages --processor arm            # the IDs --language accepts
fission_cli languages --processor x86 --registers --json
fission_cli languages --json
fission_cli --language x86:LE:64:default --base 0x400000 disasm shellcode.bin --addr 0x400000
fission_cli --language ARM:LE:32:v8 --base 0x8000000 --entry 0x8000101 decomp firmware.bin --addr 0x8000100
```

Intel HEX, Motorola S-record and UF2 files describe where their bytes go but
not what processor runs them, so they load only with `--language` (no `--base`:
the records give the addresses). Each contiguous run of records becomes one
section; a run ending past the language's address space, or a line that is not a
record, fails the load. A start-address record (Intel HEX 03/05, S7/S8/S9) that
lands on a record is the entry point and seeds `entry` (on ARM and MIPS the mode
bit is ignored for that check). Without one there is no entry point: `info`
prints `Entry: none` (`--json`: `"entry": "0x0"` with `"entry_declared":
false`), nothing is seeded, and functions are named with `--addr`. `patch`
refuses these files: it writes the loaded bytes back out, and here they are the
decoded image, not the text.

A UF2 family ID names a chip, not an instruction set, so it is reported when
`--language` is missing, not used to pick one. UF2 has no start address. For
ARM, give a Thumb function's address with the low bit set (`--addr
0x10000101`); an even address decodes as ARM.

```bash
fission_cli --language ARM:LE:32:Cortex list firmware.hex
fission_cli --language 8051:BE:16:default decomp firmware.srec --addr 0x0100
fission_cli --language ARM:LE:32:Cortex decomp blink.uf2 --addr 0x10000101
```

`--base` without `--language`, `--entry` without `--base` or outside the image,
and a headerless file given only `--language` each fail with what to add.
`sandbox`, `verify` and `call` load the file through the same path as `decomp`,
so a raw image runs in Fission's emulator (a bare-metal environment, no operating
system under it) and is verified as the bytes `decomp` shows. `verify` also puts
the analysis database's decisions on the tree it checks, as `decomp` does
(`--no-db` skips them); the oracle always runs the image as loaded. Commands that
load the file their own way (`db`, `script`, `evidence`, `debug`) warn
that they ignore both flags.

### Ask what something is

```bash
fission_cli whatis app.elf --addr 0x401140 --json    # function + offset, section, symbols, relocations, source line
fission_cli whatis app.elf --addr 0x401140 --facts --json
fission_cli types app.elf --json                      # recovered classes, structs and enums with fields
fission_cli types app.elf --source dwarf --name point
fission_cli api CreateFileW                           # a known API's prototype; no binary needed
fission_cli api memcpy --32 --json
fission_cli api GENERIC_ACCESS:0x80000000 --const --json
fission_cli api UNICODE_STRING --struct --json
```

`whatis` answers from the typed program-metadata snapshot (`fission-analysis-db`)
plus the DWARF line table. A malformed loader row (a section or symbol whose
range runs past the end of the address space, say) is left out of that snapshot
together with the rows that reference it; `whatis --json` and `inventory
program-metadata` then list each such row under `rejected_rows` with its
reasons, and the rest of the program is answered as usual. `types` lists what the loader recovered from the
binary's own metadata; each type names the analysis that produced it
(`source`: `cpp_rtti`, `dwarf`, `pdb`, `go`, `rust_vtable`, `objc`, `swift`,
`pe_header`, `elf_header`, `te_header`). Objective-C, Swift and Rust-vtable
recovery have no test coverage yet, so their types carry `"verified": false`.

Every type in `types --json` also carries `vtables` and `bases`; both are empty
except for MSVC C++ classes (`source: cpp_rtti` on a PE image). They are read
from the image's RTTI, in the 32-bit absolute layout (COL signature 0) and the
64-bit image-relative layout (signature 1):

- `vtables[]` is `{address, offset, col_address, entries[]}`. `address` is slot
  0, the word after the pointer to the Complete Object Locator (`??_R4`);
  `offset` is the COL's `offset`, where that vtable's vptr sits in the object
  (0 for the primary vtable, so a class with several bases has one entry per
  vtable, all on the one type). `entries` are the slot targets up to the first
  word that is null, a known COL pointer, or not a pointer into an executable
  section. A COL pointer with no code after it is not a vtable and adds none.
- `bases[]` lists the class hierarchy descriptor's base class array (`??_R3` ->
  `??_R2`) without the class itself: `name`, `type_descriptor`, displacement
  fields and `direct`. The array is flattened, so an indirect base is listed too
  with `direct: false`; only direct bases appear in the type's `name`. A
  hierarchy that does not read cleanly gives an empty list, not a partial one.

A vtable gets the data symbol `Class::vftable` (`Class::vftable_<offset>` for a
secondary one), unless the image already names that address. A function that is
a vtable slot is named `Class::vfuncN` only when the primary vtables prove it:
slot N of one class, or of a set of classes of which one is a base of all the
others. A function shared by unrelated classes, found in different slots, or
reachable only through a secondary vtable keeps `vfunc_<address>`. `list` and
`whatis` show these names as they are; `decomp` prints a `::` as `_x3A_`
escapes in the code (`fission_symbol_C_x3A__x3A_vfunc1`, the way it already
spells any name that is not a C identifier) and the real name in its header
comment. Where a function stores a vtable address, `decomp` now writes the
`Class::vftable` global instead of the bare integer.

The recovery is checked against real compiler output: the x86-32 and x64
fixtures under `crates/fission-loader/fixtures/` (`msvc_rtti_vtables.cpp`,
built with clang-cl and lld-link for the MSVC ABI) are compared with the PDB
written beside each image, with and without the PDB present at load time.

`disasm --json` rows carry `source: {file, line}` wherever a DWARF line table
covers the instruction; a binary without one gets no `source` key at all.

---

## Script Command

`script` runs a [Rhai](https://rhai.rs) script against one binary. A script
reads the loaded inventory through `binary` (`path`, `format`, `image_base`,
`entry_point`, `is_64bit`, `functions`, `imports`, `exports`, `sections`,
`strings`, `read_bytes`) and records findings with `emit`, which `--json`
prints as a list.

```bash
fission_cli script check --script scan.rhai
fission_cli script run app.exe --script scan.rhai --json
fission_cli script run app.elf --script trace.rhai --emulator --json
```

Without `--emulator` a script only reads the file. With it the binary is
launched in the emulator, never natively, and the script also gets `machine`:
breakpoints (`bp`, `rm_bp`), watchpoints (`watch`, `unwatch`), `resume`,
`step`, `step_over`, `step_out`, registers (`pc`, `reg`, `regs`, `set_reg`),
memory (`read`, `read_string`, `write`), `disasm`, `events` and `output`.
With `--record` (and `--record-interval N`, default 64) the machine also keeps
a time-travel history: `step_count()` is the instruction count, and
`seek(step)` / `back_step()` move the machine to an earlier or later step with
registers and memory as they were there, returning `#{ requested, reached,
reason }`. They are the same backend calls as `debug --emulator session
--record`'s `seek` and `back-step`, with the same refusals: no `--record`, a
step the run never reaches, or a replay that cannot be made exact is a script
error. Recording must start at launch, so there is no `record(on)`; snapshot
and restore are not exposed to scripts yet.
`--emulator` needs a build with the default `debugger` feature.
`--relations` enables static relation queries. It builds the canonical
disassembly-backed xref index once and derives the call graph from it; this is
off by default because it decodes the binary's discovered functions. With it,
scripts can call `binary.callers(address)`, `binary.callees(address)`,
`binary.tail_callers(address)`, `binary.tail_callees(address)`,
`binary.call_sites_to(address)`, `binary.xrefs_to(address)`, and
`binary.xrefs_from(address)`. Addresses are integers; use `addr("0x...")` for
addresses read from `binary.functions()` or xref records. Call graph rows have
`address`, `name`, and `count`; call-site rows have `site` and `caller`; xref
rows match the nested JSON records from `fission_cli xrefs --json`.

```rhai
let target = addr("0x401000");
for caller in binary.callers(target) {
    emit(#{ kind: "caller", address: caller.address, name: caller.name, count: caller.count });
}
for reference in binary.xrefs_to(target) {
    emit(#{ kind: "xref", address: reference.source.address, relation: reference.kind });
}
```

Without `--relations`, a call-graph or xref query reports that static
relations are disabled. `ScriptOptions::static_relations` enables the same API
for Rust callers.

`--timeout-ms` bounds the wall-clock time; `--emulator` raises the default.
`--max-ops`, `--max-output-bytes`, and `--max-findings` override the rest of `ScriptLimits`.

Scripts cannot decompile. `crates/fission-script/examples/list_imports.rhai`
is a small example.

## Debug Command

Query the selected backend before starting a debugger workflow:

```bash
fission_cli debug capabilities
fission_cli debug capabilities --json
fission_cli debug --emulator capabilities --json
```

The capability query only constructs the backend; it does not launch or attach
to a process. Its versioned JSON report identifies the backend and host, states
whether the backend is available in this build, and lists every debugger
operation as supported, conditional, or unsupported with structured reasons.
The text form is intended for inspection; Agents should use `--json`.

The default native backend uses `ptrace` on Linux and Mach process-control APIs
on macOS. macOS launch and attach depend on task-port access and debugger policy.
Windows uses the Win32 debug API for x86-64 processes and for 32-bit x86 processes
under WOW64. It is the `windows_native_debugger` build feature, on by default in
release builds; a build without default features leaves it out. Check
`debug capabilities` on the installed build for operation-level availability.
On Linux, register reads, software breakpoints and every operation that takes a
stop (launch, continue, single-step, event polling) are implemented for x86-64
hosts only. On other Linux hosts (for example AArch64) the report lists them as
`unsupported` with reason `native_debugger_not_implemented`, and each is refused
with that reason before a child is started or the target is resumed or written.
Attach, detach, memory access and module lists work there.

Linux launch starts
the child with `PTRACE_TRACEME` and returns at the exec stop, before the target
executes its first user-space instruction. Use `debug session` to consume the
initial process event and inspect that startup state in the same debugger
session, for example:

```bash
fission_cli debug session ./target --command event --command regs --json
```

Linux sessions can also query loaded files and non-file-backed mappings while
the process is stopped:

```bash
fission_cli debug session ./target \
  --command 'modules --json' \
  --command regs \
  --command detach \
  --json
```

On Linux, a stop for a signal on its way to the target is reported as an
`exception` event whose code is the signal number, and the next `continue`,
`step` or `detach` delivers that signal, so the target's handler or default
action runs as it would without a debugger. The debugger's own breakpoint and
step traps, its attach stop, `SIGSTOP`, and job-control group stops are not
passed on.

On Windows, an exception the target raises is reported as an `exception` event
with its `code`, `address` and `first_chance`. The next `continue`, `step` or
`detach` passes it back unhandled, so the target's handlers get it. At second
chance none handled it, and the process ends with the exception's code, as it
would without a debugger. Breakpoint and single-step traps are the debugger's to
handle, whoever raised them. This includes an `INT3` or trap-flag trap in the
target's own code (`DebugBreak`, `__debugbreak`) and the WOW64 forms of both. Such
a trap is reported as a `breakpoint_hit` or `single_step` event and resumed as
handled (`DBG_CONTINUE`): the target runs on past it, and its own handler for
the trap does not run. This matches WinDbg's default (`sx`: break, handled). A
program that looks for a debugger by catching its own `INT3` therefore finds
one. There is no option to pass such a trap on to the target. The first
breakpoint of a session, the system's breakpoint at launch or attach, is reported
and resumed the same way.

For observation-driven control, use `--interactive`. The CLI launches or
attaches first, then reads one command per stdin line. It emits a `session_started`
JSON line, flushes one `command_result` line for each command, and ends with a
`session_ended` line. Command errors are returned as `status: "error"` while the
same session remains available. EOF detaches a live target; the end frame
reports the cleanup result and final known state. Interactive mode always uses
JSON Lines, whether or not `--json` is also present. A launch or attach failure
emits a `session_start_failed` JSON line and exits unsuccessfully.

```bash
fission_cli debug --emulator session ./guest.elf --interactive
fission_cli debug session --attach 1234 --interactive
```

Keep stdin open while choosing commands from prior responses. Use
`event --timeout-ms 1000` to wait for a native stop or process-exit event. If
detaching fails during shutdown, the final state is marked unknown and includes
the last observed state rather than reporting the target as suspended.

Every frame's `state` names one thread. `thread_id` is the selected thread, and
`pc` and `regs`, `set-reg`, `step` and `stack-peek` act on it. `event_thread_id`
raised the stop that `stop` describes (for example `breakpoint:0x401000`,
`stepped`, `thread-exited`, `exited`; `null` on the Linux and macOS native
backends, which do not report one yet). A new reported event selects the thread
that raised it, so after a breakpoint on a worker `thread_id`, `pc` and `stop`
describe that worker even if another thread was selected before. `switch-thread`
selects another live thread until the next reported event. Polling a stopped
target with `event` reports no event and changes nothing. A thread that exits
is never left selected: the selection falls back to the main thread, else the
lowest live thread. On Windows, `step` with a thread selected other than the
event thread is refused while the event thread stands on one of the session's
breakpoints; `continue` or step that thread first.

With `--emulator`, `stop` is one of `stepped`, `breakpoint:0x<addr>`,
`watchpoint:0x<addr>`, `returned` (the function under `run-until`/`step-out`
returned), `exited`, `signal:<signo>`, `halted`, `instruction-budget`,
`symbolic-gate`, `no-more-code`, `interrupted` and `unimplemented:<name>` (see
"Library calls with no stub" below). `signal:<signo>` means a
fault the guest did not handle killed it, as the kernel would (`signal:11` for
an unmapped access): it did not exit and has no exit code, even where the
process-exit event carries `exit_code` 0. `instruction-budget` is the
emulator's own instruction limit (`--max-inst`), not something the guest did.
Neither is a crash of Fission.

The module report keeps runtime mapping ranges and file offsets separate from
ELF analysis VAs. A resolved ELF transform includes `load_bias` and the formula
`runtime_va = analysis_va + load_bias`; the bias is derived by matching actual
process-map file offsets against `PT_LOAD` ranges and is reported only when
those matches agree. Addresses in the report are hexadecimal strings.
`other_mappings` holds anonymous and special mappings (for example stacks,
heaps, and vDSO). A `partial` completeness status or a per-module unavailable
transform means the Agent must not infer an address conversion from that data.
Other backends may return event-observed modules without Linux file-offset
details, and label those reports partial.

Launch and attach can still fail when host security policy, permissions, or a
container's syscall filter denies ptrace. On macOS, native debugging
launches the target under `PT_TRACE_ME` (stopping it at `exec`, as on Linux)
and reads registers, memory and loaded images through the target's Mach task
port. macOS grants that port only when **both** hold, so launch and attach are
reported as conditional on `mach_task_port_access`:

1. the `fission_cli` binary is signed with the
   `com.apple.security.cs.debugger` entitlement (an ad-hoc signature is enough):
   `scripts/macos/sign-debugger.sh target/release/fission_cli`, repeated after
   every rebuild, because a rebuild replaces the signature; and
2. Developer Tools access is authorized once per machine with
   `sudo DevToolsSecurity -enable` (your user must be in the `_developer`
   group).

Without the entitlement the request is refused at once. With it but without
the authorization it waits on an interactive prompt, so Fission gives up after
eight seconds and says what to do. Running as root also works. The target
must not be hardened or Apple-signed (a binary you built is fine), and only the
host's own architecture is supported (an x86-64 process translated by Rosetta
is not). `scripts/macos/run-live-debugger-tests.sh` runs the live tests against
real processes. Use `--emulator` for guest binaries; a reported emulator capability
does not guarantee that every guest architecture or instruction is supported.

Treat a supported operation as an implementation capability, not as proof
that a target exists, is accessible, or will execute successfully. Inspect the
per-operation conditions and handle runtime errors and partial analysis.

### Debugging through a provider

`--provider` runs a third-party debugger that speaks `debug/1`
([RFC 0001](https://github.com/fission-systems/fission-plugin-api/blob/main/docs/rfcs/0001-general-extension-protocol.md),
[ADR 0041](adr/0041-native-debugger-provider.md)) as a process of its own:

```bash
fission_cli debug --provider windbg capabilities --json
fission_cli debug --provider windbg --provider-target '{"kind":"pid","pid":1234}' \
    session -c regs -c step --json
```

The value is an id, read from `providers/<id>.json` under the Fission
configuration directory (`~/.config/fission` on Linux,
`~/Library/Application Support/fission` on macOS, `%APPDATA%\fission` on
Windows), or the path of a manifest (a value with `/` or `\`, or ending in
`.json`). The manifest names the executable and, optionally, its digest:

```json
{
  "id": "windbg",
  "version": "0.1.0",
  "protocol": [1],
  "exec": { "path": "C:\\tools\\fission-provider-windbg.exe" },
  "namespaces": [{ "name": "debug", "version": 1 }],
  "permissions": { "env": ["SystemRoot", "TEMP", "TMP"] },
  "limits": { "request_timeout_ms": 40000 }
}
```

A request that runs past its deadline is cancelled, and a provider that does not
answer the cancel is killed, with every process it started. **Killing a
debugger can end the process it is debugging** (Windows does). The default is
40 seconds for a `debug/1` request, above the 30 seconds the WinDbg provider
waits in `attach`, `step` and `detach`. `limits.request_timeout_ms` overrides it;
keep it above the longest wait the provider makes on its own.

The provider is not sandboxed: its environment is cleared except for the names
in `permissions.env`, and network, filesystem and child processes are reported
as unconfined. A `sha256` member pins the executable; a mismatch starts
nothing.

Processes the provider started are ended with it when Fission kills it, and
also when it crashes or exits before Fission has its answer to `$/shutdown`.
They are left alone when it exits by itself after that, and when they left its
process group.

A provider may send 256 MiB in one session. Fission keeps up to 1,024 unread
notifications (4 MiB); further ones are dropped and counted, except stops. A
provider that passes the session limit, fills that queue with stops or does not
read its input is stopped.

A provider session lasts one invocation, so only `capabilities` and `session`
(scripted or `--interactive`) accept `--provider`. `--provider-target` is a
JSON object with a string `kind`; the provider defines the rest. Nothing is
launched, so a binary path, `--attach`, `--arg`, `--stdin` and `--rhai` are
refused. The session detaches when it ends, and fails when the provider cannot
release the target.

The report has `"backend": "provider"`, `provenance.providers` (id, version,
digest, whether it was pinned, confinement and dropped notifications),
`cleanup`, and `pid` when the target names a process (else `null`).
`capabilities` adds the provider's `features`. A provider that cannot be used
is `provider_unavailable` (exit 6); one that crashes, times out or breaks the
protocol is `provider_failed` (exit 1, retryable) and ends the session even
with `--keep-going`; the target is still detached if the provider can. A target
operation that fails keeps its ordinary error. `write` in a `watchpoint_hit`
event is `null` for an `access` watchpoint: the protocol does not say which
access stopped the target.

### Arguments and standard input (emulator sessions)

`debug --emulator session ./prog.elf --arg NAME --arg -v --stdin input.bin`
launches the program with `argv = [./prog.elf, NAME, -v]` (`--arg` is
repeatable and takes values that start with `-`) and the bytes of `input.bin`
on its standard input. An empty file is an immediate end-of-file; without
`--stdin` the program's standard input is empty. `--stdin` is refused on a
native backend and `--stdin -` is refused everywhere (a session reads its own
commands from standard input). `debug init --emulator --stdin FILE PATH` takes
the same flag, placed before `PATH`: everything after `PATH` is the program's
own arguments, so `debug init --emulator PATH --stdin FILE` passes `--stdin` and
`FILE` to the guest as arguments and gives it no standard input.

### Stepping back (emulator sessions)

An emulator session started with `--record` keeps a snapshot every
`--record-interval` instructions (default 64) and one at launch, so it can move
backwards:

```bash
fission_cli debug --emulator session ./guest.elf --record \
  -c step -c step -c step -c back-step -c regs -c 'seek 1' -c regs --json
```

`back-step` returns to the previous instruction and `seek <STEP>` to any
instruction count, backwards or forwards; registers and memory are exact,
because a seek restores the nearest snapshot and re-executes from there.
Changing the machine by hand (`set-reg`, `write`) discards what was recorded
after the current step, so a later `seek` forward executes the changed machine
instead of replaying the old run. `--record-interval` must be at least 1.

A session restores the breakpoints and watchpoints saved with `db bp` /
`db watch` from the database the global `--db` names (default: beside the
binary); `--no-db` restores none. The session's JSON lists them under
`restored`. Every
`step`, `continue`, `back-step` and `seek` result carries `step`, the
instruction count `seek` takes. Without `--record`, and outside a session,
`back-step` and `seek` fail and say so; native backends do not implement them.

Seeking replays recorded history up to the furthest step the session has
executed to. Breakpoints and watchpoints do not stop that replay, so a seek
across one reaches its target. Past that step the machine runs new code and
stops as `continue` does, at a breakpoint, a watchpoint or the end of the
program.

### Library calls with no stub (emulator sessions)

A debug session runs the program with strict libc emulation. A call to a
library function the emulator has no stub for does not return a made-up 0: the
session stops with `stop` = `unimplemented:<name>` and queues an
`unimplemented_call` event (`name`, `address`). `address` is the guest `call`
instruction that made the call, not the PLT stub it went through. Continuing
stops again at the same call. Other uses of the emulator (`sandbox`, `verify`,
scripts) keep their own policy.

### Inspecting an emulator session

These session commands answer JSON like the rest of `debug session` (the
`fission-wasm` module's `emu.*` ops print the same objects). They are refused
as stand-alone `debug` subcommands, because an emulated machine lives only
inside one session. x86-64 is the tested architecture; other ISAs are
experimental.

| Command | Answers |
|---|---|
| `backtrace` | `{ action, total, frames }`. `frames` is the call stack, innermost first, at most 256 entries, each with `index`, `callee`, `call_site`, `return_address`, `symbol` (a symbol that starts exactly at `callee`, else `null`), `procedure` (the emulator's own stub when the callee is one, else `null`) and `origin` (`call` or `start`). `total` is the real depth, so a deep recursion reads as deep. The emulator holds at most 131,072 frames; `total` also counts the older frames it dropped past that bound, and a stack that lost frames is not exact |
| `output` | `{ action, stdout, stderr }`, each `{ text, hex, bytes }`: the bytes the program has written up to the current step. `text` is lossy UTF-8 and `hex` is exact |
| `maps` | `{ action, mappings }`, sorted by `start`, each `{ start, end, perms, anon }` with `perms` as `r`/`w`/`x` or `-` |
| `read ADDR --size N [--partial]` | `{ action, address, size, bytes }`. With `--partial` an unmapped byte is `??` in `bytes` and `unmapped` lists the `[start, end)` ranges; without it an unmapped byte is an error. A `--size` over 1 MiB (1,048,576) is refused before anything is read |
| `mem-bp ADDR [--size N] [--kind read\|write\|access]` | Arms a watchpoint (`--size` defaults to 1, `--kind` to `access`). A write made by a libc stub counts, and the stop names it: the `watchpoint_hit` event carries `procedure` (for example `strcpy`), `null` for the guest's own store. `--kind execute` is refused; use `bp` |
| `rm-mem-bp ADDR` | Removes the watchpoint at `ADDR` |
| `reverse-continue` | Runs backwards to the last write to a watched range (needs `--record` and a write watchpoint) |

`reverse-continue` searches back from the current step, for writes only;
reads do not count. The current step's own write counts (stopped on a
function's first instruction, the `call` that pushed the return address made
the current step), except the write the current stop already reported, so
from a watchpoint stop it goes to the write before. Its answer is `{ action,
pc, step, stop, outcome, hit, first_step, searched_from }`:

- `outcome` `hit`: `hit` is `{ address, size, value, pc, step, procedure }`
  and the machine is at that write, as a forward watch stop leaves it. When a
  libc stub wrote, the machine instead stands on the guest `call` that entered
  the stub, before the call runs and before the stub's frame exists (a stub
  runs inside one step), and `procedure` names the stub. The call is looked
  for in the 64 steps before the write; if none is there the machine stays at
  the write's step and `pc` differs from `hit.pc`. Running the command again
  walks back to the write before.
- `outcome` `no_write`: nothing in the whole recording, up to step
  `searched_from` (where the search started), wrote the range; the machine is
  back where it started.
- `outcome` `history_truncated`: nothing in the recording wrote it, but the
  recording starts at `first_step` (older snapshots were evicted), so an
  earlier write is not ruled out; the machine is back where it started.

The search re-executes at most 100,000,000 instructions of the recording. A
search that needs more is an error naming the budget, and the machine stays
where it was. It also works after the program has exited or crashed. Without
`--record`, or with no write watchpoint armed, it fails and says so.

`debug hw-bp` fails on every host: hardware breakpoints are not part of the
debugger interface (it used to exit 0 off Windows without setting anything).

---

## Sandbox Execution Evidence

```sh
fission_cli sandbox ./challenge.elf --json --max-inst 10000 \
  --fail-on-budget --max-hle-misses 0 --max-unknown-syscalls 0 -- candidate
```

`--json` emits one JSON document on host stdout; guest stdout is captured in
`guest_output.stdout`, and guest stderr in `guest_output.stderr`. Both are byte
arrays, preserving non-UTF-8 data. Text mode retains console echo. Metrics files
include the same capture. An unavailable stream is `null` with a corresponding
`stdout_error` / `stderr_error`; it must not be treated as empty output.
The capture is retained VFS descriptor 1/2 content, not a redirection transcript.

Use `--stdin-mock TEXT` for short UTF-8 input. For arbitrary bytes, including
NUL, use `--stdin-file PATH`; `--stdin-file -` reads raw bytes from this
process's stdin. The two options are mutually exclusive:

```sh
fission_cli sandbox ./protocol.elf --stdin-file request.bin --json
cat request.bin | fission_cli sandbox ./protocol.elf --stdin-file - --json
```

A successful CLI process means the sandbox/report command completed. Inspect
`halt_requested`, the guest `exit_code` or `exit_signal`, output and quality budgets to determine
the target's verdict. Some crackmes exit zero on both correct and incorrect
input. An instruction-bound run without a guest exit is incomplete.

### Symbolic exploration

`--sym-explore` treats standard input as symbolic and forks at every branch
that depends on it. With `--json` the report's `symbolic` section has the
per-stash counts and, for every path that reached a `--find` address or ended,
the input values that drive execution down it:

```sh
fission_cli sandbox ./crackme.elf --stdin-mock X --sym-explore \
  --find 0x4000a2 --avoid 0x4000ab --json
# "symbolic": { "found": [ { "pc": 4194466, "inputs": [ { "name": "stdin_140737488350712", "value": 65 } ] } ], ... }
```

Inputs are named `stdin_<address>` after the buffer byte they were read into,
in read order; a program that reads into one buffer twice has two inputs of
the same name, the first read first. `inputs: null` means the solver found the
path unsatisfiable or could not decide. `--sym-max-steps` bounds the rounds (default 64); at most 64
states are listed, and the rest are counted in `omitted`. The report also
carries `reasons` (outcome/failure counters such as `solver_unknown` or
`replay_fallback`) and `replay_successes` / `replay_fallbacks` when non-zero.
Every fork is checked by running the program again from the start of the
exploration on the input the solver gives for it. A fork whose run does not
take its path is parked in the `unverified` stash and listed under
`unverified` (when present); it is never reported as `found`. Run failures
are parked in `errored`, not `deadended`. Give the program its input with
`--stdin-mock` or `--stdin-file`: a terminal is asked again on every such run.

Additional symbolic inputs for `--sym-explore`:

- `--sym-argv`: Linux ELF `argv[1..]` strings are symbolic.
- `--sym-range ADDR:SIZE` (repeatable): mark a guest memory range symbolic,
  for example a loaded file buffer at a known address.

### Time travel and snapshots

```sh
fission_cli sandbox ./guest.elf --ttd-record 1 --ttd-seek 8 --ttd-read 0x400078:4 --json
fission_cli sandbox ./guest.elf --snapshot-at 0x401000 --snapshot-out at_main.snapshot
fission_cli sandbox ./guest.elf --restore-snapshot at_main.snapshot --json
```

After `--ttd-seek` the report's `ttd_state` holds the step, the PC, the general
registers and every `--ttd-read ADDR:SIZE` range. A seek before the first
recorded snapshot fails rather than guessing. `--snapshot-out` writes the
`--snapshot-at` snapshot, and fails when the run never reached that address
(the address must start a translated block). `--dump-trace` writes the
emulator's event trace -- decode errors and HLE dispatches, not every
instruction; use `--coverage` for which code ran.

### Engine, time and linking

| Flag | Effect |
|---|---|
| `--interp` | Accepted and ignored: the p-code interpreter is the only engine (hidden from `--help`) |
| `--timeout-ms N` | Stop after N ms of wall-clock time; the report's `metrics.exit_reason` is then `deadline` |
| `--dynlink` | Linux ELF: map the guest's own `PT_INTERP` loader from the host (`FISSION_ENABLE_DYNLINK`) |
| `--ld-so PATH` | The host loader for `--dynlink` (`FISSION_LD_SO`) |
| `--lib-path DIR` | Searched first for `DT_NEEDED` libraries, repeatable (`FISSION_LIB_PATH`) |
| `--lazy-bind` | Bind PLT slots on first call (`FISSION_LAZY_BIND`) |
| `--taint-range ADDR:SIZE` | Mark a guest memory range as an untrusted taint source (repeatable, implies `--taint`) |

A flag that is not given leaves its environment variable in charge.

The default x86-64 Linux HLE path supplies bounded runtime guard/header storage
before main; it does not implement full module TLS. Stack-check failure halts
with conventional status 134 without simulating guest SIGABRT delivery. See the
measured [crackme workflow](CRACKME_WORKFLOW.md) for a complete solve and replay.

## Identify Command

`identify` names library functions that were statically linked into a binary:

```bash
fission_cli identify ./static_app --json
fission_cli identify ./static_app --function 0x401130
fission_cli --signature-path sigs identify ./static_app --json
```

It reports two sources: FunctionDB tables and, in a separate `flirt` block,
IDA FLIRT `.sig` files you supply ([above](#ida-flirt-signatures)). It does not
consult the Fission knowledge base (FKB, `FISSION_FKB_GENERATION`); FKB names
appear in `decomp` and the other views that build the fact store.

`identify` reads native FunctionDB FPK tables (header kind `20`) found
under `databases/functions/` in a resource root (`--resource-root` or the
resolved bundle). Its output fields are `functiondb_considered`,
`functiondb_matched`, `functiondb_matches`, `functiondb_databases` and
`functiondb_functions`; `--function` reports `functiondb_matched` and
`functiondb_matches`. Matching compares raw and relocation-normalized SHA-256
fingerprints against each record's `relocations` mask. A record with fewer than
32 bytes outside that mask matches nothing: such code is the same in unrelated
functions.

`decomp` uses the same FunctionDB tables automatically: matching names become
`StrongFunctionDb` facts (above loader symbols), so
decompiled code and `decomp --json` records show restored names even in
stripped binaries when function sizes are known. Addresses whose bytes match
several different FunctionDB names are left with their loader names.

Native TypeDB FPK tables (header kind `21`) are discovered under
`databases/types/` in a resource root or `signatures/types/` in an installed
bundle; `resources status --json` reports `types_dir` and `types_present`.
Prototype records supply function-signature hints for known symbol names
(keeping user and debug signatures authoritative), and named struct/union
records supply aggregate field names during type recovery. TypeDB hints are
applied by the same `decomp` pipeline without loading any extra tables.

A run with no table to search also succeeds with zero matches and no warning:
`functiondb_databases: 0` says nothing was searched, which is not the same as
the binary holding no known library code.

## Evidence Command

Runtime observations are kept in their own file and read only when asked for.
`decomp` and every other command ignore them (ADR 0020).

```sh
fission_cli sandbox ./app.elf --indirect-trace-out run1.json
fission_cli sandbox ./app.elf --indirect-trace-out run2.json -- other
fission_cli evidence import ./app.elf run1.json run2.json --store app.evidence.json
fission_cli evidence explain ./app.elf --addr 0x10012a0 --store app.evidence.json --json
```

- `--indirect-trace-out` records each distinct indirect call and jump with the
  bytes at both ends. Without it the compiled blocks carry no callback. It
  cannot be combined with `--sym-explore`, which forces paths, or
  `--restore-snapshot`. The trace holds a digest of the arguments, mocked input
  and instruction budget, not their values; it does hold code addresses and
  code bytes.
- `import` refuses a trace of another image (content hash, language or compiler
  spec) and writes nothing if any given trace is refused. Importing a trace
  again adds nothing. An address becomes a binary address only if the observed
  bytes equal the file's; otherwise it is reported as run-time code or
  unattributed. A capture that did not reach the guest's exit marks every claim.
- `explain` lists the indirect sites of the function containing `--addr`, the
  targets the static lift connected, and the observed targets with producer,
  run, verification status and artifact record. `target_set` is always `open`:
  a target nobody observed remains possible.

Limits of this first version: one guest process with its mappings as loaded
(code in memory mapped at run time stays unattributed), executable sections
only, and one JSON evidence file with no coordination between concurrent
`import`s.

## Verify Command

`verify` checks the printed pseudocode against the machine code it came from.

```sh
fission_cli verify ./a.out --addr 0x1139 --tier ground-truth --json
fission_cli verify ./a.out --all --tier ground-truth > verify.jsonl
fission_cli verify ./a.out --addresses-file addrs.txt --tier ground-truth > verify.jsonl
fission_cli verify ./a.out --all --jobs 8 > verify.jsonl
```

A batch verifies several functions at once: `--jobs N` workers, by default
the available cores up to 4 (`--jobs 1` verifies one at a time). Each worker
decompiles and verifies whole functions with an emulator of its own, and the
rows print in function order, so the output and the stderr summary are the
same for any `--jobs`; only the wall time changes. A function that runs
every sample into the step budget still takes as long as before, since one
function is not split across workers. `--mutate` and `--cross-check-oracle`
run on one thread.

The ground-truth tier interprets the tree the pseudocode was printed from and
calls the same function in the emulator, with the same arguments, the same
memory and the same values returned from every call it makes, then compares:

- the return value,
- every call made, in order: the call instruction and the argument registers,
- every byte stored outside the function's own stack frame.

Calls are stubbed on both sides rather than run: the emulator stops at each
call instruction the function's own decode lists, records its arguments and
continues with a chosen return value (zero, or a pointer to a zeroed buffer,
alternating between samples). A direct `jmp` out of the function is a tail
call and is stubbed the same way, then returns. A call statically proven not
to return ends both runs there; stores made before it are still compared. A
callee's own effects -- an out-parameter it would have written -- are absent
on both sides. What a stub rewrites follows the arguments the printed call
passes, on both sides: an argument register the call does not use is not
offered to it. Globals are the ones the pseudocode declares, read and written
at their declared width in the program image. Writable zero-initialized image
memory (`.bss`, up to 256 KiB) starts as zeros in even-numbered runs and as
the run's synthetic bytes in odd-numbered ones: a program has usually written
its globals by the time a function is called, and over zeros a store wider
than the machine's changes nothing a comparison could see. A run that reads or
writes those bytes is counted as a synthetic-model run, not native-admissible.
Not seeded, so a store wider than the machine's there still goes unseen:
images without section headers, bytes past the 256 KiB cap (taken in section
order), TLS and heap zeros, and zero bytes inside file-backed data such as an
initialized `.data` array. A single run (`--runs 1`) never seeds.

Refused rather than guessed: a function whose decode is incomplete (cut off at
its instruction limit, or a call whose continuation was not decoded and is not
proven no-return) gets no call stubs; a sample in which the machine runs code
outside the decoded function (an unresolved switch case, an indirect tail
jump) is a harness failure; a call in the tree with no machine call
instruction behind it, a global name shared by several objects, and 32-bit PE
(callee-cleaned `__stdcall`) are reported unsupported.

Outcomes include `equivalent` when every planned sample agreed, `diverged`
when a difference was found, and `inconclusive` when the tier has insufficient
evidence, including agreement across only part of the planned samples.
`unsupported` reports an interpreter or model limitation and `harness`
reports a failed emulator setup or run. The ground-truth emulator accepts
ELF, PE, Raw Binary, Intel HEX, Motorola S-record, and UF2 images. Other
formats, including Mach-O, report category `harness` with an emulator setup
reason naming the unsupported format; `inconclusive` means the emulator ran
but produced insufficient evidence. A batch prints one JSON line per
function and a summary of outcomes and the most common reasons on stderr.
Include the `unsupported` count alongside the `diverged` count.

Every row also carries `undefined_reads`: the locals the pseudocode reads
before anything assigns them, each with its `name`, the `address` of the first
such read and its `reach` (`every_path`, or `some_paths` when only some paths
into the read leave it unassigned). An empty array means none; `null` means
the check gave no answer. It is a finding of its own and changes no tier
outcome: such a function can still be `inconclusive` or `unsupported` in every
tier. Address-taken locals and aggregates are not checked. A batch adds the
totals to the stderr summary.

The `concrete` tier compares the pre-structuring tree with the printed one on
boundary inputs, and `symbolic` asks the solver to prove them equivalent for
loop-free bodies; neither consults the machine code.

The symbolic tier reads memory but does not model writing it: a pointer is an
integer of the binary's pointer width, and a body that reads through one
(`*p`, `p[i]`, `p->f`) is proved for every memory contents, provided neither
side stores or names a global, and every read HIR makes is one PreHIR makes
on the same input after the same calls. Such a proof is
`conditionally_proven` under a `memory` assumption. A difference the solver finds there is `inconclusive`,
not `diverged`: its memory model is looser than the machine's, so the
difference may need contents no memory can hold.

The flag intrinsics the lifter writes for condition codes (`__carry`,
`__scarry`, `__sborrow`, `__popcount`) are not calls to either tier: both
compute them exactly, from the same definition, with the second operand taken
at the first one's width.

Any other call is an event the tier knows nothing about but its target and
arguments. The solver first proves that both sides make the same calls, in
the same order, with the same arguments, on every input; only then is the
`k`th call's value one unknown both sides share, each taking the bits of its
own declared return type, and a read after a call reads memory as the call
may have left it. Such a proof is `conditionally_proven` under an
`external_call` assumption; calls that may differ, or a difference that
depends on what a call returns, are `inconclusive`. A call whose order C
leaves open is `unsupported`: one under `?:` or the right operand of
`&&`/`||`, two calls in one expression unless one is in the other's
arguments, and a call and a memory read in one expression unless the read is
in the call's arguments. So are the `__fission_*` pseudo-calls the lifter
writes for an unresolved indirect transfer, and a call through a function
pointer (a target that is not a function's name, or names a parameter or
local): targets are compared by name, and a name does not carry a pointer's
value.

These proofs compare PreHIR with HIR, not either with the machine: a
`rax == 0` both sides write after a call returning `int`, where the machine
tests only `eax`, is proved equivalent here and still diverges at the
ground-truth tier.

`--seed N` chooses the ground-truth tier's initial states (arguments,
registers, memory); run `n` of a seed is always the same state, so a
divergence is replayable from its seed and run. JSON output echoes `seed` and
carries each tier's result as fields: `checked` (inputs compared by a sampled tier),
`counterexamples` (each with `run`, `args`, `prehir_result`, `hir_result`,
`emulator_result`, `detail`), `proved` for the symbolic tier, and `reason`.
Single-function JSON keeps each tier's original string and puts the fields
under `tiers`; batch lines add them to the tier objects.

How strong an answer is matters as much as the answer. Each tier's fields say
what it rests on:

- `ground_truth.denominators` accounts for every run: `planned_runs`,
  `attempted_runs`, `checked_runs`, `agreed_runs`, `diverged_runs`,
  `suspect_runs`, `asymmetric_fault_runs`, `unknown_runs` (with
  `abi_violation_runs` and `unjustified_frame_runs` among them), runs skipped
  because the interpreter or the emulator failed, `budget_stopped_runs`
  (planned runs not attempted because the first 66 runs all exhausted a step
  budget and nothing was checked; the verdict is then `inconclusive`, and
  `attempted_runs + budget_stopped_runs == planned_runs`), and
  `consistency_error` (`null` when every run sits in exactly one bucket).
  `agreed_runs` splits into
  `native_admissible_runs` (a state the machine code could really be called
  with) and `synthetic_model_runs`; `native_admissible_divergences` and
  `synthetic_divergences` count the divergences the same way. `assumptions`
  and `unresolved_effects` list `{kind, description}` pairs.
- `symbolic.assurance` holds `band` (`proven`, `conditionally_proven`,
  `path_validated`, `trace_validated`, `unverified`), `verdict`,
  `evidence_strength`, `assumptions`, `unresolved_effects` and `obligations`:
  for each side, whether the return paths cover every input
  (`path_coverage`), never overlap (`path_exclusivity`) and model every exit
  (`complete_exit_modeling`), each with a `status` of `discharged`,
  `discharged_by_construction`, `failed`, `unknown` or `skipped_budget`.
  `equivalent` with band `conditionally_proven` holds only under the listed
  assumptions.

Symbolic options:

```sh
fission_cli verify ./a.out --addr 0x1139 --tier symbolic --return-mode exact-scalar --json
fission_cli verify ./a.out --addr 0x1139 --tier symbolic --check-paths --check-reachability --json
```

`--return-mode` chooses how return values are compared: `language-value`
(default; integer values, a width or signedness difference recorded as an
assumption), `exact-scalar` (same width and signedness required) or
`bit-pattern` (same width, raw bits). By default the lowering's own path
partition is trusted (`discharged_by_construction`); `--check-paths` has the
solver re-check coverage and exclusivity, and `--check-reachability` asks
whether each return path can be reached. Both cost solver time per path.

Checking the checker (`--mutate`):

```sh
fission_cli verify ./a.out --all --mutate --mutate-sites 2 --runs 64
```

`--mutate` measures the verifier rather than the decompiler (ADR 0021,
#1684). For every tier that calls a function `equivalent`, it re-runs that
tier on deliberately broken copies of the printed tree and counts how many it
catches. There are seven operators: `flip_comparison` (`<` and `<=`, `==` and
`!=`), `const_off_by_one`, `drop_store`, `swap_call_args`, `swap_extension`
(zero- and sign-extension), `remove_mask` and `widen_store` (a store,
through a pointer or to a named global, writes twice its width: the value
converted to the wider unsigned type, so zero or sign-copy bytes follow it). `--mutate-sites` (default 2)
caps the mutants per operator per function; they are spread evenly over the
body. Each function's JSON gains `mutation.tiers.<tier>.<operator>`, with
`sites`, `mutants`, `killed`, `survived` and `inconclusive`, and
`mutation.survivors`, which lists each `{tier, operator, site, address}`
that was not caught. `address` is the instruction the edited statement was
lowered from, the same address `decomp` maps that line to. A batch, or a single function without `--json`, prints a kill table
on stderr.

`diverged` and `suspect` count as killed. A mutant the tier refuses
(`unsupported`, `inconclusive`, `harness`, or a ground-truth agreement over
zero runs) counts as inconclusive. A survivor can be an *equivalent mutant*,
an edit that does not change behavior (in `clamp`, `v < lo` and `v <= lo`
return the same value), or a blind spot of the tier. Read the survivors
before you call a kill rate good or bad. A mutant that one tier kills and
another lets survive marks a blind spot of the second. Each mutant costs one
more tier run, so lower `--runs` for a batch.

Checking the oracle (`--cross-check-oracle`):

```sh
fission_cli verify ./a.out --all --tier concrete --cross-check-oracle --runs 64
```

Every verdict above trusts the emulator to say what the machine code does.
`--cross-check-oracle` checks that trust (ADR 0021, #1684). It runs each
function's lifted p-code a second way, on a small independent interpreter
(the tiny model), from the emulator's exact entry state: the whole register
file and the pushed return address. It then compares every general-purpose
register at return and every byte stored. Each function's JSON gains
`oracle_cross`, with these fields:

- `category`: `agreed`, `disagreed` or `refused`;
- `planned_runs`, `agreed_runs` and `disagreed_runs`;
- `disagreements`: up to four, each with `seed`, `run` and the differing
  registers and bytes;
- `tiny_model_refused` and `emulator_refused`, as reason counts;
- `compared_registers`.

A batch prints a summary on stderr.

The tiny model handles integer p-code up to 8 bytes wide. It refuses calls,
indirect branches, user ops and wider values rather than guess. A run on which
it exhausts its step budget is labeled either "the emulator did not return
either" or "but the emulator returned"; the second is a disagreement in its
own right. The two interpreters share the SLEIGH lift, so a lift error both
execute identically is not visible here: `fission-emulator`'s native
differential covers that. A disagreement means one interpreter is wrong. Find
out which before you trust a verdict that rests on the emulator.

## Call Command

`call` runs one function of the binary in the emulator with the arguments you
give, from a freshly loaded image each time, and reports how it ended.

```sh
fission_cli call app.elf --name add --arg 2 --arg 3 --json
fission_cli call app.elf --addr 0x401130 --arg -1 --arg 0x10 --json
fission_cli call app.elf --name reload_after_call --stub-calls 0 --json
fission_cli call app.elf --name check --arg-str hunter2 --json
fission_cli call app.elf --name sum_bytes --arg-bytes 410042 --arg 3 --json
```

Arguments are passed in the order their flags appear. `--arg` supplies a
decimal, `0x` hex, or negative integer (taken as the 64-bit two's complement).
`--arg-str` copies UTF-8 text to readable/writable guest memory, adds a trailing
NUL, and passes its pointer. `--arg-bytes` copies hexadecimal bytes (an optional
`0x` prefix is accepted) without adding a terminator and passes their pointer.
The `args` field in the JSON report contains the resulting integer values and
guest pointers in call order. `outcome` is
`returned` (with `return_value`), `instruction_budget` (`--max-inst`, default
1,000,000), `process_exited`, or `stopped` with a reason. With
`--stub-calls VALUE` each call the function makes is stopped instead of run:
its argument registers are recorded in `calls`, VALUE is returned, and every
byte stored outside the function's frame is listed in `writes`. This executes
the binary's code in the emulator; use it only on binaries you may run.

An instruction, import or system call the emulator does not answer gives a zero
the run goes on with. `call` then repeats the run with other values in its place.
If the report changes, or the operation could have done more than give a value
(it has no result, or it was handed writable memory), `call` fails and names the
operations. Otherwise it prints the report with the operations listed in
`unanswered`: the result was the same for every value tried, but whatever else
they would have done is not in it. `call` also refuses `--arg` for JVM and Dalvik
bytecode, whose parameters live in the callee's own frame.

`--host-files allow|deny` (also on `sandbox` and `fuzz`) decides whether the
emulated program may open host files: `allow` (the default) lets it open any
existing host path, which dynamic-loader library search relies on; `deny`
leaves it only the binary itself and the files the command was explicitly given
(`fuzz --file`, `sandbox --stdin-mock`, or `sandbox --stdin-file`). The MCP tools always pass `deny`. The ground-truth emulator that `verify` runs on always starts at `deny` (it never needs host files).
`call` prints only its report on stdout: guest console output is not echoed.

## Fuzz Command

`fuzz` is **experimental**. It is in the default build (the `fuzz` cargo
feature, on by default); a build with `--no-default-features` and without
`--features fuzz` parses it and answers that it is not compiled in. It
searches for inputs that crash a function or a whole program, running every
execution in the emulator, guided by block-edge coverage. Design: `docs/proposals/2026-12-04-fission-fuzz.md`.

```sh
fission_cli fuzz app.elf --name parse --execs 50000 --out fuzz-out --json
fission_cli fuzz app.elf --addr 0x401000 --arg ptr --arg len --seed 7 --stop-on-crash --json
fission_cli fuzz app.elf --stdin --execs 20000 --json
fission_cli fuzz app.elf --file input.bin --argv input.bin --dict tokens.txt --json
fission_cli fuzz --snapshot parser.snap --corpus seeds --out fuzz-out --json
fission_cli fuzz --snapshot parser.snap --target-module HELPER.DLL --sibling-dir beside-the-parser --json
fission_cli fuzz --minidump crash.dmp --corpus seeds --out fuzz-out --json
```

- With `--addr` or `--name`, one function is called per execution. The input
  sits in guest memory with an unmapped page right after its last byte, so a
  read one past the end faults. `--arg` gives the integer arguments in order:
  `ptr` (the input's address), `len` (its length) or a number. Default:
  `--arg ptr --arg len`.
- Without them the program runs from its entry point and reads the input from
  stdin (`--stdin`, the default) or from the guest file `--file` names;
  `--argv` adds arguments after `argv[0]`.
- ELF runs under the Linux HLE and PE under the Windows HLE. Tested
  targets: ELF on x86-64, x86-32 and AArch64; PE on x86-64 and x86-32.
- On PE, `--file` reaches a program that opens the file with
  `CreateFileA`/`CreateFileW` and reads it with `ReadFile`, or through the
  CRT (`fopen`); the Windows HLE serves both from the input. A PE without a
  symbol table needs `--addr`, not `--name`.
- `--snapshot FILE` (instead of a binary) fuzzes a **Windows process
  snapshot**: a 32-bit PE process captured just before a parser runs
  (`crates/fission-fuzz/fixtures/src/snapimg.c` writes the `FSNP` v1 file; design and
  measurements in
  `docs/proposals/2026-12-04-snapshot-fuzzing-closed-source-windows.md`).
  Every execution restores the captured pages, binds the input to the file the
  parser opens, and runs from the captured entry to its return. The target's
  own code runs as the process had it; an import of a *system* DLL is answered
  by a model of the Win32 calls a parser uses (heap, files, the INI and string
  APIs, a few GDI/USER calls), and **an API nobody modelled stops the run**
  and is counted in `emulator_stops` by name: never a crash and never "returns
  0". The heap is a page heap, so a write past a block or a use after free
  faults where it happens (`memory_fault`, `access`, `mapped: false`).
  `--target-module NAME` (repeatable) adds modules of the snapshot whose
  mutual imports stay as captured (the module the snapshot enters is always
  one); `--sibling-dir DIR` makes its files (by name) readable beside the
  parser, as its configuration files are on the real machine. `--snapshot`
  excludes the binary and the ELF-only flags (`--addr`, `--name`, `--stdin`,
  `--file`, `--argv`, `--snapshot-at`). Faults are not delivered to the guest:
  a fault is the crash (first-chance), so a guest that relies on its own SEH
  handler to continue is not modelled yet.
- `--minidump FILE` (instead of a binary or `--snapshot`) loads a 32-bit x86
  Windows full-memory minidump (`MDMP`, `.dump /ma`) into the same snapshot
  harness; `--thread-id`, `--minidump-entry`, `--minidump-arg` and
  `--filespec-path` override the dump's thread, EIP, stdcall arguments or
  file-path slot when needed.
- Every execution restores one checkpoint of the loaded state (or of the
  state at `--snapshot-at`), so executions do not see each other.
- A crash is a guest fault: an access to unmapped or protected memory
  (`memory_fault`, with the address and access), `abort`, another fatal
  signal (`fatal_signal`) or an `undecodable_instruction`. Each is minimized
  (`--minimize-execs`) and replayed; `reproduced` says whether the minimized
  input crashes the same way.
- An emulator stop is a run the emulator could not carry on faithfully: an
  unimplemented operation or syscall, or a call to a function the HLE does
  not model. The emulator answers such a call with a synthetic 0, so a run
  that made one is a stop naming the calls, whatever it did next; a crash
  or hang after it is never reported as a finding. `emulator_stops` counts
  them by reason.
- A timeout is the instruction budget `--max-inst`, never wall-clock time.
  With one `--seed`, every field but `timing` is the same on every run.
- `--feedback none` (mutate the seeds only) and `--feedback random` (uniform
  random inputs) are baselines to compare a guided run against.
- `--corpus DIR` gives seed inputs, one per file; `--dict FILE` gives tokens,
  one per line (`hex:` for hex bytes, `#` for comments). `--no-cmplog` turns
  off trying the operands of the comparisons an input made in its bytes.

The JSON (`schema` `fission.fuzz.v1`) has `execs`, `coverage` (`edges`
reached), `corpus`, `crashes` (each with `kind`, `pc`, `found_at_exec`,
`input`, `minimized`, `fault`, `pc_trace`, `registers`, `stack`),
`timeouts`, `emulator_stops`, `budget` and `timing`. `binary` is the path
given (the snapshot's, with `--snapshot`) and `harness` says what ran:
`{"kind": "program" | "function" | "snapshot", ...}`; a `snapshot` harness
carries `entry` (the address entered) and `target_modules` (those whose own
code runs, entry module first). With `--out DIR` the corpus, every crash's
input and minimized input, and `report.json` are written there. The emulator
runs the binary's code, so use this only on binaries you may run.

## Decomp Command

`decomp` is the canonical human-facing decompilation entrypoint.

### Required target selection

Exactly one of these must be provided:

```bash
--addr <ADDR>
--all
```

Examples:

```bash
fission_cli decomp app.exe --addr 0x140001000
fission_cli decomp app.exe --all --limit 25
```

An address that no discovered function starts at is decompiled as
`sub_<addr>`. When that address (from `--addr` or `--addresses-file`) lies
outside every executable section -- `.rodata`, `.data`, `.init_array`, or
a non-allocated ELF section such as `.comment`, which the loader maps at 0
-- it is still decompiled, because code in a writable section
(unpacked or self-modifying) is real code, but the bytes are not known to be
code. `decomp` says so: one `warning: 0x... is in .rodata (readable, not
executable), outside every executable section; ...` line on stderr, and under
`--contract v1` a `{"code": "address_not_executable", "message": ...}` entry
in the envelope's `warnings`. The JSON rows and the exit code are unchanged.
A binary that marks no section executable (a raw image or format without
section permissions) is not checked, and an address in no section at all is
still a failed row.

JSON rows answer the address the caller requested. When a request resolves to
a function whose entry address differs -- an ARM Thumb request carrying its
low mode bit (`0x...1` for a function whose entry is `0x...0`), or an address
inside a function instead of at its entry -- `address` is the requested
address and `canonical_address` gives the function entry address. The
`canonical_address` field is omitted when the two are equal, so exact entry
requests and `--all` rows keep their existing shape.

### Main options

#### `--lang <c|go|rust|python|llvm-ir>`

Selects the language the code is printed in. The default is `c`, the scored
output surface. `go`, `rust`, `python` and experimental `llvm-ir` print the **same** structured tree (ADR 0015):
the statements, calls, loads and stores and their order are those of the C
output; only the syntax differs, and where a construct does not exist in the
target language it is spelled out (Go: explicit conversions, `?:` as `if`,
`for` loops, `fallthrough`; Rust: `wrapping_*` arithmetic, labeled blocks and
loops for `goto`, or a `loop { match state { ... } }` state machine when the
jumps do not nest; Python: see below; LLVM IR: see below).

This is syntax only. It does not recover Go, Rust or Python *source* from
binaries written in them (goroutines, generics, traits and so on are out of
scope).

- JSON rows in another language carry `"code_language": "go"`, `"rust"`,
  `"python"` or `"llvm-ir"`;
  rows printed in C carry no such field, so default output is unchanged.
- `line_mappings` are produced for C only.
- Go output names the symbols it uses but does not define in
  `//fission:extern` comments; it needs `import "unsafe"`. Rust output
  declares them in an `unsafe extern "C"` block.
- `--project` assembles a C translation unit and is refused with another
  language.

**Python** output is CPython 3.10+ code meant to be read and run. It starts
with a header naming the runtime it needs, then `from fission_rt import *`:

```python
# Python rendering (fission). Requires fission_rt api 1: fission_cli runtime python --out .
from fission_rt import *
# target: ptr_bits=64 little-endian
```

`fission_cli runtime python --out <dir>` writes `fission_rt.py` (standard
library only). What C does implicitly is spelled with its short helpers:

- Integers are Python `int`s held in range for their C type. A chain of
  `+ - * & | ^ <<` wraps once, where the value is stored, passed, returned or
  compared (`x = s32((n + 1) * 3)`); `/ % >>` and comparisons wrap their
  operands first. Signed division and remainder truncate (`sdiv`, `smod`);
  shifts by a variable or past the width use `shl`/`shr`/`sar`, which follow
  p-code (a count at or past the width gives 0, or the sign for `sar`).
- `float` (f32) results round through `f32(...)` after every operation;
  division by anything but a nonzero constant is `fdiv` (IEEE inf/NaN, never
  `ZeroDivisionError`). Float-to-int conversion is `ftoi`: NaN gives 0, other
  values saturate to the 64-bit range and keep the low bits (the emulator's
  default rule; p-code leaves it undefined). x87 80-bit values are held as
  `float` (f64) and annotated `# x87 80-bit held as f64`; their memory form
  is the 10-byte x87 encoding.
- Memory is the runtime's sparse byte memory `mem`: `mem.u32[p]`,
  `mem.s16[p + 2] = v`, `mem.read(p, 24)`. A store whose address and value
  both call or read memory binds the address first (`_a1 = …`), so the
  order matches C. Locals whose address is taken, and aggregates accessed by
  field, live in `frame.slot(size)`. Globals are `addr("name")`, defined by
  the header's `define("name", 0x…)` lines when the loader knows the
  address; string literals are `cstr(b"…")`; calls through a pointer are
  `icall(p, …)`.
- Loops are `while`; a `for`/`do` whose body continues keeps its update and
  condition once behind a `_first<n>` flag; a switch is `match`. A function
  with a `goto` (or exits Python's loops cannot spell) prints as a
  `_state = 0` / `while True:` / `match _state:` state machine.
- A function nested deeper than CPython accepts is retried as the state
  machine and otherwise fails as a row with `python: … exceeds CPython's
  limit`.

To run a printed function, import it next to `fission_rt.py` and set the
runtime up the way the header says before the first call:

```python
import fission_rt, f                      # f.py: the printed function
fission_rt.mem.configure(ptr_bits=32, big_endian=False)  # the "# target:" line
fission_rt.mem.map(0x8049000, image_bytes)  # memory the function reads
f.strlen = lambda p: ...                  # each "# extern def" it calls
fission_rt.register(0x8049100, handler)   # targets of icall(p, ...)
print(f.f(3, 4))
fission_rt.frame.reset()                  # release locals between calls
```

Without `configure`, pointers are 64-bit little-endian. An extern that is
never bound raises `NameError` (C names that collide with a Python keyword,
builtin or runtime name print with a trailing `_`, so a builtin is never
called by mistake); a global without a `define` raises `KeyError`, and a
read of memory nobody wrote raises `Unmapped`. `frame.slot` and `cstr`
raise `MemoryError` rather than overwrite memory you mapped. In text mode
everything in a row that is not the printed function (errors, assembly
fallbacks, `--prehir`) is a `#` comment.

Fission never runs the Python it prints: correctness evidence stays
`fission_cli verify` (ADR 0021).

**LLVM IR** (`--lang llvm-ir`, experimental, ADR 0037) prints textual LLVM IR
for the same final tree, without linking libLLVM. It is a *syntax-only* view:
recovered types and the byte-addressed memory model are approximations, so
`llvm-as`/`opt -passes=verify` can check module well-formedness but not
semantic equivalence to the binary (correctness evidence stays `verify`).
Locals are entry-block `alloca`s, control flow is explicit basic blocks, `?:`
and `&&`/`||` preserve short-circuit evaluation by branching, arithmetic is
wrapping (no `nsw`/`nuw`), shifts are guarded for counts at or past the width,
and vector-typed functions are refused. A function that cannot be written in
this subset without changing what it does (for example a jump with no
destination, a store into a value with no address, or a copy between a
structure and a value of another size) is refused too: its row carries an
`error` beginning with `llvm-ir:` and no `code`, never a different program. In
text mode everything that is not the printed module (errors, prehir, banners)
is a `;` comment. The module header names its dialect and minimum version
(`; fission llvm-ir dialect: opaque-ptr-v1 (minimum LLVM 15, opaque pointers)`).
The emitter prints one conservative common subset rather than adapting to a
local LLVM version; `va_start` lowers to a declared external
`fission_va_start(ptr)` helper, as in the Go and Rust outputs, not a
version-specific LLVM intrinsic. Verify the module with LLVM's own tools (an
LLVM toolchain with opaque pointers, such as 18 or 22):

```bash
fission_cli decomp app.exe --addr 0x140001000 --lang llvm-ir --no-header > f.ll
llvm-as f.ll -o /dev/null && opt -passes=verify -disable-output f.ll
# version matrix over several installed toolchains:
python3 scripts/ci/llvm_ir_version_matrix.py --cli target/debug/fission_cli \
  --llvm-bin /opt/homebrew/opt/llvm/bin
```

```bash
fission_cli decomp app.exe --addr 0x140001000 --lang rust
fission_cli decomp app.exe --all --lang go --json
fission_cli decomp app.exe --addr 0x140001000 --lang python --no-header > f.py
fission_cli runtime python --out .
```

#### `--timeout-ms <MS>`

Per-function watchdog in milliseconds (default 300000, five minutes; `0` turns it off).

```bash
fission_cli decomp app.exe --addr 0x140001000 --timeout-ms 1500
```

The watchdog only stops a render that is stuck. How far a render gets in wall
time depends on the machine and how loaded it is, so a row it stops is not a
decompile result: it is an infrastructure timeout, with `"timed_out": true`,
`"failure_domain": "job_infrastructure"` and `"job_status": "timed_out"` (the
`code` is the assembly listing), and the batch's `_meta.batch_accounting`
counts it under `timed_out`. A harness can rerun such a row instead of scoring
it. What a function prints is decided by the work limits below, never by this
flag.

#### `--work-limit <NAME=VALUE>`

Override one deterministic work limit. May be repeated; for the same name the
last flag wins.

```bash
fission_cli decomp app.exe --addr 0x140001000 \
  --work-limit structuring_total_work=50000 --work-limit sese_region_proof_calls=2000
```

A work limit counts a unit of work, not time, so a given value trips at the same
point on any machine and under any load. `--timeout-ms` is the wall-clock
watchdog and stays separate. When a limit trips, that stage takes its existing
fail-closed or degraded path, so lowering a limit can change a function's output.

| Name | Counts | Default | When it trips |
|---|---|---:|---|
| `structuring_total_work` | Structuring checkpoints across one whole structuring attempt | 200000 | region degrades |
| `condition_recovery_subcalls` | Checkpoints inside one condition-recovery attempt | 512 | region degrades |
| `sese_region_proof_calls` | SESE region-proof attempts before the region is given up | 20000 | region degrades |
| `varnode_lowering_work` | Varnode-lowering steps within one call trace | 20000 | lowering stops following definitions |
| `nir_build_work` | P-code to NIR: lowering-site visits and varnode-lowering steps, over the whole function | 10000000 | function fails closed |
| `normalize_work` | Normalization: statements each pass run is given, summed | 10000000 | function fails closed |
| `render_work` | Bytes of printed pseudocode | 2000000 | function fails closed |

The last three count every attempt at the function, retries and recovery
included. A function that runs past one of them is printed as its assembly
listing with `"analysis_status": "budget_exhausted"`, `"failure_domain":
"analysis"` and the stage and limit as data, for example
`"budget_exhausted": {"stage": "normalize", "limit": 10000000}`. Decode is
bounded separately by the lift's instruction and byte budgets.

The same names are the keys of the `[decompiler.work_limits]` table in
`fission.toml`; a flag overrides the file, and a key left out keeps the default.
Config files are discovered only from `FISSION_CONFIG` and then
`<config_dir>/fission/fission.toml` (otherwise built-in defaults apply); a
`fission.toml` in the current directory or its parent directories is ignored so
untrusted working directories cannot change analysis output or create log files.
An unknown name, a missing `=`, or a value that is not a non-negative integer is
rejected when the command line is parsed.

```toml
[decompiler.work_limits]
structuring_total_work = 50000
```

With `--json`, each result's `preview_build_stats` reports how close the
function came to each limit: `resource_<name>_peak` is the highest value the
limit's counter reached anywhere in the function's attempts (including discarded
trials), and `resource_<name>_trip_count` is how many times it crossed the limit.
For the three stage budgets `resource_<name>_peak` is the total charged, and
there is no trip count: crossing one ends the function.
A non-zero trip count means the limit cut work in that function, so its output
may differ from what a higher limit would produce; it does not always (in a
7,524-function sample, raising the limits changed 76 of the 243 functions that
tripped one).

#### Function discovery

There is one function discovery, and it runs for every command, so `list`,
`decomp --all`, `callgraph`, `xrefs`, `strings --context` and `db` see the same
function table. It starts from the container's symbols, unwind records and debug
data, adds validated direct call targets, then adds starts found by data
references, Ghidra's prologue pattern database and shared-return recovery.

A start that only a reference or signature scan names is listed with origin
`sleigh-scan-inferred`. It is part of the inventory, but it is not used as the end
of the function before it: a scan can land inside a function, and a decode window
cut there would truncate the function.

The `--function-discovery-profile` option (conservative, balanced, aggressive) was
removed. Passing it is now an error.

#### `--include-nonuser-functions`

By default, `decomp --all` filters imported functions and the zero-size `register_frame_ctor`
runtime wrapper so batch throughput reflects user-facing functions rather than CRT/runtime noise.

Use this flag to restore compatibility/forensics coverage of those non-user functions:

```bash
fission_cli decomp app.exe --all --include-nonuser-functions --json
fission_cli decomp app.exe --all --jobs 4 --json
```

### Output control

#### `--json`

Emits machine-readable JSON output instead of plain text.

Use this for automation and pipelines.

#### `--output <FILE>`

Writes output to a file instead of stdout.

```bash
fission_cli decomp app.exe --addr 0x140001000 --output out.c
```

#### `--verbose`

Emits extra progress and setup detail.

#### Variable names

A parameter or local that no symbol, debug record or user named is printed by
position: parameters `a1`, `a2`, ... and locals `v1`, `v2`, ... .
`variables`, `frame` and `verify` reports spell them as `code` does (ADR 0011 §8).
A variable whose name a function or global of the binary also has keeps it.

#### What `--json` carries per function

Besides `code`, each record has `variables` (recovered locals and parameters,
with types), `line_mappings` (which instructions each output line came from),
and, from the same render:

- `return_type`: the function's return type, spelled as its printed signature
  spells it, so a consumer does not parse it out of `code` (absent when the
  record was rendered without its typed tree, as the out-of-process worker does);
- `globals`: every global the code declares, with its C `type` and `address`
  (`null` when several symbols share the name);
- `frame`: stack slots whose offset from the canonical frame address is proven
  (`name`, `cfa_offset`), in address order;
- `declared_callees`: callees called through a declared prototype -- one
  recorded with `db sig`, or a known declaration -- rather than a recovered one.

#### `--no-header`

Suppresses the generated function banner comment in the text output.

#### `--no-warnings`

Suppresses `WARNING` and `NOTICE` diagnostics in text output.

Project assembly diagnostics for conflicting global declarations are emitted
as one JSON object per line on stderr, including when `--no-warnings` is set.
They carry `analysis_status: "incomplete"` because the assembler retains the
first declaration for the C output but cannot establish that it is compatible
with the other per-function declarations.

Each object includes a stable `code`, `severity`, `global_name`, `resolution`,
and `declarations` array. Each declaration entry contains its emitted spelling
and an example function that supplied it.

```json
{"code":"project_global_declaration_disagreement","severity":"warning","analysis_status":"incomplete","global_name":"tmp_140007020","message":"Per-function renders disagree on the declaration for global `tmp_140007020`; compatibility is unresolved.","resolution":"first_declaration_emitted","declarations":[{"declaration":"uint * tmp_140007020;","function":"reads_as_pointer"},{"declaration":"uint tmp_140007020;","function":"reads_as_scalar"}]}
```

#### `--project`

Combines the selected functions into one translation unit with shared
declarations in a prelude. This implies `--all`. If per-function renders
disagree about a global declaration, the translation unit contains only one
declaration for that identifier and stderr reports the conflicting spellings
as structured JSON diagnostics.

#### `--ghidra-compat`

Requests a more Ghidra-compatible output mode.

Use this when you want output closer to current benchmark and comparison surfaces.

#### `--no-stats` (alias `--brief`)

Omits the `preview_build_stats` and `preview_hint_stats` telemetry objects from
JSON rows. Useful for scripts and agent calls that only need `code` and the
recovered variables/mappings. Conflicts with `--benchmark`.

#### `--benchmark`

Adds timing metadata in JSON output.

This is useful for benchmark/reporting workflows, but it does not turn `decomp` into the corpus benchmark runner.

---

## Decomp-dir Command

`decomp-dir` decompiles every program under a folder, recursively, in one
process.

```bash
fission_cli decomp-dir rootfs -o out
fission_cli decomp-dir rootfs -o out --jobs 8 --skip lib/huge.so
fission_cli decomp-dir rootfs -o out --json --no-stats
```

Each program gets the output `decomp <file> --project` would print, or with
`--json` the output of `decomp <file> --all --json`. Saved decisions beside a
file are applied as `decomp` applies them.

`OUT` holds:

- `files/<relative path>.c` (`.json` with `--json`), one per program that
  produced output. Paths that differ only in letter case (`Foo`, `foo`) each
  get `~` and 8 hex digits before the extension, on every system, so that
  neither replaces the other where case is ignored; a row's `output` names its
  file;
- `summary.json`: `results`, one row per attempted file; `skipped`, the files
  left out with the reason; `still_running`, functions abandoned at their
  deadline that never ended; and `not_reproduced`, work that was in flight when
  an earlier run died and did not fail alone. `--json` prints the same object to
  stdout;
- `journal.jsonl`: what was started and finished. Keep it to resume.

A row's `status` is `ok`, `partial` (there is output; some functions failed or
timed out), `failed` (no output; see `error`) or `crashed`. A binary that
fails does not stop the others. The exit status is non-zero only when every
attempted file failed; under `--contract v1` some failures are
`partial_failure` with `--fail-on-partial`, and all of them is
`all_items_failed`.

A second run over the same `OUT` reuses `ok` results while the input, its saved
decisions, the debug files loading it reads (PDB, split DWARF, split parts),
this `fission_cli` build and the output options are unchanged, and the output
file is as it was written. `--force` redoes everything; use it after changing
libraries, signature files or the configuration. Two runs cannot share an `OUT`
at once.

Options:

- `--jobs <N>`: functions rendered at once across all binaries (default: all
  cores). At most four binaries are held in memory at once, and never more than
  `N`;
- `--skip <PATH>`: leave out a file or a folder, relative to `DIR`
  (repeatable);
- `--timeout-ms`, `--work-limit`, `--no-warnings`,
  `--include-nonuser-functions`, `--no-stats`: as for `decomp`.

Symbolic links are not followed, containers (zip, ar, gzip, universal
archives, ...) are not expanded, files that are not programs are listed as
skipped, `OUT` must be outside `DIR`, and `OUT/files`, where outputs go, must
not overlap it. `--library-path`, `--no-db`,
`--no-unpack` and `--resource-root` apply to every file. `--language`,
`--arch`, `--member`, `--base`, `--entry` and `--db` describe one program and
are ignored with a warning.

### Finding what stopped a run

While it runs, a line on stderr every ten seconds names the unit that has been
running longest, a function or a stage (`load`, `discover`, `facts`,
`assemble`):

```text
[files 3/214] [functions 1840] longest: lib/libx.so 0x4012a0 parse_header 94s
```

**A hang.** A function that passes its deadline (`--timeout-ms`, five minutes
unless the configuration says otherwise) is abandoned, counted as timed out and
listed in `still_running` if it never ends. A stage has no deadline: press
Ctrl+C. That (and SIGTERM) prints everything in flight, records that the run
was interrupted so that nothing is blamed for it, and exits with status 130.
SIGHUP (a closed terminal) does the same unless the process ignores it, as under
`nohup`.
Each unit comes with the `decomp` command that runs it alone; `--skip` the file
to go on without it.

**A crash** ends the whole process. Run the same command again:

1. What was in flight is run alone first: each suspect function by itself, and
   a file whose stage was in flight by itself. What survives is cleared and
   listed in `not_reproduced`, and on stderr before the rest of the run.
2. What the process dies in while alone is proven. The run after that leaves a
   proven function out (the row is `partial` and lists `crashed_functions`), or
   does not run a file whose stage crashed (the row is `crashed`).
3. The row's `reproduce` commands, also printed, show the same death with
   `decomp` alone. The `--addr` one is quicker but builds fewer facts, so it may
   not die.

Proven crashes are kept in `journal.jsonl` until `--force`, a new
`fission_cli` build or different output options. `kill -9` and the system's
out-of-memory killer cannot be told from a crash. A death that takes several
things in flight at once, such as running out of memory, does not happen alone:
the next run clears the suspects and goes on as before, so lower `--jobs` or
`--skip` the largest files.

---

## Runtime Command

`fission_cli runtime python` prints the `fission_rt` module that code printed
with `decomp --lang python` imports. The module is compiled into the binary,
uses only the Python standard library (CPython 3.10+), and starts with the API
number the printed header asks for (`# fission_rt api 1`).

```bash
fission_cli runtime python > fission_rt.py
fission_cli runtime python --out .
fission_cli runtime python --out lib/fission_rt.py --force
fission_cli --contract v1 runtime python --out . --json
```

- `--out DIR` writes `DIR/fission_rt.py`; any other path is the file itself.
- A file that differs from this build's module is left alone (non-zero exit)
  unless `--force` is given; an identical one is not rewritten.
- `--json` (with `--out`) reports `{language, api, path, written}`
  (`docs/schemas/cli-runtime-data.v1.schema.json`).
- Nothing is fetched and nothing is executed.

---

## Info Command

`info` is the metadata and binary inventory surface.

### Base form

```bash
fission_cli info app.exe
```

### Section/import/export views

```bash
fission_cli info app.exe --sections
fission_cli info app.exe --imports
fission_cli info app.exe --exports
```

If none of those flags are provided, `info` falls back to the base metadata view.

### PE imports by ordinal

A PE can import a function by number instead of by name (old Inso/Outside In filters import their whole I/O API from `ISGDI32.DLL` this way). The importer holds only the DLL's file name and the number, so without more evidence `info --imports`, `disasm`, `xrefs` and `decomp` show `ISGDI32.DLL!ISGDI32.DLL:Ordinal_102`. The number means something in the exporting DLL's export directory, so that is where Fission looks:

```bash
fission_cli --library-path ./libs info app.exe --imports
fission_cli --library-path ./libs --library-path ./other decomp app.exe --addr 0x401000
```

- **Where it looks.** The directory of the file being analysed first (the Windows application directory), then each `--library-path DIR` in the order given. `--library-path` is global and repeatable; a directory that does not exist is an error (`input_not_found`), not a silent no-op. It is read by the one-shot analysis commands; the other commands warn that they ignore it.
- **How a file matches.** By the file name the import carries, ignoring case, so `isgdi32.dll` satisfies `ISGDI32.DLL`; a name with no extension gets `.dll`, as Windows does, and a name containing a path separator matches nothing. If several entries differ only in case, the exact-case one wins, then the least by byte order. A file for another machine or word size, or one that is not a PE, is skipped and the search continues. Files carrying other names (an installer's key names, say) are matched only after you rename or copy them to the imported name.
- **What counts as evidence.** The name is taken from that DLL's own export directory and nothing else. When the DLL exports an ordinal under several names, the first in the name table is used. A library that is found and does not name the ordinal (exported without a name, or not exported at all) is an answer about that build, so the bundled ordinal corpus (RetDec's tables for system DLLs) is not consulted in its place; the corpus is used only when no library file decided the import.
- **Provenance.** Each import's `origin` (`info --imports --json`, and `provenance.detail` in the analysis snapshot) says how it was named: `pe-import-table;ordinal=export-table:<file>@blake3:<16 hex>` (the file's name as found, and a digest of its bytes, never a path), `…;ordinal=bundled-corpus`, or an explicit unknown: `…;ordinal=unresolved:library-not-found`, `library-not-a-pe`, `library-architecture-mismatch`, `library-unreadable`, `library-too-large`, `unnamed-in:<file>@blake3:…`, `not-exported-by:<file>@blake3:…`. An unresolved import keeps its `Ordinal_N` name; nothing is guessed. Delay-load imports use the same rules under `pe-delay-import-table`.
- **Determinism.** The names depend on the files found. Two runs agree when the search directories hold the same files; the digest in `origin` says which bytes decided.

### Detection (`--detections`)

Add `--detections` on the base metadata path (without `--sections`, `--imports`, or `--exports`) to run integrated binary identification: the loader's section, import, string, entry-point and symbol rules, plus the packer its packing analysis identifies, listed once. Human output appends a **Detections** block; with `--json`, the payload gains a `detections` array (`detection_type`, `name`, `version`, `details`, `confidence`).

```bash
fission_cli info app.exe --detections
fission_cli info app.exe --detections --json
```

### Identity (`--identity`)

`--identity --json` emits the evidence-backed identity report: detections with
their evidence, section entropy, overlay, and for PE images a `pe` summary --
TLS directory presence, the TLS callback count and their addresses
(`tls_callbacks`, code the loader runs before the entry point), debug-directory
kinds, the CodeView record (`codeview`: PDB `path`, `guid`, `age`, what a symbol
server indexes it by) -- and `rich_header` with its `records` (`product_id`,
`build_number`, `count` per contributing tool).

```bash
fission_cli info app.exe --identity --json
```

### JSON mode

```bash
fission_cli info app.exe --sections --json
```

Use JSON mode when another tool needs to consume the inventory.

### Model files

`info` on an AI model file does not load it: it prints the format, size,
verdict, coverage, findings and totals of the [`model`](#model-command) report,
without the tensor and metadata rows. `--sections`, `--imports` and `--exports`
fail with `input_is_model`; `--detections`, `--identity` and `--xrefs` have
nothing to add, and a warning says so. Nothing is loaded, so `--language`,
`--library-path`, `--db` and `--no-db` do nothing, with the same warning;
`--base` without `--language` and `--entry` without `--base` are refused, as for
a program. On a ZIP archive, which a current PyTorch checkpoint is, `info` lists
the members and gives no verdict.

---

## Model Command

```bash
fission_cli model model.gguf
fission_cli model model.safetensors --json
fission_cli model model.gguf --offset 50 --limit 100
fission_cli --contract v1 --fail-on-partial model model.bin --json
```

`model` says what an AI model file is and holds, reading it without loading it.
Nothing in the file is executed, rendered as a template or opened as a path, no
network access is made, and tensor values are not reported. The design, and the
steps still to come, are in
[`superpowers/specs/2026-12-30-model-file-analysis-design.md`](superpowers/specs/2026-12-30-model-file-analysis-design.md);
[ADR 0045](adr/0045-fission-model-owns-model-file-formats.md) records the
ownership.

### What is analyzed now

The format is told from the content, never from the file name.

| `format` | Now | Coverage |
|---|---|---|
| `gguf` (versions 2 and 3, either byte order) | tensors, metadata, layout, findings, chat template checks | complete when the whole header could be read and described |
| `safetensors` | tensors, `__metadata__`, layout, findings | the same |
| `pickle`, `pytorch-legacy`, `onnx` | named only | incomplete |
| `zip` (which current PyTorch checkpoints are), `gzip`, `zlib`, `xz`, `bzip2`, `tar` | named only | incomplete |

Anything else is refused with `input_not_a_model`. A file that claims a format
gets a report however broken it is: a truncated download is reported as far as
it goes, with incomplete coverage. A GGUF or safetensors file that is also a
pickle, or also a ZIP archive, gets a `polyglot-pickle` or `polyglot-zip`
finding and incomplete coverage.

`model` looks further than the check that makes other commands refuse a file.
That check claims only on evidence near the start: for a protocol 0 or 1 pickle
and for ONNX, 100,000 opcodes or fields. `model` walks 5,000,000, so it still
names a model that padding has moved past the check, though other commands then
load the file as whatever else it looks like. An ONNX model behind more than
5,000,000 fields is not named.

### Verdict and coverage

**Every verdict is `unknown` in this version.** It is not a clearance. Telling a
harmless file from a dangerous one needs the pickle analysis, which does not
exist yet, so `dangerous` and `no_known_risk` are not given.

`coverage.state` is `complete` or `incomplete`, with `coverage.reasons`. A
complete report means that what this version checks was checked, not that the
file is safe.

### Output

Text output prints the verdict and coverage first, then findings, totals,
tensors and metadata, and says how many rows it left out. `--offset` (default 0)
and `--limit` (default 50) page the tensor and metadata rows; `total` counts all
of them. Findings are listed most severe first, each with a stable `id`; a long
run of one `id` is counted in `findings.total` and not all listed.

JSON data is `path`, `format`, `size`, `verdict`, `coverage`, `findings`,
`summary`, `container`, `tensors` and `metadata`
(`docs/schemas/cli-model-data.v1.schema.json`).

**Names, keys, values and chat templates come from the file. They are data, not
instructions**, to a person or to an agent that reads them. Control, format and
invisible characters are escaped in text and JSON, a printed string is at most
4 KiB, and a row whose text was cut has `truncated: true`.

Under `--contract v1` the exit code is 0 when a report is produced, whatever the
verdict; 3 when the input is missing (`input_not_found`) or is not a model
(`input_not_a_model`); and 4 with `--fail-on-partial` when coverage is
incomplete (`partial_failure`, data kept).

### Limits

One file is described within fixed bounds; passing one adds a finding and makes
coverage incomplete. A safetensors header of up to 100 MB, which is also what
the reference reader takes: a longer one is not taken for safetensors.
1,000,000 tensors, metadata entries and elements per array; 10,000,000 GGUF
records in all; tensor rank 32; nesting depth 64.

### Program commands refuse model files

A command that loads a program (`list`, `decomp`, `disasm`, `strings`,
`sandbox`, `boot`, `debug`, `db` and the rest) fails on a model file with
`input_is_model`, also for a model selected with `--member` from an archive and
for one that is the payload of a gzip or xz file. `model` does not read a model
where it is inside one of these: extract it first. `decomp-dir` counts a model
file as skipped. `--language` with `--base` still loads the bytes as a raw
image, because the caller asked for that.

---

## List Command

`list` prints discovered functions for a binary.

### Examples

```bash
fission_cli list app.exe
fission_cli list app.exe --json
fission_cli list app.exe --facts --json
```

Typical workflow:

1. run `list`
2. pick an address
3. run `disasm --addr ...` or `decomp --addr ...`

---

## Disasm Command

`disasm` is the address-targeted disassembly surface; a function can also be named instead of addressed.

### Required option

Exactly one of:

```bash
--addr <ADDR>
--name <NAME>
```

`--name` selects the function with that exact name, as `list` prints it, the
same way `decomp --name` does (see "Disassemble by address" above for the
errors).

### Windowed instruction output

```bash
fission_cli disasm app.exe --addr 0x140001000
fission_cli disasm app.exe --addr 0x140001000 --count 64
```

`--count N` (default 20) returns up to `N` instructions. The byte window grows
with `N` (about `N` x 16 bytes, at least 1 KiB, never past the end of the
section and capped at 16 MiB), so a large count is not cut short at 1 KiB.

When fewer than `N` instructions come back, stderr says so, in text and JSON
mode alike, and names where decoding stopped:

```text
warning: disasm returned 4096 of 10000 instructions; stopped at 0x401000 (end of section)
```

The reasons are `end of section`, `byte window cap` (16 MiB of code requested in one
window), and `bytes at this address do not decode`. A short result is never
silent. The `--json` payload stays a bare array of rows, so it has no
`truncated` or `stopped_at` key: a top-level field would break every reader
that indexes the array. An agent reading the JSON can compare the row count
with `--count`; the warning's address is where the next instruction would
start.

A direct jump, conditional jump or call whose target lands strictly inside
another instruction of the same window (an overlapping-instruction trick such
as a jump over a junk byte) is annotated. Text mode appends
`; target 0x… is inside the instruction at 0x…; decode from 0x… to follow this branch`
to the jumping row, and the `--json` row gets a `note` string with the same
text. Rows without such a target have no `note` key. The listing itself is not
changed: re-run `disasm --addr <target>` to see the code the branch reaches.
Only the address-window form annotates; `--function` output does not.

### Full-function output

```bash
fission_cli disasm app.exe --addr 0x140001000 --function
```

### JSON mode

```bash
fission_cli disasm app.exe --addr 0x140001000 --function --json
```

---

## Strings Command

`strings` extracts printable strings from the binary image.

### Examples

```bash
fission_cli strings app.exe
fission_cli strings app.exe --min-len 8
fission_cli strings app.exe --min-len 8 --json
```

### Default threshold

If `--min-len` is not provided, the current default is `4`.

---

## String Leads and Call Relationships

```bash
fission_cli strings sample.elf --contains 'error' --context --json
fission_cli callgraph sample.elf --function 0x1002000 --json
fission_cli xrefs sample.elf --to 0x1000190 --json
fission_cli disasm sample.elf --addr 0x1002000 --function
```

`strings --contains TEXT` filters by a case-sensitive literal substring. Add
`--section NAME` (repeatable) and `--min-len N` to narrow the listing further.
`--context` builds one canonical reference index for string uses and one-hop
call relationships, over the same function table every other command uses.

The explicit `--context --json` envelope contains:

- `analysis`: the existing per-layer xref coverage report, including scope,
  omissions, unsupported reasons and layers that were not requested.
- `strings`: matching printable ASCII runs with `file_offset`, mapped `address`
  (or `null`), `section`, and `context`.
- `context.references`: original indexed records whose data read/write or
  relocation target lands in the run, including suffix pointers and a NUL byte
  only when actually present. Instruction and pointer-data sources remain
  distinguishable; loader string anchors and control-flow targets are excluded.
- `context.functions`: discovered entries explicitly attributed by those
  records, their names, `reference_ids`, and immediate `callers`/`callees` with
  address, optional name and indexed count. Unknown owners remain reference
  records and do not become invented function entries.

Raw reference records retain the `xrefs --json` schema (numeric addresses and
record IDs); navigation rows use hex address strings. IDs index the canonical
reference output for the same binary, analyst decisions and analysis options, not cross-build
persistent identifiers. Analyst names saved by `db` appear in the result;
`--no-db` ignores them.

Unmapped file bytes and printable runs in executable storage have `context: null` with `context_note`. An empty reference/function list means no matching
**indexed** evidence; it is not proof that the binary has no uses or callers.
This lane uses loader/disassembly evidence, not p-code or runtime execution;
coverage remains bounded by the reported extraction and discovery scope.

Without `--context`, existing string JSON stays an array and `--xrefs` retains
its legacy `referrers` field. That field can fall back to an instruction address
when no function owner is known; use `context.references` for explicit ownership.

`callgraph --function` accepts a discovered function **entry** and returns one
node with its immediate relationships; a missing entry fails rather than
silently returning an empty successful graph. Existing graph fields are retained;
`analysis`, `node_count`, and `selected_function` are additive. `function_count`
and `total_call_sites` describe the whole indexed graph even when node output is
filtered. Edges are derived from the same canonical index as `xrefs`; unresolved
indirect calls and jump-only tail calls are not asserted as complete call edges.

---

## Source-to-Sink Leads (`leads`)

```bash
fission_cli leads httpd --json
fission_cli leads httpd --source nvram_get --source websGetVar:ret --json
fission_cli leads httpd --no-default-sinks --sink doSystemCmd:0 --max-depth 6
```

`leads` lists every call (or tail jump) to a sink import -- by default
`system`, `popen`, `exec*`, `strcpy`, `strcat`, `strncpy`, `memcpy`,
`sprintf`, `vsprintf`, `snprintf` and their `__*_chk` forms -- and says where
each relevant argument came from. It then follows the argument back:
parameters to their callers, local buffers to the earlier calls that filled
them (a `sprintf`/`strcpy`/`memcpy` continues through its data arguments),
until an input source (by default `recv`, `recvfrom`, `recvmsg`, `read`,
`fread`, `fgets`, `gets` fill a buffer; `getenv` returns one), a constant, or
an explicit `unknown`/`truncated` end. **The output is a lead list for manual
review, never a vulnerability verdict.**

- `--sink NAME[:SLOT,...]` adds a sink (default slot 0); `--source NAME`,
  `NAME:ret` (tainted return value) or `NAME:outN` (fills the buffer in slot
  N) adds a source. An added entry replaces a built-in one of the same name;
  `--no-default-sinks` / `--no-default-sources` drop the built-in tables.
- `--max-depth` (caller hops, default 4), `--max-flows` (flows per site,
  default 16) and `--max-callers` (callers per hop, default 16) bound the
  search. Hitting a bound ends that flow as `truncated` and `flows_truncated`
  counts flows not printed; nothing is dropped silently.
- For a `printf`-style sink with a literal format, each conversion's
  argument slot is reported too, labelled with its conversion (`%s`).

JSON (`schema: "fission.leads.v1"`, addresses as hex strings):

- `abi`: language, compiler spec and the argument registers, stack-argument
  base and return register taken from the cspec default prototype.
- `sinks` / `sources`: each catalog entry with the addresses it resolved to
  (empty: not found in this binary).
- `sites[]`: `sink`, `sink_address`, `call_site`, `function`, `call_kind`
  (`call` / `tail_jump`), `arguments[]` (`slot`, `storage`, `origins[]`),
  `flows[]` (`steps[]` then `end`), `flows_truncated`, `source_reached`, and
  `unanalyzed` with a reason when the site could not be analyzed:
  `lift_incomplete`, `call_not_lifted` (inside a known function extent, but
  the lift from its entry does not reach it, e.g. behind an unresolved jump
  table) or `outside_discovered_function` (past the nearest preceding entry
  and not reached by its lift; `function` is then `null`, because the code
  belongs to a function discovery did not find).
- Origins: `string_literal`, `constant`, `data_address`, `code_address`,
  `frame_address` (a local buffer), `parameter`, `call_return`, `global`,
  `memory` (loaded through a pointer, with its `base`), `unknown` (with a
  reason such as `clobbered_by_call`, `entry_live_in`, `loop_carried`,
  `unsupported_op`). `adjusted: true` marks a value that passed through
  non-constant arithmetic; `offset` a constant displacement.
- `call_paths[]`: call-graph-only paths from a function that calls a source
  to one that calls a sink. They claim no data relation and are weaker
  evidence than `flows`. `call_paths_complete: false` means the search hit
  its node budget.
- `coverage`: functions, lifted, lift failures, sink sites, sites reaching a
  source, unanalyzed sites, and sink calls outside any discovered function.

The analysis walks raw lifted p-code backwards inside a function (copies,
extensions, constant arithmetic, loads from read-only memory such as literal
pools, stack stores) and stitches functions through the call graph. Argument
slots, the callee-saved set and the stack-pointer adjustment across a call
come from the cspec, so the same code serves every ISA. Known limits:
buffer writers are matched by identical frame offset (no points-to
analysis), heap and global data flow are not followed, an internal callee's
return value is reported but not descended into, indirect calls only count
when the xref index resolved them, and coverage is bounded by function
discovery and import naming for the binary. An empty result is not proof of
safety.

---

## Analysis Project (`db`)

Analyst decisions live beside the input binary in `<binary>.fission.json`, bound
by its content hash. Names and function signatures are applied automatically on
subsequent analysis commands; notes and debugger stops are also retained.
`--no-db` requests analysis without these decisions. Saving a project does not
modify the input binary.

```bash
fission_cli db sample.exe name 0x140001000 parse_header --json
fission_cli db sample.exe sig 0x140001000 'int (const char *buf, int len)' --json
fission_cli db sample.exe note 0x140001008 'check length before reading' --json
fission_cli db sample.exe bp 0x140001008 --json
fission_cli db sample.exe show --json
fission_cli db sample.exe history --json
fission_cli db sample.exe undo --json
fission_cli db sample.exe redo --json
fission_cli db sample.exe apply-report --json
fission_cli db sample.exe recover --dry-run --json
```

`watch ADDR [--size N] [--read] [--no-write]` records a data watchpoint (a
write watch of one byte by default) that debug sessions restore along with the
breakpoints.

Removal commands are `rm-name`, `rm-sig`, `rm-note`, `rm-bp`, and `rm-watch`,
each taking an address. Each changed `db` edit records one revision with typed before/after
values. Its success JSON retains the existing fields and adds `revision` (an
integer, or `null` for an unchanged decision). Success is emitted after saving.
Undo/redo return the ID of the revision they moved.

`history --json` returns `revisions`, `cursor`, and `next_id`. The first `cursor`
records are applied; remaining records are available for redo. IDs increase
monotonically. A changed edit after undo discards that redo branch; a no-op
preserves it. History survives process restarts. It records decisions, not
binary patches, regenerated analysis, wall-clock times, or analyst identity.

To compare a saved snapshot of the **same binary**:

```bash
cp sample.exe.fission.json before.fission.json
fission_cli db sample.exe note 0x140001008 'confirmed length check'
fission_cli db sample.exe diff before.fission.json --json
```

`diff` returns `{"changes": [...]}` in deterministic decision/address order,
from current project (`before`) to the supplied project (`after`). It ignores
paths and revision history, and refuses different binary hashes. It does not
apply changes. `show`, `history`, and `diff` never create or rewrite a project.

### Storage and compatibility

- Schema 1 projects remain readable, including their decimal addresses. The
  first recorded edit upgrades to schema 2. Historical decisions start as the
  baseline; edits made before migration cannot be undone. Older Fission
  readers reject schema 2. Keep a snapshot before using an older release.
- Writers hold `<project>.lock` throughout read/edit/save. Another cooperating
  writer fails rather than overwriting a concurrent edit. A process crash can
  leave a lock: stop or confirm the writer has exited before removing that
  lock. A writer whose lock was removed while it ran refuses to save and does
  not delete the next writer's lock.
- Every save is a compare-and-swap against the revision that was read (a
  blake3 digest of the file plus file identity and timestamps); a stale save
  fails with a conflict and leaves the file untouched. Between Fission
  writers, which all honour the lock, this prevents lost updates.
- External editors and tools do not take the lock, and the guarantee against
  them is narrower: a change completed before Fission compares is detected,
  but a change landing between the comparison and the rename is overwritten.
  Atomic replacement is not atomic compare-and-replace; no portable
  filesystem primitive provides that. Creating a project that does not exist
  yet is the exception: it uses an exclusive hard link and never overwrites a
  file created concurrently (on filesystems without hard links it falls back
  to rename, with the same window). Do not edit a project file by hand while
  a Fission writer may be running. Network filesystems are untested.
- Saving syncs a temporary file beside the destination, then renames it over
  the project. A failed save preserves the committed project; a symlink
  destination is refused. Existing permissions are retained. This is atomic
  file replacement, not a guarantee against every power-loss scenario or
  filesystem/network failure.
- Undo/redo checks that touched decisions still match the recorded revision.
  A conflicting manual edit refuses the entire operation without partial
  changes. Malformed revision cursors/IDs are rejected on read and save.
- Library callers use `ProjectLock` across read/edit/`record_edit`/
  `write_if_revision` to record a transaction, or `Project::commit_edit`
  (read without the lock, commit under it, retry on conflict). Low-level setters remain usable for constructing a
  project; setters alone do not create revisions. Watchpoint changes are
  supported in the project journal; this milestone adds no watchpoint `db`
  subcommand.

---

## Patch Command

`patch` changes bytes at an address and writes the result to a **new file**.
The input binary is never modified.

### Examples

```bash
fission_cli patch app.exe --addr 0x140001760 --nop 5
fission_cli patch app.exe --addr 0x140001760 --nop 5 --output patched.exe
fission_cli patch app.exe --addr 0x140001760 --bytes "31 c0 c3" --output patched.exe --json
```

### Options

| Flag | Notes |
|------|-------|
| `--addr <ADDR>` | Virtual address of the first byte to change. |
| `--bytes <HEX>` | Replacement bytes, `"31 c0 c3"` or `31c0c3`. No `??`: there is no byte to write. |
| `--nop <N>` | Replace `N` bytes with the architecture's NOP (`0x90` on x86, `1f 20 03 d5` on little-endian AArch64). Refused on 32-bit ARM, where the language id does not say whether the address is ARM or Thumb and their NOPs are different widths -- use `--bytes` there. |
| `--output <FILE>` | Where to write. **Without it nothing is written** -- the change is only reported. |
| `--force` | Allow `--output` to overwrite a file that already exists. |

Two things it refuses, both to keep a mistake from becoming a corrupted file:

- **An address the file does not store bytes for.** A `.bss` has a virtual
  extent but no file range, so the usual VA-to-offset arithmetic lands at the
  start of the file -- inside the PE header. `patch` resolves the offset itself
  and rejects the address instead.
- **An address in a section's alignment padding.** The file range is padded up
  to the file alignment; those bytes exist in the file but are never loaded, so
  writing there changes nothing that runs.

The output is written to a temporary file next to it and renamed into place,
so the result is never half-written, and an `--output` that is a **hard link**
to the input has the link broken rather than followed -- writing through it
would rewrite the input, and `canonicalize` cannot detect that case because
both paths are genuinely distinct.

The patched file keeps the original's checksum and invalidates any signature it
carried; `patch` does not recompute either.

---

## Inventory Command

`inventory` is the operator-oriented surface. Use it when you need structured batch emitters, corpus-candidate views, or automation input artifacts.

It currently exposes:

- `program-metadata`
- `function-facts`
- `preview-candidates`

### Why inventory is separate

`inventory` exists to keep these batch-only and reporting-oriented controls out of the normal `decomp` surface. If a flag exists only for batch emitters, it belongs here.

### Reconstruction evidence

```bash
fission_cli inventory program-metadata app.exe --reconstruction --output reconstruction.json
```

The optional `reconstruction` object adds direct calls without exact entries,
decoded indirect call sites, aligned data pointers into executable sections,
and addresses and lengths of gaps in the file-backed executable sweep. Each
target is classified against the same entry set used by `list`. A swept data
pointer is an address-shaped value and may name an interior block or be a
coincidental match. An empty indirect candidate list means the bounded
value-set analysis did not recover a target. Check `indirect_analysis` for
its coverage limits and omissions.

Function evidence includes the address, known extent, original bytes and
disassembly, plus independently sourced DWARF, PDB or user signature evidence
when available. Signature claims remain separate, including conflicting
claims. Each function records `unverified` and an unknown per-function
calling convention. The enclosing snapshot carries the selected program
compiler specification. The byte and disassembly export is bounded to 64 KiB
and 4,096 instructions per known extent, with an explicit completeness flag.
Unknown extents show at most the decoded entry instruction. The SHA-256 covers
the loaded image bytes. Use `verify` for behavioral checks at an address.

---

## Inventory Function Facts

This subcommand emits whole-binary function facts as JSONL plus an optional summary JSON.

### Basic example

```bash
fission_cli inventory function-facts app.exe \
  --output-jsonl rows.jsonl \
  --summary-json summary.json
```

By default, whole-binary inventory selection also filters imported functions and the zero-size
`register_frame_ctor` runtime wrapper. Use `--include-nonuser-functions` when you intentionally
want full compatibility/forensics coverage.

### Restrict to one address

```bash
fission_cli inventory function-facts app.exe \
  --addr 0x140001000 \
  --summary-json summary.json
```

### Address file input

```bash
fission_cli inventory function-facts app.exe \
  --addresses-file addrs.txt \
  --output-jsonl rows.jsonl \
  --summary-json summary.json
```

### Batch shaping options

- `--functions-limit <N>`
- `--include-nonuser-functions`
- `--chunk-size <N>`
- `--resume-from <FILE>`
- `--quiet-batch-errors`

### Decomp-related execution controls

- `--timeout-ms <MS>`

---

## Inventory Preview Candidates

This subcommand emits preview candidate inventory rows or performs preview candidate batch scans.

### Inventory view

```bash
fission_cli inventory preview-candidates app.exe --inventory
```

### Batch view

```bash
fission_cli inventory preview-candidates app.exe \
  --batch \
  --output-jsonl rows.jsonl \
  --summary-json summary.json
```

### Common selectors

- `--addr <ADDR>`
- `--preview-candidate-limit <N>`
- `--include-nonuser-functions`
- `--addresses-file <FILE>`
- `--functions-limit <N>`
- `--chunk-size <N>`
- `--resume-from <FILE>`

### Execution tuning

- `--timeout-ms <MS>`
- `--quiet-batch-errors`

This command is for corpus curation and candidate analysis, not normal first-pass decompilation.

---

## JSON And Automation Notes

### Sandbox taint completeness

```bash
fission_cli sandbox app.elf --stdin-mock A --taint --json
```

Control-taint tracking retains at most 128 simultaneously active scopes. The
taint object reports `control_tracking_complete: false` and increments
`control_scopes_dropped` when proven scope activations exceed that bound. A
true value means only that no scope was dropped by this bound; it is not a
claim that every instruction or external interaction has modeled taint
semantics. Older reports without these fields deserialize with completeness
unknown.

### When to prefer JSON

Prefer `--json` when:

- another tool will parse the output
- you are collecting stable machine-readable results
- you are building wrappers or automation around `fission_cli`

Prefer plain text when:

- you are reading one result directly in the terminal
- you want the default human-facing pseudocode or inventory output

### Inventory vs decomp JSON

- `decomp --json` is for decompilation results
- `inventory ...` is for structured whole-binary or batch-emitter output

Do not treat `inventory` as a cosmetic alias for `decomp --all`. It owns a different workflow.

---

## Removed before 1.0

The last 0.x release removed the compatibility surface rather than carry it
into the 1.0 promise ([`VERSIONING.md`](VERSIONING.md#deprecation-policy)).
Each of these is now a usage error (exit 2; `usage_error` under
`--contract v1`), not a warning:

| Removed | Use instead |
|---|---|
| `fission_cli app.exe --info` (and `-i`, `--sections`, `--imports`, `--exports`) | `fission_cli info app.exe [--sections\|--imports\|--exports]` |
| `fission_cli app.exe --funcs` / `--list` / `-l` | `fission_cli list app.exe` |
| `fission_cli app.exe --asm ADDR` / `--disasm ADDR` / `--asm-func ADDR` | `fission_cli disasm app.exe --addr ADDR [--function]` |
| `fission_cli app.exe --decomp ADDR` / `--address ADDR` / `--decomp-all [--decomp-limit N]` | `fission_cli decomp app.exe --addr ADDR` / `--all [--limit N]` |
| `fission_cli app.exe --strings [N]` | `fission_cli strings app.exe [--min-len N]` |
| `fission_cli app.exe --emit-function-facts-inventory`, `--preview-candidate-*` | `fission_cli inventory function-facts` / `preview-candidates` |
| `decomp --engine` (including the `mlil-preview` alias) | nothing: one engine runs |
| `decomp --profile`, `inventory ... --profile` | nothing: one configuration runs |
| `decomp --compiler-id`, `inventory ... --compiler-id` | nothing: the compiler comes from the loader |
| `decomp --format` | nothing: the format is detected |
| `decomp --layer` | nothing: one output surface ([ADR 0015](adr/0015-single-output-surface.md)) |
| `decomp --dir` | `decomp --prehir` |

The batch JSON `_meta.profile` field, which only echoed `--profile`, went with
the flag.

---

## Removed after 1.0

`quotient` (experimental, RFC #1093) was removed after v1.2.0. It printed the
smallest state machine that behaves like one step function. It was right on
every machine it built, but 87% of the real step functions measured were
outside its model, and only one of them had more than one state
([evaluation](proposals/2026-11-23-wbcq-p3-evaluation.md), section 12). There
is no replacement; `decomp` and `verify` are the commands for reading and
checking such a function. `fission_cli quotient` is now a usage error (exit
2), and `fission_cli schema quotient` no longer exists. Experimental commands
can be removed in a minor release ([`VERSIONING.md`](VERSIONING.md#deprecation-policy)).

Detect It Easy was removed after v1.2.0: Fission no longer ships or runs its
signature rules ([ADR 0004](adr/0004-die-as-detector-resource.md)). There is no
replacement for them, so `info --detections` lists what Fission's own rules and
packing analysis find, and `resources notices` no longer prints its licence.
These JSON fields went with it, without a deprecation period
([`VERSIONING.md`](VERSIONING.md#deprecation-policy)):

- `info --identity --json`: `identity.die_raw_matches`,
  `identity.suppressed_detections`, `identity.die_compat`, and
  `die_corpus_present`, `die_corpus_root`, `die_sg_file_count` and
  `die_pe_json_present` under `identity.resources`. `DieRule` is no longer a
  `source` value, and `identity.schema_version` is 4 (was 3).
- `resources status --json`: `die_dir`, `die_corpus_present`,
  `die_pe_signatures_json` and `die_pe_json_present` under `resources`.
- `schema --capabilities`: `die_corpus` and `die_pe_json` under
  `resource_status.availability`.

The `die_dir` setting under `[paths]` in `fission.toml` is gone too. A file
that still sets it loads as before and the key is ignored.

---

### `compile`

Compiles a strict minimal-C scalar subset through Fission's L2 `SemanticModule`
(`fission-compiler`) into validated L1 P-code JSON, opaque-pointer LLVM IR text,
or an object file via optional external `clang`:

```bash
fission_cli compile clamp.c --emit pcode --run clamp_add --arg 12 --arg 15 --json
fission_cli compile mul5.c --emit llvm-ir -O2
fission_cli compile mul5.c --emit object -O2 -o mul5.o
fission_cli compile mul5.c --verify-against mul5_lea.c --json
```

`--verify-against OTHER.c` runs V3 bit-vector equivalence checks through
`fission-solver` (distinct from `fission_cli verify`, which verifies decompiler
output per ADR 0021). Output under `--json` conforms to `fission.compile.v1`.

---

## Recommended Workflows

### Human inspection workflow

```bash
fission_cli info app.exe
fission_cli list app.exe --json
fission_cli disasm app.exe --addr 0x140001000
fission_cli decomp app.exe --addr 0x140001000 --ghidra-compat
```

### Small local batch workflow

```bash
fission_cli decomp app.exe --all --limit 10 --json
```

### Operator inventory workflow

```bash
fission_cli inventory function-facts app.exe \
  --output-jsonl rows.jsonl \
  --summary-json summary.json
```

### Benchmark-adjacent decomp workflow

For quality measurement, use FreshBench; see [`BENCHMARK_FRESHBENCH.md`](BENCHMARK_FRESHBENCH.md).

`fission_cli --benchmark` is a decomp-output timing flag. It is not the benchmark suite driver.

---

## Boundary Rules

- `fission_cli` owns command parsing, UX grouping, and output routing.
- It does not own semantic repair for the decompiler.
- Batch/operator emitters belong under `inventory`, not under `decomp`.
- Benchmark/reporting scripts are the canonical corpus validation surface, not a place to patch CLI semantics.

If a proposed CLI change starts to alter decompiler semantics, it belongs in the decompiler crates instead.

---

## Validation

Minimum validation for CLI surface changes:

```bash
cargo test -p fission-cli
cargo check -p fission-cli
cargo build -p fission-cli
```

Useful manual checks:

```bash
cargo run -p fission-cli -- --help
cargo run -p fission-cli -- info --help
cargo run -p fission-cli -- list --help
cargo run -p fission-cli -- disasm --help
cargo run -p fission-cli -- decomp --help
cargo run -p fission-cli -- strings --help
cargo run -p fission-cli -- inventory --help
```


## Decompilation line provenance

JSON decompilation includes `line_mappings`, the map for the single output
surface (`code`). Each row contains a 1-based physical `line_number`, the
native instruction `addresses` that line came from, and `defined_variables`.
`line_mapping_source` is `fission_statement_origin`.

The printer records the addresses from the IR that produced each line, never
from the text: every statement carries the instruction it was lowered from
(an assignment's store or copy, the branch an `if`/`while`/`for`/`do`/`switch`
tests, the `return`, the jump of a tail call), and a line that prints a call
also carries the call instruction. A `for` header maps its init, test and
update; a `do { } while (c);` maps the `while` line. Every address is an
instruction start inside the function. A line can carry several rows:

- a row with empty `defined_variables` and no `call_site` is the statement's
  own instruction(s);
- a row with `call_site` is a call-only record (the call instruction);
- a row with `defined_variables` gives the definition address of a
  single-assignment SSA binding defined on that line.

Lines with no instruction of their own stay unmapped: declarations, braces,
labels, `else`, `break`/`continue`, `goto`, and statements a pass synthesized
(phi copies, merged temporaries). Header and warning lines removed by
`--no-header`/`--no-warnings` take their rows with them; the remaining rows are
renumbered by position. No code or effect transformation is added.

`--layer` and the `code_nir`, `code_hir`, `layer`, `line_mappings_nir` and
`line_mappings_hir` JSON fields were removed with the NIR/HIR split
([ADR 0015](adr/0015-single-output-surface.md)); `--layer` itself was removed
before 1.0.

## Agent guide (`skill`)

```bash
fission_cli skill
```

Prints `crates/fission-cli/SKILL.md`, compiled into the binary, so an agent reads the
guide that matches the version it is about to drive. A unit test checks every
`fission_cli ...` line in the guide against the real command tree (subcommands,
nested subcommands, flags) and every error code it names against the registry,
so a renamed flag fails CI instead of an agent's session.

### Installing the guide for coding agents (`skill --install`)

```bash
fission_cli skill --install                        # every agent found in your home directory
fission_cli skill --install --dry-run              # print the paths, write nothing
fission_cli skill --install --dir .claude/skills   # DIR/fission/SKILL.md instead
fission_cli skill --install --force                # also replace a SKILL.md that differs
fission_cli --contract v1 skill --install --json
```

`--install` writes the same bytes `fission_cli skill` prints as
`fission/SKILL.md` in the user skill directory of each coding agent present on
the machine. Nothing is downloaded. An agent counts as present when its own
home directory exists:

| Agent | Present when | Installs to | Source (checked 2026-12-08) |
| --- | --- | --- | --- |
| Claude Code | `~/.claude` | `~/.claude/skills/fission/SKILL.md` | [Skills](https://code.claude.com/docs/en/skills), "Personal" |
| Codex | `$CODEX_HOME` (default `~/.codex`) | `~/.agents/skills/fission/SKILL.md` | [Skills](https://developers.openai.com/codex/skills), "USER" (`$HOME/.agents/skills`) |
| OpenCode | `$XDG_CONFIG_HOME/opencode` (default `~/.config/opencode`) | `<that dir>/skills/fission/SKILL.md` | [Skills](https://opencode.ai/docs/skills), "Global" |

OpenCode also reads `~/.claude/skills` and `~/.agents/skills`, so with several
agents installed it sees the same guide more than once; the copies are
identical. With no agent found and no `--dir`, the command is a usage error
(exit 2, `usage_error`). `--dir DIR` installs into `DIR/fission/SKILL.md` only
(for example a project's `.claude/skills` or `.agents/skills`), creating
directories as needed. `--dir`, `--dry-run`, `--force` and `--json` need
`--install`.

Each target is reported as `installed`, `unchanged` (already this build's
guide, not rewritten) or `skipped (differs)`: a file that differs from this
build's guide, such as a local edit or another version's guide, is never
replaced without `--force`. A skip is not a failure (exit 0); under
`--json` the row says `"status": "skipped"` with `"previous": "differs"`, and
a `skill_differs` warning reaches the envelope's `warnings`. With
`--dry-run`, each status is what a real run would do and nothing is written.
The `--json` payload is `{dry_run, force, skill, bytes, targets: [{agent,
path, previous, status}], warnings}`; `agent` is `claude-code`, `codex`,
`opencode`, or null for `--dir`. Failed targets have `status: "failed"`
and an `error` string, with `previous: "unknown"` if the original content
could not be read. The installer continues through every target and reports
all outcomes. It exits 1 outside contract mode; contract mode returns
`partial_failure` (exit 4) for mixed success/failure or `all_items_failed`
(exit 1) when every target fails, with the complete report in `data`.
Schema: `fission_cli schema skill`
([`cli-skill-data.v1.schema.json`](schemas/cli-skill-data.v1.schema.json)).

## MCP server (`mcp`)

```bash
fission_cli mcp
fission_cli mcp --tools static
fission_cli --resource-root /opt/fission/share/fission --no-db mcp
```

Serves the CLI's production commands to AI agents as a Model Context Protocol
server: one JSON-RPC 2.0 message per line on stdin and stdout, protocol revisions
2024-11-05 to 2025-11-25. It exits when stdin closes.

Every `binary` argument is a path. Addresses are hex virtual addresses (`0x401230`).
`--json` is always appended, so the last column is the command line a call becomes.
Every tool declares an `outputSchema`. When the command prints its JSON envelope,
the result carries that envelope as `structuredContent` next to the text content,
and `isError` is set when the envelope's `ok` is false.

| Tool | Arguments | Runs | Guards |
|---|---|---|---|
| `info` | `binary`, optional `detections`, `identity`, or one of `imports` / `exports` | `info <binary> --json` | read-only; `imports`/`exports` cannot be combined with `detections`/`identity` |
| `list_functions` | `binary` | `list <binary> --json` | read-only |
| `decompile` | `binary`, one of `address` / `name`, optional `timeout_ms`, `lang` (`c` / `go` / `rust`) | `decomp <binary> --addr/--name ... --json` | read-only |
| `xrefs` | `binary`, `to` and/or `function` | `xrefs <binary> --to/--function ... --json` | read-only |
| `verify` | `binary`, `address`, optional `tier`, `runs`, `seed` | `verify <binary> --addr ... --json` | read-only; ground truth runs in the emulator |
| `disassemble` | `binary`, `address`, optional `function`, `count` | `disasm` | `count` at most 2000 |
| `read_bytes` | `binary`, `address`, optional `count` | `hex` | `count` at most 65536 |
| `strings` | `binary`, optional `min_len`, `contains`, `sections`, `xrefs`, `context` | `strings` | `min_len` defaults to 8; the command has no result limit |
| `search` | `binary`, exactly one of `bytes` / `text` / `value` / `crypto`, optional `value_size`, `sections`, `limit`, `xrefs` | `search` | `limit` at most 10000 |
| `whatis` | `binary`, `address` | `whatis` | read-only |
| `types` | `binary`, optional `source`, `name` | `types` | read-only |
| `callgraph` | `binary`, optional `function` | `callgraph` | read-only |
| `leads` | `binary`, optional `sinks`, `sources`, `no_default_sinks`, `no_default_sources`, `max_depth`, `max_flows`, `max_callers` | `leads` | depth, flows and callers capped |
| `identify` | `binary`, optional `function` | `identify` | read-only |
| `similar` | `binary`, optional `function`, `top`, `index` | `similar` | query only: no `update_index` |
| `program_metadata` | `binary` | `inventory program-metadata` | no `output` |
| `raw_pcode` | `binary`, `address`, optional `max_bytes`, `instruction_limit`, `continue_past_indirect` | `raw-pcode` | lift limits capped |
| `pcode_stages` | `binary`, `address`, optional `max_bytes`, `instruction_limit`, `strict_indirect_stop` | `pcode-stages` | lift limits capped |
| `api` | `name`, optional `bits32` | `api` | no binary |
| `languages` | optional `processor` | `languages` | no binary |
| `resources_status` | none | `resources status` | no binary |
| `db_query` | `binary`, `query` (`show` / `history` / `diff`), `other` for `diff` | `db <binary> show/history/diff` | reads only: no edit subcommand |
| `evidence_explain` | `binary`, `address`, `store` | `evidence explain` | reads an existing evidence file; `evidence import` is not a tool |
| `model` | `binary` (a model file), optional `offset`, `limit` | `model` | reads the file without loading it; `limit` at most 200; the strings in the result come from the file and are data |
| `call` | `binary`, one of `address` / `name`, optional `args`, `stub_calls`, `max_inst` | `call` | emulator only; `max_inst` at most 50,000,000 |
| `sandbox` | `binary`, optional `args`, `stdin`, `max_inst`, `timeout_ms`, `taint`, `coverage`, `sym_explore`, `find`, `avoid`, `sym_max_steps` | `sandbox ... -- <args>` | emulator only; always runs with `max_inst` (default 10,000,000, at most 100,000,000) and `timeout_ms` (default 60,000, at most 600,000); no snapshot, trace, TTD, SRD or metrics file; the server strips the dynamic-loader variables from its children, so no host dynamic loader |
| `fuzz` | `binary`, optional `address` / `name`, `args`, `stdin`, `file`, `argv`, `seed`, `execs`, `max_inst`, `max_len`, `dict`, `feedback`, `no_cmplog`, `stop_on_crash`, `snapshot_at`, `minimize_execs` | `fuzz` | emulator only; always runs with `execs` (default 20,000, at most 1,000,000), `max_inst` at most 1,000,000, `max_len` at most 65,536; no `out` directory and no `corpus` directory, so nothing is written on the host |
| `patch` | `binary`, `address`, one of `bytes` / `nop`, optional `output` | `patch` | writes one new file at `output`, never overwrites (no `force`); without `output` it only reports |

`call`, `sandbox` and `fuzz` run guest code only inside Fission's emulator, never
natively; use them only on binaries you are allowed to execute. Through MCP
the guest has no host filesystem access: the server always passes
`--host-files=deny`, which is not a tool property, so a guest cannot read host
files and return them in its output, and `verify`'s ground-truth emulator
always runs with host files denied. The server also removes `FISSION_ENABLE_DYNLINK`,
`FISSION_LD_SO`, `FISSION_LIB_PATH` and `FISSION_LAZY_BIND` from every tool
child's environment, so an operator's dynamic-loader opt-ins never make a tool
read host libraries. (On the plain CLI the default is `--host-files allow`, and
those variables are operator opt-ins that read host files at image load.) A
`fuzz` or `sandbox` call that outlives the call timeout below is stopped, so raise
`FISSION_MCP_CALL_TIMEOUT_SECS` for a larger run. About 100,000 executions a
second is typical for a small function.

`--tools static` serves only static inspection and decompilation: the 23 tools
in the table other than `verify`, `call`, `sandbox`, `fuzz` and `patch`, so no tool
runs guest code, not even in the emulator, and none writes a file. Use it where a
client or its users should not run code from the binaries they open. The server
treats a left-out tool as unknown (`tools/call` answers `-32602` and starts no
child), and its instructions, prompts and tool descriptions name only the tools
it offers. The static set is an allow-list, so a tool added later stays out of it
until it is classified. `--tools all` is the default.

Not tools, by design: `debug` (native process control and stateful sessions),
`script` (arbitrary Rhai and host files), `mcp`, `schema`, `skill`,
`evidence import` (it writes host files),
the editing `db` subcommands, `inventory function-facts` and `preview-candidates`
(batch writers), `nir-stats` and `pcode-topology` (developer telemetry), and the
TTD record and replay options of `sandbox`.

Each call runs `fission_cli --contract v1 <command> ... --json` as a child
process and returns its envelope as the tool's text result, with `isError` set
when `ok` is not `true`. `decompile` drops each item's `preview_build_stats` and
`preview_hint_stats`, which are optional untyped telemetry, and unless the call
passes `"details": true` also `variables` and `line_mappings`, which are most of
the response an agent reads; nothing else is changed. Global flags given to `mcp` are passed to every call, except
`--contract` and `--fail-on-partial` (`mcp`'s own `--tools` is not passed on
either). Unknown or missing arguments come back as a tool error the agent can
correct. The server runs up to four calls in parallel,
limited by available CPU parallelism, and queues additional calls while
continuing to answer messages such as `ping`.

Each child has a 120-second wall-clock timeout. Set
`FISSION_MCP_CALL_TIMEOUT_SECS` in the server environment to a positive whole
number of seconds to override it. The timeout starts when the child is launched.
On timeout the server kills the child and, on Unix, every process in its process group, and returns a tool error. The
`initialize` reply's `instructions` point the agent at `fission_cli skill`.

The Claude Code plugin in `packaging/claude-plugin/` (listed by
`.claude-plugin/marketplace.json`) starts this server and ships the `skill`
guide as its `fission-cli` skill; after editing `crates/fission-cli/SKILL.md`, run
`scripts/release/sync_claude_plugin_skill.sh <fission_cli>` (a test fails until
the copy matches). Design:
[`proposals/2026-12-04-agent-plugin-and-mcp.md`](proposals/2026-12-04-agent-plugin-and-mcp.md).

## Machine contract (`--contract v1`)

For AI agents and scripts that must branch on the result without parsing human
text. Combine `--contract v1` (or `FISSION_CONTRACT=v1`) with the
command's `--json` flag. `debug session --interactive` has a separate JSON
Lines protocol, `schema` and plain `skill` return their own documents
(`skill --install --json` is a contract command), and `mcp` is a JSON-RPC server that sets the contract on each call it makes. Design: [`proposals/2026-10-26-agent-first-cli-contract.md`](proposals/2026-10-26-agent-first-cli-contract.md).

```bash
fission_cli --contract v1 list app.exe --json
fission_cli --contract v1 --fail-on-partial decomp app.exe --all --json
fission_cli schema                 # JSON Schema of the response envelope
fission_cli schema --error-codes   # stable error codes, kinds, exit codes
```

- stdout is exactly one JSON document, success or failure; logs stay on stderr.
- The command's own `--json` is required (`json_required`, exit 2, otherwise).
  `--help` and `--version` pass through unchanged.
- Envelope: `contract`, `command`, `ok`, `schema_version`, `data`, optional
  `summary` (`total`, `succeeded`, `failed`) for batch output, `warnings`,
  `error` (`code`, `kind`, `message`, `hint`, `retryable`, `context`), `tool`,
  `elapsed_ms`. Branch on `ok`, `error.code` and the exit code; `message` and
  `hint` are for people.

| Exit | Kind | Meaning |
|------|------|---------|
| 0 | ok | Completed. A batch with at least one successful item exits 0 and lists failures in `data` and `summary`. |
| 1 | failed | No usable result (for example every batch item failed: `all_items_failed`). |
| 2 | usage | Invalid arguments or `--contract` value. |
| 3 | input | Input missing, unreadable or unsupported. |
| 4 | partial | Some batch items failed, a function was only partly lifted, or a model file was only partly analyzed, and `--fail-on-partial` was given. |
| 5 | timeout | A time limit was reached. |
| 6 | environment | Required resources unavailable. |
| 70 | internal | The command crashed or panicked. |

`data` is the command's existing JSON output, unchanged (arrays stay arrays).
Every contract command has a published v1 `data` schema:
`fission_cli schema <command>` embeds it as the envelope's `data`, and
`fission_cli schema --list` lists the commands under `typed_data_commands`
(`schema --capabilities --topic schemas` reports `untyped_data_commands`,
which is empty). Only the generic envelope, `fission_cli schema` with no
command, marks `data` as `x-data-schema: untyped`. Where a payload carries
internal telemetry (`nir_build_stats`, `preview_hint_stats`, the Rust-SLEIGH
pipeline record) or caller-defined values (a script finding's `data`), the
schema pins only that it is an object or any JSON value. `fuzz` has a schema
but returns `data` only from a build with `--features fuzz`.
`inventory program-metadata` always prints JSON and accepts `--json` so that
it can run under the contract. The
[committed schemas](https://github.com/fission-systems/Fission/tree/main/docs/schemas)
allow additional fields and preserve the existing payload version and format.
