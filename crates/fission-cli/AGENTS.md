# Fission CLI Guide

Generated: 2026-04-21  
Scope: `crates/fission-cli/`

## Overview

`fission-cli` is the human-facing one-shot surface plus operator inventory entrypoint. It owns command parsing, UX grouping, compatibility shims, and output routing. It does not own semantic decompiler repair.

## Current command model

Canonical subcommands (the source of truth is `CANONICAL_SUBCOMMANDS` in
`src/cli/args/mod.rs`; `fission_cli --help` prints them):

| Group | Commands | Owner of the semantics |
|---|---|---|
| Static views | `info`, `list`, `disasm`, `strings`, `hex`, `search`, `xrefs`, `callgraph`, `whatis`, `types` | `fission-loader`, `fission-analysis-db`, `fission-static` |
| Decompilation | `decomp`, `decomp-dir` | `fission-decompiler` |
| IR diagnostics | `raw-pcode`, `pcode-stages`, `nir-stats`, `pcode-topology` | `fission-sleigh`, `fission-pcode` |
| Signatures | `identify`, `similar`, `api` | `fission-decompiler::functiondb`, `fission-signatures` |
| Model files | `model` (`info` summarizes one) | `fission-model`; a command that loads a program refuses one first (`cli::unpack::refuse_model_file`) |
| Changes and decisions | `patch`, `db` | CLI (`patch`), `fission-project` (`db`) |
| Batch | `inventory {program-metadata, function-facts, preview-candidates}` | `fission-static`, `fission-analysis-db` |
| Dynamic | `sandbox`, `call`, `debug` (+ `debug session`), `verify` | `fission-emulator`, `fission-dynamic`, `fission-dir` |
| Runtime evidence | `evidence {import, explain}` | `fission-analysis-kernel`, `fission-evidence` |
| Experimental | `fuzz` (feature `fuzz`) | `fission-fuzz` (`docs/proposals/2026-12-04-fission-fuzz.md`) |
| Scripting | `script {check, run}` | `fission-script` |
| Environment and contract | `resources status`, `languages`, `schema`, `skill` | `fission-core`, `fission-sleigh` |

Global flags: `--resource-root`, `--signature-path`, `--library-path`, `--language`, `--base`,
`--entry`, `--arch`, `--db`, `--no-db`, `--contract`, `--fail-on-partial`.
A global flag a command cannot honor must warn (`args/ignored_flags.rs`, also
published by `schema --capabilities`), never be dropped silently. A command
does not parse a flag of its own that it then ignores: remove it instead
(the `decomp`/`inventory` ones went before 1.0). Deprecating a flag or JSON
field follows the policy in [VERSIONING.md](../../docs/VERSIONING.md#deprecation-policy):
a stderr warning, never stdout, and removal only in a major release.

The [CLI reference](../../docs/CLI.md) documents each command and its JSON.
A new subcommand must be added to its summary table: `tests/integration/docs_command_drift_cli.rs`
compares the table with `fission_cli --help`, and `src/cli/skill.rs` checks
every documented `fission_cli` line against the parser. What the CLI does not
expose, and why, is in [CLI_SURFACE_AUDIT.md](../../docs/CLI_SURFACE_AUDIT.md).

There is one parser, `CliArgs`: every invocation names its subcommand first. The flat form (`fission_cli app.exe --info`) was removed before 1.0 and must not come back as a fallback parser.

**Resource bundle:** the global **`--resource-root`** flag is intentional. It must only prime `fission_core::resource_roots::set_cli_resource_bundle_root` during canonical parse (see `args/mod.rs`), not duplicate path logic in CLI. Prefer `docs/CLI.md` § *Runtime resources* for operator-facing documentation.

## Ownership boundaries

| Area | Location | Notes |
|---|---|---|
| Canonical parser | `src/cli/args/mod.rs` | Normalize to internal `OneShotArgs`; apply `set_cli_resource_bundle_root` after `CliArgs` parse |
| One-shot dispatch | `src/cli/oneshot/mod.rs` | Subcommand-driven dispatch only; `resources status` has no binary |
| Resources diagnostics | `src/cli/resources.rs` | `resources status` output only; semantics stay in `fission-core` `PATHS` |
| Decomp execution | `src/cli/oneshot/rust_decomp/` | Output semantics should remain stable across parser refactors |
| Inventory/operator emitters | `src/cli/oneshot/inventory/` | Keep batch-only knobs off the primary human-facing path |
| Output helpers | `src/cli/output.rs` | Rendering/serialization only, not semantic repair |

## Rules

1. Keep canonical subcommands as the source of truth for human-facing CLI shape.
2. One parser and one execution path; no flat-syntax or alias fallback.
3. Move new flags to the subcommand that owns the behavior instead of growing one global option surface — **except** `--resource-root`, which is a deliberate process-wide bundle override wired to `fission-core`.
4. Keep inventory/batch/operator controls under `inventory`, not mixed into `decomp`.
5. Preserve JSON, benchmark, and inventory payload compatibility unless the change explicitly targets those schemas.

## Anti-patterns

- Do not add semantic repair logic in CLI parsing or output code.
- Do not add new inventory-only flags to `decomp`.
- Do not keep a flag that is accepted and ignored; remove it or wire it.
- Do not rewrite output payloads as part of a surface-only refactor.

## Validation

```bash
cargo nextest run -p fission-cli
cargo check -p fission-cli
cargo build -p fission-cli
```

Manual validation should cover at least:

- one `info` command
- one `list` command
- one `disasm` command
- one `decomp --addr` command
- one `inventory` command
- `resources status` (text and `--json`)
