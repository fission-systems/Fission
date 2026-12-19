# fission-project

What an analyst decided about a binary, kept between runs. Everything else
Fission produces is derived and can be produced again; a chosen function name,
a comment, a signature, a breakpoint or a watchpoint cannot. A project holds those
decisions and nothing derived (no function bodies, no graphs, no caches), as a
small plain-JSON file (`<binary>.fission.json`, `PROJECT_SUFFIX`) that stays
readable, diffable and small enough to commit next to the sample.

## What it owns

- **`Project`**: the decisions (names, comments, signatures, breakpoints,
  watchpoints) and `Project::apply`, which puts them onto a `LoadedBinary`. A
  project names its binary by content hash; applying it to a different file is
  refused rather than guessed (`ProjectApplyReport`, `ProjectError`).
- **History** (`src/history.rs`): recorded edits as `Revision`s, with
  `Project::undo` / `Project::redo` that preflight every touched decision.
- **Storage** (`src/storage.rs`): reading with bounds (`ProjectLimits`,
  `MAX_PROJECT_BYTES`) and schema validation, and writing by atomic replacement.
  Checked commits (`ProjectLock`, `Project::commit_edit`,
  `Project::write_if_revision`) are compare-and-swap between cooperating
  writers; `write_unconditional` replaces when asked to. Crash recovery:
  `inspect_recovery`, `recover_abandoned_temps`, `remove_stale_lock`.
- **Schema**: `SCHEMA_VERSION` (2). Schema 1 files are read as a baseline with
  empty history and upgraded on the first recorded edit. The user-facing
  storage and compatibility rules are in `docs/CLI.md` ("Storage and
  compatibility").

## Who uses it

`fission-cli`: loading a binary applies its project, `db` edits and inspects
it, and the debug session and the embed seam (`fission-wasm`) read and write
it.

## Testing

```bash
cargo nextest run -p fission-project
```

Unit tests sit beside the code in `src/lib.rs`, `src/history.rs` and
`src/storage.rs`. `tests/boundary/` holds the boundary tests, one test binary
(`main.rs`) with a module per concern:

- `deserialization_hardening`: oversized files, deeply nested or duplicate-key
  JSON, invalid schema fields and an invalid project refused without touching
  the binary (#1174);
- `commit_durability_recovery`: injected commit failures, a crashed writer's
  abandoned locks and truncated staging files, and bounded recovery inspection
  (#1282). It checks process-crash recovery of atomic replacement, not
  survival of a power loss.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-project`, `cargo check` |
| L1 | unit tests in `src/`; `tests/boundary/` |
| L2 | none yet |
| L3 | the reader parses untrusted JSON under `ProjectLimits`; no fuzz target yet, no `unsafe` |
| L4 | `fission_cli db` and project application through the CLI |
