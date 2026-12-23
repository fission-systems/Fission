# fission-resources

The resource files compiled into `fission_cli` ([ADR 0022](../../docs/adr/0022-one-binary-embedded-resources.md)).
The default pipeline needs them on every run, so they travel inside the
binary instead of beside it. A bundle on disk (`--resource-root`, an installed
bundle) still takes precedence; callers resolve that first and come here for
what it does not have.

## What it owns

- `data/`: the embedded files. `data/signatures/` holds the type libraries
  (`typeinfo/`), ordinal tables (`ordinals/`), Detect It Easy signatures
  (`die/`) and function-start patterns (`patterns/`); `data/ghidra-data/`
  holds the Ghidra data files the loader and analysis read (no-return lists,
  symbol hints, `.opinion` files); `data/licenses/` holds the licences and
  provenance of what is embedded.
- `build.rs`: generates the table of every file under `data/`, each compiled
  in with `include_bytes!`, sorted by path so lookup can binary-search and the
  binary does not depend on the order the filesystem lists entries in.
- The lookup API, with paths relative to the bundle root and `/`-separated
  (e.g. `signatures/ordinals/ordinals.fpk`):
  - `get(path)`: the bytes of one file;
  - `entry(path)`: the stored path and bytes;
  - `files_under(dir)`: every file at or below a directory;
  - `all()`: the whole table.

`data/` is production data, not test input, so it does not move to
`fixtures/` under ADR 0029. The FID packs are not here: they are an optional
install (`scripts/install-resources.sh fid`).

## Who uses it

`fission-core`'s resource resolution (`PathConfig` / `resource_roots`), which
every other crate reaches resources through. Nothing else should depend on
this crate directly.

## Testing

```bash
cargo nextest run -p fission-resources
```

The unit tests in `src/lib.rs` check that the table is sorted and finds what
it holds, that the function-start patterns are embedded, and that
`files_under` lists exactly one directory and what is below it.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-resources`, `cargo check` |
| L1 | unit tests in `src/lib.rs`; `fission-core`'s resource tests |
| L2 | none yet |
| L3 | not applicable: no parsing, no `unsafe` |
| L4 | `fission_cli resources status --json` in the release smoke (`cd.yml`) |
