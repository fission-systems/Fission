# fission-fuzz

Coverage-guided fuzzing inside Fission's emulator. Every guest instruction
runs in `fission-emulator`'s p-code interpreter; nothing fuzzed is ever
executed on the host. Design: `docs/proposals/2026-12-04-fission-fuzz.md`;
the Windows snapshot harness:
`docs/proposals/2026-12-04-snapshot-fuzzing-closed-source-windows.md`.

The crate sits on the dynamic side of the workspace. It depends on
`fission-emulator`, `fission-loader` and `fission-sleigh` only, never on the
decompiler or the static-analysis crates; the static side reaches it only
through artifacts (a corpus directory, a report, a dictionary file).

## What it owns

| Module | Owns |
|---|---|
| `engine` | The fuzzing loop (pick, mutate, execute, keep inputs that found new edges), `FuzzConfig`, `FuzzReport` and its `REPORT_SCHEMA`; the entry points `fuzz`, `fuzz_snapshot`, `fuzz_minidump` |
| `harness` | Where an input goes (standard input or a named file for a whole program, or a buffer argument to one called function) and one execution of the guest with it; `FuzzTarget`, `HarnessSpec`, `CrashKind` and the crash signature |
| `coverage` | Edge coverage from the emulator's per-block observer hook |
| `mutate` | Byte-level and dictionary mutations, stacked havoc-style |
| `minimize` | Crash minimization to the smallest input with the same signature (kind and PC) |
| `rng` | The only randomness source: seeded xoshiro256** through SplitMix64 |
| `winpe` | A PE32 image mapped as the Windows loader maps it (sections, relocations, imports, exports) |
| `winsnap` | Fuzzing a closed-source Windows parser from a process snapshot (`FSNP`), including run-time DLL loading |
| `minidump` | A user-mode Windows minidump as the starting point of a snapshot run |

Every budget is counted in executions and guest instructions, never in
wall-clock time, so the same seed, inputs and budgets give the same corpus,
crashes and report on any machine.

## Who uses it

- `fission-cli`: the `fuzz` command (`crates/fission-cli/src/cli/oneshot/fuzz.rs`).
- `fission-cli`'s integration tests and `scripts/ci/check_contract_schemas.py`
  read this crate's fixtures (`fixtures/planted_x64.elf`,
  `fixtures/hle_miss_x64.elf`, `fixtures/winsnap_fixture.snap`).

## Fixtures

`fixtures/` holds binaries built from the sources in `fixtures/src/`, never
third-party binaries:

- `planted.c` (built by `fixtures/src/build.sh`) for ELF x86-64, x86-32 and
  AArch64 and PE x86-64 and x86-32, plus `planted_file_x64.exe`, which reads
  its input from a file.
- `gated.c` (whole-word magics and a checksum) and `hle_miss.S` (a call into
  an import no HLE models).
- `winsnap_*.c` (built by `fixtures/src/build_winsnap.sh`): the snapshot
  fixture DLL and its `.snap`, and the host, runtime and plugin images the
  run-time DLL loading tests use.
- `snapimg.c` is not built here: it is the Windows tool that captures a real
  32-bit process just before it parses its input and writes the `FSNP` v1
  file the `winsnap` harness restores (build and usage in its header;
  `examples/mksnap.rs` writes the same format without a Windows machine).

## Examples

- `exec_cost`: per-execution cost on the planted fixture, by phase, as JSON.
- `mksnap`: lay a PE32 DLL out as an `FSNP` snapshot without a Windows
  machine (`build_winsnap.sh` uses it).
- `winsnap`: replay, bench or fuzz a Windows process snapshot.

## Testing

```bash
cargo nextest run -p fission-fuzz
```

Unit tests that need private items stay in `src/`. The integration tests are
one binary, `tests/integration/main.rs`, with a module per concern:

| Module | Checks |
|---|---|
| `planted` | The acceptance tests: the planted bug is found and its minimized input crashes on replay on every fixture target; the same seed gives the same corpus and crashes |
| `gated` | The input-to-state (cmp-log) stage against whole-word magics that edge coverage alone cannot climb |
| `hle_miss` | A run that called an unmodelled function is not reported as evidence about the target |
| `pe_file` | `--file` input on a PE, through the Windows HLE's file handles |
| `winsnap` | The snapshot harness on the from-source DLL fixture |
| `winsnap_dynamic` | `LoadLibraryA` and `GetProcAddress` (by name and ordinal) from a restored process |
| `winsnap_minidump` | Starting the snapshot harness from minidumps in the layouts the real tools write |
| `invariants::dependency_boundary` | The crate reaches no decompiler or static-analysis crate, read from the manifests |

`tests/common/` builds the restorable Windows process the snapshot tests
share; it reads PE headers on its own so the harness's PE code is checked
against an independent reading.

## Verification obligations

| Level | Obligation |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-fuzz`, `cargo check`; `#![forbid(unsafe_code)]` |
| L1 | Unit tests in `src/` and the integration binary above; expected crash sites and numbers come from the fixture sources and their disassembly, not from the emulator |
| L2 | `examples/exec_cost.rs` reports per-execution cost by phase; a standalone `benches/` target is not written yet |
| L3 | Not applicable as a fuzz target of its own: the crate is the fuzzer, and its runs are deterministic for a seed and budget |
| L4 | `fission_cli fuzz` end to end in fission-cli's `fuzz_cli` and `fuzz_snapshot_cli` tests, and the report's JSON contract (`scripts/ci/check_contract_schemas.py`) |
