# ADR 0024: Fission Studio is a browser workbench over fission-wasm

**Status:** Accepted
**Last verified:** 2026-12-16
**Related:** [ADR 0001](0001-cli-first-external-surface.md) (the CLI is the
primary surface), [ADR 0010](0010-typed-program-metadata-substrate.md) (one
owner for program metadata), [ADR 0021](0021-dir-is-a-verification-tool.md)
(`verify` is the correctness target), `crates/fission-wasm/README.md`,
`web/studio/README.md`

## Context

`AGENTS.md` and the README say Fission has no GUI "by design". That rule was
written when the native desktop app (Dioxus, then Tauri) and the TUI were
removed (ADR 0001, update of 2026-11-21): two native front ends had their own
state and drifted from the CLI.

`web/studio/` started as a static page over the `fission-wasm` module that
showed `list`, `decomp` and `verify` for a dropped file, and its README called
it "a demo, not a product GUI". On 2026-12-05 the owner asked for more: the
emulator and `verify` as working panes, work on an analysis project, and
patching, and clarified that the no-GUI rule means the native desktop GUI. A
browser UI over the wasm module is in scope.

## Decision

- **The no-GUI rule is about native front ends.** There is no native desktop
  GUI and no TUI. A static browser page over `fission-wasm` is allowed, and
  Fission Studio (`web/studio/`, studio.fission-systems.dev) is that page: a
  workbench, not only a demo.
- **The CLI and its JSON contract stay the primary surface** (ADR 0001
  stands). Studio is a client of the module, and every module op answers with
  the payload of a `fission_cli … --json` command, built by the function that
  command prints with. A capability reaches Studio by becoming a CLI command
  or payload first.
- **No analysis in the page.** JavaScript lays out answers and assembles
  requests. Offsets, refusals, project edits and the undo journal come from
  the Rust code the CLI runs: `patch` uses `patch.rs`'s planning
  (`plan_patch`), `db.*` uses `fission_cli db`'s edit function, and a project
  file is read with `Project::from_json_bytes`, which makes the checks
  `Project::read` makes.
- **One project format.** The analysis project is the `.fission.json` file
  `fission_cli db` writes (`fission-project`), unchanged. It stays bound to
  the binary as loaded, before any patch, so a project exported from Studio
  opens with `fission_cli db` on the original file. A patch changes bytes in
  place and never moves an address, so the decisions are put on the patched
  program too. Patches are not decisions and the project schema does not hold
  them: Studio saves them beside the project in a small bundle
  (`web/studio/README.md`) that names the original file's SHA-256.
- **Static and private.** No server, no account, no upload: the file stays in
  the tab, and the page's Content-Security-Policy (`default-src 'self'`) stays.

## Consequences

- The no-GUI line in `AGENTS.md` now says "native", and the wasm and Studio
  READMEs describe Studio as a browser workbench.
- New module ops (`patch`, `patches`, `unpatch`, `reset`, `export`, `db.*`)
  are tested natively (`crates/fission-wasm/tests/integration.rs`,
  `embed::tests`) and under node against the wasm build
  (`tests/node/smoke.mjs`).
- Studio does what the CLI does, on one file at a time, single-threaded, with
  the module's limits (`crates/fission-wasm/README.md`, "Limits"). A feature
  that needs a host (live debugging, FID packs, a project beside the binary's
  path) stays CLI-only.

## Update (2026-12-16): Studio is a whole-program emulator debugger

Studio's emulator pane is to become a debugger for a whole x86/x86-64 program
(design: `docs/superpowers/specs/2026-12-16-studio-debugger-design.md`). The
decisions above hold; this records what they cover.

- **Same rule, new ops.** A visitor runs the program from its entry point with
  chosen arguments and standard input. The module's `emu.*` ops (`backtrace`,
  `output`, `maps`, `reverse_continue`, memory watchpoints, `step_out`,
  `read_mem` with `partial`) answer the objects `fission_cli debug --emulator
  session` prints, built by `fission_dynamic::debug::session_json`. The
  capability reached Studio as a CLI command first; a test in `fission-cli`
  compares the module's answer with the command's `--json`.
- **Strict HLE in debug sessions.** A debug session runs with strict libc
  emulation: a call to a function with no stub stops the session with
  `unimplemented:<name>` at the guest `call` instead of returning 0, so a
  made-up value is never debugged as the program's own. This applies to
  debug sessions (CLI and module); other users of the emulator keep their
  policy.
- **The "stays CLI-only" line is narrowed.** Live debugging of an OS process
  (ptrace, Win32, Mach) stays CLI-only. Debugging in Fission's own emulator is
  not live OS debugging, and is in scope for the page.
- **Scope of the claim.** x86-64 Linux is the tested debugger configuration;
  other architectures and formats run on the same code but are experimental.
  The page's debugger interface is pending the GUI overhaul; until then the
  ops are reachable through the module and the CLI.
