# Debugger Crate Split (ADR 0041, Phase 1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the Linux, macOS and Windows live debuggers and rr out of `fission-dynamic` into a new `fission-debug-native` crate, with no behaviour change.

**Architecture:** First invert the three places where portable code constructs or names the OS layer (session builder, timeline, memory manager), while everything is still in one crate. Then `git mv` the OS code into the new crate, which depends on `fission-dynamic`; the CLI constructs the backend and hands it to the session.

**Tech Stack:** Rust 2024, cargo nextest, GitHub Actions; `nix`, `libc`, `windows` move with the code. No new third-party dependency.

**Spec:** [`docs/adr/0041-native-debugger-provider.md`](../../adr/0041-native-debugger-provider.md), section 5, Phase 1.

## Global Constraints

- `fission_cli debug` keeps its flags, JSON output, error codes, exit codes and capability report.
- `debug capabilities --json` is byte-identical on Linux, macOS and Windows before and after.
- `fission-dynamic` ends with no direct dependency on `nix`, `libc` or `windows` and no `unsafe` outside tests; it never depends on `fission-debug-native`.
- Moves are `git mv`; a moved test keeps its body and assertions, and each PR states test counts before and after.
- New crate follows ADR 0029 (README, `tests/`, `benches/`, `examples/`, `[lints] workspace = true`), version `1.2.0`.
- Branch from `main`; update by merging `origin/main`; never rebase or force-push.
- English in the repository. FreshBench line in each PR: "FreshBench: not measured, no M2 corpus frozen yet".
- One heavy cargo job at a time on the Mac.

## Review Focus

- A CI command that selects zero tests after the move passes quietly. Every moved command carries `--no-tests=fail` (Task 5).
- `fission_cli --no-default-features` must not compile the OS debugger (Task 4, `cli_alt` suite).
- A Windows build without `windows_native_debugger` must still report `build_feature_disabled` (Task 4, moved capability test).
- wasm, script and every other non-CLI crate must not reach the OS debugger (Task 4, boundary test).
- One-shot commands must still detach when the session drops (Task 6, live suites on three OSes).

## Pull requests

| PR | Tasks | Branch | Base |
|---|---|---|---|
| 1 | 1–3 | `refactor/debugger-session-injection` | `main` |
| 2 | 4–6 | `refactor/debug-native-crate` | PR 1's branch until it merges |

---

### Task 1: The timeline holds any replayer

**Files:**
- Modify: `crates/fission-dynamic/src/debug/timeline.rs`, `crates/fission-dynamic/src/debug/mod.rs`
- Test: `crates/fission-dynamic/src/debug/timeline.rs` (`mod tests`)

**Interfaces:**
- Produces: `Timeline::new_replay(replay: Box<dyn TimeTravelDebugger>) -> Timeline`, compiled on every host. Replaces `new_rr`. `DebugSessionBuilder::with_rr` is removed: it has no caller.

- [ ] **Step 1: Record the baseline** — `cargo nextest list -p fission-dynamic --features interactive_runtime` on the unchanged branch; keep the count for the PR.

- [ ] **Step 2: Write the failing test.** A `ScriptedReplay` in the test module implements `TimeTravelDebugger + TtdBackend` over a `Vec<ExecutionSnapshot>` with steps 0, 1, 2.

```rust
#[test]
fn a_replay_timeline_navigates_through_its_replayer() {
    let mut timeline = Timeline::new_replay(Box::new(ScriptedReplay::with_steps(&[0, 1, 2])));
    assert!(timeline.is_replay_mode());
    assert_eq!(timeline.snapshot_count(), 3);
    assert_eq!(timeline.step_range(), Some((0, 2)));
    assert_eq!(position(timeline.seek_to(2)), 2);
    assert_eq!(position(timeline.rewind(1)), 1);
    assert_eq!(position(timeline.forward(1)), 2);
}
```

- [ ] **Step 3: Run it** — `cargo nextest run -p fission-dynamic a_replay_timeline`. Expected: does not compile, no `new_replay`.
- [ ] **Step 4: Implement.** `Backend::Replay(Box<dyn TimeTravelDebugger>)` without `cfg(target_os = "linux")`; write `Debug` for `Backend` by hand. Remove the builder's `rr` field and `with_rr`.
- [ ] **Step 5: Run it** — same command, PASS; then `cargo nextest run -p fission-dynamic --features interactive_runtime`.
- [ ] **Step 6: Commit** — `refactor(dynamic): let the timeline hold any replayer`.

### Task 2: A memory manager has no process until it is given one

**Files:**
- Modify: `crates/fission-dynamic/src/debug/memory.rs`, `crates/fission-dynamic/src/debug/platform/mod.rs`
- Test: `crates/fission-dynamic/tests/integration/forensic_memory_evidence.rs`

**Interfaces:**
- Produces: `MemoryManager<M: PlatformMemory = NoProcessMemory>`. `MemoryManager::new()` and `new_platform_memory()` are removed; callers use `MemoryManager::with_backend(..)`.

- [ ] **Step 1: Write the failing test**

```rust
#[test]
fn the_default_memory_manager_has_no_process() {
    let mut memory: MemoryManager = MemoryManager::default();
    assert!(matches!(
        memory.open_process(std::process::id()),
        Err(MemoryError::NoProcess)
    ));
}
```

- [ ] **Step 2: Run it** — `cargo nextest run -p fission-dynamic --features interactive_runtime default_memory_manager`. Expected on macOS: FAIL, the host backend opens the process.
- [ ] **Step 3: Implement** the new default. The macOS self-process test in `memory.rs` switches to `MemoryManager::with_backend(MacOSMemory::new())`, body otherwise unchanged.
- [ ] **Step 4: Run it** — the full feature suite, PASS.
- [ ] **Step 5: Commit** — `refactor(dynamic): default the memory manager to no process`.

### Task 3: The session is given its backend

**Files:**
- Modify: `crates/fission-dynamic/src/debug/mod.rs`, `crates/fission-cli/src/cli/oneshot/debug.rs`, `crates/fission-cli/src/cli/oneshot/debug_session.rs`
- Test: `crates/fission-dynamic/src/debug/mod.rs` (`mod tests`)

**Interfaces:**
- Produces: `DebugSession::emulator() -> DebugSessionBuilder` and `DebugSession::with_backend(backend: Box<dyn ExecutionBackend>) -> DebugSessionBuilder`. `new()` and `with_emulator()` are removed. `DebugSession` is gated on `interactive_runtime` only.
- Produces (CLI): `pub(super) fn native_session_builder() -> DebugSessionBuilder` in `debug_session.rs`, the one place that names `PlatformDebugger`.

- [ ] **Step 1: Write the failing test**

```rust
#[test]
fn a_session_drives_the_backend_it_was_given() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-emulator/fixtures/x64_concolic_branch_sys.elf");
    let mut session = DebugSession::with_backend(Box::new(crate::debug::EmulatorBackend::new()))
        .with_timeline()
        .build();
    session.launch(fixture.to_str().expect("fixture path"), &[]).expect("launch");
    session.debugger.single_step().expect("step");
    let timeline = session.timeline.expect("timeline");
    assert_eq!(timeline.lock().unwrap().snapshot_count(), 1);
}
```

- [ ] **Step 2: Run it** — `cargo nextest run -p fission-dynamic --features interactive_runtime a_session_drives`. Expected: does not compile.
- [ ] **Step 3: Implement** the two constructors and update the CLI's four construction sites. The emulator-only settings stay on the builder and are ignored by a given backend, as they are by the native one today.
- [ ] **Step 4: Run** — the feature suite, then `cargo nextest run -p fission-cli -E 'test(debug)'`, PASS.
- [ ] **Step 5: Lint** — `cargo fmt --all --check` and `cargo clippy -p fission-dynamic -p fission-cli --all-targets --locked -- -D warnings -A clippy::style -A clippy::complexity`.
- [ ] **Step 6: Commit and open PR 1** — `refactor(dynamic): give the debug session its backend`.

### Task 4: Move the OS code into `fission-debug-native`

**Files:**
- Create: the crate with `cargo xtask new crate fission-debug-native --description "Live ptrace, Mach and Win32 debuggers and rr replay for Fission"`, then `src/lib.rs`, `tests/integration/main.rs`, `tests/integration/capabilities.rs`, `tests/integration/session.rs`, `tests/integration/macos_memory.rs`, `benches/throughput.rs`, `examples/basic.rs`, `README.md`
- Move (`git mv`), from `crates/fission-dynamic/`:
  - `src/debug/platform/{linux,macos,windows}/` → `src/{linux,macos,windows}/`
  - `src/debug/platform/{linux_host,proc_identity}.rs` → `src/`
  - `src/debug/rr/` → `src/rr/`
  - `tests/compatibility/` → `tests/compatibility/`
- Modify: `crates/fission-dynamic/{Cargo.toml,src/lib.rs,src/debug/mod.rs,src/debug/isa.rs,src/debug/platform/mod.rs}`, `crates/fission-cli/{Cargo.toml,src/cli/oneshot/debug_session.rs}`
- Test: `crates/fission-dynamic/tests/integration/dependency_boundary.rs`

**Interfaces:**
- Consumes: `DebugSession::with_backend`, `Timeline::new_replay`, `MemoryManager::with_backend`.
- Produces: `fission_debug_native::{PlatformDebugger, PlatformMemoryImpl, enumerate_processes}` on Linux, Android, macOS and Windows; modules `linux`, `macos`, `windows`, `rr`; feature `windows_native_debugger` (off by default).
- Produces (dynamic): `debug::platform::{trap, windows_layout, mach_layout}`, `debug::isa` and `debug::memory::checked_transfer_len` become `pub`, each module documented "shared with `fission-debug-native`; not a stable API". `debug::{PlatformDebugger, enumerate_processes, windows, linux, macos, rr}` no longer exist.

- [ ] **Step 1: Write the failing boundary tests**

```rust
const OS_DEBUGGER_DEPENDENCIES: &[&str] = &["libc", "mach2", "nix", "windows", "windows-sys"];

#[test]
fn fission_dynamic_declares_no_os_debugger_dependency() {
    let declared = declared_dependencies("fission-dynamic"); // normal, build and target tables
    let found: Vec<_> = OS_DEBUGGER_DEPENDENCIES.iter().filter(|d| declared.contains(**d)).collect();
    assert!(found.is_empty(), "OS debugger dependencies: {found:?}");
}

#[test]
fn only_the_cli_reaches_fission_debug_native() {
    let graph = workspace_graph();
    assert!(graph.contains_key("fission-debug-native"));
    let offenders: Vec<_> = graph
        .keys()
        .filter(|name| !["fission-cli", "fission-debug-native"].contains(&name.as_str()))
        .filter(|name| reachable(&graph, name).contains("fission-debug-native"))
        .collect();
    assert!(offenders.is_empty(), "{offenders:?}");
}
```

- [ ] **Step 2: Run them** — `cargo nextest run -p fission-dynamic dependency_boundary`. Expected: both FAIL (`libc`, `nix`, `windows` declared; no such crate).
- [ ] **Step 3: Scaffold, move and rewire.** `crate::debug::…` becomes `fission_dynamic::debug::…`. `interactive_runtime` in `fission-dynamic` becomes `["dep:tracing"]`; its `windows_native_debugger` feature goes, with the `cfg_attr` lines that name it. CLI: `debugger` adds `dep:fission-debug-native`; `windows_native_debugger = ["debugger", "fission-debug-native/windows_native_debugger"]`.
- [ ] **Step 4: Split the tests.** The Linux, macOS and Windows tests in `tests/integration/debug_capabilities.rs` move to the new crate's `capabilities.rs`; the emulator one stays. The native half of `with_timeline_exposes_a_recording_session_timeline` moves to `session.rs`, the macOS self-process memory test to `macos_memory.rs`.
- [ ] **Step 5: Forbid unsafe** — add `#![cfg_attr(not(test), forbid(unsafe_code))]` to `fission-dynamic/src/lib.rs`. Check once that a temporary `unsafe {}` block fails the build, then remove it.
- [ ] **Step 6: Run** — `cargo nextest run -p fission-dynamic -p fission-debug-native --features fission-dynamic/interactive_runtime`, `scripts/ci/feature_suite.sh cli_alt`, `scripts/ci/feature_suite.sh script_emulator`, `cargo check -p fission-wasm`, clippy on the three crates, `python3 scripts/check/crate_layout.py --crate fission-debug-native`. All pass; test count equals Task 1's baseline plus the tests added.
- [ ] **Step 7: Commit** — `refactor(dynamic)!: move the live debuggers into fission-debug-native`.

### Task 5: CI and scripts follow the move

**Files:**
- Modify: `scripts/ci/change_plan.py`, `scripts/ci/split_packages.py` (`WITH_CLI`), `.github/workflows/{ci.yml,ci-heavy.yml,reusable-premerge.yml}`, `scripts/macos/run-live-debugger-tests.sh`, `scripts/audit/compile_surface.sh`
- Test: `scripts/ci/test_change_plan.py`

- [ ] **Step 1: Write the failing case** — add `("crates/fission-debug-native/src/linux/debugger.rs", "run_platform_debugger")` to the table that already holds the `macos_live.rs` row.
- [ ] **Step 2: Run** — `python3 -m unittest discover -s scripts/ci -p 'test_change_plan.py'`. Expected: FAIL.
- [ ] **Step 3: Implement.** Add the path to `DEBUGGER`; point every live-debugger command at `-p fission-debug-native` (with `--no-tests=fail`); add the crate to the Windows clippy list and the debugger build lane next to `fission-dynamic`; `ci-heavy.yml` keeps running both crates' tests on Windows.
- [ ] **Step 4: Run** — `python3 -m unittest discover -s scripts/ci -p 'test_*.py'`, `cargo nextest run -p xtask`, `python3 scripts/check/ci_hygiene.py`, and `actionlint` if installed. All pass.
- [ ] **Step 5: Commit** — `ci: run the live debugger lanes from fission-debug-native`.

### Task 6: Documents, formal lock and cross-platform proof

**Files:**
- Modify: `crates/fission-dynamic/README.md`, `crates/fission-cli/README.md`, `docs/PROJECT_MAP.md`, `docs/CI_RELEASE_GATES.md`, `docs/CLI.md`, `formal/registry/review.json`

- [ ] **Step 1: Update the documents** that name the moved code or the moved feature.
- [ ] **Step 2: Relock the formal review** — `python3 formal/registry/check.py --candidate target/proposed.json`; only the source digest may differ (the Cargo manifest and lock changed); update the lock and re-run.
- [ ] **Step 3: Compare the capability report on three OSes** — for each of `linux`, `macos`, `windows`, on `origin/main` and on the branch: `cargo xtask remote --os <os> run --locked -p fission-cli -- debug capabilities --json`. Expected: identical JSON per OS.
- [ ] **Step 4: Preflight** — `python3 scripts/check/doc_drift.py` and `cargo xtask preflight --fast`.
- [ ] **Step 5: Commit, push and open PR 2** with test counts, the three comparisons and what was not checked.
- [ ] **Step 6: Watch CI** — the `platform-debugger` lane must run and pass on all three OSes.
