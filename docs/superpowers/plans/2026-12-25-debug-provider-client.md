# debug/1 Provider Client Implementation Plan (ADR 0041 Phase 2B)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `fission_cli debug --provider <id|manifest> --provider-target <json>` drives a third-party `debug/1` provider for `capabilities` and `session`.

**Architecture:** A new crate `fission-provider` is the host side of the protocol: manifest, spawn, `hello`, caps, timeouts, cancellation, shutdown, provenance. `fission-dynamic` gains a `provider` feature with an `ExecutionBackend` over `debug/1`. `fission-cli` adds the two flags, two error codes and provenance.

**Tech Stack:** Rust std only (threads and channels, no async), `serde`, `serde_json`, `fission-util` (SHA-256, directories), `fission-plugin-protocol` as a git dependency.

**Spec:** `docs/adr/0041-native-debugger-provider.md` (Phase 2), and in `fission-systems/fission-plugin-api` at `02e4c86785431ec6474162b7e86670b9bc69bcf2`: `docs/rfcs/0001-general-extension-protocol.md` §5, §6, §10 and `docs/namespaces/debug.md`.

## Global Constraints

- `fission-plugin-protocol = { git = "https://github.com/fission-systems/fission-plugin-api", rev = "02e4c86785431ec6474162b7e86670b9bc69bcf2" }`, listed in `deny.toml` `allow-git`.
- No new third-party production dependency.
- `fission-provider` is `#![forbid(unsafe_code)]` and follows ADR 0029 (`README.md`, purpose-named tests, no empty directories).
- Third-party providers start only when `--provider` names them; only `debug capabilities` and `debug session` accept it; no launch through a third-party provider.
- `provider_unavailable`: manifest missing or invalid, digest mismatch, handshake failed. `provider_failed`: crash, timeout, protocol violation, cap. A failed target operation keeps today's error code.
- Defaults: handshake 5 s, request 10 s (manifest `limits.request_timeout_ms`, ceiling 600 s), cancel grace 1 s, shutdown grace 2 s, frames 1 MiB (ceiling 16 MiB), 256 MiB received per session, 1000 notifications per second, stderr ring 64 KiB.
- Everything in the repository is written in English.
- Native and emulator behaviour and JSON do not change.

## Review Focus

- A provider that answers `$/shutdown` never, or ignores stdin closing: the CLI still exits (kill after the grace). Task 2.
- A manifest with a misspelled key such as `sha265`: refused, never silently unpinned. Task 1.
- A provider that prints log noise on stdout: `provider_failed` with the offending text, not a hang. Task 2.
- `--provider` with a one-shot subcommand, `--emulator`, `--target`, `--attach` or a binary path: a usage error before anything starts. Task 4.
- A session that ends with the target still attached (failed command, end of stdin): detach is attempted and a failure is reported, never skipped. Task 4.

## Pull requests

PR A (`feat/provider-runner`): Tasks 1–2. PR B (`feat/debug-provider-client`, stacked on A): Tasks 3–5. Neither is merged without the owner's yes.

---

### Task 1: `fission-provider` manifest

**Files:**
- Create: `crates/fission-provider/{Cargo.toml,README.md}`, `src/{lib.rs,error.rs,manifest.rs}`, `tests/integration.rs`
- Modify: `Cargo.toml` (member, workspace dependency), `deny.toml`, `docs/PROJECT_MAP.md`, `Cargo.lock`

**Interfaces — produces:**

```rust
pub enum ErrorClass { Unavailable, Failed }
pub struct ProviderError { pub provider: String, pub class: ErrorClass, pub code: String, pub message: String, pub stderr_tail: String } // Display + std::error::Error
pub struct Manifest { pub id: String, pub version: String, pub protocol: Vec<u32>, pub exec: Exec, pub sha256: Option<String>, pub namespaces: Vec<ManifestNamespace>, pub permissions: Permissions, pub limits: ManifestLimits }
impl Manifest {
    pub fn resolve(selector: &str, providers_dir: Option<&Path>) -> Result<Manifest, ProviderError>;
    pub fn load(path: &Path) -> Result<Manifest, ProviderError>;
    pub fn verify_executable(&self) -> Result<String, ProviderError>; // lowercase hex SHA-256
}
```

A selector containing a path separator or ending in `.json` is a path; otherwise it is an id matching `[a-z0-9][a-z0-9._-]*`, read from `<providers_dir>/<id>.json`, whose `id` must equal it. Every struct has `deny_unknown_fields`. Validation: non-empty `id`; `protocol` contains 1; `exec.path` absolute; `namespaces` non-empty; `sha256`, when present, 64 hex digits. All errors are `Unavailable`.

- [ ] **Step 1: Write the failing tests** in `tests/integration.rs`: `a_manifest_is_read_by_id_from_the_providers_directory`, `a_manifest_is_read_by_path`, `an_id_cannot_leave_the_providers_directory` (`"../x"`), `a_misspelled_key_is_refused` (`sha265`, message names the key), `a_relative_executable_is_refused`, `a_digest_mismatch_is_unavailable`, `the_digest_of_the_executable_is_reported` (value equals SHA-256 of the bytes written).
- [ ] **Step 2: Run** `cargo test -p fission-provider` — Expected: FAIL to compile (`Manifest` not found).
- [ ] **Step 3: Implement** `error.rs`, `manifest.rs`.
- [ ] **Step 4: Run** `cargo test -p fission-provider` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(provider): read and verify provider manifests`

### Task 2: `fission-provider` session

**Files:**
- Create: `src/{session.rs,framing.rs,provenance.rs}`, `src/bin/fission-provider-stub.rs` (`required-features = ["test-provider"]`), `tests/boundary.rs`
- Modify: `Cargo.toml` (feature `test-provider`, self dev-dependency enabling it), `src/lib.rs`, `tests/integration.rs`

**Interfaces — consumes** Task 1. **Produces:**

```rust
pub struct Timeouts { pub handshake: Duration, pub request: Option<Duration>, pub cancel_grace: Duration, pub shutdown_grace: Duration } // Default per Global Constraints
pub struct LaunchOptions { pub cache_dir: PathBuf, pub peer_version: String, pub wants: Vec<NamespaceRef>, pub timeouts: Timeouts }
pub enum CallError { Remote(fission_plugin_protocol::Error), Broken(ProviderError) }
impl Session {
    pub fn start(manifest: &Manifest, options: &LaunchOptions) -> Result<Session, ProviderError>;
    pub fn namespace(&self, name: &str, version: u32) -> Option<&NamespaceInfo>;
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, CallError>;
    pub fn next_notification(&mut self, timeout: Duration) -> Result<Option<Notification>, ProviderError>;
    pub fn shutdown(&mut self) -> Result<(), CallError>; // idempotent; Drop kills what is left
    pub fn provenance(&self) -> Provenance;
}
#[derive(Serialize)] pub struct Provenance { pub provider: String, pub version: String /* hello peer.version */, pub sha256: String, pub pinned: bool, pub confinement: Confinement, pub notifications_dropped: u64 }
#[derive(Serialize)] pub struct Confinement { pub network: &'static str, pub filesystem: &'static str, pub processes: &'static str, pub environment: &'static str } // "unconfined" ×3, "enforced"
```

Spawn: environment cleared, then the manifest's `env` names that are set, plus `PROVIDER_CACHE` (`<cache_dir>/<id>`) and `PROVIDER_SCRATCH`; working directory a new scratch directory removed on drop; own process group (`process_group(0)` / `CREATE_NEW_PROCESS_GROUP`) so Ctrl+C reaches only Fission and the provider sees end of input. One reader thread (bounded channel, frame and total caps), one writer thread, one stderr thread. A request past its deadline: `$/cancel`, wait `cancel_grace`; an answer keeps the session (`cancelled` becomes `Broken(timeout)` without killing), silence kills. A response with another id, a non-JSON line or another version is a violation and kills. A request from the provider is answered `unsupported`. Once broken, every call returns `Broken` with code `transport`.

Stub provider: `fission-provider-stub <mode>`; modes `ok`, `crash`, `hang`, `answer-cancel`, `oversized`, `noise`, `v0`, `other-namespace`, `silent-hello`, `environment`, `invalid-params`, `ignore-shutdown`.

- [ ] **Step 1: Write the failing tests.** `tests/integration.rs`: `a_session_starts_calls_and_shuts_down`, `the_environment_holds_only_the_allowlist_and_the_provider_directories`, `provenance_records_the_digest_and_whether_it_was_pinned`. `tests/boundary.rs` (RFC §10): `an_oversized_frame_ends_the_session` (`resource_exhausted`), `a_hang_is_cancelled_then_killed` (`timeout`, then `transport`), `a_cancel_answered_in_time_keeps_the_session`, `a_crash_mid_request_carries_the_stderr_tail`, `a_v0_only_peer_is_refused` (`Unavailable`), `an_unknown_parameter_is_the_callees_error` (`Remote`, `invalid_params`, next call works), `namespaces_that_differ_from_the_manifest_are_refused`, `no_hello_in_time_is_unavailable`, `noise_on_stdout_is_a_violation`, `a_provider_that_ignores_shutdown_is_killed` (returns within the graces).
- [ ] **Step 2: Run** `cargo test -p fission-provider` — Expected: FAIL to compile (`Session` not found).
- [ ] **Step 3: Implement** the three modules and the stub.
- [ ] **Step 4: Run** `cargo test -p fission-provider && cargo clippy -p fission-provider --all-targets --features test-provider -- -D warnings` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(provider): run a provider with caps, deadlines and provenance`

### Task 3: `debug/1` adapter

**Files:**
- Create: `crates/fission-dynamic/src/debug/provider.rs`, `tests/integration/provider_transcripts.rs`, `fixtures/debug1/{session,errors}.jsonl` (copied from the pinned commit's `tests/transcripts/debug/`, with a `README.md` naming the commit)
- Modify: `crates/fission-dynamic/{Cargo.toml,src/debug/{mod.rs,types.rs,capabilities.rs,session_json.rs}}`, `tests/integration/main.rs`, `first_chance` constructors in `gdb_remote/backend.rs` and `fission-debug-native`

**Interfaces — consumes** Task 2. **Produces** (feature `provider`):

```rust
pub trait ProviderChannel: Send {
    fn namespace(&self) -> &NamespaceInfo;
    fn call(&mut self, method: &str, params: Value) -> Result<Value, CallError>;
    fn next_notification(&mut self, timeout: Duration) -> Result<Option<Notification>, ProviderError>;
    fn shutdown(&mut self) -> Result<(), CallError>;
}
impl ProviderChannel for fission_provider::Session
impl ProviderExecutionBackend {
    pub fn new(channel: Box<dyn ProviderChannel>) -> FissionResult<Self>; // refuses features.async_step and features.pull_events
    pub fn attach_target(&mut self, target: Value) -> FissionResult<()>;
    pub fn features(&self) -> &BTreeMap<String, Value>;
}
impl ExecutionBackend for ProviderExecutionBackend; // Drop detaches if attached, then shuts down
```

Type changes: `DebugBackendKind::Provider` (`"provider"`); `DebugEvent::Interrupted { thread_id }` (`"interrupted"` in `stop_reason_for_event` and `event_json`); `DebugEvent::Exception.first_chance: Option<bool>` (`Some` in every native backend, so their JSON is unchanged).

Decisions:
- Operations follow `methods` and `features`; nothing the adapter does not implement is reported. Implemented: what a session command reaches — attach, detach, continue, poll event, step, step over/out, software breakpoints, watchpoints (only when `breakpoint_kinds` lists `watch`), register read/write, memory read/write, module list (`debug.modules.list`, transforms unavailable), thread list/switch, stack peek (slots of 8, or 4 on 32-bit, above the stack pointer).
- `software` is refused locally only when `breakpoint_kinds` is present without it.
- Context ids: a number that fits `u32` is the thread id; anything else gets an id counting down from `u32::MAX`.
- `continue` leaves the state `Running`; the stop is taken from `debug.stopped` by `poll_event`, which answers `None` at once when nothing is pending and the target is stopped.
- A `timeout` answer to `debug.step` leaves the target `Running` and succeeds.
- Stop → event: `breakpoint`, `watchpoint` (address and size of the breakpoint the adapter set), `step`, `interrupt`, `signal`, `exception`; `exited` without `exit_code` and `detached` produce no event, only state and stop reason.
- Registers: names as the provider gives them; wider than 64 bits kept as bytes; `set_registers` writes only the changed ones.
- Reads and writes are chunked to `min(features.max_read, 65536)`; a short answer is an error.
- `CallError::Remote` becomes `FissionError::debug("<code>: <message>")`; `Broken` becomes `FissionError::Io(io::Error::other(ProviderError))`.

- [ ] **Step 1: Write the failing tests** in `provider_transcripts.rs` with a `ReplayChannel` that answers from a transcript: it takes the next line for the called method and fails unless every parameter sent is present in the transcript line with the same value. Tests: `the_third_party_session_transcript_replays` (attach → thread 4250, registers, write, read `4883ec28`, breakpoint id 1, step over, continue → breakpoint event, modules, remove, detach), `target_errors_keep_their_code_and_the_session_usable`, `a_step_timeout_leaves_the_target_running`, `capabilities_follow_the_advertised_methods` (`RemoteMemoryAllocate` unsupported, `StepOut` unsupported), `a_pulling_or_async_stepping_provider_is_refused`.
- [ ] **Step 2: Run** `cargo test -p fission-dynamic --features provider,interactive_runtime --test integration provider` — Expected: FAIL to compile.
- [ ] **Step 3: Implement** the adapter and the type changes.
- [ ] **Step 4: Run** `cargo test -p fission-dynamic --all-features` and `cargo test -p fission-debug-native` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(dynamic): drive a debug/1 provider as an execution backend`

### Task 4: CLI flags, errors and provenance

**Files:**
- Create: `crates/fission-cli/src/cli/oneshot/debug_provider.rs`, `tests/integration/debug_provider_cli.rs`
- Modify: `crates/fission-cli/{Cargo.toml,src/cli/args/debug.rs,src/cli/oneshot/{debug.rs,debug_session.rs,mod.rs},src/cli/contract/errors.rs,tests/integration/main.rs}`, the CLI debugger document under `docs/`

**Interfaces — consumes** Tasks 2 and 3. **Produces:** `DebugArgs { provider: Option<String>, provider_target: Option<String> }` (`--provider` conflicts with `--emulator` and `--target`; `--provider-target` requires `--provider`); `ERROR_CODES` entries `provider_unavailable` (`Environment`, not retryable) and `provider_failed` (`Failed`, retryable); `debug_provider::connect(selector: &str) -> Result<(ProviderExecutionBackend, Provenance)>` with manifests in `<config>/fission/providers/` and cache in `<fission cache>/providers/`.

Decisions:
- `session` needs `--provider-target`, a JSON object with a string `kind`; `capabilities` does not attach.
- Report: `"backend": "provider"`, `"provenance": {"providers": [...]}`, `"cleanup"`, `"pid"` from a `pid` target else `null`. `capabilities` also carries `"features"`. Interactive frames `session_started` and `session_ended` carry `provenance`.
- After a command that fails with `provider_failed` the session stops even with `--keep-going`, and the process fails with that error.
- `--record` warns and is ignored, as for gdb-remote.

- [ ] **Step 1: Write the failing tests** in `debug_provider_cli.rs`: `provider_flags_conflict_with_other_backends`, `a_one_shot_command_refuses_a_provider`, `a_session_needs_a_provider_target`, `attach_and_a_binary_path_are_refused`, `a_missing_manifest_is_provider_unavailable` (envelope code, exit 6); Unix only, with a `/bin/sh` provider: `a_session_reports_provenance_and_detaches`, `a_provider_that_dies_is_provider_failed`.
- [ ] **Step 2: Run** `cargo test -p fission-cli --test integration debug_provider` — Expected: FAIL (`unexpected argument '--provider'`).
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the same command, then `cargo test -p fission-cli --test integration debug` — Expected: PASS.
- [ ] **Step 5: Commit** `feat(cli): debug through a named provider`

### Task 5: Windows CI and documents

**Files:**
- Create: `crates/fission-cli/tests/compatibility/…` module or cases in `tests/compatibility.rs` for the WinDbg provider
- Modify: `.github/workflows/reusable-premerge.yml` (Windows job), `docs/adr/0041-native-debugger-provider.md` (Phase 2 state)

The job installs `fission-provider-windbg` from the pinned revision (`cargo install --git … --rev 02e4c86785431ec6474162b7e86670b9bc69bcf2 --locked`) and sets `FISSION_WINDBG_PROVIDER`. The test `windows_native_windbg_provider_session` (skips with a message when the variable is unset) starts a long-running child, writes a manifest (`env`: `SystemRoot`, `TEMP`, `TMP`), runs `debug --provider <manifest> --provider-target {"kind":"pid","pid":N} session -c step -c continue -c "event --timeout-ms 500" -c detach --json`, and asserts every command is `ok`, the provenance names `windbg`, and the child is still alive. The job also runs `cargo nextest run -p fission-provider`.

- [ ] **Step 1: Write the test and the workflow step.**
- [ ] **Step 2: Run** the test locally — Expected: skips with the message.
- [ ] **Step 3: Push PR B and read the Windows job** — Expected: the test runs (not skipped) and passes.
- [ ] **Step 4: Commit** `ci(windows): debug a process through the WinDbg provider`

## Final checks

- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test` for the touched crates, `cargo deny check sources`.
- Fresh-context review of the whole branch.

## Deferred (recorded, not built)

Launcher delegation (confinement stays `unconfined`), idle timeout, `$/cancel` on Ctrl+C, `providers list|check`, and `pull_events`/`async_step`/one-shot operations in the adapter (Phase 3).
