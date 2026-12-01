# Plugin & Script Security Policy

Fission executes extensions across three explicit trust tiers defined in
`crates/fission-plugin/src/security.rs` (`PluginTrustTier`). These tiers are
strictly distinguished because in-process code cannot be capability-sandboxed by
the host.

## Trust Tiers

| Tier | Mechanism | Host Privileges | Isolation Contract |
|---|---|---|---|
| `TrustedNative` | Dynamic libraries (`.so`/`.dylib`/`.dll`) or host-registered Rust `FissionPlugin` | **Full host process privileges** (same address space and allocator contract) | **Not sandboxed.** Requires explicit operator opt-in (`PluginSecurityPolicy`), approved origin directory (never target binary dir), and verified manifest SHA-256 + `NATIVE_PLUGIN_ABI_VERSION`. |
| `ConstrainedScript` | Rhai runtime (`crates/fission-script`) using `Engine::new_raw` | Curated host API (`binary`, `emit`, optional `machine`) and integer/array/string/op/output limits (`set_max_modules(0)`) | **Constrained host bindings, not OS isolation.** Shares the host process. |
| `IsolatedExternalWorker` | External SDK child process (`crates/fission-plugin/src/worker.rs`) over bounded stdio JSON-RPC | Zero direct host memory access; all host requests mediated by `SessionAuthorizer` | **Process + resource separation.** Cleared environment, stdio-only transport, POSIX `setrlimit` caps (`RLIMIT_CPU`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, `RLIMIT_NPROC`, optional `RLIMIT_AS`), inherited descriptors marked close-on-exec, own process group killed as a tree, bounded request/response frames and read queue, a request deadline that also covers writes to the worker, and fail-closed `require_kernel_sandbox` option when kernel MAC confinement (seccomp/Landlock/Seatbelt) is absent. |

## Core Rules

1. **No implicit execution from analyzed binaries or metadata.**
   - `PluginManager::new()` defaults to `PluginSecurityPolicy::deny_all()`.
   - Default plugin discovery does not probe `./plugins` in the current working directory.
   - `PluginSecurityPolicy::forbid_target_binary_dir` explicitly blocks any path inside the target binary's directory, overriding `approved_origins`.

2. **SHA-256 is identity, not proof of trust.**
   - `PluginManifest` verification binds `(id, version, abi_version, trust_tier, sha256)` before calling `dlopen` (`libloading::Library::new`).
   - Optional `fission_plugin_abi_version` symbols are checked immediately upon open before calling `fission_plugin_create`.
   - `SessionAuthorizer::issue_grant` rejects `TrustedNative` because native code inside the host address space cannot be constrained by capability grants.

3. **Least-privilege capability separation & revocation.**
   - Capabilities are separated into `ReadAnalysis`, `EditProject`, and `MutateLiveExecution` (`CapabilitySet::none()` by default).
   - Every host RPC callback from an external worker is authorized at the host boundary against `(grant_id, active_session_id, required_capability)`. Claimed session mismatches (`wrong_session`), missing capabilities (`permission_denied`), and revoked grants (`revoked`) are denied before invoking host handlers.
   - Grants are automatically revoked when a worker session is cancelled, times out, crashes, overflows IPC bounds, or is dropped.

4. **Explicit reporting of unsupported OS isolation.**
   - `OsConfinementReport` explicitly records `kernel_sandbox_active: false` and lists `unsupported_protections` when kernel MAC confinement is unavailable on the platform/runner.
   - Callers that require kernel MAC confinement set `ExternalWorkerConfig { require_kernel_sandbox: true, .. }` to fail closed with `WorkerError::UnsupportedIsolation`.

5. **Origin checks use canonical paths only.**
   - `authorize_native_load` canonicalizes the candidate and every approved root and compares only those. `approved/../outside/x.dylib` and a symlink inside an approved directory that points outside it are rejected as `UnapprovedOrigin`. A path that cannot be canonicalized fails closed.
   - Denied origins are matched conservatively (either spelling inside a denied directory denies), since over-denying cannot widen access.

6. **The verified bytes are the loaded bytes.**
   - The artifact is opened once, hashed from that read, and written to a private `0700` staging directory. `VerifiedNativeArtifact::staged_path()` is what must be passed to `dlopen`; the original path is never re-resolved after the check, so swapping it afterwards has no effect. `PluginManager` keeps the staged copy alive for as long as the library is mapped and removes it afterwards.
   - **Outside the guarantee:** libraries the plugin links against (resolved by the OS loader), sibling files located via the plugin's own path (the loaded copy lives in a temp directory), and code that runs from constructors/initializers on load. A verified `TrustedNative` plugin is still full host-privilege code.
   - External worker executables are hash-checked only when `ExternalWorkerConfig::executable_sha256` is set; the worker then runs a private `0500` copy of the hashed bytes. When it is not set the executable is an operator-supplied path and is **not** integrity-checked. Interpreter scripts passed as arguments are likewise not pinned.

7. **Worker teardown cannot be stalled by the worker.**
   - The worker is spawned as its own process-group leader (Unix); timeout, cancel, crash and `Drop` send `SIGKILL` to the whole group, so descendants that did not call `setsid`/`setpgid` die with it. A descendant that escapes the group is **not** killed and can keep running; teardown still returns within a bounded grace period and detaches the I/O threads rather than waiting for its pipes to close.
   - Writes to the worker's stdin happen on a helper thread under the request deadline, so a worker that never reads its stdin yields `WorkerError::Timeout` instead of blocking `invoke`.
   - Because the worker is in its own process group, a terminal `Ctrl-C` (delivered to the host's foreground group) does **not** reach it, and a host killed by a signal never runs `Drop`. Hosts embedding `ExternalWorkerSession` must call `fission_plugin::worker::kill_all_external_workers()` from their `SIGINT`/`SIGTERM` handler (or any shutdown path that can be skipped); it only loads atomics and calls `kill(2)`, so it is async-signal-safe. The library installs no signal handler itself, and `PR_SET_PDEATHSIG` is deliberately not used: it fires when the *spawning thread* exits, which would kill workers spawned from short-lived threads (e.g. a runtime's blocking pool). A worker that is idle in a stdin read also exits on its own when the host dies and the pipe closes; a hung one does not, which is what the hook is for. The repository's own CLI does not use `ExternalWorkerSession`.
   - The stdout reader buffers at most 32 lines of at most `max_response_bytes` each; a worker that outruns the host is killed with a protocol error rather than growing host memory.

## What the worker is and is not confined from

Enforced (Unix): cleared environment; stdio-only transport; descriptors above stderr are not inherited; `RLIMIT_CPU` (30 s default), `RLIMIT_NOFILE` (128), `RLIMIT_FSIZE` (0, i.e. it cannot create non-empty files), `RLIMIT_NPROC` (default 0, see below).

**`RLIMIT_NPROC=0` default - read before running a runtime-heavy worker.** On Linux threads are counted as processes, so `0` forbids `pthread_create` as well as `fork`: **Go, JVM and multithreaded Rust/C++ workers fail on Linux** (not on macOS, where only `fork` is refused and threads are fine). It is not enforced for root or processes holding `CAP_SYS_RESOURCE`. A "small thread budget" is not possible: the kernel compares the limit with the *user's total* process count, not the worker's own, so any non-zero value is either meaningless or breaks `fork` unpredictably. Workers that need threads or children must opt out explicitly with `ExternalWorkerLimits { max_processes: None, .. }`, which removes the fork/thread restriction.

**Staged copies and where they live.** Native plugins and pinned worker executables are loaded/run from a private copy under `std::env::temp_dir()` (`$TMPDIR` on Unix). Consequences: (1) a plugin that locates sibling libraries or resources relative to itself (`@loader_path`, `$ORIGIN`, `dladdr`) will not find them, because only the one verified file is copied; (2) if the temp directory is mounted `noexec`, `dlopen` of a staged plugin and `exec` of a staged worker fail - point `TMPDIR` at a private directory on an exec-capable filesystem.

**Not** confined, and reported as such in `OsConfinementReport::unsupported_protections`:

- **Filesystem:** the worker can read anything its user can read. `RLIMIT_FSIZE` only bounds the size of files it writes.
- **Network:** the worker may open sockets.
- **Resident memory:** there is **no RSS cap** - `RLIMIT_RSS` is not enforced by the Linux or macOS kernels. The only memory bound is `RLIMIT_AS` via `address_space_limit_bytes`, which is **off by default** because address-space caps break runtimes that reserve large virtual ranges (Go, JVM, sanitizers). Set it for workers that tolerate it.
- Kernel MAC (seccomp/Landlock/Seatbelt) is not implemented; use `require_kernel_sandbox: true` to fail closed where that matters.
