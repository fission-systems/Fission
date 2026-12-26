# ADR 0041: The native live debuggers become a bundled `debug/1` provider

**Status:** Accepted, 2026-12-25 (see "Decisions by the owner")
**Last verified:** 2026-12-24, against `origin/main` at `69deed4f4`
**Related:** [ADR 0001](0001-cli-first-external-surface.md) (the CLI is the
surface), [ADR 0022](0022-one-binary-embedded-resources.md) (one binary),
[ADR 0025](0025-debugger-transport-isa-session-layers.md) (debugger layers),
[`docs/VERSIONING.md`](../VERSIONING.md), fission-systems/fission-plugin-api
RFC 0001 (`docs/rfcs/0001-general-extension-protocol.md`)

This supersedes ADR 0025 section 5 for ptrace, Mach, Win32 and rr: they are no
longer in-tree transports of `fission-dynamic`. The rest of ADR 0025 stands,
including the debug-ISA table, `ExecutionBackend` as the only public debugging
trait, and `gdb-remote` inside `fission-dynamic`.

## Decisions by the owner

1. **One executable.** `fission_cli` starts a second copy of itself as the
   provider (approach C below).
2. **All three phases are accepted.** The cost is re-checked after Phase 1,
   which can also be a stopping point.

## Title

Move the OS-specific live debuggers out of the core library and run them as a
provider process that speaks `debug/1`.

## Context

Fission owns semantics and verification. Control of a live process is a
replaceable execution backend, and its OS-specific code and `unsafe` should
not sit in a core library crate.

Measured at `69deed4f4` unless noted:

- `fission-dynamic/src/debug/platform/` is about 15,300 of the crate's 31,400
  source lines. ADR 0025 found all production `unsafe` there (at `90e731d15`).
- Of the 68 `ExecutionBackend` methods, the Linux backend implements 22, macOS
  21 and Windows 41. None of the three implements memory, DLL or exception
  breakpoints.
- `fission_cli debug` has 50 subcommands. `debug/1` has 14 methods.
- Fission has no provider host: no `--provider`, no
  `ProviderExecutionBackend`.
- Core code reaches into the OS layer in four places: the session builder
  constructs `PlatformDebugger` (`debug/mod.rs`), `MemoryManager` defaults to
  the platform memory type (`debug/memory.rs`), `forensics` uses
  `windows_layout`, and `Timeline` holds a concrete `RRDebugger`
  (`debug/timeline.rs`). Nothing outside the crate uses rr.
- A launched target gets the CLI's environment and working directory, and on
  Unix its stdin, stdout and stderr (`std::process::Command` defaults). It can
  outlive the CLI: `debug init` launches, records the pid and exits.

What this change does **not** buy: unrelated pull requests already skip the
native-debugger lane (`scripts/ci/change_plan.py` gates it on debugger and
shared paths), and the debugger costs about 2% of binary size
(`crates/fission-cli/Cargo.toml`).

## Goals

- `fission-dynamic` has no direct dependency on `nix`, `libc` or `windows`,
  and no `unsafe` outside tests.
- Native debugging runs in its own process and speaks `debug/1`.
- `fission_cli debug` keeps its flags, JSON output, error codes, exit codes and
  capability report.
- A third-party provider can be used with `--provider`.

## Non-goals

A new repository or release cycle; new operating systems, architectures or
debugger features; making `ExecutionBackend` an external ABI; moving the
emulator, TTD or `gdb-remote`; kernel debugging, which stays with the WinDbg
provider.

## Anti-goals

Any of these is a failure even if the tests pass:

- `debug --attach` needs a second download or install.
- A launched target loses its stdio, environment or working directory.
- A target that survives the CLI exiting today now dies or stays stopped.
- The CLI falls back to an in-process debugger without saying so.

## Constraints

- **1.x compatibility.** Native debugging is part of the 1.0 promise, so it
  cannot become an optional install before 2.0.
- **One binary (ADR 0022).** Releases reach users through archives, a bare
  Linux binary asset, `install.sh`, Linux packages, package-manager manifests,
  the container and the downstream npm and editor packages.
- **RFC 0001 section 6.2.** A provider starts only when a flag names it, with
  a cleared environment, a scratch working directory and stdio as transport.
- **macOS.** The process that calls `task_for_pid` needs the debugger
  entitlement (`docs/CLI.md`).
- **Threads.** ptrace requests must come from the tracing thread, and Win32
  debug events must be waited for on the thread that started debugging.
- `fission-plugin-api` crates are not released yet (0.1.0, no tag).
- No new third-party production dependency.

## Approaches considered

Where the provider lives was settled first: in this repository. A separate
repository now would pin Fission commits, because workspace crates have no
stable API, and every protocol addition would need two coordinated changes.

| | Approach | Gains | Costs |
|---|---|---|---|
| A | Move the OS code to its own crate, keep calling it in process | Clean core, isolated `unsafe`, own tests; almost no behaviour risk | No process boundary; a plugin in name only |
| B | Ship a second executable as the provider | A real plugin; the CLI no longer compiles OS code | A second file in every release channel, which the bare binary asset cannot carry; macOS users sign a different file; version skew; discovery that RFC 0001 forbids |
| C | The provider is `fission_cli` started again with a hidden subcommand | A process boundary and `debug/1` with no packaging, signing, discovery or skew changes; the same crate can later build a standalone binary | The CLI still compiles the OS code, so its size and build time do not improve |

**Chosen: C, reached through A.** A is Phase 1. B's only
extra gain over C is CLI build time and about 2% of size, which does not pay
for a second file in every channel.

## Decision

### 1. Crates

| Crate | Holds |
|---|---|
| `fission-dynamic` | `ExecutionBackend`, types, capabilities, timeline, emulator, `gdb-remote`, memory and forensics, the `PlatformMemory` trait, the host-independent modules `isa`, `trap`, `windows_layout`, `mach_layout`; the `debug/1` client adapter behind a feature |
| `fission-debug-native` (new) | The Linux, macOS and Windows backends, rr, their live tests, and the provider server that wraps a `Box<dyn ExecutionBackend>` |
| `fission-provider` (new, RFC 0001 section 8) | Host side of the protocol: spawn, `hello`, caps, timeouts, cancellation, provenance. `#![forbid(unsafe_code)]` |

`fission-dynamic` never depends on `fission-debug-native`. `Timeline` takes a
`Box<dyn TimeTravelDebugger>` instead of `RRDebugger`. `MemoryManager`'s
default type becomes `NoProcessMemory`. The `windows_native_debugger` feature
moves to the new crate. New crates follow ADR 0029.

### 2. How the built-in provider runs

```text
fission_cli debug …
  ├─ --emulator            in process
  ├─ --target gdb-remote   in process
  ├─ --provider <manifest> third-party process, RFC 0001 rules unchanged
  └─ (native, default)     fission_cli <hidden subcommand>, debug/1
```

The built-in provider differs from a third-party one in one way: **it does not
use stdio as its transport.** Its stdio must stay the CLI's own, so that a
launched target gets what it gets today.

- The CLI opens a one-connection endpoint (a Unix domain socket in a new
  directory with mode 0700; on Windows a loopback TCP port with a single-use
  token), starts its own executable, and exchanges the same JSON-line frames
  over that connection.
- The child inherits stdin, stdout, stderr, the environment and the working
  directory.
- The token appears neither in the argument list nor in the target's
  environment.
- The provider writes nothing to stdout, which carries the CLI's JSON.
- The child stays in the CLI's process group, so Ctrl-C behaves as before.
- All backend calls run on one thread.
- On shutdown or end of connection the provider **drops** the backend, so the
  existing teardown restores breakpoints and detaches. It never exits with a
  live backend.
- The handshake rejects a provider of a different version.

RFC 0001 needs an amendment for this: a built-in provider is the host's own
executable, is not discovered, inherits the host's process context and may use
a connect-back transport.

`--provider <id> --provider-target <json>` (RFC 0001 section 8) is accepted by
`debug capabilities` and `debug session` only, as `--target` is. A third-party
session cannot outlive one invocation, so the one-shot commands refuse it. It
attaches to the provider's target. Launching through a third-party provider is
not part of this ADR.

### 3. Where today's behaviour differs from RFC 0001 section 7.1

The built-in provider keeps the backend's behaviour. The RFC draft assumes
something else in three places, so each becomes a feature a provider
advertises:

| Today | RFC 0001 draft | Feature |
|---|---|---|
| Linux `single_step`, and Windows step over a call and step out, return while the target runs | `debug.step` returns a `Stop` | `async_step`: `debug.step` may answer that the target is running, and the stop arrives as after `continue` |
| Debug events are waited for only when the client polls. On Windows each one keeps every thread stopped until the next continue | The provider pushes `debug.stopped` | `pull_events`: the provider waits only inside `debug.events.poll {timeout_ms}`, which returns the next event or stop, or nothing. Nothing is pushed |
| Some operations work on a running target | Register and memory requests answer `bad_state` | `running_access`: the backend's own answer is passed through |

Without `pull_events`, the adapter's `poll_event` waits for a pushed
`debug.stopped`.

The CLI does not kill the built-in provider on a request timeout, because
killing a debugger can take its target with it. A call that blocks today still
blocks, and Ctrl-C ends both processes.

### 4. `debug/1` additions

All are optional methods or additive fields, settled with schemas and
transcripts in fission-plugin-api before Fission depends on them.

| Native behaviour today | Addition |
|---|---|
| Capability report | `debug.capabilities`, returning Fission's report as it is |
| Launch (all three) | `debug.launch {program, args}`, used with the built-in provider only, which inherits the environment and working directory |
| Terminate (macOS, Windows) | `debug.terminate` |
| Step over and out (Windows) | `debug.step` gains `out` next to `over` |
| Module and thread events (all three) | `debug.events.poll` |
| Pending signal, discard (Linux, Windows) | `debug.signal.get`, `debug.signal.discard` |
| Module mappings, file offsets, load bias, completeness | module report fields |
| Capture identity (Linux) | `debug.identity` |
| Enable and disable breakpoints (Windows) | `debug.breakpoint.enable` |
| Allocate, free, page protection (Windows) | `debug.memory.allocate`, `.free`, `.protection.get`, `.protection.set` |
| Module exports and imports (Windows) | `debug.modules.exports`, `.imports` |

Attach, detach, memory, registers, software breakpoints, step, pause,
`continue` with its stop event, threads and modules already exist.

The client composes stack peek, pop and push and instruction skip from
registers and memory, and offers them only where the provider's capability
report says they are supported. Thread suspend and resume have no CLI
subcommand and get no method.

A failed target operation keeps the error code it has today.
`provider_failed` is only for a provider that crashes, times out or breaks the
protocol.

### 5. Phases

Each phase is several small pull requests and leaves `main` releasable.

**Phase 1: split the crate, still in process.** No behaviour change.

- Move the code and tests; update the CI paths
  (`scripts/ci/change_plan.py`, `reusable-premerge.yml`, `ci-heavy.yml`,
  `scripts/macos/`).
- Checks: `debug capabilities --json` is byte-identical on Linux, macOS and
  Windows; the live suites pass, including fission-cli's `windows_native_*`;
  `tests/integration/dependency_boundary.rs` fails if `fission-dynamic` gains
  an OS dependency; the wasm build passes.

**Phase 2: protocol and client.**

- Amend RFC 0001, add the methods above, then add `fission-provider`, the
  adapter and `--provider`.
- `fission-plugin-protocol` is a git dependency pinned to a commit and listed
  in `deny.toml` until it is published.
- Checks: transcript replay and RFC 0001 section 10's negative controls; on
  Windows CI, attach, step, continue and detach through the WinDbg provider as
  a real third-party provider.
- State (2026-12-25): the methods are in fission-plugin-api, and Fission has
  `fission-provider`, the adapter and `--provider`. The Windows check runs in
  the `native-debugger` job against the provider built at the pinned protocol
  revision. The adapter refuses a provider that advertises `pull_events` or
  `async_step`, so those two wait for Phase 3, which needs them for the
  built-in provider.

**Phase 3: the built-in provider.**

- Add the server and the hidden subcommand. Select it with an environment
  variable first, then make it the default, then delete the in-process native
  path.
- Checks: the live suites run through both paths with equal JSON; a launched
  target sees the same stdio, environment and working directory; it is still
  running after `debug init` returns where it is today; killing the provider
  gives `provider_failed` and leaves the target as killing `fission_cli` does
  today; the latency of one-shot commands is measured before and after and
  reported.
- Every new test is shown to fail without the behaviour it checks.

## Consequences

- The core library builds with no OS debugger code. Script, wasm and embedding
  users no longer pull it.
- A native debug command uses two processes, and each one-shot command starts
  the provider again.
- `debug/1` grows by about a dozen methods, some of them x86 or Windows
  shaped.
- Remaining ADR 0025 work on the native backends, such as Linux AArch64,
  happens in `fission-debug-native`.
- Open native debugger defects (#2729) move with the code; this ADR fixes none
  of them.
- Risk: a sandbox that forbids local sockets would block native debugging in
  Phase 3. That must be an explicit error.

## Left to the implementer

Module names, the exact parameter and result shapes (fixed in the protocol
pull request), the token mechanism, how the engine thread alternates between
requests and debug events, and CI job names.
