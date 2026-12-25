# ADR 0025: Debugger architecture — transports, a debug-ISA table, one session contract

**Status:** Accepted, 2026-12-08. The owner accepted the three-layer shape and
Q1–Q9 as recommended. Design only: implementation starts after the v1.0.0
tag, one 1.x minor per step (section 7).
[ADR 0041](0041-native-debugger-provider.md) (2026-12-25) supersedes section 5
for ptrace, Mach, Win32 and rr.
**Last verified:** 2026-12-08, against `origin/main` at `90e731d15`
**Related:** [ADR 0001](0001-cli-first-external-surface.md) (the CLI is the
surface), [ADR 0009](0009-isa-agnostic-semantic-rules.md) (ISA logic is written
once, ISA differences live in tables), [ADR 0017](0017-ghidra-is-not-an-oracle.md)
(correctness comes from native execution and manuals),
[`docs/VERSIONING.md`](../VERSIONING.md) (1.x is additive),
fission-systems/fission-plugin-api RFC 0001
(`docs/rfcs/0001-general-extension-protocol.md`, accepted 2026-12-08)

## Title

Split the debugger into three layers: **transports** that control a target, a
per-architecture **debug-ISA table**, and the existing **session and contract**
(`ExecutionBackend`, the `debug` JSON contract, the TTD timeline). Add targets
as transports and architectures as table rows, never as new `cfg(target_arch)`
branches.

## Context

Fission is a static and dynamic binary-analysis platform. The owner wants the
native debuggers kept and generalized across architecture × OS, including
kernel debugging. Today each OS backend carries its own copy of the
architecture facts, and the copies cover different architectures.

Everything below was measured at `90e731d15`. Paths are relative to
`crates/fission-dynamic/src/debug/` unless they start with `crates/`, `docs/`
or `.github/`.

### What each backend supports

| Backend (`DebugBackendKind`) | Host OS | Target ISA | How the ISA is chosen | Evidence |
|---|---|---|---|---|
| `linux_ptrace` | Linux and Android (`platform/mod.rs:57-66`) | Registers: x86-64 only. Other hosts get "native register access on Linux is implemented for x86-64 hosts only" | Compile time, `cfg(target_arch)` | `platform/linux/debugger.rs:26-37`, `:111-117`, `:1216-1221` |
| `macos_native` (ptrace + Mach task port) | macOS | x86-64, AArch64, whichever the build is for | Compile time, `cfg(target_arch)` | `platform/macos/regs.rs:10-31`, `:91-100`, `:116`, `:184` |
| `windows_native` (Win32 Debug API) | Windows, x86-64 build only (`.github/workflows/cd.yml:55`) | x64, and x86 under WOW64. No ARM64. | Run time, `is_wow64` from `IsWow64Process2` | `platform/windows/debugger/mod.rs:40`, `:146`, `register.rs:13`, `execution.rs:270` |
| `emulator` | any, wasm included | Any language `fission_emulator::arch::ArchInfo::from_language_id` accepts: x86, x86-64, AArch64, ARM, MIPS, PowerPC, s390x, Alpha, MicroBlaze, Nios II, SuperH, … | Run time, the SLEIGH language id of the loaded binary | `emulator_backend.rs:242-246`, `crates/fission-emulator/src/arch/mod.rs:915-955` |
| rr (`TimeTravelDebugger`, not an `ExecutionBackend`) | Linux | Whatever gdb reports | Run time (`detect_target_arch`) | `rr/trace.rs:409-417` spawns `rr replay -i` (GDB/MI), `:599`, `:704` |

There is a defect behind the first row: **the Linux backend's capability report
does not match its behavior on non-x86-64 hosts.** `capabilities()`
(`platform/linux/debugger.rs:450-486`) reports the backend `available` and
reports `software_breakpoints`, `single_step` and `register_read` as supported,
on any host. On an AArch64 host, `set_sw_breakpoint` still writes `0xCC` into
the low byte of the instruction word (`:1061-1062`; also the step-off path,
`:172`), which corrupts a 4-byte A64 instruction, and every register operation
fails. Release builds ship this backend for `aarch64-unknown-linux-gnu` and
`aarch64-linux-android` (`.github/workflows/cd.yml:41`, `:46`;
`crates/fission-cli/Cargo.toml:40-41` turns `debugger` on by default). I have
not checked whether a CLI path reaches the breakpoint write before a register
read fails. Q3 asks whether to fix this before 1.1.

The user-facing text is out of date as well. `debug --help`
(`crates/fission-cli/src/cli/args/debug.rs:12`), `traits.rs:16` and
`platform/mod.rs:20` all still say macOS native control is a stub or not
implemented. `docs/CLI.md:460-465` is correct.

### Where the architecture code is

- **57 `cfg(target_arch)` attributes, in two files:** `platform/macos/regs.rs`
  has 37 and `platform/linux/debugger.rs` has 20. No other file in
  `fission-dynamic` or `fission-cli` has one.
- **Windows has none, because it hard-codes x86.**
  - 20 lines under `platform/windows/` contain the `0xCC` literal (tests
    included). In 19 of them it is the `INT3` byte. The 20th
    (`debugger/mod.rs:3180`) is a test address offset.
  - The trap flag is set as `EFlags | 0x100` (`execution.rs:29`, `:288`,
    `:320`).
  - The context flags are `CONTEXT_AMD64` (`mod.rs:69`).
  - Windows does not call `classify_trap`.
  - Hardware breakpoints are written to DR0–DR3 (`register.rs:206-303`).
    `ExecutionBackend` has no method for them, and the CLI refuses `hw-bp`
    (`crates/fission-cli/src/cli/oneshot/debug.rs:525-536`).
- **The same constant is spelled out in several places:**
  - PC advance after a breakpoint: `platform/linux/debugger.rs:66` and
    `platform/macos/regs.rs:26-31`.
  - Breakpoint bytes: `macos/regs.rs:21-24`, Linux `:172` and `:1062`, and the
    19 Windows lines.
  - Single-step bit: `macos/regs.rs:91-100` and `windows/debugger/execution.rs`.
  - Step-off-breakpoint logic is written three times: Linux
    `step_over_breakpoint` (`:142`), macOS `begin_step`/`finish_step`
    (`:238`, `:288`) and Windows `step_off_breakpoint` (`execution.rs:70`).
- **Register naming has two hand-written sources:**
  - GDB register numbering for x86, x86-64 and AArch64, used by rr, in
    `crates/fission-ttd/src/types.rs:229-277`;
  - the emulator's `ArchInfo` `pc_reg`, `sp_reg` and `gp_regs`
    (`crates/fission-emulator/src/arch/mod.rs:131-161`).

### `unsafe`

`grep -w unsafe` finds 165 lines in `crates/fission-dynamic/src`. 160 of them
are in `debug/platform/`: 111 for Windows, 45 for macOS (`mach.rs` has 44) and
4 for Linux. The other 5 (`memory.rs:2248-2313`) are inside the
`#[cfg(test)]` module that starts at `memory.rs:1155`. So all production
`unsafe` is in the OS transports. (Earlier the same day the count was 158 of
163; `main` has moved since.)

### Already ISA-agnostic

- **`classify_trap`** (`platform/trap.rs:34-47`) decides breakpoint versus step
  from two inputs: how the thread was resumed, and where it stopped. The only
  per-ISA input is `pc_advance`. Linux (`:991`) and macOS (`:343`) call it.
- **`overlay_original_bytes`** (`trap.rs:55-76`) does not depend on the ISA.
- **`RegisterState`** (`crates/fission-ttd/src/types.rs:28-33`) is keyed by
  name and holds values wider than 64 bits (`RegisterValue::Wide`). Any SLEIGH
  register name fits without a schema change.
- **The capability report** has an open shape. `backend`, `reason` and
  `requirements` are free strings, and every object has
  `additionalProperties: true` (`docs/schemas/cli-debug-data.v1.schema.json:13`,
  `:21`, `:49`, `:64`).
- **SLEIGH already exposes the register file.**
  `fission_sleigh::runtime::try_register_map_for_load_spec`
  (`crates/fission-sleigh/src/runtime/mod.rs:261`) returns name → (space,
  offset, size), read from the compiled `.sla`. `fission-dynamic` already
  depends on `fission-sleigh`.
- **The program-counter name is in the pspec** (`<programcounter>`), but it is
  parsed in `fission-cspec` (`crates/fission-cspec/src/pspec.rs:46-49`).
  `fission-cspec` depends on `fission-midend-core`, which `fission-dynamic`
  does not depend on today. See Q1.

### Static and dynamic

`fission-dynamic`'s normal dependency closure (`cargo tree -e normal`) contains
`fission-{core,emulator,evidence,loader,pcode-ir,resources,signatures,slacomp,sleigh,sleigh-specs,solver,ttd,util}`.
It contains no `fission-static`, `fission-pcode`, `fission-decompiler`,
`fission-midend-*` or `fission-analysis-*`. No static crate depends on
`fission-dynamic`; only leaf consumers (`fission-cli`, `fission-script`) depend
on both.

The check that was meant to enforce this,
`scripts/check_no_fission_analysis_dependency.sh`, is **no longer on main**.
"chore: keep only scripts/test/ in git tracking" (`f0b8c5453`) removed it. The
boundary holds by convention only.

## Decision

### 1. Three layers

```text
 fission_cli debug … (JSON contract v1)      TTD timeline (fission-ttd)
              │                                        ▲
   ┌──────────▼────────────────────────────────────────┴──────────┐
   │ 3. Session: ExecutionBackend (unchanged public trait)         │
   │    breakpoint table, step-off, classify_trap, overlay,        │
   │    capability derivation, timeline recording: written once    │
   └──────────┬──────────────────────────────┬────────────────────┘
              │ crate-private Transport      │ uses
   ┌──────────▼───────────┐       ┌──────────▼──────────────────────┐
   │ 1. Transports         │       │ 2. Debug-ISA table               │
   │ ptrace · Mach · Win32 │       │ one row per SLEIGH language      │
   │ emulator · rr         │       │ family; register file from .sla; │
   │ gdb-remote (1.2)      │       │ breakpoint/step/hw-bp by hand    │
   │ kdnet (1.3)           │       └──────────────────────────────────┘
   │ debug/1 provider (RFC)│
   └───────────────────────┘
```

The ISA is a property of the **target**, known at run time. It comes from the
loaded binary's language id, the Mach task's CPU type, `IsWow64Process2`, or a
remote stub's `target.xml`. It is never assumed to be the host's. Some OS API
types exist on only one host architecture (Linux `user_regs_struct` is the
example). `cfg(target_arch)` stays only around those, inside that transport's
register-layout module.

### 2. The debug-ISA table

There is one row per SLEIGH language family (x86-64, x86, AArch64, ARM/Thumb,
RISC-V, MIPS, PowerPC, …), keyed by language id. Adding an architecture means
adding a row and its register layouts. It means no new control flow in a
transport or the session (ADR 0009).

| Field | Meaning | Source | Where it lives today |
|---|---|---|---|
| `language_id` | key | SLEIGH | `ArchInfo::from_language_id` match arms |
| register file: names, sizes, (space, offset) | what `RegisterState` may contain | **SLEIGH**: `try_register_map_for_load_spec` | Mach word offsets, `user_regs_struct`, `CONTEXT`, gdb numbering, each by hand |
| pointer size, endianness | memory decoding | **SLEIGH** language definition | `ArchInfo` |
| program-counter name | `RegisterState::pc` | **SLEIGH pspec** `<programcounter>` (Q1) | `ArchInfo::pc_reg`, `macos/regs.rs` |
| stack-pointer name | `stack-peek/pop/push` | **cspec** `<stackpointer>` (Q1) | `ArchInfo::sp_reg`, Windows `stack.rs` |
| software breakpoint encodings, per mode (ARM vs Thumb, compressed RISC-V) | bytes the session writes | **by hand**, from the architecture manual | `macos/regs.rs:21-24`, Linux `:1062`, Windows (19 lines) |
| breakpoint alignment and length | rejects a misaligned `bp` | by hand | none (bug class) |
| `pc_advance` after a breakpoint trap | input to `classify_trap` | by hand (`INT3` 1, `BRK` 0) | `linux/debugger.rs:66`, `macos/regs.rs:26-31` |
| single-step mechanism | `TrapFlag {register, bit}`, `DebugStateBit {register, bit}`, or `Software` | by hand. `Software` computes successor addresses from the **SLEIGH lift** of the current instruction, so it is written once for every ISA without hardware stepping | `macos/regs.rs:91-100`, `windows/…/execution.rs` |
| trap syndrome decoding | which architectural exception code means breakpoint, step or watchpoint (x86 `#BP`=3, `#DB`=1; AArch64 ESR EC `0x3C`, `0x32`, …) | by hand, from the manual | `macos/regs.rs:42-75` |
| hardware breakpoints and watchpoints | slot count, legal lengths and alignment, kinds (exec, write, read/write), control encoding (DR7; DBGBCR/DBGWCR) | by hand; a transport may report a smaller live slot count | `windows/…/register.rs:206-303` |
| flag bits | `get-flag` and `set-flag` names to bit positions | by hand | Windows `register.rs` |

**Register layouts are not part of the ISA row.** A layout is a list of (SLEIGH
name, byte offset, size) for one (transport, ISA) pair: Mach thread state,
`user_regs_struct`/`NT_PRSTATUS`, `CONTEXT`/`WOW64_CONTEXT`. These are written
by hand as data. The `gdb-remote` transport builds its layout at run time from
the stub's `target.xml` (`qXfer:features:read`), with a small per-ISA alias
table from gdb names to SLEIGH names. That table replaces the numbering
functions in `fission-ttd`.

**Conformance tests run for every row on every host, with no process:**

- Each breakpoint encoding, lifted through SLEIGH, must be one instruction of
  the stated length whose p-code is a trap or breakpoint user-op. A typo in the
  hand-written bytes fails here.
- Every layout name must exist in the language's `.sla` register map with the
  same size.
- The program-counter name must equal the pspec's `<programcounter>`.
- `classify_trap` gets table-driven cases for every row's `pc_advance`.

### 3. The transport boundary

`ExecutionBackend` (`traits.rs:39`) stays the only public debugging trait. Its
methods and their default "not supported" errors are unchanged. Below it, a
**crate-private** `Transport` trait carries only what differs between OS APIs
and wire protocols. It is not part of any contract, so 1.x minors can change
it.

A transport provides:

- **Target description:** OS, language id (or the facts to resolve one),
  pointer size, and target kind: `process`, `kernel` or `bare_metal`.
- **Run control:** resume a context set with continue or step, interrupt,
  kill, detach, and wait for the next stop with a timeout.
- **Stops:** `{reason, context, pc, …}`. The reason is breakpoint, watchpoint,
  step, interrupt, signal, exception, exited or detached. That is RFC 0001's
  `debug.stopped` set, so a `debug/1` provider maps onto it 1:1. Module-load
  and thread events, which `DebugEvent` already carries (`types.rs:151-161`), are an additive
  `module` or `thread` reason on top. RFC 0001 would add them to `debug/1` as
  a namespace minor.
- **Contexts:** threads for a process, CPUs for a kernel or bare-metal target.
- **Memory:** exact and partial reads and writes. The `virtual` space is
  required. `physical` is optional and advertised.
- **Registers:** raw reads and writes in the transport's layout. The session
  maps them to `RegisterState` through the layout.
- **Breakpoint kinds,** in two styles:
  - *session-inserted* software breakpoints: the transport writes memory. The
    session writes the ISA row's bytes and owns overlay, step-off and
    `classify_trap`.
  - *transport-inserted* breakpoints: RSP `Z0`–`Z4`, KD breakpoints, DR
    registers. A transport-inserted software breakpoint reports the stop PC
    already rewound, so `pc_advance` does not apply. The transport declares
    which style it uses.

The session layer holds the logic that is written three times today: the
breakpoint table, step-off-breakpoint, trap classification, overlay of original
bytes, and timeline recording after the PC rewind. Today's backends move onto
it one at a time. `NativeSession<T: Transport>` implements `ExecutionBackend`
for each.

**Capabilities report the OS × arch × transport matrix honestly.**
`capabilities()` stops being a hand-written list per backend. It is derived:

1. An operation is `supported` only when the transport implements it **and**
   the target's ISA row has every field the operation needs:
   - software breakpoints need encodings;
   - `single_step` needs a step mechanism;
   - register read and write need a layout for this (transport, ISA) pair;
   - hardware breakpoints need slots.
2. A known gap stays an explicit `unsupported` with a typed reason. One new
   reason, `architecture_not_supported_by_transport`, covers today's AArch64
   Linux case. It is never `supported` followed by a run-time error.
3. Before attach, a side-effect-free query does not know the target ISA. It
   reports for the host ISA when the transport is native. For a remote
   `--target` it marks ISA-dependent operations `conditional` on a new
   requirement, `target_architecture_in_debug_table`.
4. The report gains two additive fields:
   - `transport`: `ptrace`, `mach`, `win32`, `emulator`, `rr`, `gdb_remote`,
     `kdnet` or `provider`;
   - `target`: `{os, architecture, language_id, kind}` once known.

   `host` keeps its meaning. `backend` gains the new values `gdb_remote`,
   `kdnet` and `provider`; existing values do not change.

### 4. Kernel debugging

**The RSP path (1.2): one client, many targets.** The `gdb_remote` transport
is a pure-Rust gdb Remote Serial Protocol client with `#![forbid(unsafe_code)]`
on its module. It uses only `std::net`, over TCP and Unix sockets. The packets
it needs:

- `qSupported`, `QStartNoAckMode`, `?`;
- `qXfer:features:read:target.xml`, which gives the register layout and
  architecture;
- `g`/`G`/`p`/`P`, `m`/`M`/`x`/`X`, `Z0`–`Z4`/`z`;
- `vCont`/`c`/`s`, `T`/`S`/`W`/`X` stop replies;
- `qfThreadInfo`/`qsThreadInfo`, `Hg`/`Hc`.

The same client reaches:

- QEMU system emulation (`-s -S`, every architecture QEMU emulates; vCPUs
  appear as threads; physical memory through `Qqemu.PhyMemMode` where QEMU
  advertises it);
- QEMU user mode (`qemu-<arch> -g`);
- kgdb (through `agent-proxy` or a TCP serial bridge; see Q6);
- `gdbserver` and `lldb-server gdbserver` (remote user processes on Linux,
  Android and others, any ISA in the table);
- OpenOCD, J-Link GDB Server and pyOCD (JTAG/SWD bare metal);
- `rr replay -s` (Q2).

So one transport adds other architectures, other OSes and the Linux kernel.
What that adds on top of the ISA table is protocol code, and none of it is
`unsafe`.

**The KDNET path (1.3).** The `kdnet` transport is the Windows kernel debugger
over UDP, also pure Rust and `std::net`. It needs AES-256 and HMAC-SHA256
written in-house (no new dependency; SHA-256 already exists in-tree, more than
once). Targets are x64 and ARM64 Windows kernels. Both rows are in the 1.1
table, so ARM64 kernel debugging is table work plus a layout for the KD context
record. Microsoft does not publish the KD wire protocol in full. Q5 covers
which references implementers may read.

**The `debug` contract (all additive, a 1.x minor):**

- **`debug --target <url>`.** A new global flag beside `--emulator`. It
  conflicts with `--emulator`, with `--attach` and with a launch path.
  - `gdb-remote://host:port` or `gdb-remote+unix:///path`;
  - `kdnet://bind-address:port`.
- **`--target-key-file <path>`** (or `FISSION_KDNET_KEY`) carries the KDNET
  key, never the URL, so the key stays out of process lists and shell history.
- **`--target-arch <language-id>`** is an override for stubs that send no
  `target.xml` architecture.
- **Sessions.** A kernel session is one `debug session --interactive`
  invocation, which RFC 0001 Q4 already accepted. No daemon.
- **Output.** Stop events gain `context: {kind: "cpu" | "thread", id}`.
  Register names are SLEIGH names, as they already are for the emulator. The
  capability report gains `transport` and `target` (section 3).
- **Unchanged:** existing flags, fields and values.

RFC 0001's `--provider <id> --provider-target <json>` stays as accepted. It
is the provider path, and `--target` is the in-tree path.

`modules` on a kernel target is `unsupported` unless the stub offers
`qXfer:libraries`. Kernel symbols come from statically loading `vmlinux` or
`ntoskrnl` (section 6), not from the transport.

### 5. In-tree transports versus RFC 0001 providers

A transport is **in-tree** when all three hold:

1. its protocol or OS API is documented well enough to implement in Rust with
   `std` (plus the existing `nix`, `libc` and `windows` crates for the three
   OS APIs);
2. it needs no vendor SDK, driver or licensed library;
3. CI can test it against a free emulator, a free server or recorded
   transcripts.

Everything else is a **`debug/1` provider**, out of process. Examples are
probes behind a vendor SDK (a TRACE32 API, an EXDI driver) and anything that
needs FFI to a closed library.

**This refines RFC 0001.** Its §9.1 example and milestone P4 put gdbstub kernel
debugging in a `kd-gdbstub` provider. Under this ADR, RSP is in-tree for two
reasons:

- it is the multiplier: one client covers QEMU, kgdb, gdbserver,
  lldb-server, OpenOCD and J-Link;
- it needs the debug-ISA table, which lives in Fission.

A vendor probe that ships an RSP server is therefore reached in-tree with no
provider. The `debug/1` namespace and P5 (`ProviderExecutionBackend`) are
unchanged. Q7 asks what becomes of P4.

### 6. Static and dynamic stay separate crates

Dynamic facts reach static analysis **only as artifacts**: files the static
side reads as optional hints. Examples are resolved indirect-branch targets,
coverage, module bases seen at run time, and the TTD timeline export.
`fission-dynamic` never depends on `fission-static`, `fission-pcode`,
`fission-decompiler`, `fission-midend-*` or `fission-analysis-*`, and none of
those depends on it. The static side must run correctly with no dynamic
artifact present.

The debug-ISA table needs only `fission-sleigh`, which is already a
dependency. It does not pull `fission-cspec`, because that would bring
`fission-midend-core` into the debugger (Q1).

Because the enforcement script was removed, 1.1 restores it as
`scripts/check/static_dynamic_boundary.sh`, wired into the Fast Gate. It reads
`cargo metadata`, fails if the normal-dependency closure crosses in either
direction, and allows only leaf consumers (`fission-cli`, `fission-script`,
`fission-wasm`) to depend on both sides.

### 7. Migration order, one minor each

Each step lands as its own PRs after the v1.0.0 tag, on the usual Fast Gate.
None of them removes or renames a flag, field or value.

**1.1: extract the architecture layer with no behavior change, then add Linux
AArch64 natively.**

- **Work.**
  1. Add a `debug/isa/` module with rows for x86-64, x86 and AArch64, and the
     layouts for Mach, `user_regs_struct` and `CONTEXT`/`WOW64_CONTEXT`.
  2. Replace the 57 `cfg(target_arch)` attributes and the 19 Windows `INT3`
     byte uses with table lookups.
  3. Move Windows to `classify_trap`.
  4. Move step-off into the session layer.
  5. Derive capabilities (section 3).
  6. Linux AArch64: registers through `PTRACE_GETREGSET` with `NT_PRSTATUS`
     (`nix::libc`, no new dependency), breakpoints from the row (`BRK #0`,
     `pc_advance` 0), and `PTRACE_SINGLESTEP`.
  7. Restore the static/dynamic boundary check.
- **Tests.**
  - The section 2 conformance tests, on every host.
  - A golden snapshot of `debug capabilities --json` taken before the
    extraction, on x86-64 Linux, macOS on both arches, and Windows, must be
    byte-identical afterwards. Only the new additive fields may appear.
  - Live suites, unchanged and green:
    - Linux `compatibility::linux_debug_launch` (premerge,
      `reusable-premerge.yml:48`);
    - macOS `compatibility::macos_live`
      (`scripts/macos/run-live-debugger-tests.sh`; manual, since it needs a
      signed binary);
    - Windows `compatibility::windows_live` for x64 and WOW64, and
      fission-cli's `compatibility` `windows_native_*` (`ci-heavy.yml:95-104`);
    - `cargo nextest run -p fission-dynamic --features interactive_runtime`.
  - A new premerge job runs `compatibility::linux_debug_launch` on a GitHub
    `ubuntu-24.04-arm` runner.
  - The Android target is compile-checked only. That is stated, not claimed
    as tested.
  - A negative control: set one row's `pc_advance` wrong and watch a live
    breakpoint test fail, then restore it.
- **Must not regress:**
  - x86-64 and WOW64 behavior;
  - TTD snapshots recorded after the PC rewind;
  - `read_memory` overlay of original bytes;
  - the `unsafe` count in `debug/platform` (it may only go down);
  - zero new crates in `Cargo.lock`.

**1.2: the RSP transport.**

- **Work.**
  - The `gdb_remote` transport with `#![forbid(unsafe_code)]`.
  - `--target gdb-remote://…`, `--target-arch`, and `context` in stop events.
  - New `riscv64`, `arm`/`thumb` and `mips` rows, each with only its
    conformance tests.
- **Tests.**
  - Codec unit tests: checksum, `}` escaping, run-length decoding, and
    truncated or garbled packets.
  - Transcript replay: exchanges recorded from QEMU and gdbserver, checked in
    and replayed against an in-process fake stub.
  - Live per-PR: `qemu-x86_64 -g` and `qemu-aarch64 -g` on a static test
    program. `gdbserver` is installed with apt; it is a test tool, not a crate
    dependency.
  - A differential test (nightly, ptrace-capable runner): stop the same binary
    at the same breakpoint under native ptrace and under gdbserver, and require
    the shared registers to be equal name by name.
  - Nightly: `qemu-system-x86_64` and `qemu-system-aarch64` with a tiny
    in-repo bare test image, for CPU contexts, hardware breakpoints and
    physical reads.
  - A negative control: corrupt one transcript checksum and watch the replay
    refuse it.
- **Must not regress:** 1.1's suites and snapshots. rr keeps working (through
  GDB/MI, unless Q2 moves it). There are no new dependencies.

**1.3: KDNET.**

- **Work.**
  - The `kdnet` transport.
  - In-house AES-256 and HMAC-SHA256.
  - `--target kdnet://…` and `--target-key-file`.
  - The KD context layouts for x64 and ARM64.
- **Tests.**
  - Crypto against published vectors: FIPS-197 AES and RFC 4231 HMAC-SHA256.
  - KD packet codec unit tests.
  - Transcript replay of a recorded session.
  - Live, nightly or manual: a Windows VM with `bcdedit /dbgsettings net`
    (Q8).
  - A negative control: a wrong key must fail the handshake with a typed
    error, not hang.
- **Must not regress:** 1.1 and 1.2 suites, and the `unsafe` count.

## Consequences

### Positive

- An architecture costs a table row, a layout and conformance tests. An OS or
  remote target costs one transport. Neither touches the session, the CLI or
  the JSON contract.
- The capability report stops claiming support it does not have.
- One `unsafe`-free RSP client brings remote processes, kernels and bare metal
  on every architecture in the table.
- rr, `debug/1` providers and native backends share one stop model and one
  register naming (SLEIGH).

### Costs and risks

- The 1.1 extraction touches all three native backends at once. The byte-
  identical capability snapshot and the unchanged live suites are what keep it
  "no behavior change". macOS live tests are manual, so the PR must report that
  run explicitly.
- KDNET depends on a partly undocumented protocol and on crypto code written
  in-house. Both carry review cost, and live testing needs a VM outside per-PR
  CI.
- `fission-dynamic` depended on `fission-plugin` through
  `interactive_runtime` when this ADR was written. The crate has since been
  removed (#2141), and its event bus now lives in `fission-dynamic`
  (`src/app/events.rs`).

### Not decided here

- Non-stop RSP mode, tracepoints, and reverse execution over RSP (`bs`/`bc`)
  beyond rr.
- A persistent debug daemon (RFC 0001 Q4 said no for 1.x).
- macOS kernel debugging (KDP).

## Open questions for the owner

**Decision (2026-12-08):** the owner accepted Q1–Q9 as recommended. The
recommended answers below are the decisions.

1. **Q1. Where do the program-counter and stack-pointer names come from?**
   `fission-cspec` parses the pspec, but it pulls `fission-midend-core`.
   **Recommended:** take them from the emulator's `ArchInfo`, which is already
   in the closure and keyed by the same language id. Add a test-only
   dev-dependency on `fission-cspec` that asserts `ArchInfo` agrees with the
   pspec and cspec for every row. That keeps one source in production and no
   midend crate in the debugger.
2. **Q2. Should rr move from GDB/MI (`rr replay -i`, which needs gdb
   installed) to the RSP client (`rr replay -s`)?** **Recommended:** yes, as a
   separate PR after 1.2. It removes gdb as a run-time requirement and the
   hand-written GDB numbering in `fission-ttd`. `TimeTravelDebugger` stays.
3. **Q3. Should the AArch64 Linux capability defect be fixed before 1.1?**
   **Recommended:** yes, as a 1.0.x patch. On non-x86-64 Linux hosts, report
   breakpoints, stepping and registers as `unsupported`
   (`native_debugger_not_implemented`, an existing reason), and make
   `set_sw_breakpoint` refuse instead of writing `0xCC`. No new field or value,
   so it is a patch.
4. **Q4. Is a new value in an existing open string field a minor change?** The
   fields are `backend`, `reason`, `requirements`, and the new `transport`.
   **Recommended:** yes. Add it to `VERSIONING.md` in the same note as RFC 0001
   Q12 (new error codes are minor). Clients treat an unknown value as unknown.
5. **Q5. What may KDNET implementers read?** **Recommended:** Microsoft's
   public documentation and published headers. GPL sources may be read but
   never copied, with every structure's source recorded in a `PROVENANCE.md`,
   as the GPL-read encodings rule already requires for SLEIGH. `vendor/`
   stays read-only.
6. **Q6. Should there be a serial transport for kgdb?** It needs `termios`,
   which means `unsafe`. **Recommended:** not in 1.2. Use TCP only, and
   document serial-to-TCP bridges (`agent-proxy`, QEMU `-serial tcp:`).
   Revisit if users ask.
7. **Q7. What happens to RFC 0001 milestone P4 (`kd-gdbstub` reference
   provider)?** **Recommended:** keep it only as a `debug/1` protocol
   conformance fixture in fission-plugin-api, renamed so it does not read as
   Fission's kernel-debug path. Amend RFC 0001 §9.1 to point at this ADR.
8. **Q8. Where does KDNET run live?** **Recommended:** a nightly job against
   an Azure Windows VM, gated on a repository secret, plus transcript replay
   in every PR. No live kernel in per-PR CI.
9. **Q9. When does native Windows ARM64 (`aarch64-pc-windows-msvc`) ship?**
   **Recommended:** after 1.1, as a 1.4 candidate. It needs an ARM64
   `CONTEXT` layout plus a release target and a CI runner. The ISA row
   already exists then.
