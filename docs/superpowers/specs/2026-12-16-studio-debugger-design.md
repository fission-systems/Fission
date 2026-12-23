# Studio debugger: run a whole program in Fission's emulator

**Date:** 2026-12-16
**Status:** Design approved by the owner; plan next
**Related:** ADR 0024 (Studio is a client of the CLI's JSON contract),
`web/studio/README.md`, `crates/fission-wasm/README.md`

## Intent

Fission Studio (studio.fission-systems.dev) becomes a real debugger, not only
a demo. A visitor drops an x86/x86-64 ELF or PE file, runs the whole program
from its entry point with the argv and stdin they choose, and follows it to a
crash or an exit. They stop on breakpoints and watchpoints, read the call
stack, the memory and the output, and step backwards from the crash to its
cause. Typical case: the stripped `-O2` `compress` from the blog post
(`blog/agent-on-a-stripped-o2-binary.html`), whose overflowing `strcpy`
in `comprexx` crashes on a long file name.

Why the emulator: native debugging cannot run in a browser tab, and Fission
already has a p-code emulator that loads ELF/PE images, simulates the Linux
and Windows process environment and records execution for time travel. The
debugger is that emulator with a UI.

## What exists today (measured 2026-12-16 on `origin/main` 90f59af5e)

- Studio's emulator pane starts at the selected function: it writes a fake
  return address that points at the program entry, sets SP and PC, and runs
  (`startEmulator` in `web/studio/app.js`). Controls: step, step back, step
  over, run to return, continue, breakpoints, editable registers, 64 bytes of
  memory, an event log. Keys F11, Shift+F11, F10, F5.
- `fission-wasm`'s `emu.create` already launches the whole image from its
  entry (`EmulatorBackend::launch_loaded`) and accepts `args`; Studio never
  sends them and then overrides PC.
- The engine already runs whole programs:
  `fission_cli debug --emulator session compress -c continue` ran the blog
  binary from entry to exit in 849 steps (0.37 s wall on the dev Mac), wrote
  its output header as an `output` event and exited with code 2.
- `Emulator::seed_stdin` exists (`crates/fission-emulator/src/core.rs`);
  neither the CLI nor `fission-wasm` exposes it.
- `EmulatorBackend::set_memory_breakpoint` is implemented with the
  emulator's watchpoints; `fission_cli debug mem-bp` reaches it, but
  `fission-wasm` has no op for it.
- `step_out` is implemented in the emulator backend; `fission-wasm` has no op.
- No call stack is tracked anywhere in the emulator or the debug backend.
- **The acceptance scenario does not run today.** `compress` is dynamically
  linked and imports `strcpy`, `strcat`, `__xstat`/`__lxstat`/`__fxstat`,
  `utime`, `chmod`, `chown`, `unlink`, `opendir`/`readdir`, `perror` and
  more. The Linux layer has no stub for several of them (`strcpy`, `strcat`
  among them), and an unimplemented call logs "Unimplemented libc function
  ... Returning 0" and continues (`crates/fission-emulator/src/os/linux/mod.rs`).
  So the overflowing copy never happens and the 849-step run never reached
  `comprexx`.
- Watchpoints are checked only for writes made by interpreted p-code
  (`notify_mem` in `interp.rs`); a stub such as `Memcpy` writes guest memory
  directly and trips none.
- Output is reported once through `OutputString` events with a high-water
  mark, from fd 1 only; nothing returns the output as of the current step.

## Goals

1. **Two ways to start.** "Run the program" (new): from the image's entry
   point, with argv and stdin typed or loaded from a file. "Run this function"
   (today's behavior) stays.
2. **Output console.** The guest's stdout (and stderr) as the program writes
   it, from the session's `output` events.
3. **Call stack.** The frames active at the stop; clicking one selects that
   function and its decompiled line (via `line_mappings`), as clicking an
   instruction does today.
4. **Memory view.** Go to an address (or a register's value) and scroll;
   unmapped ranges shown as such, not as zeros.
5. **Write watchpoints.** Stop when a range is written; the stop names the
   writing instruction and the address.
6. **Rewind from a stop.** After a crash or exit, step back and seek
   backwards with the existing TTD recording (`emu.reverse_step`, `emu.seek`),
   including to the step that wrote a watched range.
7. **Step out** (run to the caller of the current frame).
8. **No silent fabrication.** In a debugger session, a call to a library
   function with no stub stops the run with an `unimplemented: <name>` stop at
   the call site instead of returning 0 (owner decision 2026-12-16). Other
   callers of the emulator keep their current behavior unless the plan shows
   the change is safe for them.
9. **The stubs `compress` needs**, implemented and tested, so the acceptance
   scenario runs (owner decision 2026-12-16).
10. **Reverse-continue to the last write** (owner decision 2026-12-16): after
    a stop, set a write watchpoint and run backwards through the TTD recording
    to the most recent step that wrote the range.
11. **Runtime memory map** (owner, 2026-12-16): the guest's mappings at the
    stop (start, end, permissions, anonymous or not) from the emulator's page
    map, as `fission_cli debug maps` and `emu.maps`.

## Non-goals

- Native debugging, attaching to processes, or running anything outside
  Fission's emulator.
- New architectures or formats (Mach-O, ARM). The build stays x86 ELF/PE.
- Multi-threaded guests, signals beyond the fault that ends the run, network
  or a host filesystem. The guest gets argv, stdin and the emulator's own VFS.
- Source-level (DWARF) debugging.
- A server, upload or account.

## Anti-goals (a failure even if it "works")

- Analysis or semantics in JavaScript: unwinding the stack from bytes in the
  page, guessing frames from RBP, decoding faults. The page lays out answers.
- A Studio-only capability. Each one is a `fission_cli debug` command with a
  `--json` payload first, then a `fission-wasm` op answering that payload
  (ADR 0024).
- Presenting a guess as a fact: a frame Fission is not sure of, or memory it
  could not read, is marked as such.
- Running the dropped file natively, or loosening the page's CSP.

## Constraints

- AGENTS.md: fix behavior at the canonical owner; typed contracts;
  deterministic output; zero new production dependencies; ISA-agnostic logic
  (call/return tracking implemented once from p-code, not per ISA).
- `fission-wasm` is single-threaded: every run op is bounded by an
  instruction budget (today `run_bounded` with the page's `BUDGET`), and a
  long run is stopped by ending the worker, as today.
- The module's size (32.1 MB) should not grow noticeably.
- Four UI languages (`web/studio/i18n.js`) get every new string.

## Approaches considered

**A. Engine-first, through the CLI contract (chosen).** Add the missing
pieces where they belong: a shadow call stack in `fission-emulator`, the
backend and `fission_cli debug` commands (`backtrace`, stdin for
`init`/`session`), then `fission-wasm` ops answering the same JSON, then the
Studio UI. Slower to a first screen, but every feature is tested natively,
usable from the CLI and MCP, and follows ADR 0024.

**B. Studio-first with page-side logic.** Unwind frames from RBP chains and
stack scans in JavaScript, feed stdin by writing guest memory from the page.
Fast to show, but it puts analysis in the page (forbidden by ADR 0024), fails
on `-O2` code without frame pointers (the blog binary), and the CLI gains
nothing.

**C. Wasm-only ops.** Add `emu.*` ops in `fission-wasm` that call the
backend directly, with no CLI command. Less work than A, but Studio would do
something the CLI cannot, which ADR 0024 rules out, and the ops would have no
`--json` contract to test against.

The owner agreed on A ("모든 기능은 CLI 명령과 wasm op로 먼저 만들고,
페이지는 결과를 보여 주기만 합니다").

## Design

### Engine (`fission-emulator`, `fission-dynamic`)

- **Shadow call stack** (new; owner `fission-emulator`). The interpreter
  records a frame when it executes a p-code `CALL`/`CALLIND` (callee address,
  call-site address, return address, SP after the call) and pops when control
  reaches a recorded return address with SP at or above the frame's SP
  (handles `longjmp`-style unwinding by popping every frame above). It comes
  from executed p-code, so it is ISA-agnostic and does not depend on frame
  pointers. A SimProcedure (libc stub) call is a frame named by its symbol.
  The stack is part of the TTD snapshot so `seek`/`reverse_step` restore it.
  Frames whose return is not tracked (the run started mid-function, as "Run
  this function" does) are reported with `"origin": "start"` rather than
  invented.
- **Backend:** `EmulatorBackend::backtrace()` returns the frames, innermost
  first; the session JSON gets a `backtrace` payload.
- **stdin:** `EmulatorBackend::launch_loaded` (and `launch`) take an optional
  stdin byte buffer, passed to `Emulator::seed_stdin` before the first
  instruction.
- **Missing stubs** (new PR, before the Studio UI): list `compress`'s imports
  that have no Linux stub, implement each from its manual page with unit
  tests, including the error paths the program takes (`ENAMETOOLONG` from the
  stat family and `open`, `perror`'s output on stderr). Add an
  "unimplemented call stops" mode the debug backend turns on; the stop names
  the function and the call site.
- **Stub writes trip watchpoints** (owner decision): stubs write guest memory
  through a path that runs the same watch check as p-code stores. The hit is
  attributed to the call instruction (the guest instruction that is
  executing) with the stub's frame on top of the call stack, so the stop reads
  "written by `strcpy`, called at 0x...".
- **Reverse-continue** (new backend op): from the current step, search the
  recording backwards for the last step at which a write to the watched range
  happened, by replaying from earlier snapshots with the watchpoint armed, and
  seek there. Bounded by the recording; reports "no write recorded" when the
  range was never written after step 0.
- **Output as of a step:** the backend reads the guest's fd 1 and fd 2
  contents up to the current step from the VFS (rewound by `seek`), as a new
  query. The `OutputString` events keep their no-repeat rule; the new query is
  how a client redraws after a seek (builder's call, recorded here).
- **Faults and exits** are already events (`process_exited`, the SIGSEGV
  stop); the stop payload names the faulting instruction and address when the
  emulator knows them.

### CLI (`fission-cli`)

- `fission_cli debug --emulator init <PATH> [ARGS]... --stdin <FILE>` and
  `debug session <BINARY> --stdin <FILE> --args ...` (session currently cannot
  pass args; it gains them). `--stdin -` is not supported (stdin carries
  interactive commands).
- `fission_cli debug backtrace [--json]`.
- `fission_cli debug reverse-continue [--json]` (emulator sessions with a
  recording only; uses the session's watchpoints).
- `fission_cli debug output [--json]`: stdout and stderr as of the current
  step.
- Existing `mem-bp`, `rm-mem-bp`, `step-out`, `back-step`, `seek` keep their
  payloads; the emulator rows in `debug capabilities` say they are supported.

### Module (`fission-wasm`)

New ops, each answering the CLI payload of the same command:
`emu.create` gains `stdin` (hex string, as `emu.write_mem` takes bytes);
where to start stays a page concern (for "Run the program" the page does not
override SP and PC); `emu.backtrace`; `emu.set_watchpoint` /
`emu.remove_watchpoint` (`address`, `size`, `kind`: `write` default);
`emu.step_out` (bounded by `budget` like `continue`); `emu.reverse_continue`
(bounded by `budget`); `emu.output`. `emu.read_mem` already
exists; the memory view uses `read_memory_partial` semantics so unmapped bytes
come back as such.

### Studio (`web/studio/`)

- The emulator pane's start button becomes two: "Run the program" with an
  argv field (one argument per line, sent as an array; no shell-style
  splitting) and a stdin box (text, or "load file" for
  bytes); "Run this function" as today.
- New sub-panes: Output (console fed by `output` events, kept across steps,
  rewound with `seek`: the page re-reads it from the session rather than
  keeping its own copy, so a seek never shows output the guest has not
  written yet), Call stack, Memory (address field, page up/down, unmapped
  marked), Watchpoints (list with add/remove).
- A stop on a crash shows the fault and offers "step back" and "go to the
  step that last wrote <address>" when a watchpoint hit is recorded.
- Deep link: none in this round (state is a local file).

## Validation

- Engine: unit tests for call/return tracking (nested calls, tail calls,
  `longjmp`-style pops, recursion, a SimProcedure frame) on hand-built
  programs; TTD seek restores the stack.
- CLI: `tests/` integration on a crate-local fixture; `--json` payload
  snapshots.
- Module: `crates/fission-wasm/tests/contract.rs` for each op, and
  `tests/node/smoke.mjs` against the wasm build.
- Studio: `node --test web/studio/*.test.mjs` for any new pure helpers
  (argv lines, hex/stdin encoding, memory row formatting).
- End to end (acceptance): in a local Studio build, drop the blog's
  `compress`, run the program with a 1,500-character file name argument,
  reach the crash, read the backtrace, set a write watchpoint on the saved
  return address of `comprexx`'s frame, reverse-continue, and land on the
  `call strcpy` with the `strcpy` frame on top. Native comparison is not evidence (AGENTS.md); the
  blog's crash lengths (900/1,100 exit 1, 1,500/5,000 exit 139) are the
  expected behavior to reproduce in the emulator.
- `cargo xtask preflight` before each PR.

## Delivery

The Studio UI (PR 6 below) is built on the GUI overhaul's docked layout
(owner, 2026-12-16: layout A with a Ctrl+K palette) and is planned with that
work, not in this debugger plan. This plan delivers the engine, CLI and module
parts, which the CLI and MCP can use on their own.

Small PRs in order: (1) missing libc stubs + the unimplemented-call stop,
(2) engine call stack + backend, (3) stub writes through watchpoints +
reverse-continue, (4) stdin, session args and output query in the backend and
CLI, (5) `fission-wasm` ops, (6) Studio UI, (7) ADR 0024 note + READMEs.
PR (1) is emulator semantics: its stubs are checked against the manual pages
and unit tests, not against native runs. Studio is deployed through the existing studio release
target.

## Left to the builder

- The exact JSON field names of the `backtrace` payload, following existing
  `session_json.rs` conventions.
- How the frame list maps a frame to a function name (the loaded program's
  function list; unknown addresses shown as `sub_<addr>`, as `list` does).
- UI layout details within the existing pane grid.
