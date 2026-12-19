# Studio Debugger (engine, CLI, module) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make Fission's emulator debug a whole x86/x86-64 Linux program (argv, stdin, honest libc stubs, call stack, watchpoints that see stub writes, reverse-continue, output and memory map), exposed as `fission_cli debug` commands and `fission-wasm` `emu.*` ops that answer the same JSON.

**Architecture:** Behavior lives in `fission-emulator` (stubs, call stack, watch, replay). `fission-dynamic`'s `EmulatorBackend` exposes it. Payload builders in `fission_dynamic::debug::session_json` are shared by `fission_cli debug session` (`debug_session.rs::execute`) and `fission-wasm` (`emulator_op`), so both answer identical JSON. The Studio UI is not in this plan (it rides on the GUI overhaul).

**Tech Stack:** Rust 2024 workspace, clap, serde_json, `wasm32-wasip1`, node `node:wasi` for the module smoke test.

**Spec:** `docs/superpowers/specs/2026-12-16-studio-debugger-design.md`

## Global Constraints

- AGENTS.md rules apply: fix at the owner; no function-name/address/binary-path branches in analysis; ISA-agnostic logic (call/return tracking from p-code, once); zero new production dependencies; deterministic output.
- English everywhere in the repo; commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Branch from `main`; update by merging `origin/main`; never rebase or force-push; stage only intended hunks.
- Stub semantics come from the Linux man pages / glibc ABI, never from running the binary natively (AGENTS.md "Correctness first").
- Each PR passes `cargo fmt --all --check`, `cargo clippy -p <crate> --locked -- -D warnings -A clippy::style -A clippy::complexity`, and `cargo xtask preflight --fast`.
- Constants: `ENOENT = 2`, `ENOTTY = 25`, `ENAMETOOLONG = 36`, `NAME_MAX = 255`, `PATH_MAX = 4096`, `SIGSEGV = 11`.
- Delivery is 6 PRs (A–F below), each a set of tasks; a PR is opened only when all its tasks are green.

## Review Focus

1. **Continuing after an `unimplemented` stop** must stop again at the same call, never fall back to "return 0" (Task 5 test `continue_after_unimplemented_stops_again`).
2. **Deep recursion** (100,000 nested calls) must not make `backtrace` unbounded: at most 256 frames returned plus `total` (Task 7 test `backtrace_is_capped_with_total`).
3. **A stub write that only partly overlaps a watch** (a 1,500-byte `strcpy` crossing an 8-byte watched return slot) must hit (Task 8 test `strcpy_over_watched_slot_hits_at_call_site`).
4. **Reverse-continue when old snapshots were evicted** must say the history starts at step N, not "no write" (Task 9 test `reverse_continue_reports_truncated_history`).
5. **Empty stdin vs no stdin**: `--stdin` of an empty file gives immediate EOF; no `--stdin` keeps today's behavior (Task 10 test `empty_stdin_reads_eof`).

---

## PR A: honest libc for `compress`

### Task 1: The `compress` acceptance fixture and failing test

**Files:**
- Create: `crates/fission-emulator/fixtures/compress_o2_stripped.elf` (copy of the blog's `compress`, sha256 `e5750a5e…05fb`, 19,976 bytes)
- Create: `crates/fission-emulator/fixtures/compress_o2_stripped.PROVENANCE.md` (source: ncompress 4.2.4 public domain; the exact `zig cc` line and `llvm-objcopy --strip-all` from the blog's `build.sh`; sha256)
- Create: `crates/fission-emulator/tests/integration/compress_debug.rs` (register in the integration `main.rs`/`mod` list)

**Interfaces:**
- Produces: helper `fn launch_compress(args: &[&str], stdin: Option<&[u8]>) -> Emulator` in `tests/common/` using `os::linux::loader::load_elf_with_args` exactly as `EmulatorBackend::launch_loaded` does.

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn long_name_crashes_with_sigsegv() {
    let name = "A".repeat(1500);
    let mut emu = launch_compress(&[&name], None);
    emu.set_strict_hle(true);
    emu.max_inst = Some(5_000_000);
    emu.run().unwrap();
    assert_eq!(emu.exit_signal, Some(11));
    assert_eq!(emu.metrics.total_hle_misses(), 0);
}

#[test]
fn name_of_900_exits_1_with_message() {
    let name = "A".repeat(900);
    let mut emu = launch_compress(&[&name], None);
    emu.set_strict_hle(true);
    emu.run().unwrap();
    assert_eq!(emu.exit_code, Some(1));
    assert!(String::from_utf8_lossy(&emu.guest_stderr_bytes()).contains("File name too long"));
}
```

(Use the emulator's real field/method names for exit code, signal and run; add `metrics.total_hle_misses()` and `guest_stderr_bytes()` if absent. Lengths and outcomes are the blog's recorded ones: 900/1,100 exit 1, 1,500/5,000 SIGSEGV.)

- [ ] **Step 2: Run, expect FAIL** — `cargo nextest run -p fission-emulator compress_debug` fails (missing stubs / no `set_strict_hle`).
- [ ] **Step 3: Commit the fixture and the red tests marked `#[ignore = "needs PR A stubs"]`**; Task 5 removes the ignore.

### Task 2: String and process stubs

**Files:** Modify `crates/fission-emulator/src/os/linux/libc.rs`, `crates/fission-emulator/src/os/linux/mod.rs`; tests beside the code in `libc.rs`'s test module.

**Interfaces:** Produces `Emulator::errno_address(&mut self) -> Result<u64>` (allocates one 4-byte cell on first use from the existing scratch/heap allocator, kept in `GuestRuntimeState` so TTD restores it) and `Emulator::set_errno(&mut self, value: i32) -> Result<()>`.

- [ ] **Step 1: Tests** — `strcpy_copies_through_nul_and_returns_dest`, `strcat_appends_and_returns_dest`, `rindex_finds_last_and_null_when_absent`, `strtol_parses_base_10_16_0_and_sets_endptr`, `isatty_returns_0_and_sets_enotty`, `signal_returns_sig_dfl`, `errno_location_is_stable_nonzero_writable`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** `Strcpy`, `Strcat`, `Rindex` (also register as `strrchr`), `Strtol`, `Isatty`, `Signal` (returns 0 = `SIG_DFL`, records nothing), and replace the `__errno_location` `NopOk` registration with `ErrnoLocation` returning `errno_address()`. All guest writes go through `emu.state.write_space` for now (Task 9 reroutes them).
- [ ] **Step 4: Run, expect PASS.** `cargo nextest run -p fission-emulator libc`
- [ ] **Step 5: Commit.**

### Task 3: File-system stubs with Linux errors

**Files:** Modify `libc.rs`, `mod.rs`, `crates/fission-emulator/src/os/vfs.rs` (directory listing helper only if missing).

**Interfaces:** Produces `fn path_error(path: &[u8]) -> Option<i32>` in `libc.rs`: `Some(ENAMETOOLONG)` when `path.len() >= PATH_MAX` or any `/`-separated component exceeds `NAME_MAX`, else `None`. Every path-taking stub (existing `stat` family and `open` included) calls it first, sets errno and returns -1.

- [ ] **Step 1: Tests** — `stat_of_long_component_is_enametoolong`, `open_of_long_component_is_enametoolong`, `lxstat_matches_xstat_for_regular_file`, `unlink_removes_vfs_file_and_enoent_after`, `utime_chmod_chown_succeed_on_known_path_enoent_otherwise`, `opendir_readdir_closedir_lists_vfs_dir_then_null`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** `__lxstat`/`__lxstat64` (same as `Stat::Versioned` – no symlinks in the VFS), `Unlink`, `Utime`, `Chmod`, `Chown`, `Opendir`/`Readdir`/`Closedir` (a `DIR*` is a guest-heap handle; `readdir` returns a `struct dirent` in guest memory with glibc x86-64 layout: `d_ino` u64, `d_off` i64, `d_reclen` u16, `d_type` u8, `d_name[256]`).
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit.**

### Task 4: Linux stdio stubs

**Files:** Create `crates/fission-emulator/src/os/linux/stdio.rs` (keep `libc.rs` from growing); modify `mod.rs`, `crates/fission-emulator/src/os/linux/dynlink/` (data-symbol binding for `stdin`/`stdout`/`stderr`).

**Interfaces:** Produces `LinuxStdio::file_fd(emu: &Emulator, file_ptr: u64) -> Option<u64>`: the three standard `FILE*` values are guest-heap objects created at image setup, and the `stdin`/`stdout`/`stderr` data imports (and `_IO_2_1_std*_`) are bound to cells holding them. Model mirrors `os/windows/crt_stdio.rs` where it fits; do not share code across OS layers unless already shared.

- [ ] **Step 1: Tests** — `fprintf_stderr_lands_in_vfs_fd2`, `fwrite_counts_items_written`, `putc_and_fputc_write_one_byte_return_it`, `fflush_returns_0`, `perror_writes_prefix_colon_strerror_newline` (with errno 36 → `"x: File name too long\n"`), `stderr_import_reads_a_file_that_maps_to_fd2`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** `Fprintf` (reuse `format_printf`), `Fwrite`, `Putc`/`Fputc`, `Fflush`, `Perror` (strerror text table for at least the errnos this plan sets), and the data-import binding.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit.**

### Task 5: Unimplemented calls stop in debug sessions

**Files:** Modify `crates/fission-emulator/src/core.rs` (flag, `RunOutcome`), `crates/fission-emulator/src/os/env.rs` (`HleResult`), `os/linux/mod.rs` and the Windows HLE miss path (`os/windows/hle.rs`), `crates/fission-dynamic/src/debug/emulator_backend.rs`.

**Interfaces:**
- Produces: `Emulator::set_strict_hle(&mut self, on: bool)`; `HleResult::Unimplemented(String)`; `RunOutcome::Unimplemented { name: String, call_site: u64 }` (`RunOutcome` loses `Copy` if it has it; fix call sites). The run loop stops *before* the stub runs, PC left at the import so a later `continue` re-dispatches and stops again.
- Backend: `launch_loaded` and `launch` call `set_strict_hle(true)`; `stop_reason()` returns `"unimplemented:<name>"`; `event_for_outcome` emits `DebugEvent::UnimplementedCall { name, address }`, rendered by `session_json::event_json` as `{"event":"unimplemented_call","name":…,"address":"0x…"}`.
- Non-debug callers (`verify`, `call`, `sandbox`, `fuzz`) keep `strict_hle = false`.

- [ ] **Step 1: Tests** — in `fission-emulator`: `strict_miss_stops_with_name_and_call_site`, `non_strict_miss_still_returns_0`, `continue_after_unimplemented_stops_again`; in `fission-dynamic`: `backend_stop_reason_names_unimplemented_call`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Remove the `#[ignore]` from Task 1; run** `cargo nextest run -p fission-emulator compress_debug` and the new tests: PASS. If Task 1 still stops `unimplemented:<x>`, add that stub to Task 2/3/4's file in the same style, with a man-page-based test, and rerun.
- [ ] **Step 5: Run** `cargo nextest run -p fission-emulator -p fission-dynamic` and `python3 scripts/ci/verify_gate.py` (the verify baseline must not move: strict mode is off there).
- [ ] **Step 6: Commit; open PR A** ("emulator: libc stubs for real programs, and an unimplemented call stops a debug session").

## PR B: call stack

### Task 6: Shadow call stack in the emulator

**Files:** Create `crates/fission-emulator/src/call_stack.rs`; modify `crates/fission-emulator/src/interp.rs` (the `StepResult::Branch` arm), the compiled/block path if it handles calls separately, `core.rs` (`dispatch_hle_observed`), `crates/fission-emulator/src/sym/state.rs` (`GuestRuntimeState.call_stack`).

**Interfaces:** Produces

```rust
pub enum FrameOrigin { Call, Start }
pub struct CallFrame {
    pub callee: u64,
    pub call_site: u64,
    pub return_address: u64,
    pub sp_after_call: u64,
    pub procedure: Option<String>, // set when the callee is an HLE stub
    pub origin: FrameOrigin,
}
impl Emulator {
    pub fn call_stack(&self) -> &[CallFrame]; // outermost first
}
```

Rules: push on a p-code `CALL`/`CALLIND` branch (`call_site` = the instruction's address, `return_address` = its fallthrough, `sp_after_call` = SP after the instruction). When execution reaches an address equal to some frame's `return_address` with SP strictly above that frame's `sp_after_call`, pop that frame and every frame above it (covers `ret`, stub returns and `longjmp`). A `JumpTo` from an HLE (`__libc_start_main` → `main`) pushes a frame with `call_site` = the stub's call site. Stored in `GuestRuntimeState` so TTD `seek` restores it. `FrameOrigin::Start` is reserved for the outermost frame of a run that began mid-function (Studio's "Run this function"); the op that creates it belongs to the GUI plan, so only `Call` is produced here.

- [ ] **Step 1: Tests** (hand-built p-code/ELF programs in `tests/integration/call_stack.rs`): `nested_calls_build_and_unwind`, `recursion_depth_tracks_exactly`, `tail_jump_keeps_caller_frame`, `longjmp_style_pop_drops_all_inner_frames`, `stub_call_frame_has_procedure_name`, `seek_restores_call_stack`, `call_stack_same_under_step_and_continue`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo nextest run -p fission-emulator call_stack` → PASS; then whole crate.
- [ ] **Step 5: Commit.**

### Task 7: Backtrace in the backend and the CLI

**Files:** Modify `crates/fission-dynamic/src/debug/emulator_backend.rs`, `.../session_json.rs`, `crates/fission-cli/src/cli/args/debug.rs` (`DebugCommand::Backtrace(DebugJsonArgs)`), `crates/fission-cli/src/cli/oneshot/debug_session.rs` (`execute`), `crates/fission-cli/src/cli/oneshot/debug.rs` (one-shot refusal like `back-step`), `crates/fission-cli/tests/debug_session_cli.rs`.

**Interfaces:**
- `EmulatorBackend::backtrace(&self) -> FissionResult<Vec<CallFrame>>`
- `session_json::backtrace_json(frames: &[CallFrame], binary: &LoadedBinary) -> Value` →
  `{"action":"backtrace","total":N,"frames":[{"index":0,"callee":"0x…","call_site":"0x…","return_address":"0x…","symbol":"strcpy"|null,"procedure":"strcpy"|null,"origin":"call"|"start"}]}` — innermost first, at most 256 frames; `symbol` only from an exact symbol at `callee`.

- [ ] **Step 1: Tests** — `backtrace_json_innermost_first`, `backtrace_is_capped_with_total`, CLI `debug_session_backtrace_on_fixture` (session on the compress fixture: `-c "bp <strcpy call site>" -c continue -c backtrace --json`; assert top frame `procedure` is null and second frame's callee is `comprexx`'s address found via the fixture's `list`).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo nextest run -p fission-dynamic -p fission-cli debug` → PASS.
- [ ] **Step 5: Commit; open PR B.**

## PR C: watchpoints see stubs; reverse-continue

### Task 8: Route stub writes through the watch check

**Files:** Modify `core.rs` (`WatchHit`, new writer), every guest-memory write in `os/linux/libc.rs`, `os/linux/stdio.rs`, `os/windows/*` stubs.

**Interfaces:** `Emulator::hle_write(&mut self, addr: u64, bytes: &[u8]) -> Result<()>`: writes, then `notify_mem(addr, len, true, <first ≤8 bytes LE>)`. `WatchHit` gains `procedure: Option<String>`; when the write comes from an HLE, `pc` is the top frame's `call_site` and `procedure` its name. The run loop checks `watch_pending()` after each HLE dispatch.

- [ ] **Step 1: Tests** — `strcpy_over_watched_slot_hits_at_call_site`, `memcpy_outside_watch_does_not_hit`, `pcode_store_hit_has_no_procedure`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement**; `rg "state.write_space" crates/fission-emulator/src/os` must return only `hle_write`'s own body.
- [ ] **Step 4: Run** crate tests → PASS.
- [ ] **Step 5: Commit.**

### Task 9: Reverse-continue

**Files:** Create `crates/fission-emulator/src/reverse.rs`; modify `emulator_backend.rs`, `session_json.rs`, CLI args/`debug_session.rs`/`debug.rs` (`DebugCommand::ReverseContinue`), CLI tests.

**Interfaces:**
- `pub enum ReverseOutcome { Hit(WatchHit), NoWrite { searched_from: u64 }, HistoryTruncated { first_step: u64 } }`
- `Emulator::reverse_continue(&mut self, budget: Option<u64>) -> Result<ReverseOutcome>`
- `ExecutionBackend`-free method `EmulatorBackend::reverse_continue(&mut self) -> FissionResult<ReverseOutcome>`; payload `{"action":"reverse_continue","outcome":"hit"|"no_write"|"history_truncated", …execution_progress fields, "hit":{address,size,value,pc,step,procedure}|null, "first_step":N|null}`.

Algorithm (not determined by the signature):

```text
now = current step; watches = armed watchpoints (error if none)
for each snapshot step s in recorded snapshots < now, latest first:
    seek(s); run forward with watches armed, collecting every hit with hit.step < now
    (do not stop at the first; budget = now - s instructions)
    if any: seek(last.step) and return Hit(last)
if the recorder's first snapshot > 0: seek(now); return HistoryTruncated{first_step}
seek(now); return NoWrite{searched_from: now}
```

- [ ] **Step 1: Tests** — `reverse_continue_lands_on_last_write`, `reverse_continue_without_write_returns_and_stays`, `reverse_continue_reports_truncated_history`, `reverse_continue_without_watch_is_an_error`, `reverse_continue_restores_call_stack_at_hit`, CLI `debug_session_reverse_continue_on_compress` (run 1,500-char name to the SIGSEGV, `mem-bp` write on `comprexx`'s saved return slot read from `backtrace`/`regs`, `reverse-continue` → hit `procedure == "strcpy"`).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo nextest run -p fission-emulator reverse` and CLI tests → PASS.
- [ ] **Step 5: Commit; open PR C.**

## PR D: stdin, session args, output, maps

### Task 10: stdin and session arguments

**Files:** `emulator_backend.rs`; CLI `args/debug.rs` (`DebugInitArgs.stdin: Option<PathBuf>`, `DebugSessionArgs.stdin: Option<PathBuf>`, `DebugSessionArgs.args: Vec<String>` as repeatable `--arg`), `debug.rs`, `debug_session.rs`; CLI tests.

**Interfaces:** `EmulatorBackend::set_stdin(&mut self, bytes: Option<Vec<u8>>)`, applied by `launch_loaded`/`launch` via `Emulator::seed_stdin` before the first instruction. `--stdin` with a native backend is an error naming the flag. `--stdin -` is refused.

- [ ] **Step 1: Tests** — `stdin_bytes_reach_read`, `empty_stdin_reads_eof`, `no_stdin_keeps_default`, `session_arg_reaches_argv`, `stdin_with_native_backend_is_refused`, `stdin_dash_is_refused`.
- [ ] **Step 2–4: Red, implement, green** (`cargo nextest run -p fission-cli debug -p fission-dynamic`).
- [ ] **Step 5: Commit.**

### Task 11: Output and memory map queries

**Files:** `emulator_backend.rs`, `session_json.rs`, CLI args/`debug_session.rs`/`debug.rs` (`DebugCommand::Output(DebugJsonArgs)`, `DebugCommand::Maps(DebugJsonArgs)`), CLI tests.

**Interfaces:**
- `EmulatorBackend::output(&self) -> FissionResult<(Vec<u8>, Vec<u8>)>` (fd 1 and fd 2 VFS contents at the current step; rewinds with `seek`).
- `session_json::output_json(stdout: &[u8], stderr: &[u8]) -> Value` → `{"action":"output","stdout":{"text":…lossy,"hex":…,"bytes":N},"stderr":{…}}`
- `EmulatorBackend::maps(&self) -> FissionResult<Vec<GuestMapping>>`; `session_json::maps_json` → `{"action":"maps","mappings":[{"start":"0x…","end":"0x…","perms":"r-x","anon":false}]}`, sorted by start.
- `fission_cli debug read <addr> --size N --partial` (and `emu.read_mem` with `"partial": true` in Task 12) uses `read_memory_partial`: `{"action":"read","address":…,"size":N,"bytes":"<hex, unmapped bytes as ??>","unmapped":[["0x…","0x…"]]}`, so the memory view shows unmapped ranges as such (spec goal 4).
- `debug capabilities` for the emulator lists `backtrace`, `reverse_continue`, `output`, `maps`, `mem_bp` as supported.

- [ ] **Step 1: Tests** — `read_partial_marks_unmapped_bytes`, `output_after_seek_excludes_later_writes`, `output_hex_round_trips_binary`, `maps_lists_image_stack_sorted_with_perms`, `capabilities_list_new_ops`.
- [ ] **Step 2–4: Red, implement, green.**
- [ ] **Step 5: Commit; open PR D.**

## PR E: module ops

### Task 12: `fission-wasm` ops

**Files:** Modify `crates/fission-wasm/src/lib.rs` (`emu.create` + `emulator_op`), `crates/fission-wasm/tests/integration.rs`, `crates/fission-wasm/tests/node/smoke.mjs`, `crates/fission-wasm/README.md` (op list).

**Interfaces (request → payload builder):**
- `emu.create` gains `"stdin": "<hex>"` → `set_stdin` before `launch_loaded`.
- `emu.backtrace` → `backtrace_json`; `emu.output` → `output_json`; `emu.maps` → `maps_json`.
- `emu.set_watchpoint {address,size,kind:"write"|"read"|"access" (default "write")}` / `emu.remove_watchpoint {address}` → same JSON as CLI `mem-bp` / `rm-mem-bp`.
- `emu.read_mem` gains `"partial": true` → the Task 11 partial read payload.
- `emu.step_out {budget?}` and `emu.reverse_continue {budget?}` through `run_bounded`.

- [ ] **Step 1: Tests** — in `integration.rs`, one per op comparing the module's `result` to the CLI's `--json` payload for the same session steps (the existing contract pattern), plus `create_with_stdin_feeds_read`. In `smoke.mjs`, the acceptance sequence on the compress fixture: create with `args:[1500×"A"]` → `emu.continue` (budget 5,000,000) → stop reason `signal:11` → `emu.backtrace` → `emu.set_watchpoint` on the saved return slot → `emu.reverse_continue` → `hit.procedure === "strcpy"`.
- [ ] **Step 2: Run, expect FAIL** — `cargo nextest run -p fission-wasm`.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** native tests, then build `cargo build --release -p fission-wasm --target wasm32-wasip1` (README's `CFLAGS_wasm32_wasip1`) and `node crates/fission-wasm/tests/node/smoke.mjs target/wasm32-wasip1/release/fission_wasm.wasm crates/fission-dir/testdata/ground_truth_fixture.elf crates/fission-emulator/fixtures/compress_o2_stripped.elf` → PASS. Record module size before/after in the PR (spec: should not grow noticeably).
- [ ] **Step 5: Commit; open PR E.**

## PR F: docs

### Task 13: ADR and READMEs

**Files:** `docs/adr/0024-studio-browser-workbench.md` (dated update: Studio is a whole-program emulator debugger; strict HLE in debug sessions), `crates/fission-wasm/README.md` (ops, limits), `web/studio/README.md` (debugger ops available, UI pending the GUI overhaul), `crates/fission-emulator/README.md` if it lists stubs.

- [ ] **Step 1: Edit; run** `cargo xtask preflight --fast` → PASS.
- [ ] **Step 2: Commit; open PR F.**
