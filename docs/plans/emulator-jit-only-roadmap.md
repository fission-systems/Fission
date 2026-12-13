# Fission Emulator Roadmap (JIT-Only, QEMU Cleanroom Reference)

> **Superseded (2026-12-02).** The emulator no longer has a JIT: the Cranelift
> JIT was removed and the p-code interpreter, with a decoded-block cache, is the
> only engine. Measurements and the decision are in
> `docs/validation/2026-12-02-emulator-jit-vs-interpreter.md`. This document is
> kept as history.

**Status:** active  
**Policy:** Cranelift JIT is the **only** execution engine. No interpreter fallback.  
**Reference:** `vendor/qemu-11.0.2` is structural/algorithmic reference only — **no link, no bind, no copy, no runtime dependency**.

## Hard constraints

1. **JIT only** — guest instructions are Sleigh-lifted to P-Code, then Cranelift-compiled to host code.
2. **No QEMU/Unicorn/Capstone/Z3** dependencies in production paths.
3. **Not a decompiler repair layer** — semantic bugs belong in `fission-pcode` / `fission-sleigh`.
4. **Symbolic / TTD / HLE** stay pure Rust (`fission-solver`, `fission-ttd`, OS HLE modules).

## QEMU → Fission mapping (cleanroom)

| QEMU concept (reference) | Fission owner | Notes |
|---|---|---|
| TranslationBlock + TB cache | `jit/cache.rs` `JitCache` | Guest PC → host func; page→blocks for invalidation |
| TCG opcode lowering | `jit/compiler.rs` | P-Code → Cranelift IR (not TCG ops) |
| SoftMMU / page flags | `pcode/page_map.rs` | PAGE_READ/WRITE/EXEC-shaped flags, no QEMU code |
| linux-user `mmap` / `brk` | `os/linux/syscall.rs` + `PageMap` | Real region allocation, not fixed stubs |
| TB invalidate on code write | `jit_write_space` SMC path | Exec-page write → `invalidate_page` |
| cpu_loop / helpers | `core.rs` run loop + JIT callbacks | HLE traps, CallOther |
| linux-user syscalls | `os/linux/*` SimProcedure registry | Expand coverage incrementally |
| signal queue / delivery | `os/linux/signal.rs` + run-loop | Pending/blocked/actions; between-TB delivery |
| PE process image | `os/windows/image_info.rs` | Symmetric to ELF ImageInfo |

## Current architecture

```
guest PC
  → JitCache lookup
  → (miss) Sleigh decode/lift → Cranelift compile → publish hard-chain → run
  → host fn(*mut Emulator) -> next_pc  (hard-chain absolute/fallthrough via chain_table)
  → process_pending_signals()
  → HLE magic-address trap check
  → optional TTD snapshot
```

Callouts: `jit_read_space` / `jit_write_space` / `jit_call_other` / `jit_exit_tb` / `jit_hle_trap`.

## Phased plan

### Phase A — Correctness substrate

- [x] JIT-only policy enforced in `run_instruction` (compile fail is hard error)
- [x] Correct LOAD/STORE lowering (space + pointer)
- [x] Intra-instruction relative BRANCH/CBRANCH via per-op Cranelift blocks
- [x] CallOther → `jit_call_other` (syscall/sysenter → HLE)
- [x] Guest `PageMap` + section/stack mapping + real `mmap`/`brk`
- [x] SMC invalidation on writes to EXEC pages
- [x] Float ops via host callouts (`jit_float_binop` / `jit_float_unop`)
- [x] >8B varnodes via bulk `jit_read_bytes` / `jit_write_bytes`
- [x] SLA-native space-id resolution (`SpaceLayout` from compiled frontend)
- [x] Soft direct TB chaining (`jit_chain`, depth-bounded)

### Phase B — User-mode depth (QEMU linux-user inspired)

- [x] Expand x86-64 Linux syscalls (openat, writev, uname, arch_prctl, mmap/mprotect/munmap, clock_gettime, getrandom, futex stub, …)
- [x] ELF load `ImageInfo` (argc/argv/envp/auxv, stack, brk base)
- [x] PageFault enforcement on RAM (`enforce_page_faults` + `PageMap` R/W checks)
- [x] Windows HLE growth (VirtualAlloc maps pages, file/console, TLS, GetLastError, codepage, …)
- [x] Linux signal delivery (`SignalState`, kill/tkill/rt_sigaction/procmask/sigreturn; between-TB)
- [x] PE `PeImageInfo` (sections/prot, stack, PEB/TEB, heap, entry/SP) — ELF-symmetric

### Phase C — Performance (QEMU TCG-inspired)

- [x] Multi-instruction TBs (up to 8 insns; stop on absolute branch / page / cached edge)
- [x] Soft direct block chaining (`jit_chain`)
- [x] Hard chaining via **global** guest-PC → host-fn table (`jit_exit_tb`) — fallthrough **and absolute** branch/call
- [x] CallOther flush **+ reload** (HLE cannot be clobbered by stale SSA at TB exit)
- [x] Persistent register cache (`MachineState::reg_cache` for 8B-aligned register space)
- [x] Zero-callout host reg file loads (`host_reg_file` + `jit_host_reg_base`)
- [x] Zero-callout host reg file stores (IR `store` to `host_reg_file` in `store_vn`)
- [x] Mid-TB register access zero-callout (IR load/store to `host_reg_file`);
      CallOther/TB-exit still one writeback per dirty unique/ram (and reg for AddressSpace)
- [x] Pure-Rust softfloat for every float p-code op, always on (#1930; integer IEEE 754, guest NaN and
      float-to-int rules from `ArchInfo`). The `softfloat` cargo feature is now a no-op alias kept for CI.

### Phase D — Analysis features

- [x] TTD: enable `tracing_memory` on `with_ttd`, clear deltas after record, disable chain while recording
- [x] TTD: recompute remaining steps after nearest-snapshot restore (`ttd_seek`)
- [x] Symbolic CBranch gate (`jit_sym_cbranch_gate` → `sym_events` + `sym_stop_requested`)
- [x] JIT shadow prop: COPY/LOAD/STORE + int ALU/compare
- [x] Full symbolic AST on JIT ALU (`jit_shadow_binop` builds `SymExpr` Add/Sub/…/Eq)
- [x] Unary/float AST: `jit_shadow_unop` + solver IEEE float theory (`FAdd`/`FNeg`/… with concrete fold)
- [x] Float theory SAT bit-blast: AIG lowering for `FNeg`/`FAbs`/`FIsNan`/cmp + free-bit `FAdd`/`FMul`/…
- [x] CallOther register dirty → one `jit_reg_bulk_flush` callout (not N× write_space)
- [x] TB-exit register writeback also uses `jit_reg_bulk_flush` (unique/ram still per-slot)
- [x] Exploration manager clears stop flag between forks (`sym/manager.rs`)

### Phase E — Maturity / smoke (in progress)

- [x] `EmulatorMetrics` (unimplemented ops, syscalls, TB/chain counters)
- [x] JIT: Piece / Extract / Insert / LzCount / SegmentOp
- [x] Optional E2E smoke (`tests/smoke_linux_hello.rs`, opt-in `FISSION_SMOKE_ELF` only)
- [x] Direct CALL address fix + x86 userop fallback (syscall)
- [x] CallOther mid-TB dirty register flush (HLE sees current SSA)
- [x] Checked-in tiny ELF fixture: `testdata/linux_x64_hello_sys.elf` + `smoke_ci_fixture_hello_sys`
- [x] PE ExitProcess fixture: `testdata/win_x64_exit.exe` + `smoke_pe_exit_process`
- [x] PE WriteFile fixture: `testdata/win_x64_write.exe` + `smoke_pe_write_file`
- [x] Unimplemented-opcode budget gate (`EmulatorMetrics::check_unimplemented_budget`)
- [x] IAT table + GetProcAddress dynamic trampolines + CRT bootstrap stubs
- [x] CLI sandbox: `--json` / `--metrics-out` / `--max-unimpl-*` / `--fail-on-budget`
- [x] Dynamic-linked ELF GOT/`iat_symbols` from JUMP_SLOT/GLOB_DAT (`fission-loader`)
- [x] Dyn ELF run without ld.so: `__libc_start_main` JumpTo(main) + puts HLE + GOT patch
- [x] Dynlink scaffold: PT_INTERP parse, `DynlinkMode::{Static,HleGot,Interpreter}`,
      opt-in host ld.so map (`FISSION_ENABLE_DYNLINK` + `FISSION_LD_SO`)
- [x] Dynlink bootstrap: VFS seed/alias for main binary, openat/read, file-backed mmap,
      `apply_rela_x86_64` (RELATIVE/JUMP_SLOT/GLOB_DAT)
- [x] DT_NEEDED shared-lib load loop + BIND_NOW (`DynlinkMode::SharedLibs`, `FISSION_LIB_PATH`)
- [x] Lazy PLT bind (`FISSION_LAZY_BIND=1`): GOT markers → first-call bind → JumpTo / nested HLE
- [x] ELF load order: map sections → `prepare_dynlink`/RELA → stack (RELA no longer wiped)
- [x] GOT patch preserves mini-dynlink resolved targets (`is_resolved_got_target`)
- [x] HLE quality metrics: `hle_misses` / `unknown_syscalls` + `check_hle_budget` / CLI `--max-hle-misses`
- [x] Bump heap HLE: `malloc`/`calloc` via `brk`; `printf` `%s/%d/%x/%p/%%` (+ `l`)
- [x] libc HLE: `strlen` / `memcpy` / `memmove` / `memset` / `mmap`
- [x] CI fixtures: `x64_dyn_printf_malloc.elf` (HLE path); static printf **opt-in only**
      (remeasured: not CI-stable / no clean halt ≤500k — CRT/syscall gaps remain)
- [x] Concolic mini-fixture: `x64_concolic_branch_sys.elf` (stdin taint → branch);
      gate records always, stops only when `concolic_stop_on_branch`
- [x] Concolic explore E2E: `SimulationManager` fork resume PCs + `max_steps` + both-exit smoke
- [x] libc HLE: `strcmp`/`strncmp`/`snprintf`/`stat` (+ `__xstat`); `newfstatat` VFS sizes
- [x] TLS path: `fs_base`/`gs_base`, `arch_prctl` SET/GET FS/GS, `set_tid_address`,
      `segment`/`segment_fs` CallOther result → JIT output
- [x] `max_inst` honored inside chain (no chain when budgeted); seal op-blocks after CFG edges
- [x] path-SAT prune re-enabled with OOB-safe `value_lit` + panic isolation
- [x] path-SAT quality: Const false/true; free vars; `Eq(var,const)` SAT; `Eq∧Neq` UNSAT
- [x] path-SAT CDCL gap closed: `Eq(x,c1)∧Eq(x,c2)` is UNSAT, asserted by two
      *active* tests — `path_sat_eq_var_two_consts_contradiction` (emulator) and
      `aig::tests::test_eq_var_two_consts_contradiction` (solver). The earlier
      "tracked `#[ignore]` tests" note was wrong: nothing tracks this under
      `#[ignore]`, and the only ignored solver test is the z3 differential,
      which is ignored for needing a z3 binary. Closed by the 2026-09-14 solver
      work (`d26a88651`, `9d854a608`) on top of the earlier BCP-watch fix.
- [x] **JIT reads a unique it never wrote, when the width differs.** Fixed
      2026-09-18: `ensure_var!` now derives a missing unique read from the
      narrowest strictly-wider cached entry at the same offset, masking to the
      requested width, and falls through to the callout for any shape it cannot
      satisfy. `min_by_key` on the cached width, not `iter().find()`, so the
      choice does not depend on `HashMap` iteration order. `store_vn!`'s
      `retain` is deliberately left register-only: dropping a unique's
      overlapping views is what *causes* the stale read, because there is no
      backing store to re-seed from. Asserted by
      `a_unique_read_narrower_than_its_write_takes_the_low_bytes`, which covers
      4→1, 8→4 and 4→2 so a mask that is accidentally right for one byte does
      not pass, and which fails with a literal `0` against the unfixed
      compiler. **`the_engines_agree_on_aarch64` stays `#[ignore]`**: the
      aarch64 divergence moved from step 2194 to step 3558 (`0x45192C`, JIT
      falls through to `0x451930` where the interpreter branches back to
      `0x45191C`), which is the *older* divergence this one was sitting in
      front of — it is the number the ignore attribute carried before this
      work, not a regression from it. The description below is kept as the
      record of what was wrong. `var_map` in
      `jit/compiler.rs` keys cached values by `(space, offset, size)`, and unique
      space is deliberately never written through (`if vn.space_id != unique_space`
      before every `dirty.push`) because flushing temporaries cost 41M→10M inst/s.
      That holds while a unique is read back at the width it was written. Read it
      narrower and the key misses, so the load falls through to a `jit_read_space`
      callout that reads unique memory **nothing ever wrote** — a silent wrong value,
      not a fault. This is bug 6 in `tests/interp_differential.rs` (the `RDX`/`EDX`
      one) recurring in the one space its fix could not reach: that fix drops
      overlapping cached views on write so the next read re-seeds from
      `host_reg_file`, and a unique has no backing store to re-seed from.
      - Repro: `corpus/dev/binaries/c/control_flow_gcc-aarch64_O0`, step 2194,
        `pc=0x41eb44`. `strb w20, [x2,#0xf18]` lifts to `Copy unique:0x74700:4 <- X20:4`
        then `Store <- unique:0x74700:1`. JIT stores 0, interpreter stores 1; the
        Cranelift IR computes the right byte and drops it (`v124` defined, never used).
        Control flow only diverges 396 steps later, at the `cbz` on
        `__libc_single_threaded` (0x490f18) — which is why a PC-only trace names
        step 2590 and not the cause.
      - Distribution: 32 occurrences over 60 functions / 4,719 instructions, **all**
        same-offset narrower reads; 0 wider reads, 0 misaligned overlaps. One binary,
        so a fix must still fall through to the callout for shapes it cannot satisfy.
      - Correct semantics: Ghidra's `UniqueMemoryBank` is a byte-addressable bank
        cleared per instruction, so widths alias through the same bytes and the
        lifetime is one instruction; `read_varnode_u64` composes `le_bytes_to_u64`
        over exactly `vn.size` bytes, so a narrower read takes the **low** bytes.
      - Fix shape: on a unique read that misses, derive from a wider cached entry at
        the same offset by masking. Blanket write-through is the measured 4x loss.
- [x] static CRT ladder to 15k/50k: **stop_pc stuck at `0x10035A3`** after mmap/brk/TLS;
      still **zero unknown syscalls** — livelock, not missing HLE numbers
- [x] `max_inst` + `pcode_budget` fuses (TB exit on fuse; no false process halt)
- [x] Automation `sandbox-check` lane (subprocess over CLI JSON + budget gate)
- [x] **Semantic Replay Diff (SRD)** — owner-native multi-run regression language:
      - `fission-emulator::srd`: `SemanticReplaySnapshot` / `SemanticReplayDelta` / `OwnerLayer`
      - Capture: stop_pc, freeable/bin (optional mallocng probe), syscall timeline,
        path-assertion summary, metrics (decode/faults/TB/HLE)
      - Diff: field-level deltas with owner triage
        (`sleigh_lift` / `jit_runtime` / `page_mem` / `hle_os` / `control_flow` /
        `path_constraints`) — same “fix at owner” vocabulary as decompiler quality loop
      - CLI: `sandbox --srd-out` / `--srd-label` / `--srd-mallocng`;
        offline `sandbox --srd-diff LEFT RIGHT [--srd-diff-out PATH]` (no BINARY required)
      - Fixture: `tests/srd_semantic_replay.rs` dual-budget non-identical + self-identical

## Validation

```bash
cargo check -p fission-emulator
cargo nextest run -p fission-emulator
# optional large musl binary (explicit path only — no /tmp auto-discovery):
#   zig cc -target x86_64-linux-musl -O0 -o /tmp/fission-emu-test/hello_linux_x64 hello.c
#   FISSION_SMOKE_ELF=/tmp/fission-emu-test/hello_linux_x64 cargo nextest run -p fission-emulator --run-ignored only smoke_optional
cargo check -p fission-cli
./target/release/fission_cli sandbox crates/fission-emulator/testdata/linux_x64_hello_sys.elf \
  --max-inst 64 --json --fail-on-budget --max-unimpl-events 0 --max-unimpl-kinds 0

# SRD capture + offline owner-layered delta:
./target/release/fission_cli sandbox crates/fission-emulator/testdata/x64_static_printf_malloc.elf \
  --max-inst 512 --srd-out /tmp/srd_a.json --srd-label budget_512 --srd-mallocng
./target/release/fission_cli sandbox crates/fission-emulator/testdata/x64_static_printf_malloc.elf \
  --max-inst 2500 --srd-out /tmp/srd_b.json --srd-label budget_2500 --srd-mallocng
./target/release/fission_cli sandbox --srd-diff /tmp/srd_a.json /tmp/srd_b.json
```

Future: differential execution against a **separate** offline oracle harness is allowed for CI measurement only — never linked into `fission-emulator`. SRD is the in-tree multi-run contract language for policy/commit comparisons (not a vendor oracle).

## Known-failing diagnostic lane

Four `diag_*` tests fail on `x64_static_printf_malloc.elf`, all at the same
point:

```text
diag_alloc_meta::probe_alloc_meta_globals
diag_alloc_meta::probe_meta_object_fields
diag_livelock::dump_state_at_malloc_hot
diag_expand_stall::past_sizeclass_freeable_or_bin_progress
```

The panic reads `Decode/lift failed at 0x1007C8D: sleigh parser path: ...
DecodeNoMatch in subtable addr64`, and has been described in commit messages
and release notes as a "SLEIGH decode failure". **That name is wrong and sends
the next investigation to the wrong crate.**

`0x1007C8D` is in `.data` (0x1007C00, 244 bytes, not executable). The bytes
there are `ff ff ff ff 0a 00 00 00` — `-1` followed by `10`. Sleigh is working
correctly; it is refusing to decode data as an instruction. The defect is that
execution reached a non-executable address at all, which makes this an
emulator control-flow failure and `fission-emulator` its owner.

All four die after the same syscall sequence (`mmap`, `brk`x2, `arch_prctl`,
`set_tid_address`) around musl mallocng init, last good PCs in the
`0x1002C8B`–`0x100357A` range.

Not being chased down now: the execution engine is scheduled to change, and a
control-flow bug in the current backend is likely to move or vanish with it.
These four are the acceptance criterion for that work — a backend that walks
mallocng init without leaving `.text` is what makes them pass.

## Anti-patterns

- Restoring a P-Code interpreter as execution engine
- Linking or shelling out to `vendor/qemu-*`
- Binary/address-specific JIT patches
- Fixing decompiler output inside the emulator
