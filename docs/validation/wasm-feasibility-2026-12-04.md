# WebAssembly feasibility, measured (2026-12-04)

Can Fission's static analysis (`info`, `list`, `disasm`, `decomp --addr`) and
emulator-based debugging run inside a WebAssembly module with no backend?
This is phase 1 of that question: measurement only, no production change.

**Answer: yes, on `wasm32-wasip1`, today, with two caveats that phase 2 has to
fix.** On `wasm32-unknown-unknown` everything compiles and links, but it cannot
get past loading a binary without resources in memory, and after that it would
need its ~108 clock reads replaced.

## Method

- **Base.** `main` at `a6ef6ad1` (after #1726, the runtime artifact; before
  #1732, the spec embedding, which is still open).
- **Toolchain.** rustc 1.97.0, targets `wasm32-unknown-unknown` and
  `wasm32-wasip1`, node v22.23.5 (`node:wasi`, preview1). The cloud container
  had 4 vCPUs. No build or run used the shared Mac.
- **Probe.** [`wasm-probe/`](wasm-probe/) is a throwaway crate outside the
  workspace. It depends on `fission-loader`, `fission-sleigh`,
  `fission-decompiler` and `fission-emulator` (plus `fission-static` for
  discovery and the fact store). It embeds the fixture with `include_bytes!`,
  so the input never comes from a file. It runs 14 steps, each printing one
  JSON line:
  1. `load`: `LoadedBinary::from_bytes`.
  2. `discover`: `discover_functions_with_runtime`, the CLI's one discovery.
  3. `info`.
  4. `list`.
  5. `disasm`: of the target function.
  6. `decomp`: `decompile_with_rust_sleigh_with_facts` with `cli_defaults()`,
     the call the CLI's `decomp --addr` makes.
  7. The emulator, built exactly as `fission-dynamic`'s `EmulatorBackend::launch`
     builds it (`load_elf`, the load spec's SLEIGH frontend, `LinuxEnv`), with
     TTD recording every instruction.
  8. The emulator calls `sum_bytes(buf, 5)` with `buf = {1,2,3,4,5}` written
     into guest memory and the entry point as the return address.
  9. A breakpoint is set on the function's third instruction, then the
     emulator resumes.
  10. One single-step.
  11. A register read.
  12. A memory read of `buf`.
  13. A reverse step (`ttd_seek(n-1)`), then a forward step back to `n`.
  14. The emulator runs to the return address and reads `RAX`.
- **Fixture.** `crates/fission-dir/testdata/ground_truth_fixture.elf` (3,360
  bytes, x86-64, static, `-nostdlib`, with its C source beside it). Only
  this checked-in fixture is executed, and only under Fission's emulator.
- **Native baseline.** The same probe built for x86-64 Linux, run from an
  empty directory with the same two resource variables.
- **Measurement aids not in any build.** A WASI sysroot (wasi-sdk 25's
  `wasi-sysroot-25.0`, for one C dependency) and binaryen 132's `wasm-opt`
  (size only).

## Compile and link blockers

`cargo check --locked --target <t> -p <crate>`, each crate alone, so a blocker
is attributed to the crate that pulls it in. `ok` means it compiles.

| crate | `wasm32-unknown-unknown` | `wasm32-wasip1` |
|---|---|---|
| `fission-core` | ok | ok |
| `fission-loader` | ok | **`zstd-sys`**, see below |
| `fission-sleigh` | ok | ok |
| `fission-decompiler` | ok | **`zstd-sys`** |
| `fission-emulator` | ok | **`zstd-sys`** |
| `fission-dynamic` (no features: emulator backend only) | ok | ok (with the sysroot) |
| `fission-dir` | ok | ok (with the sysroot) |
| `fission-script` | **`getrandom` 0.3.4** (`rhai` → `ahash`): needs the `wasm_js` cfg | ok (with the sysroot) |
| `fission-cli --no-default-features` | `getrandom` (via `fission-script`) | **8 errors**: `fission_core::logging::{span_trace_context, LoggingOptions::from_config}` are compiled out on `wasm32` (`tracing-subscriber` is native-only), and `oneshot/mod.rs` calls them unconditionally |
| `fission-cli` (default, `debugger` on) | `getrandom` | also **`fission-plugin`**: `dylib.rs` has no `sys` module for wasm (dynamic loading), pulled in by `fission-dynamic/interactive_runtime` |

- **`zstd-sys`** (C) comes from `fission-signatures` → `zstd 0.14`, which
  decodes the `.fpk` packs.
  - On `wasm32-unknown-unknown` it builds with its own `wasm-shim` and the
    host clang.
  - On `wasm32-wasip1` the host clang finds no libc headers
    (`'bits/libc-header-start.h' file not found`).
  - It builds once `CFLAGS_wasm32_wasip1=--sysroot=<wasi-sysroot>` is set. It
    is the only C code on the path.
- **Linking.** The probe links on both targets.
  - `wasm32-unknown-unknown` imports nothing at all, so plain
    `WebAssembly.instantiate(module, {})` runs it.
  - `wasm32-wasip1` imports 24 `wasi_snapshot_preview1` functions: args, env,
    clock, random, `fd_*`, `path_*`, `poll_oneoff`, `proc_exit` and
    `sched_yield`.
- **Threads.** `rayon` (used by discovery and the loader) needs nothing: on a
  target that cannot spawn threads, `rayon-core` 1.13 runs the work on the
  calling thread. Nothing on the probe's path calls `thread::spawn`.
  - The CLI's own `decomp` does call it: every function renders on a
    large-stack thread (`rust_decomp/workers.rs`,
    `render_on_large_stack_with_pool`).
  - So a wasm entry point has to render inline.
  - The wasm stack is 1 MiB unless the module is linked with a larger one.

## What ran under `node:wasi`

`wasm32-wasip1`, release profile, in three environments:

| environment | what it is | result |
|---|---|---|
| **bare** | no preopened directory, no environment: what a browser has | `load` fails cleanly: `Loader error: missing language for ELF: no Ghidra language definitions were loaded`. Nothing panics; every later step reports `no binary` / `no emu` |
| **specs** | `utils/` preopened, `FISSION_SLEIGH_SPEC_DIR` and `FISSION_GHIDRA_DATA_DIR` pointing into it, no writable cache root | **all 14 steps pass on unpatched `main`; every output is byte-identical to native** |
| **utils** | the whole repository preopened, `FISSION_ROOT` set, a writable cache root | **panics** `no pids on this platform` at the first cache write: `write_file_atomically` (`fission-core/src/core/config_store.rs`) names its temp file with `std::process::id()`. With that call replaced on wasm (measurement-only patch, below), all 14 steps pass and the caches are written and reused |

What the 14 steps returned, identical on wasm and native:

- **`info`.** ELF64, `["x86",64]`, entry `0x201690`, 10 sections; 21
  functions, 21 exports.
- **`disasm`.** `sum_bytes` at `0x201470`: `and ESI,0xf`, `jz 0x20148f`,
  `mov ECX,ESI`, …
- **`decomp`.** `unsigned long long sum_bytes(uchar * param_1, uint param_2)`
  with the `% 16` bound and the `do … while` byte loop.
- **Breakpoint.** It stopped at `0x201475` (`HitBreakpoint`, 2 instructions
  retired).
- **Single-step and reads.** The step moved to `0x201477`. Registers read
  `RDI = buf`, `RSI = RCX = 5`, `RAX = 0`. Memory at `buf` read `[1,2,3,4,5,0,0,0]`.
- **Reverse step.** `ttd_seek(2)` returned to `0x201475`, the breakpoint, and
  `ttd_seek(3)` came back to `0x201477`.
- **Run to return.** It stopped at the return address after 32 instructions
  with **`RAX = 15`**, which is 1+2+3+4+5. The C source's
  `for (i = 0; i < (n & 15); i++) total += p[i]` agrees, so the emulator's
  answer is checked against the source, not just against itself.

`wasm32-unknown-unknown`, in node with an empty import object: `load` fails
with the same message as **bare**. The module cannot see `utils/` (no
filesystem, no environment), so nothing past loading can run until resources
are in memory. The next blockers are visible in the source, though they were
not run:

- **Clock reads.** 108 `Instant::now`/`SystemTime::now` sites panic on this
  target:
  - `fission-decompiler` 28, `fission-loader` 15, `fission-pcode` 12,
    `fission-midend-normalize` 9;
  - `fission-core`, `fission-static` 5 each;
  - 34 more in other crates.
  - The first one is at the top of `decompile_with_rust_sleigh_with_facts`.
- **Process ids.** 7 production `std::process::id()` calls on the path, all
  naming temp files: `config_store`, `slaspec_cache`, `frontend_cache`,
  `frontend_artifact`, the emulator's `snapshot.rs`, `fission-util`'s
  `tempdir`, and `fission-dynamic`'s `forensics.rs`.

### Timing

Median of 3 runs, ms per step:

- *native cold*: a fresh `XDG_CACHE_HOME` per run.
- *native warm*: the same cache again.
- *wasm*: the **specs** environment, which has no cache, so every run compiles
  the x86-64 frontend.

| step | native cold | native warm | wasm (node:wasi) |
|---|---|---|---|
| `load` | 27 | 16 | 70 |
| `discover` (first SLEIGH frontend) | 1,380 | 41 | 2,544 |
| `disasm` | 2 | 2 | 17 |
| `decomp` | 60 | 20 | 242 |
| `emu_create` (second frontend) | 684 | 763 | 814 |
| breakpoint, step, regs, mem, reverse, finish | 2 | 1 | 8 |
| **sum of steps** | **2,203** | **849** | **3,723** |

- **Process totals.** The node process takes 3.9 s wall and 7.4 s user; the
  extra CPU is V8 compiling the module on background threads. Native takes
  2.2 s cold and 0.9 s warm.
- **Memory.** Linear memory peaked at 344,653,824 bytes (329 MiB). A wasm32
  module can address 4 GiB.
- **Cold cost.** Wasm is 1.7× native cold. The bulk is the one-off frontend
  compile in `discover`. Steady-state steps (decomp, emulation) are 4–12×
  native, measured on very short functions.

## Every runtime file access

Every `path_open` in the **utils** run (the patched build, cold cache, so
every cache was missed and then written): 295 distinct paths, plus 5,146
`path_filestat_get` calls. The **specs** run opens the same resource files
without the cache paths.

| what | count | read by |
|---|---|---|
| directory listings: `sleigh-specs/languages/**`, `ghidra-data/Ghidra/**` | 165 | language/opinion discovery walks |
| `*.ldefs`, every language | 52 | `fission-core` `architecture.rs` (`OpinionDatabase::load`) and `fission-cspec` `ldefs.rs` |
| `*.opinion`, every processor + `FileFormats` | 31 | `OpinionDatabase::load` |
| x86 `.slaspec` and every `.sinc` it includes | 27 | the frontend source fingerprint (cache key) and register definitions (`fission-cspec` `slaspec_parse`) |
| Ghidra `Base/data`: 5 `*FunctionsThatDoNotReturn`, `noReturnFunctionConstraints.xml`, 4 `kernel32`/`msvcrt` `.hints` | 10 | `fission-core` `ghidra_no_return.rs`, loader hints |
| `compiled/x86/x86-64.sla` | 1 | SLEIGH frontend |
| `x86-64.pspec`, `x86-64-gcc.cspec`, `ghidra_language_manifest.json` | 3 | `fission-cspec`, language manifest |
| caches: `opinion_cache.json`, `die_default_cache.v2.*.json`, `fission-sleigh/register-defs/x86-64.*.bin` (57,700 B), `fission-sleigh/runtime/x86-64.rt2.*.bin` (**22,583,493 B**) | 4 read + 4 written | `fission-core`, `fission-loader` (DIE), `fission-cspec`, `fission-sleigh` `frontend_artifact.rs` (#1726) |

- **Native-only reads.** Native additionally reads `fission.toml` from the
  working directory. It also probes `signatures/die/pe_signatures.json` in six
  relative locations (all missing, then falls back to the embedded DIE).
- **Already embedded.** Signatures are compiled in today (`fission-resources`,
  ADR 0022) and caused no file access.
- **Still on disk.** Everything in the table above is still read from disk.
  #1732 embeds the spec source, but unpacks it to `<cache>/sleigh-specs/<id>`
  and keeps every reader on files, so it does not remove these reads by itself.
- **Silent cache misses.** With no writable cache root every cache write is
  skipped without an error, and every process recompiles the frontend. That is
  why `emu_create` costs a second compile in the same process.

## The 2026-08-29 spike, re-verified

It still holds, with two corrections:

- **Two variables are enough.** `FISSION_SLEIGH_SPEC_DIR` and
  `FISSION_GHIDRA_DATA_DIR` suffice.
- **A writable cache root panics.** Setting the third (`FISSION_ROOT`), or any
  other writable cache root, turns a working run into a panic at the first
  cache write.
- **Decomp and the emulator now run too.** The spike covered loader, sleigh,
  pcode, decompiler and static. This run adds the emulator, breakpoints,
  stepping and TTD reverse-seek.

## Size

`wasm32-wasip1` probe, release profile (thin LTO, `codegen-units = 1`,
`strip`). Compressed with node's zlib (gzip level 9, brotli quality 11,
window 24).

| build | raw | gzip -9 | brotli -11 |
|---|---|---|---|
| release (`opt-level = 3`) | 22,901,090 B (21.84 MiB) | 12.22 MiB | **10.34 MiB** |
| release + `wasm-opt -Oz` | 21,092,434 B (20.12 MiB) | 12.11 MiB | 10.38 MiB |
| release, `opt-level = "z"` | 18,621,422 B (17.76 MiB) | 10.83 MiB | **9.49 MiB** |
| `wasm32-unknown-unknown`, release (`opt-level = 3`) | 20,947,442 B (19.98 MiB) | 11.68 MiB | 10.00 MiB |

- **Sections.** At `opt-level = 3`: code 12.29 MiB, data 9.54 MiB. 8.57 MiB
  of the data is `fission-resources` (typeinfo, ordinals, patterns, DIE).
  Those packs are already zstd-compressed, which is why brotli gains little
  and `wasm-opt` nothing.
- **Size vs speed.** `opt-level = "z"` saves 0.85 MiB brotli and costs 20% wall
  time (4.45 s vs 3.73 s).
- **Not yet included: SLEIGH and Ghidra data.** The numbers above contain none
  of it. A self-contained module adds:
  - the compiled `.sla` of each language it ships: x86 0.94 MiB, AArch64
    1.9 MiB, ARM 2.5 MiB, all 137 languages 13 MiB;
  - or, after #1732, the 1.23 MB compressed spec source, plus the compiler and
    one compile per language per session;
  - plus `ghidra-data`, 1.7 MiB raw.

## What phase 2 has to do

1. **Target `wasm32-wasip1`.**
   - It has a clock, so the 108 clock reads need no change.
   - A browser runs it with a small WASI shim: args, env, clock, random and
     `fd_write`, with every filesystem call answered `EBADF`. (Its size is not
     measured here.)
   - `wasm32-unknown-unknown` would need every clock read behind a shim first.
2. **Resources in memory.** Readers listed above must go through a seam that
   serves embedded bytes. This is ADR 0022's "read in place", applied to SLEIGH
   specs and `ghidra-data`.
   - #1732 alone still needs a filesystem: it unpacks the specs to a disk cache.
   - The SLEIGH frontend cache and runtime artifact need an in-memory home for
     the session, so the second frontend in a process is not a second compile.
3. **No `process::id()` on wasm.** Every temp-file name that uses it panics
   there.
4. **A JSON-returning entry point per command.** The CLI prints its JSON from
   inside the command functions (`binary_info.rs`, `functions.rs`,
   `disasm.rs`, `rust_decomp/`), so the contract has no form a library can
   return.
5. **Render inline.** Decomp must render on the calling thread, and the module
   needs a bigger stack than 1 MiB.
6. **Gate what cannot run.**
   - The `debugger` feature (`fission-plugin`, ptrace/Mach/Win32), worker
     subprocesses (`fission-decompiler/orchestration/worker.rs`) and the script
     host stay off for wasm.
   - `fission-cli`'s logging calls need wasm gates if the CLI crate is reused.
7. **`zstd-sys` needs a WASI sysroot for `wasm32-wasip1`** (a 2 MB download in
   CI). A pure-Rust zstd decoder would remove the only C dependency, but it
   would be a new dependency.

## Measurement-only patch

Applied only to get past the panic in the **utils** environment, then reverted.
It replaces every `std::process::id()` in 9 files (the production temp-file
names above, plus test helpers in the same files):

```rust
{ #[cfg(target_family = "wasm")] { 0u32 } #[cfg(not(target_family = "wasm"))] { std::process::id() } }
```

## Reproduce

```bash
# from the repository root
cp Cargo.lock docs/validation/wasm-probe/
cd docs/validation/wasm-probe
rustup target add wasm32-wasip1 wasm32-unknown-unknown
# zstd-sys needs libc headers for wasip1 (wasi-sdk 25's wasi-sysroot-25.0)
CFLAGS_wasm32_wasip1=--sysroot=$WASI_SYSROOT cargo build --release --target wasm32-wasip1
cargo build --release --target wasm32-unknown-unknown --lib
node run-wasi.mjs target/wasm32-wasip1/release/fission_wasm_probe.wasm specs   # bare | specs | utils
node run-unknown.mjs target/wasm32-unknown-unknown/release/fission_wasm_probe.wasm
node sizes.mjs target/wasm32-*/release/fission_wasm_probe.wasm
```

## Not done

- **Other ISAs.** No ARM, AArch64 or x86-32 fixture was run under wasm; only
  x86-64 was.
- **TTD settings.** TTD ran only with a snapshot every instruction.
- **Workloads.** No PE ran under the emulator, and no large function was
  decompiled (so the 1 MiB stack was not stressed).
- **Browsers.** The module did not run in an actual browser; node was the
  only host.
