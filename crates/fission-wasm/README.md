# fission-wasm

Fission as a WebAssembly module. The host passes bytes in and gets JSON back.
The module answers the CLI's JSON contract for `info`, `list`, `disasm`,
`decomp --addr` and `verify --addr`. It also drives an emulator debug session that can step
backwards. It reads no files and writes none, starts no processes and starts
no threads.

It is a library and a contract only. Fission is agent-first and has no GUI by
design, and this crate adds no web UI. [`web/studio/`](../../web/studio/) is a static
demo page of this library (studio.fission-systems.dev), kept outside the crate:
it shows what the module answers, and is not a product GUI.

## Build

```bash
rustup target add wasm32-wasip1
# zstd-sys compiles C; point clang at a WASI sysroot (wasi-sdk's wasi-sysroot)
export CFLAGS_wasm32_wasip1=--sysroot=/path/to/wasi-sysroot
cargo build --release -p fission-wasm --target wasm32-wasip1
node crates/fission-wasm/tests/node/smoke.mjs \
  target/wasm32-wasip1/release/fission_wasm.wasm \
  crates/fission-dir/testdata/ground_truth_fixture.elf
```

`FISSION_WASM_PROCESSORS` (comma separated, default `x86`) chooses which
processors' language files are mounted.

## ABI

The module exports five C functions over its linear memory. The target is
`wasm32-wasip1`, so a WASI host instantiates it (Node's `node:wasi`, wasmtime,
a browser WASI shim). The module needs no preopened directory, arguments or
environment.

| Export | Does |
|---|---|
| `fission_alloc(len) -> ptr` | Reserves `len` bytes for the host to write a request or a binary into |
| `fission_free(ptr, len)` | Releases a buffer from `fission_alloc` |
| `fission_call(req_ptr, req_len, data_ptr, data_len) -> u32` | Answers one UTF-8 JSON request. `data` holds the binary for `load` and is null/0 for every other op. Returns 0 when the answer's status is `ok`, 1 when it is `error` |
| `fission_response_ptr() -> ptr`, `fission_response_len() -> len` | The answer, which stays valid until the next `fission_call` |

Every answer has one of two shapes:

- `{"status":"ok","result":…}`, plus an `"events"` array when an emulator op
  raised events.
- `{"status":"error","error":"…"}`.

Addresses can be numbers or `"0x…"` strings.

### Analysis ops

Each `result` is the payload that the matching `fission_cli … --json` command
prints, built by the same function the printer calls
(`fission_cli::cli::oneshot::embed::Program`).

| Op | Fields | `result` is the payload of |
|---|---|---|
| `load` | `name` (default `"input"`), binary in `data` | `info --json` |
| `info` | none | `info --json` |
| `list` | none | `list --json` |
| `disasm` | `address`, `count` (default 16) | `disasm --addr --count --json` |
| `decomp` | `address` | `decomp --addr --json`, rendered on the calling thread |
| `verify` | `address`; optional `tier`, `runs`, `seed`, `max_inst`, `name` | `verify --addr --json` with those flags (`--tier`, `--runs`, `--seed`, `--max-inst`, `--name`) |

`verify` parses its fields with the command line's own parser, so the
defaults are the command's (every tier, 256 ground-truth runs, the default
seed) and so are the checks (an unknown `tier` is an error). It loads the
binary as `fission_cli verify` does, without function discovery, and builds
the object with the function the command prints
(`fission-cli/tests/integration/verify_embed_parity_cli.rs` compares the two).
The ground-truth tier runs the function in Fission's emulator, in the module;
nothing runs natively. The parsed binary, its facts and the emulator harness
are built on the first `verify` after a `load` and kept for the next, as the
command keeps them across the functions of a batch (the harness per
`max_inst`). Each call still answers what a fresh `fission_cli verify` prints.

### Emulator session ops

The `result` and event objects are the ones `fission_cli debug --emulator
session` prints, from the same functions
(`fission_dynamic::debug::session_json`).

| Op | Fields | Does |
|---|---|---|
| `emu.create` | `args`, `record_interval` (default 64) | Launches the loaded binary in the emulator, with time-travel recording on |
| `emu.set_breakpoint` / `emu.remove_breakpoint` | `address` | Sets or removes a software breakpoint |
| `emu.step` / `emu.step_over` | none | Runs and reports `pc`, `step` and `stop` |
| `emu.continue` | optional `budget` | Runs and reports `pc`, `step` and `stop`. With `budget`, stops after that many instructions with `stop` = `instruction-budget`; the session has no limit otherwise |
| `emu.run_until` | `address`, optional `budget` | `continue` with a breakpoint for that one run. A breakpoint already at the address stays |
| `emu.reverse_step` | none | Seeks to one instruction before the current position |
| `emu.seek` | `step` | Seeks to an instruction count |
| `emu.read_regs` | none | Returns registers as lowercase names with `0x` values |
| `emu.read_mem` | `address`, `size` | Returns the bytes as a hex string |
| `emu.set_reg` | `name`, `value` | Writes a register (an error if the machine has no register by that name) |
| `emu.write_mem` | `address`, `bytes` (hex) | Writes memory |
| `emu.state` | none | Returns status, thread, `pc` and the last stop |

A hand edit (`emu.set_reg` or `emu.write_mem`) becomes part of the recording.
Stepping back after one replays the edited machine, and seeking to before one
undoes it.

## Why a C ABI over JSON, not wasm-bindgen

The brief allowed wasm-bindgen only if no in-house option exists, and one
does:

- **It adds no dependency.** wasm-bindgen would add a build-time CLI that has
  to match the crate version exactly, plus generated JS glue. Five
  `extern "C"` functions need nothing outside the workspace.
- **It is the CLI's contract, unchanged.** Requests and answers are the JSON
  Fission already documents (`docs/CLI.md`), so an agent that drives the CLI
  can drive the module. A typed JS binding would be a second surface to keep
  in step with the first.
- **It works in any host.** Any WASI runtime can call the module. Node, a
  browser, wasmtime and an embedding Rust program all call the same five
  functions. wasm-bindgen's glue assumes a JS host.
- **WASI does the plumbing.** Clocks, randomness and stdio come from the WASI
  host rather than from bindings the crate would have to write.

## What is not in the module, and why

| Excluded | How it is kept out |
|---|---|
| Live OS debugger (ptrace, Windows, macOS) | `fission-dynamic` is built without `interactive_runtime`, and the OS modules are gated on it. `fission-cli` is built without `debugger` |
| NIR/preview worker subprocesses | `resolve_nir_worker_path` returns `None` on `target_family = "wasm"`, so every render takes the existing in-process path. A target cfg is used, not a feature: features unify across the graph, and any crate asking for defaults would turn workers back on |
| Script host (Rhai) | `fission-cli` is built without its `script` feature (on by default, and required by `debugger`). `fission-script` is not linked |
| mimalloc | `fission-cli` is built without `allocator-mimalloc` |

The rest of the dependency graph (loader, SLEIGH runtime, midend, renderer,
emulator, TTD, solver) is pure Rust and runs unchanged.

## Resources and caches

The SLEIGH spec source is in the module as the compressed archive every
Fission binary carries (`fission-sleigh-specs`, ADR 0022). `init()` unpacks it
in memory and mounts, read-only at `/fission/sleigh-specs`:

- the language manifest and the digest manifest
- every `.ldefs`
- each embedded processor's language directory

The Ghidra data (`.opinion` files, no-return lists, import hints) needs no
mount: `fission-core` compiles it in and reads it in place, checked against
its digest manifest once, as the CLI does.

The spec mount goes through `fission_core::resource_fs`. Before analysing,
`load` runs the CLI's resource check: if the specs are incomplete, the Ghidra
data fails its digest check or the no-return lists cannot be loaded, it
answers `{"status": "error", "error": "required resources are missing: ..."}`
instead of an analysis that lacks them. `init()` also mounts
`/fission/cache` writable in memory, where the SLEIGH frontend and runtime
artifact caches go, and the compiled `.sla` images: each language is compiled
from source on its first use in an instance, as the CLI compiles it on its
first use on a machine, and checked against the digests compiled into the
module. An instance does not keep them past its own life.

Outside the mounts, `resource_fs` falls through to `std::fs`, so native
builds behave as before.

The node smoke test checks this. It preopens an empty directory as `/`, logs
every path lookup the module makes, and fails on any of these:

- a lookup under the resource or cache roots
- any write, rename or mkdir
- any file appearing in the directory

## Limits

- One loaded program and one emulator session per instance. `load` replaces
  both. Run more instances for more programs.
- No analysis-database sidecar. The CLI reads it from beside the binary's
  path, and the module has no path. FID signature packs are not embedded.
- No universal-binary slice selection, archive member selection or `--base`
  raw image.
- No wall-clock watchdog on `decomp`. The module is single-threaded, and
  nothing interrupts a render that runs long.
- x86 only by default. The archive holds every processor; each added one
  costs the memory of its unpacked language files and its compiled `.sla`,
  and a compile on first use in each instance.
- `load` still probes 77 optional paths and finds none of them:
  - `fission.toml`
  - workspace-root markers
  - signature directories
  - a `<name>.fission.json` facts sidecar

  These are misses on the host, not reads. Routing them through `PathConfig`
  as "absent on wasm" is follow-up work.

## Measured on the fixture

Measured in a 4-core cloud container on `ground_truth_fixture.elf`, with a
release build and Node 22 `node:wasi`.

**Size**

| Form | Bytes |
|---|---|
| Raw | 26,869,147 |
| gzip -9 | 14,115,362 |
| brotli -11 | 11,985,823 |

About 4.3 MB of the raw size is embedded resources.

**Memory**

Linear memory after the smoke run: 407,764,992 bytes. The module reserves a
32 MiB stack, which is the CLI's render-thread stack.

**Time** (median of 3 runs)

| Op | ms |
|---|---|
| `load` (load and function discovery) | 2613 |
| `decomp` | 257 |
| `emu.create` | 882 |
| `list` | 0 |
| `disasm` | 2 |
| `emu.continue` | 5 |
| Every other op | ≤ 1 |

`verify` was measured separately: a quick-release build under Node 24
`node:wasi` on an Apple-silicon Mac, two single runs. `sum_bytes` with every
tier and 256 ground-truth runs took 700 and 741 ms. On all 21 functions of
the fixture, the module's `verify` answer equals the native
`fission_cli verify --json` output field for field. On a 1 MB Go binary
(`crates/fission-loader/testdata/go_hello_linux_amd64.elf`) the first
`verify` of `main.main` (ground truth, 16 runs) took 866 ms and the second
12 ms, the part that is not kept; the answers on 17 of its functions, asked
in turn of one loaded program, equal the native command's.
