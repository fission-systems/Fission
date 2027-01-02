# fission-wasm

Fission as a WebAssembly module. The host passes bytes in and gets JSON back.
The module answers the CLI's JSON contract for `info`, `list`, `disasm`,
`decomp --addr` and `verify --addr`. It also drives an emulator debug session
that can step backwards, patches the loaded bytes in memory with `fission_cli
patch`'s checks, and edits the analysis project with `fission_cli db`'s own
code. It reads no files and writes none, starts no processes and starts no
threads.

The crate is a library and a contract; it holds no UI. The CLI and its JSON
contract are Fission's primary surface. [`web/studio/`](../../web/studio/),
Fission Studio (studio.fission-systems.dev), is a static browser workbench
built on this module and kept outside the crate. Fission has no native GUI by
design; a browser page that is a client of this contract is in scope
([ADR 0024](../../docs/adr/0024-studio-browser-workbench.md)).

## Build

```bash
rustup target add wasm32-wasip1
# zstd-sys compiles C; point clang at a WASI sysroot (wasi-sdk's wasi-sysroot)
export CFLAGS_wasm32_wasip1=--sysroot=/path/to/wasi-sysroot
cargo build --release -p fission-wasm --target wasm32-wasip1
node crates/fission-wasm/tests/node/smoke.mjs \
  target/wasm32-wasip1/release/fission_wasm.wasm \
  crates/fission-dir/fixtures/ground_truth_fixture.elf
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
| `emu.create` | `args`, `stdin` (hex), `record_interval` (default 64) | Launches the loaded binary in the emulator, with time-travel recording on. `stdin` is the guest's standard input as hex, applied before the first instruction; an empty string is immediate end-of-file, no `stdin` keeps the default |
| `emu.set_breakpoint` / `emu.remove_breakpoint` | `address` | Sets or removes a software breakpoint |
| `emu.step` / `emu.step_over` | none | Runs and reports `pc`, `step` and `stop` |
| `emu.continue` | optional `budget` | Runs and reports `pc`, `step` and `stop`. With `budget`, stops after that many instructions with `stop` = `instruction-budget`; the session has no limit otherwise |
| `emu.run_until` | `address`, optional `budget` | `continue` with a breakpoint for that one run. A breakpoint already at the address stays |
| `emu.reverse_step` | none | Seeks to one instruction before the current position |
| `emu.seek` | `step` | Seeks to an instruction count |
| `emu.read_regs` | none | Returns registers as lowercase names with `0x` values |
| `emu.read_mem` | `address`, `size`, optional `partial` | Returns the bytes as a hex string. With `partial`, an unmapped byte is `??` and `unmapped` lists the missing `[start, end)` ranges instead of the read failing. A `size` over 1 MiB is an error for both, as in the CLI (`fission_dynamic::debug::session_json::MAX_READ_BYTES`) |
| `emu.backtrace` | none | The call stack, innermost first (`debug session` `backtrace`) |
| `emu.output` | none | The guest's stdout and stderr (`output`) |
| `emu.maps` | none | The guest's memory mappings (`maps`) |
| `emu.set_watchpoint` / `emu.remove_watchpoint` | `address`, `size`, `kind` (`write` default, `read`, `access`) / `address` | `mem-bp` / `rm-mem-bp`. A write by a libc stub counts, and the hit names the stub as `procedure` |
| `emu.step_out` | optional `budget` | Runs to the end of the current function (`step-out`), with `continue`'s `budget` |
| `emu.reverse_continue` | optional `budget` | Runs backwards to the last write to a watched range (`reverse-continue`): `outcome` is `hit`, `no_write` or `history_truncated`, and a `hit` names the writer. `budget` caps the instructions the search re-executes (default 100,000,000, the CLI's); a search that needs more is an error and the machine stays put |
| `emu.set_reg` | `name`, `value` | Writes a register (an error if the machine has no register by that name) |
| `emu.write_mem` | `address`, `bytes` (hex) | Writes memory |
| `emu.state` | none | Returns status, thread, `pc` and the last stop |

A hand edit (`emu.set_reg` or `emu.write_mem`) becomes part of the recording.
Stepping back after one replays the edited machine, and seeking to before one
undoes it.

`emu.create` launches the bytes as they are at that moment, patches included.

The session is strict about libc: a call to a library function the emulator
has no stub for stops the run with `stop` = `unimplemented:<name>` and an
`unimplemented_call` event whose `address` is the guest `call` instruction. It
does not return 0, and `emu.continue` stops there again. `emu.reverse_continue`
and the watchpoint ops are described, with their answers, under "Inspecting an
emulator session" in `docs/CLI.md`. x86-64 Linux is the tested configuration;
other architectures and PE guests are experimental.

### Patch ops

`fission_cli patch --addr <a> --bytes <hex>|--nop <n>` checks a patch and
writes the patched copy to `--output`. These ops make the same patch to the
loaded bytes in memory. The checks are the command's, from the same function
(`plan_patch` in `fission-cli/src/cli/oneshot/patch.rs`), against the file's
own bytes (not unpacked), so the refusals are the command's too: an address
outside every section, in a section with no bytes in the file (`.bss`), past
the end of the section's content (alignment padding), a NOP count that is not
a whole number of instructions, bad hex, a decoded record file (Intel HEX,
S-record). After a patch the program is loaded again from the patched bytes,
so `list`, `disasm`, `decomp`, `verify` and the next `emu.create` see it. An
emulator session that was running is closed, since it runs the old bytes.

| Op | Fields | Does |
|---|---|---|
| `patch` | `address`, and `bytes` (hex, `"31 c0 c3"`) or `nop` (a count) | Patches the bytes. `result` has `patch --json`'s `address`, `file_offset`, `before` and `after`, plus `index`, the new file's `sha256` and `emulator_session_closed` |
| `patches` | none | `patches` (each as above, in the order made), `sha256` and `original_sha256` |
| `unpatch` | optional `index` (default: the last) | Takes one patch back. The others are made again, in order, on the original bytes, with the same checks |
| `reset` | none | Takes every patch back |
| `export` | none | The file as it is now (what `patch --output` would write): `name`, `size`, `sha256`, `original_sha256`, `patches` and `base64`, the bytes in standard padded base64 |

A patch whose result no longer loads is refused, and a refused op changes
nothing. `export` carries the bytes as base64 inside the JSON answer: the ABI
answers in JSON only, and base64 costs a third more than the file.

### Analysis project ops

The analysis project is the `<binary>.fission.json` file of `fission_cli db`
(`docs/CLI.md`, "Analysis Project"), held in memory. Each edit op is the `db`
subcommand of the same name, run by the command's own function, and answers
with the object `db … --json` prints, `revision` included. The decisions are
put on the program the way the CLI puts a project file's on every binary it
loads (`Project::apply`), so `list` and `decomp` show chosen names and
signatures. A refused edit (a name for an address no function starts at, a
signature that does not parse, removing what is not recorded) is the
command's error and changes nothing.

| Op | Fields |
|---|---|
| `db.name`, `db.rm-name` | `address`, `name` |
| `db.sig`, `db.rm-sig` | `address`, `signature` (`"int (char *buf, int len)"`) |
| `db.note`, `db.rm-note` | `address`, `text` |
| `db.bp`, `db.rm-bp` | `address` |
| `db.watch`, `db.rm-watch` | `address`, `size` (default 1), `read`, `no_write` |
| `db.undo`, `db.redo` | none |
| `db.show` | none: `result` is the project (`db show --json`) |
| `db.history` | none: `result` is the revision journal (`db history --json`) |
| `db.export` | none: `file_name` and `text`, byte for byte the file `fission_cli db` writes |
| `db.import` | `text`, a project file, read with the checks `fission_cli` reads one with |

A project is bound to a binary by the hash of the analysed image. Here it is
bound to the binary as loaded, before any patch: it is the project
`fission_cli db` opens for that file, and `db.import` refuses a project for any
other. A patch changes bytes in place and never moves an address, so the
decisions still name the same places and are put on the patched program too.
The project file holds no patches (its schema is the CLI's and is unchanged);
Fission Studio saves them beside it ([`web/studio/README.md`](../../web/studio/README.md)).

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
| Live OS debugger (ptrace, Windows, macOS) | it is in `fission-debug-native`, which only `fission-cli`'s `debugger` feature pulls in, and `fission-cli` is built without it. `fission-dynamic` is built without `interactive_runtime` |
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

- One loaded program, its project and patches, and one emulator session per
  instance. `load` replaces all of them. Run more instances for more programs.
- The emulator session has no wall-clock limit unless `emu.continue` is given a
  `budget`, and `emu.reverse_continue` re-executes at most 100,000,000
  instructions by default. `emu.read_mem` answers at most 1 MiB.
- No analysis-database sidecar read from beside the binary: the module has no
  path. The project comes and goes as text (`db.import`, `db.export`). FID
  signature packs are not embedded.
- A patch loads the program again, function discovery included: on the
  fixture that is a few milliseconds, on a large binary it is the `load` time.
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
(`crates/fission-loader/fixtures/go_hello_linux_amd64.elf`) the first
`verify` of `main.main` (ground truth, 16 runs) took 866 ms and the second
12 ms, the part that is not kept; the answers on 17 of its functions, asked
in turn of one loaded program, equal the native command's.

## Testing

```bash
cargo nextest run -p fission-wasm
```

The native tests drive the module's `handle` entry point, so they run
without a wasm toolchain:

- `tests/integration.rs`: the contract on the checked-in fixture. The
  analysis ops answer with the CLI's payloads, `verify` answers with the
  object `fission_cli verify --addr --json` prints, and an emulator session
  runs `sum_bytes(buf, 5)` with a breakpoint, a step, a step back and
  memory and register reads; the debugger ops (`emu.backtrace`, `emu.output`,
  `emu.maps`, watchpoints, `emu.reverse_continue`, `emu.read_mem` with
  `partial`) are compared with what `fission_cli debug --emulator session`
  prints (the comparison lives in `fission-cli`'s tests). Bad requests, failed loads and run budgets are
  error answers, not panics.
- `tests/boundary.rs`: a `load` whose embedded resource fails the CLI's
  resource check answers with an error. It is its own test binary because
  the override it sets is process-wide.
- `tests/node/smoke.mjs`: the same sequences under node's WASI against the
  wasm build (see [Build](#build)); CI runs it.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-wasm` (native) and the `wasm32-wasip1` build CI runs |
| L1 | `tests/integration.rs`, `tests/boundary.rs` |
| L2 | the size, memory and time figures above, measured by hand |
| L3 | Native `fuzz/` targets exercise the exported C ABI and loader with 64 KiB input caps; PR CI builds them and runs fixed-seed smokes capped at 1,000 inputs or 30 seconds; they do not model the WASI runtime's allocator or stack limits |
| L4 | `tests/node/smoke.mjs` under node's WASI in CI, and Fission Studio over the deployed module |
