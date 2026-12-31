# fission-emulator

Fission's guest execution engine, in pure Rust. Guest instructions are lifted
by `fission-sleigh` to p-code and run by one p-code **interpreter** over
cached, pre-flattened translation blocks. Around that engine the crate
provides taint tracking, a symbolic shadow, time-travel debugging (TTD),
concolic exploration, and OS high-level emulation (HLE) for Linux, Windows and
bare-metal guests.

It is a dynamic-analysis pillar, not a decompiler repair layer: wrong
decompiler output is fixed in the decompiler, never here. The interpreter is
the only engine in a default build; the Cranelift JIT was removed in #1607
(measurements in `docs/validation/2026-12-02-emulator-jit-vs-interpreter.md`).
The opt-in `jit` feature adds a small compiler for register-only code of
flat-memory full-system guests
([ADR 0044](../../docs/adr/0044-opt-in-pcode-jit-engine.md)); it does not run
for a guest with system RAM. No QEMU,
Unicorn, Capstone or C/C++ SMT solver is linked; the solver is
`fission-solver`. The library is `#![forbid(unsafe_code)]` outside tests,
because guest bytes are untrusted. `AGENTS.md` has the module map and the
invariants.

## API

The crate root re-exports the types most callers need:

- `Emulator` (`core`): the machine. `Emulator::new` builds one over a loaded
  binary, a SLEIGH frontend, an `ArchInfo` and an `OsEnvironment`;
  `Emulator::from_image` builds one over memory with no file behind it.
  `run`, `run_until_pc`, `step_instruction` and `ttd_seek` drive it;
  `RunOutcome`, `GuestTrap` and the `TtdSeek*` errors report what happened.
- `MachineState` (`pcode::state`): address spaces, shadow (taint) memory and
  the guest page map; `Evaluator` (`pcode::eval`) gives p-code op semantics.
- `ArchInfo` and `Endianness` (`arch`): architecture metadata, register maps
  and calling conventions.
- `LinuxEnv`, `WindowsEnv`, `BareMetalEnv`, `OsEnvironment`, `HleResult`
  (`os`): the OS layers and the trait they implement.
- `observe`: coverage, behaviour logs and observation masks (`Observer`,
  `Coverage`, `BehaviorLog`, ...).
- `metrics`: `EmulatorMetrics` and the sandbox report types the CLI prints.
- `taint`, `snapshot`, `srd`: taint sources and hits, emulator snapshots,
  and semantic replay deltas.
- `concolic`: the full guest-state checkpoint primitive (`ConcolicPathState`,
  `GuestRuntimeState`). Concolic path exploration itself lives in the
  `fission-sym` crate.
- Symbolic-execution hooks: `Emulator::symbolize_range` (mark any guest range
  symbolic), `Emulator::set_symbolic_address_policy`
  (`SymbolicAddressPolicy`, default `Concretize { max_targets: 16 }`),
  `Emulator::write_return_val_symbolic` (symbolic HLE return values), and
  `Emulator::set_symbolic_input_overrides` (replay-time read values).
- `softfloat`, `float_ops`: IEEE 754 on raw bits; no guest value goes through
  the host FPU.
- `system`: experimental, see below.

Used by `fission-cli` (`sandbox`, `debug` and the dynamic commands),
`fission-dir` (`verify`'s ground-truth tier), `fission-dynamic` (the emulator
debug backend), `fission-fuzz`, `fission-causal`, `fission-sym`
and `fission-analysis-kernel`.

## Full-system emulation (experimental)

`system` runs x86-64 code below an operating system
([ADR 0043](../../docs/adr/0043-full-system-emulation-architecture.md)): a
`PcMachine` (RAM, interrupt controllers, timers, storage, serial and text
console, ACPI tables), privileged processor state with 4-level paging,
interrupts and exceptions, loaders for bzImage, Multiboot 1 and UEFI
applications, and a small UEFI firmware. `SystemRunner` drives it.

No operating system has been booted on it. It runs one processor, in 64-bit
mode or, with flat segments and without paging, in 32-bit protected mode (ring
0 only) or real mode (the first 64 KiB, without interrupts). A guest that needs
something else stops the run with `UnsupportedGuest`, which names the
instruction and the reason. `fission_cli boot` calls
`system::boot_system_file`; nothing else uses the module, and its API may
change in any release. The
[gap analysis](../../docs/plans/qemu-system-gap-analysis.md) lists what is
implemented, what is refused, which results are known to be wrong and what has
been checked.

## Migrating from `fission_emulator::sym`

Concolic exploration moved out of this crate into `fission-sym`; the
checkpoint primitive stays here. Downstream Rust callers should update their
imports as follows:

| Old path | New path |
|---|---|
| `fission_emulator::sym::SimulationManager` / `SymbolicExecutor` | `fission_sym::SimulationManager` / `SymbolicExecutor` |
| `fission_emulator::sym::SimState`, `SimStateHistory` | `fission_sym::SimState`, `SimStateHistory` (`fission_sym::state`) |
| `fission_emulator::sym::PathFeasibility`, `SolvedInput` | `fission_sym::PathFeasibility`, `SolvedInput` |
| `fission_emulator::sym::exploration::{ExplorationTechnique, DFS, DirectedSearch}` | `fission_sym::exploration::{...}` |
| `fission_emulator::sym::{ConcolicPathState, GuestRuntimeState, CONCOLIC_PATH_STATE_VERSION}` | `fission_emulator::{ConcolicPathState, GuestRuntimeState, CONCOLIC_PATH_STATE_VERSION}` (also `fission_emulator::concolic::...`; re-exported by `fission_sym`) |

The sandbox report DTOs (`SymbolicExploreReport`, `ExploredStateReport`,
`SolvedInputReport`) remain in `fission_emulator::metrics` (and at the crate
root) because they are part of the emulator's metrics contract.

## Features

`softfloat` has no effect: float p-code ops always run on the pure-Rust
softfloat in `src/softfloat.rs`. It is kept so that `--features softfloat`,
which CI checks, still builds.

`jit` (off by default, ADR 0044) lets `SystemRunner` run hot register-only
blocks of a 64-bit guest in flat memory as machine code, with exactly the
interpreter's result. It changes nothing for user-mode guests, nor for a guest
with system RAM or firmware.

## Testing

```bash
cargo nextest run -p fission-emulator
cargo nextest run -p fission-emulator --test native_differential --no-capture
cargo bench --profile quick-release -p fission-emulator --bench emulator_bench
```

- Unit tests that need private items are `#[cfg(test)]` modules beside the
  code in `src/`.
- `tests/integration/` is one binary (`main.rs`) with a module per concern:
  interpreter golden values, taint and shadow propagation, TTD, OS HLE
  (Linux syscalls and signals, Windows CRT, threads, TLS and legacy APIs),
  guest faults and budgets. Concolic exploration and state-isolation tests
  live in `fission-sym`.
  `every_file_is_a_module` fails when a file there is not declared in
  `main.rs`. The `#[ignore]`d tests run on request (`--run-ignored only`);
  each says why in its `ignore` reason. They are measurements
  (`throughput_bench`, `translation_coverage`, and `corpus_dev_sweep`, a run
  over the source-built dev corpus, see
  `docs/architecture/EMULATOR_HLE_COVERAGE.md`), tests that need a local
  binary (`smoke_optional_musl_hello` with `FISSION_SMOKE_ELF`, a cgo program
  in `windows_crt`), and static-CRT runs that do not halt yet.
- `tests/integration/system_x86/` and `system_devices/` hold the full-system
  processor and devices to the Intel SDM and the device specifications;
  `jit_differential.rs` (feature `jit`) compares compiled code with the
  interpreter.
- `tests/compatibility.rs` checks that the Linux layer answers each guest in
  its own ABI (`struct stat`, `iovec`, syscall registers, auxiliary vector).
  It is a binary of its own because one test sets the process-wide
  `FISSION_LIB_PATH`.
- `tests/native_differential/` runs single instructions on the host CPU and
  in Fission's lift and interpreter and compares the results (x86-64 and
  AArch64 hosts only); `baseline.txt` lists the known divergences. CI selects
  it by name (`--test native_differential`, `.github/workflows/`), and
  `.config/nextest.toml` gives it a longer timeout.
- `tests/integration/qemu_differential/` does the same for ISAs no CI runner
  executes (RV64GC, LA64, PPC64LE, MIPS64r2, SPARC V9, Hexagon, s390x), with QEMU user mode
  as the other side. QEMU only finds a difference; the architecture manual
  decides it, and `baseline.txt` holds each verdict with the section it rests
  on. The tests are `#[ignore]`d because they need `llvm-mc` and
  `qemu-<arch>-static`; `mod.rs` has the command, and the `qemu-diff`
  pre-merge lane runs them.
- `tests/common/hle_coverage.rs` is the shared HLE coverage report.

## Fixtures

`fixtures/` holds guest binaries built from the sources in `fixtures/src/`
(`fixtures/src/README.md` has the build commands), the speed guests in
`fixtures/bench/`, and `hle_smoke_manifest.json` for the bounded HLE smoke.
None is a corpus binary, and none is run natively.

Other code reads them too, so moving or rebuilding one affects:

- `fission-cli` (integration tests and `tests/json_contracts/`),
  `fission-dir`, `fission-dynamic`, `fission-script` and
  `fission-analysis-kernel` tests, and unit tests in `fission-decompiler`;
- `.github/verify-gate/manifest.txt` and `baseline.txt`;
- `scripts/ci/check_contract_schemas.py`, `scripts/quality/c_type_quality.py`
  and `scripts/release/smoke_single_binary.sh`.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-emulator`, `cargo check -p fission-emulator` and `--features softfloat`; clippy also with `--features jit` |
| L1 | unit tests in `src/`; `tests/integration/`, `tests/compatibility.rs`; golden values in `interpreter_golden`; the full-system and JIT tests again with `--features jit` (`scripts/ci/feature_suite.sh emulator_jit`) |
| L2 | `benches/emulator_bench.rs` (softfloat, p-code evaluation, memory, metrics and taint micro cases; counting allocator) |
| L3 | `tests/native_differential/` against the host CPU (nightly at about 25 times the pull-request case count, `.github/workflows/native-differential.yml`); `tests/integration/qemu_differential/` against QEMU, judged by the manuals; `forbid(unsafe_code)`; fuzzing goes through `fission-fuzz` |
| L4 | `fission_cli sandbox` and `fission_cli verify --tier ground-truth` over the verify gate |
