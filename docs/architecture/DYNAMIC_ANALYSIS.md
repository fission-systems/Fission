# Dynamic analysis: emulator, TTD, symbolic execution, concolic exploration

Moved out of `README.md` when that file was reduced to an orientation
document. This is the reference for Fission's dynamic side: the emulator,
time-travel debugging, the symbolic/taint engine, and concolic path
exploration.

## Dynamic Analysis and Emulator

The Rust emulator (`fission-emulator`) executes SLEIGH p-code. Execution
coverage depends on the guest architecture, implemented p-code operations and
OS high-level emulation (HLE).

The emulator is a core pillar for future dynamic reasoning capabilities:
- **Execution evidence** — Record guest behavior and compare sandbox snapshots with Semantic Replay Diff.
- **Time-Travel Debugging (TTD)** — Record/replay execution with memory and register delta snapshots.
- **Concolic Execution** — Use TTD snapshots to fork execution at unexplored conditional branches.
- **Symbolic Taint Tracking** — Propagate symbolic expressions through P-Code operations and track tainted data flows from inputs (e.g. `stdin`) through memory and registers.

### Architecture

```
fission-emulator
  ├── core.rs          — Emulator state
  ├── core/
  │   ├── init.rs      — Construction, image loading, policies, runtime configuration
  │   ├── exec.rs      — Translation blocks, main run loop
  │   ├── abi.rs       — Register I/O, calling convention, syscall ABI, guest stdio
  │   ├── ttd.rs       — TTD hooks: snapshots, seek
  │   ├── debug.rs     — Single step, watchpoints, breakpoints
  │   ├── observe.rs   — Observers and behavior hooks
  │   ├── faults.rs    — Signals and memory faults
  │   ├── taint_tracking.rs — Taint marking and propagation
  │   └── types.rs     — Policies, outcomes and errors
  ├── pcode/
  │   ├── eval.rs      — P-Code opcode evaluator (taint-aware)
  │   └── state.rs     — MachineState: address spaces + shadow memory
  ├── arch/            — Architecture descriptors, calling conventions
  ├── os/
  │   ├── linux/       — Linux syscall HLE (read, write, mmap, brk, exit, ...)
  │   ├── windows/     — Windows HLE stubs
  │   └── bare_metal/  — No-OS / embedded HLE
  ├── concolic.rs      — Full guest-state checkpoint (ConcolicPathState, GuestRuntimeState)
  ├── trace.rs         — TraceLog: recorded emulator events
  ├── snapshot.rs      — Lightweight snapshot helpers
  └── loader.rs        — Binary loading bridge for the emulator

fission-sym
  ├── manager.rs       — SimulationManager / SymbolicExecutor, path feasibility, solve_inputs
  ├── state.rs         — SimState / SimStateHistory (path constraints + checkpoint)
  └── exploration.rs   — ExplorationTechnique, DFS, DirectedSearch
```

### CLI Integration

`sandbox` runs a guest in the emulator. `--json` writes the sandbox metrics
to stdout. `--dump-trace` writes recorded events as JSON Lines. A run can
produce an empty trace file. Use `--coverage` to report reached code and
inspect `behavior` in the JSON report for syscall and HLE activity.

```bash
fission_cli sandbox <binary> --max-inst 10000
fission_cli sandbox <binary> --stdin-mock hello
fission_cli sandbox <binary> --dump-trace trace.jsonl --json

# Record snapshots every 1,000 instructions and seek after execution halts.
fission_cli sandbox <binary> --ttd-record 1000 --ttd-seek 5000

# Explore bounded paths through conditional branches.
fission_cli sandbox <binary> --ttd-record 500 --sym-explore
```

Use [`debug --emulator session`](../CLI.md#debug-command) for interactive
guest inspection. `sandbox --ttd-seek` seeks within its own run's recording.

### Operating System HLE

The emulator uses High-Level Emulation (HLE) rather than emulating an actual OS kernel. Each architecture+OS pair has its own HLE handler:

| OS | HLE Handler | Key syscalls |
|---|---|---|
| Linux x86-64 | `os/linux/mod.rs` | `read`, `write`, `mmap`, `brk`, `exit_group`, `open`, `close`, `fstat`, `stat` |
| Windows x86-64 | `os/windows/hle.rs` and `os/windows/hle/` | `VirtualAlloc`, `HeapAlloc`, `WriteFile`, `ExitProcess`, and common NT stubs |
| Bare Metal | `os/bare_metal/mod.rs` | Minimal: `semihosting` stubs only |

HLE handlers can intercept function calls by name (via PLT/IAT hooks) or by recognized calling patterns.

Linux guest thread and futex behavior is documented in
[`LINUX_GUEST_TASKS.md`](LINUX_GUEST_TASKS.md).

### Calling Convention Support

The `arch/` subsystem provides architecture-agnostic calling convention helpers:

- `Emulator::read_arg(n)` — read the nth integer argument per the current ABI
- `Emulator::write_return_val(v)` — write to the return register
- `Emulator::simulate_return()` — pop the stack or read the link register and set PC

Currently supported: **System V AMD64 ABI** (Linux x86-64), **Microsoft x64** (Windows), and a stub for **ARM AArch64**.

---

## Time-Travel Debugging (TTD)

The `fission-ttd` crate provides a deterministic execution recorder and replayer. It is the backbone for all forms of non-linear execution analysis.

### How TTD Works

1. **Recording Phase** — As the `Emulator` executes, every N instructions (configurable via `--ttd-record <N>`) it captures:
   - Complete CPU register state (`RegisterState`)
   - Memory write deltas: `(address, old_bytes, new_bytes)`
   - Shadow state (taint) deltas: `(space_id, address, old_node_id, new_node_id)`

2. **Snapshot Storage** — Snapshots are stored in a bounded ring buffer (`TTDRecorder`) with configurable capacity. Older snapshots are evicted when capacity is reached.

3. **Seeking / Rewinding** — `Emulator::ttd_seek(step)` locates the most recent snapshot at or before `step`, then restores:
   - All GP registers from `RegisterState`
   - All memory bytes from `MemoryDelta` records
   - All symbolic taint mappings from `ShadowDelta` records

4. **Replay** — After rewinding, `emulator.run()` continues forward from the restored state.

### TTD Data Structures

| Type | Crate | Purpose |
|---|---|---|
| `TTDRecorder` | `fission-ttd` | Manages the ring buffer of `ExecutionSnapshot`s |
| `ExecutionSnapshot` | `fission-ttd` | Single-point snapshot: registers + memory + shadow deltas |
| `MemoryDelta` | `fission-ttd` | Before/after memory diff for one address range |
| `ShadowDelta` | `fission-ttd` | Before/after taint AST node diff for one byte position |
| `RegisterState` | `fission-ttd` | Full x86-64 GP register snapshot |

---

## Symbolic Execution and Taint Engine

Fission's taint and symbolic engine is a pure-Rust implementation — no Z3 bindings, no C++ FFI, no external SMT dependencies. It is designed for long-term maintainability and architecture-agnostic reasoning.

### Two-Layer Architecture

```
fission-solver            — Pure-Rust SMT/Constraint engine
  ├── ast.rs              — SymExpr: the symbolic expression AST
  └── solver.rs           — Solver: node registry, path conditions, bit-blasted SAT checks

fission-emulator          — Concrete + Symbolic execution
  ├── concolic.rs         — ConcolicPathState / GuestRuntimeState checkpoints
  └── pcode/
      ├── state.rs        — MachineState: shadow_memory (taint map)
      └── eval.rs         — Evaluator: taint propagation per P-Code opcode

fission-sym               — Concolic path exploration
  ├── manager.rs          — SimulationManager (alias SymbolicExecutor)
  ├── state.rs            — SimState: path constraints + emulator checkpoint
  └── exploration.rs      — DFS / DirectedSearch techniques
```

### `SymExpr` AST Nodes

Every symbolic value is represented as a node in the `SymExpr` tree:

| Variant | Description |
|---|---|
| `Const { val, size }` | Concrete bitvector constant |
| `Var { id, name, size }` | Named symbolic variable (e.g. `stdin_0x4000`) |
| `Add(a, b)` / `Sub(a, b)` / `Mul(a, b)` | Integer arithmetic |
| `And(a, b)` / `Or(a, b)` / `Xor(a, b)` | Bitwise operations |
| `Shl(a, b)` / `Lshr(a, b)` | Shift operations |
| `Eq(a, b)` / `Neq(a, b)` / `Ult(a, b)` / `Ule(a, b)` | Comparisons (return 1-bit) |
| `Ite { cond, t, f }` | If-then-else |
| `Extract { expr, lsb, size }` | Bit extraction |
| `Concat(a, b)` | Bitvector concatenation |

### Width Contract

Every bitvector and floating-point expression width is measured in **bits**:
`SymExpr::new_var("x", 8)` is an 8-bit value. `get_bit_width()` and the
legacy `get_size()` alias return bits; `Sort::byte_size()` is the explicit
storage-size query. Float sorts use widths 32 and 64.

P-Code varnode sizes, shadow-memory spans, and OS read sizes are measured in
bytes. The emulator converts those sizes with `bit_width_from_byte_size()` at
the boundary where it creates solver expressions. A symbolic memory array
uses the pointer's bit width as its address width and 8 bits for each byte.

### Shadow Memory (Taint State)

The `MachineState` holds a parallel "shadow" layer alongside the concrete memory:

```rust
// shadow_memory: (space_id, byte_address) -> SymNodeId
pub shadow_memory: HashMap<(u64, u64), u32>
```

- `space_id = 2` → CPU registers (Sleigh register address space)
- `space_id = 3` → RAM (Sleigh ram address space)

When a concrete byte is written, its shadow entry is cleared. When a symbolic value is written, its shadow entry is updated with the corresponding AST node ID.

### Taint Propagation Table

| P-Code Op | Taint Behavior |
|---|---|
| `COPY` | Propagate source shadow to destination |
| `LOAD` | Propagate shadow from RAM byte to output varnode |
| `STORE` | Propagate shadow from source varnode to RAM byte |
| `INT_ADD` | If either input is tainted, build `SymExpr::Add(a, b)` and store new node |
| `INT_SUB` | Similar: build `SymExpr::Sub` |
| Other ops | Currently concrete-only (no taint propagation yet) |

### Taint Sources

The primary taint source is `stdin`. In `os/linux/mod.rs`, the `sys_read(fd=0, ...)` handler:
1. Reads bytes from `stdin_buffer` (the `--stdin` mock).
2. Writes them into RAM as concrete bytes.
3. For each byte, converts 1 byte to 8 bits and calls `solver.register_var` to create an 8-bit `SymExpr::Var`.
4. Tags the corresponding `shadow_memory` entries with the new node ID.

From that point forward, any P-Code operation that reads those bytes will propagate the taint forward into new `SymExpr` constraint trees.

---

## Concolic Path Exploration

Concolic (concrete + symbolic) execution combines real execution with symbolic state to explore multiple code paths automatically.

### How It Works

1. `SimulationManager` (`crates/fission-sym/src/manager.rs`, also exported as
   `SymbolicExecutor`) starts from a `SimState` holding path constraints and
   a full `ConcolicPathState` snapshot of the emulator.
2. Each `step` restores the state's checkpoint, then runs `emu.run()` until
   the next symbolic `CBranch` or halt. For a `CBranch`, the gate stops at the
   next run-loop boundary after the branch executes, so the concrete machine
   state (including `emu.pc`) reflects the taken side; the `SymBranch` event
   records `step_index`, branch `pc`, taken side, `condition_node` and the
   alternate target.
3. The branch condition becomes two path constraints. `fork_from_emulator`
   captures a fresh `ConcolicPathState` from the emulator **at that
   post-branch stop** (not a pre-branch snapshot), clears the halt/exit
   metadata, and returns two sibling states that share that concrete machine
   state: the concrete fork keeps `emu.pc`, and the alternate fork sets its PC
   to the event's alternate target. The solver model is not written back into
   either state's concrete registers or memory here.
4. Each fork is checked with `solver.check_sat_with_oracle`:
   - `Sat` → `active`
   - `Unsat` → `unsat` (pruned)
   - `Unknown` / solver error / panic → `undecided` (kept, not explored)
5. Techniques such as `DFS` and `DirectedSearch` route states between
   stashes (`active`, `deferred`, `found`, `avoid`). `report` lists found and
   deadended states with the solver model (`solve_inputs`) for their path
   constraints.

```
Path 1:  [A] → [B] → [D] → halt        (branch at B taken = true)
Fork at B from the post-branch stop state (PC differs; concrete state shared)
Path 2:  [A] → [B] → [C] → [E] → halt  (branch at B taken = false)
```

### `SymbolicExecutor`

The public-facing `SymbolicExecutor` in `fission-sym` is
`SimulationManager`:

```rust
pub struct SimulationManager {
    pub emu: Emulator,
    pub stashes: HashMap<String, Vec<SimState>>,
    pub techniques: Vec<Box<dyn ExplorationTechnique>>,
    pub max_steps: u64,
    ...
}
```

### Current behavior and limits

- `SimulationManager` solves each feasible fork and replays it from the start
  of the exploration with the solver model's input bytes (Linux and Windows
  reads of standard input deliver them by position in the stream; bytes that
  were symbolic before the start are written in place, shadow preserved). The
  replay has to take every branch of the path in order. If it does not, the
  forced-PC state is marked unverified, parked in `unverified`, and never
  explored or reported as `found`; `replay_fallbacks`/`reasons` count the
  event. Emulator run errors are parked in `errored`, not `deadended`. The
  cost of a fork grows with the length of its path.
- A symbolic branch inside an instruction (`bsf`, `cmpxchg`) is a branch like
  any other, once per turn of a loop. A run stops at the end of the
  instruction, after the rest of its p-code. One step tries at most 256 paths
  for one state; the rest are parked in `undecided` and counted under
  `fork_limit`.
- A p-code op with no symbolic model gives a concrete result, and
  `metrics.shadow_dependencies_dropped` counts it under its name: with an
  entry there, path conditions may miss a dependency on the input.
- `SymbolicAddressPolicy` (default `Concretize { max_targets: 16 }`) handles
  symbolic LOAD/STORE addresses by enumerating bounded solver candidates and
  building ITE memory expressions; too many candidates fall back to the
  concrete address. A symbolic-pointer STORE is planned before the concrete
  write (the old bytes off each target are read then) and models every
  feasible target or none. The fallback records no `pointer == concrete`
  constraint: a fork whose replay misses its target stays unverified.
  Symbolic indirect branch/call/return targets use the same bound and fork
  into every enumerated target.
- The symbolic shadow keeps a value's whole expression on each of its bytes
  (a widening writes the widened value, at the output's width); a LOAD of up
  to eight bytes, SUBPIECE or PIECE builds the slice or join it reads
  (`Extract`/`Concat`), and a shift count wider than the value saturates at
  the value's width. A byte's slice is found from its place in the run of
  bytes sharing its node, counted modulo the value's size. The interpreter
  keeps that place right: a copy, store or load that would land a value's
  bytes out of phase with a run of the same node next to them (`AH` out of
  RAX, `movdqu xmm0, [m+4]`, two stores of one value four bytes apart)
  writes them as 8-bit slices, an aligned move (`mov rcx, rax`) keeps the
  node, and a run right after an op's output or a store's target that the
  write moved gets the slices it had (`mov al, 5`, then `AH`). A symbolic
  pointer or branch target, and each operand of a binary or unary op, is the
  operand's whole value at its own width, built from its bytes as they were
  before the op, not byte 0's node (`div r64` divides 16 bytes; `pxor xmm1,
  xmm0` reads the XMM1 it overwrites). A float wider than eight bytes (an
  x87 operand, or the x87 register a cast such as `fild` writes) has no
  expression, so the output is left concrete and the truncation counted. A run is counted back at most 64 bytes, so the
  interpreter never lets one grow longer (a block of one value is sliced
  past that). Not covered: writes made outside an op's output (HLE calls,
  syscalls, the x87 status word) do not fix the run after them.
- String HLE (`strcmp`, `strncmp`, `memcmp`, `strlen`) builds symbolic return
  expressions when shadow is present; `strcpy`/`strcat`/`memcpy` already copy
  per-byte shadow.
- `Unknown` paths are not explored, so unsupported operations or budgets can
  leave a path `undecided` rather than reached.
- Symbolic semantics still live in `fission-emulator`: operations not wired
  into `interp.rs`/`shadow_ops.rs` propagate concretely, and most HLE calls
  other than the ones above remain concrete. Full static veritesting and
  disk-backed state spilling are not implemented: `StateMerger` merges only
  states whose complete guest checkpoints compare equal (opaque OS snapshots
  are excluded unless shared or explicitly certified by
  `OsEnvironment::concolic_states_equal`; merged states invalidate linear
  branch history), `Veritesting` is a bounded eager-merge experiment whose
  `max_steps` bounds merge rounds, `LengthLimiter` enforces a hard per-path
  instruction budget classified from `RunOutcome` (`length_limited` /
  `budget_limited`), and `Spiller` is an in-memory active-state cap.
