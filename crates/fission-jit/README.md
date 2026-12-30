# fission-jit

Compiles p-code to host machine code: straight-line register arithmetic with
direct branches, on Linux and Windows x86-64 and macOS AArch64. Opt-in
([ADR 0044](../../docs/adr/0044-opt-in-pcode-jit-engine.md)); its one user is
the `jit` feature of `fission-emulator`, which runs it for 64-bit full-system
guests in flat memory and for nothing else.

## What it compiles

`GuestBlock::push_instruction` takes one guest instruction's p-code and either
adds it or refuses it, leaving the block as it was. It accepts integer and
boolean operations on operands of 1, 2, 4 or 8 bytes in the first 1 KiB of
register space, in temporaries, or constant, and `BRANCH`/`CBRANCH` to a guest
address, which ends the block. It refuses everything else, among it:

- `LOAD`, `STORE`, and operands in memory;
- calls, returns, indirect branches, and branches inside an instruction;
- user ops, floating point, division (the interpreter decides what a division
  by zero does), and operands wider than eight bytes.

So a block is compiled whole or not at all: compiled code never hands over to
an interpreter in the middle of an instruction or a block. The caller runs what
was refused on its interpreter.

There is no memory fast path, no software TLB and no indirect-branch cache.
Compiled code is given one `JitContext`, an array of integers, and never a
guest or host address.

## Running

- `JitEngine::install` compiles a block and links it with the blocks already
  there: a direct branch to the entry of one jumps straight to it.
- `JitEngine::run` runs until control leaves the installed blocks or the
  budget, counted in guest instructions, cannot cover the next block. Every
  block costs at least one instruction, so a run ends.
- The engine does not see guest code change. The caller calls
  `JitEngine::flush` before it could run a stale block, linked ones included.

## Layout

| Module | Owns |
|---|---|
| `block` | what is accepted: p-code to checked operations |
| `lower` | what each operation means, once for both hosts |
| `x86_64`, `aarch64` | host instructions |
| `engine` | blocks by guest PC and the links between them |
| `exec_mem` | executable memory; all `unsafe` but the call into it ([ledger](../../docs/SECURITY_UNSAFE_LEDGER.md)) |

## Verification (ADR 0029)

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --all --check`, `cargo clippy -p fission-jit --all-targets --locked -- -D warnings -A clippy::style -A clippy::complexity`; builds on `wasm32-wasip1`, where it refuses to run |
| L1 | `cargo nextest run -p fission-jit`: `tests/differential.rs` against a reference evaluator, `tests/boundary.rs`, `tests/concurrency.rs`; against the emulator's interpreter in `fission-emulator` (`--features jit`) |
| L2 | `cargo bench --profile quick-release -p fission-jit --bench throughput` |
| L3 | not covered: Miri does not run machine code, and no fuzz target exists |
| L4 | not covered: the JIT is off for guests with system RAM, so no boot runs on it |

CI runs L0 and L1 on Linux and Windows x86-64 before a merge, and L1 on macOS
AArch64 after it. GitHub's macOS runners do not enforce Apple Silicon's
per-thread write protection; the tests that cover it only prove something on a
physical Mac.
