# Python output language (`--lang python`) — design

**Date:** 2026-12-16 · **Status:** approved by the owner 2026-12-16; corrected with the implementation plan (`docs/superpowers/plans/2026-12-16-python-output.md`)
**Related:** ADR 0015 (one output surface), ADR 0011 (presentation contract),
ADR 0021 / 0026 (execution-engine limits), `docs/CLI.md` `--lang`,
`crates/fission-pcode/src/render/lang/` (the C, Go and Rust backends)

## Intent

Add Python as a fourth output syntax next to C, Go and Rust. The owner wants
the Python print to serve two uses at once:

1. **Reading.** Analysts who are more at home in Python get a print of the
   same structured tree they can follow without C's casts and pointer syntax.
2. **Running.** The printed function runs under a stock CPython 3.10+ and
   computes what the C print computes, given memory contents and the external
   functions it calls, which the caller supplies.

The owner picked **approach A** (below): exact semantics, with the noise
Python would otherwise need (masking, signed division, raw memory) hidden
behind short, named runtime helpers.

Like Go and Rust, this is *syntax only*: it prints the tree Fission already
recovered from a native binary. It does not recover Python source from
`.pyc` or CPython bytecode.

## Goals

- `fission_cli decomp <bin> --addr <a> --lang python` (and `--all`, `--json`,
  the MCP `decompile` tool's `lang`) prints a Python function.
- Same tree, same effects: every call, load and store of the C print appears
  exactly once **in the printed text**, and runs in the same order (ADR 0011
  / 0015). No duplicated text, no reordering, no dropped side effect. (This
  is the existing emitters' contract: Go and Rust keep a `for` update and a
  `do … while` condition textually once.)
- Exact integer semantics: every value has the width and signedness the C
  print gives it (`types.rs`), and arithmetic wraps the way two's-complement
  C compiles it; where C is undefined (signed overflow, over-wide shift) the
  p-code result is used, as the Rust backend does.
- Exact float semantics: `f32` rounds after every operation, IEEE results
  (inf, NaN) instead of Python exceptions.
- Readable: masking and conversions appear only where they change a value,
  and through named helpers (`u32(...)`, `s32(...)`, `sdiv(...)`,
  `mem.u32[p]`), never as inline `& 0xffffffff` / `struct.unpack` noise.
- Output compiles with CPython's `compile()` (not just `ast.parse`) for every
  function the emitter accepts; a function it cannot print within CPython's
  limits is refused, not printed broken.
- Deterministic text, like the other backends.

## Non-goals

- Decompiling Python programs (`.pyc`, CPython bytecode).
- A faster or more idiomatic Python (classes, list comprehensions, `for x in`
  rewrites of counted loops). Those change shape, not syntax, and belong to
  presentation, not to an emitter.
- Vector (SIMD lane) types: refused, as for Go and Rust
  (`common::function_has_vector_types` → `UnsupportedOutputLanguage`).
- `line_mappings` for Python (C only, as today).
- `--project` translation units in Python (refused, as for Go and Rust).
- **Producing the memory image.** v1 does not dump the binary's sections or
  a stack for the caller; the runtime gives the caller `mem.map(addr, data)`
  and the print says which addresses it touches. (Call: keeps v1 an output
  syntax, not an execution harness. A later `fission_cli` export could fill
  `mem` from the loader.)
- Running decompiled output inside Fission as correctness evidence. `verify`
  stays the correctness oracle (ADR 0021); the Python print is an output.
- `DAT_<hex>` naming and hex spelling of address constants. Those two passes
  (`globals::address_names`, `address_constants`) run only on the C path
  (`render/layered/global_decls.rs`); Go and Rust print raw addresses, and
  Python does the same in v1 (`mem.u32[0x104010]`). Porting them to every
  non-C language is a separate change.

## Anti-goals (failure even if it "works")

- A Python print that silently differs from the C print in value: an unmasked
  overflow, Python floor division where C truncates, `>>` on a negative value
  where C shifted a logical right, a float kept at double precision where C
  rounded to `float`, a Python exception where C returns inf or NaN.
- Readability bought by dropping exactness (the rejected approach B mode).
- Any change to C output. C is the scored surface and stays byte-identical.
- Any change to the tree, or any import of normalize/structuring from render
  (`scripts/check/owner_boundaries.sh`).
- A new production dependency (Rust side), or a third-party Python package
  in the runtime (numpy, ctypes-typed values): the runtime is standard
  library only.

## Constraints

- Lives in `crates/fission-pcode/src/render/lang/` as `python.rs` (+
  `python_tests.rs`), next to `go.rs` / `rust.rs`. Reuses `common::prepare`,
  `walk::lower`, `flatten`, and the `types.rs` value model; it does not
  re-derive C's types.
- `OutputLanguage` gains `Python` (`crates/fission-midend-core/src/ir/options.rs`:
  enum, `ALL`, `as_str` = `"python"`, parse), and every match on it is
  updated: `render/lang/mod.rs` (`output_language_available`,
  `render_final_surface`; Python takes global and callee addresses from
  `options.global_names`, not `definitions`, which holds variable definition
  instruction addresses),
  CLI arg parsing and JSON `code_language` (`crates/fission-cli/src/cli/args/`,
  `oneshot/rust_decomp/`), the compiled-in JSON schema
  (`docs/schemas/cli-decomp-data.v1.schema.json`, both `code_language`
  enums), the MCP tool schema enum (`crates/fission-cli/src/cli/mcp/tools.rs`),
  and `docs/CLI.md`; plus the new `runtime` subcommand (§7) in
  `crates/fission-cli/src/cli/args/` and its dispatcher, with a `cargo test
  -p fission-cli` test that its stdout is the embedded module byte for byte.
- Targeted-test CI gate: the PR touches `render/`, so it must add tests.
- Python target: CPython **3.10+** (`match` is used for switches and for the
  state-machine fallback).

## Approaches considered

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| **A** | Exact print + a small standard-library runtime (`u32`, `s32`, `sdiv`, `mem`, ...) that the body calls by name | Runs and reads; needs the runtime next to the code | **Picked by the owner** |
| B | Two modes: exact `python` and a lossy readable mode | Readable mode breaks the "same meaning" contract every `--lang` keeps; doubles the test surface | Rejected |
| C | Fixed-width values via `ctypes` / numpy | ctypes integer types do not wrap through arithmetic (results become `int`); numpy is a third-party dependency and warns on overflow | Rejected |

## The design

### 1. Shape of the output

```python
# Python rendering (fission). Requires fission_rt; see docs/CLI.md.
from fission_rt import *

# extern def puts(s: ptr) -> s32
# extern DAT_00104010: u32 at 0x104010

def FUN_00101139(param_1: ptr, param_2: s32) -> s32:
    local_14 = u32(mem.u32[param_1 + 8] + 1)
    if sdiv(s32(local_14), 2) < 10:
        puts(param_1)
    return s32(local_14)
```

- One header comment line, one import line, then `# extern` comments for
  every symbol the function uses but does not define (callees and globals,
  from `Prepared::{callees, globals}`), mirroring Go's `//fission:extern`.
  A global's or callee's address is emitted as `define("name", 0x…)` when
  `options.global_names` knows it.
- **How externs are supplied (call):** calls print as bare names (`puts(x)`).
  Python resolves a module-level name when the call runs, so the caller binds
  an extern by setting it on the module that holds the printed function
  (`printed.puts = my_puts`) or by defining it in the same file. (A
  `fission_rt.bind(...)` would not work: `from fission_rt import *` copies
  names at import time.) An unbound extern raises `NameError` naming it.
- Type annotations on parameters and return name the C width/signedness
  (`u8 … u64`, `s8 … s64`, `f32`, `f64`, `f80`, `ptr`, `bool`). They are
  aliases of `int`/`float` in the runtime (documentation only), so a reader
  sees the C type and the code still runs.
- Names: C identifiers are printed as-is unless they collide with a Python
  keyword, a builtin the output uses, or a runtime name; then they get a
  trailing `_` (deterministic, collision-checked within the function).

### 2. Integers: where to wrap

Values are Python `int`, always held **in range for their C type** at
every point a reader can see them (after each assignment, at each call
argument, each store, each return).

The emitter masks lazily, which is both exact and what keeps the print short:

- `+ - * & | ^ <<` and unary `-` / `~` are congruent modulo 2ⁿ, so a chain of
  them is computed in unbounded `int` and wrapped **once**, where the result
  is assigned, passed, stored, returned or compared.
- Every operator whose result depends on the high bits or the sign wraps its
  operands **first**: `/`, `%`, `>>` (logical and arithmetic), comparisons,
  widening conversions, int→float, and boolean tests.
- Wrapping is `uN(x)` (`x & (2ⁿ-1)`) or `sN(x)` (the same, reinterpreted as
  two's complement), chosen by the C type the `types.rs` model assigns.
- Signed division and remainder use `sdiv(a, b)` / `smod(a, b)` (truncate
  toward zero, as C); unsigned ones are `//` and `%` on in-range non-negative
  values, which already agree with C.
- Shifts: `shl(x, n, bits)` / `shr(x, n, bits)` / `sar(x, n, bits)` only when
  the shift count is not a constant below the width; a constant in-range
  shift prints as plain `<<` / `>>` on the wrapped operand. An over-wide
  shift gives the p-code result (0, or the sign fill), as in Rust.
- Constants print in range for their type.

### 3. Floats

- `f64` is Python `float`.
- `f32`: every `f32` operation's result is rounded through `f32(x)`
  (`struct` pack/unpack), as p-code rounds after each operation; not only at
  assignment. (Readability cost accepted: exactness is the anti-goal.)
- x87 80-bit: the value is held as a Python `float` (the documented
  inexactness, in a `# x87 80-bit held as f64` comment and in `docs/CLI.md`),
  but memory access is exact in size: `mem.f80[p]` decodes **10 bytes** and
  `mem.f80[p] = v` encodes 10 bytes (`types.rs` sizes `Float{80}` at 10). The
  Rust backend's 8-byte `f64` access is not copied.
- Operations Python would raise on go through helpers that return the IEEE /
  p-code result: `fdiv(a, b)` (division by zero → ±inf / NaN), `ftoi(x,
  bits, signed)` (NaN / out of range → the emulator's default rule,
  `TruncOverflow::SaturateI64Mask`: saturate to i64, NaN → 0, keep the low
  bits; p-code leaves it undefined), `fmod(a, b)` (C's
  `fmod`, not Python's floor-mod `%`). Plain `/` is used only for `f64`
  divisions whose divisor is a non-zero constant.
- Bit reinterpretation (int↔float of the same width) goes through
  `f32_from_bits` / `f32_bits` / `f64_from_bits` / `f64_bits`.

### 4. Memory and pointers

Python has no pointers, so the runtime provides one byte-addressed **sparse,
page-mapped** memory, `mem` (real virtual addresses like `0x140000000` and
stack addresses must work, so not one flat `bytearray`). Pointers are plain
`int` addresses, wrapped to the pointer width.

- Loads and stores name their width and signedness: `mem.u32[p]`,
  `mem.s16[p + 2] = v`, `mem.f64[p]`, `mem.ptr[p]`. Byte order and pointer
  width come from the function's target and are written in the header
  comment; `mem` is configured with them by the caller.
- **Store order:** Python evaluates the right-hand side of `mem.u32[a] = v`
  before `a`; the tree and the other emitters evaluate the address first
  (`rust.rs` `address_of_lvalue` then `expr(rhs)`). When both the address and
  the value contain a call or a load, the address is bound first
  (`_a1 = <addr>` then `mem.u32[_a1] = <value>`); otherwise the subscript
  form prints directly.
- Pointer arithmetic scales exactly as the C print does (`Scalar::Ptr {
  stride }`): `p + 1` on an `int *` prints `p + 4`.
- `FieldAccess` and `Index` print as the same address arithmetic plus a
  sized access; the field name stays as a trailing comment
  (`mem.u32[p + 0x10]  # ->len`) so the reader keeps it.
- Aggregates: an aggregate-typed value is `bytes` of its size.
  `AggregateCopy` (an expression: `src`, `size`) is `mem.read(src, size)`;
  when its destination is memory, the store is `mem.write(dst, <bytes>)`.
- **Locals in memory:** a local lives in a frame slot (`local_18 =
  frame.slot(8)`) and is accessed through `mem` when its address is taken
  (`AddressOfLocal`) **or** when it is a non-pointer aggregate that the body
  accesses by field or index (the case Rust also treats as address-taken,
  `rust.rs` around the `FieldAccess` / `Index` arms). Every other local is a
  plain Python variable.
- Globals: `AddressOfGlobal` is `addr("name")`; the runtime keeps a symbol
  table the caller fills, pre-seeded by the header's `define(...)` lines
  (addresses from `options.global_names`). Reading a global is a sized access at that address.
  String literals print as `cstr(b"...")`, placed in memory once, returning
  its address; every NUL prints as `\x00`, never `\0`.
- **Indirect calls (call):** a call through a pointer, or of a function's
  address, prints as `icall(p, arg, ...)`. The runtime maps addresses to
  Python callables (`register(addr, fn)`, pre-seeded from the externs'
  addresses when known); an unmapped address raises with the address.

### 5. Control flow

- Built on `walk::lower`, as Go and Rust are: every `break`/`continue`
  already names its scope; switch cases already record fall-through.
- `while cond:` as is.
- **`for (init; cond; update)` with a `continue`** keeps `update` and `cond`
  textually once with a first-iteration flag:
  ```python
  init
  _first1 = True
  while True:
      if not _first1:
          update
      _first1 = False
      if not cond:
          break
      body            # continue -> continue
  ```
  Without a `continue`, the update simply ends the body.
- **`do body while (cond)`** with the same flag, so `continue` reaches the
  condition: `while True:` / `if not _first1 and not cond: break` /
  `_first1 = False` / body. Without a `continue`: body, then `if not cond:
  break`.
- A switch is a `match` on the wrapped scrutinee; `case 1 | 2:` for grouped
  values; `case _:` for default. A switch whose cases fall through is
  lowered with the same cascade idea as Rust: an entry index, then the
  fall-through bodies in order.
- **`break` that leaves a switch from the middle of a case** (Python's
  `break` inside `match` leaves the enclosing loop): the switch is wrapped in
  a one-shot `while True: … break` so that `break` means "leave the switch",
  when no `break`/`continue` inside it targets an outer loop. Otherwise the
  function goes to the state machine.
- **`break` / `continue` that leave more than the innermost loop**: Python
  has no labeled loops. A single structured exit out of a directly nested
  loop uses a flag (`_brk1 = True; break` then `if _brk1: break` right after
  the inner loop). Anything more tangled goes to the state machine.
- **`goto`**: Python has none. A function with a `goto` that does not
  disappear in lowering prints as the `flatten.rs` state machine: `_state =
  0` / `while True:` / `match _state:` with one `case` per basic block, each
  block's statements in original order, each condition evaluated once. Total,
  duplicates nothing, reads worse: the cost the owner accepted with A.
- `Select` (`?:`) prints as `a if c else b` (only the chosen arm runs, as in
  C). `&&` / `||` print as `and` / `or` on boolean values.
- A non-void function with a path that returns no value in C returns the
  zero of its type with a `# fission: no value in C` comment (the existing
  `SYNTHETIC_RETURN_MARKER` idea).
- **Variadic functions (call):** a definition with `variadic_fixed_arity`
  takes `*va` after its fixed parameters; `VaStart` prints `va_list =
  va_start(va)` (runtime helper). Calls to variadic externs pass their extra
  arguments positionally, as C does.

### 6. CPython limits

CPython rejects more than 100 indentation levels and deeply nested
parentheses at parse time, and more than 20 statically nested blocks at
`compile()`. The emitter checks its own output's depth; a function over a
limit is first retried as the state machine (which fixes block depth), and
if an expression is still too deep it is refused with a **new per-function
error** (e.g. `PythonLimitExceeded { reason }`), not
`UnsupportedOutputLanguage`, whose message ("not available in this build")
would be wrong for one function. The CLI reports it like any failed row.

### 7. The runtime (`fission_rt`)

A single standard-library-only Python module that defines the type aliases,
`u8…u64`, `s8…s64`, `f32`, `f80` handling, bit-reinterpretation helpers,
`sdiv`, `smod`, `shl`, `shr`, `sar`, `fdiv`, `ftoi`, `fmod`, `mem` (sparse
paged memory with typed views, `map`, `read`, `write`), `frame`, `addr` and
its symbol table, `cstr`, `icall` / `register`, and `va_start`.

- The runtime text is checked into the repo
  (`crates/fission-pcode/src/render/lang/python_rt.py`) and compiled into
  the binary with `include_str!`, so it travels with `fission_cli` (ADR
  0022: one binary, no repo paths at runtime).
- **How a user gets it (owner decision: option b).** The printed code
  carries only `from fission_rt import *`. A new top-level subcommand,
  modeled on `fission_cli skill`, writes the module out:
  `fission_cli runtime python` prints it to stdout;
  `fission_cli runtime python --out <dir-or-file>` writes `fission_rt.py`
  (a directory gets `<dir>/fission_rt.py`), refusing to replace a file that
  differs unless `--force`. The module's first line is `# fission_rt api
  1` (a runtime API number, bumped when the runtime's names or semantics
  change), and the printed header names the same `fission_rt api 1`, so a
  mismatch is visible and output stays deterministic across releases. `docs/CLI.md` documents both the subcommand and the `--lang
  python` header line that points to it.

### 8. Testing

Mechanical evidence only (AGENTS.md): this adds a syntax, not a quality
claim, so no FreshBench claim is made. C output must not move: a sample-set
sweep with `--lang c` (default) before/after shows zero output-hash change.

- `python_tests.rs`, in the style of `rust_tests.rs` / `go_tests.rs`:
  hand-built `HirFunction`s, assert on printed text for each construct:
  every integer width, signed/unsigned div/mod/shift, a wrap chain that
  wraps once, a comparison that wraps first, per-operation `f32` rounding,
  `fdiv`/`ftoi`/`fmod`, x87 10-byte access, loads/stores of each width,
  store with effects on both sides (address bound first), field access,
  aggregate copy, address-taken and aggregate locals (frame slot),
  address-of global, string literal, indirect call, variadic, every loop
  kind with and without `continue`, break/continue flag forms, mid-case
  switch break, fall-through switch, forward/backward goto (state machine),
  select, keyword-colliding names, depth-limit refusal, vector type refusal,
  deterministic output.
- Effect-count invariant, like the other emitters: count calls / loads /
  stores in the tree and in the printed text; they match.
- **Python-side checks** (owner decision: tiers a and b only; external
  input via `fission-core::test_inputs`, CI sets
  `FISSION_REQUIRE_TEST_INPUTS=1`): (a) every printed fixture passes CPython `compile()` (no
  execution of the printed code); (b) the runtime's helpers are unit-tested
  against fixed C-semantics tables (`sdiv(-7, 2) == -3`, `smod(-7, 2) == -1`,
  `sar(s32(0x80000000), 40, 32) == -1`, `u8(256) == 0`, `f32(0.1) != 0.1`,
  `fdiv(1.0, 0.0) == inf`, a 10-byte `f80` round trip). The first draft's
  third tier (executing printed fixtures) is dropped: ADR 0021 permits no
  external execution engine beyond its two named exceptions.
- Real-binary smoke (manual, reported in the PR, not a gate): `decomp
  --addr` and `--all --lang python --json` on a couple of binaries; every
  row either passes `compile()` or is refused with a named reason. The
  refusal counts and the share of functions printed as a state machine are
  reported, as plain numbers.

## Left to the builder

- Internal structure of `python.rs` (how closely it mirrors `rust.rs`'s
  `R` value / emitter split), helper names inside the emitter, and how the
  lazy-wrap state is tracked per expression.
- Runtime implementation details (page size, `frame` slot allocation and
  release, symbol table layout), as long as the names in §7 and the
  semantics in §2–§5 hold.
- Exact names of the per-function refusal error and of temporaries
  (`_a1`, `_first1`, `_brk1`, `_state`), as long as they cannot collide with
  printed names.
- Which existing Go/Rust test fixtures to port vs write fresh.
- Commit/PR split (the targeted-test gate applies to each PR that touches
  `render/`).

## Owner decisions

1. **Runtime delivery:** option (b), import only, plus `fission_cli runtime
   python` (§7). Rejected: (a) inline per function (about 200 lines per
   row); (c) once per invocation (changes the JSON schema and MCP result).
2. **CPython in tests:** allowed for (a) `compile()` of printed fixtures,
   which executes nothing printed, and (b) unit tests of the shipped runtime
   module against C-semantics tables. Executing printed code stays out
   (ADR 0021).

## Calls made in this revision (for the owner to check)

Externs bound by setting module names; v1 does not produce the memory image;
raw addresses instead of `DAT_` names, as Go/Rust; `icall` for indirect
calls; `*va` / `va_start` for variadics; first-iteration flag for `for` /
`do … while` with `continue`; one-shot loop for mid-case switch breaks;
address bound first in stores with effects on both sides; per-operation
`f32` rounding; IEEE float helpers; 10-byte `f80` access; frame slots for
aggregate locals accessed by field; per-function refusal for CPython limits;
execution tier of the tests dropped.
