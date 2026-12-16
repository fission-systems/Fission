# Python output language (`--lang python`) — design

**Date:** 2026-12-16 · **Status:** draft, awaiting owner approval
**Related:** ADR 0015 (one output surface), ADR 0011 (presentation contract),
ADR 0021 / 0026 (native-execution limits), `docs/CLI.md` `--lang`,
`crates/fission-pcode/src/render/lang/` (the C, Go and Rust backends)

## Intent

Add Python as a fourth output syntax next to C, Go and Rust. The owner wants
the Python print to serve two uses at once:

1. **Reading.** Analysts who are more at home in Python get a print of the
   same structured tree they can follow without C's casts and pointer syntax.
2. **Running.** The printed function runs under a stock CPython 3.10+ and
   computes what the C print computes, given a memory image and the external
   symbols it names.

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
  exactly once, in the same order (ADR 0011 / 0015). No re-evaluation, no
  reordering, no dropped side effect.
- Exact integer semantics: every value has the width and signedness the C
  print gives it (`types.rs`), and arithmetic wraps the way two's-complement
  C compiles it; where C is undefined (signed overflow, over-wide shift) the
  p-code result is used, as the Rust backend does.
- Readable: masking and conversions appear only where they change a value,
  and through named helpers (`u32(...)`, `s32(...)`, `sdiv(...)`,
  `mem.u32[p]`), never as inline `& 0xffffffff` / `struct.unpack` noise.
- Output is valid Python (parses with `ast.parse`) for every function the
  emitter accepts.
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
- Running decompiled output inside Fission as correctness evidence. `verify`
  stays the correctness oracle (ADR 0021); the Python print is an output.

## Anti-goals (failure even if it "works")

- A Python print that silently differs from the C print in value: an unmasked
  overflow, Python floor division where C truncates, `>>` on a negative value
  where C shifted a logical right, a float kept at double precision where C
  rounded to `float`.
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
  `render_final_surface`), CLI arg parsing and JSON `code_language`
  (`crates/fission-cli/src/cli/args/`, `oneshot/rust_decomp/`), the MCP tool
  schema enum (`crates/fission-cli/src/cli/mcp/tools.rs`), and `docs/CLI.md`.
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
# Python rendering (fission). Requires the fission runtime; see docs/CLI.md.
from fission_rt import *

# extern: puts(s: ptr) -> s32
# extern: DAT_00104010: u32 @ global

def FUN_00101139(param_1: ptr, param_2: s32) -> s32:
    local_14 = u32(mem.u32[param_1 + 8] + 1)
    if sdiv(s32(local_14), 2) < 10:
        puts(param_1)
    return s32(local_14)
```

- One header comment line, one import line, then `# extern:` comments for
  every symbol the function uses but does not define (callees and globals,
  from `Prepared::{callees, globals}`), mirroring Go's `//fission:extern`.
- Type annotations on parameters and return name the C width/signedness
  (`u8 … u64`, `s8 … s64`, `f32`, `f64`, `ptr`, `bool`). They are aliases of
  `int`/`float` in the runtime (documentation only; Python does not enforce
  them), so a reader sees the C type and the code still runs.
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
- Constants print in the base the C print uses (hex for addresses and masks
  via `globals::address_constants`), already in range for their type.

### 3. Floats

- `f64` is Python `float`. `f32` results are rounded through `f32(x)`
  (`struct` pack/unpack) at every point C would round (assignment, argument,
  store, return, explicit cast), so single precision is not silently widened.
- x87 80-bit is printed as `f64` with a `# x87 80-bit approximated as f64`
  comment on the declaration, the same approximation the Rust backend makes
  (`f64`); this is the one documented inexactness and is listed in
  `docs/CLI.md`.
- Bit reinterpretation (int↔float of the same width) goes through
  `f32_from_bits` / `f32_bits` / `f64_from_bits` / `f64_bits`.

### 4. Memory and pointers

Python has no pointers, so the runtime provides one flat byte-addressed
memory, `mem`, and pointers are plain `int` addresses (wrapped to the
pointer width):

- Loads and stores name their width and signedness: `mem.u32[p]`,
  `mem.s16[p + 2] = v`, `mem.f64[p]`, `mem.ptr[p]`. Little-endian unless the
  function's target is big-endian (the emitter passes the target byte order
  and pointer width once, in the header: `mem.configure(ptr_bits=64,
  big_endian=False)` is the runtime's job, the emitter only records it in the
  header comment).
- Pointer arithmetic scales exactly as the C print does (`Scalar::Ptr {
  stride }`): `p + 1` on an `int *` prints `p + 4`.
- `FieldAccess` and `Index` print as the same address arithmetic plus a
  sized access; the field name stays as a trailing comment
  (`mem.u32[p + 0x10]  # ->len`) so the reader keeps it.
- `AggregateCopy` is `mem.copy(dst, src, size)`; an aggregate-typed value is
  `bytes` of its size.
- Address of a local (`AddressOfLocal`): a local whose address is taken does
  not live in a Python variable. It gets a frame slot, `local_18 =
  frame.slot(8)`, and every read/write of it is a sized `mem` access at that
  address. Locals whose address is never taken stay plain Python variables.
- Address of a global (`AddressOfGlobal`) is `addr("name")` (the runtime maps
  a symbol to its address); reading a global is a sized access at that
  address. String literals print as `cstr(b"...")`, which the runtime places
  in memory once and returns the address of.

### 5. Control flow

- Built on `walk::lower`, as Go and Rust are: every `break`/`continue`
  already names its scope; switch cases already record fall-through.
- `while` / `do … while` (`while True: … if not cond: break`) / `for`
  (init; `while cond:`; update before every `continue` and at the end of the
  body, evaluated once per iteration, never duplicated as a second
  evaluation of the same side effect).
- A switch is a `match` on the wrapped scrutinee; `case 1 | 2:` for grouped
  values; `case _:` for default. A switch whose cases fall through is
  lowered with the same cascade idea as Rust: cases become an if-chain that
  sets an entry index, then fall-through bodies run in order.
- **`break` / `continue` that leave more than the innermost loop**: Python
  has no labeled loops. The emitter uses a per-scope flag only when the
  outer exit is a single, structured `break` out of a directly nested loop
  (`flag = True; break` then `if flag: break` right after the inner loop).
  Anything more tangled goes to the state machine below.
- **`goto`**: Python has none. Every function with a `goto` that does not
  disappear in lowering prints as the `flatten.rs` state machine:
  `state = 0` / `while True:` / `match state:` with one `case` per basic
  block, each block's statements in original order, each condition evaluated
  once where the structured form evaluated it. This is total and duplicates
  nothing, but reads worse; it is the accepted cost (the owner was told this
  before picking A).
- `Select` (`?:`) prints as Python's `a if c else b`, which evaluates only
  the chosen arm, as C does. `&&` / `||` print as `and` / `or` on boolean
  values, which short-circuit as C does.
- A function whose C print has no return value on a path but whose return
  type is non-void returns the zero of its type with the existing
  `SYNTHETIC_RETURN_MARKER` idea as a comment (`# fission: no value in C`).

### 6. The runtime (`fission_rt`)

A single standard-library-only Python module that defines the type aliases,
`u8…u64`, `s8…s64`, `f32`, bit-reinterpretation helpers, `sdiv`, `smod`,
`shl`, `shr`, `sar`, `mem` (a growable `bytearray`-backed flat memory with
typed views), `frame`, `addr`, `cstr`, and `extern` registration (how the
caller supplies `puts` and friends: plain module-level names, so
`fission_rt.bind(puts=my_puts)` or defining them in the importing module both
work).

- The runtime text is checked into the repo
  (`crates/fission-pcode/src/render/lang/python_rt.py`) and compiled into
  the binary with `include_str!`, so it travels with `fission_cli` (ADR
  0022: one binary, no repo paths at runtime).
- How a user gets it: **left to the owner; see open question 1.**

### 7. Testing

Mechanical evidence only (AGENTS.md): this adds a syntax, not a quality
claim, so no FreshBench claim is made. C output must not move: a sample-set
sweep with `--lang c` (default) before/after shows zero output-hash change.

- `python_tests.rs`, in the style of `rust_tests.rs` / `go_tests.rs`:
  hand-built `HirFunction`s, assert on printed text for each construct —
  every integer width, signed/unsigned div/mod/shift, a wrap chain that
  wraps once, a comparison that wraps first, `f32` rounding, x87 note,
  loads/stores of each width, field access, aggregate copy, address-of
  local (frame slot), address-of global, string literal, every loop kind,
  break/continue with and without the flag form, fall-through switch,
  forward/backward goto (state machine), select, keyword-colliding names,
  vector type refusal, deterministic output (print twice, compare).
- Effect-count invariant, like the other emitters: count calls / loads /
  stores in the tree and in the printed text; they match.
- **Python-side checks (external input, `fission-core::test_inputs`):** with
  `python3` present (CI sets `FISSION_REQUIRE_TEST_INPUTS=1`), (a) every
  printed fixture parses with `ast.parse`; (b) the runtime's helpers are
  checked against fixed C-semantics tables written in the test (e.g.
  `sdiv(-7, 2) == -3`, `smod(-7, 2) == -1`, `sar(s32(0x80000000), 40, 32) ==
  -1`, `u8(256) == 0`, `f32(0.1) != 0.1`); (c) a handful of synthetic
  fixtures are *executed* against a seeded `mem` and their result compared
  with a value computed by hand in the test. Only synthetic, in-test inputs
  run; no decompiled corpus or user binary is ever executed (ADR 0021 /
  0026).
- Real-binary smoke (manual, reported in the PR, not a gate): `decomp
  --addr` and `--all --lang python --json` on a couple of binaries; every
  row either parses with `ast.parse` or is refused with
  `UnsupportedOutputLanguage` (vector types). The refusal count and the
  share of functions printed as a state machine are reported, as plain
  numbers.

## Left to the builder

- Internal structure of `python.rs` (how closely it mirrors `rust.rs`'s
  `R` value / emitter split), helper names inside the emitter, and how the
  lazy-wrap state is tracked per expression.
- Exact runtime implementation details (`mem` growth policy, how `frame`
  slots are allocated and released, `addr` symbol table layout), as long as
  the names in §6 and the semantics in §2–§4 hold.
- Which existing Go/Rust test fixtures to port vs write fresh.
- Commit/PR split (the targeted-test gate applies to each PR that touches
  `render/`).

## Open questions for the owner

1. **How does a user get `fission_rt`?** The emitted code imports it, so it
   has to reach the user somehow. Options: (a) inline the runtime at the top
   of every printed function (self-contained, but ~150 lines of noise per
   function and per `--all` row); (b) print only `from fission_rt import *`
   and add a way to write the module out (e.g. a `fission_cli` subcommand or
   flag); (c) inline it once per *invocation* (once in text output, once as
   a top-level JSON field in `--json`), with rows carrying only the import.
