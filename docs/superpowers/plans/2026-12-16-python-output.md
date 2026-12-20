# Python Output Language Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `fission_cli decomp … --lang python` prints the same structured tree as C, as exact, runnable, readable CPython 3.10+ code that imports a shipped runtime module, `fission_rt`.

**Architecture:** A fourth emitter, `render/lang/python.rs`, built on the shared `common::prepare` → `walk::lower` → (`flatten` when needed) pipeline and the `types.rs` value model, exactly like `go.rs` / `rust.rs`. Integer and float exactness and raw memory are spelled through helpers defined in a standard-library-only Python module, `render/lang/python_rt.py`, compiled into the binary and written out by a new `fission_cli runtime python` subcommand. Python stays unavailable (`output_language_available` false) until the emitter is complete (Task 8).

**Tech Stack:** Rust 2024 workspace (no new dependencies); CPython 3.10+ standard library only for the runtime; `python3` as an external test input (`fission_core::test_inputs`).

**Spec:** `docs/superpowers/specs/2026-12-16-python-output-design.md` (read it first; this plan argues from it).

## Global Constraints

- C output stays byte-identical (`c_backend_is_byte_identical_to_the_printer_it_wraps` keeps passing; sample-set `--lang c` sweep shows zero output-hash change, Task 10).
- Every call, load and store of the tree appears exactly once in the printed text, in the C print's order (spec Goals).
- Values are held in range for their C type at every assignment, call argument, store, return; wrap lazily (spec §2).
- Runtime: standard library only, CPython 3.10+. No new Rust dependency. No `criterion`/`proptest`.
- Nothing in `render/` imports normalize/structuring (`scripts/check/owner_boundaries.sh`); the tree is never mutated.
- Tests may run `python3` only to `compile()` printed code (tier a) and to unit-test `python_rt.py` (tier b); printed code is never executed (owner decision 2, ADR 0021).
- No function-name, address or binary-specific branches (Core rule 2).
- Every PR touching `render/` adds tests (targeted-test gate). `cargo fmt --all` with each change; clippy line from AGENTS.md.
- Temporaries the emitter introduces: `_a<n>`, `_first<scope>`, `_brk<scope>`, `_sw<scope>`, `_state`; a C name that matches `^_(a|first|brk|sw)\d+$`, `_state`, a Python keyword, a builtin the output uses, or any runtime name gets a trailing `_`.

## Spec corrections made with this plan (owner to confirm when reviewing)

1. Global and callee addresses come from `options.global_names: HashMap<u64, String>` (address → name; `crates/fission-midend-core/src/ir/options.rs:215`), not `definitions`: `definitions` holds *variable definition instruction addresses* (`orchestrate.rs:699`). `render_final_surface` keeps its signature; Python does not take `definitions`.
2. The version line is a runtime **API number**, not the Fission version: `python_rt.py` starts `# fission_rt api 1` and defines `API = 1`; the printed header names `fission_rt api 1`. A mismatch is visible and the text stays deterministic across Fission releases. Bump only when the runtime's names or semantics change.
3. `ftoi` out-of-range / NaN follows the emulator's default `TruncOverflow::SaturateI64Mask` (saturate to the i64 range, NaN → 0, keep the low bits; `crates/fission-emulator/src/arch/mod.rs:68-100`). p-code leaves it undefined; per-architecture rules are out of scope for v1.
4. String literals print every NUL as `\x00` (never `\0`, which Python reads as an octal escape when a digit follows).

The spec file is updated with these four points in the same commit as this plan.

## Review Focus

1. **A function that both reads and writes through computed addresses with calls on both sides** (`*(f()) = g()`): users expect `f` to run before `g`. Test: Task 5 `store_binds_the_address_first_when_both_sides_have_effects`.
2. **A local the C code reads before writing** (uninitialized in C, common in decompiler output): users expect no `NameError`. Every plain local is declared `name: <type> = 0` at the top. Test: Task 2 `locals_are_declared_with_their_type_and_zero`.
3. **A C identifier that is a Python keyword or a runtime helper** (`lambda`, `match`, `mem`, `u32`): users expect valid code that still calls the helper. Test: Task 2 `names_that_collide_with_python_or_the_runtime_get_an_underscore`.
4. **A string literal containing a NUL followed by a digit, quotes, backslashes or non-ASCII bytes**: users expect the bytes preserved exactly. Test: Task 5 `string_literals_keep_every_byte`.
5. **A function nested past CPython's limits** (deep `if` ladders from switch lowering): users expect a refusal or a state machine, never output CPython rejects. Test: Task 7 `deep_loop_nesting_falls_back_to_the_state_machine` and `an_expression_too_deep_for_cpython_is_refused`.

---

## File map

| File | Responsibility |
|---|---|
| `crates/fission-pcode/src/render/lang/python_rt.py` (create) | The `fission_rt` runtime module |
| `crates/fission-pcode/src/render/lang/python.rs` (create) | The emitter |
| `crates/fission-pcode/src/render/lang/python_tests.rs` (create) | Emitter tests (`#[cfg(test)]`) |
| `crates/fission-pcode/src/render/lang/python_rt_tests.rs` (create) | Runtime tests run through `python3` (`#[cfg(test)]`) |
| `crates/fission-pcode/src/render/lang/python_check.rs` (create) | `#[cfg(test)]` helpers: `compile_with_cpython`, `run_python` |
| `crates/fission-pcode/src/render/lang/mod.rs` | Module wiring, `RenderSurfaceError`, availability, dispatch, runtime export |
| `crates/fission-midend-core/src/ir/options.rs` | `OutputLanguage::Python` |
| `crates/fission-pcode/src/render/mod.rs`, `src/lib.rs`, `crates/fission-decompiler/src/lib.rs` | Re-exports |
| `crates/fission-pcode/src/midend/orchestrate.rs` | Error mapping at the `render_final_surface` call |
| `crates/fission-cli/src/cli/args/decomp.rs`, `cli/mcp/tools.rs`, `docs/schemas/cli-decomp-data.v1.schema.json` | `python` in the `--lang` value lists |
| `crates/fission-cli/src/cli/runtime.rs` (create) + CLI registries | `fission_cli runtime python` |
| `docs/schemas/cli-runtime-data.v1.schema.json` (create) | JSON data schema for `runtime` |
| `docs/CLI.md` | `--lang python`, `runtime` |

---

### Task 1: The `fission_rt` runtime and its tests

**Files:**
- Create: `crates/fission-pcode/src/render/lang/python_rt.py`, `python_check.rs`, `python_rt_tests.rs`
- Modify: `crates/fission-pcode/src/render/lang/mod.rs`, `crates/fission-pcode/src/render/mod.rs`, `crates/fission-pcode/src/lib.rs`, `crates/fission-decompiler/src/lib.rs`

**Interfaces:**
- Produces (Rust): `pub const PYTHON_RUNTIME_API: u32 = 1;` and `pub fn python_runtime_module() -> &'static str` (returns `include_str!("python_rt.py")`) in `render/lang/mod.rs`, re-exported as `fission_pcode::{PYTHON_RUNTIME_API, python_runtime_module}` and `fission_decompiler::{…}`.
- Produces (test support, `python_check.rs`): `pub(crate) fn python3() -> Option<std::path::PathBuf>` (finds `python3` ≥ 3.10 on `PATH`, else calls `fission_core::test_inputs::absent("python3 >= 3.10")` and returns `None`); `pub(crate) fn compile_with_cpython(code: &str) -> Result<(), String>` (runs `python3 -I -c "import sys; compile(sys.stdin.read(), 'printed.py', 'exec')"` with `code` on stdin; never executes it); `pub(crate) fn run_python(script: &str, runtime_dir: &Path) -> Result<String, String>` (runs `python3 -I -c` on `script` prefixed with `import sys; sys.path.insert(0, <runtime_dir>)`; returns stdout, `Err` with stderr on a non-zero exit).
- Produces (Python, every later task relies on these names): module first line `# fission_rt api 1`; `API = 1`;
  - `u8 u16 u32 u64 u128 s8 s16 s32 s64 s128 (x: int) -> int`; `ptr(x: int) -> int` (wraps to `mem.ptr_bits`); `f32(x: float) -> float` (round to binary32; overflow → ±inf); `f64(x) -> float`; `f80(x) -> float` (identity on `float`);
  - `sdiv(a, b)`, `smod(a, b)` (truncate toward zero; `b == 0` raises `ZeroDivisionError`);
  - `shl(x, n, bits)`, `shr(x, n, bits)` → unsigned result, `0` when `n >= bits`; `sar(x, n, bits)` → signed result, sign fill when `n >= bits`;
  - `fdiv(a, b)` (IEEE: `x/0.0` → ±inf by sign of both, `0/0`, `nan/0` → nan), `fmod(a, b)` (C `fmod`: nan when `b == 0` or `a` infinite), `ftoi(x, bits, signed)` (truncate; NaN/inf/out-of-range → saturate to i64, NaN → 0, keep the low `bits` bits, reinterpret by `signed`);
  - `f32_bits(x) -> int`, `f32_from_bits(n) -> float`, `f64_bits`, `f64_from_bits`;
  - `class Unmapped(LookupError)`; `mem` (instance of `Memory`): `mem.configure(*, ptr_bits: int, big_endian: bool)`, `mem.map(addr: int, data: bytes)`, `mem.read(addr, size) -> bytes`, `mem.write(addr, data: bytes)`, typed views `mem.u8 … mem.u64, mem.s8 … mem.s64, mem.f32, mem.f64, mem.f80, mem.ptr, mem.bool` supporting `view[addr]` and `view[addr] = value` (addresses wrapped to `ptr_bits`; reads of unmapped bytes raise `Unmapped(addr)`; writes map pages on demand; `f80` reads/writes 10 bytes x87 extended; `bool` reads `byte != 0`, writes `1`/`0`);
  - `frame.slot(size: int) -> int` (zero-filled, 16-byte aligned, bump-allocated in a reserved region that `mem` maps on demand; never freed in v1);
  - `define(name: str, addr: int)`, `addr(name: str) -> int` (`KeyError` naming the symbol when undefined);
  - `cstr(data: bytes) -> int` (places `data` once per distinct value, returns its address; `data` already carries its terminator);
  - `register(address: int, fn)`, `icall(address: int, *args)` (registered callable; else the name `define`d at that address looked up in the **caller's module globals** via `sys._getframe(1).f_globals`; else `Unmapped(address)`);
  - `va_start(va: tuple) -> list` (a cursor list over the extra arguments).

- [ ] **Step 1: Write the failing runtime tests** in `python_rt_tests.rs`. One `#[test]` per helper family; each writes `python_runtime_module()` to a temp dir and runs an assertion script through `run_python`, failing on any non-empty stderr or non-zero exit. Assertions (copy these values):

```python
from fission_rt import *
assert API == 1
assert u8(256) == 0 and u8(-1) == 255 and s8(128) == -128 and s32(0xffffffff) == -1
assert u64(-1) == 0xffffffffffffffff and s64(1 << 63) == -(1 << 63)
assert sdiv(-7, 2) == -3 and smod(-7, 2) == -1 and sdiv(7, -2) == -3 and smod(7, -2) == 1
assert shl(1, 31, 32) == 0x80000000 and shl(1, 32, 32) == 0 and shl(1, 40, 32) == 0
assert shr(0x80000000, 31, 32) == 1 and shr(0x80000000, 32, 32) == 0
assert sar(s32(0x80000000), 31, 32) == -1 and sar(s32(0x80000000), 40, 32) == -1 and sar(5, 40, 32) == 0
import math
assert f32(0.1) != 0.1 and f32(0.1) == f32(f32(0.1)) and f32(1e39) == math.inf and f32(-1e39) == -math.inf
assert math.isnan(f32(math.nan))
assert fdiv(1.0, 0.0) == math.inf and fdiv(-1.0, 0.0) == -math.inf and fdiv(1.0, -0.0) == -math.inf
assert math.isnan(fdiv(0.0, 0.0)) and fdiv(6.0, 3.0) == 2.0
assert fmod(-7.0, 2.0) == -1.0 and math.isnan(fmod(1.0, 0.0)) and math.isnan(fmod(math.inf, 2.0))
assert ftoi(-2.9, 32, True) == -2 and ftoi(math.nan, 32, True) == 0 and ftoi(1e300, 64, True) == (1 << 63) - 1
assert ftoi(3e9, 32, False) == 3000000000
assert f32_bits(1.0) == 0x3f800000 and f32_from_bits(0x3f800000) == 1.0 and f64_bits(1.0) == 0x3ff0000000000000
mem.configure(ptr_bits=64, big_endian=False)
mem.map(0x140000000, bytes([1, 2, 3, 4, 0xff, 0xff, 0xff, 0xff]))
assert mem.u32[0x140000000] == 0x04030201 and mem.s32[0x140000004] == -1 and mem.u8[0x140000004] == 255
mem.u16[0x7fff0000] = 0x1234
assert mem.read(0x7fff0000, 2) == b"\x34\x12"
try:
    mem.u8[0x10]; raise AssertionError("unmapped read must raise")
except Unmapped:
    pass
mem.f80[0x7fff0100] = 1.5
assert len(mem.read(0x7fff0100, 10)) == 10 and mem.f80[0x7fff0100] == 1.5
assert mem.read(0x7fff0100, 10) == (0xc000000000000000).to_bytes(8, "little") + (0x3fff).to_bytes(2, "little")
mem.configure(ptr_bits=32, big_endian=True)
mem.u32[0x1000] = 0x01020304
assert mem.read(0x1000, 4) == b"\x01\x02\x03\x04" and mem.u32[0x1_0000_1000] == 0x01020304
a = frame.slot(8); b = frame.slot(8)
assert a % 16 == 0 and b != a and mem.u64[a] == 0
define("G", 0x2000); assert addr("G") == 0x2000
s = cstr(b"hi\x00"); assert mem.read(s, 3) == b"hi\x00" and cstr(b"hi\x00") == s
register(0x3000, lambda x: x + 1); assert icall(0x3000, 41) == 42
def callee(x): return x * 2
define("callee", 0x4000); assert icall(0x4000, 21) == 42
v = va_start((1, 2)); assert v == [1, 2]
print("ok")
```

  (Split this script across tests by family; each ends with `print("ok")` and the Rust side asserts stdout is `"ok\n"`.) Add `the_runtime_file_names_its_api_on_line_one`: `python_runtime_module().lines().next() == Some(&format!("# fission_rt api {PYTHON_RUNTIME_API}"))` (pure Rust, no python3).

- [ ] **Step 2: Run to verify failure.** `cargo nextest run -p fission-pcode python_rt` → FAIL: `python_runtime_module` not found.
- [ ] **Step 3: Implement `python_rt.py`** with the names above (standard library only: `struct`, `math`, `sys`). Memory: `dict[int page_no, bytearray]`, page size 4096. Add `python_runtime_module` / `PYTHON_RUNTIME_API` and the re-exports. Register `mod python_check; mod python_rt_tests;` under `#[cfg(test)]` in `lang/mod.rs`.
- [ ] **Step 4: Run.** `cargo nextest run -p fission-pcode python_rt` → PASS (and the tests print the `absent` reason, not pass silently, if `python3` is missing locally). Break one helper (e.g. make `sdiv` floor), confirm its test fails for that reason, restore.
- [ ] **Step 5: Commit** `feat(render): add the fission_rt Python runtime module` (stage only the files above).

---

### Task 2: `OutputLanguage::Python` and the emitter skeleton

**Files:**
- Modify: `crates/fission-midend-core/src/ir/options.rs`, `crates/fission-pcode/src/render/lang/mod.rs`
- Create: `crates/fission-pcode/src/render/lang/python.rs`, `python_tests.rs`

**Interfaces:**
- Consumes: Task 1 `compile_with_cpython`.
- Produces: `OutputLanguage::Python` (`as_str` `"python"`, last in `ALL`, `ALL: [Self; 4]`); `pub(crate) struct PythonLimitExceeded(pub &'static str);` and `pub(super) fn render(hir_tree: &HirFunction, options: &MlilPreviewOptions) -> Result<String, PythonLimitExceeded>` in `python.rs` (always `Ok` until Task 7). In `render_final_surface`, the `Python` arm returns `Err(UnsupportedOutputLanguage(Python))` and `output_language_available(Python)` stays `false` until Task 8.
- Test helpers in `python_tests.rs`: copy `rust_tests.rs`'s builders (`int`, `var`, `c32`, `call`, `run`, `assign`, `bin`, `function`) and add `fn py(body: Vec<HirStmt>) -> String` (renders `function(body)`, unwraps, and asserts `compile_with_cpython(&code)` is `Ok` whenever `python3()` is `Some`). **Every later emitter test uses `py`, so every printed fixture is CPython-compiled (tier a).**

Header the tests pin (for `function(...)` from `rust_tests.rs`: `f(n: s32, p: *u16) -> s32`, locals `x: s32`, `u: u64`, 64-bit, little-endian):

```python
# Python rendering (fission). Requires fission_rt api 1: fission_cli runtime python --out .
from fission_rt import *
# target: ptr_bits=64 little-endian

def f(n: s32, p: ptr) -> s32:
    x: s32 = 0
    u: u64 = 0
```

- [ ] **Step 1: Write failing tests** in `python_tests.rs`:
  - `the_header_names_the_runtime_api_and_target`: the four header lines above, exactly, at the top of `py(vec![HirStmt::Return(Some(var("n")), …)])`; `options.is_big_endian = true` prints `big-endian`; `is_64bit: false` prints `ptr_bits=32`.
  - `locals_are_declared_with_their_type_and_zero`: contains `"    x: s32 = 0\n    u: u64 = 0\n"`.
  - `names_that_collide_with_python_or_the_runtime_get_an_underscore`: a local named `lambda` and one named `mem` and one named `_first3`, assigned and returned, print as `lambda_`, `mem_`, `_first3_`, and `mem.` (the runtime) is untouched.
  - `callees_are_listed_and_addresses_defined`: calls to `h` and `g` with `options.global_names = {0x401000: "g"}` print `# extern def g() -> s32`, `# extern def h() -> s32`, `define("g", 0x401000)` before the `def`, names sorted, each once, and no `define` for `h` (address unknown).
  - `calls_are_bare_names_in_order`: `run("a"); run("b")` prints `    a()\n    b()\n`.
  - `if_else_and_return`: `if n != 0 { return 1 } else { return 2 }` prints `if n != 0:`, `return 1`, `else:`, `return 2`.
  - `a_non_void_function_without_a_final_return_returns_zero_marked`: ends with `    return 0  # fission: no value in C`.
  - `output_is_deterministic`: `py(body) == py(body)` for a body with two callees and two globals.
- [ ] **Step 2: Run** `cargo nextest run -p fission-pcode python_` → FAIL (`python` module missing).
- [ ] **Step 3: Implement.** (Expressions in this task: `Var`, `Const`, `Call`, and comparisons of operands already in range; Task 3 completes the integer model.) Add the enum variant (update every exhaustive `match` the compiler reports; `fission-cli` matches use `!= C` and need no change unless the compiler says so). Implement `python.rs` header, names, parameters/return annotations (type spelling: `Int{bits,signed}` → `s<bits>`/`u<bits>`, `Ptr` → `ptr`, `Float{32|64|80}` → `f32|f64|f80`, `Bool` → `bool`, `Agg` → `bytes`), locals, statements (`Assign` to a plain variable, `Expr`, `Return`, `If`, `Block`, `StrayJump` as `# fission: stray <kind>` comment), expressions `Var`, `Const`, `Call` (bare name, arguments converted to parameter types). Global and callee addresses: invert `options.global_names` (smallest address on duplicate names). Output text via `walk::Out` with 4-space indentation (`Out::indent` already indents by one level; confirm its width and use 4 spaces for Python).
- [ ] **Step 4: Run** → PASS. `cargo nextest run -p fission-midend-core` (the `language_names_round_trip…` test now covers `python`) and `cargo nextest run -p fission-pcode lang::` → PASS (`a_language_this_build_cannot_print_is_an_error_not_c` passes with Python reported unavailable).
- [ ] **Step 5: Commit** `feat(render): add OutputLanguage::Python and the Python emitter skeleton`.

---

### Task 3: Integer semantics

**Files:** Modify `python.rs`; Test `python_tests.rs`.

**Interfaces:** Consumes `types::{TypeEnv, Scalar, Arith, arith, promote, wrap_constant, bits_view}` exactly as `rust.rs` does. Produces an internal expression value carrying `(text, ty: Scalar, in_range: bool, atomic: bool)`; `in_range == false` means "congruent mod 2ⁿ but not yet wrapped" (spec §2).

- [ ] **Step 1: Write failing tests** (all through `py`; `n: s32`, `x: s32`, `u: u64`, `m: s32` added as a param where needed):
  - `a_wrap_chain_is_wrapped_once`: `x = (n + 1) * 3` → `x = s32((n + 1) * 3)`.
  - `a_value_already_in_range_is_not_wrapped`: `x = n` → `x = n`.
  - `comparisons_wrap_their_operands_first`: `if n + 1 < 10` → `if s32(n + 1) < 10:`.
  - `unsigned_arithmetic_wraps_unsigned`: `u = u + 1` → `u = u64(u + 1)`.
  - `signed_division_and_remainder_truncate`: `x = n / 3` → `x = sdiv(n, 3)`; `x = (n + 1) % 3` → `x = smod(s32(n + 1), 3)`.
  - `unsigned_division_uses_floor_ops_on_in_range_values`: `u = u / 3` → `u = u // 3`; `u % 3` → `u % 3`.
  - `constant_in_range_shifts_print_plain`: `x = n << 3` → `x = s32(n << 3)`; `x = n >> 3` (Sar) → `x = n >> 3`; `Shr` of `n` by 3 → `x = s32(u32(n) >> 3)`.
  - `variable_and_over_wide_shifts_use_helpers`: `x = n << m` → `x = s32(shl(n, m, 32))`; `Sar` by 40 → `x = sar(n, 40, 32)`; `Shr` by `m` → `x = s32(shr(u32(n), m, 32))`.
  - `unary_minus_and_not_wrap_lazily`: `x = -n` → `x = s32(-n)`; `x = ~n` → `x = s32(~n)`; `if !n` (`HirUnaryOp::Not` on an integer) → `if n == 0:`.
  - `widening_and_narrowing_casts`: `u = (u64)n` → `u = u64(n)`; `x = (s32)(u8)n` → `x = u8(n)`.
  - `select_and_logical_operators`: `x = n ? 1 : 2` → `x = 1 if n != 0 else 2`; `if n && m` → `if n != 0 and m != 0:`.
  - `an_overflowing_constant_prints_in_range`: `Const(-1, u32)` assigned to a `u32` → `0xffffffff` (same base rule as `rust.rs`'s `literal`).
- [ ] **Step 2: Run** `cargo nextest run -p fission-pcode python_` → the new tests FAIL.
- [ ] **Step 3: Implement** the expression model: wrap at assignment/argument/store/return/compare/branch; wrap operands first for `/ % >> compare`, conversions, int→float and boolean tests; helpers per spec §2. Truthiness tests print `!= 0` on integers, the bare expression on `bool`.
- [ ] **Step 4: Run** → PASS. Break the lazy rule (wrap inside the chain), confirm `a_wrap_chain_is_wrapped_once` fails, restore.
- [ ] **Step 5: Commit** `feat(render): exact integer semantics in the Python emitter`.

---

### Task 4: Float semantics

**Files:** Modify `python.rs`; Test `python_tests.rs`.

**Interfaces:** Consumes Task 3's expression value; float constants decoded the way `rust.rs` decodes them.

- [ ] **Step 1: Write failing tests** (`a`, `b`: `f32` params; `d`, `e`: `f64`; `t`: x87 `Float{80}` local):
  - `every_f32_operation_rounds`: `a = (a + b) * b` → `a = f32(f32(a + b) * b)`.
  - `f64_arithmetic_is_plain_float`: `d = d + e` → `d = d + e`.
  - `division_by_a_variable_returns_ieee_results`: `d = d / e` → `d = fdiv(d, e)`; `d = d / 2.0` → `d = d / 2.0`.
  - `float_remainder_is_c_fmod`: → `fmod(d, e)`.
  - `float_to_int_truncates_with_the_p_code_rule`: `x = (s32)d` → `x = ftoi(d, 32, True)`.
  - `int_to_float_wraps_first`: `d = (f64)(n + 1)` → `d = float(s32(n + 1))`.
  - `bit_reinterpretation_uses_helpers`: a same-width int↔float view prints `f32_from_bits(...)` / `f64_bits(...)`.
  - `x87_values_are_annotated`: local `t` declared `t: f80 = 0.0  # x87 80-bit held as f64`.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** per spec §3.
- [ ] **Step 4: Run** → PASS; break `f32` rounding of the inner op, confirm `every_f32_operation_rounds` fails, restore.
- [ ] **Step 5: Commit** `feat(render): exact float semantics in the Python emitter`.

---

### Task 5: Memory, pointers, globals, literals, indirect and variadic calls

**Files:** Modify `python.rs`; Test `python_tests.rs`.

**Interfaces:** Consumes runtime names from Task 1 (`mem.<view>`, `ptr`, `frame.slot`, `addr`, `cstr`, `icall`, `va_start`), `common::decode_string_literal`, `fission_midend_core::labels::is_transfer_through_pointer`.

- [ ] **Step 1: Write failing tests** (`p: *u16`):
  - `loads_and_stores_name_their_width`: `x = *(u16*)(p + 8 bytes)` (`PtrOffset{offset: 8}` + `Load u16`) → `x = mem.u16[p + 8]`; `*p = x` (store `u16`) → `mem.u16[p] = u16(x)`; `s32`, `u64`, `f64`, `ptr` and `bool` loads print `mem.s32[…]`, `mem.u64[…]`, `mem.f64[…]`, `mem.ptr[…]`, `mem.bool[…]`.
  - `pointer_arithmetic_scales_by_stride`: `p + 1` on `*u16` assigned to a `ptr` local `q` → `q = ptr(p + 2)`.
  - `store_binds_the_address_first_when_both_sides_have_effects`: `*(u16*)g() = h()` → `_a1 = g()` then `mem.u16[_a1] = u16(h())`; and with only one side effectful, no temporary.
  - `field_and_index_keep_names_as_comments`: `FieldAccess{field_name: "len", offset: 16, ty: u32}` on `p` → `mem.u32[p + 16]  # ->len`.
  - `aggregate_copy_reads_bytes`: `AggregateCopy{src: p, size: 24}` assigned to an aggregate local → `mem.read(p, 24)`; assigned through a pointer → `mem.write(q, mem.read(p, 24))`.
  - `address_taken_locals_live_in_a_frame_slot`: `g(&x)` → top of body `x = frame.slot(4)` (and no `x: s32 = 0` line), call `g(x)`, and `x = 5` elsewhere → `mem.s32[x] = 5`; a local never address-taken stays a plain variable.
  - `aggregate_locals_accessed_by_field_live_in_a_frame_slot`: a `NirType` aggregate local with a field store → `frame.slot(<size>)` and `mem.<view>[loc + <offset>] = …`.
  - `globals_are_listed_defined_and_read_through_their_address`: with `options.global_names = {0x404010: "G"}`, a read of global `G: u32` prints `# extern G: u32` and `define("G", 0x404010)` in the header, and `mem.u32[addr("G")]` in the body; `&G` → `addr("G")`.
  - `string_literals_keep_every_byte`: a literal decoding to `b"a\"\\\x001\xc3\xa9\x00"` prints `cstr(b"a\"\\\x001\xc3\xa9\x00")` (NUL always `\x00`).
  - `indirect_calls_use_icall`: a call whose target `is_transfer_through_pointer` with pointer arg `p` and one argument → `icall(p, …)`.
  - `variadic_definitions_take_star_va`: `variadic_fixed_arity = Some(1)` → `def f(n: s32, *va) -> s32:`; `VaStart` → `<va_list> = va_start(va)`.
  - `calls_loads_and_stores_keep_their_count_and_order`: port `rust_tests.rs::calls_keep_their_count_and_order_against_the_c_print` (same body, same assertion against the C print's call order) and extend it to count `mem.` subscript reads and writes against the tree's loads and stores (`common::for_each_expr_in_function`).
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** per spec §4. Address-taken set: `AddressOfLocal` names plus non-pointer aggregate locals the body indexes or field-accesses (as `rust.rs` decides around its `FieldAccess`/`Index` arms).
- [ ] **Step 4: Run** → PASS; remove the address temporary, confirm the store-order test fails, restore.
- [ ] **Step 5: Commit** `feat(render): memory, globals and calls in the Python emitter`.

---

### Task 6: Structured control flow

**Files:** Modify `python.rs`; Test `python_tests.rs`.

**Interfaces:** Consumes `walk::{Stmt, LoopKind, Case, ScopeId}`. Produces `fn needs_state_machine(lowered: &[Stmt]) -> bool` used by Task 7: true when a `break`/`continue` targets a scope that is neither the innermost loop nor reachable by the flag forms below.

- [ ] **Step 1: Write failing tests:**
  - `while_loops_print_directly`: `while (x < 10) { x = x + 1 }` → `while x < 10:` / `x = s32(x + 1)`.
  - `a_for_without_continue_ends_its_body_with_the_update`.
  - `a_for_with_continue_keeps_update_and_condition_once`: exact block:
    ```python
        _first1 = True
        while True:
            if not _first1:
                x = s32(x + 1)
            _first1 = False
            if not (x < 10):
                break
    ```
    and the update text occurs once in the output.
  - `a_do_while_with_continue_still_tests_the_condition`: `while True:` / `if not _first1 and not (x < 10):` / `break` / `_first1 = False`; without `continue`: body then `if not (x < 10):` / `break`.
  - `a_break_out_of_two_loops_uses_a_flag`: `_brk1 = True` / `break` inside, `if _brk1:` / `break` right after the inner loop, `_brk1 = False` before it.
  - `a_switch_is_a_match`: cases `1|2`, `3`, default → `match n:` / `case 1 | 2:` / `case 3:` / `case _:`; a scrutinee with a call binds `_sw1 = g()` first and matches `_sw1`.
  - `switch_fall_through_runs_following_bodies_once`: port the shape of `rust_tests.rs::switch_fall_through_is_a_cascade_of_labeled_blocks`; assert each case body's call appears once and in order.
  - `a_mid_case_break_leaves_only_the_switch`: a `Break(switch_id)` inside an `if` in a case, within an outer loop → the `match` is inside a one-shot `while True:` that ends with `break`, and the outer loop is unaffected.
  - `tangled_exits_ask_for_the_state_machine`: `needs_state_machine` is true for a `continue` of an outer loop from inside an inner loop's switch.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** per spec §5.
- [ ] **Step 4: Run** → PASS; drop the flag guard on the update, confirm the `for`/`continue` test fails, restore.
- [ ] **Step 5: Commit** `feat(render): structured control flow in the Python emitter`.

---

### Task 7: State machine, CPython limits, and the refusal error

**Files:** Modify `python.rs`, `lang/mod.rs`, `crates/fission-pcode/src/midend/orchestrate.rs`, `lang/tests.rs`; Test `python_tests.rs`.

**Interfaces:**
- Consumes `flatten::{has_goto, flatten, Machine, Block, Exit}`, Task 6 `needs_state_machine`.
- Produces in `lang/mod.rs`: `pub enum RenderSurfaceError { Unsupported(UnsupportedOutputLanguage), PythonLimit(&'static str) }` (`Display`, `Error`), `render_final_surface` now returns `Result<_, RenderSurfaceError>`; re-export it next to `UnsupportedOutputLanguage`. In `orchestrate.rs:719-721`: `Unsupported` keeps `MlilPreviewError::UnsupportedPattern("output language not available")`, `PythonLimit(reason)` maps to `MlilPreviewError::UnsupportedPattern(reason)`.
- Limits in `python.rs`: `const MAX_INDENT_LEVELS: usize = 90; const MAX_LOOP_NESTING: usize = 18; const MAX_PAREN_DEPTH: usize = 150;` measured on the produced text (paren depth skipping the contents of `b"…"` literals and comments). Reasons: `"python: block nesting exceeds CPython's limit"`, `"python: expression nesting exceeds CPython's limit"`.

- [ ] **Step 1: Write failing tests:**
  - `a_forward_goto_prints_a_state_machine`: port the bodies of `rust_tests.rs::a_forward_goto_…` and `a_backward_goto_…`; output contains `_state = 0`, `while True:`, `match _state:`, `case 0:`; every call once, in order.
  - `the_state_machine_falls_off_with_the_zero_return`: the `FallOff` block of a non-void function returns `0  # fission: no value in C`.
  - `deep_loop_nesting_falls_back_to_the_state_machine`: 25 nested `while` loops → output contains `match _state:` and compiles (via `py`).
  - `an_expression_too_deep_for_cpython_is_refused`: an `Add` chain nested 200 deep on the right (`n + (n + (…))`) → `python::render` returns `Err(PythonLimitExceeded("python: expression nesting exceeds CPython's limit"))`.
  - In `lang/tests.rs`, update `a_language_this_build_cannot_print_is_an_error_not_c` to expect `Err(RenderSurfaceError::Unsupported(UnsupportedOutputLanguage(language)))`.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement**: structured form unless `has_goto` or `needs_state_machine`; check limits; on a block-nesting failure retry as the state machine; on any remaining failure return the error.
- [ ] **Step 4: Run** `cargo nextest run -p fission-pcode lang::` and `cargo check -p fission-decompiler -p fission-cli` → PASS. Raise `MAX_LOOP_NESTING` to 30, confirm the deep-nesting test now fails in `compile_with_cpython` (proves the limit is real), restore.
- [ ] **Step 5: Commit** `feat(render): goto state machine and CPython limit refusal for Python`.

---

### Task 8: Turn Python on end to end (`--lang python`)

**Files:** Modify `lang/mod.rs`, `lang/tests.rs`, `crates/fission-cli/src/cli/args/decomp.rs:68`, `crates/fission-cli/src/cli/mcp/tools.rs:74`, `docs/schemas/cli-decomp-data.v1.schema.json:56,166`, `docs/CLI.md` (the `--lang` section near line 1360), `crates/fission-pcode/src/render/AGENTS.md` (layout row for `lang`).

**Interfaces:** Consumes everything above. Produces the public surface.

- [ ] **Step 1: Write failing tests:**
  - `lang/tests.rs::explicit_vector_types_…`: add `OutputLanguage::Python` to the refused list.
  - `python_tests.rs::the_python_backend_is_selected_by_the_render_options`: `render_final_surface` with `output_language: Python` returns `Ok` code starting with `# Python rendering (fission)` and no line mappings.
  - A `fission-cli` integration test (in the file that covers `--lang rust`; find it with `grep -rn "\"--lang\"" crates/fission-cli/tests`): `decomp <fixture> --addr <entry> --lang python --json` → row has `"code_language": "python"` and `code` starting with the header; schema validation of the envelope passes.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement**: `output_language_available` includes `Python`; the `render_final_surface` arm calls `python::render(hir_tree, options)` mapping `PythonLimitExceeded(r)` to `RenderSurfaceError::PythonLimit(r)`; add `"python"` to the CLI `value_parser`, the MCP enum and description ("C (or Go/Rust/Python with `lang`)"), both schema enums; document in `docs/CLI.md`: `--lang <c|go|rust|python>`, what Python spells out (lazy wrapping helpers, `mem`, state machine), the header line, `fission_cli runtime python`, the x87 note, the `ftoi` rule, and that Python output is never executed by Fission.
- [ ] **Step 4: Run** `cargo nextest run -p fission-pcode lang::`, `cargo test -p fission-cli`, `cargo test --doc -p fission-pcode` → PASS.
- [ ] **Step 5: Commit** `feat(cli): --lang python`.

---

### Task 9: `fission_cli runtime python`

**Files:**
- Create: `crates/fission-cli/src/cli/runtime.rs`, `docs/schemas/cli-runtime-data.v1.schema.json`, a test module in `crates/fission-cli/tests/integration/` (`runtime_cli.rs`, registered in `tests/integration/main.rs`)
- Modify: every registry `skill` appears in — `cli/args/mod.rs` (both command enums near lines 99 and 820, the command-name list near 2005, the name mapping near 2172, the parse near 2562, the test near 2628), `cli/oneshot/mod.rs:247` dispatch, `cli/contract/capabilities.rs` (`CommandSemantics { name: "runtime", category: "knowledge", effects: &["read", "write"], feature_gate: None }`), `cli/args/ignored_flags.rs:90` (`RAW_LOAD_ONLY` list), `cli/contract/schema.rs` (`"runtime" => include_str!(…cli-runtime-data.v1.schema.json)`), `cli/mod.rs` (`pub mod runtime;`), `docs/CLI.md`.

**Interfaces:**
- Consumes `fission_decompiler::{python_runtime_module, PYTHON_RUNTIME_API}`.
- Produces `pub struct RuntimeArgs { pub language: RuntimeLanguage, pub out: Option<PathBuf>, pub force: bool, pub json: bool }` (`#[derive(clap::ValueEnum)] pub enum RuntimeLanguage { Python }`), `pub fn run_runtime(args: &RuntimeArgs) -> anyhow::Result<()>`. JSON data: `{ "language": "python", "api": 1, "path": string | null, "written": bool }`.

- [ ] **Step 1: Write failing tests** in `runtime_cli.rs`:
  - `runtime_python_prints_the_embedded_module`: stdout of `fission_cli runtime python` equals `python_runtime_module()` byte for byte.
  - `runtime_python_out_dir_writes_fission_rt_py`: `--out <tmpdir>` creates `<tmpdir>/fission_rt.py` with the module; `--out <tmpdir>/x.py` writes `x.py`.
  - `runtime_python_refuses_to_replace_a_different_file_without_force`: pre-existing different content → non-zero exit, file unchanged; with `--force` → replaced; identical content → success, `written: false` in `--json`.
  - `runtime_python_json_matches_its_schema`: `--json` envelope validates against `cli-runtime-data.v1.schema.json` (use the helper the other `*_cli.rs` schema tests use).
- [ ] **Step 2: Run** `cargo test -p fission-cli runtime` → FAIL.
- [ ] **Step 3: Implement** `runtime.rs` modeled on `cli/skill.rs` (stdout default; `--out` file/dir; `--force`). Register it in every location above; `docs_command_drift_cli.rs`, `schema_capabilities_cli.rs` and the capabilities tests fail until each is done.
- [ ] **Step 4: Run** `cargo test -p fission-cli` → PASS; smoke `target/…/fission_cli runtime python | head -1` → `# fission_rt api 1`.
- [ ] **Step 5: Commit** `feat(cli): fission_cli runtime python writes the fission_rt module`.

---

### Task 10: Whole-change verification

**Files:** none new; PR description.

- [ ] **Step 1: L0.** `cargo fmt --all --check`; `cargo clippy --workspace --all-targets --locked -- -D warnings -A clippy::style -A clippy::complexity`; `scripts/check/owner_boundaries.sh`; `scripts/check/pass_gate_patterns.sh`; `python3 scripts/check/crate_layout.py` (no new findings). All clean.
- [ ] **Step 2: L1.** `cargo nextest run -p fission-midend-core -p fission-pcode -p fission-decompiler`; `cargo test -p fission-cli`; `cargo test --doc -p fission-pcode`; `FISSION_REQUIRE_TEST_INPUTS=1 cargo nextest run -p fission-pcode python` (proves the CPython tiers actually ran). All pass.
- [ ] **Step 3: C unchanged.** Build `cargo build --profile quick-release -p fission-cli` on `main` and on the branch; `freshbench sweep run <sample-m1>` with each (`--label before` / `--label after`), `freshbench sweep diff runs/before runs/after` → zero output-hash changes. If FreshBench is not available in the session, say so in the PR under "Not run" and instead diff `decomp --all` C output of two binaries between the two builds (must be identical).
- [ ] **Step 4: Real-binary smoke (reported, not a gate).** On two binaries (one x86-64, one x86): `decomp --all --lang python --json`; for every row, `compile()` the `code` with CPython (never execute it). Report: rows, compiled OK, refused (by reason), printed as a state machine (rows containing `match _state:`), as plain numbers.
- [ ] **Step 5: Update the PR** (fission-systems/Fission#2565, or a new draft PR if the owner wants code separate from the design) following `.github/pull_request_template.md`: Change Type "CLI / JSON contract" + "Decompiler … (render)"; Validation with the commands and outputs above; Correctness Evidence `n/a` (new syntax, mechanical evidence only); Benchmark Impact: the C-unchanged result from Step 3.
