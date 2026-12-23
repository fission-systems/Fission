# Zero x86 fallback, plan 1 of 3: decompiler pipeline and measurement

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove the x86 fallbacks in the decompiler pipeline (builder, normalize, cspec consumers, loader PDB/PE labels), with a measured multi-arch parity table before and after, and a CI ratchet that stops new x86 name lists in shared code.

**Architecture:** Every fallback site reads its fact from the existing owner instead of an x86 list: the register namer predicates (`is_stack_pointer_varnode`, `is_frame_pointer_varnode`, `hw_name_at`), the calling-convention tables (`callee_saved_register_names`, `call_pushes_return_address`) and the cspec values already in `MlilPreviewOptions` (`cspec_stack_arg_base`, `cspec_extrapop`, `cspec_unaffected_offsets`, `cspec_return_target`). Facts normalize needs travel on `PreHirFunction` as one new struct. Missing data means "no fact", never the x86 value.

**Tech Stack:** Rust workspace (fission-pcode, fission-midend-core/-prehir/-normalize, fission-cspec, fission-loader), Python 3 stdlib scripts with `unittest`, zig 0.15.2 for cross-built fixtures, `fission_cli verify`.

**Spec:** `docs/superpowers/specs/2026-12-21-multi-arch-x86-parity-design.md`

Plans 2 and 3 follow this one: plan 2 covers the verify harness argument extension and the emulator Linux personality (design items 3, 4 and the emulator half of 5); plan 3 is phase 2 (set A to x86 level). The 32-bit return-register pair (an `int` function returning `(ull)r1 << 32 | r0`, also seen on i386) is not an x86 fallback and is out of this plan; it goes to plan 3.

## Global Constraints

- Fix at the canonical owner; no function-name, address, binary-path or corpus-row branches (AGENTS.md core rules 1-2, Pass-Gate Lint).
- ISA data lives in cspec / register namer / CC tables / SLEIGH; no per-ISA copy of a shared rule (ADR 0009).
- Missing architecture data is "no fact" (empty, `None`, refusal), never an x86 value.
- No regression of x86/x86-64 output: every task runs the existing x86 suites it touches, and tasks 3-6 also run the FreshBench sample set (go/stop only, never cited as improvement).
- A test must fail without its fix: break the fix, watch the test fail for the stated reason, restore (AGENTS.md).
- Builder/normalize tasks (3, 4, 5, 6) carry a filled `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` as `docs/proposals/2026-12-21-<task-topic>.md` in the same PR.
- Targeted-test gate: any `.rs` change under `fission-pcode/src/{midend,render}` or `fission-midend-*` adds a `#[test]`.
- Everything in the repository is in English.
- Fixtures: checked-in C sources, built with `zig cc` 0.15.2, never executed natively; ELF files ≤ 8 KiB each.
- Work in `/Users/sjkim1127/orca/Fission-no-x86-fallback` (branch `feat/multi-arch-no-x86-fallback`, stacked on #2751). Its `target/` is its own; check machine load before a cold build (`shared-machine` skill) and use `--profile quick-release`.
- One task = one PR, stacked in task order; update a branch by merging, never rebase or force-push; stage only intended paths.
- `cargo fmt --all --check` and `cargo clippy -p <crate> --locked -- -D warnings -A clippy::style -A clippy::complexity` pass for every touched crate.

## Review Focus

1. A MIPS store of a stack argument placed in the `jal` delay slot: the argument must still be recovered (task 3 test `mips32_delay_slot_stack_argument_is_recovered`).
2. A big-endian 32-bit target storing a sub-word argument (`char`/`short`) into its 4-byte stack slot: the argument index comes from the slot, not the byte offset (task 3 test `ppc32_be_byte_store_maps_to_its_stack_slot`).
3. The same function shape with and without a frame pointer on one ISA (MIPS `s8`): incoming stack parameters bind to the declared parameters in both (task 4 test `mips32_fp_based_incoming_stack_load_binds_param_5`).
4. x86 Win32 `cdecl`/`stdcall` stack arguments stay byte-identical: the `X86_32` path is not routed through the new generic path (task 3 test `x86_32_stack_args_still_use_the_x86_32_path`, plus the existing `bootstrap_x86` suites).
5. A `Generic` convention whose cspec has no stack-argument base (`cspec_stack_arg_base == None`): no stack arguments are invented (task 3 test `generic_without_stack_base_recovers_no_stack_args`).

---

### Task 1: Multi-arch call fixtures, build script and parity table (baseline)

Measurement first: this task changes no Rust code. It records the "before" numbers every later task quotes.

**Files:**
- Create: `crates/fission-dir/fixtures/multi_arch_calls.c`
- Create: `crates/fission-dir/fixtures/multi_arch_calls_<suffix>_o2.elf` for each suffix in the target table below
- Create: `scripts/test/build_multi_arch_fixtures.sh`
- Create: `scripts/test/multi_arch_parity.py`
- Create: `scripts/test/test_multi_arch_parity.py`
- Create: `docs/validation/multi-arch-parity.md` (generated)
- Modify: `.github/verify-gate/manifest.txt`, `.github/verify-gate/baseline.txt`

**Interfaces:**
- Produces: `python3 scripts/test/multi_arch_parity.py --cli <fission_cli> [--write docs/validation/multi-arch-parity.md] [--json]`; exit 0 always unless `--require-no-divergence` is given and a row has a Diverged function.
- Produces: `scripts/test/build_multi_arch_fixtures.sh <source.c> <out_dir>` writing `<stem>_<suffix>_o2.elf` per target.
- Produces (Python, for the unit test): `summarize(records: list[dict]) -> dict[str, int]` counting `ground_truth.category` over functions whose `name != "_start"`; `parity_rows(results: dict[tuple[str, str], dict[str, int]]) -> list[dict]` with keys `source`, `suffix`, `equivalent`, `diverged`, `suspect`, `inconclusive`, `unsupported`, `harness`, `x86_64_equivalent`, `at_x86_level` (`diverged == 0 and equivalent >= x86_64_equivalent`).

Target table (suffix -> zig triple -> manifest isa): `x86_64` x86_64-linux x86_64; `i686` x86-linux x86; `aarch64` aarch64-linux aarch64; `arm32` arm-linux arm32; `thumbv7` thumb-linux thumbv7; `riscv32` riscv32-linux riscv32; `loongarch64` loongarch64-linux loongarch64; `s390x` s390x-linux s390x; `ppc32` powerpc-linux ppc32; `ppc64` powerpc64-linux ppc64; `ppc64le` powerpc64le-linux ppc64le; `riscv64` riscv64-linux riscv64; `mips32be` mips-linux mips32be; `mips32le` mipsel-linux mips32le; `mips64le` mips64el-linux mips64le; `sparc64` sparc64-linux sparc64. Flags: `-O2 -ffreestanding -fno-inline -fno-pic -fno-stack-protector -nostdlib -static -Wl,--build-id=none -Wl,-e,_start`, plus `-fno-unwind-tables -fno-asynchronous-unwind-tables -Wl,-z,max-page-size=4096` for arm32/thumbv7.

- [ ] **Step 1: Write `multi_arch_calls.c`**

Same header style as `multi_arch_core.c` (SPDX, purpose, build command). `NI` = `__attribute__((noinline, used))`. Functions, each exercising one call shape:
`int callee6(int a, int b, int c, int d, int e, int f)` returning `a + 2*b + 3*c + 4*d + 5*e + 6*f`;
`int call6(int x)` returning `callee6(x, x+1, x+2, x+3, x+4, x+5)`;
`int callee10(int a0, ..., int a9)` returning the weighted sum `a0 + 2*a1 + ... + 10*a9` (stack args on 8-register ABIs too);
`int call10(int x)` passing `x .. x+9`;
`int callee_mixed(char c, short s, int i, int j, int k, char d)` returning `c + s + i + j + k + d` (sub-word stack args);
`int call_mixed(int x)` passing `(char)x, (short)(x+1), x+2, x+3, x+4, (char)(x+5)`;
`int _start(int x)` summing the three callers.

- [ ] **Step 2: Write `build_multi_arch_fixtures.sh`** with the target table above; it writes to `<out_dir>` only and never overwrites a checked-in fixture.

- [ ] **Step 3: Check reproducibility of the existing fixtures**

Run: `bash scripts/test/build_multi_arch_fixtures.sh crates/fission-dir/fixtures/multi_arch_core.c "$SCRATCH/core" && (cd "$SCRATCH/core" && shasum -a 256 *.elf)` and compare with `shasum -a 256 crates/fission-dir/fixtures/multi_arch_core_*_o2.elf`.
Expected: on 2026-12-21, mips64le, sparc64 and ppc64 matched and mips32be, mips32le and ppc32 did not. For each mismatch, find the triple/flags that reproduce the checked-in file (try `-musl`/`-gnu` ABI suffixes and `-mcpu`) and encode them in the script; if none reproduces it, write the difference in the script header. Do not replace checked-in `multi_arch_core_*` files.

- [ ] **Step 4: Write the failing unit tests** in `scripts/test/test_multi_arch_parity.py` (`unittest`, model on `test_no_benchmark_fixture_refs_in_crates.py`):

```python
def test_summarize_skips_start_and_counts_categories(self):
    records = [
        {"name": "_start", "ground_truth": {"category": "suspect"}},
        {"name": "f", "ground_truth": {"category": "equivalent"}},
        {"name": "g", "ground_truth": {"category": "diverged"}},
    ]
    self.assertEqual(parity.summarize(records)["equivalent"], 1)
    self.assertEqual(parity.summarize(records)["diverged"], 1)
    self.assertEqual(parity.summarize(records)["suspect"], 0)

def test_row_is_at_x86_level_only_without_divergence(self):
    rows = parity.parity_rows({
        ("calls", "x86_64"): {"equivalent": 2, "diverged": 0},
        ("calls", "arm32"): {"equivalent": 3, "diverged": 1},
        ("calls", "mips32be"): {"equivalent": 2, "diverged": 0},
    })
    by = {r["suffix"]: r for r in rows}
    self.assertFalse(by["arm32"]["at_x86_level"])
    self.assertTrue(by["mips32be"]["at_x86_level"])
```

Run: `python3 -m unittest discover -s scripts/test -p 'test_multi_arch_parity.py'` — Expected: FAIL (`ModuleNotFoundError: multi_arch_parity`).

- [ ] **Step 5: Implement `multi_arch_parity.py`** (stdlib only; reads the fixtures `crates/fission-dir/fixtures/multi_arch_{core,calls}_<suffix>_o2.elf`, runs `<cli> verify <elf> --all --tier ground-truth --runs 64 --json`, parses the concatenated JSON objects, prints a table, `--write` renders Markdown with the CLI `--version` line, the date and the command). Run the unit tests — Expected: PASS.

- [ ] **Step 6: Build the call fixtures and record the baseline**

Run: `bash scripts/test/build_multi_arch_fixtures.sh crates/fission-dir/fixtures/multi_arch_calls.c crates/fission-dir/fixtures` then `python3 scripts/test/multi_arch_parity.py --cli target/quick-release/fission_cli --write docs/validation/multi-arch-parity.md`.
Before running it, build `multi_arch_core.c` into `crates/fission-dir/fixtures` for the suffixes that have no checked-in file yet (x86_64, i686, aarch64, riscv64), without touching existing ones. Expected: the table has 32 rows (2 sources × 16 targets); the `calls` rows for arm32, mips32be and mips32le show the stack-argument loss as Diverged or Suspect on `call6`/`call10`/`call_mixed`. Record what it actually shows; do not adjust anything to make it match.

- [ ] **Step 7: Gate the new fixtures**

Add the 16 `multi_arch_calls_*` lines and the 4 new `multi_arch_core_*` lines to `.github/verify-gate/manifest.txt` (`tier=ground-truth runs=64`, a comment naming the source and this plan). Open one tracking issue "Zero x86 fallback: decompiler pipeline" and add its number to the PR. Push; from the PR's `verify-gate-results` artifact, generate the baseline lines with `python3 scripts/ci/verify_gate.py baseline --out <dir>` and add the lines for the new fixtures to `.github/verify-gate/baseline.txt` with `#<issue> untriaged: x86 fallback plan 1 baseline` (the Linux runner is the authority per the baseline header).

- [ ] **Step 8: Commit**

```bash
git add -- crates/fission-dir/fixtures/multi_arch_calls.c crates/fission-dir/fixtures/multi_arch_calls_*_o2.elf crates/fission-dir/fixtures/multi_arch_core_{x86_64,i686,aarch64,riscv64}_o2.elf scripts/test/build_multi_arch_fixtures.sh scripts/test/multi_arch_parity.py scripts/test/test_multi_arch_parity.py docs/validation/multi-arch-parity.md .github/verify-gate/manifest.txt .github/verify-gate/baseline.txt
git commit -m "test(verify-gate): add multi-arch call-shape fixtures and parity table"
```

---

### Task 2: Ratchet lint for x86 register-name literals in shared code

**Files:**
- Create: `scripts/test/x86_fallback_literals.py`
- Create: `scripts/test/x86_fallback_literals.baseline`
- Create: `scripts/test/test_x86_fallback_literals.py`
- Modify: `.github/workflows/ci.yml` (Pass-Gate Lint job, after the "Owner boundary scan" step)
- Modify: `xtask/src/workspace.rs` (the preflight list that already runs `scripts/check/owner_boundaries.sh`, as an `"enforced"` entry)

**Interfaces:**
- Produces: `python3 scripts/test/x86_fallback_literals.py [--root R] [--update-baseline]`; exit 1 on a new finding or a baseline line that no longer reproduces; `find(root: Path) -> list[tuple[str, str]]` returning sorted `(relative_path, token)` pairs (one per distinct token per file).
- Scope: production `.rs` (skip paths containing `/tests/`, files named `tests.rs` or `*_tests.rs`, and lines after a line equal to `#[cfg(test)]` followed by `mod tests`) under `crates/fission-pcode/src/midend`, `crates/fission-midend-core/src`, `crates/fission-midend-prehir/src`, `crates/fission-midend-normalize/src`, `crates/fission-midend-structuring/src`, `crates/fission-presentation/src`, `crates/fission-decompiler/src`, `crates/fission-dir/src`, `crates/fission-emulator/src/core.rs`, `crates/fission-emulator/src/interp.rs`, `crates/fission-emulator/src/os/linux`.
- Owner allowlist (never scanned): `crates/fission-cspec/src/register_model.rs`, `crates/fission-core/src/core/calling_convention.rs`, `crates/fission-emulator/src/arch/`, `crates/fission-emulator/src/os/windows/`.
- Token pattern: a string literal exactly equal to one of `rax rbx rcx rdx rsi rdi rsp rbp eax ebx ecx edx esi edi esp ebp xmm0`-`xmm15 fs gs` (regex on `"<token>"`).

- [ ] **Step 1: Write the failing tests** — `test_new_literal_in_shared_code_is_reported` (scratch tree with `crates/fission-midend-normalize/src/x.rs` containing `let n = "rsp";` → `find` returns `[("crates/fission-midend-normalize/src/x.rs", "rsp")]`), `test_owner_file_is_not_scanned` (same literal in `crates/fission-cspec/src/register_model.rs` → `[]`), `test_test_module_is_not_scanned` (literal after `#[cfg(test)]\nmod tests {` → `[]`), `test_stale_baseline_line_fails` (baseline names a pair `find` does not return → exit 1).
Run: `python3 -m unittest discover -s scripts/test -p 'test_x86_fallback_literals.py'` — Expected: FAIL (module missing).

- [ ] **Step 2: Implement the checker**; run the tests — Expected: PASS.

- [ ] **Step 3: Generate the baseline** with `--update-baseline`; each later task deletes the lines it fixes. Check that the baseline contains `crates/fission-midend-normalize/src/idioms/prologue.rs rbx` and `crates/fission-pcode/src/midend/builder/entry_analysis.rs rsp`. Run the checker without flags — Expected: exit 0.

- [ ] **Step 4: Wire CI and preflight**; run `cargo xtask preflight --only <the new entry name>` — Expected: pass.

- [ ] **Step 5: Commit** (`ci: ratchet x86 register-name literals in shared code`).

---

### Task 3: 32-bit outgoing stack arguments from the cspec

Anchor (Task 1 table and spec evidence): `call6` on arm32 drops arguments 5-6, on mips32be/le drops 5-6 and returns `ra`.

**Files:**
- Modify: `crates/fission-pcode/src/midend/builder/calls/call_recovery.rs` (`recover_call_stack_args_from_block`, ~line 1109)
- Modify: `crates/fission-pcode/src/midend/abi.rs` (`stack_argument_index`, ~line 250)
- Test: `crates/fission-pcode/src/midend/tests/calling_convention.rs`
- Create: `docs/proposals/2026-12-21-32-bit-cspec-stack-arguments.md`

**Interfaces:**
- Changes: `AbiState::stack_argument_index(&self, offset: i64) -> Option<usize>` no longer returns `None` for 32-bit; it maps `offset + extrapop` to `(offset + extrapop - cspec_stack_arg_base) / pointer_size` for every convention with a `cspec_stack_arg_base`, and stays `None` without one. It still returns `None` for `CallingConvention::X86_32`: the x86-32 path owns those arguments and must not change. The second caller (`call_recovery.rs` ~3438, inside an x86-64 store-displacement helper) must not be reached for a 32-bit convention; if it can be, gate it on `self.options.is_64bit` in the same commit.
- Changes: `recover_call_stack_args_from_block` keeps the `X86_32` branch first and unchanged; every other convention, 32- or 64-bit, takes the generic cspec path. The "store emitted by the call instruction itself is the return-address push" skip applies only when `self.options.calling_convention.call_pushes_return_address()`.

- [ ] **Step 1: Write the failing tests**

`abi_state_recovers_arm32_stack_arg_index_from_cspec`: `AbiState::new_with_cspec(CallingConvention::Arm32, false, 4, 0, None, Some(0), Some(0))` → `stack_argument_index(0) == Some(0)`, `(4) == Some(1)`, `(2) == None`.
`abi_state_recovers_mips_o32_stack_arg_index_from_cspec`: `(Mips32, false, 4, 0, None, Some(16), Some(0))` → `(16) == Some(0)`, `(20) == Some(1)`, `(12) == None`.
`generic_without_stack_base_recovers_no_stack_args`: `(Generic, false, 4, 0, None, None, Some(0))` → `(0) == None`.
`arm32_call_recovers_fifth_and_sixth_stack_arguments`: model on `arm32_direct_call_recovers_r0_argument` and `x86_64_pushed_stack_arguments_count_from_the_calls_stack_pointer`; `preview_options_for(Arm32)` (asserts `cspec_stack_arg_base == Some(0)`), r0-r3 at `0x20..0x2c` set to constants 1-4, `sp` at `0x54`, `STORE [sp+0] = 5`, `STORE [sp+4] = 6`, `CALL 0x100000`; assert the code contains `sub_100000(1, 2, 3, 4, 5, 6)`.
`mips32_call_recovers_stack_arguments_above_the_home_area`: `preview_options_for(Mips32)` (asserts `Some(16)`), a0-a3 at `0x10..0x1c`, `sp` at `0x74`, stores at `[sp+16]`, `[sp+20]`; assert `(1, 2, 3, 4, 5, 6)`.
`mips32_delay_slot_stack_argument_is_recovered`: as above but the `[sp+20]` store carries the call op's own address; assert `(1, 2, 3, 4, 5, 6)`.
`ppc32_be_byte_store_maps_to_its_stack_slot`: `preview_options_for(PowerPc32)` with `is_big_endian = true`, eight register arguments, a 1-byte store to `[r1 + base + 3]` for argument 9; assert the call has 9 arguments and the 9th is the stored value. (If the cspec places sub-word stack arguments at the slot's low address instead, assert that address and say so in the proposal.)
`x86_32_stack_args_still_use_the_x86_32_path`: `AbiState::new_with_cspec(X86_32, false, 4, 0, None, Some(4), Some(0)).stack_argument_index(4) == None`.

Run: `cargo nextest run -p fission-pcode stack_arg stack_argument call_recovers stack_args_still` — Expected: the new 32-bit tests FAIL (`None`/missing arguments); the x86 ones pass. Then `cargo nextest run -p fission-pcode bootstrap_x86` — Expected: PASS before and after the change.

- [ ] **Step 2: Implement** the two interface changes. Run the same filter — Expected: PASS. Break the fix (restore the `!is_64bit` early return) and confirm the arm32 test fails for the stated reason; restore.

- [ ] **Step 3: Regress** — `cargo nextest run -p fission-pcode` and `cargo check -p fission-decompiler`. Expected: PASS.

- [ ] **Step 4: Measure** — rebuild the CLI, run Task 1's parity script and `fission_cli decomp crates/fission-dir/fixtures/multi_arch_calls_{arm32,mips32be,i686}_o2.elf --name call6`. Expected: arm32 and mips print all six arguments; i686 output byte-identical to before. Update `docs/validation/multi-arch-parity.md`, remove the baseline lines that no longer reproduce, run the FreshBench sample set (`freshbench sweep run <sample-m1> ...` before and after, `sweep diff`) and report changed rows.

- [ ] **Step 5: Write the change proposal** (`docs/proposals/2026-12-21-32-bit-cspec-stack-arguments.md`, template sections 1-4 with the anchor above and the before/after outputs).

- [ ] **Step 6: Commit** (`fix(pcode): recover 32-bit stack call arguments from the cspec for every convention`).

---

### Task 4: Stack- and frame-pointer recognition through the register namer

Anchor: MIPS `callee6` prints `param_18`/`param_1c` as uninitialized locals instead of parameters `e`/`f` (frame set up through `s8`), and PPC `r1` is never the stack pointer in `builder/entry_analysis.rs`.

**Files:**
- Modify: `crates/fission-pcode/src/midend/builder/entry_analysis.rs` (helpers at ~503, ~553, ~846, ~1789-1800; the x86 frame-bias walk at ~192, ~269-274, ~309 keeps x86 semantics but asks the namer)
- Modify: `crates/fission-pcode/src/midend/builder/memory/stack_slots.rs` (~1373), `.../control/terminator.rs` (~2127), `.../materialize/terminators.rs` (~17, ~40)
- Modify: `crates/fission-cspec/src/register_model.rs` only if an x86 alias the old lists accepted (`bpl`) is missing from `is_frame_pointer_varnode`
- Test: `crates/fission-pcode/src/midend/tests/calling_convention.rs`
- Create: `docs/proposals/2026-12-21-namer-stack-and-frame-pointers.md`

**Interfaces:**
- Consumes: `RegisterNamer::is_stack_pointer_varnode(&self, vn: &Varnode) -> bool`, `RegisterNamer::is_frame_pointer_varnode(&self, vn: &Varnode) -> bool` (existing, `fission-cspec/src/register_model.rs:665/692`).
- Changes: every name-list SP/FP helper listed above is deleted; callers pass the varnode and a `&RegisterNamer`.

- [ ] **Step 1: Write the failing tests**

`mips32_fp_based_incoming_stack_load_binds_param_5`: `preview_options_for(Mips32)`; prologue `sp = sp - 8; s8 = sp` (sp `0x74`, s8 `0x78`), `LOAD [s8 + 0x18]` into v0 (`0x08`), return v0; assert `param_5` and no `param_18`.
`mips32_sp_based_incoming_stack_load_binds_param_5`: same without `s8`, load `[sp + 0x18]`.
`ppc32_r1_frame_size_is_tracked`: `preview_options_for(PowerPc32)`, `r1 = r1 - 32`, `LOAD [r1 + 32 + 8]` (8 = cspec stack base for PPC32 SysV; read it from `options.cspec_stack_arg_base` in the test) → `param_9`.
`x86_ebp_frame_is_still_established`: `preview_options_for(X86_32)`, `push ebp; mov ebp, esp; LOAD [ebp + 8]` → `param_1` (the case the old `"ebp" | "rbp"` list handled).
Run: `cargo nextest run -p fission-pcode incoming_stack frame_size frame_is_still` — Expected: the MIPS FP and PPC tests FAIL, the x86 one passes. `cargo nextest run -p fission-pcode bootstrap_x86` passes before and after.

- [ ] **Step 2: Implement**; run the filter — Expected: PASS; break-the-fix check on the MIPS FP test.

- [ ] **Step 3: Regress, measure, propose, commit** exactly as Task 3 steps 3-6 (decomp `callee6` on mips32be/mips32le/ppc32 and i686 before/after; remove fixed lines from `scripts/test/x86_fallback_literals.baseline`; commit `fix(pcode): recognize stack and frame pointers through the register namer`).

---

### Task 5: ABI register facts on `PreHirFunction`; prologue cleanup from them

Anchor: MIPS `callee6` keeps `local_4 = ra; local_8 = s8;`; PPC32 `r4`-`r10` (argument registers) count as callee-saved in `idioms/prologue.rs`.

**Files:**
- Modify: `crates/fission-midend-core/src/abi_param.rs` (new struct beside `FloatParamReg`)
- Modify: `crates/fission-cspec/src/register_model.rs` (`stack_pointer_names`, `frame_pointer_names`)
- Modify: `crates/fission-midend-prehir/src/ir/function.rs` (new field + `Default`)
- Modify: `crates/fission-pcode/src/midend/builder/mod.rs` (fill it at both `PreHirFunction { .. }` sites, ~684 and ~1057)
- Modify: `crates/fission-midend-normalize/src/pipeline/run.rs` (include it in the function fingerprint next to `float_param_regs`, ~696)
- Modify: `crates/fission-midend-normalize/src/idioms/prologue.rs` (delete `CALLEE_SAVED_REGS`; `is_callee_saved` reads the function's facts)
- Test: `crates/fission-midend-normalize/src/idioms/prologue.rs` (`mod tests`), `crates/fission-pcode/src/midend/tests/calling_convention.rs`
- Create: `docs/proposals/2026-12-21-abi-register-facts-for-normalize.md`

**Interfaces:**
- Produces, in `fission_midend_core`:

```rust
/// Register names (lower case, as the register namer prints them) that
/// normalize may treat as ABI roles. Empty means "unknown": passes keep the
/// statement rather than guess.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct AbiRegisterNames {
    /// Callee-saved set: CC table ∪ cspec `<unaffected>`, plus the frame
    /// pointer and the return-address register a prologue saves.
    pub preserved: Vec<String>,
    pub stack_pointer: Vec<String>,
    pub frame_pointer: Vec<String>,
    pub return_values: Vec<String>,
}
```

- Produces: `PreHirFunction::abi_register_names: AbiRegisterNames`.
- Produces, in `fission-cspec/src/register_model.rs`: `RegisterNamer::stack_pointer_names(&self) -> &'static [&'static str]` and `RegisterNamer::frame_pointer_names(&self) -> &'static [&'static str]`, the per-ABI lists now inlined in `is_stack_pointer_varnode` / `is_frame_pointer_varnode`, which are rewritten to use them (one table, two readers).
- Builder fill (one helper, `fn abi_register_names(namer: &RegisterNamer, options: &MlilPreviewOptions) -> AbiRegisterNames` in `builder/mod.rs`): `preserved` = `options.calling_convention.callee_saved_register_names()` ∪ `namer.hw_name_at(off, options.pointer_size)` for each `options.cspec_unaffected_offsets` ∪ the name at `options.cspec_return_target` ∪ `frame_pointer`; `stack_pointer` = the name at `options.cspec_stack_pointer_offset` ∪ `namer.stack_pointer_names()`; `frame_pointer` = `namer.frame_pointer_names()`; `return_values` = the names of the cspec return registers the builder already resolves. All lower-cased, sorted, deduplicated.
- Changes: `is_callee_saved(name: &str, names: &AbiRegisterNames) -> bool` (the SysV `rsi`/`rdi` special case disappears because the SysV table never lists them).

- [ ] **Step 1: Write the failing tests**

In `prologue.rs` tests: `removes_a_mips_ra_and_s8_save_restore_pair` (facts with `preserved = ["ra","s8","s0",...]`, body `local_4 = ra; local_8 = s8; ... ra = local_4; s8 = local_8; return` → the four statements are removed); `keeps_a_ppc32_argument_register_spill` (PPC32 facts, `local_8 = r4;` read later → kept); `unknown_facts_keep_every_save` (`AbiRegisterNames::default()` → nothing removed); existing `removes_an_arm_multi_register_push` and `keeps_an_arm_push_of_argument_registers` still pass with ARM facts.
In `calling_convention.rs`: `builder_fills_mips32_abi_register_names_from_cspec` (`preserved` contains `ra`, `s8`, `s0`; `stack_pointer == ["sp"]`; `return_values` contains `v0`).
Run: `cargo nextest run -p fission-midend-normalize prologue` and `cargo nextest run -p fission-pcode abi_register_names` — Expected: FAIL (field/struct missing).

- [ ] **Step 2: Implement** the struct, field, fill helper, fingerprint and prologue change. Run the filters — Expected: PASS; break-the-fix on the MIPS test.

- [ ] **Step 3: Regress, measure, propose, commit** as Task 3 steps 3-6, plus `cargo nextest run -p fission-midend-normalize` and `-p fission-midend-prehir`; commit `fix(normalize): take prologue callee-saved registers from the function's ABI facts`.

---

### Task 6: Remaining normalize name lists read the ABI facts

**Files:**
- Modify: `crates/fission-midend-normalize/src/memory/slots.rs` (~445: cheap-slot bases → `abi_register_names.stack_pointer` ∪ `abi_register_names.frame_pointer`)
- Modify: `crates/fission-midend-normalize/src/cleanup/utils.rs` (~17: return-register list → `return_values`)
- Modify: `crates/fission-midend-normalize/src/cleanup/temp_var/binding_recovery.rs` (~36: the "not SP/BP" exception → `stack_pointer`)
- Test: beside each file (existing test modules)
- Create: `docs/proposals/2026-12-21-normalize-abi-name-lists.md`

**Interfaces:**
- Consumes: `PreHirFunction::abi_register_names` (Task 5).

- [ ] **Step 1: Write the failing tests** — `ppc32_return_r3_is_folded` (return folding applies to `r3` with PPC facts), `sparc_return_o0_is_folded` (`o0` with Generic facts whose `return_values = ["o0"]`), `ppc_r1_is_not_declared_as_a_register_binding`, `sp_based_slot_is_a_cheap_slot_on_mips` (MIPS facts, `sp` base). Run `cargo nextest run -p fission-midend-normalize return_folded register_binding cheap_slot` — Expected: FAIL.
- [ ] **Step 2: Implement**; run — Expected: PASS; break-the-fix on one test.
- [ ] **Step 3: Regress, measure, propose, commit** as Task 3 steps 3-6; commit `fix(normalize): read return, stack and binding register names from ABI facts`.

---

### Task 7: x86-gated narrow sites (alloca probe, PDB registers, PE target labels) and latent defaults

**Files:**
- Modify: `crates/fission-pcode/src/midend/builder/entry_analysis.rs` (~238-250, ~394-495: alloca-probe gate `!is_64bit` → `calling_convention == CallingConvention::X86_32`; no `FALLBACK_CHKSTK32_TARGETS` and no EAX probe-size read for any other convention)
- Modify: `crates/fission-loader/src/loader/pdb_registers.rs` (~67), `crates/fission-loader/src/loader/pdb_sidecar.rs` (~263-352, ~510, ~563): CodeView register decoding chosen by the PE machine (`IMAGE_FILE_MACHINE_AMD64` / `I386` only); any other machine yields no register-located symbols instead of x86 names
- Modify: `crates/fission-midend-core/src/ir/options.rs` (`TargetProfile::from_format`, ~469-495): `PeX64Auto`/`PeX86*` require an x86 language; other PE targets get `GenericPreviewOnly`
- Modify: `crates/fission-core/src/core/calling_convention.rs:8` (remove `#[default]` from `WindowsX64`; give `CallingConvention` no `Default`, or default to `Generic`, whichever compiles with the fewest test-only edits; production builders already set it)
- Modify: the unkeyed `unique_x86_register_name` call sites listed in the spec inventory (gate each on an x86 convention as `register_model.rs:726` does)
- Test: beside each file; `crates/fission-loader/tests/integration/` for PDB
- Create: `docs/proposals/2026-12-21-x86-gated-narrow-sites.md`

**Interfaces:**
- Changes: `TargetProfile::from_format(format: &str, pointer_width: u32, pe_format_gate_enabled: bool, is_x86_language: bool) -> TargetProfile`; callers pass `language_id.starts_with("x86:")`.

- [ ] **Step 1: Write the failing tests** — `alloca_probe_is_not_assumed_on_arm32` (ARM32 options, call to a symbol named `__chkstk` → no frame-size adjustment, no EAX read), `arm64_pe_pdb_registers_are_not_decoded_as_amd64` (synthetic CodeView record with machine ARM64 → no x86 register name), `arm64_pe_is_not_pe_x64_auto` (`from_format("PE64", 64, true, false).admission_class == GenericPreviewOnly`), `x86_64_pe_is_still_pe_x64_auto`, `unique_space_temp_is_not_named_as_x86_register_on_mips` (MIPS options, unique varnode at `0xA860_0000` → not `rax`-family). Run with matching filters — Expected: FAIL.
- [ ] **Step 2: Implement**; run — Expected: PASS; break-the-fix on one test per file.
- [ ] **Step 3: Regress** — `cargo nextest run -p fission-pcode -p fission-loader -p fission-midend-core -p fission-core`, `cargo check -p fission-decompiler -p fission-cli`; for the loader, `fission_cli info` on an x86-64 and an i686 PE fixture unchanged. Measure, propose, commit as Task 3 steps 4-6; commit `fix: key alloca-probe, PDB registers and PE target labels on x86 explicitly`.

---

### Task 8: RISC-V32 direct call rendered as an argument-less indirect call

Anchor: `call6` on riscv32 prints `return ((unsigned long long (*)())(callee6))();` and `verify` reports `pseudo-call '__fission_branchind' has no machine counterpart`.

**Files:**
- Discovered in step 1; the fix goes to the owner the evidence names.
- Test: the owner's test module.

- [ ] **Step 1: Reproduce and locate the owner** (superpowers:systematic-debugging): `fission_cli raw-pcode crates/fission-dir/fixtures/multi_arch_calls_riscv32_o2.elf --addr <call6>` and `decomp --addr <call6>`; record whether the `auipc`+`jalr` pair lifts to `CALL` or `BRANCHIND`/`CALLIND`, and which builder step first loses the constant target or the arguments. Compare with `multi_arch_calls_riscv64_o2.elf` (Task 1) as the control.
- [ ] **Step 2: Write the failing test** at that owner: a synthetic p-code function with the same op shape (`a0`-`a7` set, `ra = pc + const`, `CALLIND ra + off`) asserting a direct call with eight arguments.
- [ ] **Step 3: Implement at the owner**; run the test — Expected: PASS; break-the-fix.
- [ ] **Step 4: Regress, measure, commit** as Task 3 steps 3-6 (proposal only if the owner is builder/normalize). If the owner turns out to be the SLEIGH spec, follow `crates/fission-sleigh/specs/README.md` (digests in `compiled.sha256`) and say so in the PR.

---

## Done when

- Every task's PR is open in the stack with its tests, proposal (where required), before/after numbers and the commands that produced them.
- `docs/validation/multi-arch-parity.md` shows, for the `calls` source, zero Diverged on arm32, thumbv7, mips32be, mips32le, riscv32 and ppc32, and i686/x86_64 rows unchanged from the Task 1 baseline.
- `scripts/test/x86_fallback_literals.baseline` has no lines for the files this plan touched.
- Checks not run are listed in each PR (for example the whole-M1 FreshBench corpus, which is not part of this plan).
