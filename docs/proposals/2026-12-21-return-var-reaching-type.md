# Decompiler Change Proposal: type a returned variable by the definitions that reach the return

Status: **implemented in PR #2689; results in section 8.**
Follows `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006). It is stage 3
of `docs/proposals/2026-12-21-return-type-arm-order.md` (anchor B there), and the
remaining prerequisite named by `docs/proposals/2026-12-20-fcs-selection-on-ties.md`.

## 0. The change in one paragraph

When return-type recovery meets `return x`, it types `x` through `defs`, which
keeps **one entry per name: the textually first assignment** (`scan_def_types`,
"near-SSA assumption"). A variable assigned twice with different types is then
typed by whichever assignment is written first, so reordering two `if` arms
changes the return type. The change: for the return candidate only, type `x` by
the assignments that **reach that `return`** in the structured body. When they
all agree on one known type, that type is the candidate; in every other case
(any doubt) the candidate is what it is today. `promote_sub32_abi_return_width`
reads the same answer for its narrow-evidence and truth-value checks. Both use
it only where the first-assignment reading of the returns disagrees (section
8.4). `defs`
itself, and every other use of it, is unchanged. Two refinements came out of
the first measurement (section 8): a variable that only literals reach is a
literal, and a zero-extending self-view `x = (ulong)x` is typed as the value it
carries.

## 1. Baseline Row Anchor

- Binary: libretro-fceumm, gcc -O1 (`libretro__libretro-fceumm__gcc-O1__fceumm_libretro.so`),
  FreshBench M1 sample set, dataset revision `15b6f2c52c379cf9361f22edaa75886602e5e1ff`.
- Address: `0xbde06` (anchor B of the arm-order proposal, section 1 there).
- Current output summary: control return candidates `[u8, u8]` -> `u8`; tie arm
  (`FISSION_FCS=1 FISSION_FCS_TIES=1`) `[u8, u64]` -> `u8`, then lifted to
  `i32` by `promote_sub32_abi_return_width`. The `u64` is `return rax` typed by
  `rax = TXC_CMDRead()`, the first assignment in the reordered text; the
  assignment that reaches that `return` is a byte load.
- Semantic cases: control `equivalent` (32 runs checked), tie arm `diverged`
  (31 checked), measured 2026-12-21 on the build that carries stage 1 of the
  arm-order proposal.
- Population (control, 12 x86-64 binaries, measured with a throw-away print,
  arm-order proposal section 1): 1,446 functions return a variable that has two
  or more assignments of different expression types, all 12 binaries, 9
  projects. That is the shape, not a count of wrong results.

## 2. Owner Proof

- [x] Type/data recovery: `fission-midend-normalize`,
      `types/type_infer/return_type.rs` (`collect_return_types_stmt` types a
      `return Var(x)` through `infer_type_for_binding`, which reads `defs`).
- [ ] Structuring: only reorders arms; both bodies are equal (ADR 0015).

Evidence (tie arm, the candidate dump):

```text
ret expr=Var("rax") ty=u64     <- defs["rax"] is the call, written first in this order
ret expr=Or(Cast(u8, Var(rax)) ...) ty=u8
candidates=[u8, u64]
```

## 3. Generality / Invariant Proof

```text
(I3) The type of `return x` depends only on the assignments to x that can
     reach that return statement, never on where other assignments to x are
     written in the text. In a structured body (no goto/label), the reaching
     set is computed by a forward walk: an assignment kills earlier ones on its
     path, an `if` joins both arms, a branch that ends in `return`, `break`,
     `continue` or `goto` does not flow to the join, a loop body sees every
     assignment the loop makes, a `switch` case sees every assignment any case
     makes (fallthrough). Any doubt keeps today's behaviour: a goto or label in
     the function, x's address taken, a path on which x has no assignment (a
     parameter or an entry value), or reaching assignments that disagree.
```

ISA-agnostic: it reads statement structure and `NirType`s only.

- [x] Not gated on an ISA or calling convention.
- [x] No ISA-specific data.
- [x] Synthetic tests state the shape without a compiler tuple or name.

Comparable coverage: the 1,446-function population above (9 projects). How
many of them change is measured in section 8, not assumed.

## 4. Risk And Ownership Check

- Existing owner: `collect_return_types_stmt`. Extended; no new pass.
- Substrate: [x] reaching-definition fact, computed locally on the structured
  tree for the returned variable only. A shared reaching-definition analysis
  does not exist for PreHIR statements in this crate (`analysis/defuse` is
  def-use over names); a local walk is justified because the fallback on any
  doubt makes it a strict refinement of today's answer.
- Interaction: `widen_to_reaching_assignments` (agree path) reads all
  assignments of a returned variable and is order-free; unchanged.
  `promote_sub32_abi_return_width` typed a returned variable by its first
  assignment for its "genuine narrow evidence" and truth-value checks; it now
  reads the reaching answer where there is one (measured necessary: with the
  candidate fix alone the tie arm still lifted anchor B to `i32`).
- New owner-to-owner dependency: [x] None. Telemetry: none.
- Must not change: every function where the returned variable has one
  assignment, every function with a goto/label, every `return` of anything
  other than a plain variable.

## 5. Validation Matrix

- [x] Targeted invariant tests (`cargo test -p fission-midend-normalize
      rederive_return_type`, and the walk's own tests in
      `type_infer/reaching_returns.rs`): (a) `if (c) { x = call(); return
      (u8)x | 1; } x = load_u8; return x;` in both arm orders gives the same
      `u8` return type; (b) a join where both assignments reach, an entry value
      on one path, a loop's later assignment, a goto anywhere and an
      address-taken variable (walk tests); (c) a variable reached only by a
      literal; (d) a zero-extending self-view. Negative controls, section 8.
- [x] Crate gate: `cargo test -p fission-midend-normalize`; fmt; clippy.
- [x] Correctness: `decomp --all` before/after on the 12 binaries (control);
      `verify --tier ground-truth --runs 32` on the functions whose output
      changed. Stop: any `equivalent` -> `diverged`. (Fired on the first
      version; section 8.)
- [x] Prediction: tie arm `equivalent` -> `diverged` goes 1 -> 0 (anchor B
      clears). If `0xbde06` still diverges, the claim is false.
- [ ] Sample set: go/stop only; no improvement claimed. Not run for this
      change; the 12 binaries above are the check.

## 6. AI Review / Prompt Firewall

- [x] No other model consulted. Nothing sent outside.
- [x] No Ghidra output used.

## 7. Review Notes

- [x] No binary/function/address guard in production code.
- [x] No improvement claimed from a benchmark.
- [x] No new metric or pass.

## 8. Result

Measured 2026-12-21. Builds: `quick-release` of this branch with stage 1 of the
arm-order proposal (the "before") and with this change. 12 x86-64 binaries in 9
projects, control flags (`FISSION_EXPERIMENTAL_STRUCTURING_ORACLE=1`) unless
stated. Verdicts are `verify --tier ground-truth --runs 32`, checked runs in
parentheses.

### 8.1 First version: the stop gate fired

The candidate fix plus the `promote_sub32_abi_return_width` reading, nothing
else.

- Tie arm (`FISSION_FCS=1 FISSION_FCS_TIES=1`) against control, 719 functions
  whose output differs: `equivalent` -> `diverged` 1 -> 0. Anchor `0xbde06`:
  control `equivalent` (32), tie arm `equivalent` (32), was `diverged` (31).
  The prediction held.
- Control, before/after: output changed on 12 functions. One `diverged` (5) ->
  `equivalent` (32) (fceumm clang-O3 `0x6f460`, not traced), and one
  `equivalent` (32) -> `diverged` (4): TinyPKI clang-O2 `0x8760`. Stop.

Trace of `0x8760` (the only change in its output was the return type, `int` ->
`unsigned long long`; the counterexamples return `-3` where the machine
returns `0xfffffffd`):

```text
rax   = 4294967295;            // the only assignment reaching `return rax`
...
uVar37 = (int)(...) - 3;       // 32-bit computation
uVar37 = (ulong)uVar37;        // x86-64: a 32-bit register write zero-extends
return uVar37;                 // reached by the view alone
```

The new reading was right about what reaches each return and wrong about what
the values mean. `return rax` returns a literal: the register image of `mov eax,
-1`, the exact case stage 1 stops from voting, but one hop away through a
variable. `return uVar37` returns the view, typed `ulong`, although the value it
carries is the 32-bit one, as `narrow_zero_extended_return_width` already reads
`return (ulong)x`. Both came out `u64`, the consensus became the return type,
and a later pass then dropped the view as a same-type cast, so the `int` result
was sign-extended into the 64-bit return. The first-definition reading had got
`int` by luck: `uVar37`'s first assignment is the 32-bit one.

### 8.2 Two refinements, each an existing rule applied one hop further

- (R1) A `return x` whose reaching assignments are all integer literals counts
  as those literals: it constrains the return type and does not vote (stage 1's
  rule for `return <literal>`).
- (R2) A self-view `x = (T)x` with `T` unsigned and wider than every value
  reaching it (which agree on one integer type) is typed as that value. The walk
  records, for each self-view, what reached `x` just before it.

### 8.3 Second version

- Control, against the stage-1 build: output changed on 10 functions. Verdicts:
  3 `equivalent` = `equivalent`, 2 `inconclusive` = `inconclusive`, 2 `harness`,
  1 `unsupported`, fceumm clang-O3 `0x6f460` `diverged` (5) -> `equivalent`
  (32), and razer clang-Os `0x83db` `inconclusive` (30) -> `diverged` (22). The
  latter's output is byte-identical to the build before stage 1: stage 1 had
  changed it, this change returns it to `main`'s output and `main`'s verdict. No
  `equivalent` -> `diverged`. `0x8760`'s output is identical to the stage-1
  build again (`int`).
- Tie arm against control, 719 functions whose output differs: 268
  `equivalent` both, 193 `inconclusive` both, 168 `harness`, 45 `unsupported`,
  30 `diverged` both, 7 `suspect` both; `diverged` -> `inconclusive` 6,
  `diverged` -> `equivalent` 1, `diverged` -> `suspect` 1. **No `equivalent`
  -> `diverged`.** Anchor `0xbde06` `equivalent` (32) in both arms.
- Tests: `cargo test -p fission-midend-normalize` passed (1,057 unit + 28);
  fmt and clippy clean.
- Negative controls, each broken alone and then restored:
  - `reaching_return_types` returning an empty map: the anchor-B test fails
    with `i32` against `u8`, the real anchor's numbers.
  - R1 off (no literals recorded): the literal test fails with `u64` against
    `i32`.
  - R2 off (no view looked up): the self-view test fails with `u64` against
    `i32`. That test calls `rederive_return_type` directly: through the whole
    type pass, the small body's later zero-extension narrowing repairs the
    choice, which in the anchor it did not. Rebuilding the CLI with R2 off
    brought `0x8760` back to `unsigned long long`.

### 8.4 CI found two regressions the twelve binaries did not; scope narrowed

The second version, pushed, failed two CI checks (both reproduced locally):

- `fission-pcode` test `movzx_after_byte_add_zero_extends_unsigned`
  (`eax = 0; al += [rdx]; movzx eax, al; ret`): return type `char`, expected
  `uint`. The returned register's reaching assignment is the 8-bit add
  `uVar0 = (uchar)uVar0 + *rdx` (the partial-register write); its type is the
  width the operation ran at, not the register's. The first-assignment reading
  (`uVar0 = 0`, `uint`) had it right. I had not run the `fission-pcode` tests
  before pushing.
- verify gate: a new `diverged` (5 runs checked) on
  `x64_static_printf_malloc.elf` `0x1005fd2`, `inconclusive` (30) before. Its
  only output change was the return type, `bool` -> `unsigned long long`. The
  function is `void` in the source; one `return` returns the value of a call
  that the machine's `rax` no longer holds after two later calls. The reaching
  reading of that `return` (the call's `u64`) is right about the IR; the IR is
  wrong about the value, and the narrower type had kept the harness from
  comparing it.

Both are functions on which the first-assignment reading gives every return
the same type, so there was no order dependence to remove. The change now uses
the reaching reading only where the first-assignment reading disagrees, the
case in which today's rule falls back to whichever return comes first
(`first_definition_reading_disagrees`). Anchor B (`[u8, u64]`) and `0x8760`
(`[u64, i32]`) are in that case.

- Both CI failures pass locally: the `fission-pcode` test suite (1,969), and
  `scripts/ci/verify_gate.py run` + `check` over the manifest ("No new
  divergence; all 25 baseline entries reproduce").
- Anchors re-verified (`--runs 32`): `0x8760` control `equivalent` (32);
  `0xbde06` control and tie arm `equivalent` (32); `0x8db0` tie arm
  `equivalent` (32).
- New test `rederive_return_type_keeps_the_first_definition_reading_where_it_agrees`
  (`x = a != b; if (c) return x; x = f(); return x;` stays `bool`); with the
  gate removed it fails with `u64` against `bool`. The self-view test now
  carries the anchor's second return so that the gate admits it; with the view
  rule off it fails (`u64` against `i32`), with the literal rule off it fails,
  with the reaching map empty three tests fail.

What this does not show: that the 1,446-function shape is now handled
everywhere. Only the functions whose output changed were checked, and a body
with a goto, an address-taken variable or an entry value keeps the first-
definition reading.

### Whole M1 corpus

Whole M1 corpus, measured 2026-12-21 for the three normalize changes together
(`2026-12-21-return-type-arm-order.md`, `2026-12-21-return-var-reaching-type.md`,
`2026-12-21-extended-int-not-address-root.md`; they were not run apart):
`freshbench-sweep.yml` run 50919237573 on this branch (FCS off) against main's
nightly 50751265601 at `def4685c`, which descends from this branch's merge
base with no change under `crates/`. Per-build totals subtracted (the per-row
files could not be fetched here): **types perfect 94,566 -> 94,668 (+102)**;
x86-64 +87 (clang-O0 and gcc-O0 +15 each), i686 +8, aarch64 +7, armv7 0;
perfect 110,126 -> 110,126; total distance 8,568,051 -> 8,568,059 (+8:
gcc-O1 -8, i686-clang-O1 +16); failed calls 0 in both. The noise of a repeat
run was not yet measured (a repeat of the same arm is dispatched). The nine
armv7 builds' 19 rows that lost output, and the report job's failure, are
the same on main's nightly and are not this change's.
