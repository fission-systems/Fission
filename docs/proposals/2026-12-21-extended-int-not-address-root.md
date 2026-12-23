# Decompiler Change Proposal: an extended narrow integer is not an address root

Status: **implemented in PR #2689; results in section 8.**
Follows `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006). It explains
and removes the third FCS-arm divergence recorded in
`docs/proposals/2026-12-19-fcs-p0a-formal-spec.md` (section 12, item 15: "the
third (`0xd1c52`) is only partly explained").

## 0. The change in one paragraph

`apply_address_contributor_param_pointer_types` (type inference) turns a
parameter into a pointer when it is the base of an address. Looking for the
base of `*(a + b)` it may descend into either side, through a cast, and it
already refuses a cast *to* fewer bits than a pointer: `(int)p` is no address.
It did not refuse a cast that widens a value narrower than a pointer:
`(long)p` with `p` an `int` is the same value as `(long)(int)p`, a sign-extended
32-bit index (`movsxd`), but the first was taken for an address root and the
second was not. The change: a cast whose operand is an integer narrower than a
pointer does not lead to an address root either.

## 1. Baseline Row Anchor

- Binary: libretro-fceumm, gcc -O1 (`libretro__libretro-fceumm__gcc-O1__fceumm_libretro.so`),
  FreshBench M1 sample set, dataset revision `15b6f2c52c379cf9361f22edaa75886602e5e1ff`.
- Address: `0xd1c52` (`ReadGP`; in the source an `int w` indexes byte arrays).
- Current output summary: under `FISSION_FCS=1
  FISSION_EXPERIMENTAL_STRUCTURING_FORCE=FCS` the index
  `(long long)(int)(unsigned long long)w` of the control loses its `(int)`:
  `&joy_readbit + (long long)(unsigned long long)w`.
- Semantic cases: control `equivalent` (32 runs checked); forced FCS arm
  `diverged` (7 checked): "byte at ... is 0x00 in the tree, machine stored
  0x01", the store lands at another address. Measured 2026-12-21 on the build
  with anchor B of the return-type work.

## 2. Owner Proof

Traced with throw-away prints of the parameter's type and a count of the
`(i64)(i32)param_1` pattern after every normalize pass, in both arms:

```text
                          control              forced FCS
proto_recovery            param_1: i32         param_1: i32
type_early (1st type_inference)
                          param_1 -> uchar *   param_1: i32
subflow_pruning_early     keeps the (int)      drops 4 `(int)`: param_1 is i32,
                          (param_1 is 64-bit)  so (long)(int)p == (long)p
cast_elision (2nd type_inference)
                                               param_1 -> uchar *
```

- `subflow_pruning_early` (`idioms/subflow.rs`, rule B "redundant double
  casts") is right at the moment it runs: with `param_1: int`,
  `(long)(int)param_1` is `(long)param_1`.
- What breaks it is the later retype. `Var(param_1)` reads the argument at the
  parameter's declared width (the verify interpreter normalizes each argument
  to its parameter's type), so making `param_1` a 64-bit pointer changes what
  every use already in the body reads. The machine indexes with
  `movsxd rax, edi`; the tree, without the `(int)`, with all 64 bits.
- Why the second type pass retypes it: printing the address expressions that
  record `param_1` as a root shows `*(xVar77 + (long)param_1)`. Both sides look
  like integers, so the collector tries each as the base, descends through
  `(long)` and reaches `param_1`. With the `(int)` in place the existing
  narrow-cast check stops it, which is why the control (whose first pass had
  already made `param_1` a pointer from another use) and the pre-drop body agree.

- [x] Type/data recovery: `fission-midend-normalize`,
      `types/type_infer/pointer_roles.rs`, `record_param_pointer_from_address_expr`.
- [ ] Structuring: FCS only changes the order of the bodies, which decides
      whether the first type pass sees the parameter as a pointer before
      `subflow_pruning_early` runs.

## 3. Generality / Invariant Proof

```text
(I4) A value narrower than a pointer, extended to pointer width, is an index,
     not an address: `(long)p` and `(long)(int)p` with `p` an `int` are equal
     and must give the same answer to "is p an address root". A cast to fewer
     bits than a pointer already gave "no"; a cast whose operand is an integer
     narrower than a pointer now gives "no" too.
```

The operand's width is read from the binding's type for a variable and from
`expr_type` otherwise; `pointer_bits` is the function's (`is_64bit`).

- [x] Not gated on an ISA or calling convention (`pointer_bits` is the
      target's).
- [x] No ISA-specific data.
- [x] The test states the shape without a compiler tuple or name.

Not done, and why: making every retype of a parameter keep its width (refuse
`int` -> 64-bit pointer outright) breaks three existing tests that encode a
real repair: a parameter typed `u32` from 32-bit uses and then loaded through
directly (`p = param_1; *p`) is a pointer, and the narrow type was the error.
(I4) only removes a root that never was evidence.

## 4. Risk And Ownership Check

- Existing owner: `record_param_pointer_from_address_expr`. Extended; no new
  pass.
- Substrate: [x] binding types and `expr_type`, already read there.
- Interaction: `subflow_pruning_early` rule B is unchanged; it is correct
  given the type it sees. The ordering it depends on (no later pass widens a
  parameter on evidence a dropped cast would have blocked) is what (I4)
  restores for this route.
- New owner-to-owner dependency: [x] None. Telemetry: none.
- Must not change: a parameter loaded through directly, or through a cast of
  pointer width of a pointer-width value; any 32-bit target where `int` is
  pointer width (`bits < pointer_bits` is false there).

## 5. Validation Matrix

- [x] Targeted test: `sign_extended_int_parameter_index_stays_an_integer`
      (`*(base + (long)param_1)` with `param_1: int` and `base` an integer
      local keeps `param_1: int`). Negative control: the check disabled, the
      test fails with `uchar *` against `int`.
- [x] Crate gate: `cargo test -p fission-midend-normalize`; fmt; clippy.
- [x] Anchor: `0xd1c52` forced FCS arm `diverged` -> `equivalent`.
- [x] Correctness: `decomp --all` before/after on the 12 binaries (control),
      the tie arm and the forced FCS arm against the control; `verify --tier
      ground-truth --runs 32` on every function whose output differs. Stop: any
      `equivalent` -> `diverged` in the control.
- [ ] Sample set: go/stop only; not run for this change.

## 6. AI Review / Prompt Firewall

- [x] No other model consulted. Nothing sent outside.
- [x] No Ghidra output used.

## 7. Review Notes

- [x] No binary/function/address guard in production code.
- [x] No improvement claimed from a benchmark.
- [x] No new metric or pass.

## 8. Result

Measured 2026-12-21, 12 x86-64 binaries (9 projects), `quick-release` builds;
verdicts are `verify --tier ground-truth --runs 32`, checked runs in
parentheses. "Before" is the build with stage 1 of the arm-order proposal;
"after" carries this change and the return-variable change as it now stands
(its section 8.4). Each changed function was attributed by a third build
without this change.

- Anchor `0xd1c52`: forced FCS arm `diverged` (7) -> `equivalent` (32);
  control `equivalent` (32) in both.
- Control, before -> after: output changed on 24 functions, 21 of them by this
  change. Of those 21: `diverged` -> `equivalent` 3 (apulse clang-O1 `0xed80`
  (24 -> 32), fceumm clang-O3 `0x666e0` (4 -> 32), fceumm gcc-O1 `0xcdf4d`
  (5 -> 32)); `diverged` (7) -> `inconclusive` (18) 3 (simavr clang-O0);
  `suspect` -> `equivalent` (32) 1 (fceumm clang-O3 `0x8cb30`); the other 14
  keep their verdict (8 `harness`, 3 `unsupported`, 2 `inconclusive`, 1
  `equivalent`). **No `equivalent` -> `diverged`.** The other 3 changes come
  from the return-variable change and keep their verdicts.
- One read: in `0xed80` the parameter `format` of type `pa_sample_format_t`
  (an enum in the library's headers) was typed `uchar *` and is now `uint`;
  the index `(unsigned long long)(unsigned long long)format + 0x11210` lost
  its pointer round trip. The other improvements were not read; they are
  not claimed as quality.
- Tie arm (`FISSION_FCS=1 FISSION_FCS_TIES=1`) against control, 719 functions
  whose output differs: no `equivalent` -> `diverged`; 6 `diverged` ->
  `inconclusive`, 1 -> `equivalent`, 1 -> `suspect`.
- Forced FCS arm against control, 1,260 functions whose output differs: **no
  `equivalent` -> `diverged`** (it had 3, `0x8db0`, `0xbde06`, `0xd1c52`,
  each now fixed by one of the three normalize changes); 426 `equivalent`
  in both, 64 `diverged` in both; 7 `diverged` -> `inconclusive`, 2 ->
  `equivalent`, 2 -> `suspect`, 1 -> `unsupported`, and 1 `inconclusive` ->
  `equivalent`. These moves away from `diverged` are not claimed as
  improvements.
- Tests: `cargo test -p fission-midend-normalize` (1,059 unit + 28),
  `cargo test -p fission-pcode` (1,969), fmt, clippy; the verify gate
  (`scripts/ci/verify_gate.py run` + `check`): no new divergence.
- Negative control: the check disabled, the targeted test fails with
  `uchar *` against `int`.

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

Not shown: the sample set was not run; `verify` was not run on other ISAs.
