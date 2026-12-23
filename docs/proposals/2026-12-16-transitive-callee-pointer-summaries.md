# Decompiler Change Proposal: callee pointer summaries see through one more call level

Recorded after the implementation, against `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md`.
Measured on a local x86-64 gcc O0/O2 slice of M1 (not the whole corpus), with a
type scorer written for this change; what that does and does not show is in
sections 5 and 6.

## 1. Baseline Row Anchor

- Binary / function: `gcc-O0/mbuesch__razer/_fbbuild__razerd__razerd`, caller
  `sub_405908` (the stripped binary), callee `sub_403489`.
- Current output: `long long sub_405908(unsigned long long param_1, ...)`. The
  callee decompiled on its own is `void sub_403489(uint * param_1, uint param_2)`;
  it hands `param_1` to `sub_4033bb`, which dereferences it.
- Diagnostic (`FISSION_PREVIEW_DIAG=1`):
  `[CALLEE-TYPE-DIAG] target=sub_403489 ... pointer_pointees=[None, None]`.
- Sweep baseline: 2,597 functions (40 per binary, `selection_key` order), 5,709
  parameter slots, DWARF from the unstripped binary as ground truth:

  | verdict | slots | share |
  |---|---:|---:|
  | pointer printed as an integer (`ptr_as_scalar`) | 1,340 | 23.5% |
  | pointer, wrong pointee (`ptr_pointee_wrong`) | 1,376 | 24.1% |
  | pointer, same pointee class (`ptr_ok`) | 735 | 12.9% |

  1,263 of the 1,340 integer-printed pointers were classified by how the
  parameter is used: 25% are only passed to a call, 33% only copied. Of 220
  sampled call-argument slots, 170 had a callee in the same binary and 72 of
  those declare a pointer at that position when decompiled alone.

## 2. Owner Proof

- [ ] SLEIGH/raw p-code · [ ] Builder/materialize · [ ] Normalize · [ ] Structuring
- [x] Type/data recovery: callee prototype facts, `fission-decompiler/src/facts/facts.rs`
- [ ] Printer · [ ] Benchmark/automation

`build_preview_callee_summaries_uncached` types a callee's parameters by building
its raw HIR against the context's call summaries. The context holds summaries
only for the *top-level function's* direct callees, so a callee that proves its
parameter is a pointer only through its own callee gets no pointer fact. The
consumer (`callsite_type_prop`) and the transport (`param_pointer_pointees`)
already exist and are correct; the fact is never produced.

## 3. Generality / Invariant Proof

```text
A callee's parameter summary is computed from the summaries of that callee's own
direct callees, to a bounded depth. A pointer fact therefore flows from the
dereferencing function up through wrappers that only pass the argument on.
A callee with more than 8 direct internal callees is not looked through (it is
rarely a wrapper, and its fan-out is where the cost is). Call cycles are cut
where they close; the levels below a direct callee are
scratch for that callee's preview and are removed from the context afterwards.
```

No function name, address, binary or compiler branch. Nothing here is ISA
specific: it works on the call graph and on `NirCallPrototypeSummary`.

- Similar shape 1: `sub_405908 -> sub_403489 -> sub_4033bb` (razerd, O0).
- Similar shape 2: `top -> mid -> leaf` in `fixtures/callee_pointer_chain.c`.
- Measured recurrence: 67 functions changed in 29 binaries across 14 of the 19
  projects of the slice (O0 and O2).
- Synthetic invariant tests: `callee_summary_sees_the_pointer_its_callee_hands_the_argument_to`
  and `callee_summaries_of_inner_levels_do_not_leak_into_the_caller_context`.

## 4. Risk And Ownership Check

- Existing owner: `refine_nir_type_context_with_callee_effect_summaries` and the
  callee-summary single-flight cache, extended rather than a new pass.
- Shared substrate: type constraint / call-prototype fact.
- Dependency added: none between crates.
- Determinism: the summary cache key already hashes the callee's own callees'
  prototype summaries, so a callee whose inner summaries differ gets its own entry.
  The inner summaries are removed from the context after each callee, so a
  top-level function's context does not depend on decompile order (test above).
- Cost: see section 5. Bounded by the depth (2) and by the fan-out limit (8).
- Not changed: the `void*`/numeric-width admission rules of the earlier callee
  prototype work.

## 5. Validation Matrix

| check | result |
|---|---|
| `cargo nextest run -p fission-decompiler` | 194 / 194 passed |
| `cargo clippy -p fission-decompiler -D warnings` | clean |
| `cargo fmt --all --check` | clean |
| `cargo check -p fission-pcode -p fission-cli` | clean |
| pass-gate lint, owner boundaries | pass |
| Test fails without the fix | `callee_summary_sees_...`: `[None]` instead of `[Some(Int 32)]` with depth 0 |
| Leak test fails without the restore | confirmed by removing the restore call |
| `verify_gate.py` base vs head over the manifest | no per-function change across 718 tier results |
| `fission_cli verify --tier all` on the 67 changed M1 functions, base vs head | no verdict changed in any tier (ground-truth: 10 equivalent, 7 diverged, 2 suspect, 44 inconclusive, 4 unsupported in both) |

Before / after on the sweep (same 2,597 functions, same scorer):

| verdict | before | after | change |
|---|---:|---:|---:|
| `ptr_as_scalar` | 1,340 | 1,301 | -39 |
| `ptr_ok` | 735 | 741 | +6 |
| `ptr_pointee_wrong` | 1,376 | 1,409 | +33 |

39 slots move from an integer to a pointer, none the other way; no return type
changes. Only 6 of the 39 land on the right pointee class. The other 33 become a
pointer to the wrong element type (for example `uint *` where DWARF says a
struct pointer), which is closer but not matching. The 3 `void_mismatch ->
scalar_as_ptr` rows are the scorer reading an optimised clone whose DWARF type
sits on an abstract origin as `void`; they are not regressions.

How the limits were chosen (same sweep; CPU is user time of the 4-parallel run,
base 7:01 to 7:13, noise about +-5%):

| setting | slots moved | CPU | wall |
|---|---:|---:|---:|
| no limit, depth 2 (first version) | 45 | 8:09 to 9:19 | 2:21 to 2:40 |
| no limit, depth 1 | 39 | 8:40 to 9:00 | 2:32 to 2:35 |
| fan-out <= 8, depth 2 (this change) | 39 | 7:15 to 7:36 | 2:08 to 2:12 |
| fan-out <= 4, depth 2 | 34 | 6:54 | 2:04 |
| fan-out <= 2, depth 2 | 23 | 6:23 | 1:57 |

Whole-binary runs (`decomp --all`, 400 and 800 functions) were within 0 to 3% CPU
before the limit was added.

## 6. What this does not show

- Not the whole M1 corpus and not FreshBench's scorer (which scores control-flow
  graphs, not types). The sweep covers x86-64 gcc at O0 and O2 only.
- `verify` could decide 17 of the 67 functions (10 equivalent, 7 diverged) in the
  ground-truth tier; the rest are inconclusive, suspect or unsupported there, so
  "no verdict moved" is thin for the other 50.
- About 2.5% of the 5,709 slots can move through this mechanism by the estimate
  in section 1; 39 did. Most of the integer-printed pointers (copied parameters,
  stack-slot reloads) are a different owner and unchanged.

## 7. AI Review / Prompt Firewall

No external model was consulted.
