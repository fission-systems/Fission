# Decompiler Change Proposal — Verify dense dispatch through its caller contract

## 1. Baseline Row Anchor

Both remaining Family E entries in [#1549](https://github.com/fission-systems/Fission/issues/1549)
refer to `crates/fission-sleigh/testdata/x64_dense_switch_300.so`, `dispatch`
at `0x67f0`. The checked-in C source declares `void dispatch(unsigned op)`.
Its DWARF subprogram has no `DW_AT_type`, and the unsigned out-of-range
edge goes straight to `pop rbp; ret` without writing RAX.

The [hosted semantic gate](https://github.com/fission-systems/Fission/actions/runs/47284490972)
at `5d0c6e24296454f956f3baf8dea782868704ce02`, using CLI SHA-256
`69a5ecc5091cdf92d9190f4b21e58f03913947bdbe96a1522e74d195fea301b4`,
reproduced both divergences and their sample counts in the table below.
The single-row replay, decompilation and additional emulator controls
used exploratory CLI SHA-256
`97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6`
(source revision unrecorded) and fixture SHA-256
`6e1c7a61c62ea62ce03d17d3e04bb93480cbbf6237cb72655f8a51fb3c3da5a8`.
Run `verify <fixture> --addr 0x67f0 --tier concrete --json` and repeat
with `--tier ground-truth` from the repository root.

| Tier | Measured result | Witness |
| --- | --- | --- |
| Concrete | Diverged, 0/7 value comparisons, 4 asymmetric and 3 symmetric evaluation errors | For `-1`, `-2`, `INT_MIN`, and `INT_MAX`, only PreHIR reports an unbound variable. |
| Ground truth | Diverged, 3/256 planned comparisons, 5 attempted | With raw input `0xffffffff`, the emulator and PreHIR both report `-1` but HIR reports no value. With raw input `1463381064`, the emulator and PreHIR both report `3774204814552364085` but HIR reports no value. The other two attempts stop at an undecoded machine address. |

Both E entries remain in the current main baseline. The exact source merge
for #1916 is `8235603bf8384ae3ca21977a4499beef68e8cf4c`; its
[`verify-gate / Semantic verification` check passed](https://github.com/fission-systems/Fission/actions/runs/47577903947/job/145855884596)
after the V1–V3 changes. A source diff from that merge to current main
(`ed17feb`) shows no later changes under `fission-dir`, `fission-decompiler`,
`fission-pcode`, `fission-midend-*`, or `fission-emulator`; the later contract
change is outside the verifier path. The counts above remain historical
per-row measurements at `5d0c6e2`; this proposal does not claim new
per-row denominators.

Seed `7743216498942505843`. These are sampled discrepancies. The
out-of-range RAX bits are not results of the source function. This
observation also leaves in-range call effects unverified.

## 2. Owner Proof

The raw p-code and disassembly have an unsigned range test against 299,
a signed-offset table lookup and indirect jump, and a distinct default
return. The printed switch has 299 numeric labels and a default arm calling
`f0`; the outer guard's else arm is a bare return. The existing
`a_range_checked_table_longer_than_256_entries_keeps_every_case` CLI test
checks label recovery. It does not exercise the default path's return
contract or compare selected callees with the machine.

- **Return meaning** — The first visible incorrect value is in PreHIR.
  Its outer else arm returns a declared but unwritten `rax`. The
  `fission-pcode` builder derives the signature from lowered return
  statements, and `midend/orchestrate.rs` captures PreHIR before applying
  function hints. The `void` hint in `builder/type_hints.rs` subsequently
  calls `drop_return_values`, which changes the printed default exit to
  a bare return. That pass does not recurse into switch arms, where HIR
  continues to emit `return fN()`. The same hint leaves the typed return
  field unchanged. Only the observed `void` signature, rather than an
  arbitrary missing value, justifies discarding the return carrier.
- **Observation contract** — `fission-dir/src/decompile.rs` deliberately
  supplies raw PreHIR and typed `printed_hir`. There is no distinct
  `NirType` for a proved absence of a result. The ground-truth runner in
  `ground_truth.rs` uses known tree types or a present evaluated value to
  enable machine return comparison. On this path the difference in
  result presence is real in the trees, while the hardware word itself
  is outside the caller's result contract.
- **Machine path coverage** — `fission-dir/src/call_sites.rs` independently
  decodes machine control flow and restricts the emulator to those
  instruction starts. A successful partial decode can end at the
  indirect jump without its destinations. The 20,000-instruction cap
  in this path is separate from the decompiler's 512-instruction budget.
  The first observed gap is an in-function jump-table target, before the
  external tail-transfer site can be checked. With `call <fixture> --addr
  0x67f0 --arg <n> --stub-calls 0xa5 --max-inst 200 --json`, arguments
  0, 1, 255, 256 and 299 stop at `0x6812`, `0x6818`, `0x6ae8`,
  `0x6a22`, and `0x6bd2` respectively. Inputs 300 and `0xffffffff`
  reach the return sentinel with zero calls and the harness's raw
  return word `0x0`. These controls execute only in Fission's emulator.

## 3. Generality / Invariant Proof

Use one provenance-bearing, typed function-entry and result contract for
both trees and machine observations. An authoritative void prototype
permits discarding a return carrier after preserving all effects needed
to evaluate its expression, including tail calls. An unknown prototype
does not justify discarding a return or resolving an apparent unbound
read. Keep return presence and actual termination as distinct facts.
This shares the boundary proposed for Family D, including the requirement
for independent evidence before reconciling the two signatures.

Independently recover in-function successors from the bounded machine
dispatch, using raw p-code, mapped table bytes and verified instruction
boundaries. Follow only proven targets and classify resulting tail
transfers on the machine side. Keep unresolved targets and out-of-window
execution visible in verification denominators. Neither the printed
switch nor its recovered call list can serve as the machine oracle.

Both rules apply across ISAs. The ABI describes observability of the
return storage, and the machine decoder supplies addressing, instruction
state and endianness. An existing PIE-relative switch with integer
results provides a control. A smaller void dispatcher with a memory
effect and an imported tail call would isolate the two contracts in
regression tests. Cross-ISA parity has not been measured.

## 4. Risk And Ownership Check

Reuse existing debug-prototype facts and the existing call observation
surface. The design decision is how to carry a proved void result
without conflating it with unknown type evidence, and when to apply the
same effect-preserving return normalization to each tree. Using the
printed spelling alone would give printer metadata authority over the
machine observation.

Reuse machine-derived table recovery only if its completeness and target
provenance are exposed to the harness. The harness cannot copy targets
or tail transfers from HIR, since a missing or wrong arm is precisely
what the comparison must detect. Extending only the return contract
could turn the current row into partial evidence while leaving every
selected callee unchecked.

## 5. Validation Matrix

- [ ] Type/builder regression. Proved void default and switch exits keep
  call order and observable memory effects, while a proven value-returning
  control retains its result. Exercise switch, loop and nested statements.
- [ ] Machine-grounded coverage. Run selector 0, 1, 255, 256, 299, 300 and
  `UINT_MAX`. Require correct in-range stub site/target and no call on the
  two default inputs. Include an unresolved-target or truncated-table
  control that stays explicitly unverified.
- [ ] Negative controls. Drop an effect, change a selected call, and
  change an integer-returning branch. Each mutation must still diverge
  on an independently checked input. Remove each implementation fix
  and verify its targeted regression fails for the stated reason.
- [ ] Run nextest on each touched crate, plus format, clippy and
  `cargo check -p fission-pcode -p fission-decompiler`.
- [ ] Record separate exact-commit binaries and hashes, rerun both E
  entries, run gate/check/delta, inspect changed verdicts with checked
  denominators and rerun the 13-fixture mutation cohort. Remove either
  baseline entry only when the original failure is resolved with
  applicable path and effect coverage.

## 6. AI Review / Prompt Firewall

No external model or reference decompiler was used.
