# Decompiler Change Proposal: multi-arch ABI slots and partial-register recovery

This bundle accompanies the SLEIGH/architecture promotion work and covers the
midend edits in `fission-pcode`, `fission-midend-core`, and
`fission-midend-normalize`. It is recorded after the fact against the template
in `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md`; unfinished validation is
listed explicitly rather than claimed.

## 1. Baseline Row Anchor

- Binary / function / address: no single FreshBench row was recorded for this
  bundle. The owner-level evidence is the synthetic p-code tests added with the
  change:
  - `spliced_partial_register_preserves_big_and_little_endian_writes`
  - `join_block_untouched_param_read_before_return_write_stays_param`
  - `s390x_cmov_pick_false_arm_preserves_join_addition`
  - `prove_definition_reaches_return_follows_cbranch_past_return_artifact`
  - `abi_state_maps_big_endian_subregister_to_cspec_param_slot`
- Semantic cases passed / total: local unit suites only (see section 5); no
  `verify` ground-truth suite or FreshBench sample/full complete was run for
  this bundle yet.
- Failure category: wrong register-parameter slot for non-x86 cspec targets;
  partial register writes losing the untouched bytes; return-width proof
  skipping a same-block forward branch; cmov arm join rejected by linear
  scalar-SSA cover.

## 2. Owner Proof

- [x] Builder/materialize: `value_recovery.rs`,
  `materialize/register_join.rs`, `materialize/scans.rs`,
  `control/terminator.rs`
- [x] ABI/register model: `fission-pcode/src/midend/abi.rs`,
  `fission-cspec/src/register_model.rs`, `fission-midend-core/src/abi_param.rs`
- [x] Normalize: fingerprint/32-bit register-set handling for RISC-V in
  `fission-midend-normalize`
- Raw p-code side: the input shapes are instruction-local register writes and
  same-block forward branches; the missing facts are cspec parameter slots and
  byte coverage of partial register writes.

Evidence:

```text
s390x: r2l/r3l are 4-byte halves of 8-byte r2/r3; cspec passes r2,r3 in slots
0,1. Before the register-family/register-model change, r2l/r3l did not resolve
to the same ABI family/slot as r2/r3.

Partial register: Copy r1l <- r3l, then 8-byte read of r1. The value is the
untouched entry/live bytes of r1 OR'd with the new low half; predecessor alias
writes conservatively refuse reconstruction.
```

## 3. Generality / Invariant Proof

Generalized rules:

```text
1. A register slice (sub-register) shares its family with the widest enclosing
   register on the same byte range; parameter/return lookup resolves by family
   and byte offset, not by a hardcoded ABI list.
2. Composing a wide read from same-block partial writes is allowed only when
   every written byte slice is disjoint and covered, any untouched bytes come
   from an explicit covering base or the live/entry register, and predecessor
   alias writes are absent.
3. A definition reaches a return through a same-block forward CBranch when the
   branch target op is processed; a Call/CallOther that is the return-target
   artifact does not kill the definition.
4. Same-block cmov arms may join across an instruction-local forward CBranch
   skip when the skipped definition is not read before the join op and only
   overwritten inside the skipped region.
5. RISC-V ABI slots (a0-a7, return a0/a1/sp/ra offsets) live in the shared ABI
   tables, not in per-function rules.
```

ISA-agnostic check:

- [x] Production conditions use CFG/dataflow/register-family facts, not
  function names, addresses, binary paths, or compiler tuples.
- [x] ISA-specific constants live in cspec / CC tables / `abi_param`.
- [x] Synthetic tests state the CFG/dataflow shape.

Comparable coverage:

- Synthetic partial-register big/little-endian tests and cmov join test above.
- Existing s390x / MIPS / RISC-V calling-convention tests in
  `fission-pcode/src/midend/tests/calling_convention.rs`.

## 4. Risk And Ownership Check

- Existing owner: `PreviewBuilder` register/value recovery and
  `AbiState`/`RegisterNamer`.
- Shared analysis: CFG `same_block_forward_branch_target_op_idx`, def-use
  output-use sites, register-family model.
- New helper: `try_lower_spliced_partial_register`,
  `register_alias_written_before_site`, cspec-driven `RegisterModel` families.
- Possible interaction: partial-register splicing and cmov join bypass can
  change HIR for x86-32/x86-64 and imported architectures; regression risk is
  covered by the crate suites but not yet by the verify gate / FreshBench.
- Telemetry impact: none added; no new metric.
- Known cases that must not change: x86/x86-64 existing parameter/return
  naming, memory-derived values, and values with a predecessor alias write must
  fall back to the previous lowering.

## 5. Validation Matrix

- [x] Targeted invariant tests (run locally):
  - `cargo test -p fission-pcode --lib` → 1838 passed, 0 failed, 3 ignored
  - `cargo test -p fission-emulator --lib calling_convention` → 10 passed
  - `cargo test -p fission-emulator --test integration imported_elf_oracles`
    → 19 passed
  - `cargo test -p fission-emulator --test integration riscv_oracles` → 4 passed
  - `cargo test -p fission-cspec` → 110 passed
  - `cargo test -p fission-sleigh --lib runtime::tests` → 80 passed, 2 ignored
- [ ] Crate-level gate: `cargo nextest run -p fission-pcode` (not run as
  nextest; plain `cargo test --lib` run above)
- [ ] Focused benchmark row: not run (no single FreshBench row anchor)
- [ ] Smoke/automation sample: `freshbench sweep run <sample-m1> ...` not run
  (verify gate above is the semantic gate, not a FreshBench similarity run)
- [ ] Whole-corpus M1 similarity claim: none made
- [ ] Boundary audit: run `python3 scripts/audit/nir_boundary_scan.py --root .`
  and the other local audits before merge
- [x] Verify gate: `python3 scripts/ci/verify_gate.py run --cli
  target/debug/fission_cli --out <tmp> --jobs 4` followed by `check`:
  202 functions in 23 fixtures; concrete 40 equivalent / 2 diverged,
  ground_truth 92 equivalent / 10 diverged, symbolic 14 equivalent / 2
  diverged; no new divergence, all baseline entries reproduce.
- [x] Workspace compile and lint: `cargo check --workspace --tests`,
  `cargo clippy --workspace --all-targets --locked -- -D warnings -A
  clippy::style -A clippy::complexity`, `cargo fmt --all --check` all pass.

## 6. AI Review / Prompt Firewall

- [x] No external model prompt was sent for this bundle; the changes and this
  note were produced inside the agent session.
- Synthetic invariant tests are the only validation evidence so far.

## 7. Review Notes

- Production code contains no hardcoded binary/function/address/corpus guards.
- No quality/similarity improvement is claimed from this proposal itself.
- Follow-up required before merge: run the verify gate and a FreshBench sample
  comparison, and remove/justify the remaining opcode-whitelist heuristic in
  `try_lower_spliced_partial_register` if it affects real rows.
