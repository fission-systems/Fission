# P-code+ P0-1D: Symbolic / abstract capability audit

P-code+ P0-1D maps the statically referenced UserOp rows from P0-1B to the
existing symbolic, concolic, abstract-interpretation, NIR/HIR lowering,
raw P-code optimizer, NIR/HIR normalization optimizer, DIR, and solver owners.
It is an audit tool only: it adds no IR, registry, crate, solver encoding, or
production backend behavior. Concrete backend capability from P0-1C is not read
or inherited; every backend is classified independently from its own source
path and records its own implementation status, verification status, mechanism,
and source evidence.

The input is the P0-1B CALLOTHER reference report (schema version 1, produced
by `callother_reference_audit` at P0-1B revision
`eb52eb4ad0127567d0b488244639f889ca2d0604`). The input is validated against
the current embedded manifest, packaged `.sla` tables, and intrinsic registry
using the same integrity standard as P0-1C, including table content
verification (`52,752` table IDs/rows verified, `0` missing rows, `0`
ID/name/registration mismatches, `50` typed-declaration rows verified with `0`
mismatches, `0` duplicate keys, `0` table errors, `0` unresolved CALLOTHER
operands). ConstructTpl static-reference membership/counts remain within the
P0-1B artifact trust boundary identified by `input_revision` and
`input_report_digest`; P0-1D validates row/summary consistency but does not
re-extract templates.

## Backends surveyed

| Backend | Owner / evidence | What the audit records |
| --- | --- | --- |
| Symbolic execution | `fission-emulator/src/interp.rs`, `shadow_ops.rs`, `pcode/eval.rs`, `core.rs` | CallOther expression conversion, output shadow effect, concrete dispatch path, special vector/x87/trap behavior |
| Concolic execution | `fission-emulator/src/interp.rs`, `shadow_ops.rs`, `concolic.rs`; `fission-sym/src/manager.rs`, `state.rs` | Concrete result symbolic propagation, path-constraint behavior, `ConcolicPathState` snapshot coverage |
| Abstract interpretation | `fission-midend-prehir/src/vsa/transfer.rs`, `solver.rs`; `fission-pcode/src/midend/vsa/mod.rs`; P-code `known_bits`/`cond_const` | Value/range, state/effect transfer, conservative top/havoc behavior |
| NIR/HIR lowering | `fission-pcode/src/midend/builder/expr/call.rs`, `materialize/mod.rs`, `cfg.rs`, `orchestrate.rs`; `fission-midend-prehir/src/ir/convert.rs` | Opaque call structure, conditional structural marker elision, cspec empty-fixup candidate prepass, NEON fused lowering |
| Raw P-code optimizer | `fission-decompiler/src/rendering/render.rs`; `fission-pcode-ir/src/pcode/optimizer/...` | Barrier/removal behavior on raw lifted P-code before the NIR/HIR builder stage |
| NIR/HIR normalization optimizer | `fission-pcode/src/midend/orchestrate.rs`; `fission-midend-normalize/src/...`; `fission-midend-structuring/src/guarded_tail/pure_hir.rs` | Side-effect/purity handling and hoisting/removal policy after NIR/HIR lowering |
| DIR | `fission-dir/src/lower_sym/...`, `symbolic/...`, `eval/interpreter.rs`, `formal/expr.rs`, `emu_driver.rs`, `ground_truth.rs` | Opaque call events, refusal paths, unknown/unsupported verification propagation |
| Solver | `fission-solver/src/ast.rs`, `solver.rs`, `lib.rs` | Whether intrinsic semantics has a constraint lowering and whether a new solver node would be required |

### Pipeline stage order

The audit records the production stage order explicitly rather than conflating
raw P-code optimization with NIR/HIR normalization:

1. **Raw P-code optimizer** — `render_nir_request` in
   `crates/fission-decompiler/src/rendering/render.rs` parses lifted P-code,
   builds the optimizer through `optimizer_for_request`, and runs
   `PcodeOptimizer::optimize` before entering the NIR renderer. Production
   `production_intrinsic_capabilities()` has no `Verified` entries, so no
   intrinsic registry is attached. Cspec empty-fixup stripping and builder
   CallOther lowering have not happened yet at this stage.
2. **NIR/HIR lowering** — `render_mlil_preview_with_binary_and_context_output`
   / `orchestrate.rs` runs `without_callother_noops`, then
   `fold_abi_proven_local_branches`, landing-pad/CFG preparation,
   `PreviewBuilder::build_hir` / `lower_callother`, and materializer structural
   marker handling.
3. **NIR/HIR normalization optimizer** — after `build_hir`, the same path runs
   `normalize_hir_function_with_context_and_facts`, structuring, and
   `prehir_stmts_to_hir_stmts`. Normalization side-effect/purity checks treat
   non-intrinsic calls conservatively; they are a distinct stage from the raw
   P-code optimizer.

Per-row output has one compact record per backend:

- `implementation_status`: `full`, `partial`, `unsupported`,
  `architectural_trap`, or `unknown`. `full` means the backend independently
  models the UserOp semantics completely in its domain and is not claimed for
  any row. `partial` means structural preservation, barrier, obligation, or
  propagation exists but not complete UserOp semantics. `unsupported` means no
  semantic model exists (conservative top, cleared shadow, refusal, or no
  intrinsic node). `architectural_trap` records an explicit trap path before
  semantic dispatch.
- `verification_status`: always `unverified` in this audit. No runtime or
  independent oracle verification is claimed; `runtime_observed` is null on
  every row and `oracle_verified_rows` is 0.
- `semantic_handler_present`: whether a backend-specific semantic handler or
  transfer exists. It is `false` on every row in this audit; an architectural
  trap is an early error path, not a semantic handler.
- `mechanism_present`: whether a backend mechanism applies at all. It is
  `true` for the generic top/cleared-shadow/refusal/opaque-call mechanisms;
  solver has no intrinsic node mechanism and is `false`.
- `mechanism`: key into `backend_catalog.<backend>.mechanisms`, where the
  description, conditions, limitations, and source evidence live.
- `concrete_capability_inherited`: `false` on every row. The audit does not
  read or map the P0-1C concrete capability result.

## Run

From a clean tracked checkout, after generating a P0-1B report:

```sh
cargo run --locked -p fission-dir --example \
  symbolic_abstract_capability_audit -- \
  --references /path/to/callother_refs.json \
  --output /path/to/p0_1d_capabilities.json
```

Without `--output`, the JSON report is written to stdout. `--language` takes an
exact canonical Language ID and may be repeated. Resource-root overrides
(`FISSION_SLEIGH_SPEC_DIR`, `FISSION_RESOURCE_ROOT`) are refused for a canonical
audit, and the tool refuses a dirty tracked tree and records its HEAD revision
as `audit_revision`.

The tool parses embedded `.cspec` files for empty `<callotherfixup>` bodies to
discover a global cspec-noop candidate name set: `280` cspec files parsed and
`0` unparsed; empty fixup names discovered are `bank_ram`,
`getFieldCallOther`, `getStaticCallOther`, `invokedynamicCallOther`,
`invokeinterfaceCallOther`, `invokespecialCallOther`, `invokestaticCallOther`,
`invokevirtualCallOther`, `ldc2_wCallOther`, `ldcCallOther`,
`ldc_wCallOther`, `moveRangeToIV`, `multianewarrayCallOther`,
`putFieldCallOther`, `putStaticCallOther`, and `x87CheckPending`.

The `33` rows whose UserOp name is in that global set are **candidate rows
only, not confirmed-eliminated rows**. The report records
`cspec_empty_fixup_candidate_group` with `row_count: 33`,
`confirmed_eliminated_rows: 0`, and the required application criteria:
`processor`, `language_id`, `compiler_specification`, `userop_identity`, and
`operand_output_shape`. Processor, language ID, and UserOp identity are
available in the P0-1B row key; compiler specification and operand/output shape
are unresolved from the static row. No per-site stripping claim is made.

## All-language baseline (audit revision `4740c95e4`)

Input: P0-1B report at `eb52eb4ad`, SHA-256
`91d0070fde505fe96b3fcebd2d34137075839704f92e4534a2665bd1cd1069ae`,
scope `all_canonical_languages`, 52,752 rows, 49,115 statically referenced
rows classified. Report schema version is `2` (raw P-code optimizer and NIR/HIR
normalization optimizer are separate backends). The full output is about
126 MB and is intentionally not checked in; regenerate it with the command
above.

### Implementation status by backend

| Backend | full | partial | unsupported | architectural_trap | unknown | unverified |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Symbolic execution | 0 | 0 | 49,109 | 6 | 0 | 49,115 |
| Concolic execution | 0 | 0 | 49,109 | 6 | 0 | 49,115 |
| Abstract interpretation (PreHIR VSA) | 0 | 0 | 49,115 | 0 | 0 | 49,115 |
| NIR/HIR lowering | 0 | 49,115 | 0 | 0 | 0 | 49,115 |
| Raw P-code optimizer | 0 | 49,115 | 0 | 0 | 0 | 49,115 |
| NIR/HIR normalization optimizer | 0 | 49,115 | 0 | 0 | 0 | 49,115 |
| DIR | 0 | 49,115 | 0 | 0 | 0 | 49,115 |
| Solver | 0 | 0 | 49,115 | 0 | 0 | 49,115 |

- `semantic_handler_present_rows` is `0` for every backend. `runtime_observed`
  is null on all 49,115 rows; `oracle_verified_rows` and
  `concrete_capability_inherited` rows are `0`.
- `mechanism_present_rows` is `49,115` for every backend except solver, which
  is `0` because there is no intrinsic constraint node.

### Mechanism counts

| Backend | Mechanism | Rows |
| --- | --- | ---: |
| Symbolic / concolic | `callother_concrete_dispatch_only` | 46,242 |
| Symbolic / concolic | `vector_userop_concrete_only` | 2,861 |
| Symbolic / concolic | `interpreter_x87_pending_concrete_check` | 6 |
| Symbolic | `interpreter_trap_before_dispatch` | 6 |
| Concolic | `interpreter_trap_before_path_constraint` | 6 |
| Abstract | `prehir_call_top` | 49,115 |
| NIR/HIR lowering | `opaque_call_or_structural_elision` | 49,072 |
| NIR/HIR lowering | `opaque_call_or_cspec_fixup_candidate_elision` (candidate group) | 33 |
| NIR/HIR lowering | `neon_fpmul_binary_lowering` | 10 |
| Raw P-code optimizer | `conservative_opaque_barrier` | 49,115 |
| NIR/HIR normalization optimizer | `call_side_effect_barrier` | 49,072 |
| NIR/HIR normalization optimizer | `prepass_absence_or_call_side_effect_barrier` (candidate group) | 33 |
| NIR/HIR normalization optimizer | `binary_or_call_side_effect_barrier` | 10 |
| DIR | `opaque_call_event_and_concrete_refusal` | 49,072 |
| DIR | `opaque_call_event_or_cspec_fixup_candidate_absence` (candidate group) | 33 |
| DIR | `binary_or_opaque_call_event` | 10 |
| Solver | `no_intrinsic_constraint_node` | 49,115 |

### Initial observations

- **Symbolic CALLOTHER conversion is absent for every UserOp.**
  `Emulator::call_other` runs concrete dispatch from `StepResult::CallOther`,
  but `apply_symbolic_shadow_to_op` has no `CallOther` arm; its default arm
  clears the output shadow (when an output exists), and concrete dispatch
  writes the concrete result. No `SymExpr` is built from symbolic inputs.
  46,242 generic rows, 2,861 vector rows (`answer_vector_userop_checked`;
  packed VEX FP explicitly refuses Symbolic mode, others run concretely), and 6
  `x87CheckPending` rows (concrete `FPUStatusWord` read) are `unsupported`.
  6 `invalidInstructionException` rows are `architectural_trap`, not
  unsupported value semantics.
- **Concolic execution inherits the same gap, not a UserOp model.**
  `SimulationManager` enables the emulator's Symbolic shadow and forks only on
  CBranch `condition_node` events. Concrete dispatch results and cleared
  output shadows mean a symbolic input reaching a UserOp is concretized and a
  later branch lacks a symbolic constraint. `ConcolicPathState` captures
  `MachineState` per-byte shadows and `GuestRuntimeState` (including
  `callother_result`), but `fission-sym/src` has no CallOther/userop handler;
  all non-trap rows are `unsupported`. Six trap rows end as error/deadended
  paths without a symbolic branch constraint (`architectural_trap`).
- **Abstract interpretation has no UserOp transfer.**
  PreHIR VSA `eval_expr` maps `PreHirExpr::Call` to `CircleRange::top(64)` in
  its catch-all arm; `propagate_stmt` joins top into call-result assignments.
  There is no identity-, range-, effect-, or trap-aware transfer for any
  UserOp row; all 49,115 rows are `unsupported` with mechanism
  `prehir_call_top`. P-code `known_bits` returns an empty/default environment
  for unknown `CallOther` (except explicitly configured no-op indices) and
  `cond_const` clears tracked bytes; `cond_const` is a research prototype not
  wired into production. Conservative top is sound only as an unknown
  over-approximation, not an implemented UserOp semantics.
- **NIR/HIR preserves call structure conditionally, not typed UserOp
  semantics.** `lower_callother` emits `PreHirExpr::Call` with target equal to
  the UserOp name (or `__pcodeop_<id>`/`__pcodeop_unknown` when unresolved),
  lowered arguments, and a width-derived result type (or packed FP vector type
  for matching x86 VEX geometry); `prehir_expr_to_hir_expr` preserves this
  Call. No intrinsic declaration/effect contract is attached, and
  `CallOrigin` is `None` for CallOther. 49,072 generic rows use
  `opaque_call_or_structural_elision`: materializer helpers
  `callother_is_same_instruction_call_marker` and
  `callother_is_guarded_trap_marker` can elide matching no-output structural
  markers, so structure preservation is conditional per site. 33 candidate
  rows use `opaque_call_or_cspec_fixup_candidate_elision`: the global cspec
  empty-fixup candidate name set can cause early `without_callother_noops`
  cleanup of a matching no-output op when the resolved cspec declares it, but
  no row is confirmed stripped because compiler spec and output shape are
  unresolved. 10 `NEON_fpmuladd`/`NEON_fpmulsub` rows use
  `neon_fpmul_binary_lowering` (Mul followed by Add/Sub only when three args
  and output size 2/4/8 match, otherwise opaque call). All NIR/HIR rows are
  `partial`.
- **Raw P-code optimization and NIR/HIR normalization are distinct stages.**
  The raw P-code optimizer runs first in `render_nir_request` on lifted
  P-code, before cspec no-op stripping, builder CallOther lowering, and NIR/HIR
  normalization. With production capabilities having no `Verified` entries,
  the intrinsic registry is not attached, DCE/CSE/copy-propagation/
  subvariable-flow decisions keep every `CallOther` as a conservative barrier,
  and all 49,115 rows share `conservative_opaque_barrier`; intrinsic-aware DCE
  exists only for a `Verified` pure-proof registry and is inactive in
  production. The separate NIR/HIR normalization optimizer runs after
  `build_hir` and `normalize_hir_function_with_context_and_facts`: non-intrinsic
  Calls (including opaque UserOp Calls) are classified side-effecting/non-pure
  by cleanup/LICM/SCCP/pruning, giving `call_side_effect_barrier` for 49,072
  rows; the candidate and NEON rows are separately recorded as conditional
  prepass-absence/binary paths. No UserOp semantic contract is consulted in
  either stage.
- **DIR propagates unknown/unsupported states but does not model UserOps.**
  Symbolic lowering treats a generic non-intrinsic Call as an opaque
  `SymbolicCall` event with a shared unconstrained 64-bit return value; a
  PreHIR/HIR call-sequence agreement obligation is checked, and a solver
  Counterexample with `makes_calls` stays Inconclusive. The concrete HIR
  interpreter models only the four pure flag intrinsics (`__carry`,
  `__scarry`, `__sborrow`, `__popcount`) and refuses other calls; CallOther
  has `origin: None`, so it has no machine call instruction. Formal p-code
  export rejects `CallOther` as Unsupported. Concrete ground truth merges
  `unhandled_userops`, `hle_misses`, and `unknown_syscalls` into unanswered
  counts and treats reached runs as non-verdicts. The 33 cspec-candidate rows
  only note possible prepass absence; no row is confirmed stripped. These are
  propagation and refusal paths (`partial`), not UserOp semantics.
- **Solver has no intrinsic constraint lowering; a new solver AST/IR node is
  not required for expressible semantics.** `SymExpr` provides
  BitVector/FloatingPoint/Array expressions and solver theories but has no
  CallOther/UserOp/intrinsic node and no `IntrinsicDeclaration`-to-constraint
  lowering API. All 49,115 rows are currently `unsupported` with
  `mechanism_present: false`. The report records
  `new_solver_ast_node_required_for_expressible_semantics: false` and
  `existing_bitvector_float_array_ast_sufficient_for_expressible_semantics:
  true`; what is absent is a shared semantic definition plus per-backend
  lowering contract (P0-3), not a new solver AST node for operations expressible
  in those existing sorts. No solver encoding or registry is created here.

## Limitations and next stages

- This audit is static source/interface mapping; it does not execute guest
  code, add runtime observations, or claim independent oracle evidence. All
  backend/row pairs remain `verification_status = unverified`; P0-1E is still
  pending.
- Concrete P0-1C capability is deliberately disconnected: a concrete handler
  existing for a UserOp never promotes symbolic, concolic, abstract, optimizer,
  DIR, or solver status in this report.
- Static P0-1B rows do not resolve per-site operand widths/shapes, resolved
  compiler specification/cspec identity, or constructor decision-tree
  reachability. The NIR/HIR, optimizer, and DIR special mechanisms are
  therefore `partial` with explicit limitations; the 33 cspec rows are a
  candidate group with 0 confirmed eliminations.
- No IR, registry, solver encoding, or production behavior is introduced; the
  audit documents existing gaps, stage ordering, and safe conservative paths.

## Validation

Run on audit revision `4740c95e4`:

```sh
cargo fmt --all --check
cargo test --locked -p fission-dir --example symbolic_abstract_capability_audit
cargo clippy --locked -p fission-dir --example symbolic_abstract_capability_audit -- \
  -D warnings -A clippy::style -A clippy::complexity
cargo run --locked -p fission-dir --example \
  symbolic_abstract_capability_audit -- \
  --references /tmp/callother_refs.json \
  --output /tmp/p0_1d_capabilities.json
```

Results: formatting check passed; 7 example unit tests passed; clippy passed
with warnings denied; the full audit completed at revision `4740c95e4` against
the P0-1B report at `eb52eb4ad` (49,115 referenced rows, 126 MB output,
schema version 2). Input integrity validation verified all 449 language
mappings, 436 extracted SLA fingerprints, 52,752 table IDs/rows and 50
typed-declaration rows against current tables/registries, with 0 missing rows,
0 name/registration mismatches, 0 typed-declaration mismatches, 0 duplicate
keys, and 0 table errors. The bounded `--language x86:LE:64:default` smoke run
classified 1,694 referenced rows from 1,715 input rows: symbolic and concolic
each had `unsupported` 1,693 and `architectural_trap` 1 (1,249 generic calls,
443 vector rows, 1 x87 check, 1 trap); abstract `unsupported` 1,694; NIR/HIR
lowering `partial` 1,694 (1,693 `opaque_call_or_structural_elision` + 1 cspec
candidate); raw P-code optimizer `partial` 1,694 (`conservative_opaque_barrier`
1,694); NIR/HIR normalization optimizer `partial` 1,694 (1,693
`call_side_effect_barrier` + 1 candidate prepass path); DIR `partial` 1,694
(1,693 generic + 1 candidate path); solver `unsupported` 1,694. Full-workspace
nextest/doctest and FreshBench sweeps were not run for this audit-only change.
