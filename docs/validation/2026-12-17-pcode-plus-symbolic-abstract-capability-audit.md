# P-code+ P0-1D: Symbolic / abstract capability audit

P-code+ P0-1D maps the statically referenced UserOp rows from P0-1B to the
existing symbolic, concolic, abstract-interpretation, NIR/HIR, optimizer, DIR,
and solver owners. It is an audit tool only: it adds no IR, registry, crate,
solver encoding, or production backend behavior. Concrete backend capability
from P0-1C is not read or inherited; every backend is classified independently
from its own source path and records its own implementation status,
verification status, and mechanism.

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
| NIR/HIR | `fission-pcode/src/midend/builder/expr/call.rs`, `materialize/mod.rs`, `cfg.rs`, `orchestrate.rs`; `fission-midend-prehir/src/ir/convert.rs` | Opaque call preservation, cspec empty-fixup stripping, NEON fused lowering, preserved target/args/type |
| Optimizer | `fission-pcode-ir/src/pcode/optimizer/...`; `fission-decompiler/src/rendering/render.rs`; `fission-midend-normalize/src/...` | Opaque elimination/reordering safety, barrier behavior, verified-registry activation |
| DIR | `fission-dir/src/lower_sym/...`, `symbolic/...`, `eval/interpreter.rs`, `formal/expr.rs`, `emu_driver.rs`, `ground_truth.rs` | Opaque call events, refusal paths, unknown/unsupported verification propagation |
| Solver | `fission-solver/src/ast.rs`, `solver.rs`, `lib.rs` | Whether intrinsic semantics has a constraint representation/lowering |

Per-row output has one compact record per backend:

- `implementation_status`: `full`, `partial`, `unsupported`,
  `architectural_trap`, or `unknown`. Here `full` means the backend
  independently models the UserOp semantics completely in its domain and is
  not claimed for any row. `partial` means structural preservation, barrier,
  obligation, or propagation exists but not complete UserOp semantics.
  `unsupported` means no semantic model exists (conservative top, cleared
  shadow, refusal, or no intrinsic node). `architectural_trap` records an
  explicit trap path before semantic dispatch.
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
classify the cspec-noop caveat: `280` cspec files parsed and `0` unparsed;
empty fixup names discovered are `bank_ram`, `getFieldCallOther`,
`getStaticCallOther`, `invokedynamicCallOther`, `invokeinterfaceCallOther`,
`invokespecialCallOther`, `invokestaticCallOther`, `invokevirtualCallOther`,
`ldc2_wCallOther`, `ldcCallOther`, `ldc_wCallOther`, `moveRangeToIV`,
`multianewarrayCallOther`, `putFieldCallOther`, `putStaticCallOther`, and
`x87CheckPending`. Per-language cspec resolution is not part of the static
P0-1B row key, so this caveat is recorded without claiming per-site stripping.

## All-language baseline (audit revision `d60291548`)

Input: P0-1B report at `eb52eb4ad`, SHA-256
`91d0070fde505fe96b3fcebd2d34137075839704f92e4534a2665bd1cd1069ae`,
scope `all_canonical_languages`, 52,752 rows, 49,115 statically referenced
rows classified. The full output is about 112 MB and is intentionally not
checked in; regenerate it with the command above.

### Implementation status by backend

| Backend | full | partial | unsupported | architectural_trap | unknown | unverified |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Symbolic execution | 0 | 0 | 49,109 | 6 | 0 | 49,115 |
| Concolic execution | 0 | 0 | 49,109 | 6 | 0 | 49,115 |
| Abstract interpretation (PreHIR VSA) | 0 | 0 | 49,115 | 0 | 0 | 49,115 |
| NIR/HIR preservation | 0 | 49,115 | 0 | 0 | 0 | 49,115 |
| Optimizer | 0 | 49,115 | 0 | 0 | 0 | 49,115 |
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
| NIR/HIR | `opaque_call_preserved` | 49,072 |
| NIR/HIR | `opaque_call_with_cspec_noop_strip` | 33 |
| NIR/HIR | `neon_fpmul_binary_lowering` | 10 |
| Optimizer | `conservative_opaque_barrier` | 49,072 |
| Optimizer | `prepass_strip_or_opaque_barrier` | 33 |
| Optimizer | `binary_or_opaque_barrier` | 10 |
| DIR | `opaque_call_event_and_concrete_refusal` | 49,072 |
| DIR | `opaque_call_event_or_cspec_prepass_strip` | 33 |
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
- **NIR/HIR preserves opaque call structure, not typed UserOp semantics.**
  `lower_callother` emits `PreHirExpr::Call` with target equal to the UserOp
  name (or `__pcodeop_<id>`/`__pcodeop_unknown` when unresolved), lowered
  arguments, and a width-derived result type (or a packed FP vector type for
  matching x86 VEX geometry); `prehir_expr_to_hir_expr` preserves this
  Call. No intrinsic declaration/effect contract is attached, and
  `CallOrigin` is `None` for CallOther. 49,072 rows use the generic mechanism;
  33 rows have a name appearing in an embedded empty cspec fixup where
  `without_callother_noops` may strip a no-output occurrence before builder
  lowering (`opaque_call_with_cspec_noop_strip`); 10 `NEON_fpmuladd`/
  `NEON_fpmulsub` rows use `neon_fpmul_binary_lowering` (Mul followed by
  Add/Sub only when three args and output size 2/4/8 match, otherwise opaque
  call). Static rows do not carry per-site shape/cspec identity, so all
  NIR/HIR rows are `partial`; structural call-adjacent markers and guarded-trap
  markers may also be elided by the materializer on matching instruction
  patterns.
- **Optimizer handling is conservative barrier safety, not UserOp
  optimization.** Production `optimizer_for_request` uses
  `production_intrinsic_capabilities()` which has no verified entries
  (`any_verified() == false`), so the intrinsic registry is not attached;
  dead-code elimination keeps every `CallOther` barrier, CSE clears
  availability on `CallOther`, copy-propagation/subvariable-flow paths refuse
  crossing it, and `known_bits`/`cond_const` havoc/clear on unknown
  `CallOther`. NIR/HIR cleanup treats non-intrinsic calls as side-effecting
  and LICM treats them non-pure. The intrinsic-aware DCE path exists only for a
  `Verified` pure proof registry and is inactive in production; the three
  per-row mechanisms distinguish opaque barrier, cspec prepass strip, and
  NEON binary-or-barrier.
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
  counts and treats reached runs as non-verdicts. These are propagation and
  refusal paths (`partial`), not UserOp semantics.
- **Solver has no intrinsic constraint representation.**
  `SymExpr` provides bitvector/float/array expressions and solver theories,
  but has no `CallOther`, UserOp, or intrinsic node and no
  `IntrinsicDeclaration`-to-constraint lowering API. All 49,115 rows are
  `unsupported` with `mechanism_present: false`; no new solver encoding or
  registry is created here.

## Limitations and next stages

- This audit is static source/interface mapping; it does not execute guest
  code, add runtime observations, or claim independent oracle evidence. All
  backend/row pairs remain `verification_status = unverified`; P0-1E is still
  pending.
- Concrete P0-1C capability is deliberately disconnected: a concrete handler
  existing for a UserOp never promotes symbolic, concolic, abstract,
  optimizer, DIR, or solver status in this report.
- Static P0-1B rows do not resolve per-site operand widths/shapes, resolved
  cspec identity, or constructor decision-tree reachability. The NIR/HIR,
  optimizer, and DIR special mechanisms are therefore `partial` with explicit
  caveats rather than site-level claims.
- No IR, registry, solver encoding, or production behavior is introduced;
  the audit only documents the existing backend gaps and safe structural paths.

## Validation

Run on audit revision `d60291548`:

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
with warnings denied; the full audit completed at revision `d60291548` against
the P0-1B report at `eb52eb4ad` (49,115 referenced rows, 112 MB output).
Input integrity validation verified all 449 language mappings, 436 extracted
SLA fingerprints, 52,752 table IDs/rows and 50 typed-declaration rows against
current tables/registries, with 0 missing rows, 0 name/registration mismatches,
0 typed-declaration mismatches, 0 duplicate keys, and 0 table errors. The
bounded `--language x86:LE:64:default` smoke run classified 1,694 referenced
rows from 1,715 input rows: symbolic and concolic each had `unsupported`
1,693 and `architectural_trap` 1 (1,249 generic calls, 443 vector rows, 1 x87
check, 1 trap); abstract `unsupported` 1,694; NIR/HIR/optimizer/DIR `partial`
1,694 (1,693 generic, 1 cspec-empty-fixup name); solver `unsupported` 1,694.
Full-workspace nextest/doctest and FreshBench sweeps were not run for this
audit-only change.
