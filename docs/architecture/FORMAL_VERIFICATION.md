# Fission Formal verification policy and delivery plan

Proposed by [ADR 0034](../adr/0034-formal-verification-of-core-algorithms.md).
FVI-01 defines review requirements. The modules, commands, registry and
gates below are future work. To reproduce the existing experiments, use
`formal/README.md` and the [M0](../proposals/2026-12-02-lean-proof-obligations-m0.md)
and [replay](../proposals/2026-12-03-lean-independent-replay.md) protocols.

## What can a reviewer conclude?

Record a level for a single operation, rule, pass or component with a named
domain and observation. Never inherit a level from a crate, a dependency,
a proof count or a successful build. Preserve independent evidence fields
even when the highest cumulative level is lower.

| Level | Minimum evidence for promotion, including previous levels |
| --- | --- |
| F0 | Stable ID, owner, source, scope, obligation and unresolved assumptions registered |
| F1 | Versioned Lean definitions of valid inputs, results, errors and observations, plus a reviewed proposition |
| F2 | General theorem for that scope checked by the kernel with approved dependencies and axiom closure |
| F3 | F2 plus passing, revision-bound conformance against the actual Rust path |
| F4 | Machine-checked refinement relating the identified Rust implementation to the model, including its preconditions and error paths |
| F5 | Composed implementation proof covering the component's entire stated interface, integration invariants and dependencies under a reviewed trusted computing base (TCB) |

For example, a tested function with a specification but no general proof
retains F1 and a separate test result. F3 leaves the implementation link
empirical. An equality for one emitted artifact belongs in its own evidence
record, even when quantified over all inputs to that artifact.

Record the last attempt per check as `passed`, `failed`, `unsupported`,
`unknown`, `timeout`, `tool_error` or `not_run`, with a reason and counts.
Track freshness separately. A changed dependency makes evidence stale
until rechecked. Preserve the previous result and revision for audit,
withdraw affected current claims and propagate invalidation to consumers.
A rejected proof means this proof failed. A refutation requires a validated
witness. Missing evidence, budget exhaustion or unsupported semantics
cannot establish a claim, equivalence or UNSAT. A fallback to a weaker
profile must never satisfy the requested profile.

## First milestone — the word simplifier

Model the actual entry point `simplify_expr` in `crates/fission-solver/src/simplify.rs`
and the shared interning path in `aig.rs`. Start with well-typed, pure
bit-vector trees, consistent variable identities, and every intermediate
width in 1–64 bits. Use the [solver contract](SOLVER_CONFORMANCE.md).
For example, a one-bit condition chooses between zero-extended arms of the
larger width. Returning a narrower live arm directly would change the sort.
Cover mixed-width zero-extension where permitted. Model invalid sorts,
out-of-range slices and unsupported shapes explicitly at the boundary.
Separate wider terms, FP and arrays from the initial theorem. For trees
containing such parents, record the outstanding congruence obligation for
rewritten children. Account for every dispatch arm, including no-rewrite.

The following are proof obligations, written in mathematical pseudocode.
`Γ` assigns sorts to variable IDs, `ρ` respects them, and `D` is a finite
acyclic DAG whose facts and aliases hold for every such environment.

```text
WellTyped(Γ, e, τ) ∧ Valid(Γ, ρ) ∧ Invariant(Γ, D)
  ∧ Applicable(r, D, e) ∧ Apply(r, D, e) = (D', e')
  ⇒ Invariant(Γ, D') ∧ PreservesOldNodes(D, D')
    ∧ WellTyped(Γ, e', τ) ∧ eval(D', e', ρ) = eval(D, e, ρ)

Supported(Γ, e) ∧ WellTyped(Γ, e, τ) ∧ Valid(Γ, ρ)
  ⇒ WellTyped(Γ, simplify(e), τ)
    ∧ evalTree(simplify(e), ρ) = evalTree(e, ρ)
```

1. Freeze each matcher, priority and result recipe. Prove masks, signed
   interpretation, width checks, checked offsets, and the no-match path.
   Prove the guards are satisfiable or give a checked unreachability
   argument. Distinguish normalized constants from raw `u64` payloads.
2. Prove new nodes, replacements and aliases preserve the DAG invariant.
   For each fact used to fold a node, prove every concrete result belongs
   to its concretization. This includes facts read from canonical children,
   cross-domain reduction and the exact singleton width. Prove safe loss
   of precision when facts are unavailable. Use separate proofs for every
   enabled combination of analyses.
3. Induct over traversal with a stack invariant relating processed children
   to their source subtrees. Cover constant-condition branch elision,
   bounded width scans, partial slice flattening, alias saturation, lookup
   versus insertion, materialization and the original-tree clone on budget
   failure. Prove termination of the model with explicit bounds. For a
   persistent manager quantify over valid prior states. Preserve previously
   observable roots and unsupported diagnostics within the declared scope.
4. Derive the second theorem for a fresh manager with default analyses on.
   A proof conditional on assumed analysis correctness remains conditional.
   Constructor folding, assertion preprocessing, equation solving, AIG
   optimization and SAT are separate targets. List every unmodeled case
   and never present a restricted theorem as covering those paths.

**Exit criteria.** Reconcile all source sites against the inventory. Require
100% rule registration, supported scopes and guards, 100% checked in-scope
rule proofs and the composed theorem, zero unfinished proofs and zero
unapproved axioms. Require current Rust–Lean conformance and negative
controls per rule, required green PR and merge queue checks after rollout,
and a Lean-free product build. Report exclusions with their denominators.
A material omission blocks the whole-pass claim. This milestone earns at
most F3 without refinement.

**Review example.** For `solver.rewrite.add.zero_right`, first select a
symbolic `x` and a right constant of the same width whose masked value is
zero. Require the canonical ID of `x` and prove the result for every value
of `x` at that width. At width eight, test raw payload 256 as zero, 257 as
nonzero, and a 16-bit zero as a guard miss. Check the structural matcher
directly as another stage could produce a similar result. No such Lean
proof is claimed here. If a required nanoda replay times out after Lean
accepts, retain Lean's result and record the independent profile as
unestablished. Do not promote the target.

## Code ownership and trust

- Grow `formal/FissionFormal/Foundation` only as proofs need shared
  `BitVector`, memory, state and observation definitions. Lean `BitVec w`
  can express widths a Rust path rejects. Keep width validity explicit.
  Give P-code and SMT-LIB separate adapters for comparison results, shifts,
  division and exceptional behavior. Never infer a P-code result from SMT
  totalization. Preserve `PCode.lean` as a compatibility surface if syntax,
  semantics and soundness are split later.
- Add a separate solver import root and explicit Lake build targets for
  `Solver/Expr`, `Semantics`, `Rewrite`, `KnownBits`, `Range`, `Equations`,
  `AIG`, `CNF` and `Soundness` as implemented. Test both the legacy
  import and each new target. Add `Tests/`, `conformance/`, `registry/` and
  later domain modules with real content only. The Rust checker currently
  creates a temporary project with its own manifest and fixed theorem
  name. Review that packaging before adding imports or dependencies.
- The Rust owner and specification reviewer freeze the statement, imports,
  definitions, scope, assumptions, non-vacuity witnesses and observation.
  Treat human, tactic and generated proof submissions as untrusted.
  Compare the checked declaration and referenced definitions with the
  reviewed challenge. Audit the transitive axiom closure per theorem using
  Lean and the existing strict allowlist (`propext`, `Quot.sound`,
  `Classical.choice`). Reject `sorry`, `admit`, `sorryAx`, unauthorized
  axioms, native evaluation axioms and kernel bypasses. Isolate generated
  challenge holes and adversarial fixtures from completed declarations.
  A textual scan alone cannot establish closure.
- Reuse `fission-dir::formal` for artifact export, manifest checks, sandboxed
  comparator and replay. Extend the adapter for general theorem declarations
  with independent statement matching. Preserve [ADR 0023](../adr/0023-independent-proof-replay-shares-its-statement.md)
  unanimity, binary identities and design families. Require an explicit
  profile per claim. Retain per-kernel outcomes and wall time. Missing
  tools, crashes, malformed output and absent kernels fail required checks.
- Publish the residual TCB per claim. Separate specification adequacy,
  translator and vector codecs, comparator and axiom audit, exporter,
  required kernels, toolchain binaries, OS isolation and evidence storage.
  For implementation claims add Rust translation, compiler and platform
  assumptions. Keep ISA lifting, actual binary behavior, environmental
  effects and rendered output outside a theorem unless explicitly modeled.
  Never weaken a statement, drop failed targets or ignore tests to clear a
  gate. A deliberate scope change needs review, preserved history,
  versioning and a visible coverage delta.

## Evidence and automation contract

**Conformance.** Use versioned, canonical JSON vectors with operation and
rule IDs, expression and variable bindings, input and output sorts and
widths in bits, fixed-width hex values, semantics version, revision, seed,
theorem reference and expected value or error. Store Rust and Lean results
separately, including which rule fired and the rewritten shape. Exercise
raw ASTs so folding constructors cannot mask an untested matcher. Require
a positive hit, a rejected near-match and a changed-result or guard
mutation that the test catches. Separate unreachable paths with proof.
Exhaust small widths, sample seeded larger terms and include edge values,
mixed widths, sharing, budget fallback and metamorphic checks. Cross-check
with independently written definitions where possible. Preserve minimized
counterexamples. Treat shared encoders and oracles as possible common errors.

**Registry.** Store the target separately from immutable run evidence.
Require stable ID, component, kind, source path and symbol, sort and width
domain, matcher and assumptions, before and after expressions, semantics
version, dependencies, Lean module, theorem and statement digest, test IDs,
level and implementation link (`none`, `tested`, `refined` or `composed`).
Use explicit pending fields where no theorem or test exists. Validate
cross-references, uniqueness, declared level against evidence and the
complete source inventory. Retain retired IDs with reasons and successor
links. A missing rule or weakened guard requires review.

Bind each result to target ID, source revision, relevant source and import
digests, tool and dependency identities, profile, proof and input digests,
run status, counts and artifact location. Invalidate on changes to any
bound input or transitive dependency. Re-evaluate impact at each revision.
Reuse across revisions requires evidence of unchanged inputs and an
explicit record of that decision. Unknown impact selects the full suite.

Count distinct active IDs by scope and version. Report registered,
specified, generally proved, conformance-tested, refined and fully
implementation-verified sets separately, plus stale proofs, unsupported
targets and remaining obligations by missing criterion. Show the original
denominator and differences against base, including retirements. Do not
count stale or failed evidence toward a current success. A combined
coverage percentage cannot replace the list of uncovered rules.

**xtask.** At the design baseline `xtask/src/main.rs` dispatches commands
directly. Check the current registry and execution-record conventions
again at integration, including PRs #2653, #2655, #2656, #2659 and #2660. Extend the
existing command surface once. Proposed `cargo xtask formal` operations
are `check` (toolchain, inputs, registry, build), `prove` (theorems and
requested replay), `conformance` (vectors), `audit` (axioms, identity,
freshness), `coverage` (sets above), `impact` (base-to-head dependency
closure) and `report` (manifest and TCB). Emit matching human and versioned
JSON output with stable ordering. Keep elapsed time and host telemetry
separate from deterministic content. Freeze exit codes in CLI tests before
adoption, with distinct success, failed obligation, incomplete execution,
timeout and usage/tool errors. A required zero-case selection fails.

**CI.** Start observationally, retain failed conclusions and publish
duration distributions, resource use and failure reasons. Promote only
after maintainers review stability, runtime budgets, reproducibility,
coverage and negative controls on both event types. Keep the workflow
running on all required events and make selection visible inside the job.

| Event | Required work once promoted |
| --- | --- |
| `pull_request` and `merge_group` | Build pinned library and theorem roots, verify statements and proofs, audit axioms and registry, compare base coverage, run impacted conformance and regression cases on the exact candidate SHA |
| Nightly | All proofs and vectors, unfiltered optimizer corpus with outcome counts, independent replay with declared population and sample IDs, coverage and performance report |
| Release candidate | Mandatory full suite on the release SHA, clean repeat and manifest comparison, attach TCB, inputs, checker identities, outcomes and build artifact digests to release provenance before qualification |

If diff resolution, dependency mapping or base retrieval fails, run all
relevant checks. Fail the required job if evidence is still incomplete.
Key build caches by OS, tool binaries, source and import hashes, lockfiles,
semantics version and profile. Revalidate the proof even on a hit. Run
untrusted solutions in the comparator sandbox with no publication secrets.
Report expected negative controls separately. For the historical corpus,
freeze which cases should prove, refute or remain open and reject missing
rows, regressions and unexpected classifications. A green Rust harness
alone cannot enforce this policy.

## Independently reviewable changes

FVI numbers identify scope. The default DAG enables both Known Bits and
Range, so schedule FVI-09 and FVI-10 before closing FVI-04. Start FVI-05
with FVI-03. Registry and CI can track incomplete work during that time.
Split large proof series into reviewable parts while keeping their parent
obligation open.

| PR | Completion condition | How to check |
| --- | --- | --- |
| FVI-00 | Pinned audit, reproducible runs and initial rule inventory | Reconcile declarations, dispatch, test filters and actual outcome counts |
| FVI-01 | ADR and review policy cover owners, boundaries, dependencies and gates | Check documentation and trace one rule and one failed replay through the policy |
| FVI-02 | Shared modular arithmetic, signed/unsigned views, bitwise, shifts, rotates, slices, concat, extensions, truncation, carry, overflow and division/remainder contracts | Build Lake targets, audit axioms and check widths 1, 32, 64, invalid widths, extrema, wrap, overshift, zero divisor and signed minimum divided by −1 in each applicable semantics |
| FVI-03 | Map every matcher and fallback to a stable ID, scope, priority and theorem obligation. Prove first identities and a guarded fold | Diff the inventory against source, kernel-check statements and test guards including masked zero and mixed widths |
| FVI-04 | All rule and pass theorems above, including FVI-09/10 dependencies | Reconcile every branch, audit closure, run FVI-05 and reject a changed guard. Keep rollout open until FVI-08 is required |
| FVI-05 | Reproducible Rust–Lean vectors and runner | Compare actual matches and evaluations, repeat seeds and require detection of intentional mutations |
| FVI-06 | Registry, dependency graph, invalidation and metrics | Reject duplicates, dangling references, stale promotion, deleted failures and changed semantics |
| FVI-07 | One xtask interface with human and JSON output | Snapshot both forms and test exit codes, timeouts, missing tools and full fallback |
| FVI-08 | Observational PR, queue, nightly and release jobs with a documented promotion decision | Exercise each event, inject a failed proof and an unknown diff, compare cold and warm manifests, verify enforcement on promotion |
| FVI-09 | Known-zero/one consistency, join, refinement, transfer and comparison bounds | Prove inclusion and required monotonicity, enumerate small concrete states and test conflicting masks |
| FVI-10 | Empty/full, wrapped intervals, arithmetic, signed/unsigned bounds, intersection, union and reduced product | Prove inclusion through overflow and reduction, test wraps, singleton folds and invalid widths |
| FVI-11 | Normalization over integers modulo 2^w, odd inverses, gcd contradictions, even pivots with free high bits and scoped substitution | Prove equal solution sets and reconstruct models, enumerate small systems, cycles and assumption rollback |
| FVI-12 | DAG evaluation, bit-blast, AIG simplification, CNF and model projection | Prove circuit evaluation and both directions of Tseitin satisfiability with existential auxiliaries. Test reconstructed models and reject invalid UNSAT certificates or unknown results |

## Subsequent boundaries (FVI-13 onward)

- **P1 execution.** Separate SLEIGH decoding, lifting and P-code execution.
  Specify spaces, varnodes, endianness, memory effects, control flow,
  intrinsics, unsupported operations and traps. Prove well-formed emulator
  transitions, register updates, decode context and snapshot replay under
  fixed inputs. Isolate OS, I/O, scheduling and nondeterminism. Check faults
  and restored observations. For symbolic execution prove evaluation,
  path splitting, forking, feasibility classification and concolic checkpoint
  correspondence. Test budget stops without claiming exploration completeness.
  Evaluate a small checked UNSAT certificate verifier separately from search.
- **P2 research.** For WBCQ freeze the observation, horizon, hidden context,
  call stubs and separated register, frame and non-aliasing region model.
  Prove bisimulation implies observational equivalence, apartness supplies
  a distinguishing trace, quotient steps preserve observations and finite
  strict refinement terminates. Require reachability and distinguishability
  for minimality. Test a pair diverging just past the horizon and retain
  partial frontiers. For midend changes prove SSA, dominance, phi, CFG,
  loop, propagation, elimination and NIR/HIR obligations under explicit
  alias, effect order, fault and termination conditions. Test observable
  counterexamples per pass. For TTD, CSIC and evidence, prove restoration,
  replay, intervention and provenance invariants. Test identity changes,
  invalidation and prevention of unsupported evidence promotion.
- **P3 implementation.** Pilot a small pure Rust helper with a pinned
  translator such as Aeneas. Record supported Rust constructs, rejected
  features, generated assumptions, overflow, ownership, panic and resource
  semantics. Compare generated definitions to the reviewed specification
  and require a refinement proof before F4. Keep unsupported paths open.
  Compose only audited boundaries for F5.
