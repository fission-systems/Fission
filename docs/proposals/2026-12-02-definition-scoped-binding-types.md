# Decompiler Change Proposal: definition-scoped binding type evidence (#1503, Phase 1)

## 1. Baseline Row Anchor

- **Corpus.** FreshBench M1, six builds: `gcc-O0`, `gcc-O2`, `clang-O0`, `clang-O2`, `i686-gcc-O2`, `aarch64-gcc-O2`. That is 1,067 stripped binaries and 35,659 selected functions.
- **Commands.**
  - `freshbench sweep run <m1> --builds gcc-O0,gcc-O2,clang-O0,clang-O2,i686-gcc-O2,aarch64-gcc-O2`.
  - A direct `fission_cli decomp --json --addresses-file` run per binary, with a measurement-only diagnostic. The diagnostic was not committed.
- **Baseline.** Main `9220529f2`; the diagnostic only prints.
  - 1,512,952 bindings in the first type round.
  - 15,966 (1.06%) are still `Unknown` when `apply_type_inference_pass` runs. The builder and earlier passes typed everything else.
  - 173 of those have definitions whose types disagree:
    - 140 class (int/float, almost all x87 on `i686-gcc-O2`);
    - 23 integer width;
    - 9 signedness only;
    - 1 pointer vs scalar.
  - The first definition in tree order decided each of them.
- **Failure category: type recovery.** A binding's type depends on statement order. A copy `x = y` reads the first definition of `y` anywhere in the function, not the definition that reaches the copy.

## 2. Owner Proof

- [x] Type/data recovery: `fission-midend-normalize` `types/type_infer.rs`. The cause is `scan_def_types_stmt` (`if defs.contains_key(name) { return; }`) and the binding loop of `apply_type_inference_pass`.

```text
x = (int)a;      // then-arm            first definition met -> x: int
x = (uint)b;     // else-arm
swap the arms and negate the condition -> x: uint (same reaching values)
```

## 3. Generality / Invariant Proof

```text
Each assignment `name = rhs` is a definition with its own type variable,
seeded from rhs alone. A copy `x = y` (also `x = y + k`, which keeps y's
type) takes the join of the definitions of y that reach it. Reachability
comes from structured reaching definitions:
  - if: the union of the arms;
  - loops: iterate to a stable head;
  - break / continue: go to their targets;
  - a label is reached by every definition;
  - return / goto end a path.
A binding's evidence is the join of its definitions over a finite lattice:
  Bottom < Zero(int) < Exact(T) < {PointerMixed, SignMixed} < Conflict.
Conflict carries no kind (that would break associativity). The kind is
classified from the binding's own definition values.
```

- [x] Not gated on an ISA; the only target fact is the pointer width (`is_64bit`).
- [x] The synthetic tests state the shapes:
  - arm and case permutation;
  - copy before redefinition, and a loop-carried copy;
  - break and continue (including `continue` inside `switch`), and a label;
  - null/zero, width, class, pointer-integer and inherited conflicts;
  - cycles, the budget, and determinism.

## 4. Scope decision (measured)

The solver was first wired into the binding pass in place of the first-definition loop. On conflicts it left the binding to the later passes; on mixed signedness it deferred to use evidence (#1464). On the slice above (33,537 functions compared; 322 skipped because a 20 s per-function timeout hit one side under machine load):
- 2,545 bindings got a different type from the solver than from the first definition.
- Later passes re-decide most of them. Final output changed in 72 functions (0.2%), and no error status flipped.
- Judged against source, the changes go both ways:
  - x87 stack values went from `uint` to `float` (87 variables; better class, since the source values are `double`).
  - Other x87 slots went from `long double` to `int` (64; worse: they hold `float` values that a builder copy chain mixes with an integer temp).
  - A `uint32_t` code point became `int` with `(uint)` casts at its comparisons (worse).

The conflicting bindings are mostly reused carriers. Lifetime splitting (#182) has to separate them; type inference cannot pick one right type. Per AGENTS.md (no quality claim without measurement) and #1503 ("must not be enabled by default on the strength of synthetic tests alone"), this change therefore:

- adds the solver (`types/def_scoped.rs`);
- exports its answer per variable as `variables[].type_evidence` (`definitions`, `agreement`, `joined_type`, `conflict`). It is computed in `orchestrate.rs` from the final body, and the render crate only carries the data. The owner boundary is unchanged;
- leaves the printed types unchanged. Switching the binding pass, the return-type helpers, `pointer_roles` and `constraint.rs` (name-keyed, 10-round cap) onto this evidence is follow-up work, and each switch needs its own measured gate.

FreshBench sweep of that trial against main, same slice and scorer:
- 121 of 35,659 rows changed, and no row lost its output.
- Perfect counts were unchanged (FreshBench CFG, with control flow, Joern).
- Types perfect: one row gained, one lost (net 0).
- Distance moved by -45 (6 rows closer, 3 farther).

With the shipped change, the same slice decompiled before and after gives identical `code` for all 33,635 functions compared; 224 functions were skipped because a 20 s timeout hit one side under machine load. Over the 616,679 variables the body assigns, the exported evidence says:
- 39,578 (6.4%) have conflicting definitions: width 17,149, pointer/integer 16,480, class 5,949.
- 20,251 have definitions of mixed signedness.

## 5. Risk And Ownership Check

- Owner: normalize types. The solver extends the type owner; no new normalize pass runs.
- Shared analysis: reaching definitions. `DefinitionDependencyMap` is name-wide (no program points), so it cannot answer "which definition reaches this copy".
- Bounds:
  - The join is a semilattice (tested exhaustively on a representative set).
  - The lattice height is checked against `LATTICE_HEIGHT` = 16, and the worklist against `16 x definitions`.
  - The reaching walk has a statement-visit budget, because PreHIR bodies are `Rc`-shared.
  - Over either bound, nothing is published.
- Signedness: definitions do not decide it (`mixed_signedness`). Use evidence does, signed first (#1464). No cast is removed.
- Telemetry impact: none.

## 6. Validation Matrix

- [x] Targeted tests: `cargo nextest run -p fission-midend-normalize def_scoped`.
- [x] Mutation checks: ten mutations of the solver and of the wiring trial. Each one fails at least one test; the list is in the PR body.
- [x] Crate gates:
  - `cargo nextest run -p fission-midend-normalize`;
  - `cargo nextest run -p fission-pcode`;
  - `cargo nextest run -p fission-cli --test json_contract_cli` (contract regenerated for the new optional field).
- [x] Output neutrality: the same slice decompiled before and after, with `code` compared per function (PR body).

## 7. AI Review / Prompt Firewall

- [x] No other model consulted.

## 8. Review Notes

- [x] No hardcoded binary/function/address/corpus guards.
- [x] No metric-only edits.
- [x] Extends the existing owner.
