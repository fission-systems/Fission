# Lean proof obligations for Verify, M0: pure bit-vector claims, checked by comparator

**RFC:** #1348 (Phase A of its table: universally quantified fixed-width expression equality)
**Code:** `crates/fission-dir/src/formal.rs`, `formal/expr.rs` and their tests; the Lake project `formal/`
**Status:** research prototype. Nothing in the product calls it, the CLI is
unchanged, and an ordinary build or test run needs no Lean. Decompiler output
cannot change.

## 1. What was built

- **An expression type and its lift** (`formal/expr.rs`). `BitExpr` is a
  fixed-width integer expression. `lift` builds one from straight-line
  P-code over register-like spaces, following `fission-emulator`'s
  interpreter op for op. It admits 27 opcodes: `COPY`, the integer arithmetic,
  logic and comparisons, `INT_LEFT`/`INT_RIGHT`, `INT_ZEXT`/`INT_SEXT`,
  `SUBPIECE`, `INT_NEGATE`, `INT_2COMP`, the four boolean operations and the
  three carry/borrow flags. It refuses anything else, memory, overlapping
  locations (sub-register views included) and widths outside 1..=8 bytes. The
  prototype owns this type so that it does not extend `fission-dir`'s
  retired `product`/`native` code
  ([ADR 0021](../adr/0021-dir-is-a-verification-tool.md) §4).
- **A semantics library** (`formal/FissionFormal/PCode.lean`). It has one
  definition per node of `BitExpr`: `add sub mul band bor bxor`, the six
  comparisons, `shl lshr`, `zext sext subpiece`. It has no axioms, no
  `native_decide` and no `implemented_by`.
- **An exporter** (`export_challenge`). It states a `ProofObligation` (two
  expressions, input widths, a description and the digest of the artifact the
  claim is about) as a Lean *challenge*:

  ```lean
  def lhs (x0 : BitVec 32) : BitVec 32 := (Fission.PCode.shl x0 (0x2#32) : BitVec 32)
  def rhs (x0 : BitVec 32) : BitVec 32 := (Fission.PCode.mul x0 (0x4#32) : BitVec 32)
  theorem obligation : ∀ (x0 : BitVec 32), lhs x0 = rhs x0 := by
    sorry
  ```

  The same obligation always gives the same text and the same digest. The
  exporter refuses what it cannot state instead of approximating it: widths
  outside 1..=64, undeclared inputs, operand widths that do not fit the
  operation, and sides of different widths.
- **A manifest** (`ProofManifest`). It holds the statement digest, the
  artifact digest, the semantics version, the toolchain and the axiom profile.
- **A checker** (`LeanChecker::check`). It regenerates the challenge from the
  obligation, compares the manifest with it, assembles a throwaway Lake
  project, and runs `lake comparator` under `timeout`.
- **Two untrusted provers** (`Prover`), as fixed tactic scripts:
  - `Kernel` unfolds the definitions, then tries `rfl`, `decide`, `bv_omega`
    and `simp`.
  - `NativeBitBlast` unfolds the definitions, then runs `bv_decide`.
- **A verdict type** that keeps the outcomes apart: `Proved`;
  `Rejected { IllegalAxiom | StatementMismatch | BuildFailed | Other }`;
  `Stale`; `Unsupported`; `Timeout`; `ToolMissing`; `CheckerError`. A rejection
  is never reported as a counterexample, and a failed search never as
  inequivalence.

## 2. Protocol and trust boundary

```text
P-code op(s) --formal::lift--> BitExpr x2                     (trusted)
   --export_challenge--> Challenge.lean + statement digest     (trusted)
   --any prover--> Solution.lean                               (untrusted)
   --lake comparator, in bwrap--> Proved / Rejected            (trusted: Lean kernel + comparator)
```

`lake comparator` (bundled with the toolchain) builds the solution in a
bubblewrap sandbox. It never loads the solution's `.olean` files into its own
process. It then checks three things:

- the solution's theorem and every definition it depends on are the
  challenge's, compared as kernel terms rather than text;
- the proof's axiom closure lies in the permitted list;
- the kernel accepts the exported declarations.

**Trusted:**

- the lift and the exporter;
- the agreement of the lift and the semantics library with
  `fission-emulator`'s P-code interpreter (tested in §3, not proved);
- the Lean toolchain, its kernel, and comparator.

**Untrusted:** the solution, whoever wrote it.

A proof shows a statement about two expressions. It says nothing about
whether the P-code models the binary; that remains SLEIGH's and the
lifter's business.

**The strict profile** permits only `propext`, `Quot.sound` and
`Classical.choice`. It excludes `Lean.ofReduceBool` and the per-proof axioms
that `native_decide` and `bv_decide` emit, since those state the results of
native evaluation that the kernel did not check.

**What the digests bind.** The artifact digest sits in the challenge's
header comment, so it is part of the statement digest. Comparator ignores
comments, so a *proof* is not bound to an artifact: the same proof proves the
same mathematical statement wherever it occurs. The *manifest* is what is
bound to it. The checker returns `Stale` when the manifest's statement
digest, artifact digest, semantics version or toolchain differs from what the
obligation produces now. It does so before running any tool.

## 3. Lift and semantics library: agreement with the emulator

`lean_semantics_agree_with_the_emulator` generates 4,000 random straight-line
P-code programs with a fixed seed:

- one to five operations each, every one of the 27 lifted opcodes (the test
  asserts each occurs);
- operand sizes of 1, 2, 4 and 8 bytes, registers and constants;
- registers redefined and read again;
- shift counts of any width, both in and past the operand's width;
- `SUBPIECE` offsets inside and past the value;
- input values biased towards the edges.

For each program the test runs it in `fission-emulator`'s P-code
interpreter, which ADR 0021 names as the oracle, lifts it, and states
`e args = value` for the kernel to `decide`. One case in a hundred gets a
deliberately wrong value. The kernel rejects exactly those 40 and accepts the
other 3,960, in 84.5 s for the whole file.

**Negative control.** With the lift's boolean operations left
un-normalised (`BoolAnd(a, b)` as `a & b`), the same test fails with 101
rejections instead of 40.

**Finding: the first version of the library crashed Lean.** It defined
`shl a n` as `a <<< n.toNat`. With a 64-bit shift amount near `2^64`, Lean
evaluated the shift and aborted with `INTERNAL PANIC: Nat.shiftl exponent is
too big`. The library now tests the amount against the width first. The test
is on bit-vectors (`inRange`), so `bv_decide` can still reason about it. The
meaning is unchanged, and three `#guard`s pin the boundary. The lesson for
the exporter: the challenge statement is input to Lean's evaluator. A
statement that is legal but adversarial (a huge constant shift) can crash or
stall the checker, and the checker has to treat that as `BuildFailed` or
`Timeout`, never as a verdict about the claim.

## 4. Adversarial fixtures

`the_checker_accepts_proofs_and_refuses_everything_else` and
`a_stale_manifest_is_reported_before_any_tool_runs`:

| Solution | Verdict |
|---|---|
| kernel tactics (`x << 2 == x * 4`) | `Proved` |
| `bv_decide` on the same claim (it closes it while normalising, before SAT) | `Proved` |
| the challenge itself (`sorry`) | `IllegalAxiom("sorryAx")` |
| `axiom cheat : ∀ x0, lhs x0 = rhs x0` then `exact cheat` | `IllegalAxiom("Fission.Obligation.cheat")` |
| `rhs` redefined so the proof closes it | `StatementMismatch` (comparator: `Const does not match … rhs`) |
| a weaker theorem under the same name (`lhs x0 = lhs x0`) | `StatementMismatch` |
| not Lean | `BuildFailed` |
| `bv_decide` on `(x ^ y) + 2 * (x & y) == x + y` (needs SAT) | `IllegalAxiom("…obligation._native.bv_decide.ax_1_26")` |
| kernel tactics on the same claim | `BuildFailed` |
| `native_decide` on a closed claim | `IllegalAxiom("…_native.native_decide.ax_1_1")` |
| either prover on the false claim `x \| 0x80 == x` | `BuildFailed`; the emulator's counterexample is `x = 0` |
| a solution whose build never ends (`#eval` loop) with a 20 s limit | `Timeout`; no Lean process survives the test |
| manifest for another artifact, another statement, semantics version or toolchain | `Stale`, before any tool runs |

**Wrong rewrites** (`wrong_rewrites_are_refused_and_their_counterexamples_reproduced`):

- a signed comparison folded with the unsigned rule;
- a fold not truncated to its width (`0xff + 1 => 1` at 8 bits);
- `x | 0x80 => x`;
- the optimizer's own `BoolAnd(V, V) => V` (§5).

Both provers fail on each. The counterexample, found by running both sides
in the emulator, is then restated as `lhs c ≠ rhs c` and decided by the
kernel from the library definitions, so it is reproduced by a second
implementation. A refutation stated at an
input where the two sides agree is rejected, which shows the check is not
vacuous.

## 5. Fission's own rewrites

`optimizer_rewrites_through_the_checker` builds a corpus from the production
`OptimizationRules::try_optimize`:

- 20 opcodes;
- operand sizes of 1, 2, 4 and 8 bytes;
- operand shapes `(x, y)`, `(x, x)`, `(x, c)` and `(c, x)` for nine edge
  constants per size;
- a fixed sample of constant pairs.

Each rewrite the optimizer makes becomes an obligation. Both sides are
lifted by `formal::lift`, and inputs are matched by location. Counterexamples
come from running both sides in `fission-emulator`'s interpreter.

**Result** (all 1,649 rewrites, three workers on four cores, 30 minutes):

| Outcome under the strict profile | Rewrites |
|---|---|
| proved by the kernel tactics | 1,605 |
| kernel tactics fail; `bv_decide` closes it while normalising, so no native axiom; **accepted** | 32 |
| only `bv_decide` with SAT proves it; native axiom; **refused** | 4 |
| neither proves it; the emulator refutes it | 8 |
| the emulator refutes it, yet a prover proves it | 0 |

The 32 are `x & all-ones => x` (both orders), `x | 0 => x` (both
orders), `x < x => 0` and `x <= x => 1` (signed and unsigned), at every
width. The kernel tactics lack the lemma for each, not the power.

The 4 are `BoolOr(V, true) => true` and `BoolXor(V, true) => BoolNegate(V)`,
each in both orders. Both claims hold for every 8-bit `V`, but only SAT
closes them, so the strict profile cannot accept them as stated.

Every accepted proof is of a claim the emulator also finds true. Every
claim the emulator refutes is unproved.

**Latency per check** (comparator, one obligation, including its sandboxed
build):

- kernel prover: p50 3.01 s, p90 3.69 s, max 6.12 s;
- `bv_decide`, on the 44 the kernel prover missed: p50 4.22 s, p90 5.90 s,
  max 12.28 s.

**Finding: some rewrites hold only on P-code's boolean domain.** Eight of
them are `BoolAnd(V, V) => V`, `BoolAnd(V, true) => V`, `BoolOr(V, V) => V`,
`BoolOr(V, false) => V` and `BoolXor(V, false) => V` (both operand orders
where they differ). The interpreter normalises a boolean operand to 0 or 1,
so with `V = 2` the original yields 1 and the rewrite yields 2. P-code's specification limits boolean
varnodes to 0 and 1, so these rewrites are correct for well-formed P-code.
They are not correct as universal bit-vector equalities, and the checker
rightly does not prove them. Stating them needs a precondition (`V ≤ 1`),
which is RFC Phase B, not M0.

**Not stateable:** the rewrites of `IntDiv`, `IntRem` and `IntSRight` (312
in this corpus). The semantics library has no definition for those
opcodes, so `lift` refuses them and no obligation exists. Context-dependent rules
(`try_optimize_with_tracker`: dead bits, masks, pointer arithmetic) are out
of scope: their claims depend on facts about other operations.

## 6. Against the RFC's first milestone

| #1348 item | M0 |
|---|---|
| Lean semantics + exporter for an audited subset; correspondence tested | done (§3), against the emulator on random programs; exhaustive small widths only in the counterexample search, not through Lean |
| Proofs of constant folding, algebraic simplification, MBA; `bv_decide` where applicable | done for folding and identities (§5); the MBA identity is proved by `bv_decide` only with a native axiom, which the strict profile refuses (§4); in the optimizer corpus 1,637 of 1,649 are accepted (§5) |
| Opt-in checker, manifest, version pinning, statement identity, axiom closure, replay without an AI service | done (§1, §2); no dependency hashes beyond the toolchain, since the library has no dependencies |
| Reuse Verify evidence/CLI contracts (`verify --tier formal`) | **not done**: no CLI wiring; `Verdict` is separate from `ValidationVerdict` until adoption |
| Positive and negative fixtures | done (§4) except an empty admissible domain, which needs preconditions (Phase B) |
| CI reproduces proofs on a pinned toolchain; Rust path unaffected without Lean | half: Lean tests are `#[ignore]`, so CI is unaffected; no CI job installs Lean yet |
| Benchmark of coverage, latency and limits | §5 |
| Limitations and an adoption decision | §7, §8 |

## 7. Limitations

- **Correspondence is tested, not proved.** The lift, the library and the
  emulator's interpreter are three hand-written definitions of the same
  semantics.
- **Only universal equalities over the expression fragment.** No
  preconditions, memory, control flow, flags beyond what the fragment encodes,
  or division.
- **Strict-profile coverage depends on the tactics.** The kernel tactics are
  weak on mixed bitwise/arithmetic claims, and `bv_decide` is complete for the
  fragment only at the cost of a native axiom. Closing that gap needs either
  generic lemmas proved once (for example, MBA identities quantified over
  the width) and instantiated per obligation, or an independently checked SAT
  certificate (#1232).
- **Each check costs about three seconds** (p50 3.0 s), mostly comparator setting up its
  sandbox and building three modules. Checking every rewrite one at a time is
  impractical. The RFC's own plan (generic lemmas, caching by statement
  digest) is the way forward.
- **The checker trusts comparator and one kernel.** Replaying the export with
  independent checkers is #1349.
- **`bwrap` must be able to create user namespaces.** This held in the
  development container but does not on every CI runner.

## 8. Decision

**Do not adopt into the product.**

- Verify already checks this fragment with its own solver path, which
  reports equivalent, unknown or a counterexample.
- A Lean proof adds independent kernel checking, at about three seconds per
  obligation, with no consumer yet.

**Keep as research, with these follow-ups:**

1. Independent replay of accepted proofs with the bundled external checkers
   (#1349).
2. Preconditions on obligations (Phase B), starting with P-code booleans,
   which §5 shows the optimizer relies on.
3. Width-generic lemmas for the optimizer's identity rules. Each rule is then
   proved once, and an obligation is discharged by instantiating a lemma
   rather than by a fresh tactic run.

Revisit `verify --tier formal` only once item 3 exists, so that a check costs
a lemma lookup rather than a sandbox build.
