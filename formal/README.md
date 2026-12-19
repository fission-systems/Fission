# `formal/`: Lean semantics for Verify's proof obligations

Research prototype for #1348. Nothing in the product builds or reads this
directory; ordinary `cargo` builds and the CLI do not need Lean.

- `FissionFormal/PCode.lean` gives a meaning to each node of `BitExpr`
  (`crates/fission-dir/src/formal/expr.rs`), the fixed-width integer
  expressions `formal::lift` builds from straight-line P-code. It is written
  to agree with `fission-emulator`'s P-code interpreter, the oracle ADR 0021
  names; the agreement is tested on random programs over every lifted
  opcode, not proved. The prototype does not use `fission-dir`'s retired
  `product`/`native` code (ADR 0021).
- `crates/fission-dir/src/formal.rs` states a claim about two such
  expressions as a Lean *challenge* and checks a proof of it with
  `lake comparator`.

Design, trust boundary and measurements:
[`docs/proposals/2026-12-02-lean-proof-obligations-m0.md`](../docs/proposals/2026-12-02-lean-proof-obligations-m0.md).

## Toolchain

The toolchain is pinned in `lean-toolchain` (`leanprover/lean4:v4.36.0`).
Checking also needs `bwrap` (bubblewrap) and GNU `timeout`; comparator
builds the untrusted proof inside a bubblewrap sandbox.

```bash
curl -sSf https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh | sh -s -- -y --default-toolchain none
```

```bash
cd formal && ~/.elan/bin/lake build
```

Where `release.lean-lang.org` is unreachable, download
`lean-4.36.0-linux.tar.zst` from the GitHub release `v4.36.0` of
`leanprover/lean4`, unpack it, and register it with
`elan toolchain link leanprover/lean4:v4.36.0 <unpacked dir>`.

## FVI-02 — Fixed-width words

The default `lake build` also builds the `Tests` root. It imports
[`FissionFormal.Foundation.BitVector`](FissionFormal/Foundation/BitVector.lean)
through [boundary tests](Tests/Foundation.lean) and audits the transitive
axiom dependencies of theorems under `Fission.Foundation` against the
strict profile (`propext`, `Quot.sound`, `Classical.choice`). This includes
generated theorem declarations. Counts are diagnostics only. Run
`lake env leanchecker FissionFormal.Foundation.BitVector` after building
for Lean's own kernel recheck. This check shares Lean's kernel with the
build. The independent comparator replay below covers P-code challenges.

Use `BitVec w` directly for mathematical words. Widths count bits. Use
`wordWidth` and `decode` at the 1–64 bit scalar simplifier boundary.
`masked` models the low bits of a `u64`, including the all-ones mask at 64.
`wrap_arithmetic` connects host wrapping and truncation to modular
arithmetic for every pair of payloads. Shifts take unsigned counts,
rotations reduce counts modulo width, and signed values use two's complement.

| Value contract | Division by zero | Remainder at zero | Signed minimum / −1 |
| --- | --- | --- | --- |
| `Evaluator` | 0 | 0 | minimum |
| `SMT` | all ones, except signed negative dividend gives 1 | dividend, including signed modulus | minimum |

`Evaluator` models only the equal-width integer value policy of
[`eval.rs`](../crates/fission-emulator/src/pcode/eval.rs) for byte-sized
varnodes up to eight bytes. The mathematical tests also exercise one bit.
Warnings, effects, Rust refinement and instruction lifting remain outside
these theorems. `SMT` distinguishes signed remainder from signed modulus.
The existing challenge import root and `Fission.PCode` stay unchanged.

## FVI-03 — First solver matches

See the [rule map](SOLVER_REWRITES.md) for stable IDs, Rust locations,
guards, proof scope and remaining obligations. The default build checks
[`localRewrite_sound`](FissionFormal/Solver/Rewrite.lean), audits
`Fission.Solver` under the same axiom profile and runs the
[matcher examples](Tests/Solver.lean). The theorem covers ten local
add, subtract and XOR cases.

## FVI-04 — Structural word simplification

[`structural_sound`](FissionFormal/Solver/Soundness.lean) proves value
preservation for the recursive scalar tree model with analyses disabled.
[`pass_valid`](FissionFormal/Solver/Validity.lean) proves that every valid
input stays in the supported fragment. The default build runs the
[structural and boundary tests](Tests/Structural.lean).

The general theorem `pass_sound` requires every supplied analysis fact to
contain the concrete result. See the [evidence map](SOLVER_REWRITES.md#fvi-04-evidence-by-rule-family)
for per-rule theorems, the abstract cache, the measured comparison and
open work on production analysis, DAG traversal and Rust conformance.

## FVI-05 — Scalar Rust–Lean conformance

From the repository root run
`python3 formal/conformance/run.py --output target/fvi-504 --seed 504`.
Use a new evidence directory. The [runner guide](conformance/README.md)
describes the 23 rule IDs, separate budget controls, negative tests,
versioned JSON Lines and limits of this finite comparison.

## FVI-06 — Solver verification registry

Run `python3 formal/registry/check.py` from the repository root for the
model audit. Add `--evidence target/fvi-504 --json` to replay FVI-05
observations and emit per-ID levels and missing obligations. See the
[registry guide](registry/README.md) for freshness, comparison against a
base report, review policy and limits of conditional claims.

## Rust integration tests

The Lean-backed tests are `#[ignore]`d so that a machine without Lean is
unaffected. Run them explicitly; `FISSION_LAKE` selects a `lake` other than
`~/.elan/bin/lake`.

```bash
cargo test -p fission-dir --lib formal:: -- --include-ignored --nocapture
```

`optimizer_rewrites_through_the_checker` checks every rewrite of the corpus
(1,642, about thirty minutes on four cores); `FISSION_FORMAL_LIMIT=50` checks
an even sample instead.
`FISSION_FORMAL_ONLY='IntAnd<1>'` restricts it to one opcode and operand size.

### Independent replay (#1349)

`formal::replay` re-checks an accepted proof with the other kernels the
toolchain bundles (`leanchecker-paranoid`, lean4lean, nanoda, con-leche,
con-ron). The profiles are `lean`, `independent` (Lean + nanoda) and
`paranoid` (all six); a verdict is established only when every required
kernel accepts. See ADR 0023 and
`docs/proposals/2026-12-03-lean-independent-replay.md`.

```bash
cargo test -p fission-dir --lib formal::replay:: -- --include-ignored --nocapture
```

`replay_costs_on_the_optimizer_corpus` replays an even sample of 24
rewrites under each profile (about fifteen minutes); the other two Lean
tests take a few minutes.
