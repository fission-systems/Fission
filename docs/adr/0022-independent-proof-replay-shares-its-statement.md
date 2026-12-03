# ADR 0022: Independent kernels check the proof, not the statement

**Status:** Accepted 2026-12-03, as an optional external adapter. It is not
linked as a library, not in default builds, and not called by the product.
**Last verified:** 2026-12-03
**Related:** #1349 (this replay), #1348 (obligations and semantics),
[ADR 0017](0017-ghidra-is-not-an-oracle.md), [ADR 0020](0020-unified-evidence-contracts.md);
measurements in
[`docs/proposals/2026-12-03-lean-independent-replay.md`](../proposals/2026-12-03-lean-independent-replay.md)

## Context

#1348 states a claim about Fission's IR as a Lean theorem. `lake comparator`
then accepts a proof of it when three things hold:

- the theorem and its definitions match the challenge;
- its axioms are permitted;
- Lean's kernel checks it.

#1349 replays the same export through other kernels bundled with the
toolchain:

- `leanchecker-paranoid`;
- `lean4lean`;
- `nanoda`;
- `con-leche` and its Rust port `con-ron`.

The tempting reading is "six kernels agree, so the claim is six times as
certain". This ADR records why that is wrong, and what such a verdict does
and does not mean.

## Decision

1. **A verdict names the kernels it rests on.** A replay profile lists the
   kernels it requires. Each is resolved to a binary in the pinned toolchain,
   and its SHA-256 is recorded and can be pinned. The assurance holds only
   if comparator accepts and **every** required kernel accepts. There is no
   vote. A rejection, a crash, a timeout or a kernel that did not run leaves
   the assurance unestablished.
2. **Independence is counted in designs, not binaries.** `leanchecker-paranoid`
   is Lean's own kernel with more checks, and `con-ron` is a port of
   `con-leche`. The bundled set holds four designs: Lean's kernel,
   lean4lean, nanoda, and con-leche.
3. **Kernels are a closed set.** comparator runs an external kernel as a
   command and believes its exit status. A command that reads nothing
   therefore "accepts" every export, as a test demonstrates. A caller cannot
   name a command; it can only name a `Kernel`.
4. **A rejected proof is not a counterexample.** This carries over from
   #1348: no kernel's rejection is evidence that the claim is false.

## What every kernel shares (the residual TCB)

More kernels do not reduce trust in anything upstream of the export:

| Shared component | Failure it would hide from every kernel |
|---|---|
| `formal::lift` and the obligation exporter (Rust) | a claim about the wrong expression |
| The semantics library (`formal/FissionFormal/PCode.lean`) and its tested, not proved, agreement with `fission-emulator`'s P-code interpreter | a claim in the wrong semantics |
| comparator's statement and definition comparison | an easier statement accepted as the challenge's |
| comparator's axiom-closure check | a forbidden axiom accepted |
| `leanexport` (one exporter, in the toolchain) | a term exported differently from the one elaborated |
| the bubblewrap sandbox | a solution that alters what is judged |

The kernels guard against one failure: a kernel accepting an ill-typed proof
term. On the 24 sampled optimizer rewrites and three replayed real rewrites
they never disagreed (see the proposal), so their measured value here is zero
findings, at a cost of about 4.4× in latency under `--paranoid`.

Outside the theorem altogether: whether P-code models the instruction,
whether the lifted expression models the P-code (ADR 0017), and
whether any rendered C does. A verdict is about the stated theorem under its
semantics.

## Consequences

- Replay is an optional external adapter (decided 2026-12-03). Nothing in
  Fission links a checker library or vendors a checker; kernels run as the
  toolchain's own binaries through comparator. Lean stays absent from
  default builds, and the replay tests are `#[ignore]`.
- If Verify ever reports a formal tier, it reports the profile's kernels
  and their binary digests with the verdict, never just "verified".
- Reducing the shared TCB means more than adding kernels:
  - a second, independently written exporter or statement comparison;
  - or proving the agreement between the semantics library and the
    evaluator, instead of testing it.
