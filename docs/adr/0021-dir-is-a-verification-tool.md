# ADR 0021: DIR is an internal verification tool, not an output surface; semantic equivalence is the primary quality target

**Status:** Accepted
**Last verified:** 2026-12-03
**Supersedes:** the "validated reconstruction product" parts of
[ADR 0014](0014-dir-product-vs-prestructure-substrate.md) (§1 table row
"DIR", §3, the `fission-dir` rows of §6 and its follow-ups). ADR 0014's
vocabulary split (PreHIR vs DIR), its p-code foundation rule (§2) and its code
rename (§5) stand.
**Amends:** [ADR 0006](0006-decompiler-quality-change-gate.md) and
[ADR 0018](0018-decbench-is-not-a-correctness-oracle.md) (what a quality claim
is judged by)
**Related:** [ADR 0015](0015-single-output-surface.md) (one output surface),
[ADR 0017](0017-ghidra-is-not-an-oracle.md),
[ADR 0019](0019-freshbench-is-the-benchmark.md),
[ADR 0020](0020-unified-evidence-contracts.md)

## Context

ADR 0014 described DIR as a second product: a validated reconstruction beside
HIR that would carry an assurance band (Proven, Path Validated, ...) on its
output. That product never shipped. What did ship, and what is used, is the
verification side of `fission-dir`:

- `verify --tier ground-truth` runs the function's machine code in
  `fission-emulator` and interprets the tree the pseudocode is printed from
  (`printed_hir`, not an earlier snapshot), with the same arguments, memory and
  stubbed call results. It compares the return value, every call in order
  with its argument registers, and every byte stored outside the frame. It
  is the CI verify gate (`.github/verify-gate/`).
- `verify --tier concrete` and `--tier symbolic` compare PreHIR with HIR (a
  transition diagnostic; blind to a bug both share).
- `call` runs one function in the emulator with chosen arguments.
- The `metamorphic` module and the `ground_truth_*` integration tests.

Beside it, `fission-emulator`'s `native_differential` test already plays the
role of an instruction-level tier: single instructions (curated, and random
byte strings the decoder accepts) run from the same random state on the host
CPU and in Fission's lift and interpreter, comparing every register, flag,
vector register and buffer byte (ADR 0017 §2.1).

The product contract in `product.rs` (`DirArtifact`, `DirCandidate`,
assurance reports) and the native pure-region reconstructor (`native/`)
have no user outside the crate. The one exception in `product.rs` is the
foundation identity (`PcodeFoundation`, `FoundationIdentity`), which
`fission-quotient` uses; it names the validated p-code a check ran against
and belongs to the verifier. ADR 0015 already settled that Fission has one
output surface.

At the same time, the measurement surface moved away from similarity:

- ADR 0018: GED and the type metric measure similarity, not correctness;
  correct code can score worse.
- The 2026-11-13 classification of the 48 functions `verify` reported
  Diverged on an x86-64 probe found 39 decompiler defects. All of them were
  builder and statement-level: a value read at its use instead of its
  definition, a backward branch inside one instruction dropped, a wrong width
  or extension, an unsound mask drop. None was caused by the structurer.
- A structuring ablation on the FreshBench sample (2026-12-03, 910 rows)
  turned every alternative structuring driver off: 11 rows changed and GED
  distance moved 0.3%. Goto count, which the structuring selector minimizes,
  is uncorrelated with GED and says nothing about whether the code is right.

The model for the tool is DiffVerify (`kuna-verify`), which the maintainer
wrote for Kuna: it executes a function's p-code and the decompiler's final
IR from the same sampled machine states and reports the first input on which
they disagree, with `localize` (which rule to inspect), `mutate` (how many
deliberate IR changes the checker catches), concolic input search and an
instruction-level tier. Kuna uses Unicorn and an SMT solver for its
independent references. Fission does not take those dependencies.

## Decision

### 1. DIR is a verification tool

`fission-dir` is Fission's internal debugging and verification tool. It
checks the decompiler; it does not produce an output of its own.

- Nothing it computes is printed as pseudocode, attached to `decomp` output
  as an assurance band, or offered as an alternative reconstruction.
  `verify`'s JSON verdicts are a diagnostic report, not a decompile product.
- The oracle is the p-code foundation (ADR 0014 §2) executed by
  `fission-emulator`, and, for properties over all inputs, `fission-solver`
  over the same op, memory and ABI model. PreHIR and HIR are the things
  checked, never the reference.
- The checked side is the tree the pseudocode is printed from. A check of an
  earlier snapshot does not support a claim about the output.
- Engines are Fission's own: the `fission-emulator` interpreter (the JIT was
  removed in #1607) and `fission-solver`. No Unicorn, no SMT bindings, no
  external execution engine. Native execution is allowed only as the existing
  instruction-level differential in `fission-emulator`'s tests, on single
  generated instructions, never on corpus binaries. ADR 0026 allows one narrow,
  external exception: Csmith-generated programs and their reconstructions may
  execute natively only inside a Linux sandbox, outside `fission-dir` and `verify`.

### 2. Semantic equivalence is the primary quality target

- The first question about a decompiler change is whether `verify` moved:
  functions Equivalent, Diverged, refused, and the sample count behind each
  verdict. A change that turns an Equivalent function Diverged is a
  regression whatever any similarity metric says.
- A `goto` is not a failure. Goto count, line count, GED and the type metric
  are readability and similarity signals (ADR 0018). They rank outputs that
  are already equivalent; they never justify one that is not.
- Verdicts are compared with their sample counts: a function that agreed on
  fewer runs (for example because a goto-heavy output covers fewer paths) is
  not "more equivalent", and an Equivalent→Diverged change is checked per
  sample before it is called a regression.
- ADR 0006's measurement rule still applies: no quality claim without a
  before/after run; the run is now `verify` on a fixed corpus first, then
  FreshBench for similarity.

### 3. Roadmap (from DiffVerify, on Fission's engines)

Ordered by value. Each item is its own PR with tests that fail when the
check is broken on purpose.

1. **Symbolic tier against the foundation.** `--tier symbolic` compares
   PreHIR with HIR today. Compare the printed tree with the p-code instead,
   through `fission-solver`, so a property is proven over all inputs (or a
   counterexample found) for loop-free functions, then bounded loops.
2. **`localize`.** For a Diverged function, re-run the check at each pipeline
   stage boundary (builder, normalize, structuring, presentation) and report
   the first stage whose tree disagrees with the foundation on the failing
   input.
3. **`mutate`.** Apply deliberate, semantics-changing IR edits and report the
   share the checker detects. This measures the verifier, not the
   decompiler, and is how a vacuous check is found.
4. **Input search.** Concolic search with `fission-solver` for inputs that
   reach paths the fixed samples miss.
5. **Corpus baseline.** `verify` over the FreshBench sample (and the CI gate
   corpus) tracked as a baseline, reported beside FreshBench numbers in
   decompiler PRs.

### 4. What is retired

- The DIR-product contract: `DirArtifact`, `DirCandidate`, assurance bands as
  an output, and the "selective CLI/API surface" follow-up of ADR 0014.
  Remove that code (the product types in `product.rs` and the `native` region
  reconstructor) in a separate PR after confirming it has no user; until then
  it is not extended. `PcodeFoundation` and `FoundationIdentity` stay: they
  identify the oracle a check ran against (used by `fission-quotient`, until
  that crate was removed after v1.2.0).
- The name stays `fission-dir` for now. A rename to `fission-verify` is
  mechanical and can follow once the retired code is gone.

## Consequences

**Positive**

- One output surface with a checker beside it, instead of a second product
  that never shipped.
- Decompiler work is judged by whether the output does what the machine code
  does, which is what users need and what similarity metrics cannot see.
- The verifier's own quality becomes measurable (`mutate`), so a check that
  cannot fail is caught.

**Costs and risks**

- `verify` refuses some functions (incomplete decode, unstubbable calls);
  equivalence numbers cover the checked set only, and the refused count must
  be reported beside them.
- Sampling is not proof. Until the symbolic tier compares against the
  foundation, Equivalent means "agreed on N samples".
- Call effects are stubbed on both sides; a callee's out-parameter writes are
  not checked.

**Follow-ups**

- The roadmap in §3.
- The product-code removal PR in §4.
- `docs/PROJECT_MAP.md`, `docs/architecture/ARCHITECTURE.md` and the crate's
  own docs describe `fission-dir` as a verification tool (this PR).
