# FVI-00 — What Fission's Lean checks establish

Baseline [`b6843e90fdad26cab3f60ecd0ba6fb2601fbe9b2`](https://github.com/fission-systems/Fission/commit/b6843e90fdad26cab3f60ecd0ba6fb2601fbe9b2),
`main` at audit start on 2026-12-18. See the [word simplifier inventory](2026-12-18-fvi-00-solver-rewrites.md)
for the first algorithm target.

**Finding.** Fission can check individual equalities in a pure P-code
expression language. It has no checked general preservation theorem for
a Fission algorithm and no proof connecting the Rust simplifier to Lean.
The pinned suite also has a reproducible failure classifying an invalid
proof. No checker, rule or test was changed for this audit.

## Evidence by kind

| Question | Evidence at the baseline | Limit |
| --- | --- | --- |
| General theorems | No Fission theorem or lemma declarations in the two tracked Lean files | Library definitions and imported Lean facts supply semantics, without a pass proof |
| Concrete transformations | Rust exports an equality for a fixed expression pair. A checked proof covers every assignment to its declared arguments, or a closed equality for constants | Fixed syntax, width and observation. No quantification over all matches of a Rust rule |
| Differential testing | The Rust harness compares generated Lean terms against the P-code interpreter and seeds wrong answers. Separate Rust solver tests compare original and simplified expressions | Finite evaluations. No Lean model of the solver at this revision |
| Unproved assumptions | Input correspondence, legal domains, lift accuracy, operation semantics and observation adequacy | The equality has no general precondition language or proof of domain validity |
| Implementation behavior | Width and shape checks, stale manifest rejection, comparator result handling and required-kernel policy are implemented and tested | These are program checks. There is no Rust refinement theorem or end-to-end binary correctness result |
| Trust | Both the checker and replay depend on the same statement and semantic definitions | See the TCB below |
| Automation | Rust-only tests are eligible for ordinary test selection. Seven tool-dependent tests require explicit selection | No formal CI gate or release attestation |

## Source and claim boundary

The tracked Lake project contains `lean-toolchain` (Lean 4.36.0),
`lakefile.toml` (default library `FissionFormal`), `lake-manifest.json`
(no packages), `.gitignore`, `README.md` and the two files below.

- `formal/FissionFormal.lean` imports only `FissionFormal.PCode`.
  `formal/FissionFormal/PCode.lean` defines 19 functions in `Fission.PCode`.
  They cover boolean encoding, modular add/subtract/multiply, bitwise
  AND/OR/XOR, six comparisons, shift range testing and logical shifts,
  zero/sign extension and subpiece. Twelve `#guard` examples cover boundary
  values. There are no project axiom declarations.
- `crates/fission-dir/src/formal/expr.rs` defines `BitExpr`, input locations
  and `lift`. It follows definitions in order, shares input locations read
  before assignment, rejects partial overlaps and requires a written output.
  The caller chooses value spaces. Values are 1–8 bytes. The 27 admitted
  opcodes include copy, integer and Boolean operations, comparisons, logical
  shifts, conversions, unary negation/complement and carry/borrow forms.
  Some expand to several primitives. Boolean inputs use nonzero truth.
  Shifts keep the count's width and yield zero at or beyond the data width.
  Subpiece uses a checked constant byte offset converted to bits.
  Memory, branches, FP, arithmetic right shift and division are outside
  this lift. No ISA decode, fault or whole-state relation is modeled.
- `crates/fission-dir/src/formal.rs` checks 1–64 **bit** expression widths,
  input references, operation-specific constraints and equal result widths.
  Lean's width parameter is a natural number. The exporter and byte lift
  therefore have different domains. Comparisons encode zero/one at the
  requested result width. `export_challenge` defines `lhs` and `rhs` and
  freezes `Fission.Obligation.obligation`. It binds artifact metadata,
  `fission-pcode-semantics/0` and `leanprover/lean4:v4.36.0` in the
  challenge text. The statement digest is SHA-256 of that source.
- In `formal/tests.rs`, `rewrite_obligation` requires the same output
  location, maps the rewritten expression's inputs back to the original
  locations, and hashes the Rust debug rendering of the pair. This is a
  harness identity, with no independent source revision or stable IR wire
  format. The corpus drives `OptimizationRules::try_optimize` in
  `crates/fission-pcode-ir/src/pcode/optimizer/rules/mod.rs`. The production
  driver also uses `try_optimize_with_tracker_at` with additional contextual
  rules. Neither path is the solver's `simplify_expr`.

## Checking and replay

[Issue 1348](https://github.com/fission-systems/Fission/issues/1348) owns
the obligation and [issue 1349](https://github.com/fission-systems/Fission/issues/1349)
owns independent checking. Both remain research work. The
[M0 report](../proposals/2026-12-02-lean-proof-obligations-m0.md) and
[replay report](../proposals/2026-12-03-lean-independent-replay.md)
record prior runs. [ADR 0021](../adr/0021-dir-is-a-verification-tool.md)
keeps DIR internal. [ADR 0023](../adr/0023-independent-proof-replay-shares-its-statement.md)
defines the shared trust boundary.

1. `LeanChecker::run_comparator` re-exports the challenge and checks the
   manifest's statement, artifact, semantics and toolchain before invoking
   comparator. The trusted challenge uses a generated `sorry` placeholder.
   It is never a completed proof. `Prover::Kernel` and
   `Prover::NativeBitBlast` supply untrusted replacements.
2. The checker creates a temporary project, copies the semantics, writes a
   dedicated manifest and targets, invokes `lake comparator` with GNU
   timeout and compares project digests before and after, excluding
   `.lake`. Bubblewrap isolates solution builds. Comparator checks the
   theorem and referenced definitions, axiom closure and kernel acceptance.
   Strict permits only `propext`, `Quot.sound` and `Classical.choice`.
   A tactic that closes during preprocessing can pass. A proof requiring
   a native evaluation axiom cannot. `Verdict` distinguishes rejection,
   unsupported export, stale input, missing tool, checker error and timeout.
3. `formal/replay.rs` builds a profile from a closed kernel set, records
   binary hashes, supports caller pins and can use a private copy of a
   supplied export. `lean` requires Lean default. `independent` adds nanoda.
   `paranoid` requires those two plus Lean paranoid, lean4lean, con-leche
   and con-ron. Six binaries represent four designs. `decide` requires a
   proved comparator verdict, every required kernel accepted and no reported
   non-acceptance. A crash, missing outcome or timeout leaves assurance
   unestablished. The tests' default policy records identities with an empty
   pin set. `Kernel::files` includes Linux's `libleanshared.so`.
4. `ReplayKey` binds the statement, artifact, proof source or export digest,
   semantics and toolchain strings, axiom list, profile and required
   kernel hashes. `ReplayCache` stores established records, verifies the
   requested key and relies on a trusted directory. Replay itself ignores
   the cache. The key has no separate digest for the imported semantics
   tree, comparator implementation or Rust sources. An unchanged version
   string alone cannot establish freshness after such edits.

**Residual TCB.** Trust the choice and authenticity of the artifact, the
Rust lifter, input mapping, exporter, semantic definitions and their
agreement with the interpreter. Trust Lean elaboration/export, comparator
statement and axiom checking, required kernels, binary resolution, the
Rust exit/output classifier and replay parser, sandbox, host and evidence
storage. Independent kernels reduce reliance on one type checker. They
share the same upstream claim. Neither a rendered program nor the original
machine instruction is checked here.

## How to interpret a test run

- `formal/tests.rs` has ten default tests for deterministic export, masking,
  closed terms, comment handling, invalid claims, stale evidence, strict
  config, verdicts, corpus stability and lift behavior. The corpus test
  requires more than 100 rows and repeatable statement digests. It prints
  evaluator refutations without asserting there are none.
- Four opt-in tests cover Lean/interpreter correspondence, checker
  acceptance and rejection, optimizer proof attempts, and reproduced
  counterexamples. Correspondence uses seed `0x5eed_1348`, 4,000 programs
  of one to five operations at 1, 2, 4 or 8 bytes, all 27 opcodes and 40
  deliberately flipped expectations. It checks the exact error set.
  Adversarial fixtures include changed definitions, a weaker theorem, a
  forbidden axiom, native evaluation and a nonterminating build.
- `formal/replay/tests.rs` has seven default tests for hashing, binary
  identity, parsing, profile composition, required outcomes, configuration
  and cache integrity. Three opt-in tests cover three real rewrites across
  the three profiles, malicious/stale inputs and sampled cost. They exercise
  corrupt exports, transitive axioms, pin mismatch, unsuccessful kernels,
  timeout and sandbox write attempts. The cost test filters out evaluator
  counterexamples and seeks an accepted solution for each sampled claim.
  Its default 24 obligations are a sample.
- `optimizer_rewrites` selects 20 P-code opcodes, fixed shapes and sampled
  constant pairs. Boolean operands use byte width and constants 0 and 1.
  Failed lifts are recorded separately. The interpreter searches exhaustively
  up to 16 total input bits, otherwise it tries 20,000 generated assignments.
  Absence of a witness does not establish the claim.
- `optimizer_rewrites_through_the_checker` first tries kernel tactics and
  then `bv_decide` under the same strict policy. It asserts absence of a
  refuted row classified other than `Neither`. That condition also catches
  `NativeRefused` with a witness, even though refusal is not acceptance.
  It does **not** require every row to be proved, a fixed population or a
  zero failure count. `Neither` can include operational failures. Inspect
  the detailed output and classification counts. `FISSION_FORMAL_LIMIT`
  uses a stride and can exceed the requested count in this test.
  `FISSION_FORMAL_ONLY` filters only the optimizer proof run.

## Reproduction on the pinned revision

Linux x86-64 cloud worktree, two CPUs, 8 GiB memory limit, Rust 1.100.1,
Lean 4.36.0 (Lake 5.0.0-src+611c117), bubblewrap 0.12.0 and GNU timeout
9.7. Cold Rust build, reused artifacts for subsequent test filters. Set
`FISSION_LAKE` to the absolute Lake binary from the pinned distribution.
Commands from the repository root split the 24 formal tests into 22 plus
two long runs. The first Rust-only command overlaps the 22.

```bash
export CARGO_BUILD_JOBS=2 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
(cd formal && lake build)
cargo test --locked -p fission-dir --lib formal::
cargo test --locked -p fission-solver --test integration word_simplify:: -- --test-threads=1

export LEAN_NUM_THREADS=1
unset FISSION_FORMAL_ONLY FISSION_FORMAL_LIMIT
cargo test --locked -p fission-dir --lib formal:: -- --include-ignored \
  --skip optimizer_rewrites_through_the_checker --skip replay_costs_on_the_optimizer_corpus \
  --nocapture --test-threads=1
cargo test --locked -p fission-dir --lib formal::replay::tests::replay_costs_on_the_optimizer_corpus \
  -- --ignored --exact --nocapture --test-threads=1
cargo test --locked -p fission-dir --lib formal::tests::optimizer_rewrites_through_the_checker \
  -- --ignored --exact --nocapture --test-threads=1
```

**Environment failure and recovery.** The first 22-test attempt exited
101 with 19 passes and three failures (checker acceptance, malicious/stale
replay, real rewrites). The host lacked `/run/user`. A minimal comparator
probe reported that bubblewrap could not create that mount on its read-only
root. Rust reported `KernelRejected("Child")` for the child exit. A test
expecting any rejection can even pass for this reason. Discard that attempt
as positive comparator evidence. A private outer mount namespace provided
the empty mount point for the rerun. The inner comparator sandbox, source,
toolchain, policy and assertions stayed unchanged. On a host with the same
layout, run the Lean-backed commands inside the following shell, with
`TMPDIR` set to a writable workspace directory.

```bash
bwrap --bind / / --tmpfs /run --dir /run/user --dev-bind /dev /dev \
  --proc /proc --unshare-pid --die-with-parent -- bash
```

| Check | Observed result |
| --- | --- |
| Lake build | Exit 0, six jobs on Linux and on Apple silicon macOS |
| Rust formal baseline | Exit 0, 17 passed, seven ignored, 3.64 s after a 13m34s build |
| Solver word simplifier | Exit 0, 17 passed, 0.07 s of test time, Rust only |
| 22 tests after mount repair | Exit 101, 20 passed, two failed in 312.05 s. See the two individual reruns below |
| Interpreter correspondence within that run | Passed in 39.6 s. Exactly 40 seeded errors and no others across 4,000 cases |
| Wrong rewrites within that run | Four rejected pairs with kernel-reproduced counterexamples, including an out-of-domain Boolean |
| Real rewrites within that run | IntMult (4 bytes), IntSLess (8), IntLeft (2) established under all three profiles |
| Malicious/stale replay on corrected host setup | Exit 0, one passed in 104.11 s |
| Invalid tactic classification on corrected host setup | Exit 101, one failed in 37.13 s. Expected BuildFailed, got KernelRejected("Child") |
| Replay cost test | Exit 0, one passed in 973.88 s. All 24 sampled proofs established per profile. Median 4.08 s lean, 3.79 s independent, 21.38 s paranoid. 72 exact cache hits among 144 probes |
| Optimizer proof attempts | Interrupted unfiltered run and separate opcode/width results below |

### Two distinct failures after mount repair

The crash control in `formal/replay/tests.rs:581` initially observed exit 1
instead of 139. Bubblewrap refused the symlink destination `/usr/bin/sh`.
A regular-file copy of the same system shell, verified byte-identical,
first on PATH restored the intended crash status in a comparator probe.
The exact replay test then passed, including kernel disagreement, crash,
timeout and sandbox write controls. No checker or fixture was substituted.

The invalid tactic test still failed at `formal/tests.rs:1174`. To reproduce
the two focused runs on this host, use the private namespace above and a
fresh workspace directory for the shell copy.

```bash
mkdir -p "$TMPDIR/posix"
cp -L /usr/bin/sh "$TMPDIR/posix/sh"
cmp /usr/bin/sh "$TMPDIR/posix/sh"
export PATH="$TMPDIR/posix:$PATH"
ulimit -c 0
cargo test --locked -p fission-dir --lib formal::replay::tests::malicious_or_stale_inputs_never_establish_assurance \
  -- --ignored --exact --nocapture --test-threads=1
cargo test --locked -p fission-dir --lib formal::tests::the_checker_accepts_proofs_and_refuses_everything_else \
  -- --ignored --exact --nocapture --test-threads=1
```

A minimal malformed solution with the same Lake version returned exit 1
and emitted both `error: build failed` and `error: Child exited with 1`.
`formal.rs:486–503` matches the generic exit line as a kernel label
before checking for build diagnostics. The default
`classify_keeps_the_outcomes_apart` build fixture omits the trailing
child exit line. The submission was rejected. The reason is wrong, with
no evidence of a kernel rejection. The rest of that test after the failing
assertion did not execute. A separate fix should test the combined log,
distinguish child/tool failures from actual kernel labels, preserve nanoda
rejection and timeout behavior, and rerun the full adversarial test without
weakening its assertions.

### Optimizer population and outcomes

The generator stated 1,649 obligations. A further 312 rewrites were
skipped by the lift (100 IntDiv, 100 IntRem, 112 IntSRight). The README
quotes 1,642 cases and about 30 minutes for the optimizer, and about 15
minutes for replay. The M0 proposal records 1,649 stated cases and 1,637
acceptances. These are historical observations. The README count is not
the population at this SHA.

The evaluator found eight witnesses with byte value 2. In the unrestricted
byte model `BoolAnd(2,2)` gives 1, while copying 2 gives 2. The other cases
are `BoolOr(x,x)` and both orientations of `BoolAnd(x,1)`, `BoolOr(x,0)`
and `BoolXor(x,0)`. Each needs a justified Boolean domain or a different
transformation. This does not show that a noncanonical Boolean is reachable
in a particular binary. Prove the input invariant at the producer or retain
the outstanding obligation.

The unfiltered run stopped during an environment interruption after 1,223
per-case log entries, before the final assertion. Retain 1,208 entries
through `IntLess<1>` and discard the partial 15 entries for `IntLess<2>`.
The harness assigns each index once using an atomic counter and logs a
result after each check. The generator orders groups by opcode and operand
size. To recover the remaining groups, the same test ran with
`FISSION_FORMAL_ONLY` and no limit. The filters use byte widths.

```bash
for group in 'BoolAnd<1>' 'BoolOr<1>' 'BoolXor<1>' \
    IntLess\<{2,4,8}\> {IntSLess,IntLessEqual,IntSLessEqual}\<{1,2,4,8}\>
do
  FISSION_FORMAL_ONLY="$group" cargo test --locked -p fission-dir --lib \
    formal::tests::optimizer_rewrites_through_the_checker -- --ignored --exact \
    --nocapture --test-threads=1 || exit 1
done
```

| Evidence | Rows | Kernel | Clean fallback | Forbidden axiom | Neither | Refuted subset |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Retained log through IntLess (1 byte) | 1,208 | 1,191 | 17 | 0 | 0 | 0 |
| 18 completed filtered runs | 441 | 414 | 15 | 4 | 8 | 8 |
| Combined | 1,649 | 1,605 | 32 | 4 | 8 | 8 |

**1,637 strict acceptances.** The four axiom refusals were BoolOr and
BoolXor with true, both orders. These remain unproved under this policy.
All eight rows in Neither had evaluator witnesses. There was no accepted
row with a witness. These are optimizer corpus results only.

The 18 filtered runs exited 0 in about 18½ minutes combined on two
workers. Their 15 comparison groups had 28 rows each and their three
Boolean groups had seven each. The audit reconciled all 59 distinct opcode/size
groups against the generator total and checked the contradiction condition
on the combined per-case log. The harness does not log a statement digest
on every line, so this is a count reconciliation. Per-digest attestation
remains open. The interrupted run has no final exit status. There is no
single green full-suite run or uninterrupted timing to report.

## CI and next steps

At this revision `.github/workflows/ci.yml` handles `pull_request` and
`merge_group`. Running `scripts.ci.change_plan.plan` on just
`formal/FissionFormal/PCode.lean` for both selected the Rust lane
(security, lint, pass gate, tests and WASM). Changing the Rust checker
can also select the native fixture replay and Verify gate. Neither runs the
Lean replay protocol. The workflow and xtask sources have no Lean install,
Lake build, explicit ignored formal suite, scoped proof registry or formal
release gate. The module is exported by `fission-dir/src/lib.rs` with no
product call site found. Ordinary Rust builds remain Lean-free.

The open-PR review at audit start included symbolic and abstract capability
work (#2650), emulator changes (#2663, #2568) and evolving xtask commands
(#2653, #2655, #2656, #2659, #2660). No competing formal initiative or
word simplifier PR was identified in the search. Refresh source mappings
before implementing the next changes.

The first algorithm milestone needs a typed solver model, per-rule guards
and proofs, correspondence with actual Rust matches and a composed pass
theorem. Include Known Bits and Range before claiming preservation of the
default pass. Treat the existing artifact checker as a separate evidence
source. See [the design proposal](https://github.com/fission-systems/Fission/pull/2664).
