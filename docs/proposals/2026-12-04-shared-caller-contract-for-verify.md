# Share a proven caller contract between verification snapshots

## 1. Baseline row anchor

Family D in [#1549](https://github.com/fission-systems/Fission/issues/1549)
covers both concrete and symbolic tiers for the two entries below in
`crates/fission-sleigh/testdata/a64_csel_select.so`. Main commit
`5d0c6e24296454f956f3baf8dea782868704ce02` lists all four rows in the verify
baseline. [PR #1633](https://github.com/fission-systems/Fission/pull/1633)
added the concrete rows when it began applying each snapshot's declared
return conversion.

The [hosted semantic gate](https://github.com/fission-systems/Fission/actions/runs/47284490972)
at that exact source commit measured the following using CLI SHA-256
`69a5ecc5091cdf92d9190f4b21e58f03913947bdbe96a1522e74d195fea301b4`.

| Entry | Function | Concrete | Ground truth | Symbolic counterexample |
| --- | --- | --- | --- | --- |
| `0x103dc` | `sel_zero` | Diverged, 49/49 compared, 12 disagreements | Equivalent, 256/256 agreed | `(0, 0x80000000)` |
| `0x103e8` | `sel_two` | Diverged, 343/343 compared, 147 disagreements | Equivalent, 256/256 agreed | `(0, 0, 0xffffffff)` |

All four D entries remain in the current main baseline. The exact source
merge for #1916 is `8235603bf8384ae3ca21977a4499beef68e8cf4c`; its
[`verify-gate / Semantic verification` check passed](https://github.com/fission-systems/Fission/actions/runs/47577903947/job/145855884596)
after the V1–V3 changes. A source diff from that merge to current main
(`ed17feb`) shows no later changes under `fission-dir`, `fission-decompiler`,
`fission-pcode`, `fission-midend-*`, or `fission-emulator`; the later contract
change is outside the verifier path. The counts above remain historical
per-row measurements at `5d0c6e2`; this proposal does not claim new
per-row denominators.

The first concrete witness on each row has PreHIR return `4294967295`
and HIR return `-1`. Machine checks on the symbolic inputs observed W0
equal to `0x80000000` and `0xffffffff` respectively. Those checks and
the alternative symbolic modes below used the older exploratory CLI
SHA-256 `97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6`
with unrecorded source revision. On that CLI, the two concrete checks
agreed on 49/49 and 343/343 inputs before #1633's conversion was measured
on main.

Reproduce one row with `fission_cli verify <binary> --addr <entry> --tier <tier> --json`.
The machine observations use `fission_cli call` with the same raw words in
the emulator. The fixture's C source declares every parameter and return
as `int`.

## 2. Owner proof

- SLEIGH/raw p-code. The relevant instructions are `cmp w0, #0`,
  `csel w0, wzr, w1, lt` or `csel w0, w1, w2, lt`, and `ret`. The
  selected word in each machine witness matches the source.
- Decompiler type context and artifact boundary. PreHIR's declarations for
  the selected value parameters and return are unsigned. Printed HIR's
  declarations are signed, in agreement with the checked-in C source.
  `fission-decompiler/src/facts/facts.rs` builds function hints by merging
  several sources. `fission-pcode/src/midend/orchestrate.rs` captures
  PreHIR before applying the typed presentation hints to HIR. The raw
  PreHIR storage abstraction and HIR's source-level declaration therefore
  describe different caller domains at comparison time.
- Verifier. Default symbolic comparison observes the distinct language
  values. Exact-scalar is inconclusive on return signedness. Explicit
  bit-pattern comparison reaches UNSAT over the selected result bits, then
  declines to claim agreement because one or more parameter
  interpretations differ. The typed boundary needs reconciliation before
  changing how the verifier interprets any of these outcomes.

## 3. Generality and invariant

Resolve one ABI-level mapping of input and result storage to semantic types
using independent, attributed prototype evidence. Both snapshots must
receive the same words through that mapping. Keep the internal expression
widths, extensions, comparisons and integer conversions of each tree.
Convert values explicitly at entry or return where the mapping requires it.

When prototype evidence is missing or disputed, retain the explicit
incompatible-domain verdict or compare only under the stated assumptions.
Two equal raw words used under different meanings cannot establish a
source-level equivalence on their own.

## 4. Risk and ownership check

The open contract decision is whether the authoritative interface belongs
in the decompiler's returned analysis artifact or in the existing typed
type-context consumed by DIR. Prefer one resolved interface from the
ABI/type owners with provenance. The verifier must apply its boundary
semantics without copying type recovery or substituting a HIR-inferred
type for evidence about the actual caller. Existing FID, DWARF, and
structural hints have different provenance and cannot be accepted merely
because they appeared in the merged preview hints.

Rewriting the PreHIR local types wholesale could change branches and
arithmetic and hide exactly the error DIR is meant to catch. Keeping the
boundary conversions explicit preserves the solver's current language-value
negative controls.

## 5. Validation matrix

| Check | Expected evidence |
| --- | --- |
| Both AArch64 select functions, both comparison tiers | Default verdict uses the proved caller mapping and catches a changed selected word. Include negative and nonnegative conditions, and high-bit argument values. |
| Signature controls | An unresolved or conflicting prototype cannot produce stronger assurance. Internal narrowing, a flipped signed test, and different result words must still be detected. |
| x86-64 Family C controls | Retain all four integer return-conversion fixes and the Boolean and signedness controls from PR #1633. |
| Independent builds | Record the CLI SHA-256 for each git revision and run `verify_gate.py run --jobs 4`, `check`, `delta`, and the 13-fixture mutation sweep. Remove the four Family D baseline lines only once all four stop reproducing for the intended reason. |
| Output stability | Inspect the printed tree and raw lift before and after. Measure changed output with the repository's quality workflow where applicable. |

## 6. AI review and firewall

Local verification and source inspection only. No external or cross-model
review was used.

## 7. Review notes

This is a design proposal. It records a boundary mismatch, keeps the
baseline intact, and makes no claim that the four rows have been fixed.
