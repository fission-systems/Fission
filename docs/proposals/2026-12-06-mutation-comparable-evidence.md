# Compare mutation detection on the same verified inputs

## 1. Baseline row anchor

The original 13 x86-64 fixtures from the semantic verification goal were
measured with `verify --tier all --mutate --mutate-sites 2 --runs 64`.
Each build had its own target directory. The full semantic gate still
reproduced all 28 baseline divergences in both builds.

| Build | Commit | CLI SHA-256 |
| --- | --- | --- |
| Main | `1622f3170dcfdf90a6fe1b916ff036b4352a2af9` | `e8a118203c86b6dda573fe89c9db4b62a2a18fa463fef800295488180c5cfcc4` |
| V2, report incomplete checks as inconclusive | `7da8cee280da61570616569d242cd4bb95deeec7` | `777d6b6414b960000745e30cad595483437652a4c68f1ba8f403dbaa797b73c0` |

| Tier | Main killed / decided | V2 killed / decided | Inconclusive, main / V2 | Previously killed mutants excluded |
| --- | ---: | ---: | ---: | ---: |
| Concrete | 46/117 | 37/47 | 0 / 0 | 9 |
| Ground truth | 147/211 | 79/109 | 8 / 4 | 68 |
| Symbolic | 2/2 | 2/2 | 2 / 2 | 0 |

All 552 shared fixture, address, tier and operator cells retained their counts.
V2 excluded 246 cells. Concrete lost 70 decided mutants and ground truth
lost 102 decided mutants. The larger reported fractions under V2 follow
from the changed population. Per-cell counts do not identify individual
mutants or the input cases that exposed them.

## 2. Owner proof

`fission-dir/src/mutate.rs::kill_matrix` accepts a function when the
unmodified tier returns the category `equivalent`. The aggregate gate
verdict therefore controls which mutants enter the experiment. V2 changes
that verdict for partially checked functions while preserving their checked
counts. The mutation path then excludes all inputs from those functions,
including ones with valid prior agreement.

The concrete loop in `fission-dir/src/diff.rs` and the ground-truth suite
in `fission-dir/src/ground_truth.rs` determine which individual cases
agreed. Their public reports expose aggregate counts. Ground truth also
returns selected witnesses. The mutation driver's category callback
cannot recover a complete set of agreed case identities from either
report. The CLI can select options and serialize results from the owner.

## 3. Generality and invariant

Record the input identity and outcome at the point where each tier compares
its observations. A concrete identity includes argument bits and the
observation scope. A ground-truth identity also includes the initialized
memory, the state policy and its admissibility, and the observations the
tier committed to compare. Distinct planned cases that happen to supply
the same input keep their plan ordinals. A plan change or an observation
model change may make prior evidence incomparable.

For each sampled tier, first record the subset on which the unmodified
trees and the applicable reference agree. Replay the same inputs for each
mutant. A kill requires a semantic mismatch on at least one of those
inputs. A survivor requires all inputs in that subset to be checked and
still agree. No agreed input, an unsupported operation, or a failed
comparison without an observed semantic mismatch yields an inconclusive
mutation result. Keep synthetic and native-admissible evidence visible.
Symbolic retains its separate solver contract.

For a before/after verifier comparison, freeze the reference tree and
mutation inventory, and compare the agreed input intersection. Use the
fixture digest, function address, mutation operator, source-site ordinal
and reference and mutant tree digests to identify the exact mutant. The
walk ordinal alone changes when a statement is added or removed. Record
added, removed and incomparable mutants and input cases. A decompiler
change that changes the inventory requires an additional per-build
measurement with those populations reported separately. Preserve the
function's overall verification verdict and its full checked denominator.

## 4. Risk and ownership

Keep per-case evidence scoped to mutation runs to bound the runtime and
output impact on normal verification. The comparison loops should expose
typed case observations to the mutation owner. A report schema change must
preserve existing aggregate fields and version the comparison evidence.
The open decision is how to replay a frozen reference tree through both
builds without depending on unstable internal IR serialization. Check that
choice against the canonical HIR contract before adding a replay interface.

The existing matrix also counts `suspect` as killed. Preserve the legacy
measurement for comparison and identify the actual observed mismatch and its
admissibility in the paired measurement. A harness error or unverified
sample must stay visible even if the overall function remains inconclusive.

## 5. Validation matrix

| Check | Required evidence |
| --- | --- |
| Thin original result | One agreed case and several rejected cases keep the whole-function inconclusive verdict. A mutant that changes the agreed case is killed on that case. |
| Mismatch on an unverified case | A mismatch outside the agreed subset does not count as a kill. A lost agreed observation without a mismatch yields inconclusive. |
| Replay scope | Changed initialization, policy or comparison scope is detected. Ground truth keeps native-admissible and synthetic witnesses distinct. |
| Changed mutation inventory | An inserted statement cannot cause two different mutants at the same walk ordinal to pair. |
| Historical 13 fixtures | Rerun both exact builds, tally decided and inconclusive mutants and checked cases per tier, and account for all 246 excluded cells. Compare kills on the paired inventory and show eligibility differences. |
| Whole semantic gate | Run gate, check and delta. Report each changed verdict and denominator and verify that mutation reporting leaves ordinary verdicts unchanged. |

## 6. Review notes

No external model or reference decompiler was used.

### Measured paired replay

Two instrumented quick-release builds of the commits in section 1 used
separate target directories. They logged the concrete and ground-truth
comparison events during the original command. The audit admitted V2's
partial-agreement rows to mutation replay only. Their ordinary verifier
verdict remained inconclusive. It matched mutants by fixture, function
address, tier, operator, site ordinal, instruction origin and a fingerprint
of HIR parameters, locals, return type and body. The ground-truth inputs
included the deterministic seed, planned ordinal, slot width and raw
argument words. The concrete inputs included the ordered argument values.

| Build | Instrumented CLI SHA-256 |
| --- | --- |
| Main | `1ff174f46de91a2654931e8e7aa700d4ce5470547108dc7b24095b1447e4f18a` |
| V2 | `bb9a9ee7d80e5eb7fa7b3d87a9bf7bc75e31d977c27643f6d10a56aa1289d64a` |

All 340 tier-specific mutants paired, including each operation that dropped
out of V2's default matrix. The observed case identities and classifications
matched across builds for all 16,866 concrete and 12,909 ground-truth input
observations, including original replays. The replay used the existing
early divergence limit, so those counts describe observed cases. Symbolic
was compared by solver verdict. A whole-tree debug fingerprint initially
differed for some functions despite matching site identities and
observations. The recorded run fingerprints execution structure and storage.

| Tier | Killed on originally agreed inputs, main / V2 | Survived, main / V2 | Inconclusive, main / V2 | Previously excluded kills confirmed |
| --- | ---: | ---: | ---: | ---: |
| Concrete | 46 / 46 | 71 / 71 | 0 / 0 | 9 of 9 |
| Ground truth | 123 / 123 | 64 / 64 | 32 / 32 | 60 of 68 |
| Symbolic | 2 / 2 | 0 / 0 | 2 / 2 | No exclusions |

All 24 differences between ground truth's legacy 147 kills and the 123
paired mismatches are `suspect` outcomes on input cases that previously
agreed. Eight of the 24 are in the group dropped from V2's default matrix.
The existing mutation summary counts them as kills. The stricter comparison
retains their observed suspicion and assigns the mutation an inconclusive
result. This same change in interpretation applies to both builds.

This experiment verifies equal detection under the paired criteria for this
V2 candidate. Standard `verify --mutate` still excludes partial-agreement
rows. The production case-observation interface and the stable mutation
identity contract remain open.
