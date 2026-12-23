# P-code+ P0-3a: per-backend capability contracts

Status: mechanical contract change plus one new count-only metric. No userop is promoted
to `Verified` on any backend by this change.

## What was wrong

`ImplementationAvailability::{AvailableUnverified, Verified}` and
`SemanticProvenance::VerifiedImplementation` carried a free `String` backend, and
`BackendIntrinsicCapabilities` held one availability per `(language, name)`. Consequences:

- Concrete, Symbolic, Abstract and DIR support could not be recorded separately; one entry
  answered for all of them.
- "Verified" meant "some backend named by a string verified it". A consumer that was not that
  backend could not tell, and the string was never checked against the consumer.

## What changed

- `SemanticBackend` (closed enum in `fission-pcode-ir`): `Concrete`, `Symbolic`, `Concolic`,
  `Abstract`, `NirLowering`, `PcodeOptimizer`, `NirNormalization`, `Dir`, `Solver`.
  It replaces the `String` in availability and provenance.
- `BackendIntrinsicCapabilities` is keyed `(backend, language id or family, name)`.
  Every query names its backend (`availability_on`, `supports_verified_on`,
  `any_verified_on`); there is no lookup that crosses backends, and the family fallback stays
  inside the backend. A backend with no entry is `DeclaredOnly`.
- `register` refuses an availability that names a different backend than the one it is filed
  under (`ContractViolation::BackendMismatch`).
- `IntrinsicRegistry` belongs to one backend (`IntrinsicRegistry::new(backend, ..)`).
  `register` refuses a declaration whose availability or provenance names another backend, and
  `validate_against_backend` reads only that backend's capabilities. Another backend being
  `Verified` neither supports nor changes the declaration.
- The one production consumer, dead-code elimination of unused `CALLOTHER`
  (`optimizer_for_request`), asks for `SemanticBackend::PcodeOptimizer`. Production registers
  nothing, so behaviour is unchanged. Verification on `Concrete` (the P0-1E ledger's evidence)
  does **not** authorize the optimizer; promoting an entry for the optimizer is a separate,
  explicit step.

## New observation: dropped shadow dependencies

`EmulatorMetrics::shadow_dependencies_dropped` (userop name -> count) counts `CALLOTHER`s that
ran in `Symbolic` or `Taint` mode with a shadowed argument. No shadow model relates a userop's
result to its arguments, so the output carries no expression/taint and the dependency is gone.
This is count-only: the run is not changed or stopped.

## Evidence (measured, local)

- `cargo check --workspace --all-targets`: clean.
- `fission-pcode-ir` 197 lib + 9 regression, `fission-sleigh` intrinsic integration (6),
  `fission-decompiler` render (24) pass; clippy
  (`-p fission-pcode-ir -p fission-sleigh -p fission-decompiler -p fission-emulator -p fission-pcode
  --all-targets`) clean; `fmt` clean; `scripts/check/phase_spec_anchors.py` ok.
- New tests: verification on each of the nine backends is invisible to the other eight (exact
  language id and family fallback); mismatched capability entry rejected; registry rejects a
  declaration for another backend; Concrete claim survives Concrete evidence and is downgraded
  by Symbolic-only evidence; the optimizer ignores `Verified` recorded for any other backend;
  production verifies nothing on any backend; three shadow-drop tests (symbolic, taint, and the
  no-shadow/`Off` controls).
- Negative controls (fix broken, tests watched fail, fix restored): letting `availability_on`
  see every backend fails the two independence tests; removing the two `BackendMismatch` guards
  fails the two rejection tests; removing the metric call fails both shadow-drop tests.
- Blast radius of turning the shadow drop into an error, measured by a temporary panic probe
  (removed): `fission-emulator` (437 pre-existing lib, 572 integration, 32 native-differential, 9 compat),
  `fission-sym` (31) and `fission-dir` (190 + 178) hit it only in the two new tests. No existing
  test runs a `CALLOTHER` with a symbolic or tainted argument, so the tests neither support nor
  oppose making it an error; real binaries were **not** run.

## Not done

- Nothing is lowered to `SymExpr` or an abstract transfer; `fission-pcode-ir` is a leaf and
  cannot name the solver. The Symbolic, Abstract, Concolic, DIR and Solver entries are
  vocabulary only until a consumer reads them.
- The shadow drop is counted, not prevented. Turning it into `Fail` (or a sound havoc/fresh
  symbol) needs a measurement on real symbolic runs first.
- `fission-sym` does not read the new metric yet.
- No entry anywhere is `Verified`; the P0-1E ledger is not wired into capabilities.
- CI not yet run on this commit.
