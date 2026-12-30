# Crate-local fuzzing

This rollout extends ADR 0029 without moving existing targets or changing
production dependencies. A fuzz directory counts as implemented only when
it contains a real standalone manifest and at least one target. Compilation,
smoke execution and scheduled execution are separate milestones.

## Layout and execution

Each crate owns `fuzz/Cargo.toml`, `fuzz/fuzz_targets/<target>.rs` and
`fuzz/.gitignore`. Standalone `[workspace]` manifests keep libFuzzer and
fuzz-only dependencies out of the main workspace and shipping binaries.
Retain reviewed minimal regression seeds in the target's corpus; do not
commit generated corpora, crash artifacts, coverage, or build output.

From the crate directory, with an approved nightly toolchain and cargo-fuzz:

```sh
cargo +nightly fuzz list
cargo +nightly fuzz build <target>
cargo +nightly fuzz run <target> -- -runs=1000 -max_len=16384 -timeout=10
```

Use a finite input length, RSS/time budgets and deterministic initialization.
Run heavy fuzz campaigns on approved remote runners, not the shared Mac.
Do not execute arbitrary native code, load fuzz-supplied paths, or run
untrusted scripts on the host. Keep expected parse errors distinct from
panics, crashes, hangs and semantic counterexamples. A successful campaign
is bug-finding evidence, not a correctness proof. Promote minimized failures
to the owning crate's regression tests.

## Inventory

The root workspace has 39 members (37 direct children of `crates/`, the
nested SLEIGH specs crate and `xtask`) at the rollout baseline.
Existing scheduled targets remain unchanged. The twelve targets marked
"Smoked" build on nightly and each finished one short campaign from an empty
corpus on Linux x86-64 (2026-12-21) without a finding: 200,000 runs each,
except `fuzz_script_syntax`, which reached 6,570 runs in its 30-second limit.
That is a smoke check, not coverage. They have no reviewed seeds and are not
in the nightly matrix yet.

| Member | First target / invariant | Status |
| --- | --- | --- |
| fission-loader | Existing format parser targets (5) | Existing |
| fission-sleigh | Existing decoder target | Existing |
| fission-decompiler | Existing raw decompilation target | Existing |
| fission-util | Hex encoding against standard formatting | Smoked |
| fission-core | Work-budget counters and sticky exhaustion vs reference model | Smoked |
| fission-crypto | Pattern offsets, bounds, ordering and match bytes | Smoked |
| fission-cspec | Cspec, pspec and DWARF XML parser robustness | Smoked |
| fission-solver | SMT-LIB parser and incremental parser rejection | Smoked |
| fission-evidence | Hex and runtime trace round trips, run identity | Smoked |
| fission-analysis-protocol | Typed JSON response round trips | Smoked |
| fission-project | Validated project JSON canonicalization | Smoked |
| fission-script | Syntax compilation only, no execution | Smoked |
| fission-ttd | Trace round trip, corruption and truncation rejection | Smoked |
| fission-signatures | FLIRT, FPK and Ghidra pattern parsing | Smoked |
| fission-fuzz | PE32 and snapshot parser robustness | Smoked |
| fission-analysis-db | Bounded fact updates: stable IDs and lookup consistency | Planned |
| fission-analysis-kernel | Bounded request construction: typed rejection and deterministic results | Planned |
| fission-causal | Small causal graphs: edge and intervention invariants | Planned |
| fission-cli | In-process argument parsing: typed errors, no subprocesses | Planned |
| fission-dir | Bounded verification inputs: no unsupported result reported as equivalent | Planned |
| fission-dynamic | Synthetic event sequences: backend capability and state contracts | Planned |
| fission-emulator | Synthetic p-code: bounded execution and independent BV reference model | Planned |
| fission-knowledge | Bounded package/manifest parsing: identity and validation | Planned |
| fission-mcp | Request JSON parsing and response contract; no external tool calls | Planned |
| fission-midend-core | Typed IR construction: validation, effect and CFG invariants | Planned |
| fission-midend-normalize | Valid bounded PreHIR inputs: rewrite semantics and idempotence where contracted | Planned |
| fission-midend-prehir | Valid p-code/PreHIR fixtures: type and effect invariants | Planned |
| fission-midend-structuring | Small generated CFGs: edge preservation and termination | Planned |
| fission-pcode-ir | Generated bounded CFGs: predecessor/successor consistency | Planned |
| fission-pcode | Valid synthetic p-code: bounded lowering and typed failure | Planned |
| fission-presentation | Synthetic HIR: preserve effects, order and control structure | Planned |
| fission-quotient | Small finite transition systems: equivalence against exhaustive reference | Planned |
| fission-resources | In-memory resource descriptors: digest and bounds validation | Planned |
| fission-slacomp | Bounded SLEIGH grammar fragments, no external includes | Planned |
| fission-static | Synthetic functions: graph and range invariants | Planned |
| fission-sym | Small bounded symbolic states: path constraints and budget classification | Planned |
| fission-wasm | Native C ABI request bytes and bounded binary loads, seeded with reviewed JSON and ELF inputs | PR build and fixed-seed smoke; scheduled |
| fission-sleigh/specs | Resource-only member: assess deterministic spec manifest/lookup contract; no empty harness | Planned |
| xtask | Pure command/config parsing without dispatching commands or changing files | Planned |

## Qualification

1. Compile each new standalone harness and run a deterministic bounded smoke
   campaign with representative, reviewed seed inputs.
2. Resolve API, feature, portability and resource-budget failures before
   admitting targets to scheduled fuzzing.
3. Extend the existing scheduled workflow with unique crate/target identities
   for artifact names and corpus caches, using an explicit runner budget.
4. Add a separate deterministic manifest/target inventory check so a new
   crate cannot accidentally disappear from the coverage ledger.

The scheduled workflow now runs nine targets: the original seven plus the
WASM request and binary boundaries. Pull requests that change `fission-wasm`
also build both new fuzz targets and run a fixed-seed smoke capped at 1,000
inputs or 30 seconds per target. Before the binary-input campaign, one valid
ELF seed warms the SLEIGH cache with a 120-second one-input limit; this keeps
the per-input campaign timeout focused on binary loading after cold setup.
