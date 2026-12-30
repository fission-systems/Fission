# Fission Agent Guide

Rust-first reverse-engineering/decompilation workspace. Ghidra-native SLEIGH lifting feeds Rust-owned NIR/HIR normalization, structuring and rendering. The product surface is the CLI (`fission_cli`) and its JSON contract; there is no native GUI/TUI, by design (the static browser workbench over `fission-wasm`, `web/studio/`, is a client of that contract: ADR 0024).

Crate list and directory roles: [`docs/PROJECT_MAP.md`](docs/PROJECT_MAP.md). System design: `docs/architecture/ARCHITECTURE.md`. ADRs: `docs/adr/`. Repeatable agent workflows live in `.claude/skills/` (`land-prs`, `measure-honestly`, `shared-machine`) and `.claude/agents/`.

## Layout gotchas

- Decompiler semantics are split across `fission-pcode` (`src/midend/`, `src/render/`) **and** the extracted crates `fission-midend-{core,prehir,normalize,structuring,ssa}` (ADR 0012, 0035). Normalize and structuring sources live in the extracted crates, and scalar SSA construction with the SSA analyses in `fission-midend-ssa`; HIR presentation (readability polish before print) is `fission-presentation` (ADR 0028), the printer stays in `fission-pcode/src/render/`; `fission-pcode/src/midend/structuring/` and `.../builder/` hold only the host (`PreviewBuilder`) residual. Check which crate owns a pass before editing.
- `fission-pcode-ir` is a leaf (no workspace deps); `fission-pcode` re-exports it. `fission-dir` is the internal verification tool (`verify`, `call`; ADR 0021), not an output surface.
- Resources (ADR 0022): function-start patterns, typeinfo and ordinals are compiled into `fission_cli` from `crates/fission-resources/data/`; the SLEIGH spec source lives in `crates/fission-sleigh/specs/` and is compiled in too; so is the Ghidra data (`crates/fission-resources/data/ghidra-data/`); the resource manifest is `docs/RESOURCES.md`; a checkout's `utils/` is untracked and holds only the gitignored `utils/source/` (inputs for regenerating packed data). Resolve everything through `PathConfig` / `PATHS` / `resource_roots` in `fission-core` (override: `--resource-root`, `FISSION_RESOURCE_ROOT`). Never embed repo paths in code (CI: `scripts/test/check_resource_path_literals.sh`).
- `fission-sleigh` lifts from `.sla` images that `fission-slacomp` (the in-house SLEIGH compiler) compiles from `crates/fission-sleigh/specs/` on first use and checks against the element-stream digests in `compiled.sha256`; no `.sla` is checked in. Execution is `.sla` ConstructTpl only. No manual per-instruction mappings, no legacy fallbacks. A spec edit updates its digests (`crates/fission-sleigh/specs/README.md`). A spec edit also lands as an `apply_*.py` at the end of `scripts/sleigh/patches.toml`; `cargo xtask sleigh-patches replay` (CI: SLEIGH patch series replay) fails on a hand edit no script reproduces.
- `vendor/` (Ghidra, RetDec, QEMU...) is a read-only reference corpus. Consult it for invariants; never link, bind, shell out to, or copy from it.
- Top-level directories follow [ADR 0032](docs/adr/0032-repository-layout-and-ownership-boundaries.md): twelve standard ones; `scripts/check/repo_layout.py` (CI) rejects a new one, and the seven older ones in its baseline move out one PR at a time, move-only.
- Ignore as noise: `target-*/` dirs (untracked scratch builds), `workspace/` and `.claude/worktrees/` (gitignored; worktrees hold stale copies of every AGENTS.md).

## Crate standard (Cargo layout and quality policy; ADR 0029)

Every workspace crate follows this layout ([ADR 0029](docs/adr/0029-standard-crate-layout.md)); existing crates migrate one crate per PR, move-only, tracked in #2486, and `python3 scripts/check/crate_layout.py` reports what is left. Extend the existing owner rather than creating a parallel crate when a pass already has a home. A path exists only when it has content: no empty directories, placeholder files, or tests that assert nothing.

- **Required Cargo layout:** `Cargo.toml`, `src/lib.rs` (or `src/main.rs` + `src/bin/` for executables), `tests/`, `benches/`, `examples/` when the crate exposes a library API, and `README.md`. Put build-time code generation in `build.rs` only when needed. Shared profiles live only in the root `Cargo.toml` (`quick-release` for fast `-O3` loops, `release` for shipping); new crates inherit `[lints] workspace = true` and must not define their own profiles.
- **Tests by purpose:** unit tests that need private items stay beside the code in `src/`; public-API tests live in `tests/`, one top-level file per purpose (`integration`, `regression`, `invariants`, `property`, `differential`, `boundary`, `determinism`, `compatibility`, `concurrency`, `roundtrip`, `golden`), shared helpers in `tests/common/mod.rs`. Heavy crates (`fission-pcode`, `-cli`, `-emulator`, `-loader`, `-sleigh` and crates that link them) use one binary, `tests/integration/main.rs`, with the same purposes as modules. Keep crate-local fixtures in `fixtures/` (not `testdata/`) and construct synthetic inputs in code where possible; never reference the repo `benchmark/` corpus from crate source, tests, or benches (`scripts/test/no_benchmark_fixture_refs_in_crates.py`).
- **Benchmarks (`benches/`, `[[bench]] harness = false`):** every workspace crate ships zero-extra-dependency bench targets named for what they measure (`throughput`, `latency`, `scaling`, `allocation`, `memory`, `cold_start`, `parallelism`), with the timing loop and counting allocator in `benches/common/mod.rs`, modeled on `crates/fission-mcp/benches/throughput.rs` (the per-crate `<crate>_bench.rs` files from #2466 are now named for what they measure, mostly `throughput.rs`; moving their shared harness into `benches/common/mod.rs` and splitting cases by purpose follows during the migration). It reports per-case mean/p50/p95/min/ops/s for throughput/latency micro cases, scales the primary operation across several input sizes, and reports heap allocations (`allocs/op`, `bytes/op`, `deallocs/op`) through a counting global allocator. Use synthetic in-code inputs, warm up before timing, keep total runtime to a few seconds, and keep setup outside the measured closure (use `std::hint::black_box`). Do not add `criterion`/`proptest` unless the owner explicitly approves; Fission's in-house harness is the convention. Run `cargo bench --profile quick-release -p <crate> --bench <name>`. Methodology and limits: `docs/BENCHMARK_MICRO.md`.
- **Examples and fuzzing:** `examples/` holds runnable public-API usage examples (not just a renamed test) and must compile with the crate. Fuzzing is managed outside ordinary Cargo targets (cargo-fuzz or the crate's own fuzz harness in `fuzz/`), not as a Cargo test target.
- **Quality verification ladder:** L0 `cargo fmt --check` / `cargo clippy -p <crate>` / `cargo check`; L1 unit + integration/regression/invariant/property/differential/boundary/determinism/roundtrip/golden tests + doctests + examples; L2 micro, scaling, and allocation benchmarks; L3 fuzzing / Miri / sanitizers where applicable; L4 end-to-end verification and FreshBench release checks. Every crate makes its applicable L0-L4 obligations explicit in `README.md` or `Cargo.toml` metadata rather than silently omitting a layer.

## Child AGENTS (read the nearest before editing there)

`crates/fission-cli/`, `crates/fission-loader/`, `crates/fission-sleigh/`, `crates/fission-analysis-db/`, `crates/fission-solver/` (pure Rust, no SMT bindings), `crates/fission-emulator/` (p-code interpreter; the Cranelift JIT was removed in #1607; opt-in `jit` feature over `fission-jit`, ADR 0044; `src/system/` is experimental full-system x86-64, ADR 0043), `crates/fission-sym/` (concolic exploration driver over the emulator), `crates/fission-midend-normalize/src/`, `crates/fission-pcode-ir/` (leaf), `crates/fission-midend-core/`, `crates/fission-midend-prehir/`, `crates/fission-midend-structuring/`, `crates/fission-decompiler/`, `crates/fission-dir/` (verification tool), `crates/fission-static/`, `crates/fission-cspec/`, `crates/fission-pcode/src/midend/` (+ `builder/`, `structuring/`), `crates/fission-pcode/src/render/`, `crates/fission-presentation/`, `crates/fission-causal/` (experimental CSIC; no production dependents).

## Where to look

| Task | Location |
|---|---|
| NIR structuring / canonicalization | `crates/fission-midend-structuring/`, `crates/fission-pcode/src/midend/structuring/` |
| NIR telemetry contract | `NirBuildStats` in `crates/fission-midend-core/src/ir/build_stats.rs` (canonical; no parallel counters) |
| HIR presentation (polish passes, firewall) | `crates/fission-presentation/` (ADR 0011, 0028) |
| Scalar SSA construction and SSA analyses (value numbering, facts, recurrences, live ranges) | `crates/fission-midend-ssa/` (ADR 0035); the builder emits from it in `crates/fission-pcode/src/midend/builder/ssa_emission.rs` |
| HIR printer | `crates/fission-pcode/src/render/` (ADR 0011) |
| Orchestration / Rust-Sleigh bridge | `crates/fission-decompiler/` |
| CLI parsing/dispatch | `crates/fission-cli/src/cli/` (no semantic repair here) |
| Loader facts / identity | `crates/fission-loader/src/loader/`, `.../identity/` |
| Canonical program metadata | `crates/fission-analysis-db/` (ADR 0010; read-only downstream; no new parallel fact maps elsewhere) |
| Static facts | `crates/fission-static/src/analysis/` (`decomp/` has `FactStore`) |
| ABI / register model | `crates/fission-cspec/` |
| Concolic path exploration (`sandbox --sym-explore`) | `crates/fission-sym/` (`SimulationManager`, `SimState`, `DFS`/`DirectedSearch`); symbolic execution semantics stay in `crates/fission-emulator/` |
| Semantic verification | `fission_cli verify` (`crates/fission-dir/`); CI gate `scripts/ci/verify_gate.py` with `.github/verify-gate/{manifest,baseline}.txt` |
| End-to-end semantic fuzzing (Csmith) | `cargo xtask semantic-fuzz` (`xtask/src/semantic_fuzz/`, `docs/SEMANTIC_FUZZ.md`); a bug finder, external to `verify` and not correctness evidence. Its sandboxed host execution is the narrow exception accepted in ADR 0026: Csmith-generated programs and their reconstructions only, never corpus or user binaries |
| Benchmark | FreshBench ([fission-systems/freshbench](https://github.com/fission-systems/freshbench), `docs/BENCHMARK_FRESHBENCH.md`); every change runs an M2 sample sweep once an M2 corpus is frozen (go/stop evidence only); M1 is retired |

## Commands

```bash
cargo build -p fission-cli --release            # CI/release profile: thin LTO, slow
cargo build --profile quick-release -p fission-cli   # fast dev loop, still -O3 runtime
cargo nextest run -p fission-pcode <filter>     # default runner; nextest has fail-fast=true
cargo nextest run -P quick -p fission-sleigh    # edit loop: skips the SLEIGH corpus walks and the slacomp digest test; not a pre-merge check
cargo test --doc -p <crate>                     # doctests are NOT run by nextest
cargo check -p fission-pcode && cargo check -p fission-decompiler
cargo fmt --all --check                         # CI-enforced; run `cargo fmt --all` with your change
cargo clippy -p <crate> --locked -- -D warnings -A clippy::style -A clippy::complexity
cargo xtask preflight                           # CI Fast Gate checks for your commits (--fast/--full/--release; agents: --list, --only A,B, --quiet, --json)
cargo xtask cleanup                             # list stale target*/ dirs and merged worktrees (--apply removes)
cargo xtask remote nextest run -p fission-pcode # run a heavy cargo command on a GitHub runner
cargo xtask new crate fission-NAME --description TEXT  # ADR 0029 crate + Cargo.toml/PROJECT_MAP/catalog/Cargo.lock registration
cargo xtask new adr SLUG | new proposal SLUG [--decompiler]  # next ADR number + index row; dated proposal
cargo xtask install-hooks                       # pre-push: doc drift + preflight --fast (--no-verify skips; --uninstall removes)
cargo xtask sleigh-patches replay             # the SLEIGH patch series rebuilds crates/fission-sleigh/specs from the pristine upstream snapshot (apply: upgrade)
```

- Never run `cargo fmt --all` as a separate sweep on unrelated work, and never `rustfmt` a single file (it follows `mod` into submodules).
- Binaries are `fission_cli`, `fission_preview_worker`, `fission_nir_worker`. Build once, then measure; do not rebuild a binary while a run uses it.
- For another target directory pass `--target-dir`, not `CARGO_TARGET_DIR`: sccache 0.12.0 hashes the variable, so every new value starts an empty cache ([`docs/BUILD_PERFORMANCE.md`](docs/BUILD_PERFORMANCE.md)). A nested cargo does not inherit the flag.
- Optional-feature suites CI runs: `fission-dynamic --features interactive_runtime`, `fission-script --features emulator`, `fission-emulator --features jit`, `fission-emulator --features softfloat` (check), `fission-cli --no-default-features` (check).
- For resource-path changes: `cargo nextest run -p fission-core` and smoke `fission_cli resources status`. For CLI: `cargo test -p fission-cli` plus manual `info`/`list`/`disasm`/`decomp --addr`/`inventory`/`resources status`.
- Typical order for NIR/structuring work: targeted nextest filter -> `cargo nextest run -p fission-pcode` (plus the touched `fission-midend-*` crate) -> `cargo check`.
- The dev Mac is shared (14 cores / 24 GB; `jobs = 4` and `NEXTEST_TEST_THREADS=4` are set machine-wide). Long runs (mutants, sweeps, exhaustive checks) go to the Azure VM or `cargo xtask remote`; see the `shared-machine` skill.

## CI gates that bite (`.github/workflows/ci.yml`; policy in `docs/CI_RELEASE_GATES.md`)

- **Pass-Gate Lint** (`scripts/check/pass_gate_patterns.sh`) greps the NIR pipeline for `func_name ==`, `func_name.contains`, `addr == 0x..`; any hit fails. `MAX_STRUCTURING_PASSES` must stay declared in `crates/fission-pcode/src/midend/pass/manager.rs`.
- **Owner boundaries** (`scripts/check/owner_boundaries.sh`): render must not import midend normalize/structuring; `fission-presentation` must not import normalize/structuring/PreHIR/pcode; builder/normalize/structuring must not call or import presentation.
- **Phase spec anchors** (`scripts/check/phase_spec_anchors.py`): every file, symbol and `IrStage`/`IrInvariant` list that `docs/architecture/PHASES.md` names must still match the code; a rename or move updates the spec in the same PR.
- **SLEIGH patch series** (`python3 scripts/sleigh/patch_series.py replay`, runs when `crates/fission-sleigh/specs/` or `scripts/sleigh/` changes): the ordered scripts in `scripts/sleigh/patches.toml`, applied to the pristine upstream snapshot in git history, must reproduce the checked-in `languages/` byte for byte, each a no-op on a second run; every `apply_*.py` must be listed.
- **Documentation drift** (`scripts/check/doc_drift.py`, runs on every change): every workspace member has a row in `docs/PROJECT_MAP.md` (and every row names a real directory), every `docs/adr/NNNN-*.md` is linked in order from `docs/adr/README.md`, and the `README.{ko,ja,zh-CN}.md` editions keep `README.md`'s headings, code blocks and relative links. A new crate or ADR updates its index in the same PR.
- **CI hygiene** (`scripts/check/ci_hygiene.py`, runs on every change): every workflow that is not `workflow_call`-only declares `concurrency` (top level or every job), and every tracked `Cargo.lock`, `package.json`, `Dockerfile*`, `requirements*.txt`/`pyproject.toml`, the workflows and each `.github/actions/*` composite action has a `.github/dependabot.yml` entry. A new one adds its entry in the same PR. No tracked directory may be named `scratch`. Library code outside tests does not bake its checkout path in with `env!("CARGO_MANIFEST_DIR")`: the compile cache is shared between worktrees.
- **Targeted tests** (`scripts/ci/targeted_test_gate.sh`): a PR touching `.rs` under `fission-pcode/src/{midend,render}` or `fission-midend-{core,normalize,structuring,ssa}` or `fission-presentation` must add a test (a `#[test]` hunk or a tests-path file).
- **Verify gate**: a new `diverged` result not in `.github/verify-gate/baseline.txt` fails, and so does a baseline line that no longer reproduces; a fix removes its line in the same PR.
- Local audits: `python3 scripts/test/no_benchmark_fixture_refs_in_crates.py`, `scripts/audit/{benchmark_smell_scan,ai_prompt_leak_scan,nir_boundary_scan,metric_gaming_scan}.py`.
- Release tags only via `release-tag.yml` (needs ci.yml main push + ci-heavy green on the exact SHA, then release-e2e and cd.yml smoke); never auto-tag `main`.
- Branch from `main`, update a branch by merging `origin/main` (never rebase or force-push), and stage only intended hunks (the worktree is usually dirty).

## Core rules

1. Fix behavior at the canonical owner, never in printer/CLI/benchmark scripts.
2. Prefer CFG / dominance / postdominance / SCC / def-use / ABI-slot facts over lexical or binary-specific shortcuts. No function-name, address, binary-path, corpus-row, or compiler-tuple branches.
3. ISA-agnostic (ADR 0009): optimize measurement on x86/x86-64 but implement register/loop/join/return/cmov logic once as shared invariants; ISA differences go in cspec / register namer / CC tables / SLEIGH. Do not copy x86-32/x64/ARM variants of one rule.
4. Typed contracts only; deterministic output wherever it feeds snapshots, metrics or benchmarks.
5. Default to extending an existing owner/pass and shared helpers (loop-carried update, same-block forward branch, return-join live-in, unconditional-copy merge) over new end-of-pipeline passes. Zero new production dependencies (replace existing ones where practical); no C++ bindings.
6. Large refactors are fine if they tighten ownership.

## NIR vs HIR (ADR 0015: one output surface)

NIR is internal, must be semantically identical to source, owns the structuring choice. HIR (post-presentation) is the only output (`code`); it may favor readability only under ADR 0011 (same effect count/order, clone-only polish, structural firewall).

## Correctness first, then measurement (hard rule)

- **Semantic equivalence is the primary target** (ADR 0018, ADR 0021): `fission_cli verify` Equivalent/Diverged decides. A goto is not a failure; do not call a goto increase a regression unless `verify` moves. Report checked runs next to every verdict (an "equivalent" on 2 of 64 runs is thin).
- **Neither a benchmark nor Ghidra is a correctness oracle** (ADR 0019, ADR 0017). Correctness evidence is execution by Fission's emulator, not arbitrary host-native code; ADR 0026 allows only separately sandboxed Csmith E2E checks, `verify --tier ground-truth`, architecture manuals, DWARF/PDB, call sites counted by instruction address, or the raw before/after hunks. Upstream SLEIGH specs can be wrong; fix them as `crates/fission-sleigh/specs/README.md` records.
- Unit tests, hand-built IR fixtures and "common O0 shape" intuition are **mechanical** evidence only. Do not say "quality/readability improved" without a before/after measurement; no measured baseline -> no quality implementation; ship as labeled mechanical/test-only work.
- A test must fail without its fix: break the fix, watch the test fail for the stated reason, restore.

### Decompiler Quality Loop

Order: observe on a real row (a FreshBench row `<build>/<project>/<binary>` at an address, a `verify` divergence, or a real-binary `decomp`) -> record baseline -> generalize to an invariant -> implement at the owner -> remeasure the same path -> report.

```bash
freshbench sweep run <m2-sample> --cli target/release/fission_cli --repo "$PWD" --label after  # every change: each frozen M2 corpus's sample set
freshbench sweep run <m2-corpus> --cli target/release/fission_cli --repo "$PWD" --label after  # what a claim or a release cites (off the Mac)
freshbench sweep diff runs/before runs/after
```

- **M2 sweep on every change** (owner, 2026-12-21; replaces the M1 tiers of 2026-12-08). FreshBench retired M1 on 2026-12-21 and is building one frozen corpus per language under M2 (C, C++, Go, Rust, Zig, Swift; FreshBench `docs/rfc-m2-corpus.md`). Two tiers:
  - **Every change**, without exception, runs `sweep run` before and after on the sample set of **every frozen M2 corpus**, and the PR reports `sweep diff` for each: did output change, did failures appear. Go/stop evidence only, never a tuning target and never cited as an improvement.
  - A **quality, similarity or readability claim, and every release,** cites the **whole M2 corpus** of each language it is about, run on the Azure VM or a GitHub runner, never on the shared Mac. Correctness is still `verify`'s call in both tiers.
- **Until the first M2 corpus is frozen, there is no sweep.** No M2 corpus is frozen as of 2026-12-21 (`corpus/<id>/corpus.json` in FreshBench marks one). Until then a change lands on its other evidence (`verify`, tests), makes no quality, similarity or readability claim from FreshBench, and its PR says "FreshBench: not measured, no M2 corpus frozen yet". Do not fall back to M1, a pilot corpus or a partly qualified corpus.
- A similarity claim cites the **whole M2 corpus** of each language it is about, not a slice. Compare output hashes (`sweep diff`) before scores; report total or mean distance next to the perfect count, failures, and CPU next to wall time. A correctness fix may land with a worse score when the PR shows the correctness evidence and explains the drop.
- Local runs are never official rankings; FreshBench publishes them.
- Before production code for builder/materialize/normalize/structuring/type/HIR-readability quality work, fill `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` (ADR 0006): measured row anchor, owner proof, invariant proof, validation matrix.
- **Fitting the metric**: GED prices node count/degree only, so merging blocks, ternary-izing `if/else`, or duplicating code to avoid joins scores well and can read worse. Test: state why the output is better without mentioning the metric; if you cannot, it is metric-fitting.
- Act only on shapes repeating in >=3 functions across 2 programs and mixed opt levels. An M2 sample set is go/stop only, never a tuning target.
- **AI overfit firewall** (ADR 0007): when asking another model for help, send only the structural failure pattern, owner evidence, invariant candidates, forbidden shortcuts and validation matrix. Redact function names, addresses, binary paths, row ids, compiler tuples; use `docs/templates/AI_DECOMPILER_REVIEW_PROMPT.md`.

## Stabilization workflow (#1293)

Correctness before performance, evidence before assumption, measurement before optimization, explicit unknown before false certainty. Prioritize reproduced false proofs, semantic corruption, evidence fabrication, data loss, hangs and unbounded resource use. Per task: inspect and scope (is the finding still real?) -> reproduce deterministically (or say it could not be) -> state the root cause and violated invariant -> fix at the owner -> verify with an independent oracle and a negative control (a timeout or unsupported op is not proof) -> regress and measure -> submit with commands, actual results, and checks not run -> close the issue only with merged evidence. Architecture/ADR ownership stays in #1168 and release go/no-go in #1121.

Priority: x86/x86-64 source-semantic correctness and readable pseudocode > type/data recovery > hard-function structuring > SLEIGH lift regressions (raw p-code parity against Fission's previous output first, each intended difference backed by native execution or a manual, then the canonical gate, then benchmarks) > name recovery > other ISAs/formats.
