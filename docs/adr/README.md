# Architecture Decision Records

Short, durable decisions complement [`docs/architecture/ARCHITECTURE.md`](../architecture/ARCHITECTURE.md) and repo `AGENTS.md` files.

| ADR | Title |
|-----|--------|
| [0001](0001-cli-first-external-surface.md) | CLI-first external surface |
| [0002](0002-fission-pcode-canonical-semantics.md) | `fission-pcode` owns canonical semantics |
| [0003](0003-fail-closed-loader-policy.md) | Fail-closed loader policy |
| [0004](0004-die-as-detector-resource.md) | DIE as detector resource, not semantic oracle (superseded: DIE removed) |
| [0005](0005-ghidra-reference-boundary.md) | Ghidra reference boundary / shipped semantics |
| [0006](0006-decompiler-quality-change-gate.md) | Decompiler quality change gate |
| [0007](0007-ai-overfit-and-validation-firewall.md) | AI overfit and validation firewall |
| [0008](0008-nir-substrate-and-owner-boundaries.md) | NIR substrate and owner boundaries |
| [0009](0009-isa-agnostic-semantic-rules.md) | ISA-agnostic semantic rules (optimize on x86, implement common invariants) |
| [0010](0010-typed-program-metadata-substrate.md) | Typed immutable program metadata substrate |
| [0011](0011-hir-presentation-contract.md) | HIR presentation contract (readability vs NIR oracle) |
| [0012](0012-midend-rename-and-crate-extraction.md) | Midend rename + normalize/structuring crate extraction roadmap |
| [0013](0013-print-expr-vs-dual-layer-printer.md) | Diagnostic `print_expr` vs dual-layer C printer |
| [0014](0014-dir-product-vs-prestructure-substrate.md) | Dual reconstruction paths — product DIR vs pre-structure substrate |
| [0015](0015-single-output-surface.md) | One output surface — HIR over an accuracy-selected tree (amends 0011) |
| [0016](0016-ci-signal-integrity.md) | CI signal integrity — required checks depend only on the change; red scheduled runs open issues |
| [0017](0017-ghidra-is-not-an-oracle.md) | Ghidra is a reference, not an oracle — correctness comes from native execution, manuals and source ground truth (amends 0005, 0007) |
| [0018](0018-decbench-is-not-a-correctness-oracle.md) | DecBench measures similarity, not correctness — a comparative and regression metric; correct fixes may score worse (amends 0006) |
| [0019](0019-freshbench-is-the-benchmark.md) | FreshBench is the benchmark — replaces DecBench for quality measurement; historical records keep their numbers; CI moves its inputs without losing a gate (amends 0018) |
| [0020](0020-unified-evidence-contracts.md) | Evidence contracts live in the leaf crate `fission-evidence`; the analysis kernel sits above the engines |
| [0021](0021-dir-is-a-verification-tool.md) | DIR is an internal verification tool, not an output surface; semantic equivalence (`verify`) is the primary quality target, goto count is not a failure (supersedes the DIR-product parts of 0014; amends 0006, 0018) |
| [0022](0022-one-binary-embedded-resources.md) | One binary — SLEIGH spec source and small packs embedded, FID external and optional with local `fid build`, packs built by Rust only, `utils/` removed |
| [0023](0023-independent-proof-replay-shares-its-statement.md) | Independent kernels check the proof, not the statement: replay profiles name their kernels, count designs not binaries, never vote, and share the exporter, semantics and statement comparison (Accepted 2026-12-03: an optional external adapter only; #1349) |
| [0024](0024-studio-browser-workbench.md) | Fission Studio is a browser workbench over `fission-wasm`; the no-GUI rule covers native front ends, and the CLI and its JSON contract stay the primary surface |
| [0025](0025-debugger-transport-isa-session-layers.md) | Debugger architecture: transports (ptrace, Mach, Win32, emulator, rr; later gdb RSP and KDNET), a per-architecture debug-ISA table drawn from SLEIGH, and the unchanged `ExecutionBackend`/`debug` contract; new targets are additive 1.x minors (Accepted 2026-12-08: owner accepted Q1–Q9 as recommended; design only) |
| [0026](0026-csmith-semantic-fuzzing-is-an-external-harness.md) | Csmith semantic fuzzing is an external xtask harness: generated programs and their recompiled decompilation run natively only inside a sandbox, verdicts stay apart from `verify`, and the printed C is never repaired (Accepted 2026-12-11) |
| [0027](0027-library-sdk-over-the-embed-seam.md) | A Rust library SDK starts as an experimental 0.x facade over the CLI's embed seam: `fission-sdk` depends on `fission-cli` and hides every internal type, ships as a git dependency on release tags (not crates.io), and states that it has no crash isolation; the CLI stays the only stable surface (Accepted 2026-12-15; design only) |
| [0028](0028-presentation-crate-extraction.md) | HIR presentation is its own crate `fission-presentation` over `fission-midend-core` only; a pure move, byte-identical output; new readability passes go there, no second post-print layer (amends 0011; Accepted 2026-12-15) |
| [0029](0029-standard-crate-layout.md) | Every workspace crate follows one standard layout: tests grouped by purpose (heavy crates: one binary with purpose modules), benches by measurement, `fixtures/` replaces `testdata/`; migration is move-only, one crate per PR, tracked by `scripts/check/crate_layout.py` (Accepted 2026-12-16) |
| [0030](0030-constant-pool-resolution-contract.md) | Constant-pool (`cpool`) resolution contract: the lifter keeps `CPOOLREF`; pool entries are typed analysis-db facts supplied by the loaders, resolved through one per-language tag table; the JVM/Dalvik decompile gate stays until a value model exists (Accepted 2026-12-16) |
| [0031](0031-stack-and-frame-value-model-for-bytecode-languages.md) | Value model for operand-stack and frame-register bytecode (JVM, Dalvik): measured first-wrong-facts (dropped injected calls, folded local/parameter spaces, no ABI), per-owner decisions (injection table over pool facts, static-depth stack/frame canonicalization, cspec entries) and the evidence needed to remove the decompile gate; ADR 0030 phase 5 (Accepted 2026-12-16) |
| [0032](0032-repository-layout-and-ownership-boundaries.md) | Twelve standard top-level directories; a component lives where five questions (atomicity, ownership, lifecycle, reproducibility, single source) place it; `web/studio/` and `formal/` stay, finished research moves to `fission-research` and resource generation to `fission-data`; moves are move-only, one concern per PR; `scripts/check/repo_layout.py` blocks new top-level directories against a shrinking baseline (Accepted 2026-12-16) |
| [0033](0033-flirt-signatures-from-user-paths.md) | IDA FLIRT `.sig` files are read from the user's signature paths and never shipped; a FLIRT name is a weak, one-answer-or-none name for functions nothing else named (Proposed 2026-12-15; x86 only; references confirmed against decoded instructions, import names and the PE security cookie) |
| [0034](0034-formal-verification-of-core-algorithms.md) | Verify core algorithms against versioned Lean specifications, starting with the solver word simplifier (Proposed, FVI-01) |
| [0035](0035-ssa-analyses-crate-extraction.md) | Scalar SSA construction and the analyses over the SSA form move from `fission-pcode`'s builder to `fission-midend-ssa`, which cannot see `PreviewBuilder`; byte-identical output; the `PreviewBuilder` cluster stays (Proposed, 2026-12-21) |
| [0036](0036-extended-pcode-operations.md) | Fission extends p-code with a small set of its own pure operations (lanes, bit reversal, carry-less product), defined once in `fission-pcode-ir`; Hexagon is the first specification on it (Proposed, 2026-12-22) |
| [0037](0037-experimental-llvm-ir-output.md) | Experimental textual LLVM IR output target: syntax-only view of the final HIR tree, no libLLVM link, `llvm-as`/`opt -passes=verify` only as external oracles (Accepted 2026-12-21; experimental) |
| [0038](0038-one-structurer-architecture.md) | One structurer: FCS as View, Plan, Emit, Check; every block placed once (a return-only block may be replaced by its copies) and every CFG edge realized once; regions instead of one flat plan; one one-pass planner (amended 2026-12-25); the planner never declines, and a function the View refuses gets the linear output with a counted reason; roadmap P0-P7 and the conditions for removing the existing drivers (Accepted 2026-12-22; the structurer is behind `FISSION_FCS`) |
| [0039](0039-persistent-analysis-cache.md) | Derived analysis results (discovery, no-return set, control-flow facts, `decomp` rows, `xrefs`/`callgraph` output) are kept between runs under a key covering the tool, its environment, the whole loaded program and the question; what a key cannot see turns the cache off, a measurement never reads it, the CLI host enables it, failure is a miss (Proposed 2026-12-21; default-on and a `--no-cache` flag are open for the owner) |
| [0040](0040-remove-function-id.md) | Function ID (Ghidra-style FID) is removed: the knowledge base identifies by bytes with trust and ambiguity handling, and FID's higher rank let it override a correct name; `identify` and `resources status` output changes, and without an FKB image no library identification is bundled (Accepted 2026-12-24) |
| [0041](0041-native-debugger-provider.md) | The Linux, macOS and Windows live debuggers and rr leave `fission-dynamic` for `fission-debug-native` and run as a `debug/1` provider, started from the same `fission_cli` executable; the `debug` contract is unchanged; supersedes ADR 0025 section 5 for those backends (Accepted, 2026-12-25) |
| [0042](0042-workspace-hack-for-feature-unification.md) | `fission-workspace-hack` names the third-party features that differ between `-p` and `--workspace`, so each dependency is built once; CI checks it (Accepted, 2026-12-25) |
| [0043](0043-full-system-emulation-architecture.md) | Cleanroom, pure-Rust full-system x86 emulation inside `crates/fission-emulator/src/system/` over the single p-code interpreter engine, delivered in split PRs (Proposed, 2026-12-30) |
| [0044](0044-opt-in-pcode-jit-engine.md) | Opt-in, zero-dependency custom lightweight p-code → host JIT crate (`fission-jit`) reusing `fission-sleigh` as the frontend, Windows x86-64 first, hard-gated to `shadow_mode == Off && observers.is_empty()` (Accepted, 2026-12-30; amends #1607) |

New decisions: copy [`0000-template.md`](0000-template.md), bump the next number, link from this table.
