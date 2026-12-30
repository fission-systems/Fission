# Fission project map

Single-page orientation for directories and crates. **Canonical ownership** for engineering tasks remains [`AGENTS.md`](https://github.com/fission-systems/Fission/blob/main/AGENTS.md) (“Where To Look” table). **System design** remains [`docs/architecture/ARCHITECTURE.md`](architecture/ARCHITECTURE.md); the decompile path phase by phase is [`docs/architecture/PHASES.md`](architecture/PHASES.md).

## Workspace crates (`crates/`)

Declared in root [`Cargo.toml`](https://github.com/fission-systems/Fission/blob/main/Cargo.toml) `workspace.members`:

| Crate path | Role (summary) |
|------------|----------------|
| [`crates/fission-compiler`](../crates/fission-compiler) | Fission-owned compiler IR, strict source frontend, P-code lowering, and backend interfaces |
| [`crates/fission-util`](../crates/fission-util) | In-house replacements for small external crates: SHA-256, BLAKE3, LRU cache, platform directories, temporary directories, hex (leaf; only OS bindings; see [DEPENDENCY_REDUCTION.md](DEPENDENCY_REDUCTION.md)) |
| [`crates/fission-core`](https://github.com/fission-systems/Fission/tree/main/crates/fission-core) | Shared core types/utilities |
| [`crates/fission-loader`](https://github.com/fission-systems/Fission/tree/main/crates/fission-loader) | Binary loading, sections, symbols, relocations, virtual types; structured **`loader::identity`** report (entropy/overlay/PE hints + evidence) |
| [`crates/fission-model`](../crates/fission-model) | Bounded, non-executing analysis of AI model files: content signatures (GGUF, safetensors, pickle, legacy `torch.save`, ONNX), GGUF and safetensors analysis, detection of a second reading (pickle, ZIP), ranged reading, escaping of file-derived text and the report types (its library depends only on `fission-util`) |
| [`crates/fission-analysis-protocol`](https://github.com/fission-systems/Fission/tree/main/crates/fission-analysis-protocol) | Result shapes `fission_cli` prints as JSON (`list`, `callgraph`, `disasm`, `evidence explain`) |
| [`crates/fission-analysis-db`](https://github.com/fission-systems/Fission/tree/main/crates/fission-analysis-db) | Immutable typed program metadata snapshots |
| [`crates/fission-project`](https://github.com/fission-systems/Fission/tree/main/crates/fission-project) | Persistent analyst decisions, binary identity binding, and edit history for `db` |
| [`crates/fission-evidence`](../crates/fission-evidence) | Image identity, code location, runtime mapping and evidence contracts (leaf; ADR 0020) |
| [`crates/fission-analysis-kernel`](../crates/fission-analysis-kernel) | Thin orchestration over engine facades: runtime trace capture, evidence import and evidence-aware views (ADR 0020); only surfaces depend on it |
| [`crates/fission-pcode-ir`](https://github.com/fission-systems/Fission/tree/main/crates/fission-pcode-ir) | p-code IR, p-code optimizer, block-level CFG facts (leaf; no workspace dependencies) |
| [`crates/fission-cspec`](https://github.com/fission-systems/Fission/tree/main/crates/fission-cspec) | cspec / ldefs / pspec parsing, register model (`RegisterNamer`), entry parameter-arity inference (ADR 0012 amendment) |
| [`crates/fission-pcode`](https://github.com/fission-systems/Fission/tree/main/crates/fission-pcode) | NIR/HIR, structuring, CFG analysis, printer; re-exports `fission-pcode-ir` under the historical paths |
| `crates/fission-midend-core` | Midend shared substrate (**owns** IR / action_pipeline / wave_stats / labels; ADR 0012) |
| `crates/fission-midend-prehir` | Mutable flat PreHIR AST used by static normalize and structuring; not the DIR product (ADR 0014) |
| `crates/fission-midend-normalize` | Normalize owner (**owns** normalize pipeline source; ADR 0012) |
| `crates/fission-midend-structuring` | Structuring free-function owners + pcode PreviewBuilder residual (ADR 0012) |
| `crates/fission-midend-ssa` | Scalar and memory SSA analyses over a lifted p-code function: SSA construction, value numbering, value facts, recurrences, live ranges, dynamic guards; builder-independent (depends on `fission-midend-core`, `-prehir`, `-structuring`, `fission-pcode-ir`, `fission-cspec`) |
| `crates/fission-presentation` | HIR presentation owner: readability-only polish of a tree clone before print, plus its structural firewall (ADR 0011, 0028; depends on `fission-midend-core` only) |
| `crates/fission-dir` | Internal verification tool: checks the printed output against the p-code with the emulator and solver (`verify`, `call`); not an output surface (ADR 0021). The retired DIR-product native reconstructor and `DirPipeline` were removed (#2380); `product.rs` now holds the verification contract (`PcodeFoundation`, `ValidationVerdict`, `AssuranceReport`) |
| [`crates/fission-signatures`](https://github.com/fission-systems/Fission/tree/main/crates/fission-signatures) | Signature datasets / lookup |
| `crates/fission-resources` | The resource files compiled into `fission_cli` (type libraries, ordinals, function-start patterns, Ghidra data) and their byte lookup; an on-disk bundle still takes precedence (ADR 0022; manifest: [RESOURCES.md](RESOURCES.md)) |
| `crates/fission-knowledge` | Consumer boundary for the Fission Knowledge Base (FKB) resolver from `fission-systems/fission-data`: opens an FPK3 image or a verified generation, resolves function candidates, type layouts and prototypes for Linux x86-64 ELF64 C targets only (fail closed), and emits `knowledge_provenance` records |
| [`crates/fission-static`](https://github.com/fission-systems/Fission/tree/main/crates/fission-static) | Static facts, orchestration helpers, analysis services (`analysis`, `utils`) |
| [`crates/fission-dynamic`](https://github.com/fission-systems/Fission/tree/main/crates/fission-dynamic) | Portable debugging layer: traits, session, timeline, emulator and GDB remote backends |
| [`crates/fission-debug-native`](https://github.com/fission-systems/Fission/tree/main/crates/fission-debug-native) | Live `ptrace`, Mach and Win32 debuggers and rr replay (ADR 0041) |
| [`crates/fission-provider`](https://github.com/fission-systems/Fission/tree/main/crates/fission-provider) | Host side of the extension protocol: provider manifest, start, `hello`, caps, deadlines and provenance (ADR 0041) |
| [`crates/fission-emulator`](https://github.com/fission-systems/Fission/tree/main/crates/fission-emulator) | P-code execution engine, OS high-level emulation and full guest-state checkpoints (`ConcolicPathState`); backs the execution differential. `src/system/` is experimental full-system x86-64 emulation behind `fission_cli boot` (ADR 0043) |
| [`crates/fission-jit`](https://github.com/fission-systems/Fission/tree/main/crates/fission-jit) | Compiles register-only p-code to host machine code (Linux and Windows x86-64, macOS AArch64) behind a safe interface; its one user is the opt-in `jit` feature of `fission-emulator` (ADR 0044) |
| [`crates/fission-sym`](https://github.com/fission-systems/Fission/tree/main/crates/fission-sym) | Concolic path exploration (`SimulationManager` / `SymbolicExecutor`, `SimState`, DFS / DirectedSearch) over the emulator; backs `sandbox --sym-explore` |
| [`crates/fission-solver`](https://github.com/fission-systems/Fission/tree/main/crates/fission-solver) | Native SMT/SAT stack (AST, AIG, CNF, SAT, theory) used by symbolic and concolic paths |
| [`crates/fission-ttd`](https://github.com/fission-systems/Fission/tree/main/crates/fission-ttd) | Time-travel / trace-adjacent support |
| `crates/fission-fuzz` | Coverage-guided fuzzing of guest code inside the emulator (`docs/proposals/2026-12-04-fission-fuzz.md`); dynamic side only, reached through `fission_cli fuzz` behind the `fuzz` cargo feature |
| `crates/fission-crypto` | Known cryptographic constants (AES S-boxes, CRC tables, SHA/MD5 constants, ChaCha sigma, ...) computed from their definitions, and a byte scanner that finds them (leaf; no workspace dependencies); reached through `fission_cli search --crypto` |
| `crates/fission-causal` | Experimental CSIC (RFC #1101 Track B): one-variable counterfactual interventions on emulator replays; no production dependents |
| [`crates/fission-cli`](https://github.com/fission-systems/Fission/tree/main/crates/fission-cli) | CLI product (`fission_cli`) |
| `crates/fission-mcp` | MCP server core for `fission_cli mcp`: JSON-RPC on stdio, protocol negotiation, call queue, child-process supervisor; a library linked into `fission_cli`, not a binary, and no Fission crate dependency except `fission-util` on Windows (the tool table and flags stay in `fission-cli`) |
| `crates/fission-wasm` | The CLI's JSON contract (`info`, `list`, `disasm`, `decomp --addr`) and an emulator debug session as a `wasm32-wasip1` module: bytes in, JSON out, resources embedded, no filesystem, no processes; a library and contract, no UI (see its README) |
| [`crates/fission-script`](https://github.com/fission-systems/Fission/tree/main/crates/fission-script) | Rust-native embedded scripting (Rhai) for read-only binary automation |
| [`crates/fission-decompiler`](https://github.com/fission-systems/Fission/tree/main/crates/fission-decompiler) | Decompilation orchestration, Rust-Sleigh bridge, routing/workers |
| [`crates/fission-sleigh`](https://github.com/fission-systems/Fission/tree/main/crates/fission-sleigh) | Sleigh decode/lift; CFG skeleton. `specs/` is the SLEIGH spec source, crate `fission-sleigh-specs`, compiled into the binary (ADR 0022) |
| [`crates/fission-slacomp`](https://github.com/fission-systems/Fission/tree/main/crates/fission-slacomp) | SLEIGH compiler (`.slaspec` to `.sla`, `fission_slacomp`); builds each language from `crates/fission-sleigh/specs` on first use, checked against `compiled.sha256` (#1199) |
| [`crates/fission-sleigh/specs`](https://github.com/fission-systems/Fission/tree/main/crates/fission-sleigh/specs) | Crate `fission-sleigh-specs`: the SLEIGH spec source (`languages/`, manifests, `compiled.sha256`) and the build step that compiles it into `fission_cli` (ADR 0022); see its [README](https://github.com/fission-systems/Fission/blob/main/crates/fission-sleigh/specs/README.md) |
| [`crates/fission-workspace-hack`](../crates/fission-workspace-hack) | No code: pins third-party dependency features so `-p` and `--workspace` builds agree (ADR 0042) |

## Top-level directories

| Path | Purpose |
|------|---------|
| [`crates/fission-emulator/benches/differential/`](https://github.com/fission-systems/Fission/tree/main/crates/fission-emulator/benches/differential) | Emulator throughput comparison against Unicorn and Ghidra's `PcodeEmulator`, with the sources to reproduce it |
| [`docs/`](index.md) | Versioned guides: architecture, CLI, evaluation, changelog, onboarding (this tree); logo and mark artwork in `docs/assets/branding/` (the READMEs link `fission-logo.svg` and `fission-logo-dark.svg`) |
| [`packaging/nix/`](https://github.com/fission-systems/Fission/tree/main/packaging/nix), `flake.nix` | Nix package (source build), checked by `distribution-smoke.yml`; see [`DISTRIBUTION.md`](DISTRIBUTION.md) |
| [`packaging/`](https://github.com/fission-systems/Fission/tree/main/packaging) | Container image definition, built from the release archives; the Claude Code plugin (`claude-plugin/`: the `fission-cli` skill and `fission_cli mcp`), listed by `.claude-plugin/marketplace.json` |
| [`scripts/`](https://github.com/fission-systems/Fission/tree/main/scripts) | Benchmark/test helpers (`scripts/quality`, `scripts/ci`, `scripts/release`, `scripts/test`) |
| [`skills/`](https://github.com/fission-systems/Fission/tree/main/skills) | Agent usage skill, embedded in and printed by `fission_cli skill` |
| `vendor/` (local) | Optional reference trees described in [`THIRD_PARTY.md`](https://github.com/fission-systems/Fission/blob/main/THIRD_PARTY.md); gitignored, never committed |
| [`xtask/`](https://github.com/fission-systems/Fission/tree/main/xtask) | `cargo xtask preflight` (CI Fast Gate), `doctor`, `tidy`, `release check`, `cleanup`, `remote`; see [developer tasks](https://github.com/fission-systems/Fission/blob/main/xtask/README.md) |
| [`.github/workflows/`](https://github.com/fission-systems/Fission/tree/main/.github/workflows) | CI/CD: `ci.yml` (L0), `ci-heavy.yml` (L1), `release-e2e.yml` (L2), `release-tag.yml`, `cd.yml` (L3), `reusable-*.yml` |

## Where to read next

- Contributor rules: [`AGENTS.md`](https://github.com/fission-systems/Fission/blob/main/AGENTS.md), [`CONTRIBUTING.md`](https://github.com/fission-systems/Fission/blob/main/CONTRIBUTING.md)
- Writing and changing SLEIGH specs: [`docs/SLEIGH_SPECS.md`](SLEIGH_SPECS.md)
- Third-party provenance: [`THIRD_PARTY.md`](https://github.com/fission-systems/Fission/blob/main/THIRD_PARTY.md)
- Release gates (conservative L0–L3): [`docs/CI_RELEASE_GATES.md`](CI_RELEASE_GATES.md)
- Release expectations: [`docs/RELEASE.md`](RELEASE.md), [`docs/VERSIONING.md`](VERSIONING.md)
- Trend metrics (JSON contracts): [`docs/QUALITY_METRICS.md`](QUALITY_METRICS.md)
- Issue labels (taxonomy): [`docs/contributing/LABELS.md`](contributing/LABELS.md)
