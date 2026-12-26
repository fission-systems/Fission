# CLI surface audit

What the workspace crates can do that `fission_cli` cannot reach, and what to
do about each. The CLI and its `--json` contract are the whole product
surface (no GUI, no server), so a capability without a command or flag does
not exist for a user or an agent.

- **Baseline:** `origin/main` at `804cb5025` (2026-12-02).
- **Method:** call-path tracing. A capability counts as exposed only when a
  code path under `crates/fission-cli/src` (or `crates/fission-script/src`)
  reaches it, not because a similarly named flag exists. Each row was traced
  in the source at the baseline. Line numbers drift, so rows cite files and
  functions.
- **Classes:** **CLI** — reachable from a subcommand or flag; **internal** —
  reachable only from other crates, tests, examples, benches or environment
  variables; **dead** — no caller outside its own tests.
- **Decisions:** **wire** — useful to users or agents and its output is
  stable; **keep internal** — with the reason; **delete** — clearly unused,
  removed in a separate PR.

The previous pass (2026-11-21) found many gaps that have since closed:
`whatis`, `types`, `api`, `languages`, `call`, `evidence`, raw images through
`--base`/`--entry`, `decomp --json` `globals`/`frame`/`declared_callees`,
DWARF source lines in `disasm --json` and `whatis`, PE Rich/CodeView/TLS facts
in `info --identity --json`, `db watch`, `sandbox --snapshot-out`,
`--ttd-read`, `--sym-explore --find/--avoid`, `--interp`/`--dynlink`/
`--timeout-ms`, `debug session` `back-step`/`seek`, `quotient
--conflict-budget`, and warnings for the parsed-but-ignored `decomp` flags
(those flags were removed outright before 1.0, 2026-12-05).
They are not repeated below.

## Commands

`fission_cli --help` lists 32 subcommands: `info`, `list`, `disasm`,
`raw-pcode`, `pcode-stages`, `nir-stats`, `pcode-topology`, `decomp`,
`strings`, `hex`, `search`, `patch`, `xrefs`, `callgraph`, `identify`,
`similar`, `inventory`, `resources`, `script`, `sandbox`, `verify`, `debug`,
`db`, `schema`, `skill`, `languages`, `call`, `quotient`, `evidence`, `types`,
`whatis`, `api`.

`CANONICAL_SUBCOMMANDS` also listed `ai`, a leftover of a removed crate with
no parser behind it; `schema --list` advertised it as a contract command.
Removed, with a test that the list matches the parser.

## `verify`

`verify` is the differentiator: it checks printed pseudocode against the
machine code (emulator) and proves or refutes PreHIR/HIR equivalence
(solver). Its tiers and options before this audit:

| Capability (`fission-dir`) | Class | Decision |
|---|---|---|
| Concrete tier (`diff_prehir_hir_detailed`) with sample counts | CLI | — |
| Ground-truth tier, `--runs`, `--seed`, `--max-inst`, structured counterexamples | CLI | — |
| Batch over `--all` / `--addresses-file` | CLI | — |
| `GroundTruthReport`: run denominators (planned, attempted, checked, agreed, skipped by cause), native-admissible vs synthetic divergences, assumptions, unresolved effects, `consistency_error` | internal (CLI called `check_ground_truth_with`, which keeps only the outcome) | **wire**: `tiers.ground_truth.denominators` and siblings |
| `SymbolicEquivalenceReport`: assurance band (`proven` … `unverified`), evidence strength, assumptions, unresolved effects, path obligations | internal (CLI called `check_symbolic_equivalence`, outcome only) | **wire**: `tiers.symbolic.assurance` |
| `SymbolicVerificationOptions`: return comparison mode, solver re-check of lowered paths, leaf reachability | internal | **wire**: `--return-mode`, `--check-paths`, `--check-reachability` |
| Symbolic input-domain preconditions (`check_symbolic_equivalence_with_domain`) | internal | keep internal: needs an expression syntax for the precondition, which the CLI does not have |
| `check_admissible_case` (one explicit native input under strict memory) | internal | keep internal for now: `call` already runs one chosen input; adding it to `verify` needs a memory-image input format |
| Solver conflict budget for the symbolic tier | absent (`fission-dir` sets none) | library work first; then a flag |
| `PcodeNativeReconstructor`, `DirPipeline`, `AssuranceReport` | internal (examples `dir_coverage`, `dir_block_coverage`; tests) | keep internal: first slice, single-block pure integer regions only (ADR 0014) |
| `metamorphic` relations (`verify_ir_metamorphic_pair`) | internal (tests) | keep internal: a test oracle for the lifter, not a user question |
| `interpret_hir*` on chosen inputs | internal (used by the concrete and symbolic tiers) | keep internal: `call` answers "what does this function return for X" against the machine code, which is the stronger oracle |

## Dynamic: emulator, solver, debugger

| Capability | Location | Class | Decision |
|---|---|---|---|
| Concolic exploration with find/avoid, solved inputs | `fission-emulator` `sym` | CLI (`sandbox --sym-explore`) | — |
| TTD record/seek/state dump, snapshots | `fission-emulator`, `fission-ttd` | CLI (`sandbox --ttd-*`, `--snapshot-*`) | — |
| `--dump-trace` instruction entries | `fission-emulator` `TraceEntry::Instruction` | never produced; help text says so | keep as is; implementing it is new work |
| User-chosen taint sources (`taint_range`, `register_taint`) | `fission-emulator` | internal (Linux `read`/`recvfrom`/`getrandom` hooks only) | **wire later** (`sandbox --taint-range ADDR:SIZE`); needs a PE source story first |
| argv for PE in `sandbox` | `fission-emulator` `PeProcessArgs` | internal (`debug --emulator` passes it; `sandbox` uses a fixed command line) | **wire later**: small, but touches the sandbox loader path |
| Solver `eval`/`min`/`max`/`is_true` | `fission-solver` | internal (`min`/`max` via `quotient`) | keep internal: no expression syntax on the command line |
| SMT-LIB 2 export | `fission-solver` `smtlib` | internal (tests, `validate`) | wire later as `verify --emit-smt DIR` once the symbolic tier exposes its queries |
| `Timeline`, `rr::RRDebugger`, `enumerate_processes` | `fission-dynamic`, `fission-debug-native` | dead from the CLI | keep: rr is untested against a real `rr`; revisit with a test, not delete, because they are platform backends |
| Windows forensics, process dump, anti-debug | `fission-debug-native` | internal (`windows_native_debugger`, tests) | keep internal: the live debugger ships, these helpers are not wired to a command |
| `app` module, `runtime_status` | `fission-dynamic` | dead | **delete** candidate |
| `EvidenceLedger::record`/`history` (claim status) | `fission-evidence` | internal (tests) | keep internal until a review workflow exists |
| `fission-causal` | whole crate | internal (tests, example) | keep internal: its AGENTS.md forbids production dependents until an ADR adopts it |
| `synthesize_with_model`, `QuotientModel::compare` | `fission-quotient` | internal (example) | keep internal: `quotient` is experimental (RFC #1093) |

## Static: loader, facts, decompiler

| Capability | Location | Class | Decision |
|---|---|---|---|
| Control-flow facts per function (landing pads, indirect targets, noreturn call sites) | `fission-analysis-db` `control_flow_facts_for` | internal (example `facts_probe`) | **wire later**: a `whatis`/`list --json` field; output is typed |
| No-return function list with evidence | `no_return_functions_for` | internal (decompiler facts, `call_sites`) | **wire later**, with the above |
| Discovery provenance records | `FunctionProvenanceIndex`, `FunctionDiscoveryReport` | partial (`list --json` has `origin`/`kind`; counts only under `--verbose` on stderr) | wire later as `list --json` `provenance` |
| `integrity_report` on success | `fission-analysis-db` | partial (errors only; `whatis` prints it as Debug text) | wire later: typed JSON in `inventory program-metadata` |
| `fact_inventory` | `fission-analysis-db` | dead | **delete** candidate |
| Callgraph DOT, reachability | `fission-static` `NamedCallGraphView` | dead | keep: `callgraph --json` is the contract; DOT is a one-line `jq` away |
| Dominator/post-dominator/loop export | `fission-midend-structuring` | internal | keep internal: structuring internals, not a stable contract |
| `structuring_quality::measure` | `fission-midend-structuring` | internal (structuring selection) | keep internal: a selection heuristic; exposing it invites metric fitting |
| Optimized p-code dump (`PcodeOptimizer`) | `fission-pcode-ir` | internal | wire later as `raw-pcode --optimize` (diagnostic, low priority) |
| HIR/PreHIR as JSON | `fission-pcode` | absent (`HirFunction` is not `Serialize`) | keep: large; `decomp --json` and `--prehir` cover current needs |
| FID relations (`identify_with_relations`) | `fission-decompiler` | dead | keep: test oracle for FID precision |
| Standalone demangle | `fission-loader` `demangle` | internal (load time) | keep internal: names already come out demangled |
| Register / calling-convention tables | `fission-cspec` | internal | wire later (`languages --registers`); `list --json` `calling_convention` is always null today |
| Lift readiness (`runtime_attempt_report`) | `fission-sleigh` | dead | **delete** candidate |
| Explicit ARM/Thumb decode context | `fission-sleigh` `PackedContextOverride` | partial (odd address selects Thumb) | keep: the odd-address rule is the documented contract |
| `PatchManager` | `fission-static` `analysis/patch` | dead (CLI `patch` is separate) | **delete** candidate |
| `DecompilerCache` | `fission-static` `decomp/cache.rs` | dead | **delete** candidate |
| `StringXrefAnalysis` (`find_by_regex`, `unreferenced_strings`) | `fission-static` `string_xrefs` | dead (CLI uses `string_reference_context` only) | **delete** candidate (keep `string_reference_context`) |
| `SignatureDatabase::identify_functions_in_binary` | `fission-signatures` | dead, and computes file offsets as `addr - image_base` | **delete** candidate (do not expose: wrong offsets) |
| `decompile_prebuilt_pcode`, `NirEngineMode` | `fission-decompiler` | no non-test caller outside the crate | check before deleting: may be a worker entry point |

## Core, project, scripting

| Capability | Location | Class | Decision |
|---|---|---|---|
| Rhai `binary` + `machine` APIs | `fission-script` | CLI (`script run [--emulator]`, `debug session --rhai`) | — (documented in `docs/CLI.md` § Script) |
| Rhai decomp / xrefs / db bindings | — | absent | keep: an agent drives the CLI directly; bindings would be a second API to keep stable |
| `ScriptLimits` beyond `--timeout-ms` | `fission-script` | partial (`--emulator`/`--rhai` hardcode 30 s, 100M ops) | wire later if a user hits the cap |
| `ProjectApplyReport` | `fission-project` | partial (`--verbose` stderr only) | wire later into the `db` JSON |
| `db` crash recovery (`inspect_recovery`, `remove_stale_lock`, `recover_abandoned_temps`) | `fission-project` | internal (tests) | wire later as `db recover` if a stale lock is ever reported |
| Which `fission.toml` was loaded, cache directory | `fission-core` | config path printed once on stderr; cache dir not shown | wire later into `resources status --json` |
| `config_store` (`SettingsState`, `TomlUiConfig`, `load`/`save`) | `fission-core` | dead (GUI leftover; `write_file_atomically` in the same module is live) | **delete** candidate |
| `fission-plugin` | whole crate | dead from the CLI (only `PluginAPI` impls are in tests; linked through `fission-dynamic`'s unused `app`) | **deleted** 2026-12-08 after `v1.0.0`; the event bus moved to `fission_dynamic::app::events`, plugins go through [fission-plugin-api](https://github.com/fission-systems/fission-plugin-api) over the CLI contract |

## Environment variables

Production reads only (test-only variables omitted).

| Variable | Flag | Decision |
|---|---|---|
| `FISSION_RESOURCE_ROOT`, `FISSION_SIGNATURE_PATH` | `--resource-root`, `--signature-path` | — |
| `FISSION_CONTRACT` | `--contract` | — |
| `FISSION_ENABLE_DYNLINK`, `FISSION_LAZY_BIND`, `FISSION_LD_SO`, `FISSION_LIB_PATH` | `sandbox --dynlink/--lazy-bind/--ld-so/--lib-path` | — |
| `FISSION_CONFIG` | none | keep env: process-wide, like `--resource-root`'s env form; document it |
| `FISSION_LOG_LEVEL`, `FISSION_LOG_FILE`, `RUST_LOG` | none | keep env; document |
| `FISSION_RUST_DECOMP_WORKERS` | none | **flag candidate** (`decomp --all --jobs N`): affects only throughput, output is order-stable |
| `FISSION_SLEIGH_CACHE_DIR`, `FISSION_GHIDRA_DATA_DIR`, `FISSION_SLEIGH_SPEC_DIR`, `FISSION_SLA_DIR`, `XDG_DATA_HOME` | none | keep env (packaging/resource layout); document |
| `FISSION_SENTRY`, `SENTRY_*` | none | keep env: telemetry stays off unless set (`docs/TELEMETRY.md`) |
| `FISSION_STRUCTURING_ENGINE`, `FISSION_SELECT_BY_NODE_ESTIMATE`, `FISSION_DREAM`, `FISSION_MATCH_FOLD`, `FISSION_REGION_IDENTIFIER`, `FISSION_COLLAPSE_LOOP`, `FISSION_ENABLE_*`, `FISSION_GOTO_WEIGHT`, `FISSION_DIAMOND_ALWAYS`, `FISSION_USE_COUNT_EXPLICIT`, `FISSION_EXPERIMENTAL_STRUCTURING_ORACLE*`, `FISSION_NIR_CONSERVATIVE_IRREDUCIBLE_FALLBACK` | none | keep env: developer kill switches and experiments that change output; a flag would make them part of the contract and a benchmark knob |
| `FISSION_VERIFY_IR` | none | keep env: midend pass-validation level for developers (unrelated to `verify`) |
| `FISSION_*_DIAG`, `FISSION_*_TRACE`, `FISSION_PREVIEW_*`, `FISSION_BUILD_DEBUG`, `FISSION_KEYDBG`, `FISSION_TY_MISMATCH` | none | keep env: developer diagnostics |
| `FISSION_DECOMP_SUBPROCESS_ISOLATION`, `FISSION_FORCE_IN_PROCESS`, `FISSION_NIR_WORKER`, `FISSION_PREVIEW_WORKER`, `FISSION_RUST_DECOMP_STACK_MB`, `FISSION_ROOT` | none | keep env: packaging and worker plumbing |
| `FISSION_CONTRACT_CHILD`, `FISSION_WORKER_PARENT_PID` | — | internal IPC |

## Feature builds

- Default features: `allocator-mimalloc`, `debugger` (`fission-dynamic` with
  `interactive_runtime`, `fission-script/emulator`).
- `--no-default-features`: every subcommand still parses. `debug` fails at run
  time with "Debugger support is not compiled into this build";
  `script run --emulator` has no `machine`. `sandbox`, `verify`, `call`,
  `quotient` and `evidence` do not depend on a feature.
- Guest floating point is always the pure-Rust softfloat (#1930); the
  `softfloat` feature of `fission-emulator` is a no-op kept for CI. `windows_native_debugger` is a CLI
  default since the 1.0 Windows debugger work (it compiles nothing off Windows).

## Docs drift

Fixed with this audit: `docs/CLI.md`'s summary table lacked `evidence` and
`quotient`, and `script` (Rhai, `--emulator`) had no section; the `script`
help still said "read-only" although `--emulator` runs the program in the
emulator; `crates/fission-cli/AGENTS.md` lacked `evidence`.

Guarded from now on by
`crates/fission-cli/tests/integration/docs_command_drift_cli.rs` (`--help` vs the
summary table) and `src/cli/skill.rs` (every `fission_cli` line in the
READMEs, `docs/CLI.md`, `docs/EVALUATION.md`, `docs/CRACKME_WORKFLOW.md`,
`docs/VERIFY_REPLAY.md`, `crates/fission-cli/SKILL.md` and the CLI AGENTS.md
parses against the real command tree, flags included).

Still open: `docs/roadmap/1.0-criteria.md` describes `script` as
"read-only", and the `debug` help says macOS native process control is not
implemented while `fission-debug-native/src/macos` exists. Both
need a decision on what is promised, not a wording fix.
