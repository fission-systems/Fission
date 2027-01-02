# CI and release gates

| Gate | Trigger | Required evidence |
|---|---|---|
| Fast Gate | All PR targets, GitHub merge candidates and pushes to main | Change plan from event SHAs, with affected Linux tests, CLI smoke and pre-merge lanes when selected |
| Heavy | Nightly or workflow dispatch | Linux workspace tests with the feature suites (interactive runtime, script emulator, Sentry telemetry), Windows tests and native debugger, macOS build, compile surface and the RustSec advisory check; coverage is advisory |
| FreshBench full sweep | Nightly or workflow dispatch | One shard per M1 build (48), per-function results, and comparison with a compatible passing main sweep |
| Release PR | `Prepare Release PR` dispatch | Version bump, drafted notes and the pinned candidate; never tags |
| Release E2E and packages | Intentional release dispatch or SemVer tag push | L0 and L1 on the exact SHA, which must be the merged Release PR on top of its candidate; release CLI E2E and five unpacked platform packages |
| Publish | Successful release candidate run | SHA256 manifest and artifact provenance, complete draft release verified before publication |

## PR and merge queue

`Detect changes` and `CI Summary` are the stable, required check names. Fast Gate
reads the event's exact base/head SHAs and checks the checked-out commit. For
stacked PRs the base is the parent branch named in the event. For a merge group
it is the queue's base and synthetic head. Each main push keeps its own run.
Superseded updates to the same PR can still cancel older PR runs.

Linux core tests run as two jobs whenever `fission-cli` is selected, whose
integration suites take most of the time, as three when at least 10 packages
are selected, and as one job otherwise (`scripts/ci/select_affected_crates.py`).
Two jobs build the same packages and run half of the tests each. Three jobs each
build and run their own packages (`scripts/ci/split_packages.py`), which keeps
packages that turn on each other's features in one job.

Each test suite runs once per change:

| Suite | Where Fast Gate runs it |
|---|---|
| nextest and doctests of the selected packages | the core jobs; doctests follow nextest in the same job, on what it built. A job that divides the tests (`K/2`) runs all the doctests in part 1; one that divides the packages runs its own packages' doctests |
| `fission-dynamic` with `interactive_runtime`, `fission-script` with `emulator` | the core jobs when `fission-cli` is selected, because its default features turn both on; otherwise their own steps in the extras job |
| emulator softfloat check, alternate CLI feature checks | the extras job, when the owner is selected |
| Sentry telemetry tests | the extras job when their inputs change (`SENTRY` in `scripts/ci/change_plan.py`); Heavy runs them nightly |
| Linux debugger job (`test-linux-debugger`) | only when the change selects the debugger and the core jobs do not build all of `fission-cli`, `fission-debug-native` and `fission-dynamic`, for example a change to only `crates/fission-dynamic/tests/` |

The extras job is not started when none of its steps would run.

CodeQL is not a required check. Pull requests analyse the workflows only; the
Rust analysis runs on main pushes and weekly, so its findings appear after the
merge. Dispatch `codeql.yml` on a branch to get them earlier.

Changes to CI definitions run actionlint and the CI tool tests, and only the Rust
lanes made of the changed file: `TEST_LANE`, `CLI_SMOKE` and `WASM` in
`scripts/ci/change_plan.py` list them, and `test_change_plan.py` follows `ci.yml`
and fails when a lane uses a file its list does not name. A script under
`scripts/ci/` that no Rust lane runs selects only `xtask`, whose tests read it.
A change to only `.rs` files under a crate's `tests/` or `benches/` tests that
crate and not its dependents, and skips the lanes that only run a built program
(WebAssembly, replay, fixtures, verify gate, single binary, base-vs-head output);
lanes that run the crate's own tests still run. Fixtures and examples are not
included, because other crates read them. A change to the Lean proofs in `formal/`
runs Script Checks and `xtask`'s tests, which load its Python; the proofs
themselves are checked by `formal.yml`. A change to a lane's own definition also runs that lane:
editing `reusable-premerge.yml`, its smoke script, `scripts/macos/` or the
checked-in fixtures runs every pre-merge lane, and editing the FreshBench sweep
(workflow, `scripts/ci/freshbench_sweep.py` or `freshbench_corpus.py`, which
pins the corpus and scorer) runs the nightly workflow on one binary, which fails
unless decompilation, GED and type scoring all produced data and no tool call
failed. Enabled nextest suites fail if they discover no tests. An
enabled lane whose job is skipped, cancelled or failed makes `CI Summary` fail.

A file outside `crates/` selects the crate that reads it (`COMPILED_IN` and
`TEST_INPUTS` in `scripts/ci/change_plan.py`): `NOTICE`, `LICENSE` and
`docs/schemas/` are compiled into `fission-cli`, `fission.toml` into
`fission-core`, and `fission-cli`'s tests read `.claude-plugin/` and
`packaging/claude-plugin/`. Other Markdown counts as documentation and selects
no crate, including the README editions and `docs/` pages that a `fission-cli`
test compiles in to check their commands. The root
files and packaging that no build or test reads (`NOT_BUILD`, for example
`flake.nix`, `orca.yaml`, `glama.json` and `packaging/nix/`) select no crate.
Any other unlisted file still selects the whole workspace.

These skips and mappings depend on what the crates say: `fission-cli`'s default
features, the files with `cfg(feature = "sentry")`, and the repository files a
source compiles in or names. `scripts/ci/test_gate_inputs.py` checks them on
every change in the `Detect changes` job, because a Rust-only change does not
run Script Checks.

A push to `main` runs the macOS tests only when one of the four packages they
test (`run_macos_test` in `scripts/ci/gate_registry.py`) is affected.

### Incremental gate registry

`scripts/ci/gate_registry.py` defines the Fast Gate path/event predicates,
package-triggered selectors, direct required job IDs and subcheck parents.
`change_plan.py` computes path facts, while `select_affected_crates.py` retains
Cargo reverse-dependency closure and derives feature flags from the registry.
The existing key-value output used by Actions and xtask preflight is unchanged.

For a local list of changed paths (one repository-relative path per line), use:

```sh
python3 scripts/ci/change_plan.py --classify changed-paths.txt --event merge_group --explain
```

This emits versioned JSON with the path/event reasons, affected packages,
package-triggered reasons, partition count, and direct required jobs. It
resolves Cargo metadata only when the test lane is selected. It is a
selection-only diagnostic, not a result, provenance record or authorization
to reuse checks. The workflow still owns scheduling, compound producer
conditions, and CI Summary enforcement; the registry tests check the direct
flag-to-job contract against that workflow. In particular, a gate not selected
by the planner is not proven safe to reuse across commits.

The native debugger lane exercises Linux, Windows and macOS processes on hosted
runners. The macOS job enables Developer Tools and signs the test executable.
Run this job on a real PR before making the merge queue required. The solver
lane uses a short differential suite with Z3 4.13.4. SLEIGH and interpreter
changes run the native differential on x86-64 and AArch64 runners, and the
decode differential against llvm-mc and GNU objdump, and the QEMU differential
on the ISAs no runner executes (all below). Loader changes cover ELF,
PE and Mach-O fixtures, and decompiler changes add a small checked-in corpus.
The verify gate runs `fission_cli verify --all` (concrete, emulator ground
truth, solver) over the checked-in fixtures in `.github/verify-gate/manifest.txt`
on PRs and merge candidates that touch the decompiler, loader, static facts,
fission-dir, the emulator, the solver or the CLI. It fails on a divergence that
`.github/verify-gate/baseline.txt` does not list and on a listed one that no
longer reproduces (`scripts/ci/verify_gate.py`), and reports equivalent /
diverged / inconclusive counts per tier in the job summary. The same set runs
on PRs and in the merge queue: it takes about 3 minutes, inside the time of the
Linux test jobs, and the queue re-checks it against the real base. The emulator
is a sandbox; no fixture is executed on the runner. The Linux fixture smokes and
the verify gate share one `fission_cli` per run (`release-cli`, quick-release
with overflow checks), whose Rust cache is saved from main only. z3 is installed
by `.github/actions/setup-z3` from a cache keyed by version, OS and arch, with
the archive and binary SHA-256 pinned; it remains a CI-only oracle binary and
never a Rust dependency.
For decompiler PRs the report-only base-vs-head job also runs the base and
head CLIs over the same fixtures and lists per-function category changes
(`verify_gate.py delta`), including changes among baselined functions.
A change to what drives the package build rehearses all five targets on PRs
and merge candidates: `cd.yml`, the action, fixture and scripts it uses,
`install.sh` and `packaging/container/` (`RELEASE` in
`scripts/ci/change_plan.py`, which `test_change_plan.py` checks against
`cd.yml`). The release tag and downstream workflows, `packaging/nix/` and
`packaging/claude-plugin/` are not read by it and do not. Neither do the files
it only packs or resizes (`LICENSE`, `NOTICE`, `README.md`, `THIRD_PARTY.md`
and `docs/assets/branding/icon.png`).

Operator rollout:

1. Land the workflow changes with the existing main protection settings.
2. Confirm a stacked PR publishes both checks. Confirm a native-debugger PR
   actually runs the macOS and Windows process tests.
3. Configure GitHub's merge queue for `main` with the existing required check
   names. Begin with one candidate at a time. Verify the queue reports both
   checks on its synthetic SHA before requiring it for all merges.
4. Set an approval requirement for CI and release policy changes when an
   independent reviewer is available. (The auto-merge workflow is gone; merges
   are explicit.)

Documentation and CLI changes run the marked [evaluation commands](EVALUATION.md)
against the built CLI and validate real JSON responses against the published
schemas. MkDocs diagnostics are compared with the event base. A newly broken local link
fails the required check, including on a merge candidate. See the
[fixture replay guide](VERIFY_REPLAY.md) for the separate native comparison job.

### Merge queue evidence shadow observation

The manual **Merge queue evidence shadow** workflow runs only on main, outside
the required Fast Gate dependency graph. It uses a read-only token and queries
at most 50 recent pull-request runs and 50 merge-group runs from the last seven
days, with first-attempt job listings and Git commit tree IDs. Its JSON
snapshots and report are retained for 14 days for replay. The collection
reports API errors and truncation; it is not an exhaustive population.

A source proxy match requires the same repository, Fast Gate workflow ID,
PR association, reported Git tree and a uniquely named successful prior job
with matching runner labels and ordered step names. The prior completed run
must predate the merge-group run and have passed both control checks. A more
recent comparable failed run is not replaced by an older successful one.
The actual merge-group job still executes; failed or timed-out matches are
counterexamples, not savings. The report counts non-control observed jobs
(including advisory jobs) and job occupancy, not critical-path or billing savings.

The API run head is **not** verified checkout provenance, particularly for
pull-request merge refs. A full tracked-tree match is only a conservative
source comparison; external resources, toolchain, runner, event/base context,
affected test population and transitive inputs are not proven identical.
A missing source, incomplete observation or ambiguous job is not a match.
The report deliberately authorizes **zero** reuse for all outcomes.

Before a real reuse policy can be considered, require independently verified
checkout and gate-input fingerprints, trusted execution provenance, complete
test-population identity, dependency and external-resource invalidation, and
a validated fail-closed policy. Do not turn the shadow report into a required
check or replace any actual Fast Gate result with its output.

## What a required check may depend on

[ADR 0016](adr/0016-ci-signal-integrity.md) holds the reasoning and the
measurements. In short: a required check depends only on the change. The
RustSec advisory database moves on its own schedule, so a PR checks advisories
when it changes any `Cargo.toml`, `Cargo.lock`, `deny.toml`,
`.cargo/audit.toml`, or `.cargo/config` / `.cargo/config.toml`. Manual Fast Gate
dispatches and nightly Heavy also check advisories. The security lane checks
bans, licenses and sources on Rust or security metadata changes. Every push to
main runs workspace fmt and clippy.

`Lint (Windows)` runs the same clippy line on `windows-latest` for the packages
with `#[cfg(windows)]` sources (`fission-debug-native`, `fission-cli`,
`fission-util`, `fission-core`, `fission-decompiler`; also `fission-dynamic`,
whose non-Unix branches only a Windows build compiles) whenever the lint lane runs: the Linux job
does not compile that code, so a missing `// SAFETY:` comment or a warning in the
Win32 debugger was invisible to it. Add a package here when it gains a
`cfg(windows)` source file.

The sccache setup fails open, decided before the build
(`.github/actions/setup-sccache/probe.sh`). sccache checks its storage when its
server starts, and a failed check kills the compile that started the server, so
the setup starts the server the build will use, in the build's environment,
and compiles one fixed crate through it. Only if that works does it export
`RUSTC_WRAPPER=sccache`; otherwise the job builds uncached with a warning. The
server then lives for the whole job (`SCCACHE_IDLE_TIMEOUT=0`), so no later
cargo step repeats the check, and `SCCACHE_IGNORE_SERVER_IO_ERROR=1` compiles a
unit locally if the server drops a connection. Once the server is up, storage
errors are cache misses, not failures. There is no retry of a failed cargo
step without the wrapper: the step cannot tell an sccache failure from a
compile error without parsing its output, and a shell-script `RUSTC_WRAPPER`
that could do it per `rustc` call does not run on the Windows runners. The
`sccache outage fallback` job in `ci.yml` points the cache at an unresolvable
host and requires a green uncached build, and requires that the probed server
still serves later steps; it runs when the setup or `ci.yml` changes.

## Checks on the checks

- Speed: a PR that changes the decompiler and is not a draft, or carries the
  `type:performance` label when pushed (drafts included), counts instructions executed by its base and head CLIs
  after its Linux tests pass
  on six fixed FreshBench M1 binaries (valgrind cachegrind; wall time on shared
  runners is too noisy; no per-function time limit, so the count does not
  depend on the runner's speed, and the runs go four at a time) and flags +3%
  in its summary; nightly `speed.yml`
  compares main with the last good night and fails at +3%. Dispatch it with
  `accept_baseline` to accept a slowdown that is worth it.
- Decompiler changes: the same run gives a PR that can move output an output diff on a
  fixed FreshBench M1 sample (about 3,000 functions) in its job summary: the
  `freshbench sweep diff` of base and head, functions whose text changed first,
  then scores gained and lost on those. Report-only; open the changed functions
  before trusting a score.
- Nightly: fuzzing of nine targets (five loader targets, SLEIGH decode,
  decompiler, and the WASM request and binary input boundaries); an 8 GiB
  memory ceiling on the eight largest FreshBench M1 binaries; decompiler determinism. Weekly: mutation
  testing of lines changed on main, four of 48 rotating slices, report-only.
  Each reports into a `ci-red` issue when it fails.
- Pull requests changing `fission-wasm` build its two cargo-fuzz targets and
  run fixed-seed smokes capped at 1,000 inputs or 30 seconds per target; the
  full fuzz campaign remains scheduled and report-only.

- Workflows: every third-party action is pinned to a commit SHA (Dependabot
  updates the pins monthly), inputs reach shell code through `env`, and no
  workflow grants `actions: write`. Any workflow change runs actionlint and
  zizmor; a high-severity zizmor finding fails Script Checks.
- The PR fixture lane compares decompiled text across requests for 1, 4 and 4
  workers. The nightly `determinism.yml` requests 1, 4, 4 and 4 workers and
  checks whole stripped FreshBench M1 binaries in SHA-256 order until 5,000
  decompiled functions. Both set `FISSION_RUST_DECOMP_WORKERS` and verify the CLI's
  reported worker count, capped by the number of functions. Nightly differences
  are reported in a `ci-red` issue and are outside the release gate.
- The PR fixture lane and the verify gate run one quick-release CLI built per
  run with overflow checks and debug assertions on (the macOS loader fixture
  builds its own the same way).

## Parallel bisect

`parallel-bisect.yml` names the first main commit between a good and a bad
one that regressed. Every first-parent commit in the range, up to 48 and sampled
evenly beyond that, is built and measured at once, so one round answers what a
sequential bisect needs log2(N) rounds for. When the range was sampled, the
verdict says so and gives the narrower range to run again.

- **output probe:** a FreshBench sweep of one build or slice. A commit is bad when
  fewer rows have output than on the good commit, or more tool calls fail.
- **speed probe:** the cachegrind sample. Each probe also measures the good
  commit's CLI on its own runner, so the 3% threshold compares like with like.

The nightly FreshBench sweep runs it when rows lose their output, on the first
such build, from the baseline sweep's commit. The nightly speed check runs it
on a 3% rise, from the last good night's commit. Both comment the verdict on
the run's `ci-red` issue. It can also be dispatched by hand.

## Scheduled runs report into issues

Heavy, fuzz, determinism, the native and decode differentials, the toolchain canary and the FreshBench sweep end with `reusable-report-red.yml`. While a
workflow is red on main there is one open issue titled `CI red: <workflow>`
with the `ci-red` label; each further red run comments with its SHA and run,
and the first green run closes it. Cancelled runs report nothing. Fuzzing runs
on its schedule or by manual dispatch, restores its corpus from earlier runs,
and attaches crash inputs to the run for 30 days.

### Sentry monitors

Sentry (org `fission-systems`) watches two things from outside the run. The
plan has one cron and one uptime monitor seat, and both are in use.

- **Cron `ci-heavy-nightly`** (project `fission`). Scheduled Heavy runs in this
  repository check in `in_progress` when they start and `ok` or `error` from
  `heavy-summary`'s result (anything but success, cancelled included, is
  `error`). Manual dispatches never check in. Each check-in carries the
  monitor config, so Sentry creates and updates the monitor from
  `scripts/ci/sentry_cron_checkin.py`: crontab `30 2 * * *` UTC, max runtime
  180 minutes, one failure opens an issue and one success resolves it. The
  check-in margin is 900 minutes because GitHub starts this schedule 5 to 10
  hours late (43 to 717 minutes over 100 nights); a night with no run alerts
  at 17:30 UTC. Change the cron in the workflow and the script together (a
  unit test compares them). The jobs need the `SENTRY_DSN` repository secret
  (the `fission` project's DSN). Without it they skip, and a Sentry failure
  never changes the run's result.
- **Uptime "FreshBench results page"** (project `freshbench`) requests
  `https://fission-systems.github.io/freshbench/` every 5 minutes with a
  10-second timeout. It was created once through the API and needs no secret.

## CI defect events

Some red runs are defects someone should fix, not just a red check. CI sends
those to Sentry (org `fission-systems`, project `fission`) as structured
events, so a defect that comes back night after night is one Sentry issue with
a count, not a series of comments.
`scripts/ci/sentry_defects.py` reads what the jobs already produce. Each
job uploads its input as a `defect-evidence-*` artifact, and fuzzing keeps its
`fuzz-crashes-*` artifacts. A final report-only job
(`reusable-sentry-defects.yml`) turns them into events:

| Source | Event | Category |
|---|---|---|
| nextest JUnit (`NEXTEST_PROFILE=ci`), a test that failed and then passed on nextest's retry | `flaky_test` (warning) | `flaky` |
| nextest JUnit, a test killed by a signal on every attempt | `test_failure` | `crash` |
| native differential, a divergence `baseline.txt` does not list | `native_differential_mismatch`, one per instruction and field | `confirmed_semantic_defect` (`crash` for `panic`) |
| fixture replay witness, a lane that disagrees with the native run | `verify_diverged` | `confirmed_semantic_defect` |
| libFuzzer `crash-<sha1>` | `fuzz_crash`, one per input | `crash` |
| `fission_cli verify` JSON on an in-repo fixture, a `diverged` tier the verify gate's baseline does not list | `verify_diverged` | `confirmed_semantic_defect` |

These are never sent: a test that fails the same way on every attempt (the
job's status and the `ci-red` issue already report it), timeouts, libFuzzer
`timeout`/`oom`/`leak` files, stale baseline entries, instructions Fission
cannot execute, and `suspect`, `unsupported`, `harness` or `inconclusive`
verify results.

Every tag value comes from a closed set or must match a pattern: `kind`,
`component` (a crate name), `arch`, `stage`, `invariant`, `category`,
`commit` (the run's head SHA), `repro_id` (`fixture:`, `fuzz:` or
`run:<id>/<artifact>`) and `run_url`. The exception value is the fixed text
`<kind> in <component>/<stage>`. An event with a value that fails its check is
dropped, and the reason is listed in the job summary; the value is never
cleaned up and sent. The reporter only looks at structure (element names,
closed-set fields, file names). It never reads panic text, disassembly,
decompiled output, symbol names or input bytes into an event. A test id longer
than 64 characters is cut to 55 characters plus 8 hex digits of its SHA-256.

The reporter sends at most 50 events per run and one per fingerprint. Defects
take the cap before flaky tests. It sends only from `push`, `merge_group`,
`workflow_dispatch` and `schedule` runs of this repository on `main` (a merge
group must target `main`), and only when the `SENTRY_DSN` repository secret is
set. Pull requests, forks and runs on other branches get a dry run. Every run
writes a job summary of what was sent, or what would have been. The job has
only `contents: read`, runs no build or test code, and is `continue-on-error`.
The script itself exits 0. It never changes a run's result.

Run it locally on downloaded artifacts with `--dry-run` (set the `GITHUB_*`
variables of the run). Its tests are `scripts/ci/test_sentry_defects.py`, and
they never touch the network.

## Native differential (SLEIGH lift against the CPU)

Fission lifts from Ghidra's SLEIGH specs, and its emulator and decompiler share
that lift, so neither Ghidra nor `fission_cli verify` can see a wrong spec
([ADR 0017](adr/0017-ghidra-is-not-an-oracle.md)). The native differential
(`crates/fission-emulator/tests/native_differential/`) runs single
instructions on the host CPU and through Fission's lift and p-code
interpreter from the same random state, and compares every general-purpose
register, flag, vector register and a 16 KiB scratch buffer.

- **Cases.** A curated list per ISA (x86-64: integer ALU and flags, shifts and
  rotates, MUL/DIV, bit scans, CMOVcc/SETcc, MOVSX/MOVZX, BT*, string
  instructions, SSE/SSE2/SSE4.1 conversions, every ROUND* and CMP* immediate,
  min/max, sqrt, shuffles, unpacks, packs; AArch64: integer and flags,
  CSEL/CSINC/CCMP, loads, FCVT*, FRINT*, SCVTF/UCVTF, FMIN/FMAX, basic NEON)
  from 24 states each, plus 3,000 random byte strings the decoder accepts.
  Anything that branches, calls into the host, touches state the two sides
  cannot share (FS/GS bases, x87/MMX, AVX, system registers, SVE) or is
  privileged is skipped and counted.
- **Masks.** Results the architecture manual leaves undefined are masked per
  instruction, and each mask cites the manual section
  (`target_x86_64.rs`, e.g. MUL's SF/ZF/AF/PF, BSF/BSR with a zero source,
  shift and rotate OF). MXCSR and FPSR exception flags are set, not compared:
  Fission does not model them.
- **Gate.** `baseline.txt` lists every known divergence with its issue. The
  test fails on a divergence not listed there and on a listed one that no
  longer reproduces. Each failure prints a one-line `REPRO` with the seed,
  case id, bytes, input state and both results, and the command that reruns
  only that case.
- **Where.** On pull requests and merge candidates that touch
  `crates/fission-sleigh/` (including the spec source in `specs/`),
  `crates/fission-emulator/src/pcode*`, `interp.rs`, `block.rs`, `arch/`,
  the float helpers (`float_ops.rs`, `softfloat.rs`), or the test itself, the `native-diff` pre-merge lane runs it on `ubuntu-24.04`
  (x86-64) and `ubuntu-24.04-arm` (AArch64): about 10 s of test time after the
  build. `native-differential.yml` runs it nightly with 128 states and 100,000
  random cases per ISA and reports into a `ci-red` issue. The test also runs
  in every Fast Gate test job that selects `fission-emulator`, and locally on
  any x86-64 Linux or AArch64 Linux/macOS host
  (`cargo nextest run -p fission-emulator --test native_differential`).

The PR and nightly runs share the seed, so every PR case is also a nightly case.
A divergence only the nightly finds gets a curated case before it is added to
the baseline, so the PR run reproduces every entry.

## Decode differential (SLEIGH decoder against llvm-mc and objdump)

One wrong instruction length derails a whole function, and the decoder comes
from the same SLEIGH specs as everything else
([ADR 0017](adr/0017-ghidra-is-not-an-oracle.md)). The decode differential
(`crates/fission-sleigh/tests/integration/decode_differential/`) compares
Fission's decoder (`RuntimeSleighFrontend::decode_single_no_pcode`, the decode
behind `fission_cli disasm` and function discovery) with two implementations
independent of SLEIGH and of each other: LLVM (`llvm-mc --disassemble`) and
GNU binutils (`objdump -b binary -D`).

- **What.** Structure only, never disassembly text: per byte string, whether
  it starts with a valid instruction, the instruction's length, and a direct
  branch or call's target. Both oracles agreeing and Fission differing is
  DIVERGED (`accepts`, `rejects`, `length`, `target`, or `panic`); the
  oracles disagreeing with each other, or one giving no usable answer, is
  INCONCLUSIVE, counted and printed with an example, never failing.
- **ISAs.** x86-64, i386, AArch64, ARMv7 (A32), Thumb (T32 on ARMv7), MIPS32
  big- and little-endian, RV64GC and PowerPC 64 big-endian. Both oracles
  support all nine; a future ISA only one of them supports would be
  inconclusive-only until a second oracle exists. `isa.rs` maps each to its
  Fission language, `llvm-mc` triple and objdump machine.
- **Cases.** Every baseline line's witness, directed encodings (branches and
  calls of every form, invalid encodings) and seeded random byte strings:
  4,000 per ISA on PRs, 100,000 nightly, same seed.
- **Tools.** External programs, never Rust dependencies: the test runs the
  paths in `FISSION_LLVM_MC` and `FISSION_OBJDUMP` and is `#[ignore]`d.
  `.github/actions/setup-decode-oracles` installs Ubuntu 24.04's
  release-pocket llvm-18 / libllvm18 1:18.1.3-1 and binutils-multiarch
  2.42-4ubuntu2 from Launchpad, SHA-256 pinned, cached, unpacked rather than
  installed, and records both `--version` lines in the job summary. The lanes
  set `FISSION_REQUIRE_TEST_INPUTS=1`, so a missing tool fails the run.
- **Gate.** `baseline.txt` has one line per ISA, kind and mnemonic (or
  family), each with a witness byte string and a reason. Every run decodes the
  witnesses, so a line that no longer reproduces fails the run whatever the
  case count, and a fix removes its line. A divergence no line covers fails
  with a `REPRO` (seed, case id, bytes, each side's answer) and a ready
  baseline line.
- **Where.** On pull requests and merge candidates that touch
  `crates/fission-sleigh/` (spec source and the test included), the action or
  the nightly workflow, the `decode-diff` pre-merge lane runs it on
  `ubuntu-24.04`. `decode-differential.yml` runs it nightly at 03:35 UTC (or
  dispatched with a case count and seed) and reports into a `ci-red` issue.
  Locally:
  `FISSION_LLVM_MC=... FISSION_OBJDUMP=... cargo nextest run -p fission-sleigh --test integration --run-ignored only -E 'test(=decode_differential::decoders_agree)' --no-capture`
  (objdump must be a multi-target build).

## Instruction template proof (native backend)

The native backend of `fission-compiler` writes each instruction from a
generated template: a fixed word and, for each operand, where its value goes
([design](proposals/2026-12-29-fission-compiler-comp08.md)). The
`template-proof` job proves that what a template can write is what SLEIGH
reads back.

- **What.** Every word of every form of both targets is decoded and must be
  one 4-byte instruction, read as the requested text through the constructors
  of its kind, with its addresses measured from the declared bases; address
  forms are also written across the address space. `llvm-mc` must assemble the
  decoded text of a fixed set of tuples to the same word, and the checked-in
  tables must be what generation writes.
- **Where.** On pull requests and merge candidates that touch
  `crates/fission-sleigh/`, `crates/fission-slacomp/`,
  `crates/fission-compiler/src/backend/native/`, the oracle action,
  `.config/nextest.toml` or `ci.yml`, on `ubuntu-24.04`, the proof's 33 parts
  split over two runners. `llvm-mc` is the pinned 18.1.3.
- **Quick check.** `the_tables_match_their_declarations` runs with the crate's
  ordinary tests: the tables are of the current spec, and the edges of every
  operand of the current forms encode and read back. It does not compare a
  template's domains with its form's, so a domain narrowed without
  regeneration is caught by the proof job only.
- **Locally** (the proof takes minutes of every core):
  `cargo nextest run -p fission-compiler --cargo-profile quick-release --run-ignored only -E 'test(proof_shard_)'`.
  After a spec or form change, rewrite the tables with
  `UPDATE_TEMPLATES=1 cargo nextest run -p fission-compiler --cargo-profile quick-release --run-ignored only the_tables_are_what_generation_produces`.

## QEMU differential (lift and interpreter on ISAs no runner executes)

The native differential needs a CPU of the ISA, and the runners have two. The
QEMU differential (`crates/fission-emulator/tests/integration/qemu_differential/`)
runs about 1,200 instruction cases of RV64GC, LA64, PPC64LE, MIPS64r2 and
SPARC V9 on QEMU user mode and in Fission's lift and interpreter, 1,500 input
states each, and compares registers, flags and memory.

- **Who is right.** The architecture manual. QEMU is a second opinion that
  finds differences, not an oracle: it is wrong about SPARC `sll` and some
  `sdiv`. Every `baseline.txt` line carries a verdict (`fission`, `qemu`,
  `both`, `undefined`, `unsupported`, `open`) and the manual section behind it.
- **Gate.** A difference no line covers fails, and so does a line that no
  longer reproduces, so a fix removes its line. Inputs come from a fixed seed.
- **Limits.** An instruction without a case is not checked. A state in which
  Fission refuses to answer (a NaN rule nobody has read in the manual) is
  counted as refused, not as agreement. Privileged code, vectors and
  floating-point exception flags are not covered.
- **Tools.** `setup-decode-oracles` (llvm-mc 18.1.3) and `setup-qemu-user`
  (Ubuntu 24.04's release-pocket qemu-user-static 8.2.2), SHA-256 pinned.
- **Where.** The `qemu-diff` pre-merge lane, on pull requests and merge
  candidates that touch `crates/fission-sleigh/`, the interpreter or the test.

## Toolchain

Fission promises no minimum supported Rust version (MSRV); the owner decided
this on 2026-12-09 (#1178). No manifest declares `rust-version`, and CI is the only
toolchain contract: it runs `stable`. The practical floor is at least Rust 1.88
(1.89 with the `sentry` feature), set by let-chains and locked dependencies, and
nothing checks it. An MSRV check was removed (#1178) because, without a declared
`rust-version`, it skipped every checking step (checkout, setup, reading the
value and the summary still ran) and reported success. To promise an MSRV,
declare `rust-version` in the workspace and add a lane that compiles on that
toolchain and fails when it cannot read the value.

## Toolchain canary

CI floats on `stable`, so a new rustc or LLVM reaches main the day it ships.
[`toolchain-canary.yml`](https://github.com/fission-systems/Fission/blob/main/.github/workflows/toolchain-canary.yml)
runs the next release (`beta`) every Saturday at 07:20 UTC, about six weeks
before it becomes stable. Dispatch it with `toolchain: nightly` to look further
ahead. It does not pin the main toolchain.

It runs, on ubuntu-24.04 and with `--locked`:

- `cargo build --workspace --all-targets` and the workspace `cargo nextest run`
  (same exclusions and retry as the Linux test lane);
- `cargo clippy` with the CI lint set, report-only: the warning count goes in
  the summary and never fails the run, since a new toolchain brings new lints;
- a release `fission_cli` built with stable and with the canary toolchain, each
  decompiling five small in-repo fixtures from `crates/fission-sleigh/fixtures`
  (nothing is executed). The output text of every function is hashed and
  compared. Each side runs twice and a function that differs between its own
  two runs is skipped, so only a difference the compiler caused is reported.

It fails on a build error, a compiler crash (an ICE: "the compiler unexpectedly
panicked", "internal compiler error", LLVM errors, a rustc signal), a test
failure, or a function whose decompiled text differs between the two CLIs. A red
run follows the usual scheduled-run rule: one `CI red: Toolchain canary` issue
whose comments name the rustc version. The job summary says which of the four
failed and lists the differing functions.

When it is red:

- an ICE, or a decompiled-output difference with no change in our code, is a
  rustc or LLVM bug: reduce it and file it at `rust-lang/rust`, and link the
  issue here;
- a build error, test failure or output difference caused by a stricter check
  or a behavior change is ours: adapt the code on main before beta ships.
  Output that changed because the compiler exposed undefined or ordering-
  dependent behavior is a decompiler bug, not a compiler one.

## Nightly FreshBench

The corpus is FreshBench M1 ([`sjkim1127/freshbench-v2`](https://huggingface.co/datasets/sjkim1127/freshbench-v2),
revision `15b6f2c52c379cf9361f22edaa75886602e5e1ff`). Its manifest comes from
[fission-systems/freshbench](https://github.com/fission-systems/freshbench)
at the commit pinned in `scripts/ci/freshbench_corpus.py`, checked against the
published hash. Every downloaded file is checked against the manifest.
Binaries stay non-executable and are only decompiled; the grader reads the
unstripped copies separately.

The sweep is cut so that its slowest shard, not the number of builds, sets
the wall time. `freshbench_sweep.py plan` reads
`scripts/ci/freshbench_sweep_costs.json`, the measured decompile wall of every
binary and the score and other tracks' time of every build (regenerate it with
`freshbench_sweep.py costs` from `freshbench-runs` artifacts; only the plan
reads it, so a stale file costs time, never rows). A build whose estimate
would hold up the night is split into pieces: disjoint sets of its binaries,
balanced over the two binaries `sweep run` decompiles at once, until one
binary is the limit. Pieces of one architecture are packed into shards
(`--shards`, 56 by default), longest first. The nightly starts them all
together; a dispatched sweep runs at most 24 at a time, so that it leaves
runners for pull requests (the cap is per run, not across branches). A shard
stages a corpus view for each piece: hard links to the store and a
`targets.json` cut to the piece's binaries, so the pinned `freshbench` sweeps
and scores exactly those. The report job joins the pieces back into one run
per build (`merge`) and refuses a build whose pieces are missing, were cut
differently, swept another corpus, CLI, scorer or label, or do not add up to
the build's whole corpus id; that id is computed the way `freshbench` computes
it, so the merged run diffs against an unsplit one. Only `fission_cli` is
built (`--bin`), and the scorer's own threads are no longer capped: the CLI's
decompile threads are set per binary by `sweep run`.

Hugging Face meters anonymous `resolve` requests per client address (3000 per
300 s, announced in the `RateLimit` response header), and a shard reads about
3,200 files, 88% of them the architecture's preprocessed sources, identical for
every build of that architecture. One `sources` job per architecture fetches
them once and hands them to its shards as an artifact (about 30,000 requests a
night instead of 153,000). What a shard still downloads waits out a 429 for the
`Retry-After` or window reset the server gives, every thread together, for at
most eight attempts per file. A file that cannot be fetched ends the step with an
error annotation naming the URL and the status; the shard does not go on to a
missing `meta.json`.

The scorer is `freshbench` built from the same pinned commit. `sweep run`
records the scorer id and refuses to compare runs scored differently. Move
`FRESHBENCH_COMMIT`, `REVISION` and `MANIFEST_SHA256` together, never alone.
Every job that scores installs it through `.github/actions/freshbench-scorer`,
which caches the install by pinned commit and `rustc -vV`.

Each piece starts from the `runs/score-cache.jsonl` its build left in the
last sweep of the same branch, or of main when the branch has none (one
artifact per scorer pin, `freshbench-score-cache-<pin>`, holding every build's
file, kept 35 days; not the Actions cache, which evicts it within hours; the
smoke starts cold). The report job unions what the pieces scored into the next
night's artifact. `freshbench` keys every
score by all of its inputs, the scorer's source hash included, so a cached
score is the one the row would get again, and a night scores only the
outputs that changed. Only a scheduled or dispatched run of
`freshbench-sweep.yml` on the same branch and this repository's own code
supplies the file (`score-cache-runs`); a pull request, a fork's `main`
included, can upload an artifact by that name. The file only grows, by the
rows re-scored each night, until a new scorer pin starts a new one.

`scripts/ci/freshbench_sweep.py report`:
- reports each build and the total: rows, perfect count next to distance,
  scored rows, perfect types, failed tool calls and CPU time;
- runs `sweep diff` against the latest passing main sweep's runs;
- blocks on a missing build (a piece that failed or did not merge, named with
  the reason) or on a row that had output on that baseline and has none now.
  Score deltas are observational.

FreshBench's other two tracks run in the same shards, on each piece's corpus
view (`scripts/ci/freshbench_tracks.py`):
- function boundaries, right after the piece's `sweep run`: `freshbench
  boundaries`, given no addresses, lists the functions `fission_cli` finds
  in each stripped binary, as built and with the unwind tables removed;
- recompilation, once every piece of the shard has decompiled: the piece's
  outputs (its `sweep run` checkpoints) are written as the records
  `freshbench recompile` reads, and it compiles each one as printed with its
  build's own compiler and flags and compares the instructions. It runs in
  the build image FreshBench's `ci/pins.env` names at the pinned commit
  (`BUILD_IMAGE_CROSS`, pinned by digest), which each shard downloads in the
  background while it decompiles.

Each piece records its tracks' time (`tracks_timing.json`); merged, a build's
total is the tracks' cost `freshbench_sweep.py costs` puts in the plan's
table.

`merge` keeps a build's track only when it covers exactly the build: a
boundary row for every binary in both variants, and one recompile line for
every row with output, recompiling that output. A track left out is named in
the report and never blocks: a track that fails on a piece, or whose file does
not parse, is left out the same way, and its shard only warns. The report job then renders FreshBench's results
site from the merged runs (`freshbench_sweep.py site`, artifact
`freshbench-site`) as FreshBench's pages workflow does: `freshbench report`
with the whole corpus as the denominator, all rows and renamed-clone
deduplicated (`corpus/m1/duplicates-<arch>.json` at the pinned commit), and
`freshbench speed`. A track some build lacks is left off the site entirely and
named in its notes. The site is a CI measurement of one tool, never an
official FreshBench ranking.

A complete passing run with a new scorer or corpus establishes the next
baseline. See [the benchmark guide](BENCHMARK_FRESHBENCH.md).

## Output ledger

`output-ledger.yml` records one entry per main push that changes a
decompiler input (`DECOMPILER_INPUTS` in `scripts/ci/output_diff.py`, the
same list as the workflow's `paths`). It is report-only and runs one at a
time; a newer push replaces a waiting one, so commits can be skipped.

An entry (`scripts/ci/output_ledger.py record`) holds:
- each function's output hash on output_diff.py's fixed FreshBench sample, and
  that sample's totals;
- instructions executed on speed_compare.py's sample by that commit's CLI
  alone, with the runner's CPU model. Counts are comparable only on the same
  CPU model.

| artifact | kept | used by |
|---|---|---|
| `output-ledger-<commit>` (the entry) | 90 days | `output_ledger.py history KEY`: the main commits that changed one function's output, read from entries alone; `compare OLD NEW` for two entries |
| `output-ledger-run-<commit>` (the sweep run) | 30 days | the PR base-vs-head check's base side |

The PR base here is the first parent of the checked-out `refs/pull/N/merge`
commit: the base branch tip that merge was built on (`scripts/ci/base_sha.py`).
It is not `pull_request.base.sha`, the PR's merge-base, which is behind main
whenever main has moved: the head contains main's newer commits, so comparing
with the merge-base reports main's own drift as the PR's effect (2026-11-30:
99 changed rows on a PR that was byte-identical on 15 fixtures). The job
summary names the base, and says whether its sweep was reused or decompiled.

Base-vs-head takes the run of the newest first-parent commit at or before
the PR base that changed a decompiler input, because the base decompiles
exactly as that commit does. It uses the run only when it is clean and has
the head run's scorer, corpus and function count. Otherwise it decompiles
the base itself.

A second job sends each entry's totals to Sentry (`scripts/ci/sentry_ledger.py`)
as one `output-ledger` transaction. Its measurements are the sample's totals
and `instructions`; its tags are `commit` and `cpu`. To plot them, use Explore
or a dashboard with `transaction:output-ledger`, and group `instructions` by
`cpu`. Only those numbers, the commit hash and the CPU model are sent: no
function key, output hash, decompiled text or binary name. Values that fail
their pattern are rejected, not cleaned. The job runs only for main pushes
and dispatches, and never changes the run's result.

## Release process

The maintainer reviews and merges one Release PR; the workflows do the rest.
`cargo xtask release status --tag vX.Y.Z` (`scripts/release/release_flow.py`)
reports which step is next and prints its command. It mirrors the gates of
`release-tag.yml`, only reads through `gh api`, and never dispatches, tags,
merges or publishes; every step below stays a maintainer action.

1. **Prepare.** Actions, **Prepare Release PR**, on main, with `version`
   (`vX.Y.Z`) and optionally `ref` (default main HEAD):

   ```bash
   gh workflow run "Prepare Release PR" --ref main -f version=vX.Y.Z
   ```

   It bumps every workspace crate, `Cargo.lock` and the docs nav
   (`scripts/release/bump_version.py`), drafts `docs/changelog/vX.Y.Z.md`
   from the PRs merged since the previous tag
   (`scripts/release/draft_notes.py`), records the candidate SHA in
   `.github/release-candidate.json`, and opens `release: vX.Y.Z` from branch
   `release/vX.Y.Z`. Re-running it for the same version updates that branch
   and PR in place; it never opens a second one, never force-pushes, and keeps
   the notes' maintainer blocks. `dry_run` only writes the draft into the run
   summary. It never tags or publishes. It refuses, dry run included, a
   version smaller than the PRs since the previous tag allow, naming the PRs
   that force the bump ([bump rule](VERSIONING.md#bump-rule);
   `python3 scripts/release/draft_notes.py bump` prints the minimum).
2. **Start CI on the PR.** GitHub does not start workflows for a PR or push
   made with `GITHUB_TOKEN`, so the required checks do not appear on their
   own. This repository also has "Allow GitHub Actions to create and approve
   pull requests" turned off, so GitHub refuses the PR itself; the run then
   prints a prefilled link, and the maintainer opening the PR from it starts
   CI like any PR. If that setting is turned on and the workflow opens the PR,
   **close and reopen it once** (Fast Gate runs on `reopened`). Do not add a
   PAT for this.
3. **Review.** Fill every `TODO(release)` block in the notes: the
   full-corpus FreshBench table (no PR carries it) and, if no issue is labelled
   `release:blocker` or `bug` + `status:confirmed`, the known limitations.
   Optionally add a hand-written summary for a major release. Label PRs named
   under "Needs a label" and re-run step 1 if their section matters.
4. **Merge** through the merge queue. Then wait for the Fast Gate main push
   run, and dispatch **CI Heavy Validation** on main (or wait for the nightly
   on that commit).
5. **Tag.** Dispatch **Release Tag (CI green)** with `ref` = the Release PR's
   merge commit. The tag defaults to the one the Release PR recorded.

   ```bash
   gh workflow run "Release Tag (CI green)" --ref main -f ref=<merge-sha>
   ```

### What the tag workflow refuses

Before any build, `release-tag.yml` checks, at the exact SHA:

- L0 (Fast Gate main push) and L1 (Heavy) passed on it;
- `.github/release-candidate.json` names this tag, so a Release PR exists;
- the SHA is that Release PR's merge commit (head `release/vX.Y.Z`), not a
  later main commit;
- the diff from the recorded candidate to the SHA touches only release files
  (crate manifests, `Cargo.lock`, `mkdocs.yml`, `docs/changelog/`, the
  candidate record). If main moved before the merge, the notes miss PRs:
  re-run step 1;
- the notes exist and contain no `TODO(release)`.

It then runs release E2E (L2) and stages all five packages before creating
any tag. A manually pushed SemVer tag enters the same verification path. The
publish job verifies the staged digests, generates build provenance, creates
the tag if needed, populates a draft with `docs/changelog/vX.Y.Z.md` as its
notes, verifies the draft attachments, and publishes. Retry with the same tag
and SHA after a failed publication.

### Sentry release tracking

After `publish`, the `sentry-release` job records the release in Sentry (org
`fission-systems`, project `fission`): `releases new`, `set-commits --auto`
(falling back to `--local`), `finalize`, and a `production` deploy linked to
the GitHub Release. The name is `fission-cli@<version>` (the tag without its
`v`), which is what the opt-in CLI telemetry reports when `SENTRY_RELEASE` /
`FISSION_RELEASE` are unset. It reads the `SENTRY_AUTH_TOKEN` repository
secret (an org token with `project:releases`); without it the job skips its
steps and succeeds. It runs only in this repository, only after the release
is public, and gates nothing. Re-run just this job if Sentry was unavailable.

### Release notes

`draft_notes.py` is deterministic and uses no AI. A PR is in the range when
its merge commit is reachable from the candidate and not from the previous
tag. Sections, in order: Breaking Changes (`risk:breaking`), Correctness
Fixes (`bug`, `risk:semantic`), Reliability (`phase:2-reliability`),
Performance (`type:performance`), New Capabilities (`enhancement`), Internal
(`type:refactor`), Testing & Infrastructure (`type:test`, `area:ci`),
Documentation (`documentation`), Other. The first matching label wins; a PR
with none is classified by its conventional title prefix (`fix`, `perf`,
`docs`, `test`/`ci`, `refactor`, `feat`, `type!:` for breaking). Anything
else is listed under Other and named in a "Needs a label" line. Bot authors
and `skip-changelog` PRs are left out and recorded in a trailing comment.
`.github/release.yml` gives GitHub's own generated notes the same sections.

Numbers are quoted verbatim, with their PR, only from a PR's `Benchmark ...`,
`Correctness Evidence` or top-level `## Measurement ...` / `## Measured ...`
section; nothing is added up across PRs. A benchmark
measures similarity to the source, not correctness (ADR 0019), and the notes
say so.

After validating the workflow, configure tag protection and the `release`
environment approval policy in GitHub. Enable immutable releases when the
draft-to-publish flow has been tested. A workflow change does not modify these
repository settings.

## Resource bundle (`utils/`) assets

Runtime data is compiled into the binary (ADR 0022): the Ghidra data and the signature packs from `crates/fission-resources/data/`, the SLEIGH spec source from `crates/fission-sleigh/specs/`. `utils/` is not tracked (ADR 0032): a checkout's copy holds only the gitignored packer inputs (`utils/source/`), and the manifest is [`RESOURCES.md`](RESOURCES.md).

| Asset | How it is published | Who uses it |
|-------|---------------------|-------------|
| **Compiled into `fission_cli`** | `crates/fission-resources/data/` (Ghidra data, patterns, typeinfo, ordinals) and the SLEIGH spec source, each with checked digests; platform archives hold only the binary and its licence files (ADR 0022) | Every channel; no `share/fission`, no separate resource bundle |

Rules:

1. Every candidate archive must run alone: `cd.yml` copies its binary into an empty directory with a fresh HOME and requires the same `decomp` output as a run from the checkout, and that a copy with one embedded file removed is refused ([`smoke_single_binary.sh`](https://github.com/fission-systems/Fission/blob/main/scripts/release/smoke_single_binary.sh); `ci.yml` runs it on resource changes). The SLEIGH spec source is compiled into the binary from `crates/fission-sleigh/specs` (ADR 0022), whose build fails with fewer than 100 `.slaspec`.
2. What a release needs is compiled in from the same tagged checkout.
3. Regenerate packed artifacts (`.fpk`) with the scripts in [`scripts/`](https://github.com/fission-systems/Fission/tree/main/scripts) and commit them; there is no separate publish step for CI to pick them up.
4. A release binary embeds its tag and commit, and with no bundle resolved reports the resource manifest state `embedded`. The package smokes and the publish job refuse a release whose tag and binary identity (`resources status --json`) disagree or that resolves a bundle, and the tag must equal the CLI's Cargo version before anything builds ([`check_identity.py`](https://github.com/fission-systems/Fission/blob/main/scripts/release/check_identity.py)).
5. Every archive is smoke-tested the way a user runs it -- unpacked outside the checkout and invoked from an unrelated directory -- by [`scripts/release/smoke_package.sh`](https://github.com/fission-systems/Fission/blob/main/scripts/release/smoke_package.sh). The v0.2.x archives put `utils/` beside the binary, a place the binary never looks, and only worked from inside a source tree; v0.3 to v0.7 shipped `share/fission/` beside it, which a copied binary lost.

## Related files

- [`.github/CI_CD_GUIDE.md`](https://github.com/fission-systems/Fission/blob/main/.github/CI_CD_GUIDE.md) — operator overview
- [`.github/workflows/prepare-release.yml`](https://github.com/fission-systems/Fission/blob/main/.github/workflows/prepare-release.yml)
- [`.github/workflows/release-tag.yml`](https://github.com/fission-systems/Fission/blob/main/.github/workflows/release-tag.yml)
- [`.github/workflows/release-e2e.yml`](https://github.com/fission-systems/Fission/blob/main/.github/workflows/release-e2e.yml)
- [`.github/workflows/cd.yml`](https://github.com/fission-systems/Fission/blob/main/.github/workflows/cd.yml)
- [`.github/workflows/freshbench-sweep.yml`](https://github.com/fission-systems/Fission/blob/main/.github/workflows/freshbench-sweep.yml)
- [`.github/workflows/output-ledger.yml`](https://github.com/fission-systems/Fission/blob/main/.github/workflows/output-ledger.yml)
- [`.github/workflows/speed.yml`](https://github.com/fission-systems/Fission/blob/main/.github/workflows/speed.yml)
- [`.github/workflows/memory-ceiling.yml`](https://github.com/fission-systems/Fission/blob/main/.github/workflows/memory-ceiling.yml)
- [`docs/RESOURCES.md`](RESOURCES.md)
