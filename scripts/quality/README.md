# Local quality observation tools

## `golden_corpus_check.py`

Fast **local regression gate**: no Docker, no Ghidra reference. Batch-
decompiles a curated corpus (`scripts/quality/golden_corpus_check.py`'s
`DEFAULT_BINARIES`, ~16 binaries x 10 functions) with the local
`fission_cli` build and diffs NIR/HIR text against a checked-in golden
snapshot (`scripts/quality/golden_corpus/snapshot.json`). Also re-runs a
couple of known-heavy functions several times to catch run-to-run
nondeterminism cheaply.

| Layer | Role |
|-------|------|
| This tool | Broad-coverage local byte-diff + determinism gate, minutes not tens-of-minutes |
| `local_decomp_observe.py` | Deep single-function before/after investigation |
| FreshBench full M1 run ([`docs/BENCHMARK_FRESHBENCH.md`](../../docs/BENCHMARK_FRESHBENCH.md)) | The measurement quality claims cite |

### Workflow

```bash
# Build the fast local profile (see README.md's "Build the CLI")
cargo build -p fission-cli --profile quick-release

# Before/after a migration or perf slice:
python3 scripts/quality/golden_corpus_check.py check

# If the diff is expected (reviewed, e.g. via local_decomp_observe.py):
python3 scripts/quality/golden_corpus_check.py update
git add scripts/quality/golden_corpus/snapshot.json
```

`check` exits non-zero on any NIR/HIR mismatch, new/missing function, or
nondeterministic repeat-run. Widen coverage for a one-off deeper pass with
`--binaries ... --limit N`; the defaults are intentionally small so this
stays fast enough to run on every slice.

### Policy

Same as `local_decomp_observe.py` below: not a substitute for a full
FreshBench run. A clean `golden_corpus_check.py check` says "this
change didn't move anything in the curated corpus," not "this change is
correct" -- it does not replace the FreshBench measurement for quality
claims (Core Rule 10).

## `local_decomp_observe.py`

Focused **before / after** decompilation capture for one function.

| Layer | Role |
|-------|------|
| This tool | Cheap local NIR/HIR text + structural metrics + unified diff |
| FreshBench full M1 run ([`docs/BENCHMARK_FRESHBENCH.md`](../../docs/BENCHMARK_FRESHBENCH.md)) | The measurement quality claims cite |

Artifacts (gitignored): `benchmark/artifacts/local_observe/<session>/`

### Workflow

```bash
# 1) Before a semantic fix (on unclean tree is fine — records git_dirty)
python3 scripts/quality/local_decomp_observe.py baseline \
  --binary /path/to/sample.exe \
  --addr 0x4015b0 \
  --source /path/to/file.c \
  --source-symbol optional_function_name \
  --label my-case

# 2) Implement + rebuild
cargo build -p fission-cli --release

# 3) After
python3 scripts/quality/local_decomp_observe.py after --session my-case
python3 scripts/quality/local_decomp_observe.py show --session my-case
```

If you already fixed without a live baseline, import a saved snippet:

```bash
python3 scripts/quality/local_decomp_observe.py import-baseline \
  --label my-case \
  --nir-file /tmp/before_nir.c \
  --binary /path/to/sample.exe \
  --addr 0x4015b0 \
  --source /path/to/file.c \
  --source-symbol optional_function_name

python3 scripts/quality/local_decomp_observe.py after --session my-case
python3 scripts/quality/local_decomp_observe.py show --session my-case
```

### Output layout

```text
benchmark/artifacts/local_observe/<session>/
  meta.json
  source.c                 # optional
  before/{capture.json,nir.c,hir.c}
  after/{capture.json,nir.c,hir.c}
  report.md                # source + before + after + metrics
  report.json
  diff_nir.patch
  diff_hir.patch
```

### Policy

- Local observe is **not** a substitute for a full FreshBench run.
- Do not promote `local_observe` results to an official ranking.
- Prefer invariant language in commits; keep row identity in proposal docs only.

## `c_type_quality.py`

C type-recovery scorecard per decompiled function, deterministic over a fixed
set of in-repo fixtures and `clang -fsyntax-only`:

| metric | question |
|---|---|
| compile-ok | does the emitted C compile once Fission's own typedefs (`uint`, `uchar`, `schar`, `ushort`) are supplied |
| int/pointer diagnostics | how many `-Wint-conversion` / `-Wincompatible-pointer-types` / "incompatible integer to pointer" lines — a pointer printed as `unsigned long long` (#2365) |
| pointer parameters | of the parameters the signatures declare, how many carry `*` (signatures over 16 parameters are excluded from the rate and counted separately) |
| libc declarations | for each callee name the bundled type library knows (`fission_cli api <name>` answers), was the declaration `library`, `inferred` (`/* inferred from calls */`), or the unknown-arity block |

```bash
python3 scripts/quality/c_type_quality.py --cli target/quick-release/fission_cli
python3 scripts/quality/c_type_quality.py --cli ... --json > type-quality.json
python3 scripts/quality/c_type_quality.py --self-test     # parser/classifier control
```

The baseline recorded on #2415 (2026-12-15, `origin/main` 4ec90d08f) is:
116 functions over 9 fixtures, compile-ok 62/116 = 0.534, int/pointer
diagnostics in 29 functions (90 total), pointer parameters 45/172 = 0.262,
and of 25 libc declarations 17 were the library's prototype, 3 inferred and 5
unknown-arity (library share 0.68) — the library ones are the variadic names
(`syscall`, `printf`), the others (`strlen`, `malloc`, `mmap`, `puts`, `free`,
`round`, `__isnan`) are not.

It is a measurement, not a gate: fixtures are in-repo testdata (no corpus),
and numbers move with the CLI build; compare two runs of the same build.

## `wbcq/`: behavioural-quotient evaluation (RFC #1093, P3)

Evaluation tooling for the experimental `fission_cli quotient`. It is not a
decompiler-quality gate. It contains:

- an OLLVM-style obfuscator plugin (`obfuscator/`);
- a corpus of step-function state machines and negative cases (`corpus/`);
- the corpus builder;
- a native ground truth (`ground_truth.py`);
- a step-function selector over the FreshBench M1 binaries (`select_step_functions.py`);
- the driver and summarizer (`evaluate.py`).

Procedure and results:
[`docs/proposals/2026-11-23-wbcq-p3-evaluation.md`](../../docs/proposals/2026-11-23-wbcq-p3-evaluation.md).
Outputs go under `~/fission-benchmark/wbcq-p3/`.
