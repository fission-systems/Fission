# Verify coverage on the FreshBench sample: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A script that runs `fission_cli verify` over the per-PR FreshBench sample, reports what share of it each tier can decide, and records a measured baseline for `main`.

**Architecture:** One standard-library Python script, `scripts/ci/verify_coverage.py`. It reuses `output_diff.units()` and `freshbench_corpus` to pick and fetch the sample, runs `verify --addresses-file` once per stripped binary, and writes the same result layout `verify_gate.py` reads. A `report` subcommand turns that directory into tables and JSON. `verify_gate.py delta` compares two runs as it is.

**Tech Stack:** Python 3 standard library, `unittest`; `fission_cli verify` (unchanged).

**Spec:** `docs/superpowers/specs/2026-12-21-verify-sample-coverage-design.md`

## Global Constraints

- No new dependencies. Standard-library Python only, plus the sibling modules `output_diff`, `freshbench_corpus`, `verify_gate`.
- No change to `fission_cli verify` or any Rust code. PR #2754 is reworking the verify batch path.
- Tests use synthetic files in temporary directories. No test reads a corpus file or touches the network.
- The report is deterministic: `json.dumps(..., sort_keys=True)`, and input order never changes the output.
- Every count is printed with its denominator. No composite score.
- The full sample never runs on the shared Mac. One unit locally is the most, for the cost measurement.
- Code, comments and docs in English. First line of each new script: `# SPDX-License-Identifier: Apache-2.0`.
- Category names are `verify`'s own: `equivalent`, `diverged`, `suspect`, `inconclusive`, `unsupported`, `harness`, `error`. The report adds exactly one more, `absent`, for a requested function with no result.

## Review Focus

1. A binary whose `verify` process crashes or times out: every function it was asked for still counts, as `absent`. The denominator never shrinks. (Task 2 timeout test, Task 3 absent test.)
2. ARMv7 Thumb targets are requested as `address | 1`, but `verify` may print the entry without the mode bit. They must match, not show up as one absent row and one stray record. (Task 1 Thumb test, Task 3 Thumb test.)
3. Two target names at one address (aliases) make one row, not two. (Task 1 dedup test.)
4. A function that failed to decompile carries only a `decompile` record. Each selected tier counts it as `error`, and its strongest verdict is `refused`. (Task 3 decompile-error test.)
5. `verify` prints a record for an address nobody asked for. It is left out of every count and listed as a problem. (Task 3 unrequested-record test.)

---

## File structure

| File | Responsibility |
|---|---|
| `scripts/ci/verify_coverage.py` (create) | Sample selection, the per-binary `verify` run, the report, and the CLI |
| `scripts/ci/test_verify_coverage.py` (create) | Unit tests. CI runs them with `python3 -m unittest discover -s scripts/ci -p 'test_*.py'` |
| `scripts/ci/freshbench_corpus.py` (modify the docstring only) | Says that corpus functions now run in Fission's emulator, never natively |
| `docs/QUALITY_METRICS.md` (modify) | New "Verify coverage" section |
| `docs/validation/<date>-verify-sample-coverage.{md,json}` (create, Task 5) | The measured baseline |

Run one test module from `scripts/ci`: `cd scripts/ci && python3 -m unittest test_verify_coverage -v`.

---

### Task 1: Select the sample binaries and their addresses

**Files:**
- Create: `scripts/ci/verify_coverage.py`
- Test: `scripts/ci/test_verify_coverage.py`

**Interfaces:**
- Consumes: `output_diff.units(entries: list[dict], root: Path, budget: int) -> set[tuple[str, str]]`; `freshbench_corpus.build_of(entry) -> str`, `.fetch(entry, root) -> Path`, `.fetch_all(entries, root)`, `.stripped(entries) -> list[dict]`. A manifest entry is a dict with `path`, `sha256`, `size`, `kind`, `project`, `arch`, `compiler`, `config`. `targets.json` is `{"project", "arch", "compiler", "config", "binaries": {<binary>: {"functions": [{"name", "address": int, "thumb"?: bool, ...}]}}}`.
- Produces:
  - `@dataclass(frozen=True) class SampleBinary: path: str` (manifest path, `stripped/<build>/<project>/<binary>`), `arch: str`, `compiler: str`, `config: str`, `addresses: tuple[int, ...]` (sorted, distinct; Thumb entries carry bit 0), and a `slug` property: `re.sub(r"[^A-Za-z0-9_.-]", "_", path)`, the same rule as `verify_gate.Fixture.slug`.
  - `binaries_from_targets(targets: dict, truth: dict, stripped_paths: set[str]) -> list[SampleBinary]`, sorted by `path`.
  - `sample_binaries(entries: list[dict], root: Path, budget: int) -> list[SampleBinary]`. Fetches the chosen stripped binaries as well, and returns them sorted by `path`.

- [ ] **Step 1: Write the failing tests**

Test helper (in the test file): `write_entry(root: Path, path: str, data: bytes, **fields) -> dict` writes `data` to `root / "m1" / path` and returns a manifest entry with that file's real `sha256` and `size`, so `freshbench_corpus.fetch` finds it and never downloads.

```python
class SelectionTests(unittest.TestCase):
    def test_thumb_bit_and_aliases(self):
        truth = {"path": "truth/armv7-gcc-O2/p/targets.json", "arch": "armv7", "compiler": "gcc", "config": "O2"}
        targets = {"project": "p", "binaries": {"b": {"functions": [
            {"name": "a", "address": 0x1000}, {"name": "a_alias", "address": 0x1000},
            {"name": "t", "address": 0x2000, "thumb": True}]}}}
        [binary] = vc.binaries_from_targets(targets, truth, {"stripped/armv7-gcc-O2/p/b"})
        self.assertEqual(binary.addresses, (0x1000, 0x2001))
        self.assertEqual((binary.arch, binary.compiler, binary.config), ("armv7", "gcc", "O2"))

    def test_binary_missing_from_manifest_is_an_error(self):
        truth = {"path": "truth/gcc-O2/p/targets.json", "arch": "x86_64", "compiler": "gcc", "config": "O2"}
        targets = {"project": "p", "binaries": {"b": {"functions": [{"name": "f", "address": 1}]}}}
        with self.assertRaises(ValueError):
            vc.binaries_from_targets(targets, truth, set())

    def test_sample_uses_output_diff_units_offline(self):
        # Units gcc-O0/p and gcc-O2/p: each a targets.json naming binary "b"
        # with 2 functions, and a stripped entry stripped/<build>/p/b, all made
        # with write_entry. first_build is the build whose targets.json entry
        # has the smaller sha256: output_diff.units takes units in that order
        # and stops once the budget (1) is reached.
        chosen = vc.sample_binaries(entries, root, budget=1)
        self.assertEqual([b.path for b in chosen], [f"stripped/{first_build}/p/b"])
        self.assertTrue((root / "m1" / chosen[0].path).is_file())
```

- [ ] **Step 2: Run them and watch them fail**

Run: `cd scripts/ci && python3 -m unittest test_verify_coverage -v`
Expected: FAIL. `verify_coverage` does not exist yet.

- [ ] **Step 3: Implement `SampleBinary`, `binaries_from_targets` and `sample_binaries`**

`sample_binaries` calls `output_diff.units`, keeps the `ground_truth` entries of the chosen units, reads each `targets.json` through `freshbench_corpus.fetch`, builds the binaries against the set of `stripped` manifest paths, and fetches those stripped entries with `fetch_all`. The module docstring states the purpose: ADR 0021 roadmap item 5, emulator only, report-only.

- [ ] **Step 4: Run the tests and see them pass**

Run: `cd scripts/ci && python3 -m unittest test_verify_coverage -v`
Expected: PASS (3 tests).

- [ ] **Step 5: Commit**

```bash
git add scripts/ci/verify_coverage.py scripts/ci/test_verify_coverage.py
git commit -m "feat(ci): select the FreshBench sample's binaries for verify coverage" -- scripts/ci/verify_coverage.py scripts/ci/test_verify_coverage.py
```

---

### Task 2: Run `verify` on one binary in the gate's result layout

**Files:**
- Modify: `scripts/ci/verify_coverage.py`
- Test: `scripts/ci/test_verify_coverage.py`

**Interfaces:**
- Consumes: `SampleBinary` (Task 1); `freshbench_corpus.telemetry_free_env() -> dict[str, str]`; `verify_gate.load_results(out: Path)`.
- Produces: `run_binary(cli: Path, sample: SampleBinary, root: Path, out: Path, *, tier: str, runs: int | None, seed: int | None, timeout: int, resource_root: Path | None) -> dict`. It writes, under `out`:
  - `<slug>.addresses.txt`: one `0x%x` per line;
  - `<slug>.verify.jsonl` (stdout) and `<slug>.stderr`;
  - `<slug>.meta.json` with the keys `binary` (= `sample.path`), `arch`, `compiler`, `config`, `tier`, `runs`, `seed`, `requested` (list of `0x%x` strings), `exit_code` (`int`, or `None` on a timeout), `timed_out` (bool) and `seconds`. The function returns that dict.
- The command is `[cli] (+ --resource-root R) verify <root/m1/path> --addresses-file <file> --tier <tier> --json (+ --runs N) (+ --seed S)`, run with `env=telemetry_free_env()`.

- [ ] **Step 1: Write the failing tests**

Test helper: `fake_cli(dir: Path, body: str) -> Path` writes an executable `#!/usr/bin/env python3` script. The default body records `sys.argv` and the environment to `argv.json`, then prints one record per address in `--addresses-file`: `{"address": <addr>, "name": "", "concrete": {"category": "equivalent", "reason": ""}}`. `sleeping_cli` is `fake_cli` with the body `time.sleep(5)`. `is_sublist(needle, haystack) -> bool` says whether `needle` occurs contiguously in `haystack`. `sample` is a `SampleBinary` with the path `stripped/gcc-O2/p/b` and the addresses `(0x1000, 0x2001)`; a placeholder file exists at `root / "m1" / sample.path`.

```python
class RunTests(unittest.TestCase):
    def test_writes_the_gate_layout_and_passes_flags(self):
        meta = vc.run_binary(cli, sample, root, out, tier="ground-truth", runs=64, seed=7,
                             timeout=30, resource_root=None)
        self.assertEqual(meta["requested"], ["0x1000", "0x2001"])
        self.assertEqual((meta["exit_code"], meta["timed_out"]), (0, False))
        argv = json.loads((tmp / "argv.json").read_text())["argv"]
        for flag in (["--tier", "ground-truth"], ["--runs", "64"], ["--seed", "7"], ["--json"]):
            self.assertTrue(is_sublist(flag, argv), flag)
        results, problems = verify_gate.load_results(out)
        self.assertEqual(len(results), 2)
        self.assertEqual(dict(problems), {})

    def test_timeout_is_recorded_not_raised(self):
        meta = vc.run_binary(sleeping_cli, sample, root, out, tier="all", runs=None, seed=None,
                             timeout=1, resource_root=None)
        self.assertEqual((meta["exit_code"], meta["timed_out"]), (None, True))
        self.assertTrue((out / f"{sample.slug}.meta.json").is_file())

    def test_telemetry_is_off(self):
        with mock.patch.dict(os.environ, {"SENTRY_DSN": "https://x@sentry.invalid/1"}):
            vc.run_binary(cli, sample, root, out, tier="all", runs=None, seed=None,
                          timeout=30, resource_root=None)
        self.assertNotIn("SENTRY_DSN", json.loads((tmp / "argv.json").read_text())["env"])
```

- [ ] **Step 2: Run them and watch them fail**

Run: `cd scripts/ci && python3 -m unittest test_verify_coverage.RunTests -v`
Expected: FAIL with `AttributeError: ... 'run_binary'`.

- [ ] **Step 3: Implement `run_binary`**

Catch `subprocess.TimeoutExpired`: write the meta with `exit_code=None, timed_out=True` and keep whatever stdout reached the file.

- [ ] **Step 4: Run the tests and see them pass**

Run: `cd scripts/ci && python3 -m unittest test_verify_coverage -v`
Expected: PASS (6 tests).

- [ ] **Step 5: Commit**

```bash
git commit -m "feat(ci): run verify per sample binary in the verify-gate layout" -- scripts/ci/verify_coverage.py scripts/ci/test_verify_coverage.py
```

---

### Task 3: Turn a result directory into coverage numbers

**Files:**
- Modify: `scripts/ci/verify_coverage.py`
- Test: `scripts/ci/test_verify_coverage.py`

**Interfaces:**
- Consumes: the files Task 2 writes, and `verify_gate.TIERS` (`("concrete", "ground_truth", "symbolic")`).
- Produces:
  - `reason_key(reason: str) -> str`: the same rule as `verify_reason_key` in `crates/fission-cli/src/cli/oneshot/mod.rs`. Each single-quoted span becomes `'_'`. A digit, together with the hex digits and `x` after it, becomes `N`. The key stops growing at 160 characters.
  - `@dataclass(frozen=True) class TierResult: category: str; reason: str; checked: int | None; planned: int | None`. `checked`/`planned` come from `ground_truth.denominators.{checked_runs, planned_runs}`. They are `None` when absent, and always `None` for the other tiers.
  - `@dataclass(frozen=True) class Row: binary: str; address: int; arch: str; compiler: str; config: str; tiers: dict[str, TierResult]`.
  - `selected_tiers(tier_arg: str) -> tuple[str, ...]`: `"all"` gives all three tiers; `"ground-truth"` gives `("ground_truth",)`; and so on.
  - `load_rows(out: Path) -> tuple[list[Row], dict[str, list[str]]]`: one `Row` per requested address of every `*.meta.json`, sorted by `(binary, address)`, plus the problems keyed by binary.
  - `strongest(row: Row) -> str`, one of `STRONGEST = ("diverged", "proved", "sampled", "sampled_thin", "concrete_only", "refused")`.
  - `summarize(rows: list[Row], problems: dict[str, list[str]], run: dict) -> dict` and `render(summary: dict) -> str` (Markdown).

Matching rules for `load_rows`:
- On `armv7`, compare addresses with bit 0 cleared on both sides. Everywhere else, compare them exactly.
- A requested address with no record gets `absent` in every selected tier.
- A record with only `decompile` gets `error` in every selected tier, with the decompile reason.
- A selected tier missing from a record that did decompile gets `absent`, plus a problem.
- A record for an address nobody requested is dropped, plus a problem.
- A meta with `exit_code != 0` or `timed_out` adds a problem. Its rows still count.

`summarize` keys, which the tests and Task 5 rely on:
- `rows`, `binaries`;
- `tiers.<tier>.<category>` and `tiers.<tier>.decided` (= `equivalent` + `diverged`);
- `strongest.<verdict>`;
- `ground_truth_runs.{equivalent, full, thin}`;
- `splits.{arch,compiler,config}.<value>.{rows, strongest, decided}`;
- `reasons.<tier>`: the top 15 `[key, count]` pairs of non-`equivalent` results, by count descending, then key;
- `problems`;
- `run` (the `run.json` contents).

`render` prints each count as `n / rows (p%)`, with `p` to one decimal place.

- [ ] **Step 1: Write the failing tests**

```python
class ReportTests(unittest.TestCase):
    def test_reason_key_matches_the_cli_rule(self):
        self.assertEqual(vc.reason_key("budget of 1000000 steps at 0x1139"), "budget of N steps at N")
        self.assertEqual(vc.reason_key("op 'INT_SDIV' is not modeled"), "op '_' is not modeled")
        self.assertEqual(len(vc.reason_key("a" * 400)), 160)

    def test_strongest_order(self):
        eq, dv = ("equivalent", "diverged")
        self.assertEqual(vc.strongest(row(symbolic=eq, concrete=dv)), "diverged")
        self.assertEqual(vc.strongest(row(symbolic=eq)), "proved")
        self.assertEqual(vc.strongest(row(ground_truth=(eq, 256, 256))), "sampled")
        self.assertEqual(vc.strongest(row(ground_truth=(eq, 2, 256))), "sampled_thin")
        self.assertEqual(vc.strongest(row(ground_truth=(eq, None, None))), "sampled_thin")
        self.assertEqual(vc.strongest(row(concrete=eq, symbolic="unsupported")), "concrete_only")
        self.assertEqual(vc.strongest(row(concrete="inconclusive")), "refused")

    def test_crashed_and_partial_binaries_count_as_absent(self):
        # a: requested 0x10, 0x20, one record (0x10); b: timed out, requested 0x30, no records
        rows, problems = vc.load_rows(out)
        self.assertEqual(len(rows), 3)
        absent = [(r.binary, r.address) for r in rows if r.tiers["concrete"].category == "absent"]
        self.assertEqual(absent, [("a", 0x20), ("b", 0x30)])
        self.assertIn("b", problems)

    def test_thumb_record_matches_its_request(self):
        # armv7 meta requests "0x2001"; the record prints "0x2000"
        rows, problems = vc.load_rows(out)
        self.assertEqual(rows[0].tiers["concrete"].category, "equivalent")
        self.assertEqual(dict(problems), {})

    def test_decompile_error_marks_every_tier(self):
        rows, _ = vc.load_rows(out)  # record {"address": "0x10", "decompile": {"category": "error", "reason": "x"}}
        self.assertEqual({t.category for t in rows[0].tiers.values()}, {"error"})
        self.assertEqual(vc.strongest(rows[0]), "refused")

    def test_unrequested_record_is_dropped_and_reported(self):
        rows, problems = vc.load_rows(out)  # requested 0x10; records 0x10 and 0x99
        self.assertEqual([r.address for r in rows], [0x10])
        self.assertTrue(any("0x99" in p for p in problems["a"]))

    def test_summary_has_denominators_and_ignores_order(self):
        summary = vc.summarize(rows, {}, {"commit": "c"})
        self.assertEqual((summary["rows"], summary["tiers"]["symbolic"]["decided"]), (3, 1))
        self.assertEqual(json.dumps(summary, sort_keys=True),
                         json.dumps(vc.summarize(list(reversed(rows)), {}, {"commit": "c"}), sort_keys=True))
        self.assertIn("1 / 3 (33.3%)", vc.render(summary))
```

`row(**tiers)` is a test helper that builds a `Row` whose unnamed tiers are `unsupported`. A tuple gives `(category, checked, planned)`.

- [ ] **Step 2: Run them and watch them fail**

Run: `cd scripts/ci && python3 -m unittest test_verify_coverage.ReportTests -v`
Expected: FAIL with `AttributeError` for `reason_key` and the rest.

- [ ] **Step 3: Implement `reason_key`, `TierResult`, `Row`, `selected_tiers`, `load_rows`, `strongest`, `summarize`, `render`**

- [ ] **Step 4: Run every test and see it pass**

Run: `cd scripts/ci && python3 -m unittest test_verify_coverage -v`
Expected: PASS (13 tests).

- [ ] **Step 5: Break the Thumb rule on purpose**

Temporarily compare armv7 addresses exactly. `test_thumb_record_matches_its_request` must fail. Restore the rule.

- [ ] **Step 6: Commit**

```bash
git commit -m "feat(ci): verify coverage report with strongest verdict per function" -- scripts/ci/verify_coverage.py scripts/ci/test_verify_coverage.py
```

---

### Task 4: Command line and documentation

**Files:**
- Modify: `scripts/ci/verify_coverage.py`, `scripts/ci/freshbench_corpus.py` (docstring), `docs/QUALITY_METRICS.md`
- Test: `scripts/ci/test_verify_coverage.py`

**Interfaces:**
- Consumes: everything above, plus `output_diff.BUDGET`, `freshbench_corpus.{manifest, digest, REVISION, FRESHBENCH_COMMIT}`.
- Produces: `main(argv: list[str] | None = None) -> int` with two subcommands.
  - `run --cli PATH --root DIR --out DIR [--budget 3000] [--tier all|concrete|ground-truth|symbolic] [--runs N] [--seed N] [--jobs 2] [--timeout 1800] [--resource-root DIR]`. It writes `out/run.json` with the keys `cli_sha256`, `commit`, `dirty`, `corpus_revision`, `freshbench_commit`, `budget`, `tier`, `runs`, `seed`, `timeout` and `units` (sorted `build/project`). It then runs `run_binary` over the sample, `--jobs` binaries at a time. It returns 1 if any binary exited non-zero or timed out, else 0.
  - `report --out DIR [--json]` prints `render(summary)`, or `json.dumps(summary, indent=2, sort_keys=True)`. It returns 0. A missing `run.json` is a problem in the report, not a crash.
  - `OSError`/`ValueError` print `::error::<message>` and return 2, as `verify_gate.main` does.

- [ ] **Step 1: Write the failing tests**

```python
class MainTests(unittest.TestCase):
    def test_report_prints_tables(self):
        # out: run.json, and one meta requesting 0x10 and 0x20 with a record for each
        with mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            self.assertEqual(vc.main(["report", "--out", str(out)]), 0)
        self.assertIn("| tier |", stdout.getvalue())

    def test_report_json_is_the_summary(self):
        with mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            vc.main(["report", "--out", str(out), "--json"])
        self.assertEqual(json.loads(stdout.getvalue())["rows"], 2)

    def test_missing_out_is_a_usage_error(self):
        self.assertEqual(vc.main(["report", "--out", str(tmp / "nope")]), 2)
```

- [ ] **Step 2: Run them and watch them fail**

Run: `cd scripts/ci && python3 -m unittest test_verify_coverage.MainTests -v`
Expected: FAIL with `AttributeError: ... 'main'`.

- [ ] **Step 3: Implement `main` and `cmd_run`**, with an `if __name__ == "__main__": sys.exit(main())` guard. `report` raises `FileNotFoundError` for an `--out` that does not exist.

- [ ] **Step 4: Documentation**

- `freshbench_corpus.py`: replace "Corpus binaries are only decompiled (static); none is executed." with "Corpus binaries are never executed natively. `verify_coverage.py` runs sample functions in Fission's emulator (ADR 0021, roadmap item 5)."
- `docs/QUALITY_METRICS.md`: add a "Verify coverage" section between "FreshBench sweep reports" and "Decompiler telemetry". It says what the report measures (decided share per tier, strongest verdict per function, ground-truth runs). It gives the two commands. It says that a `diverged` there is untriaged, and that a coverage gain is cited next to the verify-gate mutation kill rate. It says where the run goes (Azure VM or a GitHub runner, never the shared Mac). It links the baseline from Task 5.

- [ ] **Step 5: Run the whole script suite**

Run: `python3 -m unittest discover -s scripts/ci -p 'test_*.py'`
Expected: every test passes, the 16 new ones included.

- [ ] **Step 6: Commit**

```bash
git commit -m "feat(ci): verify_coverage.py run/report commands and docs" -- scripts/ci/verify_coverage.py scripts/ci/test_verify_coverage.py scripts/ci/freshbench_corpus.py docs/QUALITY_METRICS.md
```

---

### Task 5: Measure the cost and record the baseline

**Files:**
- Create: `docs/validation/<YYYY-MM-DD>-verify-sample-coverage.md`, `docs/validation/<YYYY-MM-DD>-verify-sample-coverage.json`
- Modify: `docs/QUALITY_METRICS.md` (the baseline link)

Follow the `shared-machine` and `measure-honestly` skills.

- [ ] **Step 1: Build the CLI.** Touch a source file first, because the shared target directory can reuse a stale build. Then run `cargo build --profile quick-release -p fission-cli`, then `target/quick-release/fission_cli verify --help`. Expected: the help text lists `--addresses-file`.

- [ ] **Step 2: Cost of one unit, locally, at load < 30**

```bash
python3 scripts/ci/verify_coverage.py run --cli target/quick-release/fission_cli \
  --root "$SCRATCH/fb" --out "$SCRATCH/cov-1unit" --budget 1 --jobs 2
python3 scripts/ci/verify_coverage.py report --out "$SCRATCH/cov-1unit"
```

Record the functions, the wall seconds (the `seconds` field in each meta) and the load average. Then project the full sample: seconds per function × 3,252 ÷ jobs. Label the projection ESTIMATED.

- [ ] **Step 3: Full sample on the Azure VM**

Run `fission-vm up linux`, `sync`, and `ssh`. On the VM, build `cargo build --release -p fission-cli`. Then run `run` with the default budget and `--jobs 4`. Then `report > report.md` and `report --json > report.json`. Copy both back. Run `fission-vm down linux` even if a step failed.

- [ ] **Step 4: Write the baseline record**

The `.json` is `report --json` unchanged. The `.md` states:
- commit, CLI sha256, corpus revision, machine, `--jobs`, wall time;
- the tier table, the strongest-verdict table and the ground-truth runs line, all MEASURED;
- the top refusal reasons;
- the problems section;
- the projection from Step 2 next to the measured wall time;
- a line saying that the `diverged` rows are untriaged and that the oracle has had false verdicts (#2041, #2091, #2107).

Link it from `docs/QUALITY_METRICS.md`.

- [ ] **Step 5: Commit**

```bash
git commit -m "docs(validation): verify coverage baseline on the FreshBench sample" -- docs/validation/<date>-verify-sample-coverage.md docs/validation/<date>-verify-sample-coverage.json docs/QUALITY_METRICS.md
```
