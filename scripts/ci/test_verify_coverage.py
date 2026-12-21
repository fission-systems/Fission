# SPDX-License-Identifier: Apache-2.0
"""Tests for verify_coverage.py. Every input is a synthetic file in a temporary
directory: no corpus file is read and nothing is downloaded."""

import hashlib
import io
import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import verify_coverage as vc
import verify_gate

# Prints one concrete-tier record per requested address, as `verify
# --addresses-file` prints one line per function, after recording its argv
# and environment next to itself.
ECHO_BODY = """
import json, os, sys
from pathlib import Path
here = Path(__file__).parent
(here / "argv.json").write_text(json.dumps({"argv": sys.argv, "env": dict(os.environ)}))
addresses = Path(sys.argv[sys.argv.index("--addresses-file") + 1]).read_text().split()
for address in addresses:
    print(json.dumps({"address": address, "name": "",
                      "concrete": {"category": "equivalent", "reason": ""}}))
"""


def write_entry(root: Path, path: str, data: bytes, **fields) -> dict:
    """Write `data` at `<root>/m1/<path>` and return a manifest entry with its
    real size and sha256, so `freshbench_corpus.fetch` finds it in place."""
    target = root / "m1" / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return {"path": path, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data), **fields}


def fake_cli(directory: Path, body: str, name: str = "fission_cli") -> Path:
    """An executable Python script standing in for `fission_cli`."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text("#!/usr/bin/env python3\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def is_sublist(needle: list, haystack: list) -> bool:
    return any(haystack[i:i + len(needle)] == needle for i in range(len(haystack) - len(needle) + 1))


class TempDirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="verify-coverage-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)


class SelectionTests(TempDirTest):
    def test_thumb_bit_and_aliases(self):
        truth = {"path": "truth/armv7-gcc-O2/p/targets.json", "arch": "armv7", "compiler": "gcc", "config": "O2"}
        targets = {"project": "p", "binaries": {"b": {"functions": [
            {"name": "a", "address": 0x1000}, {"name": "a_alias", "address": 0x1000},
            {"name": "t", "address": 0x2000, "thumb": True}]}}}
        [binary] = vc.binaries_from_targets(targets, truth, {"stripped/armv7-gcc-O2/p/b"})
        self.assertEqual(binary.addresses, (0x1000, 0x2001))
        self.assertEqual((binary.arch, binary.compiler, binary.config), ("armv7", "gcc", "O2"))
        self.assertEqual(binary.path, "stripped/armv7-gcc-O2/p/b")

    def test_binary_missing_from_manifest_is_an_error(self):
        truth = {"path": "truth/gcc-O2/p/targets.json", "arch": "x86_64", "compiler": "gcc", "config": "O2"}
        targets = {"project": "p", "binaries": {"b": {"functions": [{"name": "f", "address": 1}]}}}
        with self.assertRaises(ValueError):
            vc.binaries_from_targets(targets, truth, set())

    def test_sample_uses_output_diff_units_offline(self):
        root = self.tmp
        entries = []
        truths = {}
        for build, config in (("gcc-O0", "O0"), ("gcc-O2", "O2")):
            fields = {"project": "p", "arch": "x86_64", "compiler": "gcc", "config": config}
            targets = {"project": "p", "arch": "x86_64", "compiler": "gcc", "config": config,
                       "binaries": {"b": {"functions": [{"name": "f", "address": 0x10},
                                                        {"name": "g", "address": 0x20}]}}}
            truth = write_entry(root, f"truth/{build}/p/targets.json", json.dumps(targets).encode(),
                                kind="ground_truth", **fields)
            truths[build] = truth
            entries.append(truth)
            entries.append(write_entry(root, f"stripped/{build}/p/b", f"ELF {build}".encode(),
                                       kind="stripped", **fields))
        # output_diff.units takes units in the sha256 order of their targets
        # files and stops once the budget is reached.
        first_build = min(truths, key=lambda build: truths[build]["sha256"])
        chosen = vc.sample_binaries(entries, root, budget=1)
        self.assertEqual([b.path for b in chosen], [f"stripped/{first_build}/p/b"])
        self.assertEqual(chosen[0].addresses, (0x10, 0x20))
        self.assertTrue((root / "m1" / chosen[0].path).is_file())


class RunTests(TempDirTest):
    def setUp(self):
        super().setUp()
        self.root = self.tmp / "data"
        self.out = self.tmp / "out"
        self.out.mkdir()
        self.sample = vc.SampleBinary("stripped/gcc-O2/p/b", "x86_64", "gcc", "O2", (0x1000, 0x2001))
        placeholder = self.root / "m1" / self.sample.path
        placeholder.parent.mkdir(parents=True)
        placeholder.write_bytes(b"ELF")
        self.cli = fake_cli(self.tmp / "bin", ECHO_BODY)

    def recorded(self) -> dict:
        return json.loads((self.cli.parent / "argv.json").read_text())

    def run_binary(self, cli: Path | None = None, **options) -> dict:
        """run_binary on the sample; `options` override the RunConfig's."""
        options = {"tier": "all", "runs": None, "seed": None, "timeout": 30, "resource_root": None,
                   "sleigh_cache": self.tmp / "sleigh-cache", **options}
        return vc.run_binary(self.sample, vc.RunConfig(cli or self.cli, self.root, self.out, **options))

    def test_writes_the_gate_layout_and_passes_flags(self):
        meta = self.run_binary(tier="ground-truth", runs=64, seed=7)
        self.assertEqual(meta["requested"], ["0x1000", "0x2001"])
        self.assertEqual((meta["exit_code"], meta["timed_out"]), (0, False))
        argv = self.recorded()["argv"]
        self.assertEqual(argv[1:3], ["verify", str(self.root / "m1" / self.sample.path)])
        for flag in (["--tier", "ground-truth"], ["--runs", "64"], ["--seed", "7"], ["--json"]):
            self.assertTrue(is_sublist(flag, argv), flag)
        results, problems = verify_gate.load_results(self.out)
        self.assertEqual(len(results), 2)
        self.assertEqual(dict(problems), {})

    def test_timeout_is_recorded_not_raised(self):
        sleeping = fake_cli(self.tmp / "slow", "import time\ntime.sleep(5)\n")
        meta = self.run_binary(sleeping, timeout=1)
        self.assertEqual((meta["exit_code"], meta["timed_out"]), (None, True))
        written = json.loads((self.out / f"{self.sample.slug}.meta.json").read_text())
        self.assertEqual(written["timed_out"], True)

    def test_sleigh_cache_is_the_configured_one(self):
        # The frontend cache is keyed by spec, not by code version: a shared one
        # would let this CLI decode with frontends another build compiled.
        with mock.patch.dict(os.environ, {"FISSION_SLEIGH_CACHE_DIR": str(self.tmp / "shared")}):
            self.run_binary()
        self.assertEqual(self.recorded()["env"]["FISSION_SLEIGH_CACHE_DIR"], str(self.tmp / "sleigh-cache"))

    def test_telemetry_is_off(self):
        with mock.patch.dict(os.environ, {"SENTRY_DSN": "https://x@sentry.invalid/1"}):
            self.run_binary()
        self.assertNotIn("SENTRY_DSN", self.recorded()["env"])


def row(address: int = 0x10, binary: str = "a", band: str | None = None, **tiers) -> "vc.Row":
    """A Row whose unnamed tiers are `unsupported`. A tuple names
    (category, checked, planned); `band` is the symbolic assurance band."""
    results = {}
    for tier in verify_gate.TIERS:
        value = tiers.get(tier, "unsupported")
        category, checked, planned = value if isinstance(value, tuple) else (value, None, None)
        results[tier] = vc.TierResult(category, "", checked, planned, band if tier == "symbolic" else None)
    return vc.Row(binary, address, "x86_64", "gcc", "O2", results)


def full_record(address: str, category: str = "equivalent") -> dict:
    """A record with every tier, as `verify --tier all` prints one."""
    record = {"address": address, "name": ""}
    for tier in verify_gate.TIERS:
        record[tier] = {"category": category, "reason": ""}
    record["ground_truth"]["denominators"] = {"checked_runs": 256, "planned_runs": 256}
    return record


def result_meta(binary: str, requested: list[str], **fields) -> dict:
    """The `<slug>.meta.json` run_binary writes for one binary; `fields`
    override its values."""
    return {"binary": binary, "arch": "x86_64", "compiler": "gcc", "config": "O2", "tier": "all", "runs": None,
            "seed": None, "requested": requested, "exit_code": 0, "timed_out": False, "seconds": 1.0, **fields}


def write_result(out: Path, meta: dict, records: list[dict]) -> None:
    """One binary's result in the layout run_binary writes."""
    slug = vc.SampleBinary(meta["binary"], meta["arch"], meta["compiler"], meta["config"], ()).slug
    (out / f"{slug}.verify.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
    (out / f"{slug}.meta.json").write_text(json.dumps(meta))


class ReportTests(TempDirTest):
    def test_reason_key_matches_the_cli_rule(self):
        self.assertEqual(vc.reason_key("budget of 1000000 steps at 0x1139"), "budget of N steps at N")
        self.assertEqual(vc.reason_key("op 'INT_SDIV' is not modeled"), "op '_' is not modeled")
        self.assertEqual(len(vc.reason_key("a" * 400)), 160)

    def test_strongest_order(self):
        eq, dv = ("equivalent", "diverged")
        self.assertEqual(vc.strongest(row(symbolic=eq, concrete=dv)), "diverged")
        # The symbolic tier proves PreHIR equal to HIR; only ground truth checks
        # against the oracle (ADR 0021), so a sampled ground truth outranks it.
        self.assertEqual(vc.strongest(row(symbolic=eq, ground_truth=(eq, 256, 256))), "sampled")
        self.assertEqual(vc.strongest(row(symbolic=eq, ground_truth="suspect", band="proven")), "prehir_hir_proved")
        self.assertEqual(vc.strongest(row(symbolic=eq, band="proven")), "prehir_hir_proved")
        # verify also says `equivalent` for proofs that rest on assumptions or
        # bounded paths; only the `proven` band holds for every input.
        self.assertEqual(vc.strongest(row(symbolic=eq, band="conditionally_proven")), "prehir_hir_conditional")
        self.assertEqual(vc.strongest(row(symbolic=eq, band="path_validated", concrete=eq)), "prehir_hir_conditional")
        self.assertEqual(vc.strongest(row(symbolic=eq)), "prehir_hir_conditional")
        self.assertEqual(vc.strongest(row(ground_truth=(eq, 256, 256))), "sampled")
        self.assertEqual(vc.strongest(row(ground_truth=(eq, 2, 256))), "sampled_thin")
        self.assertEqual(vc.strongest(row(ground_truth=(eq, None, None))), "sampled_thin")
        self.assertEqual(vc.strongest(row(concrete=eq, symbolic="unsupported")), "concrete_only")
        self.assertEqual(vc.strongest(row(concrete="inconclusive")), "refused")

    def test_crashed_and_partial_binaries_count_as_absent(self):
        write_result(self.tmp, result_meta("a", ["0x10", "0x20"]), [full_record("0x10")])
        write_result(self.tmp, result_meta("b", ["0x30"], exit_code=None, timed_out=True), [])
        rows, problems = vc.load_rows(self.tmp)
        self.assertEqual(len(rows), 3)
        absent = [(r.binary, r.address) for r in rows if r.tiers["concrete"].category == "absent"]
        self.assertEqual(absent, [("a", 0x20), ("b", 0x30)])
        self.assertIn("b", problems)

    def test_thumb_record_matches_its_request(self):
        write_result(self.tmp, result_meta("t", ["0x2001"], arch="armv7"), [full_record("0x2000")])
        rows, problems = vc.load_rows(self.tmp)
        self.assertEqual(rows[0].tiers["concrete"].category, "equivalent")
        self.assertEqual(dict(problems), {})

    def test_decompile_error_marks_every_tier(self):
        record = {"address": "0x10", "name": "", "decompile": {"category": "error", "reason": "x"}}
        write_result(self.tmp, result_meta("a", ["0x10"]), [record])
        rows, _ = vc.load_rows(self.tmp)
        self.assertEqual({t.category for t in rows[0].tiers.values()}, {"error"})
        self.assertEqual(vc.strongest(rows[0]), "refused")

    def test_unrequested_record_is_dropped_and_reported(self):
        write_result(self.tmp, result_meta("a", ["0x10"]), [full_record("0x10"), full_record("0x99")])
        rows, problems = vc.load_rows(self.tmp)
        self.assertEqual([r.address for r in rows], [0x10])
        self.assertTrue(any("0x99" in p for p in problems["a"]))

    def test_summary_has_denominators_and_ignores_order(self):
        rows = [row(0x10, symbolic="equivalent"), row(0x20, concrete="equivalent"),
                row(0x30, ground_truth=("equivalent", 256, 256))]
        summary = vc.summarize(rows, {}, {"commit": "c"})
        self.assertEqual((summary["rows"], summary["tiers"]["symbolic"]["decided"]), (3, 1))
        self.assertEqual(json.dumps(summary, sort_keys=True),
                         json.dumps(vc.summarize(list(reversed(rows)), {}, {"commit": "c"}), sort_keys=True))
        self.assertIn("1 / 3 (33.3%)", vc.render(summary))
        self.assertIn("| 2 / 3 (66.7%) | (unsupported) |", vc.render(summary))

    def test_ground_truth_runs_show_planned_and_fewest_checked(self):
        rows = [row(0x10, ground_truth=("equivalent", 4, 4)), row(0x20, ground_truth=("equivalent", 256, 256))]
        runs = vc.summarize(rows, {}, {})["ground_truth_runs"]
        self.assertEqual((runs["planned"], runs["checked_min"]), ({"4": 1, "256": 1}, 4))
        self.assertIn("planned runs per function", vc.render(vc.summarize(rows, {}, {})))

    def test_symbolic_band_is_read_and_counted(self):
        record = full_record("0x10", "inconclusive")
        record["symbolic"] = {"category": "equivalent", "reason": "",
                              "assurance": {"band": "conditionally_proven", "assumptions": [{"kind": "k"}]}}
        write_result(self.tmp, result_meta("a", ["0x10"]), [record])
        rows, problems = vc.load_rows(self.tmp)
        self.assertEqual((vc.strongest(rows[0]), problems), ("prehir_hir_conditional", {}))
        summary = vc.summarize(rows, problems, {})
        self.assertEqual(summary["symbolic_bands"], {"conditionally_proven": 1})
        self.assertIn("by assurance band: conditionally_proven on 1", vc.render(summary))

    def test_binary_without_result_counts_as_absent(self):
        run = {"tier": "all", "binaries": {
            "a": {"arch": "x86_64", "compiler": "gcc", "config": "O2", "requested": ["0x10"]},
            "b": {"arch": "x86_64", "compiler": "gcc", "config": "O2", "requested": ["0x30", "0x40"]}}}
        (self.tmp / "run.json").write_text(json.dumps(run))
        write_result(self.tmp, result_meta("a", ["0x10"]), [full_record("0x10")])
        rows, problems = vc.load_rows(self.tmp)
        self.assertEqual([(r.binary, r.tiers["concrete"].category) for r in rows],
                         [("a", "equivalent"), ("b", "absent"), ("b", "absent")])
        self.assertIn("b", problems)

    def test_result_outside_the_run_is_ignored(self):
        run = {"tier": "all", "binaries": {
            "a": {"arch": "x86_64", "compiler": "gcc", "config": "O2", "requested": ["0x10"]}}}
        (self.tmp / "run.json").write_text(json.dumps(run))
        write_result(self.tmp, result_meta("a", ["0x10"]), [full_record("0x10")])
        write_result(self.tmp, result_meta("c", ["0x50"]), [full_record("0x50")])
        rows, problems = vc.load_rows(self.tmp)
        self.assertEqual([r.binary for r in rows], ["a"])
        self.assertIn("c", problems)


class MainTests(TempDirTest):
    def setUp(self):
        super().setUp()
        self.out = self.tmp / "out"
        self.out.mkdir()
        (self.out / "run.json").write_text(json.dumps({"commit": "c", "tier": "all"}))
        write_result(self.out, result_meta("a", ["0x10", "0x20"]), [full_record("0x10"), full_record("0x20")])

    def test_report_prints_tables(self):
        with mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            self.assertEqual(vc.main(["report", "--out", str(self.out)]), 0)
        self.assertIn("| tier |", stdout.getvalue())

    def test_report_json_is_the_summary(self):
        with mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            vc.main(["report", "--out", str(self.out), "--json"])
        summary = json.loads(stdout.getvalue())
        self.assertEqual(summary["rows"], 2)
        self.assertEqual(summary["run"]["commit"], "c")

    def test_run_writes_run_json_and_one_result_per_binary(self):
        root = self.tmp / "data"
        fields = {"project": "p", "arch": "x86_64", "compiler": "gcc", "config": "O2"}
        targets = {"project": "p", "binaries": {"b": {"functions": [{"name": "f", "address": 0x10}]}}}
        entries = [write_entry(root, "truth/gcc-O2/p/targets.json", json.dumps(targets).encode(),
                               kind="ground_truth", **fields),
                   write_entry(root, "stripped/gcc-O2/p/b", b"ELF", kind="stripped", **fields)]
        cli = fake_cli(self.tmp / "bin", ECHO_BODY)
        out = self.tmp / "run-out"
        shared = str(self.tmp / "shared-sleigh-cache")
        with mock.patch.object(vc.corpus, "manifest", return_value=entries), \
                mock.patch.dict(os.environ, {"FISSION_SLEIGH_CACHE_DIR": shared}), \
                mock.patch("sys.stdout", new_callable=io.StringIO):
            status = vc.main(["run", "--cli", str(cli), "--root", str(root), "--out", str(out), "--tier", "concrete"])
        self.assertEqual(status, 0)
        cache = json.loads((cli.parent / "argv.json").read_text())["env"]["FISSION_SLEIGH_CACHE_DIR"]
        self.assertNotEqual(cache, shared)
        self.assertIn("verify-coverage-sleigh-cache-", cache)
        run = json.loads((out / "run.json").read_text())
        self.assertEqual((run["tier"], run["units"]), ("concrete", ["gcc-O2/p"]))
        self.assertEqual(run["cli_sha256"], hashlib.sha256(cli.read_bytes()).hexdigest())
        rows, problems = vc.load_rows(out)
        self.assertEqual([(r.address, r.tiers["concrete"].category) for r in rows], [(0x10, "equivalent")])
        self.assertEqual(problems, {})

    def test_run_refuses_a_used_out_dir(self):
        # Refused before anything is fetched: a fetch here would be a test on the network.
        with mock.patch.object(vc.corpus, "manifest", side_effect=AssertionError("fetched the manifest")), \
                mock.patch("sys.stdout", new_callable=io.StringIO):
            status = vc.main(["run", "--cli", str(self.tmp / "cli"), "--root", str(self.tmp / "data"),
                              "--out", str(self.out)])
        self.assertEqual(status, 2)

    def test_missing_out_is_a_usage_error(self):
        with mock.patch("sys.stdout", new_callable=io.StringIO):
            self.assertEqual(vc.main(["report", "--out", str(self.tmp / "nope")]), 2)


if __name__ == "__main__":
    unittest.main()
