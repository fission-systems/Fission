# SPDX-License-Identifier: Apache-2.0
"""Tests for verify_coverage.py. Every input is a synthetic file in a temporary
directory: no corpus file is read and nothing is downloaded."""

import hashlib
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

    def test_writes_the_gate_layout_and_passes_flags(self):
        meta = vc.run_binary(self.cli, self.sample, self.root, self.out, tier="ground-truth", runs=64, seed=7,
                             timeout=30, resource_root=None)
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
        meta = vc.run_binary(sleeping, self.sample, self.root, self.out, tier="all", runs=None, seed=None,
                             timeout=1, resource_root=None)
        self.assertEqual((meta["exit_code"], meta["timed_out"]), (None, True))
        written = json.loads((self.out / f"{self.sample.slug}.meta.json").read_text())
        self.assertEqual(written["timed_out"], True)

    def test_telemetry_is_off(self):
        with mock.patch.dict(os.environ, {"SENTRY_DSN": "https://x@sentry.invalid/1"}):
            vc.run_binary(self.cli, self.sample, self.root, self.out, tier="all", runs=None, seed=None,
                          timeout=30, resource_root=None)
        self.assertNotIn("SENTRY_DSN", self.recorded()["env"])


if __name__ == "__main__":
    unittest.main()
