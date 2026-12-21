# SPDX-License-Identifier: Apache-2.0
"""Tests for verify_coverage.py. Every input is a synthetic file in a temporary
directory: no corpus file is read and nothing is downloaded."""

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import verify_coverage as vc


def write_entry(root: Path, path: str, data: bytes, **fields) -> dict:
    """Write `data` at `<root>/m1/<path>` and return a manifest entry with its
    real size and sha256, so `freshbench_corpus.fetch` finds it in place."""
    target = root / "m1" / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return {"path": path, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data), **fields}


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


if __name__ == "__main__":
    unittest.main()
