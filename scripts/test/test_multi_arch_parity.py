#!/usr/bin/env python3
"""Unit tests for multi_arch_parity.py: how verify records become parity rows.

The script itself runs `fission_cli verify`; these tests feed it records of
the shape `verify --json` prints and check the counting and the "at x86 level"
rule (no Diverged function, and at least as many Equivalent functions as the
x86-64 build of the same source).
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import multi_arch_parity as parity  # noqa: E402


class SummarizeTests(unittest.TestCase):
    def test_summarize_skips_start_and_counts_categories(self) -> None:
        records = [
            {"name": "_start", "ground_truth": {"category": "suspect"}},
            {"name": "f", "ground_truth": {"category": "equivalent"}},
            {"name": "g", "ground_truth": {"category": "diverged"}},
        ]
        summary = parity.summarize(records)
        self.assertEqual(summary["equivalent"], 1)
        self.assertEqual(summary["diverged"], 1)
        self.assertEqual(summary["suspect"], 0)

    def test_summarize_counts_a_record_without_a_verdict_as_unsupported(self) -> None:
        records = [{"name": "f", "error": "failed to lift"}]
        self.assertEqual(parity.summarize(records)["unsupported"], 1)


class ParityRowTests(unittest.TestCase):
    def test_row_is_at_x86_level_only_without_divergence(self) -> None:
        rows = parity.parity_rows(
            {
                ("calls", "x86_64"): {"equivalent": 2, "diverged": 0},
                ("calls", "arm32"): {"equivalent": 3, "diverged": 1},
                ("calls", "mips32be"): {"equivalent": 2, "diverged": 0},
            }
        )
        by = {r["suffix"]: r for r in rows}
        self.assertFalse(by["arm32"]["at_x86_level"])
        self.assertTrue(by["mips32be"]["at_x86_level"])
        self.assertEqual(by["mips32be"]["x86_64_equivalent"], 2)

    def test_row_below_the_x86_64_equivalent_count_is_not_at_x86_level(self) -> None:
        rows = parity.parity_rows(
            {
                ("core", "x86_64"): {"equivalent": 3, "diverged": 0},
                ("core", "ppc32"): {"equivalent": 2, "diverged": 0},
            }
        )
        by = {r["suffix"]: r for r in rows}
        self.assertFalse(by["ppc32"]["at_x86_level"])

    def test_row_without_an_x86_64_reference_is_not_at_x86_level(self) -> None:
        rows = parity.parity_rows({("calls", "arm32"): {"equivalent": 4, "diverged": 0}})
        self.assertFalse(rows[0]["at_x86_level"])
        self.assertIsNone(rows[0]["x86_64_equivalent"])


class ParseTests(unittest.TestCase):
    def test_concatenated_json_objects_are_split(self) -> None:
        text = '{"name": "a"}\n{"name": "b"}\n'
        self.assertEqual([r["name"] for r in parity.parse_records(text)], ["a", "b"])


if __name__ == "__main__":
    unittest.main()
