#!/usr/bin/env python3
"""Unit checks for the SAST Juliet build/scorer helpers."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BUILD = load_module("juliet_build", ROOT / "scripts" / "sast" / "juliet_build.py")
SCORE = load_module("juliet_score", ROOT / "scripts" / "sast" / "juliet_score.py")


class JulietHelpersTests(unittest.TestCase):
    def test_split_is_odd_tuning_even_held_out(self) -> None:
        self.assertEqual(BUILD.split_for_variant("01"), "tuning")
        self.assertEqual(BUILD.split_for_variant("02"), "held_out")
        self.assertEqual(BUILD.split_for_variant("03"), "tuning")
        self.assertEqual(BUILD.split_for_variant("04"), "held_out")

    def test_source_filters_match_default_source_variants(self) -> None:
        self.assertTrue(
            BUILD.matches_filter(
                "CWE78", "CWE78_OS_Command_Injection__char_environment_system_01.c"
            )
        )
        self.assertFalse(
            BUILD.matches_filter(
                "CWE78", "CWE78_OS_Command_Injection__char_argv_system_01.c"
            )
        )
        self.assertTrue(BUILD.matches_filter("CWE121", "CWE121_x__CWE129_fgets_01.c"))
        self.assertFalse(BUILD.matches_filter("CWE121", "CWE121_x__CWE129_rand_01.c"))
        self.assertTrue(BUILD.matches_filter("CWE242", "CWE242_basic_01.c"))

    def test_function_labels_prefer_manifest_then_name(self) -> None:
        self.assertEqual(SCORE.function_label("f_bad", {"f_bad"}, set()), "bad")
        self.assertEqual(SCORE.function_label("goodG2B", set(), {"goodG2B"}), "good")
        self.assertEqual(SCORE.function_label("CWE_x_01_bad", set(), set()), "bad")
        self.assertEqual(SCORE.function_label("main", set(), set()), "other")
        self.assertEqual(SCORE.function_label(None, set(), set()), "other")

    def test_sanitize_makes_stable_report_names(self) -> None:
        self.assertEqual(SCORE.sanitize("CWE78/a b:gcc-O0"), "CWE78_a_b_gcc-O0")


if __name__ == "__main__":
    unittest.main()
