#!/usr/bin/env python3
"""Tests for scripts/sleigh/patch_series.py (the SLEIGH patch series runner)."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "sleigh"))

import patch_series as ps  # noqa: E402

GOOD = """
[series]
base_rev = "abc"
base_path = "p"

[[patch]]
id = "one"
form = "in-out"
args = ["A/x.sinc"]

[[patch]]
id = "two"
form = "in-place"
args = ["A/x.sinc", "A/y.sinc"]
needs_sleigh = true
"""

# a patch that appends once and then recognises its own output
IDEMPOTENT = """import sys
src, dst = sys.argv[1:3]
text = open(src).read()
if "# patched" not in text:
    text += "# patched\\n"
open(dst, "w").write(text)
print("applied")
"""
# a patch that keeps appending
APPENDING = IDEMPOTENT.replace('if "# patched" not in text:', "if True:")


class PristineTests(unittest.TestCase):
    def test_an_imported_language_comes_from_its_own_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            base, imports, work = (Path(tmp) / name for name in ("base", "imports", "work"))
            for top in (base / "A", imports / "B"):
                top.mkdir(parents=True)
                (top / "x.sinc").write_text(top.name)
            series = {"imported": {"B": {"rev": "r", "path": "p"}, "C": {"rev": "r", "path": "p"}}}
            with mock.patch.object(ps, "git_tree", return_value=imports / "B") as tree:
                ps.copy_pristine(series, base, work, ["A", "B"])
            self.assertEqual(tree.call_args.args[:2], ("r", "p/B"))
            self.assertEqual([(work / d / "x.sinc").read_text() for d in "AB"], ["A", "B"])


class RegistryTests(unittest.TestCase):
    def test_parses_fields_and_defaults(self):
        series, patches = ps.parse_registry(GOOD)
        self.assertEqual(series["base_rev"], "abc")
        self.assertEqual([p.id for p in patches], ["one", "two"])
        self.assertFalse(patches[0].needs_sleigh)
        self.assertTrue(patches[1].needs_sleigh)

    def rejects(self, text):
        with self.assertRaises(SystemExit) as caught:
            ps.parse_registry(text)
        return str(caught.exception)

    def test_rejects_duplicate_ids(self):
        self.assertIn("duplicate id one", self.rejects(GOOD.replace('"two"', '"one"')))

    def test_rejects_unknown_form(self):
        self.assertIn("form must be", self.rejects(GOOD.replace('"in-place"', '"sideways"')))

    def test_in_out_takes_exactly_one_path(self):
        text = GOOD.replace('args = ["A/x.sinc"]', 'args = ["A/x.sinc", "A/z.sinc"]')
        self.assertIn("exactly one path", self.rejects(text))

    def test_argv_shapes(self):
        _, (one, two) = ps.parse_registry(GOOD)
        self.assertEqual(one.argv("L", "S")[2:], ["L/A/x.sinc", "L/A/x.sinc"])
        self.assertEqual(two.argv("L", "S")[2:], ["L/A/x.sinc", "L/A/y.sinc", "--sleigh", "S"])


class CheckedInRegistryTests(unittest.TestCase):
    def test_every_script_is_listed_and_every_entry_has_a_script(self):
        _, patches = ps.load_registry()
        self.assertEqual(ps.unregistered_scripts(patches), [])
        for p in patches:
            self.assertTrue(p.script.exists(), p.script)

    def test_every_arg_exists_in_the_checked_in_specs(self):
        _, patches = ps.load_registry()
        for p in patches:
            for a in p.args:
                self.assertTrue((ps.LANGUAGES / a).exists(), f"{p.id}: {a}")

    def test_series_names_a_base_snapshot(self):
        series, _ = ps.load_registry()
        self.assertTrue(series["base_rev"] and series["base_path"])


class FindSleighTests(unittest.TestCase):
    def test_explicit_beats_environment_beats_build_output(self):
        with mock.patch.dict(ps.os.environ, {"SLEIGH": "from-env"}, clear=True):
            self.assertEqual(ps.find_sleigh("explicit"), "explicit")
            self.assertEqual(ps.find_sleigh(None), "from-env")
        with mock.patch.dict(ps.os.environ, {}, clear=True), mock.patch.object(ps, "built_slacomp", return_value="built"):
            self.assertEqual(ps.find_sleigh(None), "built")
            with mock.patch.object(ps, "built_slacomp", return_value=None):
                self.assertEqual(ps.find_sleigh(None), "fission_slacomp")


class TreeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_diff_trees_reports_changed_added_and_removed(self):
        self.write("l/A/same", "1")
        self.write("l/A/changed", "1")
        self.write("l/A/removed", "1")
        self.write("r/A/same", "1")
        self.write("r/A/changed", "2")
        self.write("r/A/added", "1")
        changed = ps.diff_trees(self.root / "l", self.root / "r", ["A"])
        self.assertEqual(changed, ["A/added", "A/changed", "A/removed"])

    def test_diff_trees_ignores_directories_it_was_not_asked_about(self):
        self.write("l/B/f", "1")
        self.write("r/B/f", "2")
        self.assertEqual(ps.diff_trees(self.root / "l", self.root / "r", ["A"]), [])

    def test_top_dirs(self):
        _, patches = ps.parse_registry(GOOD)
        self.assertEqual(ps.top_dirs(patches), ["A"])


class RepeatTests(unittest.TestCase):
    """Each patch is run twice; the second run must change nothing."""

    def run_series(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            scripts, langs = tmp / "scripts", tmp / "langs"
            (langs / "A").mkdir(parents=True)
            scripts.mkdir()
            (langs / "A" / "x.sinc").write_text("base\n")
            (scripts / "apply_demo.py").write_text(body)
            patch = ps.Patch("demo", "in-out", ("A/x.sinc",))
            with mock.patch.object(ps, "HERE", scripts):
                unstable = ps.apply_checking_repeat([patch], langs, "unused")
            return unstable, (langs / "A" / "x.sinc").read_text()

    def test_idempotent_patch_is_stable(self):
        unstable, text = self.run_series(IDEMPOTENT)
        self.assertEqual(unstable, [])
        self.assertEqual(text, "base\n# patched\n")

    def test_patch_that_changes_again_is_reported(self):
        unstable, _ = self.run_series(APPENDING)
        self.assertEqual(unstable, ["demo"])

    def test_failing_patch_stops_the_series(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_series("import sys\nassert False, 'anchor gone'\n")
        self.assertIn("demo: failed", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
