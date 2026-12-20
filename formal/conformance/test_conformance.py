"""Negative controls for the FVI evidence boundary. Run with unittest discover."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import run
from vectors import Case, generate, reference


class CorpusTests(unittest.TestCase):
    def test_reproduces_fvi04(self):
        rows = generate(504)
        digest = hashlib.sha256()
        for case in rows[:13184]:
            _, _, size, value = case.expected()
            digest.update(f"{case.wa} {case.a} {case.b} {size} {value}\n".encode())
        self.assertEqual(digest.hexdigest(),
                         "0302da901c57876d515019207533b7d6dc9ef515556c32530dad4d78cb722a55")

    def test_seed_and_coverage(self):
        rows = generate(17)
        self.assertEqual(rows, generate(17))
        self.assertNotEqual(rows, generate(18))
        hits = {c.rule for c in rows if c.family != "budget" and c.shape != "miss"}
        rejected = {c.rule for c in rows if c.shape == "miss"}
        self.assertEqual(len(hits), 23)
        self.assertEqual(hits, rejected)
        self.assertEqual({c.wa for c in rows if c.family == "seeded"}, set(range(1, 65)))
        for c in rows:
            if c.swap_of is not None:
                other = rows[c.swap_of]
                self.assertEqual((c.a, c.b), (other.b, other.a))
                self.assertEqual(c.expected(), other.expected())

    def test_signed_and_shift_boundaries(self):
        self.assertEqual(reference("slt", 8, 128, 127), 1)
        self.assertEqual(reference("ult", 8, 128, 127), 0)
        self.assertEqual(reference("ashr", 64, 1 << 63, (1 << 64) - 1), (1 << 64) - 1)
        self.assertEqual(reference("shl", 64, 1, 64), 0)


class EvidenceTests(unittest.TestCase):
    def compare(self, cases, rust, lean):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "rust.txt").write_text(rust)
            (out / "lean.txt").write_text(lean)
            report = run.compare(cases, out, {})
            failures = [json.loads(s) for s in (out / "failures.jsonl").read_text().splitlines()]
            self.assertEqual(report["mismatches"], len(failures))
            return failures

    def test_common_wrong_value_is_rejected(self):
        case = Case("boundary", "add", 8, 8, 255, 1, "add.fold", "const")
        row = "0 add.fold const 8 1\n"
        failures = self.compare([case], row, row)
        self.assertEqual(failures[0]["expected"]["output"]["value"], "0x00")

    def test_wrong_guard_and_wrong_rule_are_rejected(self):
        miss = Case("guard", "add", 8, 8, "x", 257, "add.zero_right", "miss", 42)
        wrong = "0 add.zero_right x 8 0\n"
        self.assertEqual(len(self.compare([miss], wrong, "0 - miss 0 0\n")), 1)
        hit = Case("identity", "add", 8, 8, "x", 256, "add.zero_right", "x", 42)
        self.assertEqual(len(self.compare([hit], "0 add.zero_left x 8 0\n", wrong)), 1)
        self.assertFalse(self.compare([hit], wrong, wrong))

    def rule_samples(self):
        hits, guards = {}, {}
        for case in generate(504):
            if case.family != "budget":
                (guards if case.shape == "miss" else hits).setdefault(case.rule, case)
        return hits, guards

    def test_each_rule_detects_a_lost_hit_and_a_spurious_hit(self):
        hits, guards = self.rule_samples()
        miss = "0 - miss 0 0\n"
        for rule, case in hits.items():
            _, shape, width, value = case.expected()
            payload = value if shape == "const" else 0
            hit = f"0 {rule} {shape} {width} {payload}\n"
            with self.subTest(rule=rule):
                self.assertFalse(self.compare([case], hit, hit))
                self.assertEqual(len(self.compare([case], miss, hit)), 1)
                self.assertEqual(len(self.compare([guards[rule]], miss, hit)), 1)

    def test_cardinality_and_wire_validation(self):
        case = Case("boundary", "xor", 1, 1, 1, 1, "xor.fold", "const")
        valid = "0 xor.fold const 1 0\n"
        for bad in ("", valid * 2, "1 xor.fold const 1 0\n", "0 xor.fold const 1 2\n",
                    "0 - miss 8 0\n", "0 xor.fold y 1 0\n", "0 xor.fold const 1\n"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.compare([case], valid, bad)
        with self.assertRaises(ValueError):
            self.compare([], "", "")

    def test_timeout_is_not_success(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            run.command([sys.executable, "-c", "import time; time.sleep(5)"], run.HERE, 0.1)
