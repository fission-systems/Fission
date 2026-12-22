"""FVI-16 corpus, oracle and comparator tests. No Lean or Rust build required."""

import json
from itertools import product
from pathlib import Path
import tempfile
import unittest

import pcode_run
import pcode_vectors as v

PROGRAMS = v.generate(504)


def program(ops, endian="le", pages=((1, "rw"), (2, "r")), windows=None):
    windows = windows or (("r", 0, bytes(range(1, 13))), ("m", 0x1ffc, bytes(range(0xa0, 0xa8))))
    return v.Program(endian, tuple(pages), tuple(windows), tuple(ops))


def touched(p):
    """Every register, temporary and RAM byte the completed instructions name."""
    places = [(op.size, *at) for op in v.completed(p) for at in [*op.reads(), op.writes()]]
    return {(space, at + i) for size, space, at in places if space != "i" for i in range(size)}


def refused_after_base(p):
    """Whether the memory access that follows a first COPY stops past its first byte."""
    stop, access = v.simulate(p)[1], p.ops[1]
    base = access.dst if access.kind == "store" else access.a
    return stop != "ok" and int(stop[2:]) > base


class Oracle(unittest.TestCase):
    """Answers worked out by hand."""

    def outcome(self, *args, **kwargs):
        done, stop, windows = v.simulate(program(*args, **kwargs))
        return done, stop, [w.hex() for w in windows]

    def test_byte_order_and_carry(self):
        add = [v.Op("add", 2, "r4", "r0", "i255")]
        # 0x0201 + 0x00ff = 0x0300, 0x0102 + 0x00ff = 0x0201.
        self.assertEqual(self.outcome(add)[2][0], "01020304" "0003" "0708090a0b0c")
        self.assertEqual(self.outcome(add, "be")[2][0], "01020304" "0201" "0708090a0b0c")

    def test_constants_wrap_to_the_operand(self):
        self.assertEqual(self.outcome([v.Op("copy", 1, "r0", "i511")])[2][0][:4], "ff02")
        self.assertEqual(self.outcome([v.Op("add", 1, "r0", "i255", "i2")])[2][0][:4], "0102")

    def test_overlap_reads_the_old_value(self):
        self.assertEqual(self.outcome([v.Op("copy", 3, "r1", "r0")])[2][0][:10], "0101020305")

    def test_a_refused_store_changes_nothing_and_names_its_first_byte(self):
        ops = [v.Op("copy", 1, "r0", "i9"), v.Op("store", 8, 0x1ffc, "r0"), v.Op("copy", 1, "r1", "i9")]
        self.assertEqual(self.outcome(ops), (1, f"w@{0x2000}", ["0902030405060708090a0b0c",
                                                                "a0a1a2a3a4a5a6a7"]))

    def test_a_page_without_access_refuses_like_a_missing_one(self):
        load = [v.Op("load", 2, "r0", 0x1fff)]
        for pages in [((1, "rw"),), ((1, "rw"), (2, "n")), ((1, "rw"), (2, "w"))]:
            self.assertEqual(self.outcome(load, pages=pages)[:2], (0, f"r@{0x2000}"))
        self.assertEqual(self.outcome(load, pages=[(2, "rw")])[:2], (0, f"r@{0x1fff}"))


class Corpus(unittest.TestCase):
    def test_the_seed_decides_the_corpus(self):
        self.assertEqual(PROGRAMS, v.generate(504))
        self.assertNotEqual(PROGRAMS, v.generate(505))

    def test_every_claim_has_varied_observations(self):
        claimed = [(p, v.claims_of(p)) for p in PROGRAMS]
        self.assertEqual(set().union(*(names for _, names in claimed)), set(v.CLAIMS))
        for claim in v.CLAIMS:
            cells = {(p.endian, p.ops[-1].size) for p, names in claimed if claim in names}
            sizes = range(2, 9) if claim == "overlap" else range(1, 9)
            self.assertLessEqual(set(product(v.ENDIANS, sizes)), cells, claim)

    def test_a_refusal_after_the_base_occurs_for_each_access_and_width(self):
        seen = {(p.ops[1].kind, p.ops[1].size) for p in PROGRAMS
                if p.family == "page" and refused_after_base(p)}
        self.assertEqual(seen, set(product(("load", "store"), range(2, 9))))

    def test_every_completed_access_is_observed(self):
        for p in PROGRAMS:
            self.assertLessEqual(touched(p), set(v.Machine(p).bytes))

    def test_each_planted_error_is_detected(self):
        self.assertEqual(set(pcode_run.controls(PROGRAMS)), set(v.MUTANTS))
        with self.assertRaisesRegex(ValueError, "no program detects"):
            pcode_run.controls(PROGRAMS[:1])


class Comparator(unittest.TestCase):
    def setUp(self):
        self.programs = PROGRAMS[:40]
        self.rows = [f"{i} {pcode_run.expected(p)}\n" for i, p in enumerate(self.programs)]

    def compare(self, rust, lean):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "rust.txt").write_text("".join(rust))
            (out / "lean.txt").write_text("".join(lean))
            stats = pcode_run.compare(self.programs, out)
            return stats, (out / "failures.jsonl").read_text().splitlines()

    def test_agreement(self):
        stats, failures = self.compare(self.rows, self.rows)
        self.assertEqual((stats["count"], stats["mismatches"], failures), (40, 0, []))

    def test_a_wrong_answer_on_either_side_or_both_is_a_mismatch(self):
        head, windows = self.rows[7].rsplit(" ", 1)
        wrong = list(self.rows)
        wrong[7] = f"{head} {'0' if windows[0] != '0' else '1'}{windows[1:]}"
        for rust, lean in ((wrong, self.rows), (self.rows, wrong), (wrong, wrong)):
            stats, failures = self.compare(rust, lean)
            self.assertEqual((stats["mismatches"], len(failures)), (1, 1))
            self.assertEqual(json.loads(failures[0])["status"], "fail")

    def test_missing_reordered_and_malformed_streams_are_errors(self):
        rows = self.rows
        short = rows[0].replace(",", "", 1)
        for bad in ([], rows[:-1], [rows[1], rows[0], *rows[2:]], [*rows, rows[0]], [*rows, "\n"],
                    ["\n", *rows[1:]], [rows[0].rstrip("\n"), *rows[1:]], [short, *rows[1:]],
                    [rows[0].replace(" ok ", " no "), *rows[1:]],
                    [rows[0].replace(" ok ", " r@8 "), *rows[1:]],
                    [rows[0].replace("0 1 ", "0 0 "), *rows[1:]]):
            with self.assertRaises(ValueError):
                self.compare(bad, rows)
            with self.assertRaises(ValueError):
                self.compare(rows, bad)

    def test_a_thin_corpus_is_not_a_pass(self):
        stats, _ = self.compare(self.rows, self.rows)
        with self.assertRaisesRegex(ValueError, "no passing observation"):
            pcode_run.require_population(stats)
        with self.assertRaisesRegex(ValueError, "cells"):
            pcode_run.require_population(dict(stats, claims=dict.fromkeys(v.CLAIMS, 1)))
        self.programs = []
        with self.assertRaisesRegex(ValueError, "empty corpus"):
            self.compare([], [])


class Claims(unittest.TestCase):
    def setUp(self):
        self.record = json.loads(pcode_run.CLAIMS.read_text())
        self.live = dict(self.record["statements"])

    def test_a_changed_statement_is_not_the_reviewed_one(self):
        self.assertEqual(pcode_run.refresh(self.record, self.live), self.record)
        self.live[next(iter(self.live))] = "0" * 64
        self.assertNotEqual(pcode_run.refresh(self.record, self.live), self.record)

    def test_missing_theorems_and_claims_are_refused(self):
        self.live.popitem()
        with self.assertRaisesRegex(ValueError, "incomplete theorem inspection"):
            pcode_run.refresh(self.record, self.live)
        self.record["claims"]["load"]["theorems"] = []
        with self.assertRaisesRegex(ValueError, "names no theorem"):
            pcode_run.theorems(self.record)
        del self.record["claims"]["load"]
        with self.assertRaisesRegex(ValueError, "claims differ"):
            pcode_run.theorems(self.record)


class Levels(unittest.TestCase):
    PASSED = dict(mismatches=0, clean_tree=True, cells=64, claims=dict.fromkeys(v.CLAIMS, 1))

    def test_only_a_clean_passing_run_earns_levels(self):
        report = dict(self.PASSED)
        self.assertEqual((pcode_run.conclude(report), report["status"]), (0, "pass"))
        self.assertEqual(report["levels"], dict.fromkeys(v.CLAIMS, "F3"))
        for change, code in ((dict(clean_tree=False), 0), (dict(mismatches=1), 1)):
            report = dict(self.PASSED, **change)
            self.assertEqual(pcode_run.conclude(report), code)
            self.assertNotIn("levels", report)


if __name__ == "__main__":
    unittest.main()
