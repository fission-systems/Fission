"""FVI-16 corpus, oracle and comparator tests. No Lean or Rust build required."""

import json
from pathlib import Path
import tempfile
import unittest

import pcode_run
import pcode_vectors as v

PROGRAMS = v.generate(504)


def program(ops, endian="le", pages=((1, "rw"), (2, "r")), windows=None):
    windows = windows or (("r", 0, bytes(range(1, 13))), ("m", 0x1ffc, bytes(range(0xa0, 0xa8))))
    return v.Program("test", endian, tuple(pages), tuple(windows), tuple(ops))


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
        seen = {}
        for p in PROGRAMS:
            for claim in v.claims_of(p):
                seen.setdefault(claim, set()).add((p.endian, p.ops[-1].size))
        self.assertEqual(set(seen), set(v.CLAIMS))
        for claim, cells in seen.items():
            sizes = range(2, 9) if claim == "overlap" else range(1, 9)
            self.assertLessEqual({(e, n) for e in v.ENDIANS for n in sizes}, cells, claim)

    def test_a_refusal_after_the_base_occurs_for_each_access_and_width(self):
        seen = set()
        for p in PROGRAMS:
            stop = v.simulate(p)[1]
            if p.family == "page" and stop != "ok":
                access = p.ops[1]
                base = access.dst if access.kind == "store" else access.a
                if int(stop[2:]) > base:
                    seen.add((access.kind, access.size))
        self.assertEqual(seen, {(k, n) for k in ("load", "store") for n in range(2, 9)})

    def test_every_access_stays_inside_an_observed_window(self):
        for p in PROGRAMS:
            covered = {(s, o + i) for s, o, d in p.windows for i in range(len(d))}
            faults = v.simulate(p)[1] != "ok"
            for op in p.ops:
                for space, at in [*op.reads(), op.writes()]:
                    if space != "i" and not (faults and space == "m"):
                        self.assertLessEqual({(space, at + i) for i in range(op.size)}, covered)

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
    TEXT = pcode_run.CLAIMS.read_text()

    def test_a_changed_statement_is_not_the_reviewed_one(self):
        record = json.loads(self.TEXT)
        self.assertEqual(pcode_run.reviewed(self.TEXT, record["statements"]), record)
        name = next(iter(record["statements"]))
        changed = dict(record["statements"], **{name: "0" * 64})
        self.assertNotEqual(pcode_run.reviewed(self.TEXT, changed), record)

    def test_missing_theorems_and_claims_are_refused(self):
        record = json.loads(self.TEXT)
        short = dict(record["statements"])
        short.popitem()
        with self.assertRaisesRegex(ValueError, "incomplete theorem inspection"):
            pcode_run.reviewed(self.TEXT, short)
        del record["claims"]["load"]
        with self.assertRaisesRegex(ValueError, "claims differ"):
            pcode_run.reviewed(json.dumps(record), None)


if __name__ == "__main__":
    unittest.main()
