"""FVI-16 and FVI-17 corpus and oracle, and the comparator of the whole suite. No Lean or Rust
build required. `test_pcode_paths.py` tests the programs and oracle of FVI-18."""

import json
from itertools import product
from pathlib import Path
import tempfile
import unittest

from emulator_suite import first
import pcode_run
import pcode_vectors as v

PROGRAMS = v.generate(504)


def program(ops, endian="le", pages=((1, "rw"), (2, "r")), windows=None):
    windows = windows or (("r", 0, bytes(range(1, 13))), ("m", 0x1ffc, bytes(range(0xa0, 0xa8))))
    insns = tuple(op if isinstance(op, tuple) else (op,) for op in ops)
    return v.Program(endian, tuple(pages), tuple(windows), insns)


def touched(p):
    """Every register, temporary and RAM byte the completed instructions name."""
    places = [(op.size, *at) for op in v.ran(p) for at in accesses(op)]
    return {(space, at + i) for size, space, at in places if space != "i" for i in range(size)}


def accesses(op):
    return [*op.reads(), *([op.writes()] if isinstance(op, v.Op) else [])]


UNSIZED = ("goto", "exit_direct", "block")
DECIDES = dict(cond_branch=("cond",), loop=("cond",), exit_indirect=("jump", "ret"))


def widths(claim, p):
    """The operand widths at which `p` exercises `claim`."""
    if claim in UNSIZED:
        return {None}
    return {op.size for op in v.ran(p) if op.kind in DECIDES[claim]} if claim in DECIDES else {
        p.ops[-1].size}


def refused_after_base(p):
    """Whether the memory access that follows a first COPY stops past its first byte."""
    stop, access = v.simulate(p).stop, p.ops[1]
    base = access.dst if access.kind == "store" else access.a
    return stop != "ok" and int(stop[2:]) > base


class Oracle(unittest.TestCase):
    """Answers worked out by hand."""

    def outcome(self, *args, **kwargs):
        run = v.simulate(program(*args, **kwargs))
        return len(run.moves), run.stop, [w.hex() for w in run.windows]

    def flow(self, *insns, **kwargs):
        """The start of the register window, and how the run ended."""
        run = v.simulate(program(insns, **kwargs))
        return len(run.moves), run.insns, run.stop, run.windows[0][:4].hex()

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


    def test_a_distance_counts_from_the_branch(self):
        one = v.Op("add", 1, "r0", "r0", "i1")
        self.assertEqual(self.flow((one, v.goto("+2"), one), (one,)), (3, 2, "ok", "03020304"))
        # Three rounds: r1 counts down from 2, 1, 0 to 255 in the fourth.
        down = v.Op("add", 1, "r1", "r1", "i255")
        self.assertEqual(self.flow((one,), (one, down, v.cond(1, "r1", "-2"))),
                         (7, 2, "ok", "04000304"))

    def test_any_byte_of_a_condition_decides(self):
        one = v.Op("copy", 1, "r0", "i9")
        for value, steps, first in ((0, 2, "09"), (256, 1, "01"), (1 << 24, 1, "01"), (1 << 32, 2, "09")):
            seen = self.flow((v.cond(4, f"i{value}", "+2"), one))
            self.assertEqual(seen, (steps, 1, "ok", first + "020304"), value)

    def test_an_address_leaves_the_block(self):
        one = v.Op("copy", 1, "r0", "i9")
        for branch in (v.goto("@1"), v.cond(1, "i1", "@1"), v.Control("jump", 1, "r0")):
            self.assertEqual(self.flow((), (branch, one), (one,)), (1, 1, "j@1", "01020304"))
        ret = v.Control("ret", 2, "r0")
        self.assertEqual(self.flow((ret,), endian="be")[2], f"j@{0x0102}")
        self.assertEqual(self.flow((v.Control("ret", 2, "i65535"),))[2], "j@65535")

    def test_a_comparison_writes_one_byte(self):
        """At two bytes, 0x0201 and 0x0403 in little-endian order."""
        for kind, answer in dict(eq=0, ne=1, ult=1, ule=1, slt=1, sle=1).items():
            self.assertEqual(self.flow((v.Op(kind, 2, "r1", "r0", "r2"),))[3], f"010{answer}0304", kind)
        # 0x80 is the least signed byte and a large unsigned one.
        for kind, answer in dict(ult=0, slt=1, ule=0, sle=1).items():
            self.assertEqual(self.flow((v.Op(kind, 1, "r0", "i128", "i1"),))[3], f"0{answer}020304", kind)

    def test_a_carry_says_whether_the_exact_result_fits(self):
        for kind, a, b, answer in (
                ("carry", 255, 1, 1), ("carry", 254, 1, 0), ("scarry", 127, 1, 1),
                ("scarry", 128, 255, 1), ("scarry", 255, 1, 0), ("sborrow", 128, 1, 1),
                ("sborrow", 0, 128, 1), ("sborrow", 0, 1, 0)):
            seen = self.flow((v.Op(kind, 1, "r0", f"i{a}", f"i{b}"),))[3]
            self.assertEqual(seen, f"0{answer}020304", (kind, a, b))

    def test_any_nonzero_byte_is_true(self):
        for kind, a, b, answer in (("and", 1, 2, 1), ("or", 0, 0, 0), ("xor", 1, 2, 0), ("xor", 0, 4, 1),
                                   ("not", 2, None, 0), ("not", 0, None, 1)):
            seen = self.flow((v.Op(kind, 1, "r0", f"i{a}", None if b is None else f"i{b}"),))[3]
            self.assertEqual(seen, f"0{answer}020304", (kind, a, b))

    def test_a_run_without_end_is_not_an_answer(self):
        self.assertEqual(self.flow((v.goto("+0"),)), (v.LIMIT, 0, "endless", "01020304"))


class Corpus(unittest.TestCase):
    def test_the_seed_decides_the_corpus(self):
        self.assertEqual(PROGRAMS, v.generate(504))
        self.assertNotEqual(PROGRAMS, v.generate(505))

    def test_every_claim_has_varied_observations(self):
        claimed = [(p, v.claims_of(p)) for p in PROGRAMS]
        self.assertEqual(set().union(*(names for _, names in claimed)), set(v.CLAIMS))
        for claim in v.CLAIMS:
            cells = {(p.endian, n) for p, names in claimed if claim in names for n in widths(claim, p)}
            sizes = {"overlap": range(2, 9), "boolean": [1]}.get(
                claim, [None] if claim in UNSIZED else range(1, 9))
            self.assertLessEqual(set(product(v.ENDIANS, sizes)), cells, claim)

    def test_a_refusal_after_the_base_occurs_for_each_access_and_width(self):
        seen = {(p.ops[1].kind, p.ops[1].size) for p in PROGRAMS
                if p.family == "page" and refused_after_base(p)}
        self.assertEqual(seen, set(product(("load", "store"), range(2, 9))))

    def test_every_branch_between_two_operations_is_taken(self):
        """Forward, to itself, back and to the end, in instructions of up to five operations."""
        seen = {(p.endian, op.kind, len(p.insns[1]), i, to) for p in PROGRAMS if p.family == "place"
                for op, i, to in v.simulate(p).moves if op.kind in ("goto", "cond")}
        for endian, count in product(v.ENDIANS, range(1, 6)):
            for i, to in product(range(count), range(count + 1)):
                kinds = {kind for kind in ("goto", "cond") if (endian, kind, count, i, to) in seen}
                wanted = {"goto", "cond"} if to > i else {"cond"} if to < i else set()
                self.assertLessEqual(wanted, kinds, (endian, count, i, to))

    def test_every_address_is_left_for(self):
        for endian in v.ENDIANS:
            stops = {v.simulate(p).stop for p in PROGRAMS if p.family == "exit" and p.endian == endian}
            self.assertLessEqual({f"j@{a}" for a in v.ADDRESSES}, stops)

    def test_every_completed_access_is_observed(self):
        for p in PROGRAMS:
            self.assertLessEqual(touched(p), set(v.Machine(p).bytes))

    def test_each_planted_error_is_detected(self):
        found = {name: first(name, (v.simulate(p, name) != v.simulate(p) for p in PROGRAMS))
                 for name in v.MUTANTS}
        self.assertEqual(set(found), set(v.MUTANTS))
        with self.assertRaisesRegex(ValueError, "no case detects"):
            pcode_run.SUITE.controls(PROGRAMS[:1])


class Comparator(unittest.TestCase):
    def setUp(self):
        self.programs = PROGRAMS[:40]
        self.rows = [f"{i} {pcode_run.expected(p)}\n" for i, p in enumerate(self.programs)]

    def compare(self, rust, lean):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "rust.txt").write_text("".join(rust))
            (out / "lean.txt").write_text("".join(lean))
            stats = pcode_run.SUITE.compare(self.programs, out)
            return stats, (out / "failures.jsonl").read_text().splitlines()

    def test_agreement(self):
        stats, failures = self.compare(self.rows, self.rows)
        self.assertEqual((stats["count"], stats["mismatches"], failures), (40, 0, []))

    def test_a_wrong_answer_on_either_side_or_both_is_a_mismatch(self):
        head, windows, paths = self.rows[7].rsplit(" ", 2)
        wrong = list(self.rows)
        wrong[7] = f"{head} {'0' if windows[0] != '0' else '1'}{windows[1:]} {paths}"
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
                    [rows[0].replace("0 1 1 ", "0 1 0 "), *rows[1:]]):
            with self.assertRaises(ValueError):
                self.compare(bad, rows)
            with self.assertRaises(ValueError):
                self.compare(rows, bad)

    def test_a_thin_corpus_is_not_a_pass(self):
        stats, _ = self.compare(self.rows, self.rows)
        with self.assertRaisesRegex(ValueError, "no passing observation"):
            pcode_run.SUITE.conclude(dict(stats, clean_tree=True))
        with self.assertRaisesRegex(ValueError, "cells"):
            pcode_run.SUITE.require(dict(stats, claims=dict.fromkeys(pcode_run.SUITE.claims, 1)))
        self.programs = []
        with self.assertRaisesRegex(ValueError, "empty corpus"):
            self.compare([], [])


class Claims(unittest.TestCase):
    def setUp(self):
        self.record = json.loads(pcode_run.SUITE.record.read_text())
        self.live = dict(self.record["statements"])

    def test_a_changed_statement_is_not_the_reviewed_one(self):
        self.assertEqual(pcode_run.SUITE.refresh(self.record, self.live), self.record)
        self.live[next(iter(self.live))] = "0" * 64
        self.assertNotEqual(pcode_run.SUITE.refresh(self.record, self.live), self.record)

    def test_missing_theorems_and_claims_are_refused(self):
        self.live.popitem()
        with self.assertRaisesRegex(ValueError, "incomplete theorem inspection"):
            pcode_run.SUITE.refresh(self.record, self.live)
        self.record["claims"]["load"]["theorems"] = []
        with self.assertRaisesRegex(ValueError, "names no theorem"):
            pcode_run.SUITE.theorems(self.record)
        del self.record["claims"]["load"]
        with self.assertRaisesRegex(ValueError, "claims differ"):
            pcode_run.SUITE.theorems(self.record)


class Levels(unittest.TestCase):
    PASSED = dict(mismatches=0, clean_tree=True, cells=266, symbolic_cells=232,
                  claims=dict.fromkeys(pcode_run.SUITE.claims, 1))

    def test_only_a_clean_passing_run_earns_levels(self):
        report = dict(self.PASSED)
        self.assertEqual((pcode_run.SUITE.conclude(report), report["status"]), (0, "pass"))
        self.assertEqual(report["levels"], dict.fromkeys(pcode_run.SUITE.claims, "F3"))
        for change, code in ((dict(clean_tree=False), 0), (dict(mismatches=1), 1)):
            report = dict(self.PASSED, **change)
            self.assertEqual(pcode_run.SUITE.conclude(report), code)
            self.assertNotIn("levels", report)
        for thin in (dict(cells=264), dict(symbolic_cells=231)):
            with self.assertRaisesRegex(ValueError, "of operation, width and byte order"):
                pcode_run.SUITE.conclude(dict(self.PASSED, **thin))


if __name__ == "__main__":
    unittest.main()
