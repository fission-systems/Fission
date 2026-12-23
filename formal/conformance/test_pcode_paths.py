"""FVI-18 programs and path oracle, and the comparator on their answers. No Lean or Rust build
required."""

from itertools import product
from pathlib import Path
import tempfile
import unittest

import pcode_paths as q
import pcode_run
import pcode_vectors as v
from pcode_vectors import Op, cond

PROGRAMS = q.generate(504)
SAMPLE = PROGRAMS[::9]


def program(*insns, probes, inputs=(("r", 0), ("r", 1)), endian="le"):
    windows = (("r", 0, bytes(6)), ("m", 0x1fff, bytes(2)))
    return q.takes(v.Program(endian, ((1, "rw"),), windows, insns), inputs, probes)


def one(k):
    return Op("add", 1, f"r{k}", f"r{k}", "i1")


class Oracle(unittest.TestCase):
    """Answers worked out by hand. The RAM window is at the end of a page, and the next is missing."""

    def cells(self, *insns, **kwargs):
        rows = q.answer(program(*insns, **kwargs)).split("/")
        return [row.replace(".0000", "") for row in rows]

    def test_an_input_that_takes_the_path_ends_with_its_bytes(self):
        # if (r0 < 5) goto end; r3 += 1; end: r4 = r0 + 1
        insns = (Op("ult", 1, "r2", "r0", "i5"), cond(1, "r2", "+2"), one(3)), (Op("add", 1, "r4", "r0", "i1"),)
        self.assertEqual(self.cells(*insns, probes=(b"\4\0", b"\0\7", b"\5\0")), [
            "3:ok:1:=040001000500|=000701000100|0",
            "3:ok:1:=040001000500|=000701000100|0",
            "4:ok:1:0|0|=050000010600"])

    def test_the_first_decision_that_differs_is_named(self):
        insns = (cond(1, "r0", "+2"), one(2)), (cond(1, "r1", "+2"), one(3))
        rows = self.cells(*insns, probes=(b"\1\1", b"\1\0", b"\0\1", b"\0\0"))
        self.assertEqual([row.split(":")[3].split("|")[1:] for row in rows[:1]], [["1", "0", "0"]])
        self.assertEqual([row.split(":")[2] for row in rows], ["2"] * 4)

    def test_a_condition_without_an_input_decides_nothing(self):
        insns = ((cond(1, "i1", "+2"), one(2)), (cond(1, "r5", "+2"), one(3)))
        self.assertEqual(self.cells(*insns, probes=(b"\1\1",)), ["3:ok:0:=010100010000"])

    def test_one_input_byte_makes_a_word_depend_on_the_input(self):
        for size, decisions in ((1, 0), (2, 1)):  # r2 is known, and r3 is a copy of r0.
            insns = ((Op("copy", 1, "r3", "r0"), cond(size, "r2", "+1")),)
            self.assertEqual(self.cells(*insns, probes=(b"\1\0",))[0].split(":")[2], str(decisions))
        # A load makes all its bytes depend on the input. A copy does not.
        for op, decisions in ((Op("load", 2, "r4", 0x1ffe), 1), (Op("copy", 2, "r4", "r2"), 0)):
            p = v.Program("le", ((1, "rw"),), (("r", 0, bytes(8)), ("m", 0x1ffe, bytes(2))),
                          ((op, cond(1, "r5", "+1")),))
            p = q.takes(p, (("m", 0x1ffe), ("r", 2)), (b"\1\1",))
            self.assertEqual(len(q.traces(p)[0].decisions), decisions, op)

    def test_a_loop_decides_once_per_round(self):
        insns = ((Op("add", 1, "r0", "r0", "i255"), cond(1, "r0", "-1")),)
        self.assertEqual(self.cells(*insns, probes=(b"\3\0", b"\1\0")),
                         ["6:ok:3:=000000000000|0", "2:ok:1:0|=000000000000"])

    def test_a_refusal_belongs_to_its_side_of_the_branch(self):
        insns = ((one(2), cond(1, "r0", "+2"), Op("store", 2, 0x1fff, "r0")), (one(3),))
        self.assertEqual(self.cells(*insns, probes=(b"\0\7", b"\1\7")),
                         ["2:w@8192:1:=000701000000|0", "3:ok:1:0|=010701010000"])

    def test_a_program_without_inputs_has_no_paths(self):
        self.assertEqual(q.answer(v.Program("le", (), (("r", 0, b"\0"),), ((),))), "-")


class Corpus(unittest.TestCase):
    def test_the_seed_decides_the_corpus(self):
        self.assertEqual(PROGRAMS, q.generate(504))

    def test_every_claim_and_symbolic_operand_occurs(self):
        self.assertEqual(set().union(*map(q.claims_of, PROGRAMS)), set(q.CLAIMS))
        wanted = {(*cell, endian) for cell, endian in product(pcode_run.SYMBOLIC, v.ENDIANS)}
        self.assertEqual(set().union(*map(q.symbolic_cells, PROGRAMS)), wanted)

    def test_every_branch_between_two_operations_is_taken_symbolically(self):
        seen = {(p.endian, len(p.insns[1]), i, to) for p in PROGRAMS if p.family == "place_paths"
                for t in q.traces(p) for op, i, to in t.run.moves if op.kind == "cond"}
        wanted = {(endian, count, i, to) for endian, count in product(v.ENDIANS, range(1, 6))
                  for i, to in product(range(count), range(count + 1)) if i != to}
        self.assertLessEqual(wanted, seen)

    def test_expressions_and_single_runs_agree(self):
        """Without a planted error, both ways to evaluate a path give the same cells."""
        self.assertFalse([p for p in SAMPLE if q.misled(p, None)])

    def test_each_planted_error_is_detected(self):
        for mutant in q.MUTANTS:
            self.assertTrue(any(q.misled(p, mutant) for p in PROGRAMS), mutant)

    def test_every_run_ends_at_a_known_address(self):
        self.assertTrue(all(map(q.usable, SAMPLE)))


class Comparator(unittest.TestCase):
    PROGRAMS = PROGRAMS[:3]

    def compare(self, row):
        """The statistics when both sides answer `row` for the middle program."""
        rows = [f"{i} {pcode_run.expected(p)}\n" for i, p in enumerate(self.PROGRAMS)]
        rows[1] = row(rows[1])
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("rust.txt", "lean.txt"):
                (Path(tmp) / name).write_text("".join(rows))
            return pcode_run.SUITE.compare(self.PROGRAMS, Path(tmp))

    def test_a_wrong_cell_is_a_mismatch(self):
        self.assertEqual(self.compare(lambda row: row)["mismatches"], 0)
        head, last = pcode_run.expected(self.PROGRAMS[1]).rsplit(":", 1)
        wrong = head + ":" + last.replace("0|", "1|", 1)
        self.assertNotEqual(wrong, f"{head}:{last}")
        self.assertEqual(self.compare(lambda row: f"1 {wrong}\n")["mismatches"], 1)

    def test_missing_probes_and_impossible_paths_are_errors(self):
        for change in (lambda row: row[:row.rindex("/")] + "\n", lambda row: row[:row.rindex("|")] + "\n",
                       lambda row: row[:row.rindex(" ")] + " -\n",
                       lambda row: row[:row.rindex("=")] + "0\n"):
            with self.assertRaises(ValueError):
                self.compare(change)


if __name__ == "__main__":
    unittest.main()
