"""FVI-19 sessions, their oracle, the recorder with planted errors, and the format of an
answer. No Lean or Rust build required. `test_pcode.py` tests the comparator they share."""

import json
from pathlib import Path
import tempfile
import unittest

import replay_recorder as r
import replay_run
import replay_vectors as v

SESSIONS = v.generate(504)
# Register 0 to bytes 0 to 7, then those plus register 1 to the same bytes, and back.
STORE_AND_ADD = (("s8", 0, 0), ("add", 1, 0))


def session(*actions, program=STORE_AND_ADD, cap=1000, kind="travel"):
    return v.Session("test", kind, cap, 0, tuple(program), actions)


class Hand(unittest.TestCase):
    """Answers worked out by hand."""

    def rows(self, *actions, **kwargs):
        """Step, instruction, the first word of memory, and held steps after each action."""
        case = session(*actions, **kwargs)
        rows = v.expected(case).split(" ")[0].split("|")
        self.assertEqual(r.simulate(case), v.expected(case))
        fields = [row.split(":") for row in rows]
        return [(f[0], f[1], int.from_bytes(bytes.fromhex(f[3][:16]), "little"), f[6]) for f in fields]

    # What registers 0 and 1 start with.
    A, B = v.START.registers[:2]

    def test_the_program_loops(self):
        self.assertEqual((self.A, self.B), (0x0306090c0f121518, 0x04080c1014181c20))
        self.assertEqual(self.rows(("step", 1), ("run", 1), ("run", 1), ("run", 1)), [
            ("+1", "1", self.A, "0"), ("+2", "2", self.A + self.B, "0"),
            ("+3", "0", self.A + self.B, "0"), ("+4", "1", self.A, "0")])

    def test_a_seek_goes_back_and_ahead(self):
        self.assertEqual(self.rows(("run", 1), ("record",), ("run", 1), ("seek", 0), ("seek", 2)), [
            ("+1", "1", self.A, "0"), ("+1", "1", self.A, "0.1"), ("+2", "2", self.A + self.B, "0.1"),
            ("+0", "0", 0, "0.1"), ("+2", "2", self.A + self.B, "0.1")])

    def test_a_change_stays_unless_a_run_passes_it(self):
        start = (("run", 1), ("hand", 1, 5, 7, 0), ("seek", 0))
        there = self.A & (1 << 56) - 1
        self.assertEqual(self.rows(*start)[1:], [("+1", "1", there, "0.1"), ("+0", "0", 0, "0.1")])
        self.assertEqual(self.rows(*start, ("seek", 2))[3], ("+2", "2", there + 5, "0.1"))
        self.assertEqual(self.rows(*start, ("run", 2))[3], ("+2", "2", self.A + self.B, "0"))

    def test_a_target_before_the_oldest_snapshot_is_refused(self):
        rows = self.rows(("run", 1), ("record",), ("run", 1), ("record",), ("seek", 0), ("seek", 1), cap=2)
        self.assertEqual(rows[3:], [("+2", "2", self.A + self.B, "1.2"),
                                    ("-2", "2", self.A + self.B, "1.2"), ("+1", "1", self.A, "1.2")])

    def test_squeezing_leaves_the_newest_snapshot(self):
        self.assertEqual([row[3] for row in self.rows(("run", 1), ("record",), ("run", 1), ("squeeze",))],
                         ["0", "0.1", "0.1", "2"])

    def test_a_result_has_the_labels_of_every_input_byte(self):
        case = session(("mark", 7, 1, 1), ("run", 1), ("run", 1), ("hand", 1, 0, 3, 9),
                       program=(("load", 1, 0), ("s2", 1, 8)))
        labels = [row.split(":")[4:6] for row in v.expected(case).split(" ")[0].split("|")]
        self.assertEqual(r.simulate(case), v.expected(case))
        loaded = "0" * 8 + "2" * 8 + "0" * 16
        self.assertEqual(labels, [["0" * 32, "0" * 7 + "2" + "0" * 24], [loaded, "0" * 7 + "2" + "0" * 24],
                                  [loaded, "0" * 7 + "222" + "0" * 22],
                                  ["0" * 32, "0" * 7 + "222" + "0" * 22]])

    def test_a_snapshot_shows_what_changed_since_the_one_before(self):
        case = session(("run", 1), ("mark", 1, 1, 0), ("run", 3), ("record",), program=(("s1", 0, 1),))
        registers = v.show(v.START.registers)
        self.assertEqual(v.expected(case).split(" ")[1], "/".join((
            f"0:0:{registers}:-", f"1:1:{registers}:l1=0>1;m1=00>18", f"4:0:{registers}:l1=1>0")))
        self.assertEqual(r.simulate(case), v.expected(case))

    def test_a_checkpoint_forgets_the_abandoned_branch(self):
        rows = self.rows(("save",), ("run", 1), ("save",), ("hand", 1, 5, 7, 0), ("load", 1), ("run", 1),
                         ("load", 0), ("run", 1), kind="branch")
        self.assertEqual([row[0] + ":" + str(row[2]) for row in rows[4:]], [
            f"+1:{self.A}", f"+2:{self.A + self.B}", "+0:0", f"+1:{self.A}"])


class Corpus(unittest.TestCase):
    def test_the_seed_decides_the_corpus(self):
        self.assertEqual(SESSIONS, v.generate(504))
        self.assertNotEqual(SESSIONS, v.generate(505))

    def test_every_situation_occurs_and_every_claim_is_observed(self):
        replay_run.require_population(replay_run.measure(SESSIONS))
        self.assertEqual(set().union(*map(v.claims_of, SESSIONS)), set(v.CLAIMS))
        self.assertEqual({kind for s in SESSIONS for kind, *_ in s.program}, set(v.KINDS))

    def test_a_missing_situation_is_named(self):
        with self.assertRaisesRegex(ValueError, "no passing session has: .*evict"):
            replay_run.require_population(replay_run.measure(SESSIONS[:20]))

    def test_automatic_snapshots_only_go_with_sessions_they_cannot_change(self):
        """A run over a recorded future drops it when the recorder adds a snapshot of its own."""
        for s in (s for s in SESSIONS if s.interval):
            kinds = [kind for kind, *_ in s.actions]
            self.assertNotIn("squeeze", kinds)
            self.assertEqual(s.cap, 1000)
            for this, following in zip(kinds, kinds[1:]):
                if this in ("run", "step"):
                    self.assertIn(following, ("record", "hand", "mark"))

    def test_the_recorder_agrees_and_each_planted_error_is_detected(self):
        found = replay_run.controls(SESSIONS)
        self.assertEqual({kind: tuple(errors) for kind, errors in found.items()}, r.ERRORS)
        with self.assertRaisesRegex(ValueError, "no case detects"):
            replay_run.controls(SESSIONS[:1])


class Answers(unittest.TestCase):
    def setUp(self):
        self.sessions = SESSIONS[:3] + SESSIONS[-3:]
        self.rows = [f"{i} {v.expected(s)}\n" for i, s in enumerate(self.sessions)]

    def compare(self, rust, lean):
        with tempfile.TemporaryDirectory() as tmp:
            for name, rows in dict(rust=rust, lean=lean).items():
                (Path(tmp) / f"{name}.txt").write_text("".join(rows))
            return replay_run.SUITE.compare(self.sessions, Path(tmp))

    def test_a_wrong_byte_on_either_side_or_both_is_a_mismatch(self):
        self.assertEqual(self.compare(self.rows, self.rows)["mismatches"], 0)
        for i in (0, 5):
            head, rest = self.rows[i].split(":", 1)
            wrong = list(self.rows)
            wrong[i] = f"{head[:-1]}{(int(head[-1]) + 1) % 10}:{rest}"
            for rust, lean in ((wrong, self.rows), (self.rows, wrong), (wrong, wrong)):
                self.assertEqual(self.compare(rust, lean)["mismatches"], 1)

    def test_missing_and_malformed_answers_are_errors(self):
        rows = self.rows
        travel, branch = rows[0], rows[5]
        for i, bad in ((0, "\n"), (0, travel.rstrip("\n")), (0, travel.split("|", 1)[1]),
                       (0, "0 " + travel.split("|", 1)[1]), (0, travel.rsplit("/", 1)[0] + "\n"),
                       (0, travel.replace(":", ":f", 1)), (0, travel.rsplit(" ", 1)[0] + " -\n"),
                       (5, branch.replace("+", "-", 1)), (5, branch.rstrip("-\n") + "0\n")):
            broken = [*rows[:i], bad, *rows[i + 1:]]
            with self.assertRaises(ValueError, msg=bad[:80]):
                self.compare(broken, rows)
            with self.assertRaises(ValueError, msg=bad[:80]):
                self.compare(rows, broken)


class Claims(unittest.TestCase):
    def test_the_record_names_a_reviewed_statement_for_each_claim(self):
        record = json.loads(replay_run.SUITE.record.read_text())
        self.assertEqual(set(record["statements"]), replay_run.SUITE.theorems(record))


if __name__ == "__main__":
    unittest.main()
