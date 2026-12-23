"""scripts/report/decomp_latency.py on small synthetic `decomp --benchmark` runs."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

REPORT = Path(__file__).resolve().parents[1] / "report"
sys.path.insert(0, str(REPORT))

import decomp_latency as dl  # noqa: E402


def record(addr, sec, build=10, normalize=4, structuring=3, render=2, passes=None, **extra):
    stats = {
        "build_duration_ms": build,
        "normalize_duration_ms": normalize,
        "structuring_duration_ms": structuring,
        "render_duration_ms": render,
        "pass_metrics": passes or {},
    }
    return {"address": addr, "decomp_sec": sec, "preview_build_stats": stats, **extra}


def run(functions, wall=1.0, cpu=2.0):
    return {
        "_meta": {"wall_clock_sec": wall, "cpu_total_sec": cpu, "effective_parallelism": cpu / wall},
        "functions": functions,
    }


class PercentileTests(unittest.TestCase):
    def test_nearest_rank(self):
        values = [float(v) for v in range(1, 101)]
        self.assertEqual(dl.percentile(values, 50), 50.0)
        self.assertEqual(dl.percentile(values, 95), 95.0)
        self.assertEqual(dl.percentile(values, 99), 99.0)
        self.assertEqual(dl.percentile([3.0, 1.0, 2.0], 50), 2.0)
        self.assertIsNone(dl.percentile([], 50))


class PhaseTests(unittest.TestCase):
    def test_phases_are_disjoint(self):
        # build_duration_ms contains structuring and normalize.
        self.assertEqual(
            dl.phase_ms({"build_duration_ms": 10, "normalize_duration_ms": 4,
                         "structuring_duration_ms": 3, "render_duration_ms": 2}),
            {"build": 3, "structuring": 3, "normalize": 4, "render": 2},
        )

    def test_inconsistent_durations_do_not_go_negative(self):
        self.assertEqual(dl.phase_ms({"build_duration_ms": 1, "normalize_duration_ms": 5})["build"], 0)


class RssTests(unittest.TestCase):
    def test_gnu_time_reports_kbytes(self):
        self.assertEqual(dl.peak_rss_kb("\tMaximum resident set size (kbytes): 123456\n"), 123456)

    def test_bsd_time_reports_bytes(self):
        text = "        1.00 real         0.90 user\n  10485760  maximum resident set size\n"
        self.assertEqual(dl.peak_rss_kb(text), 10240)

    def test_missing_line(self):
        self.assertIsNone(dl.peak_rss_kb("nothing here"))


class SummaryTests(unittest.TestCase):
    def test_failures_and_pass_totals(self):
        summary = dl.summarize(run([
            record("0x1", 0.1, passes={"a": {"total_time_ms": 1.0, "total_invocations": 1, "changed_count": 1}}),
            record("0x2", 0.3, passes={"a": {"total_time_ms": 2.0, "total_invocations": 2, "changed_count": 0},
                                       "b": {"total_time_ms": 5.0, "total_invocations": 1, "changed_count": 1}}),
            {"address": "0x3", "decomp_sec": 0.2, "error": "boom"},
        ]))
        self.assertEqual(summary["functions"], 3)
        self.assertEqual(summary["failures"], 1)
        self.assertEqual(list(summary["passes"]), ["b", "a"])  # slowest first
        self.assertEqual(summary["passes"]["a"]["total_ms"], 3.0)
        self.assertAlmostEqual(summary["decomp_sec"]["total"], 0.6)
        self.assertEqual(summary["phase_ms"]["build"]["total"], 6)

    def test_comparison_uses_only_shared_functions(self):
        before = run([record("0x1", 0.1), record("0x2", 0.2), record("0x9", 9.0)])
        after = run([record("0x1", 0.1), record("0x2", 0.2)])
        with tempfile.TemporaryDirectory() as tmp:
            b, a, j = (Path(tmp) / n for n in ("b.json", "a.json", "s.json"))
            b.write_text(json.dumps(before))
            a.write_text(json.dumps(after))
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(dl.main([str(a), "--before", str(b), "--json-out", str(j)]), 0)
            summary = json.loads(j.read_text())
        # The function only `before` has (9 s) must not make `after` look faster.
        self.assertEqual(summary["before"]["decomp_sec"]["max"], 0.2)
        self.assertEqual(summary["after"]["decomp_sec"]["max"], 0.2)
        self.assertIn("1 only before", out.getvalue())

    def test_rejects_output_without_timings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plain.json"
            path.write_text("[]")
            self.assertEqual(dl.main([str(path)]), 2)


if __name__ == "__main__":
    unittest.main()
