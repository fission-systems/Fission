import unittest
from pathlib import Path
from unittest.mock import patch

import speed_compare


class SpeedCompareTests(unittest.TestCase):
    def test_flags_a_total_increase_at_the_threshold(self):
        rows = [{"binary": "a", "functions": 1, "base": 100, "head": 103},
                {"binary": "b", "functions": 1, "base": 100, "head": 100}]
        report = speed_compare.compare(rows, threshold=0.01)
        self.assertTrue(report["regressed"])
        self.assertEqual(report["slower_binaries"], ["a"])

    def test_noise_below_the_threshold_is_not_a_regression(self):
        rows = [{"binary": "a", "functions": 1, "base": 1000, "head": 1012}]
        self.assertFalse(speed_compare.compare(rows, threshold=0.03)["regressed"])

    def test_a_speedup_is_not_a_regression(self):
        rows = [{"binary": "a", "functions": 1, "base": 1000, "head": 600}]
        report = speed_compare.compare(rows)
        self.assertFalse(report["regressed"])
        self.assertLess(report["change"], 0)

    def test_cost_discards_the_warm_up_and_keeps_the_minimum(self):
        # The first value is the warm-up. It is the smallest here so that
        # keeping it would change the answer.
        counts = iter([90, 104, 101, 103])
        with patch.object(speed_compare, "instructions", side_effect=lambda *a: next(counts)):
            self.assertEqual(speed_compare.cost("cli", "bin", "res", runs=3), 101)


    def test_a_run_with_a_failed_function_is_refused(self):
        # The count of a run that timed out is the work done before it did.
        failed = b'[{"address": "0x10"}, {"address": "0x227c", "error": "preview_timeout: x"}]'
        with self.assertRaisesRegex(RuntimeError, "0x227c.*preview_timeout"):
            speed_compare.require_complete(failed, Path("grainex"))

    def test_a_complete_run_is_accepted(self):
        speed_compare.require_complete(b'[{"address": "0x10"}, {"address": "0x20"}]', Path("grainex"))

    def test_the_measurement_runs_one_worker_without_a_timeout(self):
        seen = {}

        def fake_run(command, **kwargs):
            seen["command"], seen["env"] = command, kwargs["env"]
            kwargs["stdout"].write(b"[]")
            out = next(a for a in command if a.startswith("--cachegrind-out-file=")).split("=", 1)[1]
            Path(out).write_text("summary: 42\n")

        with patch.object(speed_compare.subprocess, "run", side_effect=fake_run):
            self.assertEqual(speed_compare.instructions(Path("cli"), Path("bin"), Path("res")), 42)
        self.assertEqual(seen["env"]["FISSION_RUST_DECOMP_WORKERS"], "1")
        command = seen["command"]
        self.assertEqual(command[command.index("--timeout-ms") + 1], "0")


if __name__ == "__main__":
    unittest.main()
