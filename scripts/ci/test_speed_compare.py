import subprocess
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import mock_open, patch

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

    def test_measured_runs_wait_for_their_own_warm_up(self):
        # A measured run must find the SLEIGH frontend its warm-up compiled.
        # Warm-ups are slow here; a run that starts before its own warm-up
        # has finished is recorded, and the warm-up's count (the smallest)
        # would then be kept.
        counts = {"a": [90, 104, 101], "b": [5, 50, 40], "c": [1, 7, 9]}
        warm, early = set(), []
        lock = threading.Lock()

        def fake(cli, binary, resources, cache=None):
            with lock:
                first = len(counts[binary]) == 3
                if not first and binary not in warm:
                    early.append(binary)
                count = counts[binary].pop(0)
            if first:
                time.sleep(0.05)
                with lock:
                    warm.add(binary)
            return count

        tasks = [("cli", name, "res", None) for name in "abc"]
        with patch.object(speed_compare, "instructions", side_effect=fake):
            self.assertEqual(speed_compare.costs(tasks, runs=2, jobs=3), [101, 40, 7])
        self.assertEqual(early, [])

    def test_a_failed_run_fails_the_measurement(self):
        def fake(cli, binary, resources, cache=None):
            if binary == "bad":
                raise subprocess.CalledProcessError(1, "valgrind")
            return 10

        tasks = [("cli", name, "res", None) for name in ("good", "bad")]
        with patch.object(speed_compare, "instructions", side_effect=fake):
            with self.assertRaises(subprocess.CalledProcessError):
                speed_compare.costs(tasks, jobs=2)

    def test_jobs_are_bounded_by_memory_as_well_as_cpus(self):
        def meminfo(gib):
            return mock_open(read_data=f"MemTotal: 1 kB\nMemAvailable: {int(gib * 2**20)} kB\n")

        with patch.object(speed_compare.os, "sched_getaffinity", return_value=set(range(4)), create=True):
            with patch("builtins.open", meminfo(14.3)):
                self.assertEqual(speed_compare.default_jobs(), 4)
            with patch("builtins.open", meminfo(7.5)):
                self.assertEqual(speed_compare.default_jobs(), 2)
            with patch("builtins.open", meminfo(1)):
                self.assertEqual(speed_compare.default_jobs(), 1)
            with patch("builtins.open", side_effect=OSError):
                self.assertEqual(speed_compare.default_jobs(), 1)

    def test_runs_have_no_wall_clock_limit(self):
        # The default 30 s limit fires under valgrind at a point set by the
        # runner's speed, which made counts (and output) differ run to run.
        def run(command, **kwargs):
            run.command = command
            kwargs["stdout"].write(b"[]")
            Path(next(a for a in command if a.startswith("--cachegrind-out-file=")).split("=", 1)[1]).write_text(
                "summary: 1234\n")
            return subprocess.CompletedProcess(command, 0)

        with patch.object(speed_compare.subprocess, "run", side_effect=run):
            self.assertEqual(speed_compare.instructions(Path("cli"), Path("bin"), Path("res")), 1234)
        i = run.command.index("--timeout-ms")
        self.assertEqual(run.command[i + 1], "0")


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
            return subprocess.CompletedProcess(command, 0)

        with patch.object(speed_compare.subprocess, "run", side_effect=fake_run):
            self.assertEqual(speed_compare.instructions(Path("cli"), Path("bin"), Path("res")), 42)
        self.assertEqual(seen["env"]["FISSION_RUST_DECOMP_WORKERS"], "1")
        command = seen["command"]
        self.assertEqual(command[command.index("--timeout-ms") + 1], "0")


    def test_both_clis_measure_the_baseline_address_sample(self):
        import json
        seen = []

        def fake_run(command, **kwargs):
            # Each CLI's natural discovery order differs. Only the base may
            # select the sample; both measured commands must use its addresses.
            cli = "base" if "base-cli" in command else "head"
            own = [0x10, 0x20] if cli == "base" else [0x20, 0x30]
            if "--all" in command:
                seen.append((cli, "discover"))
                return subprocess.CompletedProcess(command, 0, json.dumps(
                    [{"address": hex(address)} for address in own]).encode(), b"")
            addresses = Path(command[command.index("--addresses-file") + 1]).read_text().splitlines()
            seen.append((cli, addresses))
            kwargs["stdout"].write(json.dumps([{"address": addr} for addr in addresses]).encode())
            out = next(a for a in command if a.startswith("--cachegrind-out-file=")).split("=", 1)[1]
            Path(out).write_text("summary: 42\n")
            return subprocess.CompletedProcess(command, 0)

        with patch.object(speed_compare.subprocess, "run", side_effect=fake_run):
            addresses, tasks = speed_compare.paired_tasks(
                (Path("base-cli"), Path("bin"), Path("res"), None),
                (Path("head-cli"), Path("bin"), Path("res"), None),
            )
            self.assertEqual(addresses, (0x10, 0x20))
            for task in tasks:
                self.assertEqual(speed_compare.instructions(*task), 42)
        self.assertEqual(seen, [
            ("base", "discover"), ("base", ["0x10", "0x20"]), ("head", ["0x10", "0x20"]),
        ])

    def test_fixed_sample_refuses_missing_rows(self):
        def fake_run(command, **kwargs):
            kwargs["stdout"].write(b'[{"address": "0x10"}]')
            out = next(a for a in command if a.startswith("--cachegrind-out-file=")).split("=", 1)[1]
            Path(out).write_text("summary: 42\n")
            return subprocess.CompletedProcess(command, 0)

        with patch.object(speed_compare.subprocess, "run", side_effect=fake_run):
            with self.assertRaisesRegex(RuntimeError, "does not match"):
                speed_compare.instructions(Path("cli"), Path("bin"), Path("res"), addresses=(0x10, 0x20))

    def test_a_failed_run_reports_the_cli_error(self):
        # A baseline CLI that cannot load its resources exits 1 at start-up;
        # the error has to say why, not only that it did.
        def fake_run(command, **kwargs):
            kwargs["stderr"].write(b"noise\nError: SLEIGH specs not found under res\n")
            return subprocess.CompletedProcess(command, 1)

        with patch.object(speed_compare.subprocess, "run", side_effect=fake_run):
            with self.assertRaisesRegex(RuntimeError, "exited with 1(.|\n)*SLEIGH specs not found"):
                speed_compare.instructions(Path("cli"), Path("bin"), Path("res"))


if __name__ == "__main__":
    unittest.main()
