#!/usr/bin/env python3
"""Tests for verification oracle calibration matrix and witness freshness (#1254)."""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import replay_fixture  # noqa: E402


REPO_ROOT = Path(__file__).resolve().parents[2]
REPLAY_SCRIPT = REPO_ROOT / "scripts" / "test" / "replay_fixture.py"


class ReplayCalibrationTests(unittest.TestCase):
    def test_offline_calibration_matrix_passes_all_controls_without_false_passes(self) -> None:
        report = replay_fixture.run_calibration_matrix()
        d = report["denominators"]
        self.assertGreaterEqual(d["total_cases"], 13)
        self.assertEqual(d["matched_expected"], d["total_cases"], report)
        self.assertEqual(d["false_passes"], 0, report)
        # The matrix must be able to tell old from new: the pre-#1254 lane-equality
        # comparison waves through identically-broken lanes, the current one must not.
        self.assertGreaterEqual(d["legacy_false_passes"], 2, report)
        legacy = {c["name"] for c in report["cases"] if c["legacy_false_pass"]}
        self.assertIn("all_lanes_identically_truncated_buffer", legacy)
        self.assertIn("all_lanes_identically_errored", legacy)
        self.assertEqual(d["false_negatives"], 0, report)

        matrix = report["oracle_dependency_matrix"]
        for lane in (
            "concrete_prehir_hir",
            "ground_truth_emulator",
            "symbolic_prehir_hir",
            "native_replay_fixture",
        ):
            self.assertIn(lane, matrix)
            self.assertTrue(matrix[lane]["common_mode_blind_spots"])
        self.assertFalse(matrix["concrete_prehir_hir"]["independent_of_fission_lift"])
        self.assertFalse(matrix["symbolic_prehir_hir"]["independent_of_fission_lift"])
        self.assertTrue(matrix["native_replay_fixture"]["independent_of_fission_lift"])

    def test_calibrate_cli_subcommand_exits_zero_and_emits_valid_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPLAY_SCRIPT), "--calibrate"],
            cwd=REPO_ROOT,
            text=True,
            capture_output=True,
            check=True,
        )
        payload = json.loads(proc.stdout)
        d = payload["denominators"]
        self.assertEqual(d["matched_expected"], d["total_cases"])
        self.assertEqual(d["false_passes"], 0)

    def test_witness_freshness_rejects_hard_identity_and_reports_provenance(self) -> None:
        base_identity = {
            "fixture_sha256": "a" * 64,
            "source_sha256": "b" * 64,
            "sleigh_manifest_sha256": "c" * 64,
            "abi": "x86_64-linux-sysv",
            "compiler_flags": list(replay_fixture.FLAGS),
            "fission_revision": "1234567890" * 4,
        }
        good = {
            "version": 1,
            **base_identity,
            "function": "mix_word",
            "input": 1,
            "initial_bytes": [19, 83, 227],
            "observations": {
                "emulator": {"return_value": 1, "buffer": [19, 83, 227], "outside_writes": []},
                "hir": {"return_value": 1, "buffer": [19, 83, 227], "outside_writes": []},
                "native": {"return_value": 2, "buffer": [19, 83, 227], "outside_writes": []},
            },
        }
        ok, reasons = replay_fixture.validate_witness_freshness(good, base_identity)
        self.assertTrue(ok, reasons)
        self.assertEqual(replay_fixture.witness_provenance(good, base_identity), [])

        # Stored observations never make a witness unreplayable.
        for observations in ({}, {"native": {"error": "x"}}, "garbage", None):
            odd = {**copy.deepcopy(good), "observations": observations}
            fresh, odd_reasons = replay_fixture.validate_witness_freshness(odd, base_identity)
            self.assertTrue(fresh, (observations, odd_reasons))
            self.assertEqual(
                replay_fixture.witness_recorded_verdict(odd)["status"], "inconclusive"
            )

        for field, bad_val in (
            ("version", 2),
            ("fixture_sha256", "0" * 64),
            ("source_sha256", "0" * 64),
            ("abi", "aarch64-linux"),
            ("compiler_flags", ["-O0"]),
        ):
            mutated = copy.deepcopy(good)
            mutated[field] = bad_val
            fresh, mut_reasons = replay_fixture.validate_witness_freshness(mutated, base_identity)
            self.assertFalse(fresh, f"expected {field} mismatch to fail")
            self.assertTrue(mut_reasons)
        for field in ("fixture_sha256", "source_sha256", "abi", "compiler_flags"):
            missing = copy.deepcopy(good)
            del missing[field]
            fresh, _ = replay_fixture.validate_witness_freshness(missing, base_identity)
            self.assertFalse(fresh, f"expected missing {field} to fail")

        for field, bad_val in (("sleigh_manifest_sha256", "0" * 64), ("fission_revision", "0" * 40)):
            mutated = copy.deepcopy(good)
            mutated[field] = bad_val
            fresh, mut_reasons = replay_fixture.validate_witness_freshness(mutated, base_identity)
            self.assertTrue(fresh, mut_reasons)
            self.assertEqual(
                replay_fixture.witness_provenance(mutated, base_identity),
                [{"field": field, "witness": bad_val, "current": base_identity[field]}],
            )
            strict, strict_reasons = replay_fixture.validate_witness_freshness(
                mutated, base_identity, strict_revision=True
            )
            self.assertFalse(strict, f"expected --strict-revision to reject {field}")
            self.assertTrue(any(field in r for r in strict_reasons), strict_reasons)

    def test_observe_native_harness_failure_never_returns_agreement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = Path(tmp) / "runner"
            fixture = Path(tmp) / "fixture"
            case = {"function": "mix_word", "input": 1, "initial_bytes": [19, 83, 227]}

            def fake_run(*cmd: str | Path) -> str:
                if Path(cmd[0]) == runner:
                    return json.dumps(
                        {
                            "emulator": {"return_value": 11, "buffer": [19, 83, 227], "outside_writes": []},
                            "hir": {"return_value": 11, "buffer": [19, 83, 227], "outside_writes": []},
                        }
                    )
                raise subprocess.CalledProcessError(1, list(cmd))

            with mock.patch.object(replay_fixture, "run", side_effect=fake_run):
                obs = replay_fixture.observe(case, runner, fixture, [str(fixture)], lambda x: x)
            verdict = replay_fixture.classify_observation(obs, require_python=True)
            self.assertEqual(verdict["status"], "inconclusive")
            self.assertEqual(verdict["classification"], "inconclusive_native_harness_failure")
            self.assertFalse(replay_fixture.agrees(obs))


FAKE_FIXTURE = b"fake-fixture-bytes"
FAKE_HEAD = "1" * 40
LANE = {"return_value": 5, "buffer": [19, 83, 227], "outside_writes": []}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ReplayMainTests(unittest.TestCase):
    """Drive `main()` end to end with the compiler, git and runner mocked out."""

    def _witness(self, **overrides: object) -> dict:
        witness = {
            "version": 1,
            "fixture_sha256": _sha(FAKE_FIXTURE),
            "source_sha256": _sha(replay_fixture.SOURCE.read_bytes()),
            "sleigh_manifest_sha256": _sha(
                (REPO_ROOT / "crates/fission-sleigh/specs/MANIFEST.sha256.json").read_bytes()
            ),
            "abi": "x86_64-linux-sysv",
            "compiler_flags": list(replay_fixture.FLAGS),
            "fission_revision": FAKE_HEAD,
            "function": "mix_word",
            "input": 5,
            "initial_bytes": [19, 83, 227],
            "observations": {
                "emulator": dict(LANE),
                "hir": dict(LANE),
                "native": {**LANE, "return_value": 6},
            },
        }
        witness.update(overrides)
        return witness

    def _replay(self, witness: dict, *extra: str) -> tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            runner = tmp_path / "runner"
            runner.write_bytes(b"runner")
            witness_path = tmp_path / "witness.json"
            witness_path.write_text(json.dumps(witness))
            fixture_holder: list[str] = []

            def fake_run(*cmd: str | Path) -> str:
                head = str(cmd[0])
                if head == "cc":
                    if "--version" in cmd:
                        return "fake-cc 1.0\n"
                    out = Path(str(cmd[list(map(str, cmd)).index("-o") + 1]))
                    out.write_bytes(FAKE_FIXTURE)
                    fixture_holder.append(str(out))
                    return ""
                if head == "git":
                    return FAKE_HEAD + "\n"
                if head == str(runner.resolve()):
                    if cmd[1] == "python":
                        return "def ported(x):\n    return x\n"
                    return json.dumps({"emulator": dict(LANE), "hir": dict(LANE)})
                if fixture_holder and head == fixture_holder[0]:
                    return json.dumps([5, [19, 83, 227]])
                raise AssertionError(f"unexpected command: {cmd!r}")

            argv = ["replay_fixture.py", "--runner", str(runner), "--replay", str(witness_path), *extra]
            out, err = io.StringIO(), io.StringIO()
            code = 0
            with (
                mock.patch.object(sys, "argv", argv),
                mock.patch.object(replay_fixture, "run", side_effect=fake_run),
                mock.patch.object(replay_fixture.platform, "system", return_value="Linux"),
                mock.patch.object(replay_fixture.platform, "machine", return_value="x86_64"),
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(err),
            ):
                try:
                    code = replay_fixture.main()
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else 1
            return code, out.getvalue(), err.getvalue()

    @staticmethod
    def _result(out: str) -> dict:
        line = next(l for l in out.splitlines() if l.startswith("Replay result: "))
        return json.loads(line.removeprefix("Replay result: "))

    def test_matching_witness_replays_without_provenance_mismatch(self) -> None:
        code, out, err = self._replay(self._witness())
        self.assertEqual(code, 0, err)
        self.assertIn("Agreement on 1 cases", out)
        self.assertEqual(self._result(out)["provenance_mismatches"], [])

    def test_witness_from_another_revision_replays_and_reports_the_mismatch(self) -> None:
        old_revision = "2" * 40
        old_manifest = "3" * 64
        code, out, err = self._replay(
            self._witness(fission_revision=old_revision, sleigh_manifest_sha256=old_manifest)
        )
        self.assertEqual(code, 0, err)
        self.assertIn("Agreement on 1 cases", out)
        report = self._result(out)
        self.assertEqual(report["status"], "agreed")
        by_field = {m["field"]: m for m in report["provenance_mismatches"]}
        self.assertEqual(set(by_field), {"fission_revision", "sleigh_manifest_sha256"})
        self.assertEqual(by_field["fission_revision"]["witness"], old_revision)
        self.assertEqual(by_field["fission_revision"]["current"], FAKE_HEAD)
        self.assertEqual(by_field["sleigh_manifest_sha256"]["witness"], old_manifest)

    def test_witness_with_inconclusive_recorded_observations_still_replays(self) -> None:
        """CI uploads a witness for every non-agreed verdict, inconclusive ones included.

        Replay recomputes the observations and never reads the stored ones, so a
        witness whose recorded observations are inconclusive must replay, and
        the recorded verdict is reported rather than enforced.
        """
        good = {**LANE}
        cases = {
            "native_harness_failure": (
                {"emulator": dict(good), "hir": dict(good), "native": {"error": "runner crashed"}},
                "inconclusive_native_harness_failure",
            ),
            "truncated_emulator_trace": (
                {
                    "emulator": {**good, "buffer": [19, 83]},
                    "hir": dict(good),
                    "native": dict(good),
                },
                "inconclusive_truncated_trace",
            ),
            "pre_1254_witness_without_outside_writes": (
                {
                    "emulator": dict(good),
                    "hir": dict(good),
                    "native": {k: v for k, v in good.items() if k != "outside_writes"},
                },
                "inconclusive_missing_observation",
            ),
        }
        for name, (observations, classification) in cases.items():
            with self.subTest(name=name):
                code, out, err = self._replay(self._witness(observations=observations))
                self.assertEqual(code, 0, err)
                self.assertIn("Agreement on 1 cases", out)
                recorded = self._result(out)["recorded_verdict"]
                self.assertEqual(recorded["status"], "inconclusive")
                self.assertEqual(recorded["classification"], classification)

    def test_strict_revision_is_rejected_outside_replay(self) -> None:
        for extra in (["--calibrate"], ["--function", "mix_word"]):
            with self.subTest(extra=extra):
                out, err = io.StringIO(), io.StringIO()
                argv = ["replay_fixture.py", "--strict-revision", *extra]
                with (
                    mock.patch.object(sys, "argv", argv),
                    contextlib.redirect_stdout(out),
                    contextlib.redirect_stderr(err),
                ):
                    with self.assertRaises(SystemExit) as raised:
                        replay_fixture.main()
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("--strict-revision", err.getvalue())

    def test_strict_revision_restores_the_abort(self) -> None:
        code, out, err = self._replay(self._witness(fission_revision="2" * 40), "--strict-revision")
        self.assertNotEqual(code, 0)
        self.assertIn("fission_revision", err)
        self.assertNotIn("Agreement", out)

    def test_hard_identity_mismatch_still_aborts(self) -> None:
        for field, bad in (
            ("fixture_sha256", "0" * 64),
            ("source_sha256", "0" * 64),
            ("compiler_flags", ["-O0"]),
            ("abi", "aarch64-linux"),
        ):
            with self.subTest(field=field):
                code, out, err = self._replay(self._witness(**{field: bad}))
                self.assertNotEqual(code, 0)
                self.assertIn(field, err)
                self.assertNotIn("Agreement", out)

    def test_hard_mismatch_aborts_even_when_revision_also_differs(self) -> None:
        code, out, err = self._replay(
            self._witness(fixture_sha256="0" * 64, fission_revision="2" * 40)
        )
        self.assertNotEqual(code, 0)
        self.assertIn("fixture_sha256", err)
        self.assertNotIn("Agreement", out)


if __name__ == "__main__":
    unittest.main()
