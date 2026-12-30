"""Failure controls for the observational formal workflow."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import formal_base as recovery
import formal_evidence as evidence

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / ".github/workflows/formal.yml").read_text()
DRIVER = ROOT / "scripts/ci/formal.sh"


class BaseRevalidationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.lock = self.root / recovery.LOCK
        self.lock.parent.mkdir(parents=True)
        self.old = {"source_sha256": "old", "theorems": {"t": "binding"}}
        self.original = json.dumps(self.old).encode()
        self.lock.write_bytes(self.original)
        self.pin = dict(anchor="anchor", review_sha256=hashlib.sha256(self.original).hexdigest(),
                        source_sha256="new")
        self.proposal = dict(self.old, source_sha256="new")

    def test_only_approved_source_digest_can_change(self):
        recovery.check_pin(self.pin, self.original, self.proposal)
        for proposal in (self.old, dict(self.proposal, source_sha256="other"),
                         dict(self.proposal, theorems={}), dict(self.proposal, extra=True)):
            with self.assertRaises(ValueError):
                recovery.check_pin(self.pin, self.original, proposal)
        with self.assertRaises(ValueError):
            recovery.check_pin(self.pin, self.original + b" ", self.proposal)

    def test_failed_replay_restores_lock_and_preserves_stale_report(self):
        pin = self.root / "pin.json"
        pin.write_text(json.dumps(self.pin))
        stale = self.root / "stale.json"
        stale.write_text(json.dumps(dict(status="stale", source_revision="base")))
        (self.root / "proposal.json").write_text(json.dumps(self.proposal))
        inspected = subprocess.CompletedProcess([], 1, b'{"status":"candidate"}')
        with patch.object(recovery, "PIN", pin), patch.object(recovery, "verify_checkout"), \
                patch.object(subprocess, "run", return_value=inspected), \
                patch.object(recovery, "rerun", side_effect=RuntimeError("rejected replay")) as run:
            with self.assertRaises(ValueError):
                recovery.revalidate(self.root, self.root, "different")
            run.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "rejected replay"):
                recovery.revalidate(self.root, self.root, "base")
            run.assert_called_once()
        self.assertEqual(self.lock.read_bytes(), self.original)
        self.assertEqual(json.loads(stale.read_text())["status"], "stale")

    def test_unrelated_drift_or_dirty_base_stops_revalidation(self):
        def check(branch, status, diff):
            outputs = [branch, "base", status, "", diff]
            with patch.object(subprocess, "check_output", side_effect=outputs):
                recovery.verify_checkout(self.root, "anchor", "base")

        check("HEAD", "", "Cargo.toml")
        for args in (("main", "", "Cargo.toml"), ("HEAD", " M Cargo.toml", "Cargo.toml"),
                     ("HEAD", "", "Cargo.lock"), ("HEAD", "", "Cargo.toml\nformal/Tests.lean"), ("HEAD", "", "")):
            with self.assertRaises(ValueError):
                check(*args)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        hashes = [f"{i:064x}" for i in range(1649)]
        digest = hashlib.sha256("\n".join(hashes).encode()).hexdigest()
        lock = patch.object(evidence, "INVENTORY", digest)
        lock.start()
        self.addCleanup(lock.stop)
        self.controls = f"FVI inventory {digest}\n" + "\n".join(
            f"test formal::tests::{name} ... ok" for name in (
                "the_checker_accepts_proofs_and_refuses_everything_else",
                "malicious_or_stale_inputs_never_establish_assurance",
                "real_rewrites_are_replayed_by_independent_kernels",
                "lean_semantics_agree_with_the_emulator",
                "wrong_rewrites_are_refused_and_their_counterexamples_reproduced"))
        rows = []
        for i, key in enumerate(hashes):
            if i in evidence.REFUTED:
                result = "Neither true"
            elif i in evidence.OPEN:
                result = "NativeRefused false"
            else:
                result = "Kernel false"
            rows.append(f"FVI case {i} {key} {result}")
        self.corpus = "\n".join(reversed(rows)) + (
            "\ntotal: 1649 rewrites checked of 1649 stated; kernel 1637, bv_decide clean 0, "
            "bv_decide refused 4, neither 8, refuted 8; skipped " + json.dumps(evidence.SKIPPED))
        self.replay = self.replay_log(hashes, digest)

    @staticmethod
    def replay_log(hashes, digest):
        return "\n".join(
            [f"FVI kernel {name} {digest}" for name in sorted(evidence.KERNELS)]
            + [f"FVI replay {profile} {key} Established" for key in hashes[::68][:24]
               for profile in ("lean", "independent", "paranoid")])

    def test_out_of_order_corpus_and_replay(self):
        result = evidence.validate(self.controls, self.corpus, self.replay)
        self.assertEqual(result["checked"], 1649)
        self.assertEqual(len(result["sample"]), 24)

    def test_missing_duplicate_changed_and_refuted_rows(self):
        with self.assertRaises(ValueError):
            evidence.validate(self.controls, self.corpus.split("\n", 1)[1], self.replay)
        for change in (("case 1 ", "case 0 "), ("Kernel false", "Neither false"),
                       ("Neither true", "Kernel true"), ("NativeRefused false", "Kernel false"),
                       ("0" * 64, "b" * 64), ("IntDiv", "unknown")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                evidence.validate(self.controls, self.corpus.replace(*change, 1), self.replay)

    def test_missing_kernel_wrong_sample_and_disagreement(self):
        for bad in ("", self.replay.replace("Nanoda", "Other"),
                    self.replay.replace("Established", "NotEstablished", 1),
                    self.replay.replace("independent", "lean", 1),
                    self.replay.replace("0" * 64, "b" * 64, 1)):
            with self.assertRaises(ValueError):
                evidence.validate(self.controls, self.corpus, bad)


class WorkflowTests(unittest.TestCase):
    def test_event_and_trust_boundaries(self):
        for event in ("pull_request", "merge_group", "schedule", "workflow_dispatch", "workflow_call"):
            self.assertIn(f"\n  {event}:", WORKFLOW)
        for forbidden in ("pull_request_target", "continue-on-error", "secrets.", "paths-ignore:"):
            self.assertNotIn(forbidden, WORKFLOW)
        self.assertIn("persist-credentials: false", WORKFLOW)
        self.assertIn("github.event.merge_group.base_sha", WORKFLOW)
        self.assertIn("if: always()", WORKFLOW)
        self.assertIn("sha256sum -c -", WORKFLOW)
        # The key names the pinned archive alone, so a source change does not
        # save the same bytes again under a new entry.
        self.assertIn("key: formal-strict-${{ runner.os }}-${{ runner.arch }}-${{ env.LEAN_ARCHIVE_SHA }}\n",
                      WORKFLOW)
        release = (ROOT / ".github/workflows/release-tag.yml").read_text()
        observation, publish = release.split("  formal-observation:", 1)[1].split("  publish:", 1)
        self.assertIn("uses: ./.github/workflows/formal.yml", observation)
        self.assertIn("source_sha: " + "$" + "{{ needs.verify-gates.outputs.sha }}", observation)
        self.assertIn("release_tag: " + "$" + "{{ needs.verify-gates.outputs.tag }}", observation)
        self.assertIn("needs: [verify-gates, release-e2e, package]", publish)

    def drive(self, suite, *args, **options):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.org",
                        "commit", "--allow-empty", "--no-gpg-sign", "-qm", "fixture"],
                       cwd=root, check=True)
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
        (root / "scripts/ci").mkdir(parents=True)
        (root / "scripts/ci/formal_evidence.py").write_text("raise SystemExit(0)")
        cargo = root / "cargo"
        cargo.write_text("""#!/bin/sh
set -eu
test -z "${FISSION_FORMAL_LIMIT-}${FISSION_FORMAL_ONLY-}" || exit 9
echo "$*" >> "$RUNNER_TEMP/calls"
if [ "${3-}" = "$FAIL" ]; then echo rejected; exit 1; fi
if [ "${3-}" = conformance ]; then
    mkdir -p "$5"
    echo original > "$5/results.jsonl"
    if [ "$PWD" != "$RUNNER_TEMP" ] && [ "$MUTATE" = yes ]; then
        echo changed > "$5/results.jsonl"
    fi
fi
echo "{\\"source_revision\\":\\"$SHA\\",\\"status\\":\\"passed\\",\\"profile\\":\\"strict\\",\\"metrics\\":{\\"stale_proofs\\":0}}"
""")
        cargo.chmod(0o755)
        env = dict(os.environ, SHA=head, SUITE=suite, BASE="missing:ref", RUNNER_TEMP=temp.name,
                   PATH=temp.name + os.pathsep + os.environ["PATH"], FAIL="", MUTATE="no",
                   GITHUB_STEP_SUMMARY=str(root / "summary"))
        env.update(options)
        result = subprocess.run(["bash", str(DRIVER), *args], cwd=root, env=env, capture_output=True)
        return result.returncode, root, (root / "calls").read_text()

    def test_bad_proof_propagates_and_preserves_output(self):
        code, root, _ = self.drive("candidate", FAIL="audit")
        self.assertEqual(code, 1)
        self.assertEqual((root / "target/formal-ci/audit.json").read_text(), "rejected\n")
        self.assertIn("audit exited 1", (root / "summary").read_text())

    def test_missing_base_runs_full_suite_and_fails_comparison(self):
        code, root, calls = self.drive("candidate")
        self.assertEqual(code, 1)
        self.assertIn("check --base missing:ref", calls)
        self.assertIn("formal conformance", calls)
        self.assertIn("formal report --evidence", calls)
        for suite in ("pcode", "replay"):
            self.assertRegex(calls, rf"--suite {suite} .*--base missing:ref")
        self.assertIn("Base proof report unavailable", (root / "summary").read_text())

    def test_nightly_and_clean_release_comparison(self):
        for suite, mutate, expected in (("nightly", "no", 0), ("release", "no", 0),
                                        ("release", "yes", 1)):
            with self.subTest(suite=suite, mutate=mutate):
                code, _, calls = self.drive(suite, MUTATE=mutate)
                self.assertEqual(code, expected)
                self.assertIn("prove --replay", calls)
                runs = 2 if suite == "release" else 1
                self.assertEqual(calls.count("--suite pcode"), runs)
                self.assertEqual(calls.count("--suite replay"), runs)
                self.assertEqual(calls.count("formal conformance"), 3 * runs)
                self.assertNotIn("--base", calls)

    def test_kernel_failure_survives_tee_and_still_collects_other_runs(self):
        code, root, calls = self.drive("nightly", "kernels", FAIL="-p",
                                       FISSION_FORMAL_LIMIT="1", FISSION_FORMAL_ONLY="IntAnd<1>")
        self.assertEqual(code, 1)
        self.assertEqual(len(calls.splitlines()), 3)
        self.assertIn("formal::tests::optimizer_rewrites_through_the_checker", calls)
        self.assertIn("formal::replay::tests::replay_costs_on_the_optimizer_corpus", calls)
        self.assertIn("replay exited 1", (root / "summary").read_text())
