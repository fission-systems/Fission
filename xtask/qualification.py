#!/usr/bin/env python3
"""Bounded, offline qualification and developer evidence inspection."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
MAX_BYTES = 32 * 1024 * 1024
MAX_ROWS = 200
SHA = re.compile(r"[0-9a-f]{40,64}")
TOKEN = re.compile(r"[A-Za-z0-9_.-]{1,100}")
PRE_TAG = ("fast_gate_main", "heavy", "release_pr_identity",
           "release_only_diff", "release_notes_review")
PUBLISH = PRE_TAG + ("release_e2e", "five_platform_packages",
                     "artifact_provenance", "draft_attachment_verification")
KINDS = {"impact", "junit_regression", "contract_inventory", "ci_diagnostics",
         "architecture_matrix", "workspace_status", "cache_inventory",
         "corpus_inventory", "release_qualification", "dashboard", "reproduction_plan"}


def envelope(kind, status, evidence, limitations):
    return {"schema_version": 1, "kind": kind, "status": status,
            "evidence": evidence, "limitations": limitations}


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, stderr=subprocess.PIPE)


def revision(ref):
    value = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    if not SHA.fullmatch(value):
        raise ValueError("invalid commit")
    return value


def read(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError("expected a regular local evidence file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("evidence exceeds size limit")
    return raw


def json_value(raw):
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate JSON key")
            obj[key] = value
        return obj

    def reject_constant(_):
        raise ValueError("non-finite JSON constant")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=reject_constant)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def architecture(raw):
    """Read existing support_matrix_probe.py JSONL; no probe execution."""
    groups = defaultdict(Counter)
    unknown, total = 0, 0
    for line in raw.splitlines():
        if not line.strip():
            continue
        row = json_value(line)
        if not isinstance(row, dict):
            raise ValueError("invalid probe row")
        total += 1
        if row.get("info") == "FAIL":
            unknown += 1
            continue
        arch, fmt, bits = row["arch"], row["format"], row["bits"]
        if (not isinstance(arch, str) or not TOKEN.fullmatch(arch)
                or not isinstance(fmt, str) or not TOKEN.fullmatch(fmt)
                or type(bits) is not int or not 1 <= bits <= 256):
            raise ValueError("invalid architecture identity")
        counts = groups[(arch, fmt, bits)]
        counts["loader_observed"] += 1
        for field, label in (("disasm", "disassembly"), ("strings", "strings")):
            value = row.get(field)
            counts[label + ("_observed" if value is True else "_not_observed"
                            if value is False else "_unknown")] += 1
        decomp = row.get("decomp_all")
        if decomp is None:
            counts["decomp_unknown"] += 1
        elif not isinstance(decomp, str) or not re.fullmatch(r"[0-9]+/[0-9]+", decomp):
            raise ValueError("invalid decompilation count")
        else:
            ok, attempted = map(int, decomp.split("/"))
            if ok > attempted:
                raise ValueError("inconsistent decompilation count")
            counts["decomp_code_rows"] += ok
            counts["decomp_reported_rows"] += attempted
            counts["decomp_empty_reports"] += int(attempted == 0)
    if not total:
        raise ValueError("empty architecture report")
    rows = [{"arch": a, "format": f, "bits": b, "counts": dict(c)}
            for (a, f, b), c in sorted(groups.items())]
    return {"input_sha256": digest(raw), "input_rows": total,
            "unknown_architecture_rows": unknown, "groups": rows[:MAX_ROWS],
            "group_count": len(rows), "truncated": len(rows) > MAX_ROWS,
            "unmeasured_stages": ["lifter", "emulator", "symbolic_execution", "semantic_equivalence"]}


def worktrees(raw, current):
    rows, record = [], {}
    for field in raw.decode("utf-8").split("\0"):
        if not field:
            if record:
                if "worktree" not in record:
                    raise ValueError("missing worktree identity")
                rows.append({"current": Path(record["worktree"]).resolve() == current,
                             "head": record.get("HEAD"), "branch": record.get("branch"),
                             "detached": "detached" in record, "bare": "bare" in record,
                             "locked": "locked" in record, "prunable": "prunable" in record})
                record = {}
            continue
        key, _, value = field.partition(" ")
        if key in record:
            raise ValueError("duplicate worktree field")
        record[key] = value
    if record:
        raise ValueError("unterminated worktree record")
    return rows


def cache_inventory(root, limit):
    """Count logical bytes of regular entries only, bounded traversal, no symlinks."""
    if root.is_symlink():
        raise ValueError("target directory must not be a symlink")
    if not root.exists():
        return {"exists": False, "entries_seen": 0, "regular_files": 0,
                "logical_bytes": 0, "skipped_links": 0, "errors": 0, "truncated": False}
    if not root.is_dir():
        raise ValueError("target path is not a directory")
    result = {"exists": True, "entries_seen": 0, "regular_files": 0,
              "logical_bytes": 0, "skipped_links": 0, "errors": 0, "truncated": False}
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    if result["entries_seen"] >= limit:
                        result["truncated"] = True
                        return result
                    result["entries_seen"] += 1
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if stat.S_ISLNK(info.st_mode):
                            result["skipped_links"] += 1
                        elif stat.S_ISDIR(info.st_mode):
                            pending.append(Path(entry.path))
                        elif stat.S_ISREG(info.st_mode):
                            result["regular_files"] += 1
                            result["logical_bytes"] += info.st_size
                    except OSError:
                        result["errors"] += 1
        except OSError:
            result["errors"] += 1
    return result


def corpus_inventory(manifest, committed):
    """WBCQ source inventory only; compare declared source bytes with HEAD."""
    data = json_value(manifest)
    if not isinstance(data, dict) or not isinstance(data.get("functions"), list):
        raise ValueError("invalid WBCQ inventory")
    names, files = set(), set()
    expectations = Counter()
    for row in data["functions"]:
        name, source, expected = row["name"], row["source"], row["expect"]
        if (not isinstance(name, str) or not TOKEN.fullmatch(name) or name in names
                or not isinstance(source, str) or not TOKEN.fullmatch(source)
                or not source.endswith(".c") or not isinstance(expected, str)
                or not TOKEN.fullmatch(expected)):
            raise ValueError("invalid or duplicate corpus entry")
        names.add(name)
        files.add(source)
        expectations[expected] += 1
    if not names:
        raise ValueError("empty corpus")
    return {"manifest_sha256": digest(manifest), "entries": len(names),
            "expectations": dict(expectations), "sources": [committed(f) for f in sorted(files)]}


def release_evidence(data, commit, stage):
    if not isinstance(data, dict) or data.get("schema_version") != 1 or data.get("commit") != commit:
        raise ValueError("release evidence revision/version mismatch")
    gates = data["checks"]
    if not isinstance(gates, dict):
        raise ValueError("expected gate map")
    required = PRE_TAG if stage == "pre-tag" else PUBLISH
    rows = []
    for name in required:
        item = gates.get(name)
        if item is None:
            status = "missing"
        elif (not isinstance(item, dict) or item.get("commit") != commit
              or item.get("status") not in ("passed", "failed", "pending", "skipped")
              or not isinstance(item.get("reference"), str)
              or not item["reference"].strip()):
            status = "invalid"
        else:
            status = item["status"]
        rows.append({"gate": name, "reported_status": status})
    return {"commit": commit, "stage": stage, "checks": rows,
            "counts": dict(Counter(r["reported_status"] for r in rows)),
            "all_reported_checks_pass": all(r["reported_status"] == "passed" for r in rows),
            "producer_verified": False, "publication_authorized": False}


def dashboard(inputs):
    rows = []
    for raw in inputs:
        data = json_value(raw)
        if (not isinstance(data, dict) or data.get("schema_version") != 1
                or data.get("kind") not in KINDS
                or not isinstance(data.get("status"), str) or not TOKEN.fullmatch(data["status"])
                or not isinstance(data.get("evidence"), dict)
                or not isinstance(data.get("limitations"), list)):
            raise ValueError("invalid evidence envelope")
        rows.append({"sha256": digest(raw), "kind": data["kind"], "status": data["status"]})
    if len({r["sha256"] for r in rows}) != len(rows):
        raise ValueError("duplicate dashboard evidence")
    return {"reports": rows, "count": len(rows),
            "by_kind": dict(Counter(r["kind"] for r in rows)),
            "by_status": dict(Counter(r["status"] for r in rows))}


def reproduction(manifest, result, head, dirty, logs_present):
    m, r = json_value(manifest), json_value(result)
    if (m.get("schema_version") != 1 or m.get("kind") != "run_manifest"
            or m.get("status") != "started" or r.get("schema_version") != 1
            or r.get("kind") != "run_result"
            or r.get("status") not in ("exited_zero", "exited_nonzero", "terminated", "spawn_failed")
            or r.get("stdout") != "stdout.log" or r.get("stderr") != "stderr.log"):
        raise ValueError("invalid execution record")
    command = m.get("command")
    argv = m.get("argv")
    if (not isinstance(command, str) or not TOKEN.fullmatch(command)
            or not isinstance(argv, list) or not argv or argv[0] != command
            or not all(isinstance(a, str) for a in argv)):
        raise ValueError("invalid command metadata")
    commit = m.get("commit")
    if commit is not None and (not isinstance(commit, str) or not SHA.fullmatch(commit)):
        raise ValueError("invalid recorded revision")
    code = r.get("exit_code")
    if (r["status"] == "exited_zero" and (type(code) is not int or code != 0)
            or r["status"] == "exited_nonzero" and (type(code) is not int or code == 0)
            or r["status"] in ("terminated", "spawn_failed") and code is not None):
        raise ValueError("inconsistent recorded exit status")
    return {"manifest_sha256": digest(manifest), "result_sha256": digest(result),
            "recorded_commit": commit, "checkout_commit": head,
            "recorded_dirty": m.get("dirty_worktree") is not False,
            "checkout_dirty": dirty, "revision_matches": commit == head,
            "command": command, "argument_count": len(argv) - 1,
            "recorded_status": r["status"], "exit_code": code,
            "logs_present": logs_present, "execution_authorized": False,
            "requirements": ["Review original arguments locally.",
                             "Verify toolchain, input digests and environment.",
                             "Use a dedicated checkout and explicitly authorized command."]}


def dispatch(args):
    cmd = args.command
    if cmd == "arch":
        if args.report is None:
            return envelope("architecture_matrix", "incomplete", {"reason": "no_report"},
                            ["No measured support report supplied."]), 3
        evidence = architecture(read(args.report))
        status = "incomplete" if not evidence["group_count"] else ("partial" if evidence["unknown_architecture_rows"] else "observed")
        return envelope("architecture_matrix", status, evidence, [
            "Existing probe outputs only; producer revision and correctness are unverified.",
            "Disassembly/code presence is not full architecture support."]), 3 if status == "incomplete" else 0
    if cmd == "workspace":
        rows = worktrees(git("worktree", "list", "--porcelain", "-z"), ROOT.resolve())
        dirty = bool(git("status", "--porcelain", "--untracked-files=normal"))
        return envelope("workspace_status", "observed",
                        {"commit": revision("HEAD"), "dirty": dirty, "worktree_count": len(rows),
                         "worktrees": rows[:MAX_ROWS], "truncated": len(rows) > MAX_ROWS},
                        ["Only current checkout dirty state checked; no paths, cleanup or other checkout scans."]), 0
    if cmd == "cache":
        data = cache_inventory(ROOT / "target", args.limit)
        return envelope("cache_inventory", "partial" if data["truncated"] or data["errors"] else "observed",
                        data, ["Current checkout target only; logical bytes, not unique disk blocks or hit rate.",
                               "Concurrent changes may affect counts; no cleanup."]), 0
    if cmd == "corpus":
        root = ROOT / "scripts/quality/wbcq/corpus"
        manifest = read(root / "manifest.json")
        head = revision("HEAD")
        prefix = root.relative_to(ROOT).as_posix()

        def source(name):
            raw = read(root / name)
            committed = git("show", f"{head}:{prefix}/{name}")
            return {"name": name, "sha256": digest(raw), "matches_head": raw == committed}

        data = corpus_inventory(manifest, source)
        data["commit"] = head
        data["manifest_matches_head"] = manifest == git("show", f"{head}:{prefix}/manifest.json")
        clean = data["manifest_matches_head"] and all(s["matches_head"] for s in data["sources"])
        return envelope("corpus_inventory", "matches_head" if clean else "review_required", data, [
            "WBCQ declared C sources only; manifest and bytes compared to HEAD.",
            "Does not validate semantics, compile, replay, or attest corpus origin."]), 0 if clean else 1
    if cmd == "qualify":
        commit = revision(args.commit)
        data = release_evidence(json_value(read(args.evidence)), commit, args.stage)
        passed = data["all_reported_checks_pass"]
        incomplete = bool(data["counts"].get("missing") or data["counts"].get("invalid"))
        status = "incomplete" if incomplete else ("reported_complete" if passed else "review_required")
        return envelope("release_qualification", status,
                        data, ["User-supplied gate reports, not authenticated CI attestations.",
                               "Existing release workflow owns authorization and actual checks."]), 3 if incomplete else (0 if passed else 1)
    if cmd == "dashboard":
        data = dashboard(read(p) for p in args.reports)
        return envelope("dashboard", "observed", data, [
            "Aggregated reported statuses, not a combined pass verdict.",
            "No cross-report identity, comparability or producer validation."]), 0
    manifest = read(args.record / "manifest.json")
    result = read(args.record / "result.json")
    logs_present = all((args.record / name).is_file() and not (args.record / name).is_symlink()
                       for name in ("stdout.log", "stderr.log"))
    data = reproduction(manifest, result, revision("HEAD"),
                        bool(git("status", "--porcelain", "--untracked-files=normal")), logs_present)
    complete = data["recorded_commit"] is not None and logs_present
    return envelope("reproduction_plan", "review_required" if complete else "incomplete", data, [
        "Metadata preview only; no argv replay, executable launch or remote dispatch.",
        "Revision equality does not establish identical inputs or environment."]), 0 if complete else 3


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    arch = sub.add_parser("arch").add_subparsers(dest="action", required=True)
    arch.add_parser("matrix").add_argument("--report", type=Path)
    sub.add_parser("workspace").add_argument("action", choices=["status"])
    cache = sub.add_parser("cache")
    cache.add_argument("action", choices=["stats"])
    cache.add_argument("--limit", type=int, choices=range(1, 10001), default=1000,
                       metavar="1..10000")
    sub.add_parser("corpus").add_argument("action", choices=["check"])
    qualify = sub.add_parser("qualify")
    qualify.add_argument("--commit", default="HEAD")
    qualify.add_argument("--stage", choices=["pre-tag", "publish"], default="pre-tag")
    qualify.add_argument("--evidence", required=True, type=Path)
    dash = sub.add_parser("dashboard")
    dash.add_argument("action", choices=["summary"])
    dash.add_argument("reports", nargs="+", type=Path)
    repro = sub.add_parser("repro")
    repro.add_argument("action", choices=["plan"])
    repro.add_argument("--record", required=True, type=Path)
    sub.add_parser("self-test")
    return p


class Tests(unittest.TestCase):
    def test_architecture_observations(self):
        raw = b'{"arch":"aarch64","format":"ELF","bits":64,"disasm":true,"decomp_all":"1/2"}\n{"info":"FAIL"}'
        data = architecture(raw)
        self.assertEqual(data["unknown_architecture_rows"], 1)
        self.assertEqual(data["groups"][0]["counts"]["decomp_reported_rows"], 2)
        self.assertIn("emulator", data["unmeasured_stages"])
        with self.assertRaises(ValueError):
            architecture(raw.replace(b"1/2", b"3/2"))

    def test_workspace_records(self):
        raw = b"worktree /tmp/x\0HEAD abc\0branch refs/heads/main\0\0"
        rows = worktrees(raw, Path("/tmp/x").resolve())
        self.assertTrue(rows[0]["current"])
        self.assertNotIn("worktree", rows[0])

    def test_bounded_cache(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "file").write_bytes(b"1234")
            (root / "another").write_bytes(b"5")
            self.assertTrue(cache_inventory(root, 1)["truncated"])
            self.assertEqual(cache_inventory(root, 10)["logical_bytes"], 5)

    def test_corpus_manifest_rejects_bad_path(self):
        raw = b'{"functions":[{"name":"test","source":"../x.c","expect":"machine"}]}'
        with self.assertRaises(ValueError):
            corpus_inventory(raw, lambda _: {})

    def test_release_is_not_authorization(self):
        commit = "a" * 40
        data = {"schema_version": 1, "commit": commit, "checks": {}}
        self.assertFalse(release_evidence(data, commit, "pre-tag")["all_reported_checks_pass"])
        data["checks"] = {n: {"commit": commit, "status": "passed", "reference": "fixture"}
                          for n in PRE_TAG}
        result = release_evidence(data, commit, "pre-tag")
        self.assertTrue(result["all_reported_checks_pass"])
        self.assertFalse(result["publication_authorized"])
        self.assertFalse(release_evidence(data, commit, "publish")["all_reported_checks_pass"])

    def test_dashboard_duplicates(self):
        raw = json.dumps(envelope("impact", "complete", {}, ["fixture"])).encode()
        self.assertEqual(dashboard([raw])["count"], 1)
        with self.assertRaises(ValueError):
            dashboard([raw, raw])

    def test_reproduction_preserves_failure_without_argv(self):
        m = {"schema_version": 1, "kind": "run_manifest", "status": "started",
             "command": "deps", "argv": ["deps", "private-input"],
             "commit": "a" * 40, "dirty_worktree": False}
        r = {"schema_version": 1, "kind": "run_result", "status": "exited_nonzero",
             "exit_code": 1, "stdout": "stdout.log", "stderr": "stderr.log"}
        result = reproduction(json.dumps(m).encode(), json.dumps(r).encode(), "b" * 40, False, True)
        self.assertFalse(result["revision_matches"])
        self.assertNotIn("private-input", json.dumps(result))
        self.assertFalse(result["execution_authorized"])


def main():
    args = parser().parse_args()
    if args.command == "self-test":
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    kinds = {"arch": "architecture_matrix", "workspace": "workspace_status",
             "cache": "cache_inventory", "corpus": "corpus_inventory",
             "qualify": "release_qualification", "dashboard": "dashboard", "repro": "reproduction_plan"}
    try:
        if args.command == "dashboard" and len(args.reports) > 32:
            raise ValueError("too many reports")
        result, code = dispatch(args)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError):
        result, code = envelope(kinds[args.command], "incomplete", {"reason": "invalid_or_unavailable"},
                                ["Evidence could not be validated; no success inferred."]), 3
    print(json.dumps(result, sort_keys=True, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
