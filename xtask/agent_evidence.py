#!/usr/bin/env python3
"""Offline, evidence-oriented development diagnostics for Fission."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
MAX_INPUT = 32 * 1024 * 1024
MAX_ROWS = 200


def envelope(kind: str, status: str, evidence: dict, limitations: list[str]) -> dict:
    return {"schema_version": 1, "kind": kind, "status": status,
            "evidence": evidence, "limitations": limitations}


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=ROOT, stderr=subprocess.PIPE)


def revision(ref: str) -> str:
    value = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40,64}", value):
        raise ValueError("invalid resolved commit")
    return value


def committed_paths(base: str, head: str) -> list[str]:
    raw = git("diff", "--name-only", "--no-renames", "-z", base, head, "--")
    paths = sorted(p.decode("utf-8") for p in raw.split(b"\0") if p)
    if any("\n" in p or "\r" in p or p != p.strip() for p in paths):
        raise ValueError("changed paths cannot be represented by the existing CI line protocol")
    return paths


def fields(text: str) -> dict:
    result = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key in result:
            raise ValueError("invalid or duplicate CI selector field")
        result[key] = value
    return result


def script(name: str, args: list[str], stdin: str | None = None) -> dict:
    result = subprocess.run([sys.executable, name, *args], cwd=ROOT,
                            input=stdin, text=True, capture_output=True, check=True)
    return fields(result.stdout)


def impact(base_ref: str) -> tuple[dict, int]:
    base, head = revision(base_ref), revision("HEAD")
    if git("status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("impact requires a clean checkout so the classifier matches HEAD")
    merge_base = git("merge-base", base, head).decode().strip()
    paths = committed_paths(merge_base, head)
    data = {"base": base, "head": head, "merge_base": merge_base, "changed_paths": paths[:MAX_ROWS],
            "changed_path_count": len(paths), "truncated": len(paths) > MAX_ROWS,
            "lane": None, "jobs": {}, "packages": [], "suites": {}}
    if paths:
        # Reuse precisely the classifier and package selector used by preflight.
        with tempfile.TemporaryDirectory(prefix="xtask-impact-") as temp:
            path = Path(temp) / "paths.txt"
            path.write_text("\n".join(paths) + "\n", encoding="utf-8")
            plan = script("scripts/ci/change_plan.py", ["--classify", str(path),
                                                       "--event", "pull_request"])
        data["lane"] = plan.pop("lane")
        if any(v not in ("true", "false") for v in plan.values()) or "run_tests" not in plan:
            raise ValueError("unexpected CI change-plan fields")
        data["jobs"] = {k: v == "true" for k, v in plan.items()}
        if data["jobs"]["run_tests"]:
            selected = script("scripts/ci/select_affected_crates.py", [], "\n".join(paths) + "\n")
            data["packages"] = sorted(filter(None, selected.pop("crates").split(",")))
            data["test_partitions"] = int(selected.pop("test_partitions"))
            if any(v not in ("true", "false") for v in selected.values()):
                raise ValueError("unexpected affected-package suite fields")
            data["suites"] = {k: v == "true" for k, v in selected.items()}
    return envelope("impact", "complete" if paths else "no_changes", data, [
        "Committed merge-base diff only; uses current checkout CI policy.",
        "Selection is a validation plan, not a proof of unaffected behavior.",
        "No symbol, ABI or ISA impact inference; no checks executed.",
    ]), 0


def read_input(path: Path) -> bytes:
    with path.open("rb") as stream:
        raw = stream.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise ValueError("input exceeds 32 MiB")
    return raw


def junit(raw: bytes) -> dict:
    # The input contract is ordinary nextest JUnit XML without DTDs.
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper() or b"\0" in raw:
        raise ValueError("expected plain UTF-8 JUnit XML without a DTD")
    tree = ET.fromstring(raw.decode("utf-8"))
    if tree.tag not in ("testsuites", "testsuite"):
        raise ValueError("not a JUnit testsuites document")
    result = {}
    for suite in tree.iter("testsuite"):
        for case in suite.findall("testcase"):
            identity = (suite.get("name"), case.get("classname", ""), case.get("name"))
            if not identity[0] or not identity[2] or identity in result:
                raise ValueError("missing or duplicate JUnit test identity")
            tags = {child.tag for child in case}
            # Do not collapse retries into a clean pass or unknown outcome tags.
            known = {"failure", "error", "skipped", "flakyFailure", "flakyError",
                     "rerunFailure", "rerunError", "system-out", "system-err", "properties"}
            if tags - known:
                status = "unknown"
            elif tags & {"failure", "error", "rerunFailure", "rerunError"}:
                status = "failed"
            elif "skipped" in tags:
                status = "skipped"
            elif tags & {"flakyFailure", "flakyError"}:
                status = "flaky"
            else:
                status = "passed"
            result[identity] = status
    if not result:
        raise ValueError("JUnit contains no test cases")
    return result


def transitions(base: dict, head: dict) -> dict:
    changes = []
    for key in sorted(base.keys() | head.keys()):
        before, after = base.get(key), head.get(key)
        if before == after:
            continue
        category = ("added" if before is None else "missing" if after is None else
                    "regression_candidate" if before == "passed" and after in ("failed", "flaky") else
                    "improvement_candidate" if before in ("failed", "flaky") and after == "passed"
                    else "changed")
        changes.append({"suite": key[0], "class": key[1], "test": key[2],
                        "base": before, "head": after, "category": category})
    return {"base_counts": dict(Counter(base.values())), "head_counts": dict(Counter(head.values())),
            "same_test_set": base.keys() == head.keys(),
            "change_counts": dict(Counter(row["category"] for row in changes)),
            "changes": changes[:MAX_ROWS], "truncated": len(changes) > MAX_ROWS}


def regress(base: Path, head: Path) -> tuple[dict, int]:
    a, b = read_input(base), read_input(head)
    data = transitions(junit(a), junit(b))
    data["comparability"] = "unverified"
    data["base_sha256"] = hashlib.sha256(a).hexdigest()
    data["head_sha256"] = hashlib.sha256(b).hexdigest()
    counts = data["change_counts"]
    status = ("identical_input" if a == b else
              "review_required" if counts or data["head_counts"].get("unknown") else
              "no_observed_transition")
    return envelope("junit_regression", status, data, [
        "Test identity is suite/class/name; no claim of matching toolchains, revisions or test selection.",
        "Changes are review candidates, not causal or statistical conclusions.",
        "Missing, skipped and flaky tests are not equivalent to passes.",
        "Performance and decompiler-quality comparison are not included.",
    ]), 1 if status == "review_required" else 0


def contract_paths(commit: str) -> set[str]:
    raw = git("ls-tree", "-r", "--name-only", "-z", commit, "--", "docs/schemas")
    return {p.decode("utf-8") for p in raw.split(b"\0") if p.endswith(b".schema.json")}


def schema_at(commit: str, path: str) -> dict:
    raw = git("show", f"{commit}:{path}")
    if len(raw) > MAX_INPUT:
        raise ValueError("schema exceeds input limit")
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate JSON schema key")
            obj[key] = value
        return obj
    value = json.loads(raw, object_pairs_hook=unique,
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON constant")))
    if not isinstance(value, dict):
        raise ValueError("expected object-form schema")
    return value


def schema_delta(before: dict, after: dict) -> dict:
    keys = sorted(set(before) | set(after))
    return {"changed_top_level_keywords": [k for k in keys if k not in before or k not in after
                                            or json.dumps(before[k], sort_keys=True) != json.dumps(after[k], sort_keys=True)]}


def contract(base_ref: str, head_ref: str) -> tuple[dict, int]:
    base, head = revision(base_ref), revision(head_ref)
    a, b = contract_paths(base), contract_paths(head)
    if not a or not b:
        raise ValueError("schema inventory missing at a compared revision")
    changes = []
    for path in sorted(a | b):
        if path not in a:
            schema_at(head, path)
            row = {"path": path, "category": "added"}
        elif path not in b:
            schema_at(base, path)
            row = {"path": path, "category": "removed"}
        else:
            before, after = schema_at(base, path), schema_at(head, path)
            if json.dumps(before, sort_keys=True) == json.dumps(after, sort_keys=True):
                continue
            row = {"path": path, "category": "changed", **schema_delta(before, after)}
        changes.append(row)
    data = {"base": base, "head": head, "base_count": len(a), "head_count": len(b),
            "change_counts": dict(Counter(r["category"] for r in changes)),
            "changes": changes[:MAX_ROWS], "truncated": len(changes) > MAX_ROWS}
    return envelope("contract_inventory", "review_required" if changes else "no_observed_change",
                    data, ["Checked-in docs/schemas/*.schema.json only.",
                           "Schema differences require review; no automatic compatibility verdict.",
                           "Does not inspect SDK, MCP, WASM or runtime behavior."]), int(bool(changes))


# These patterns deliberately produce only closed-set diagnostic categories,
# never the original log line, command, URL, environment or arbitrary text.
PATTERNS = (
    ("format", re.compile(r"^Diff in |rustfmt.*(?:failed|error)", re.I)),
    ("lint", re.compile(r"clippy::[a-z_]+|error: could not compile.*clippy", re.I)),
    ("compile", re.compile(r"\berror\[E\d{4}\]|\bcould not compile\b", re.I)),
    ("test", re.compile(r"test result: FAILED|^\s*FAIL \[|tests? failed", re.I)),
    ("timeout", re.compile(r"\btimed out\b|\btimeout exceeded\b", re.I)),
    ("infrastructure", re.compile(r"No space left on device|Could not resolve host|connection reset|runner.*lost", re.I)),
)


def classify(raw: bytes) -> dict:
    counts = Counter()
    matches = []
    for number, line in enumerate(raw.decode("utf-8", errors="replace").splitlines(), 1):
        for category, pattern in PATTERNS:
            if pattern.search(line):
                counts[category] += 1
                if len(matches) < MAX_ROWS:
                    matches.append({"line": number, "category": category})
    return {"line_count": len(raw.splitlines()), "counts": dict(counts),
            "matches": matches, "truncated": sum(counts.values()) > len(matches)}


def diagnose(path: Path) -> tuple[dict, int]:
    raw = read_input(path)
    if not raw.strip():
        raise ValueError("empty CI log")
    data = classify(raw)
    data["sha256"] = hashlib.sha256(raw).hexdigest()
    return envelope("ci_diagnostics", "review_required" if data["counts"] else "unknown",
                    data, ["Heuristic line markers only; no root-cause or CI verdict.",
                           "Original log text is not emitted; use line numbers to review locally.",
                           "No network requests, job retry or corrective action."]), 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    imp = commands.add_parser("impact")
    imp.add_argument("--base", default="origin/main")
    imp.add_argument("--json", action="store_true", help="JSON is the default")
    reg = commands.add_parser("regress")
    reg.add_argument("--base", type=Path, required=True, help="baseline nextest JUnit XML")
    reg.add_argument("--head", type=Path, required=True, help="candidate nextest JUnit XML")
    con = commands.add_parser("contract").add_subparsers(dest="action", required=True)
    check = con.add_parser("check")
    check.add_argument("--base", default="origin/main")
    check.add_argument("--head", default="HEAD")
    ci = commands.add_parser("ci").add_subparsers(dest="action", required=True)
    diag = ci.add_parser("diagnose")
    diag.add_argument("--log", type=Path, required=True)
    commands.add_parser("self-test")
    args = parser.parse_args(argv)
    if args.command == "self-test":
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    try:
        if args.command == "impact":
            result, code = impact(args.base)
        elif args.command == "regress":
            result, code = regress(args.base, args.head)
        elif args.command == "contract":
            result, code = contract(args.base, args.head)
        else:
            result, code = diagnose(args.log)
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError, subprocess.CalledProcessError) as error:
        kinds = {"impact": "impact", "regress": "junit_regression",
                 "contract": "contract_inventory", "ci": "ci_diagnostics"}
        reason = ("io_error" if isinstance(error, OSError) else
                  "command_failed" if isinstance(error, subprocess.CalledProcessError) else
                  "invalid_evidence")
        result, code = envelope(kinds[args.command], "incomplete", {"reason": reason},
                                ["Evidence unavailable or invalid; inspect the inputs and local checkout."]), 3
    print(json.dumps(result, sort_keys=True, indent=2))
    return code


class Tests(unittest.TestCase):
    def test_junit_transitions_and_missing(self):
        a = junit(b'<testsuite name="binary"><testcase name="a"/><testcase name="b"/></testsuite>')
        b = junit(b'<testsuite name="binary"><testcase name="a"><flakyFailure/></testcase></testsuite>')
        result = transitions(a, b)
        self.assertFalse(result["same_test_set"])
        self.assertEqual(result["change_counts"], {"regression_candidate": 1, "missing": 1})

    def test_invalid_junit(self):
        for raw in (b"<wrong/>", b'<testsuite name="x"><testcase name="a"/><testcase name="a"/></testsuite>',
                    b'<!DOCTYPE testsuite [<!ENTITY a "x">]><testsuite/>'):
            with self.assertRaises(ValueError):
                junit(raw)

    def test_diagnostics_no_raw_text(self):
        report = classify(b"error[E0123]: private message\nconnection reset\nordinary output\n")
        self.assertEqual(report["counts"], {"compile": 1, "infrastructure": 1})
        self.assertNotIn("private message", json.dumps(report))

    def test_schema_keywords_not_compatibility(self):
        self.assertEqual(schema_delta({"required": ["x"]}, {"required": ["x", "y"]}),
                         {"changed_top_level_keywords": ["required"]})
        self.assertEqual(schema_delta({"const": True}, {"const": 1}),
                         {"changed_top_level_keywords": ["const"]})

    def test_impact_uses_canonical_selectors(self):
        with patch(__name__ + ".revision", side_effect=["a", "b"]), \
             patch(__name__ + ".git", side_effect=[b"", b"a\n"]), \
             patch(__name__ + ".committed_paths", return_value=["xtask/src/main.rs"]), \
             patch(__name__ + ".script", side_effect=[
                 {"lane": "rust", "run_tests": "true"},
                 {"crates": "xtask", "test_partitions": "1", "run_cli_smoke": "false"},
             ]) as select:
            result, code = impact("main")
        self.assertEqual(code, 0)
        self.assertEqual(result["evidence"]["packages"], ["xtask"])
        self.assertEqual(select.call_args_list[0].args[0], "scripts/ci/change_plan.py")
        self.assertEqual(select.call_args_list[1].args[0], "scripts/ci/select_affected_crates.py")


if __name__ == "__main__":
    sys.exit(main())
