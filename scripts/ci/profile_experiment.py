#!/usr/bin/env python3
"""Compare the opt-in CI test-profile experiment, never a required gate."""

import argparse
import math
import statistics
import xml.etree.ElementTree as ET
from pathlib import Path

# Nextest marks a failed, skipped or retried case with one of these children.
NON_PASSING = (
    "failure", "error", "skipped", "flakyFailure", "flakyError",
    "rerunFailure", "rerunError",
)


def seconds(path: Path) -> float:
    value = float(path.read_text().strip())
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"invalid elapsed time: {path}")
    return value


def case_key(suite: ET.Element, case: ET.Element, path: Path) -> tuple[str, str]:
    key = (suite.get("name"), case.get("name"))
    if not all(key):
        raise ValueError(f"missing or duplicate test identity: {path}")
    if any(case.find(tag) is not None for tag in NON_PASSING):
        raise ValueError(f"non-passing test {key}: {path}")
    return key


def distinct(keys: list[tuple[str, str]], path: Path) -> set[tuple[str, str]]:
    identities = set(keys)
    if len(identities) != len(keys):
        raise ValueError(f"missing or duplicate test identity: {path}")
    return identities


def test_ids(path: Path) -> set[tuple[str, str]]:
    """Nextest JUnit identifies a case by binary ID and test name."""
    root = ET.parse(path).getroot()
    if root.tag not in ("testsuites", "testsuite"):
        raise ValueError(f"not a JUnit report: {path}")
    keys = [case_key(suite, case, path)
            for suite in root.iter("testsuite") for case in suite.findall("testcase")]
    ids = distinct(keys, path)
    if not ids or int(root.get("tests", len(ids))) != len(ids):
        raise ValueError(f"empty or incomplete JUnit report: {path}")
    return ids


def compare(root: Path) -> str:
    baseline = root / "test-profile-1"
    candidate = root / "test-profile-2"
    identity = (baseline / "identity.txt").read_text()
    if not identity.strip() or identity != (candidate / "identity.txt").read_text():
        raise ValueError("experiment identity differs (commit, toolchain or runner CPU)")
    reference = test_ids(baseline / "run-1.xml")
    lines = [
        "## Test profile experiment",
        "",
        f"Identical passing test identities: {len(reference)} (each of four runs).",
        "",
        "| Cargo test opt-level | Cold build (s) | Warm run 1 (s) | Warm run 2 (s) | Median warm (s) |",
        "|---|---:|---:|---:|---:|",
    ]
    for level, directory in ((1, baseline), (2, candidate)):
        build = seconds(directory / "build.seconds")
        runs = []
        for rep in (1, 2):
            ids = test_ids(directory / f"run-{rep}.xml")
            if ids != reference:
                raise ValueError(f"test population differs: opt-level {level}, run {rep}")
            runs.append(seconds(directory / f"run-{rep}.seconds"))
        lines.append(
            f"| {level} | {build:.2f} | {runs[0]:.2f} | {runs[1]:.2f} | "
            f"{statistics.median(runs):.2f} |"
        )
    lines += [
        "",
        "Cold build includes nextest's build-only invocation; warm wall time includes",
        "Cargo's up-to-date check, discovery and execution. One cold build per level",
        "and two warm repetitions on separate hosted runners are diagnostic evidence,",
        "not a production speedup claim. Repeat with representative CI workloads and",
        "warm cache before any change to the required test profile.",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact_root", type=Path)
    args = parser.parse_args()
    try:
        print(compare(args.artifact_root), end="")
    except (OSError, ValueError, ET.ParseError) as exc:
        parser.exit(1, f"Inconclusive profile experiment: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
