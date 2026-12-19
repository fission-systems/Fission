#!/usr/bin/env python3
"""Validate and compare a same-run, cold-target nextest archive experiment."""

import argparse
import json
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path


def test_ids(path: Path) -> set[tuple[str, str]]:
    """Require complete passing JUnit evidence, keyed by binary and test name."""
    root = ET.parse(path).getroot()
    if root.tag != "testsuites":
        raise ValueError(f"unexpected JUnit root: {path}")
    identities = set()
    for suite in root.findall("testsuite"):
        cases = suite.findall("testcase")
        if suite.get("tests") is not None and int(suite.get("tests")) != len(cases):
            raise ValueError(f"incomplete suite: {path}")
        for case in cases:
            binary, name = suite.get("name"), case.get("name")
            key = (binary, name)
            if not binary or not name or key in identities:
                raise ValueError(f"missing or duplicate test identity: {path}")
            if any(case.find(tag) is not None for tag in (
                "failure", "error", "skipped", "flakyFailure", "flakyError",
                "rerunFailure", "rerunError",
            )):
                raise ValueError(f"non-passing or retried test {key}: {path}")
            identities.add(key)
    if not identities or int(root.get("tests", "-1")) != len(identities):
        raise ValueError(f"empty or incomplete JUnit report: {path}")
    return identities


def bounds(entry: dict) -> tuple[datetime, datetime]:
    if entry.get("status") != "completed" or entry.get("conclusion") != "success":
        raise ValueError(f"unsuccessful or incomplete job/step: {entry.get('name')}")
    start = datetime.fromisoformat(entry["started_at"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(entry["completed_at"].replace("Z", "+00:00"))
    if not start.tzinfo or not end.tzinfo or end < start:
        raise ValueError(f"invalid job/step timestamps: {entry.get('name')}")
    return start, end


def elapsed(interval: tuple[datetime, datetime]) -> float:
    return (interval[1] - interval[0]).total_seconds()


def arm_cost(jobs: list[dict]) -> tuple[float, float]:
    intervals = [bounds(job) for job in jobs]
    span = elapsed((min(start for start, _ in intervals),
                    max(end for _, end in intervals)))
    return span, sum(elapsed(interval) for interval in intervals)


def find_unique(items: list[dict], name: str) -> dict:
    matches = [item for item in items if item.get("name") == name]
    if len(matches) != 1:
        raise ValueError(f"expected exactly one job/step named {name}")
    return matches[0]


def step_seconds(job: dict, name: str) -> float:
    interval = bounds(find_unique(job["steps"], name))
    start, end = bounds(job)
    if not start <= interval[0] <= interval[1] <= end:
        raise ValueError(f"step outside job bounds: {name}")
    return elapsed(interval)


def compare(root: Path, attempt: int) -> str:
    meta = root / f"archive-build-meta-{attempt}"
    identity = (meta / "identity.txt").read_text()
    if not identity.strip() or not identity.splitlines()[0].endswith(f"/{attempt}"):
        raise ValueError("missing or mismatched build attempt identity")
    size = int((meta / "archive.bytes").read_text())
    if size <= 0:
        raise ValueError("invalid archive size")
    reference = set()
    counts = []
    for part in (1, 2):
        baseline = root / f"archive-baseline-{part}-{attempt}"
        candidate = root / f"archive-candidate-{part}-{attempt}"
        for directory in (baseline, candidate):
            if (directory / "identity.txt").read_text() != identity:
                raise ValueError(f"execution identity differs: {directory.name}")
        direct = test_ids(baseline / "junit.xml")
        reused = test_ids(candidate / "junit.xml")
        if direct != reused:
            raise ValueError(f"test population differs in shard {part}")
        if reference & direct:
            raise ValueError(f"duplicate test across shards: {part}")
        reference.update(direct)
        counts.append(len(direct))

    jobs = json.loads((root / "jobs.json").read_text())["jobs"]
    baseline_jobs = [find_unique(jobs, f"Baseline shard {part}") for part in (1, 2)]
    builder = find_unique(jobs, "Archive build")
    archived_jobs = [find_unique(jobs, f"Archive shard {part}") for part in (1, 2)]
    build_end = bounds(builder)[1]
    if any(bounds(job)[0] < build_end for job in archived_jobs):
        raise ValueError("archive shard started before the producer completed")

    direct_span, direct_sum = arm_cost(baseline_jobs)
    archive_span, archive_sum = arm_cost([builder, *archived_jobs])
    lines = [
        "## Nextest archive experiment",
        "",
        f"Identical passing tests: {len(reference)} "
        f"(shard 1: {counts[0]}, shard 2: {counts[1]}).",
        f"Archive size: {size:,} bytes.",
        "",
        "| Arm | Observed span (s) | Sum of job durations (s) |",
        "|---|---:|---:|",
        f"| Compile separately | {direct_span:.1f} | {direct_sum:.1f} |",
        f"| Build once, distribute | {archive_span:.1f} | {archive_sum:.1f} |",
        "",
        "| Step | Duration (s) |",
        "|---|---:|",
    ]
    for part, job in enumerate(baseline_jobs, 1):
        lines.append(f"| Baseline {part}: compile and run | "
                     f"{step_seconds(job, 'Compile and run baseline shard'):.1f} |")
    lines += [
        f"| Build and package | {step_seconds(builder, 'Build and package archive'):.1f} |",
        f"| Archive upload | {step_seconds(builder, 'Upload nextest archive'):.1f} |",
    ]
    for part, job in enumerate(archived_jobs, 1):
        for label, step in (
            ("download", "Download nextest archive"),
            ("verify", "Verify archive and execution identity"),
            ("extract and run", "Extract and run archived shard"),
        ):
            lines.append(f"| Archive {part}: {label} | {step_seconds(job, step):.1f} |")
    lines += [
        "",
        "Observed span starts at each arm's first job start and ends at its last",
        "job completion, including internal scheduling and transfer gaps but not",
        "initial queue wait. Job durations are runner-occupancy proxies, not billed",
        "minutes. This is one cold-target run of selected Linux nextest suites;",
        "the doctest, optional-feature and required gate workflows are unchanged.",
        "Repeat under representative warm caches and runner conditions before rollout.",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact_root", type=Path)
    parser.add_argument("attempt", type=int)
    args = parser.parse_args()
    try:
        print(compare(args.artifact_root, args.attempt), end="")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, ET.ParseError) as exc:
        parser.exit(1, f"Inconclusive archive experiment: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
