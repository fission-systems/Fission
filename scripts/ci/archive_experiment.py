#!/usr/bin/env python3
"""Validate and compare a same-run, cold-target nextest archive experiment."""

import argparse
import json
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

# Nextest marks a failed, skipped or retried case with one of these children.
NON_PASSING = (
    "failure", "error", "skipped", "flakyFailure", "flakyError",
    "rerunFailure", "rerunError",
)
PARTS = (1, 2)


def suite_keys(suite: ET.Element, path: Path) -> list[tuple[str, str]]:
    cases = suite.findall("testcase")
    if int(suite.get("tests", len(cases))) != len(cases):
        raise ValueError(f"incomplete suite: {path}")
    return [case_key(suite, case, path) for case in cases]


def case_key(suite: ET.Element, case: ET.Element, path: Path) -> tuple[str, str]:
    key = (suite.get("name"), case.get("name"))
    if not all(key):
        raise ValueError(f"missing or duplicate test identity: {path}")
    if any(case.find(tag) is not None for tag in NON_PASSING):
        raise ValueError(f"non-passing or retried test {key}: {path}")
    return key


def distinct(keys: list[tuple[str, str]], path: Path) -> set[tuple[str, str]]:
    identities = set(keys)
    if len(identities) != len(keys):
        raise ValueError(f"missing or duplicate test identity: {path}")
    return identities


def test_ids(path: Path) -> set[tuple[str, str]]:
    """Require complete passing JUnit evidence, keyed by binary and test name."""
    root = ET.parse(path).getroot()
    if root.tag != "testsuites":
        raise ValueError(f"unexpected JUnit root: {path}")
    keys = [key for suite in root.findall("testsuite") for key in suite_keys(suite, path)]
    identities = distinct(keys, path)
    if not identities or int(root.get("tests", "-1")) != len(identities):
        raise ValueError(f"empty or incomplete JUnit report: {path}")
    return identities


def timestamp(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def bounds(entry: dict) -> tuple[datetime, datetime]:
    if (entry.get("status"), entry.get("conclusion")) != ("completed", "success"):
        raise ValueError(f"unsuccessful or incomplete job/step: {entry.get('name')}")
    start, end = timestamp(entry["started_at"]), timestamp(entry["completed_at"])
    zoned = start.tzinfo and end.tzinfo
    if not zoned or end < start:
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


def build_metadata(meta: Path, attempt: int) -> tuple[str, int]:
    """The builder's execution identity and the archive size in bytes."""
    identity = (meta / "identity.txt").read_text()
    if not identity.strip() or not identity.splitlines()[0].endswith(f"/{attempt}"):
        raise ValueError("missing or mismatched build attempt identity")
    size = int((meta / "archive.bytes").read_text())
    if size <= 0:
        raise ValueError("invalid archive size")
    return identity, size


def arm_tests(directory: Path, identity: str) -> set[tuple[str, str]]:
    if (directory / "identity.txt").read_text() != identity:
        raise ValueError(f"execution identity differs: {directory.name}")
    return test_ids(directory / "junit.xml")


def shard_counts(root: Path, attempt: int, identity: str) -> list[int]:
    """Passing tests per shard, equal in both arms and disjoint across shards."""
    seen = set()
    counts = []
    for part in PARTS:
        direct = arm_tests(root / f"archive-baseline-{part}-{attempt}", identity)
        reused = arm_tests(root / f"archive-candidate-{part}-{attempt}", identity)
        if direct != reused:
            raise ValueError(f"test population differs in shard {part}")
        if seen & direct:
            raise ValueError(f"duplicate test across shards: {part}")
        seen |= direct
        counts.append(len(direct))
    return counts


def shard_jobs(jobs: list[dict], arm: str) -> list[dict]:
    return [find_unique(jobs, f"{arm} shard {part}") for part in PARTS]


def step_rows(baseline: list[dict], builder: dict, archived: list[dict]) -> list[str]:
    steps = [(f"Baseline {part}: compile and run", job, "Compile and run baseline shard")
             for part, job in enumerate(baseline, 1)]
    steps += [("Build and package", builder, "Build and package archive"),
              ("Archive upload", builder, "Upload nextest archive")]
    for part, job in enumerate(archived, 1):
        steps += [(f"Archive {part}: download", job, "Download nextest archive"),
                  (f"Archive {part}: verify", job, "Verify archive and execution identity"),
                  (f"Archive {part}: extract and run", job, "Extract and run archived shard")]
    return [f"| {label} | {step_seconds(job, step):.1f} |" for label, job, step in steps]


def compare(root: Path, attempt: int) -> str:
    identity, size = build_metadata(root / f"archive-build-meta-{attempt}", attempt)
    counts = shard_counts(root, attempt, identity)

    jobs = json.loads((root / "jobs.json").read_text())["jobs"]
    baseline_jobs = shard_jobs(jobs, "Baseline")
    builder = find_unique(jobs, "Archive build")
    archived_jobs = shard_jobs(jobs, "Archive")
    build_end = bounds(builder)[1]
    if any(bounds(job)[0] < build_end for job in archived_jobs):
        raise ValueError("archive shard started before the producer completed")

    direct_span, direct_sum = arm_cost(baseline_jobs)
    archive_span, archive_sum = arm_cost([builder, *archived_jobs])
    lines = [
        "## Nextest archive experiment",
        "",
        f"Identical passing tests: {sum(counts)} "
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
        *step_rows(baseline_jobs, builder, archived_jobs),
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
