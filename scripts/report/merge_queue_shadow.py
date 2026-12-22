#!/usr/bin/env python3
"""Observe merge-queue evidence overlap without changing any required check.

GitHub run head SHA/tree is a source proxy, not proof of the actual checkout,
execution environment or complete gate inputs. No result authorizes reuse.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dev_metrics import GitHub, REPO, iso

WORKFLOW = ".github/workflows/ci.yml"
SHA = re.compile(r"[0-9a-f]{40}")
QUEUE = re.compile(r"gh-readonly-queue/main/pr-([1-9][0-9]*)-[0-9a-f]+")
CONTROL = {"Detect changes", "CI Summary"}
LIMIT = 50


def stamp(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo is not None else None
    except (AttributeError, TypeError, ValueError):
        return None


def oid(value):
    return isinstance(value, str) and SHA.fullmatch(value) is not None


def duration(job):
    start, end = stamp(job.get("started_at")), stamp(job.get("completed_at"))
    if start is None or end is None or end < start:
        return None
    return (end - start).total_seconds()


def pr_number(run):
    numbers = run.get("pull_requests")
    if not isinstance(numbers, list):
        return None
    if run.get("event") == "pull_request":
        return numbers[0] if len(numbers) == 1 and type(numbers[0]) is int and numbers[0] > 0 else None
    match = QUEUE.fullmatch(run.get("head_branch") or "")
    if not match:
        return None
    number = int(match.group(1))
    return number if numbers in ([], [number]) else None


def same_repo(name, repo):
    """GitHub repository names are case-insensitive; the API returns the canonical case."""
    return isinstance(name, str) and name.lower() == repo.lower()


def run_reason(run, repo, need_jobs=True):
    if not same_repo(run.get("repository"), repo) or not same_repo(run.get("head_repository"), repo):
        return "repository_unverified"
    if run.get("path") != WORKFLOW or type(run.get("workflow_id")) is not int:
        return "workflow_unverified"
    if type(run.get("run_attempt")) is not int or run["run_attempt"] != 1:
        return "rerun_or_unknown_attempt"
    if run.get("status") != "completed":
        return "run_incomplete"
    if pr_number(run) is None:
        return "pr_association_unknown"
    if not oid(run.get("head_sha")) or not oid(run.get("head_tree")):
        return "head_tree_unavailable"
    if need_jobs and not isinstance(run.get("jobs"), list):
        return "jobs_unavailable"
    created, updated = stamp(run.get("created_at")), stamp(run.get("updated_at"))
    if created is None or updated is None or updated < created:
        return "run_timing_unavailable"
    return None


def unique_jobs(run):
    counts = Counter(j.get("name") for j in run["jobs"])
    return {j["name"]: j for j in run["jobs"]
            if isinstance(j.get("name"), str) and counts[j["name"]] == 1}


def passing(job):
    return job.get("status") == "completed" and job.get("conclusion") == "success"


def valid_prior(run, repo):
    if run_reason(run, repo) or run.get("conclusion") != "success":
        return False
    jobs = unique_jobs(run)
    return all(name in jobs and passing(jobs[name]) for name in CONTROL)


def signature(job):
    labels, steps = job.get("labels"), job.get("steps")
    if not isinstance(labels, list) or not labels or not all(isinstance(x, str) for x in labels):
        return None
    if not isinstance(steps, list) or not steps:
        return None
    names = tuple(step.get("name") for step in steps)
    if not all(isinstance(x, str) and x for x in names):
        return None
    return (tuple(sorted(labels)), names)


def prior_candidates(target, sources, repo):
    """Comparable earlier runs, newest first. One whose jobs could not be read
    stays in the list, so it hides an older pass instead of yielding to it."""
    created = stamp(target["created_at"])
    return sorted(
        (p for p in sources if not run_reason(p, repo, need_jobs=False)
         and p["id"] != target["id"]
         and p["workflow_id"] == target["workflow_id"]
         and pr_number(p) == pr_number(target)
         and p["head_tree"] == target["head_tree"]
         and stamp(p["created_at"]) <= stamp(p["updated_at"]) <= created),
        key=lambda p: (stamp(p["updated_at"]), p["id"]), reverse=True,
    )


def analyze(raw):
    repo = raw["repo"]
    if raw.get("schema_version") != 1:
        raise ValueError("unsupported snapshot schema")
    runs = raw["runs"]
    ids = [run["id"] for run in runs]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate run IDs")
    sources = [r for r in runs if r.get("event") == "pull_request"]
    targets = [r for r in runs if r.get("event") == "merge_group"]
    exclusions = Counter()
    decisions = Counter()
    rows = []
    observed_seconds = 0.0
    matched_seconds = 0.0
    for target in targets:
        reason = run_reason(target, repo)
        if reason:
            exclusions[reason] += 1
            continue
        candidates = prior_candidates(target, sources, repo)
        # Use only the newest comparable completed PR run, even if it failed.
        # Never cherry-pick an older passing run over a newer observed failure.
        prior = candidates[0] if candidates else None
        prior_passed = prior is not None and valid_prior(prior, repo)
        old_jobs = unique_jobs(prior) if prior_passed else {}
        jobs = unique_jobs(target)
        for job in target["jobs"]:
            name = job.get("name")
            if name in CONTROL:
                continue
            if job.get("status") != "completed" or job.get("conclusion") not in {
                "success", "failure", "timed_out",
            }:
                decisions["not_observed_execution"] += 1
                continue
            seconds = duration(job)
            if (seconds is None
                    or stamp(job["started_at"]) < stamp(target["created_at"])
                    or stamp(job["completed_at"]) > stamp(target["updated_at"])):
                decisions["invalid_job_timing"] += 1
                continue
            observed_seconds += seconds
            old = old_jobs.get(name)
            job_id = job.get("id")
            decision = "no_prior_tree_match"
            if name not in jobs:
                decision = "ambiguous_job_name"
            elif prior is not None:
                if not isinstance(prior.get("jobs"), list):
                    decision = "prior_jobs_unavailable"
                elif not prior_passed:
                    decision = "prior_run_not_successful"
                elif old is None or not passing(old):
                    decision = "prior_job_not_successful"
                elif (duration(old) is None
                      or stamp(old["started_at"]) < stamp(prior["created_at"])
                      or stamp(old["completed_at"]) > stamp(prior["updated_at"])):
                    decision = "prior_job_timing_unverified"
                elif signature(job) is None or signature(job) != signature(old):
                    decision = "job_shape_mismatch"
                else:
                    decision = ("proxy_match_pass" if passing(job)
                                else "proxy_match_counterexample")
                    matched_seconds += seconds
            decisions[decision] += 1
            rows.append({
                "merge_run_id": target["id"], "merge_job_id": job_id,
                "prior_run_id": prior["id"] if prior else None,
                "prior_job_id": old.get("id") if old else None,
                "pr_number": pr_number(target),
                "merge_reported_sha": target["head_sha"],
                "prior_reported_sha": prior["head_sha"] if prior else None,
                "reported_tree": target["head_tree"],
                "job": name, "decision": decision,
                "actual_conclusion": job.get("conclusion"),
                "observed_seconds": seconds,
                "reuse_authorized": False,
            })
    return {
        "schema_version": 1,
        "mode": "shadow_only",
        "safe_reuse_authorized": 0,
        "collection": raw.get("collection", {}),
        "pr_runs_sampled": len(sources),
        "merge_runs_sampled": len(targets),
        "excluded_merge_runs": dict(exclusions),
        "observed_jobs": len(rows),
        "decisions": dict(decisions),
        "observed_job_seconds": observed_seconds,
        "proxy_matched_job_seconds": matched_seconds,
        "rows": rows,
    }


def collect(gh, days):
    end = datetime.now(timezone.utc).replace(microsecond=0)
    start = end - timedelta(days=days)
    runs = []
    collection = {"since": iso(start), "until": iso(end), "limit_per_event": LIMIT,
                  "events": {}, "lookup_errors": 0}
    for event in ("pull_request", "merge_group"):
        data = gh.rest(
            f"repos/{gh.repo}/actions/workflows/ci.yml/runs"
            f"?event={event}&created={iso(start)}..{iso(end)}&per_page={LIMIT}"
        )
        listed = data["workflow_runs"]
        collection["events"][event] = {
            "api_total": data["total_count"], "sampled": len(listed),
            "truncated": data["total_count"] > len(listed),
        }
        for source in listed:
            run = {key: source.get(key) for key in (
                "id", "event", "workflow_id", "path", "run_attempt", "status",
                "conclusion", "head_sha", "head_branch", "created_at", "updated_at",
            )}
            run["repository"] = (source.get("repository") or {}).get("full_name")
            run["head_repository"] = (source.get("head_repository") or {}).get("full_name")
            run["pull_requests"] = [p.get("number") for p in source.get("pull_requests") or []]
            run.update(head_tree=None, jobs=None)
            if (run["status"] == "completed" and run["run_attempt"] == 1
                    and same_repo(run["repository"], gh.repo) and same_repo(run["head_repository"], gh.repo)
                    and oid(run["head_sha"]) and pr_number(run) is not None):
                try:
                    commit = gh.rest(f"repos/{gh.repo}/git/commits/{run['head_sha']}")
                    if commit.get("sha") == run["head_sha"]:
                        run["head_tree"] = (commit.get("tree") or {}).get("sha")
                    # Use the specific attempt, never the mutable latest-job view.
                    data = gh.rest(f"repos/{gh.repo}/actions/runs/{run['id']}/attempts/1/jobs?per_page=100")
                    if data["total_count"] == len(data["jobs"]):
                        run["jobs"] = [
                            {key: job.get(key) for key in (
                                "id", "name", "status", "conclusion", "started_at",
                                "completed_at", "labels",
                            )} | {"steps": [
                                {key: step.get(key) for key in ("name", "status", "conclusion")}
                                for step in job.get("steps") or []
                            ]}
                            for job in data["jobs"]
                        ]
                except subprocess.CalledProcessError:
                    collection["lookup_errors"] += 1
            runs.append(run)
    collection["api_calls"] = gh.calls
    return {"schema_version": 1, "repo": gh.repo, "collection": collection, "runs": runs}


def render(report):
    d = report["decisions"]
    matches = d.get("proxy_match_pass", 0) + d.get("proxy_match_counterexample", 0)
    lines = [
        "## Merge queue evidence shadow report",
        "",
        "**No reuse is authorized. All real gates still execute.**",
        "",
        f"- PR / merge runs sampled: {report['pr_runs_sampled']} / {report['merge_runs_sampled']}",
        f"- Merge runs excluded: {sum(report['excluded_merge_runs'].values())}",
        f"- Observed non-control jobs: {report['observed_jobs']}",
        f"- Reported-tree and job-shape matches: {matches}",
        f"- Matches with actual passing result: {d.get('proxy_match_pass', 0)}",
        f"- Matches with actual failed/timed-out result: {d.get('proxy_match_counterexample', 0)}",
        f"- Matched observed job minutes: {report['proxy_matched_job_seconds'] / 60:.1f}",
        "- Authorized reuse: 0",
        "",
        "### Decision counts",
        "",
        "| Decision | Count |",
        "|---|---:|",
    ]
    lines.extend(f"| {key} | {value} |" for key, value in sorted(d.items()))
    lines += [
        "",
        "A match is only a source proxy, not validated gate input identity. The API",
        "head SHA may differ from the PR merge checkout. Job names, runner labels and",
        "step names cannot establish test population, dependencies, environment,",
        "external inputs or trusted execution provenance. The matched job minutes",
        "are observed occupancy, not saved runner minutes or critical-path savings.",
        "The sample is capped, includes advisory jobs and excludes control jobs.",
        "Unobserved runs/jobs are not evidence of eligibility.",
        "",
        "Collection metadata:",
        "",
        "```json",
        json.dumps(report["collection"], indent=2, sort_keys=True),
        "```",
    ]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=REPO)
    parser.add_argument("--days", type=int, default=7, choices=range(1, 8))
    parser.add_argument("--raw-in", type=Path)
    parser.add_argument("--raw-out", type=Path)
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    raw = json.loads(args.raw_in.read_text()) if args.raw_in else collect(GitHub(args.repo), args.days)
    report = analyze(raw)
    if args.raw_out:
        args.raw_out.write_text(json.dumps(raw, indent=2, sort_keys=True) + "\n")
    if args.json_out:
        args.json_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(render(report), end="")


if __name__ == "__main__":
    main()
