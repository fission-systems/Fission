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
EXECUTED = {"success", "failure", "timed_out"}
MATCHES = {"proxy_match_pass", "proxy_match_counterexample"}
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
    if None in (start, end):
        return None
    return (end - start).total_seconds() if end >= start else None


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


def own_repository(run, repo):
    return same_repo(run.get("repository"), repo) and same_repo(run.get("head_repository"), repo)


def gate_workflow(run, _repo):
    return run.get("path") == WORKFLOW and type(run.get("workflow_id")) is int


def first_attempt(run, _repo):
    return type(run.get("run_attempt")) is int and run["run_attempt"] == 1


def completed(run, _repo):
    return run.get("status") == "completed"


def has_pr(run, _repo):
    return pr_number(run) is not None


def has_tree(run, _repo):
    return oid(run.get("head_sha")) and oid(run.get("head_tree"))


def has_jobs(run, _repo=None):
    return isinstance(run.get("jobs"), list)


def has_timing(run, _repo):
    created, updated = stamp(run.get("created_at")), stamp(run.get("updated_at"))
    return None not in (created, updated) and created <= updated


# The first check that fails names the reason.
RUN_CHECKS = (
    ("repository_unverified", own_repository),
    ("workflow_unverified", gate_workflow),
    ("rerun_or_unknown_attempt", first_attempt),
    ("run_incomplete", completed),
    ("pr_association_unknown", has_pr),
    ("head_tree_unavailable", has_tree),
    ("jobs_unavailable", has_jobs),
    ("run_timing_unavailable", has_timing),
)


def run_reason(run, repo, need_jobs=True):
    ignored = None if need_jobs else "jobs_unavailable"
    return next((reason for reason, check in RUN_CHECKS
                 if reason != ignored and not check(run, repo)), None)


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


def strings(values):
    """A non-empty list of strings."""
    return isinstance(values, list) and bool(values) and all(isinstance(x, str) for x in values)


def signature(job):
    labels, steps = job.get("labels"), job.get("steps")
    if not strings(labels) or not isinstance(steps, list):
        return None
    names = [step.get("name") for step in steps]
    if not strings(names) or "" in names:
        return None
    return (tuple(sorted(labels)), tuple(names))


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


def within(job, run):
    return (stamp(run["created_at"]) <= stamp(job["started_at"])
            and stamp(job["completed_at"]) <= stamp(run["updated_at"]))


def verified_timing(job, run):
    return duration(job) is not None and within(job, run)


def unobserved(job, target):
    """Why a merge-group job does not count as an observed execution, or None."""
    if job.get("status") != "completed" or job.get("conclusion") not in EXECUTED:
        return "not_observed_execution"
    return None if verified_timing(job, target) else "invalid_job_timing"


def prior_problem(prior, repo):
    if prior is None:
        return "no_prior_tree_match"
    if not has_jobs(prior):
        return "prior_jobs_unavailable"
    return None if valid_prior(prior, repo) else "prior_run_not_successful"


def job_problem(job, old, prior):
    if old is None or not passing(old):
        return "prior_job_not_successful"
    if not verified_timing(old, prior):
        return "prior_job_timing_unverified"
    shape = signature(job)
    if shape is None or shape != signature(old):
        return "job_shape_mismatch"
    return None


def outcome(job):
    return "proxy_match_pass" if passing(job) else "proxy_match_counterexample"


def run_fields(target, prior):
    prior = prior or {}
    return {
        "merge_run_id": target["id"], "prior_run_id": prior.get("id"),
        "pr_number": pr_number(target),
        "merge_reported_sha": target["head_sha"],
        "prior_reported_sha": prior.get("head_sha"),
        "reported_tree": target["head_tree"],
        "reuse_authorized": False,
    }


def compare_run(target, sources, repo):
    """Rows for the observed jobs of one merge-group run, and why others were skipped."""
    # Use only the newest comparable completed PR run, even if it failed.
    # Never cherry-pick an older passing run over a newer observed failure.
    prior = next(iter(prior_candidates(target, sources, repo)), None)
    problem = prior_problem(prior, repo)
    old_jobs = {} if problem else unique_jobs(prior)
    unique = unique_jobs(target)
    shared = run_fields(target, prior)
    rows, skipped = [], []
    for job in target["jobs"]:
        name = job.get("name")
        if name in CONTROL:
            continue
        reason = unobserved(job, target)
        if reason:
            skipped.append(reason)
            continue
        old = old_jobs.get(name)
        decision = "ambiguous_job_name"
        if name in unique:
            decision = problem or job_problem(job, old, prior) or outcome(job)
        rows.append(shared | {
            "merge_job_id": job.get("id"), "prior_job_id": (old or {}).get("id"),
            "job": name, "decision": decision,
            "actual_conclusion": job.get("conclusion"),
            "observed_seconds": duration(job),
        })
    return rows, skipped


def checked_runs(raw):
    if raw.get("schema_version") != 1:
        raise ValueError("unsupported snapshot schema")
    ids = [run["id"] for run in raw["runs"]]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate run IDs")
    return raw["runs"]


def analyze(raw):
    repo = raw["repo"]
    runs = checked_runs(raw)
    sources = [r for r in runs if r.get("event") == "pull_request"]
    targets = [r for r in runs if r.get("event") == "merge_group"]
    exclusions, decisions = Counter(), Counter()
    rows = []
    for target in targets:
        reason = run_reason(target, repo)
        if reason:
            exclusions[reason] += 1
            continue
        observed, skipped = compare_run(target, sources, repo)
        rows += observed
        decisions.update(skipped)
        decisions.update(row["decision"] for row in observed)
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
        "observed_job_seconds": sum((r["observed_seconds"] for r in rows), 0.0),
        "proxy_matched_job_seconds": sum(
            (r["observed_seconds"] for r in rows if r["decision"] in MATCHES), 0.0),
        "rows": rows,
    }


def pick(source, keys):
    return {key: source.get(key) for key in keys}


def listed_run(source):
    run = pick(source, (
        "id", "event", "workflow_id", "path", "run_attempt", "status",
        "conclusion", "head_sha", "head_branch", "created_at", "updated_at",
    ))
    run["repository"] = (source.get("repository") or {}).get("full_name")
    run["head_repository"] = (source.get("head_repository") or {}).get("full_name")
    run["pull_requests"] = [p.get("number") for p in source.get("pull_requests") or []]
    return run | {"head_tree": None, "jobs": None}


def worth_lookup(run, repo):
    return all(check(run, repo) for check in (completed, first_attempt, own_repository, has_pr)) \
        and oid(run["head_sha"])


def job_record(job):
    steps = [pick(step, ("name", "status", "conclusion")) for step in job.get("steps") or []]
    return pick(job, ("id", "name", "status", "conclusion", "started_at",
                      "completed_at", "labels")) | {"steps": steps}


def look_up(gh, run):
    """Fill in the tree and jobs. A failed call leaves what is missing as None."""
    commit = gh.rest(f"repos/{gh.repo}/git/commits/{run['head_sha']}")
    if commit.get("sha") == run["head_sha"]:
        run["head_tree"] = (commit.get("tree") or {}).get("sha")
    # Use the specific attempt, never the mutable latest-job view.
    data = gh.rest(f"repos/{gh.repo}/actions/runs/{run['id']}/attempts/1/jobs?per_page=100")
    if data["total_count"] == len(data["jobs"]):
        run["jobs"] = [job_record(job) for job in data["jobs"]]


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
        runs += [listed_run(source) for source in listed]
    for run in runs:
        if not worth_lookup(run, gh.repo):
            continue
        try:
            look_up(gh, run)
        except subprocess.CalledProcessError:
            collection["lookup_errors"] += 1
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
