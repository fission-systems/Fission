#!/usr/bin/env python3
"""Where is this release, and what does the maintainer do next? Read-only.

    release_flow.py status --tag vX.Y.Z [--repo OWNER/NAME] [--json]
    release_flow.py self-test

The release is a chain of workflows with maintainer steps between them
(docs/CI_RELEASE_GATES.md, "Release process"): dispatch Prepare Release PR, fill the
`TODO(release)` blocks, start CI on the PR, merge it, wait for the Fast Gate push run on the
merge commit, dispatch Heavy, dispatch Release Tag. Which one is next depends on state that
lives in five places (the PR, the notes, two workflows' runs on one exact SHA, the tag), and
`release-tag.yml` refuses a wrong order only after the maintainer has dispatched it.

This reads that state with `gh api` GET requests, applies the same rules `release-tag.yml`
applies (L0 is a successful `ci.yml` push run on main at the SHA, L1 a successful
`ci-heavy.yml` schedule or dispatch run at it, the SHA is the merge commit of the PR from
`release/<tag>`), and prints the stage and the one command to run next. It never dispatches
a workflow, tags, merges or publishes: those stay the maintainer's decision (`xtask`'s
`release` family is read-only by design).

Exit status: 0, or 1 when the next step is "stop" (a gate failed, or the order cannot be
completed without the maintainer deciding something).

Standard library only; needs the `gh` CLI, authenticated.
"""
import argparse
import base64
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from typing import Callable, Optional

DEFAULT_REPO = "fission-systems/Fission"
TODO_MARKER = "TODO(release)"
OK_CONCLUSIONS = {"success", "skipped", "neutral"}
BAD_CONCLUSIONS = {"failure", "cancelled", "timed_out", "action_required", "startup_failure"}
SEMVER = re.compile(r"v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[\da-zA-Z-]+(\.[\da-zA-Z-]+)*)?")

Api = Callable[..., object]


@dataclass
class Pr:
    number: int
    state: str
    merged: bool
    head_sha: str
    merge_sha: str
    merged_at: str


@dataclass
class Facts:
    tag: str
    pr: Optional[Pr] = None
    notes_todos: Optional[int] = None  # None: no notes file where it was looked for
    pr_checks: str = "none"  # none | running | failure | success
    main_sha: str = ""
    l0: str = "none"
    l1: str = "none"
    tag_run: str = "none"
    tag_exists: bool = False
    release: Optional[str] = None  # None | draft | public
    downstream: str = "none"


@dataclass
class Step:
    code: str
    kind: str  # dispatch | manual | wait | stop | done
    text: str
    command: Optional[str] = None


# --- reading state ---------------------------------------------------------------------------


def gh_api(path, **params):
    """GET `path` with `gh api`; None when the answer is 404."""
    args = ["gh", "api", "-X", "GET", path]
    for key, value in params.items():
        args += ["-f", f"{key}={value}"]
    done = subprocess.run(args, capture_output=True, text=True)
    if done.returncode == 0:
        return json.loads(done.stdout or "null")
    if "404" in done.stderr or "Not Found" in done.stderr:
        return None
    raise SystemExit(f"gh api {path}: {done.stderr.strip() or done.stdout.strip()}")


def run_state(runs):
    """success | running | failure | none, for a list of workflow runs."""
    if any(r.get("status") == "completed" and r.get("conclusion") == "success" for r in runs):
        return "success"
    if any(r.get("status") != "completed" for r in runs):
        return "running"
    return "failure" if runs else "none"


def check_state(check_runs):
    """success | running | failure | none, for a commit's check runs."""
    if not check_runs:
        return "none"
    if any(c.get("conclusion") in BAD_CONCLUSIONS for c in check_runs):
        return "failure"
    if any(c.get("status") != "completed" for c in check_runs):
        return "running"
    return "success" if all(c.get("conclusion") in OK_CONCLUSIONS for c in check_runs) else "failure"


def find_pr(api, repo, tag):
    owner = repo.split("/")[0]
    prs = api(f"repos/{repo}/pulls", state="all", head=f"{owner}:release/{tag}", per_page=5) or []
    if not prs:
        return None
    pr = prs[0]
    return Pr(
        pr["number"], pr["state"], bool(pr.get("merged_at")), pr["head"]["sha"],
        pr.get("merge_commit_sha") or "", pr.get("merged_at") or "",
    )


def count_todos(api, repo, tag, ref):
    """TODO(release) markers in the notes at `ref`; None if the notes are absent."""
    entry = api(f"repos/{repo}/contents/docs/changelog/{tag}.md", ref=ref)
    if not entry:
        return None
    return base64.b64decode(entry["content"]).decode("utf-8").count(TODO_MARKER)


def workflow_runs(api, repo, workflow, **params):
    data = api(f"repos/{repo}/actions/workflows/{workflow}/runs", per_page=100, **params) or {}
    return data.get("workflow_runs", [])


def gate_states(api, repo, sha):
    """L0 and L1 exactly as release-tag.yml reads them."""
    l0 = [r for r in workflow_runs(api, repo, "ci.yml", head_sha=sha, branch="main") if r["event"] == "push"]
    l1 = [r for r in workflow_runs(api, repo, "ci-heavy.yml", head_sha=sha) if r["event"] in ("schedule", "workflow_dispatch")]
    return run_state(l0), run_state(l1)


def release_entry(api, repo, tag):
    entries = api(f"repos/{repo}/releases", per_page=50) or []
    return next((e for e in entries if e["tag_name"] == tag), None)


def runs_since(runs, moment):
    return [r for r in runs if r["created_at"] >= moment] if moment else runs


def collect_publication(api, repo, tag, facts):
    facts.tag_exists = api(f"repos/{repo}/git/ref/tags/{tag}") is not None
    entry = release_entry(api, repo, tag)
    facts.release = None if not entry else ("draft" if entry["draft"] else "public")
    if facts.pr and facts.pr.merged:
        tag_runs = workflow_runs(api, repo, "release-tag.yml")
        facts.tag_run = run_state(runs_since(tag_runs, facts.pr.merged_at))
    if facts.release == "public":
        published = entry.get("published_at") or ""
        facts.downstream = run_state(runs_since(workflow_runs(api, repo, "release-downstream.yml"), published))


def collect_pr_side(api, repo, facts):
    pr = facts.pr
    head = api(f"repos/{repo}/commits/{pr.head_sha}/check-runs", per_page=100) or {}
    facts.pr_checks = check_state(head.get("check_runs", []))
    facts.notes_todos = count_todos(api, repo, facts.tag, pr.head_sha)


def collect_merge_side(api, repo, facts):
    sha = facts.pr.merge_sha
    facts.main_sha = (api(f"repos/{repo}/commits/main") or {}).get("sha", "")
    facts.l0, facts.l1 = gate_states(api, repo, sha)
    facts.notes_todos = count_todos(api, repo, facts.tag, sha)


def is_open(pr):
    return pr is not None and pr.state == "open" and not pr.merged


def collect(api, repo, tag):
    facts = Facts(tag=tag, pr=find_pr(api, repo, tag))
    if is_open(facts.pr):
        collect_pr_side(api, repo, facts)
    elif facts.pr and facts.pr.merged:
        collect_merge_side(api, repo, facts)
    collect_publication(api, repo, tag, facts)
    return facts


# --- deciding --------------------------------------------------------------------------------


def workflow_command(name, **inputs):
    flags = "".join(f" -f {key}={value}" for key, value in inputs.items())
    return f'gh workflow run "{name}" --ref main{flags}'


def rule_done(f):
    if f.release != "public":
        return None
    tail = {
        "success": "Release downstream finished.",
        "running": "Release downstream is running.",
        "failure": "Release downstream failed: retry the failed target alone (docs/RELEASE_DOWNSTREAM.md).",
        "none": "Release downstream has not run yet.",
    }[f.downstream]
    return Step("published", "done", f"{f.tag} is published. {tail}")


def rule_publication(f):
    if not (f.tag_exists or f.release == "draft"):
        return None
    if f.tag_run == "failure":
        cmd = workflow_command("Release Tag (CI green)", ref=f.pr.merge_sha if f.pr else "<merge-sha>")
        return Step("retry-publication", "manual", "The tag workflow failed after the tag or draft appeared; retry with the same SHA.", cmd)
    return Step("publishing", "wait", "The tag exists or a draft is staged: the Release Tag workflow is publishing.")


def rule_prepare(f):
    if f.pr is not None:
        return None
    return Step("prepare", "dispatch", "No Release PR yet: open it.", workflow_command("Prepare Release PR", version=f.tag))


def rule_pr_closed(f):
    if f.pr.merged or f.pr.state == "open":
        return None
    return Step("pr-closed", "stop", f"PR #{f.pr.number} was closed without merging; re-run Prepare Release PR.", workflow_command("Prepare Release PR", version=f.tag))


def rule_notes(f):
    if f.pr.merged:
        return None
    if f.notes_todos is None:
        return Step("notes-missing", "stop", f"docs/changelog/{f.tag}.md is not on the PR branch; re-run Prepare Release PR.", workflow_command("Prepare Release PR", version=f.tag))
    if f.notes_todos:
        return Step("fill-notes", "manual", f"Fill {f.notes_todos} {TODO_MARKER} block(s) in docs/changelog/{f.tag}.md on PR #{f.pr.number} (the benchmark table; known limitations if none are labelled).")
    return None


def rule_pr_checks(f):
    if f.pr.merged:
        return None
    return {
        "none": Step("start-ci", "manual", f"No checks on PR #{f.pr.number}: GitHub starts none for a PR made with GITHUB_TOKEN. Open the PR from the run's prefilled link, or close and reopen it once."),
        "running": Step("ci-running", "wait", f"Checks on PR #{f.pr.number} are running."),
        "failure": Step("ci-failed", "stop", f"A check on PR #{f.pr.number} failed; fix it before merging."),
        "success": Step("merge", "manual", f"Merge PR #{f.pr.number} through the merge queue (this tool never merges)."),
    }[f.pr_checks]


def rule_gate(f, name, state):
    messages = {
        "running": Step(f"{name}-running", "wait", f"{name.upper()} is running on {f.pr.merge_sha[:9]}."),
        "failure": Step(f"{name}-failed", "stop", f"{name.upper()} failed on {f.pr.merge_sha[:9]}; the tag workflow will refuse this SHA."),
    }
    return messages.get(state)


def rule_l0(f):
    if f.l0 == "success":
        return None
    return rule_gate(f, "l0", f.l0) or Step("l0-pending", "wait", f"No successful Fast Gate push run on {f.pr.merge_sha[:9]} yet; it starts when the merge lands on main.")


def rule_l1(f):
    if f.l1 == "success":
        return None
    gate = rule_gate(f, "l1", f.l1)
    if gate:
        return gate
    if f.main_sha and f.main_sha != f.pr.merge_sha:
        return Step("heavy-moved", "stop", f"Main moved past the merge commit ({f.main_sha[:9]}): Heavy can only be dispatched on main's head, and the tag needs it on {f.pr.merge_sha[:9]}. Decide how to proceed (docs/CI_RELEASE_GATES.md).")
    return Step("heavy", "dispatch", f"Fast Gate passed on {f.pr.merge_sha[:9]}; run Heavy on it.", workflow_command("CI Heavy Validation"))


def rule_tag(f):
    if f.tag_run == "running":
        return Step("tag-running", "wait", "The Release Tag workflow is running.")
    if f.notes_todos:
        return Step("notes-todo-after-merge", "stop", f"The merged notes still have {f.notes_todos} {TODO_MARKER} block(s); the tag workflow refuses them.")
    return Step("tag", "dispatch", f"L0 and L1 passed on {f.pr.merge_sha[:9]}; dispatch the tag.", workflow_command("Release Tag (CI green)", ref=f.pr.merge_sha))


RULES = (rule_done, rule_publication, rule_prepare, rule_pr_closed, rule_notes, rule_pr_checks, rule_l0, rule_l1, rule_tag)


def decide(facts):
    for rule in RULES:
        step = rule(facts)
        if step:
            return step
    raise AssertionError("no rule applied")


# --- output ----------------------------------------------------------------------------------


def describe(facts):
    pr = facts.pr
    pr_line = "none" if not pr else f"#{pr.number} {'merged ' + pr.merge_sha[:9] if pr.merged else pr.state}"
    notes = "n/a" if facts.notes_todos is None else f"{facts.notes_todos} {TODO_MARKER} block(s)"
    rows = [
        ("Release PR", pr_line), ("Notes", notes), ("PR checks", facts.pr_checks),
        ("L0 Fast Gate", facts.l0), ("L1 Heavy", facts.l1), ("Tag workflow", facts.tag_run),
        ("Tag", "exists" if facts.tag_exists else "no"), ("GitHub release", facts.release or "none"),
        ("Downstream", facts.downstream),
    ]
    return "\n".join(f"  {label:<15}{value}" for label, value in rows)


def render(facts, step):
    lines = [f"release {facts.tag}", describe(facts), "", f"next [{step.kind}] {step.text}"]
    if step.command:
        lines += ["", f"  {step.command}"]
    return "\n".join(lines)


def status(args, api=gh_api):
    if not SEMVER.fullmatch(args.tag):
        raise SystemExit(f"{args.tag!r} is not a vX.Y.Z tag")
    facts = collect(api, args.repo, args.tag)
    step = decide(facts)
    if args.json:
        print(json.dumps({"facts": asdict(facts), "next": asdict(step)}, indent=2))
    else:
        print(render(facts, step))
    return 1 if step.kind == "stop" else 0


def run_self_test():
    import unittest

    sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
    import test_release_flow

    suite = unittest.defaultTestLoader.loadTestsFromModule(test_release_flow)
    return 0 if unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful() else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("status")
    s.add_argument("--tag", required=True)
    s.add_argument("--repo", default=DEFAULT_REPO)
    s.add_argument("--json", action="store_true")
    sub.add_parser("self-test")
    args = parser.parse_args(argv)
    return run_self_test() if args.command == "self-test" else status(args)


if __name__ == "__main__":
    sys.exit(main())
