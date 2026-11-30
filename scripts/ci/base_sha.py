#!/usr/bin/env python3
"""The commit base-vs-head compares the checkout against.

On a pull request the checkout is `refs/pull/N/merge`: the PR merged into the
base branch's *current* tip. Its first parent is that tip, and that is the
only base whose difference from HEAD is the PR's own change.

`pull_request.base.sha` is not that. It is the tip of the base branch when the
PR was opened or last retargeted, so every commit main gained since is in the
merge ref (the head) and not in the base. The comparison then credits the PR
with main's own drift: on 2026-11-30 a PR byte-identical on 15 fixtures showed
99 of 3,252 rows changed against a merge-base 120 commits behind main.

A queue entry (`merge_group`) is a commit built on the commit before it, so
its first parent is the right base there for the same reason.

Prints the SHA on stdout. With `--github-env`, also exports it as `BASE_SHA`.
Fails, instead of falling back to a stale base, when HEAD has no parent.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path


class NoBase(Exception):
    pass


def first_parent(repo: Path, rev: str = "HEAD") -> str:
    """`rev`'s first parent, or NoBase for a root commit."""
    run = subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "--quiet", f"{rev}^1^{{commit}}"],
                         capture_output=True, text=True)
    sha = run.stdout.strip()
    if run.returncode != 0 or not sha:
        raise NoBase(f"{rev} has no first parent: there is no base to compare against")
    return sha


def describe(repo: Path, base: str, declared: str | None) -> str:
    """One line for the job summary: which base, and how it relates to the
    base the event declared."""
    line = f"Base: `{base}` (first parent of the checked-out merge commit: the base branch tip it was built on)"
    if declared and declared != base:
        behind = subprocess.run(["git", "-C", str(repo), "rev-list", "--count", f"{declared}..{base}"],
                                capture_output=True, text=True)
        count = f", {behind.stdout.strip()} commits ahead of it" if behind.returncode == 0 else ""
        line += (f". The event's declared base `{declared}` is the PR's merge-base and is not used"
                 f"{count}: comparing against it would credit the PR with the base branch's own changes")
    return line


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path("."))
    parser.add_argument("--declared", default=os.environ.get("DECLARED_BASE_SHA"),
                        help="the base the event reports, named in the summary only")
    parser.add_argument("--github-env", action="store_true", help="export BASE_SHA to later steps")
    args = parser.parse_args()
    try:
        base = first_parent(args.repo)
    except NoBase as err:
        print(f"::error::{err}", file=sys.stderr)
        return 1
    note = describe(args.repo, base, args.declared or None)
    print(note)
    if args.github_env and os.environ.get("GITHUB_ENV"):
        with open(os.environ["GITHUB_ENV"], "a") as out:
            out.write(f"BASE_SHA={base}\n")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            out.write(f"### Base vs head: base\n\n{note}\n\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
