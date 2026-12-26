#!/usr/bin/env python3
"""Release downstream: hand a published Fission release to the repositories
that ship or check it, and report every result in one place.

release-downstream.yml calls this after "Release Tag (CI green)" succeeds, or
by hand for one release and some targets.

  plan      Verify the release identity (release.json, the tag's commit, the
            published release), then decide per target: run, or skip and why.
  dispatch  Start one target's workflow in its own repository with the tag,
            SHA and a request id, find that run, wait for it and record it.
  report    One table of the plan and the dispatched results.

release.json is the identity every step checks: the release attached it, and
the tag must point at its SHA. A target that follows the latest release
(studio, homebrew, homepage, profile) only moves to a final release that is
still the latest one, so an old or late job cannot replace a newer one; each
target's own workflow checks that again when it runs. A target that only
checks the release (vscode, setup-action) runs for any published tag.

Nothing here needs more than `gh` and the standard library.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

REPO = "fission-systems/Fission"
SEMVER = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[\da-zA-Z-]+(\.[\da-zA-Z-]+)*)?$"
)
SHA = re.compile(r"^[0-9a-f]{40}$")
STUDIO_BUILD_JSON = "https://studio.fission-systems.dev/build.json"
MCP_REGISTRY_VERSION = (
    "https://registry.modelcontextprotocol.io/v0.1/servers/io.github.fission-systems%2Ffission/versions/{version}"
)
NPM_VERSION = "https://registry.npmjs.org/@fission-systems%2fcli/{version}"
HOMEPAGE_PAGES = ("index.html", "ko/index.html", "ja/index.html", "zh-CN/index.html")


@dataclass(frozen=True)
class Target:
    name: str
    repo: str
    workflow: str
    # Follows the latest final release (updates a site, a formula, a page);
    # False: only checks the given release.
    tracks_latest: bool
    timeout_min: int


TARGETS = {
    t.name: t
    for t in (
        Target("studio", "fission-systems/studio", "deploy.yml", True, 90),
        Target("homebrew", "fission-systems/homebrew-tap", "update-formula.yml", True, 60),
        Target("homepage", "fission-systems/fission-systems.github.io", "release-info.yml", True, 20),
        Target("profile", "fission-systems/.github", "profile-release.yml", True, 20),
        Target("vscode", "fission-systems/vscode-fission", "ci.yml", False, 60),
        Target("setup-action", "fission-systems/setup-fission", "test.yml", False, 45),
        Target("integrations", "fission-systems/fission-integrations", "release.yml", True, 30),
        # Waits (up to 30 min) for fission-integrations to commit the plugin version.
        Target("orca", "fission-systems/orca-fission", "mirror.yml", True, 45),
        Target("scoop", "fission-systems/scoop-bucket", "update.yml", True, 30),
        Target("asdf", "fission-systems/asdf-fission", "test.yml", False, 30),
        Target("mcp-registry", "fission-systems/fission-mcp-registry", "publish.yml", True, 20),
        # Builds, then installs and runs the packages on five runners, then publishes.
        Target("npm", "fission-systems/npm-fission", "publish.yml", True, 45),
    )
}


class ReleaseError(Exception):
    """The release is not one downstream targets may act on."""


# ---------------------------------------------------------------- pure logic


def semver_key(tag: str) -> tuple:
    """Sort key for a SemVer tag; a prerelease sorts before its final release."""
    m = SEMVER.match(tag)
    if not m:
        raise ReleaseError(f"{tag!r} is not a SemVer release tag")
    core = tuple(int(m.group(i)) for i in (1, 2, 3))
    pre = m.group(4)
    if not pre:
        return core + (1,)
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre[1:].split("."))
    return core + (0,) + parts


def select_targets(spec: str) -> list[str]:
    """`all` or a comma list of target names, in the registry's order."""
    names = [s.strip() for s in spec.split(",") if s.strip()]
    if not names or names == ["all"]:
        return list(TARGETS)
    unknown = sorted(set(names) - set(TARGETS))
    if unknown:
        raise ReleaseError(f"unknown target(s): {', '.join(unknown)}; known: {', '.join(TARGETS)}")
    return [n for n in TARGETS if n in names]


def check_identity(tag: str, record: dict, tag_commit: str, release: dict, given: dict | None) -> str:
    """The release SHA, after checking release.json, the tag and the release agree."""
    semver_key(tag)
    if record.get("tag") != tag:
        raise ReleaseError(f"release.json names {record.get('tag')!r}, not {tag}")
    sha = record.get("sha", "")
    if not SHA.match(sha):
        raise ReleaseError(f"release.json has no full commit SHA: {sha!r}")
    if given is not None and given != record:
        raise ReleaseError("the release run's release.json differs from the one attached to the release")
    if tag_commit != sha:
        raise ReleaseError(f"tag {tag} points at {tag_commit}, release.json says {sha}")
    if release.get("draft"):
        raise ReleaseError(f"{tag} is still a draft")
    if bool(release.get("prerelease")) != ("-" in tag):
        raise ReleaseError(f"{tag}: the prerelease flag does not match the tag")
    return sha


def decide(target: Target, *, prerelease: bool, latest_tag: str, tag: str, done: bool, force: bool) -> str | None:
    """None to run the target, else why it is skipped."""
    if target.tracks_latest:
        if prerelease:
            return "prerelease: only the verification targets run"
        if tag != latest_tag:
            return f"stale: the latest release is {latest_tag}; this target follows the latest only"
    if done and not force:
        return f"already done for {tag} (rerun with force)"
    return None


def formula_version(text: str) -> str | None:
    m = re.search(r'^\s*version "([^"]+)"', text, re.M)
    return m.group(1) if m else None


def json_version(text: str | None) -> str | None:
    """The "version" of a JSON manifest (Scoop, Orca), or None."""
    try:
        return json.loads(text or "").get("version")
    except (ValueError, AttributeError):
        return None


def run_title(tag: str, request_id: str, dry_run: bool) -> str:
    """The run-name every target's workflow gives a dispatched run."""
    return f"release {tag}{' (dry-run)' if dry_run else ''} [{request_id}]"


def is_done_run(title: str, tag: str) -> bool:
    """A successful, non-dry-run dispatched run for this tag."""
    return title.startswith(f"release {tag} [")


# ---------------------------------------------------------------- GitHub I/O


def gh_api(path: str, *, method: str = "GET", body: dict | None = None, allow_404: bool = False):
    cmd = ["gh", "api", "-X", method, "-H", "Accept: application/vnd.github+json", path]
    if body is not None:
        cmd += ["--input", "-"]
    proc = subprocess.run(
        cmd, input=json.dumps(body) if body is not None else None, capture_output=True, text=True
    )
    if proc.returncode != 0:
        if allow_404 and "HTTP 404" in proc.stderr:
            return None
        raise RuntimeError(f"gh api {method} {path}: {proc.stderr.strip()}")
    return json.loads(proc.stdout) if proc.stdout.strip() else None


def repo_file(repo: str, path: str) -> str | None:
    data = gh_api(f"repos/{repo}/contents/{path}", allow_404=True)
    if data is None:
        return None
    return base64.b64decode(data["content"]).decode("utf-8")


def release_json(tag: str) -> dict:
    proc = subprocess.run(
        ["gh", "release", "download", tag, "--repo", REPO, "--pattern", "release.json", "--output", "-"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise ReleaseError(f"{tag} has no release.json attached: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def http_json(url: str) -> dict | None:
    try:
        with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 (fixed https URL)
            return json.loads(r.read().decode("utf-8"))
    except (urllib.error.URLError, ValueError, TimeoutError):
        return None


def registry_lists(entry: dict | None, tag: str) -> bool:
    """Whether an MCP Registry version entry is this release's bundle."""
    server = (entry or {}).get("server") or {}
    if server.get("version") != tag.removeprefix("v"):
        return False
    url = f"https://github.com/{REPO}/releases/download/{tag}/fission-mcp.mcpb"
    return any(p.get("identifier") == url for p in server.get("packages") or [])


def npm_lists(entry: dict | None, tag: str) -> bool:
    """Whether the registry's version document is this release. The wrapper
    package is published last, so it stands for the platform packages too."""
    return (entry or {}).get("version") == tag.removeprefix("v")


def already_done(target: Target, tag: str, sha: str) -> bool:
    """Whether the target already shows this release (read-only probes)."""
    if target.name == "homebrew":
        text = repo_file(target.repo, "Formula/fission-cli.rb") or ""
        return formula_version(text) == tag.removeprefix("v")
    if target.name == "homepage":
        marker = f'data-fission-release="{tag}"'
        return all(marker in (repo_file(target.repo, p) or "") for p in HOMEPAGE_PAGES)
    if target.name == "profile":
        return f"<!-- fission-release:begin {tag} " in (repo_file(target.repo, "profile/README.md") or "")
    if target.name == "integrations":
        return (repo_file(target.repo, "FISSION_VERSION") or "").strip() == tag
    if target.name == "orca":
        return json_version(repo_file(target.repo, "orca-plugin.json")) == tag.removeprefix("v")
    if target.name == "scoop":
        return json_version(repo_file(target.repo, "bucket/fission-cli.json")) == tag.removeprefix("v")
    if target.name == "mcp-registry":
        return registry_lists(http_json(MCP_REGISTRY_VERSION.format(version=tag.removeprefix("v"))), tag)
    if target.name == "npm":
        return npm_lists(http_json(NPM_VERSION.format(version=tag.removeprefix("v"))), tag)
    if target.name == "studio":
        build = http_json(STUDIO_BUILD_JSON) or {}
        rel = build.get("release") or {}
        return rel.get("tag") == tag and rel.get("sha") == sha
    runs = gh_api(
        f"repos/{target.repo}/actions/workflows/{target.workflow}/runs"
        "?event=workflow_dispatch&status=success&per_page=100"
    )
    return any(is_done_run(r.get("display_title", ""), tag) for r in (runs or {}).get("workflow_runs", []))


# ---------------------------------------------------------------- commands


def write_output(**values: str) -> None:
    out = os.environ.get("GITHUB_OUTPUT")
    lines = [f"{k}={v}" for k, v in values.items()]
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))


def summary(text: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)


def cmd_plan(args: argparse.Namespace) -> int:
    given = json.loads(Path(args.release_json).read_text()) if args.release_json else None
    tag = args.tag or (given or {}).get("tag", "")
    if not tag:
        raise ReleaseError("no tag: pass --tag or --release-json")
    selected = select_targets(args.targets)
    record = release_json(tag)
    release = gh_api(f"repos/{REPO}/releases/tags/{tag}", allow_404=True)
    if release is None:
        raise ReleaseError(f"{tag} is not a published release")
    tag_commit = gh_api(f"repos/{REPO}/commits/{tag}")["sha"]
    sha = check_identity(tag, record, tag_commit, release, given)
    prerelease = "-" in tag
    latest_tag = gh_api(f"repos/{REPO}/releases/latest")["tag_name"]

    rows, matrix = [], []
    for name, target in TARGETS.items():
        if name not in selected:
            rows.append({"target": name, "action": "skip", "reason": "not selected"})
            continue
        if not args.configured:
            rows.append({"target": name, "action": "skip", "reason": "not configured: no release App (docs/RELEASE_DOWNSTREAM.md)"})
            continue
        gated = decide(target, prerelease=prerelease, latest_tag=latest_tag, tag=tag, done=False, force=True)
        done = gated is None and not args.force and already_done(target, tag, sha)
        reason = decide(target, prerelease=prerelease, latest_tag=latest_tag, tag=tag, done=done, force=args.force)
        if reason:
            rows.append({"target": name, "action": "skip", "reason": reason})
        else:
            rows.append({"target": name, "action": "run", "reason": ""})
            matrix.append({"target": name, "repo": target.repo, "workflow": target.workflow, "timeout": target.timeout_min})

    plan = {
        "tag": tag,
        "sha": sha,
        "prerelease": prerelease,
        "latest": latest_tag,
        "is_latest": tag == latest_tag,
        "dry_run": args.dry_run,
        "rows": rows,
    }
    Path(args.out).write_text(json.dumps(plan, indent=2) + "\n")
    write_output(
        tag=tag,
        sha=sha,
        is_latest=str(tag == latest_tag).lower(),
        matrix=json.dumps(matrix),
        any=str(bool(matrix)).lower(),
    )
    summary(f"### Release downstream plan: {tag} (`{sha}`)\n")
    summary(f"Latest release: {latest_tag}. Prerelease: {prerelease}. Dry run: {args.dry_run}.\n")
    summary("| Target | Action | Reason |\n|---|---|---|")
    for r in rows:
        summary(f"| {r['target']} | {r['action']} | {r['reason']} |")
    return 0


def find_run(repo: str, workflow: str, request_id: str, since: float, wait_s: int = 180) -> dict:
    deadline = time.time() + wait_s
    created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(since - 120))
    while time.time() < deadline:
        data = gh_api(
            f"repos/{repo}/actions/workflows/{workflow}/runs?event=workflow_dispatch"
            f"&created=%3E%3D{created}&per_page=50"
        )
        for run in (data or {}).get("workflow_runs", []):
            if f"[{request_id}]" in run.get("display_title", ""):
                return run
        time.sleep(10)
    raise RuntimeError(f"no run of {repo} {workflow} named [{request_id}] appeared")


def cmd_dispatch(args: argparse.Namespace) -> int:
    target = TARGETS[args.target]
    inputs = {
        "tag": args.tag,
        "sha": args.sha,
        "dry_run": str(args.dry_run).lower(),
        "request_id": args.request_id,
        "latest": str(args.latest).lower(),
    }
    result = {"target": target.name, "repo": target.repo, "tag": args.tag, "dry_run": args.dry_run}
    started = time.time()
    try:
        gh_api(
            f"repos/{target.repo}/actions/workflows/{target.workflow}/dispatches",
            method="POST",
            body={"ref": "main", "inputs": inputs},
        )
        run = find_run(target.repo, target.workflow, args.request_id, started)
        result["url"] = run["html_url"]
        print(f"{target.name}: {run['html_url']}", flush=True)
        deadline = started + target.timeout_min * 60
        while run.get("status") != "completed":
            if time.time() > deadline:
                raise RuntimeError(f"timed out after {target.timeout_min} min")
            time.sleep(30)
            run = gh_api(f"repos/{target.repo}/actions/runs/{run['id']}")
        result["conclusion"] = run.get("conclusion") or "unknown"
    except (RuntimeError, KeyError) as e:
        result["conclusion"] = "error"
        result["error"] = str(e)
    result["minutes"] = round((time.time() - started) / 60, 1)
    Path(args.out).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["conclusion"] == "success" else 1


def cmd_report(args: argparse.Namespace) -> int:
    plan = json.loads(Path(args.plan).read_text())
    results = {}
    for p in sorted(Path(args.results).glob("**/*.json")):
        r = json.loads(p.read_text())
        results[r["target"]] = r
    summary(f"### Release downstream: {plan['tag']} (`{plan['sha']}`){' — dry run' if plan['dry_run'] else ''}\n")
    summary("| Target | Result | Run | Minutes |\n|---|---|---|---|")
    failed = []
    for row in plan["rows"]:
        name = row["target"]
        if row["action"] == "skip":
            summary(f"| {name} | skipped: {row['reason']} | | |")
            continue
        r = results.get(name)
        if r is None:
            failed.append(name)
            summary(f"| {name} | no result (the dispatch job did not finish) | | |")
            continue
        if r["conclusion"] != "success":
            failed.append(name)
        link = f"[run]({r['url']})" if r.get("url") else r.get("error", "")
        summary(f"| {name} | {r['conclusion']} | {link} | {r.get('minutes', '')} |")
    if failed:
        summary(
            f"\nRetry only the failed targets: Actions -> Release downstream -> Run workflow with "
            f"tag `{plan['tag']}` and targets `{','.join(failed)}`. The core release is not affected."
        )
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--tag", default="")
    p.add_argument("--release-json", default="")
    p.add_argument("--targets", default="all")
    p.add_argument("--force", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--configured", action="store_true")
    p.add_argument("--out", default="plan.json")
    d = sub.add_parser("dispatch")
    d.add_argument("--target", required=True, choices=list(TARGETS))
    d.add_argument("--tag", required=True)
    d.add_argument("--sha", required=True)
    d.add_argument("--request-id", required=True)
    d.add_argument("--latest", action="store_true")
    d.add_argument("--dry-run", action="store_true")
    d.add_argument("--out", required=True)
    r = sub.add_parser("report")
    r.add_argument("--plan", required=True)
    r.add_argument("--results", required=True)
    args = ap.parse_args(argv)
    try:
        return {"plan": cmd_plan, "dispatch": cmd_dispatch, "report": cmd_report}[args.cmd](args)
    except ReleaseError as e:
        print(f"::error title=Release downstream::{e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
