#!/usr/bin/env python3
"""CI and dependency hygiene that nothing else enforces.

Two checks, standard library only (the files are read as text, not parsed as YAML):

workflow-concurrency
    Every workflow a person or an event can start (anything but a `workflow_call`-only
    reusable one, which runs under its caller's group) declares `concurrency`, at the top
    or on every job. Without it a burst of pushes or dispatches runs every copy to the end;
    with `cancel-in-progress: true` on a deploy it can cancel a release half way, so the
    value is a choice, but the choice has to be written down.

dependabot
    Every dependency manifest tracked in git is covered by an entry in
    `.github/dependabot.yml`: a `Cargo.lock` (cargo), a `package.json` (npm), a
    `Dockerfile*` (docker), a `requirements*.txt` or `pyproject.toml` (pip), the workflows
    directory and each composite action under `.github/actions/` (github-actions). A
    manifest nobody updates is where the stale pin and the unpatched CVE live. Not checked:
    `flake.lock` (the Nix ecosystem is not configured), and Cargo workspaces without a
    tracked lockfile (the cargo-fuzz harnesses), for which dependabot has nothing to bump.

Usage:  scripts/check/ci_hygiene.py [--check NAME ...] [--root DIR]
Exit:   1 if anything was found.
"""
import argparse
import fnmatch
import re
import subprocess
import sys
from pathlib import Path

KEY = re.compile(r"^(?P<key>[\"']?[\w-]+[\"']?):(?P<rest>.*)$")


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def meaningful(lines):
    return [l for l in lines if l.strip() and not l.lstrip().startswith("#")]


def top_level_blocks(text):
    """Map each zero-indent `key:` to (inline value, the lines indented under it)."""
    blocks, current = {}, None
    for line in text.split("\n"):
        m = KEY.match(line)
        if m:
            current = m.group("key").strip("\"'")
            blocks[current] = (m.group("rest").split("#")[0].strip(), [])
        elif current is not None:
            blocks[current][1].append(line)
    return blocks


def child_keys(lines, depth=None):
    """Keys of the first nesting level of an indented block."""
    body = meaningful(lines)
    if not body:
        return []
    depth = indent_of(body[0]) if depth is None else depth
    keys = []
    for line in body:
        m = KEY.match(line[depth:]) if indent_of(line) == depth else None
        if m:
            keys.append(m.group("key").strip("\"'"))
    return keys


def triggers(blocks):
    inline, lines = blocks.get("on", ("", []))
    if inline.startswith("["):
        return {t.strip(" \"'") for t in inline.strip("[]").split(",") if t.strip()}
    if inline:
        return {inline.strip("\"'")}
    body = meaningful(lines)
    if body and body[0].lstrip().startswith("- "):
        return {l.lstrip()[2:].split("#")[0].strip(" \"'") for l in body if l.lstrip().startswith("- ")}
    return set(child_keys(lines))


def jobs_missing_concurrency(blocks):
    """Names of the jobs with no `concurrency:` of their own."""
    body = meaningful(blocks.get("jobs", ("", []))[1])
    names = child_keys(body)
    missing = []
    for name in names:
        start = next(i for i, l in enumerate(body) if KEY.match(l.strip()) and l.strip().startswith(name + ":"))
        chunk = []
        for line in body[start + 1:]:
            if indent_of(line) <= indent_of(body[start]):
                break
            chunk.append(line)
        if "concurrency" not in child_keys(chunk):
            missing.append(name)
    return missing


def workflow_problem(text):
    """Why a workflow lacks concurrency, or None."""
    blocks = top_level_blocks(text)
    if triggers(blocks) <= {"workflow_call"}:
        return None
    if "concurrency" in blocks:
        return None
    if not jobs_missing_concurrency(blocks):
        return None
    return "starts on " + ", ".join(sorted(triggers(blocks))) + " with no `concurrency` (top level or every job)"


def check_workflow_concurrency(root, tracked):
    problems = []
    for rel in tracked:
        if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", rel):
            why = workflow_problem((root / rel).read_text(encoding="utf-8"))
            if why:
                problems.append(f"{rel}: {why}")
    return problems


# --- dependabot -------------------------------------------------------------------------


def dependabot_entries(text):
    """[(ecosystem, [directory globs])] from the dependabot.yml `updates:` list."""
    entries, current, listing = [], None, False
    for line in text.split("\n"):
        stripped = line.strip().split(" #")[0].strip()
        m = re.match(r"- package-ecosystem:\s*[\"']?([\w-]+)", stripped)
        if m:
            current, listing = (m.group(1), []), False
            entries.append(current)
        elif current is None:
            continue
        elif stripped.startswith("directory:"):
            current[1].append(stripped.split(":", 1)[1].strip(" \"'"))
        elif stripped.startswith("directories:"):
            listing = True
        elif listing and stripped.startswith("- "):
            current[1].append(stripped[2:].strip(" \"'"))
        elif stripped:
            listing = False
    return entries


def covered(entries, ecosystem, directory):
    return any(
        eco == ecosystem and fnmatch.fnmatchcase(directory, pattern)
        for eco, patterns in entries
        for pattern in patterns
    )


def as_directory(rel):
    parent = str(Path(rel).parent)
    return "/" if parent == "." else "/" + parent


def required_coverage(tracked):
    """The (ecosystem, directory) pairs the tracked manifests call for."""
    need = {}
    for rel in tracked:
        name = Path(rel).name
        if rel.startswith("vendor/"):
            continue
        if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", rel):
            need[("github-actions", "/")] = rel
        elif re.fullmatch(r"\.github/actions/[^/]+/action\.ya?ml", rel):
            need[("github-actions", as_directory(rel))] = rel
        elif name == "Cargo.lock":
            need[("cargo", as_directory(rel))] = rel
        elif name == "package.json":
            need[("npm", as_directory(rel))] = rel
        elif name.startswith("Dockerfile"):
            need[("docker", as_directory(rel))] = rel
        elif re.fullmatch(r"requirements[\w.-]*\.txt|pyproject\.toml", name):
            need[("pip", as_directory(rel))] = rel
    return need


def check_dependabot(root, tracked):
    config = root / ".github" / "dependabot.yml"
    if not config.exists():
        return [".github/dependabot.yml: missing"]
    entries = dependabot_entries(config.read_text(encoding="utf-8"))
    problems = []
    for (ecosystem, directory), rel in sorted(required_coverage(tracked).items()):
        if not covered(entries, ecosystem, directory):
            problems.append(f"{rel}: no dependabot `{ecosystem}` entry for {directory}")
    return problems


CHECKS = {"workflow-concurrency": check_workflow_concurrency, "dependabot": check_dependabot}


def tracked_files(root):
    out = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, check=True)
    return [line for line in out.stdout.split("\n") if line]


def report(name, problems):
    for problem in problems:
        print(f"ci-hygiene: {name}: {problem}")
    if not problems:
        print(f"ci-hygiene: {name}: ok")
    return len(problems)


def run(root, names):
    tracked = tracked_files(root)
    return sum(report(name, CHECKS[name](root, tracked)) for name in names)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", action="append", choices=sorted(CHECKS))
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    args = parser.parse_args(argv)
    return 1 if run(Path(args.root), args.check or sorted(CHECKS)) else 0


if __name__ == "__main__":
    sys.exit(main())
