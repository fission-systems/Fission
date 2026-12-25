#!/usr/bin/env python3
"""CI and dependency hygiene that nothing else enforces.

Four checks, standard library only (YAML and Rust files are read as text, not parsed):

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

no-scratch
    No tracked directory is named `scratch`. `scripts/scratch/` once held ten one-off
    patch scripts for paths that no longer exist and a debugger script with a developer's
    home directory in it; scratch work belongs in the gitignored `/scratch/` or in a
    session's own scratchpad, not in the tree. A file such as `scratch_liveness.rs` is fine.

manifest-dir
    Library code does not bake its checkout's path in with `env!("CARGO_MANIFEST_DIR")`
    (or `option_env!`, or `CARGO_MANIFEST_PATH`). A compile cache shared between
    worktrees (sccache with SCCACHE_BASEDIRS_GIT_ROOT) strips the checkout root before
    hashing, so one worktree can be handed a library that another one compiled, with
    the other checkout's path inside. Read the variable at run time, or name the file
    relative to the source file (`include_str!("../data/x")`). The rule is textual: in
    a `src/` file outside binaries and test files, the read must come after the file's
    test module (`#[cfg(test)] mod .. {` or `#[cfg(all(test, ..))] mod .. {` at the
    start of a line, or `#![cfg(test)]`). Test modules end a file by convention: code
    after one is not checked.

Usage:  scripts/check/ci_hygiene.py [--check NAME ...] [--root DIR]
Exit:   1 if anything was found.
"""
import argparse
import fnmatch
import os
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


def inline_triggers(inline):
    """`on: push` or `on: [push, schedule]`."""
    names = inline.strip("[]").split(",")
    return {n.strip(" \"'") for n in names if n.strip()}


def listed_triggers(body):
    """`on:` followed by `- push` items."""
    items = [l.lstrip()[2:] for l in body if l.lstrip().startswith("- ")]
    return {i.split("#")[0].strip(" \"'") for i in items}


def triggers(blocks):
    inline, lines = blocks.get("on", ("", []))
    body = meaningful(lines)
    if inline:
        return inline_triggers(inline)
    if body and body[0].lstrip().startswith("- "):
        return listed_triggers(body)
    return set(child_keys(lines))


def job_blocks(lines):
    """Map each job name to the lines under it."""
    body = meaningful(lines)
    depth = indent_of(body[0]) if body else 0
    jobs, current = {}, None
    for line in body:
        if indent_of(line) == depth:
            current = line.strip().split(":")[0].strip("\"'")
            jobs[current] = []
        else:
            jobs[current].append(line)
    return jobs


def jobs_missing_concurrency(blocks):
    """Names of the jobs with no `concurrency:` of their own."""
    jobs = job_blocks(blocks.get("jobs", ("", []))[1])
    return [name for name, chunk in jobs.items() if "concurrency" not in child_keys(chunk)]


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


ENTRY_START = re.compile(r"^\s*- package-ecosystem:", re.M)
ECOSYSTEM = re.compile(r"package-ecosystem:\s*[\"']?([\w-]+)")
DIRECTORY = re.compile(r"^\s*directory:\s*[\"']?([^\"'\s#]+)", re.M)
DIRECTORIES = re.compile(r"^\s*directories:\s*\n((?:\s*-\s*[^\n]*\n?)+)", re.M)
LIST_ITEM = re.compile(r"^\s*-\s*[\"']?([^\"'\s#]+)", re.M)


def entry_directories(chunk):
    listed = DIRECTORIES.search(chunk)
    return DIRECTORY.findall(chunk) + (LIST_ITEM.findall(listed.group(1)) if listed else [])


def dependabot_entries(text):
    """[(ecosystem, [directory globs])] from the dependabot.yml `updates:` list."""
    starts = [m.start() for m in ENTRY_START.finditer(text)]
    chunks = [text[s:e] for s, e in zip(starts, starts[1:] + [len(text)])]
    return [(ECOSYSTEM.search(c).group(1), entry_directories(c)) for c in chunks]


def covered(entries, ecosystem, directory):
    return any(
        eco == ecosystem and fnmatch.fnmatchcase(directory, pattern)
        for eco, patterns in entries
        for pattern in patterns
    )


def as_directory(rel):
    parent = str(Path(rel).parent)
    return "/" if parent == "." else "/" + parent


# (ecosystem, tracked path, and whether the directory is "/" or the file's own)
MANIFESTS = (
    ("github-actions", re.compile(r"\.github/workflows/[^/]+\.ya?ml"), "root"),
    ("github-actions", re.compile(r"\.github/actions/[^/]+/action\.ya?ml"), "own"),
    ("cargo", re.compile(r"(?:.*/)?Cargo\.lock"), "own"),
    ("npm", re.compile(r"(?:.*/)?package\.json"), "own"),
    ("docker", re.compile(r"(?:.*/)?Dockerfile[^/]*"), "own"),
    ("pip", re.compile(r"(?:.*/)?(?:requirements[\w.-]*\.txt|pyproject\.toml)"), "own"),
)


def classify(rel):
    """The (ecosystem, directory) dependabot must watch for one tracked path, or None."""
    for ecosystem, pattern, where in MANIFESTS:
        if pattern.fullmatch(rel):
            return ecosystem, "/" if where == "root" else as_directory(rel)
    return None


def required_coverage(tracked):
    """The (ecosystem, directory) pairs the tracked manifests call for."""
    wanted = {rel: classify(rel) for rel in tracked if not rel.startswith("vendor/")}
    return {pair: rel for rel, pair in wanted.items() if pair}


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


def check_no_scratch(_root, tracked):
    dirs = {rel for path in tracked for rel in scratch_dirs(path)}
    return [f"{d}/: a tracked scratch directory; delete it, or promote what is worth keeping" for d in sorted(dirs)]


def scratch_dirs(path):
    """The `scratch` directories a tracked path sits under."""
    parts = path.split("/")[:-1]
    return ["/".join(parts[: i + 1]) for i, part in enumerate(parts) if part == "scratch"]


# --- manifest-dir -----------------------------------------------------------------------

# `option_env!` ends in `env!`, so one pattern finds both.
BAKED_PATH = re.compile(r'env!\s*[(\[{]\s*"(CARGO_MANIFEST_(?:DIR|PATH))"')
# A test module ends a file. A gate on one item (`#[cfg(test)] use ..`, `mod helpers;`)
# leaves the rest of the file in the library. `any(test, ..)` and `not(test)` also build
# without tests.
TEST_GATE = re.compile(
    r"^#!\[cfg\(\s*(?:all\(\s*)?test\b"
    r"|^#\[cfg\(\s*(?:all\(\s*)?test\b[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*"
    r"(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{",
    re.M,
)
# The run-time read with the compile-time value as its fallback, which only a binary
# started without cargo uses. Excused only in these files, and only where the run-time
# read is just before it.
BAKED_PATH_ALLOWED = {"crates/fission-causal/src/eval.rs"}
RUN_TIME_READ = 'var_os("CARGO_MANIFEST_DIR")'
FALLBACK_REACH = 100  # characters: the same expression


def is_library_source(rel):
    parts = rel.split("/")
    name = parts[-1]
    if not name.endswith(".rs") or name in ("main.rs", "build.rs", "tests.rs") or name.endswith("_tests.rs"):
        return False
    if "src" not in parts:
        return False
    below_src = parts[parts.index("src") + 1:-1]
    return not {"bin", "tests"} & set(below_src)


def baked_paths(source, fallback_allowed=False):
    """(line, variable) of each path baked into code that builds without tests."""
    gate = TEST_GATE.search(source)
    for match in BAKED_PATH.finditer(source[:gate.start()] if gate else source):
        line_start = source.rfind("\n", 0, match.start()) + 1
        if source[line_start:match.start()].lstrip().startswith("//"):
            continue
        if fallback_allowed and RUN_TIME_READ in source[max(0, match.start() - FALLBACK_REACH):match.start()]:
            continue
        yield source.count("\n", 0, match.start()) + 1, match[1]


def xtask_library(root):
    """xtask's binary modules may bake the path; only what lib.rs declares is shared."""
    lib = root / "xtask/src/lib.rs"
    if not lib.is_file():
        return set()
    modules = re.findall(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;", lib.read_text(), re.M)
    return {"xtask/src/lib.rs"} | {f"xtask/src/{m}{end}" for m in modules for end in (".rs", "/mod.rs")}


def check_manifest_dir(root, tracked):
    problems = []
    xtask = xtask_library(root)
    for rel in tracked:
        in_library = rel in xtask or rel.startswith("crates/") and is_library_source(rel)
        if not in_library:
            continue
        source = root / rel
        if not source.is_file():  # deleted, not yet staged
            continue
        text = source.read_text(errors="replace")
        for line, name in baked_paths(text, rel in BAKED_PATH_ALLOWED):
            problems.append(
                f'{rel}:{line}: env!("{name}") in library code bakes this checkout\'s path into the '
                "crate; read it at run time, or move it into the file's test module"
            )
    return problems


CHECKS = {
    "workflow-concurrency": check_workflow_concurrency,
    "dependabot": check_dependabot,
    "no-scratch": check_no_scratch,
    "manifest-dir": check_manifest_dir,
}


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
