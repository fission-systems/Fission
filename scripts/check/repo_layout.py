#!/usr/bin/env python3
"""Check the repository's top-level directories against ADR 0032.

    repo_layout.py              fail on a new non-standard or a stale baseline entry
    repo_layout.py --self-test  check the checker against synthetic inputs

A tracked top-level directory must be one of STANDARD, or one of BASELINE
(a directory that predates the ADR and has a recorded destination). A pull
request that adds any other top-level directory fails. A pull request that
moves a BASELINE directory away removes its entry in the same change; an
entry whose directory is gone fails too, so the baseline only shrinks.

Only tracked paths count (`git ls-files`): gitignored trees such as
`workspace/`, `target*/` and `vendor/` are not part of the layout.
Top-level files are out of scope of this check.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

# The standard top-level directories (ADR 0032, Decision 2).
STANDARD = {
    ".cargo": "Cargo configuration",
    ".claude": "repository agent configuration and skills",
    ".claude-plugin": "plugin discovery entry point (location fixed by the client)",
    ".config": "tool and quality policy configuration",
    ".github": "CI/CD and GitHub configuration",
    "crates": "product code; each crate owns its tests, benches and fixtures (ADR 0029)",
    "docs": "current documentation, ADRs, specifications and active evidence",
    "formal": "formal proofs checked with fission-dir (ADR 0023)",
    "packaging": "distribution packaging (Nix, containers, plugins)",
    "scripts": "CI and maintenance scripts that have no better owner",
    "web": "the static workbench over fission-wasm (ADR 0024)",
    "xtask": "repository development automation",
}

# Directories that predate ADR 0032, with their destination (Decision 4).
# Remove an entry in the pull request that moves its directory.
BASELINE: dict[str, str] = {}


def tracked_top_dirs(root: Path) -> set[str]:
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        check=True, capture_output=True, text=True,
    ).stdout
    return {path.split("/", 1)[0] for path in out.split("\0") if "/" in path}


def check(dirs: set[str], baseline: dict[str, str] | None = None) -> tuple[list[str], list[str]]:
    """Errors and the baseline directories still waiting to move."""
    baseline = BASELINE if baseline is None else baseline
    errors = []
    for name in sorted(dirs - STANDARD.keys() - baseline.keys()):
        errors.append(
            f"{name}/: not a standard top-level directory (ADR 0032); "
            "put it under the owner that changes and verifies it"
        )
    for name in sorted(baseline.keys() - dirs):
        errors.append(
            f"{name}/: moved, so remove its BASELINE entry in scripts/check/repo_layout.py"
        )
    pending = sorted(baseline.keys() & dirs)
    return errors, pending


def self_test() -> int:
    failures = []
    clean = set(STANDARD) | set(BASELINE)
    errors, pending = check(clean)
    if errors or pending != sorted(BASELINE):
        failures.append(f"standard + baseline tree: {errors} {pending}")
    errors, _ = check(clean | {"tools2"})
    if len(errors) != 1 or not errors[0].startswith("tools2/: not a standard"):
        failures.append(f"new directory not rejected: {errors}")
    # A synthetic baseline, so the test still runs once the real one is empty.
    old = {"legacy": "somewhere/"}
    errors, pending = check(clean | {"legacy"}, old)
    if errors or pending != ["legacy"]:
        failures.append(f"baseline directory not accepted as pending: {errors} {pending}")
    errors, pending = check(clean, old)
    if len(errors) != 1 or not errors[0].startswith("legacy/: moved"):
        failures.append(f"stale baseline entry not rejected: {errors}")
    if pending:
        failures.append("moved directory still reported as pending")
    if STANDARD.keys() & BASELINE.keys():
        failures.append("a directory is both standard and baseline")
    for failure in failures:
        print(f"self-test FAILED: {failure}", file=sys.stderr)
    if not failures:
        print("self-test passed")
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true", help="test the checker itself")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    errors, pending = check(tracked_top_dirs(args.root))
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    for name in pending:
        print(f"pending: {name}/ -> {BASELINE[name]}")
    print(f"repo layout: {len(errors)} error(s), {len(pending)} baseline director(ies) left to move")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
