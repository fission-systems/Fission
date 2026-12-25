#!/usr/bin/env python3
"""Check that `-p <crate>` resolves third-party features as `--workspace` does (ADR 0042).

    feature_unification.py               report and exit 1 on any difference

Each run first checks the comparison itself on synthetic trees.

Where the two differ, Cargo builds the dependency and everything above it a
second time. The fix is an entry in crates/fission-workspace-hack/Cargo.toml.
"""

from __future__ import annotations

import collections
import json
import subprocess
import sys

TARGET = "x86_64-unknown-linux-gnu"
HACK = "fission-workspace-hack"

# Packages that do not reach the hack, each for a reason. Selecting one alone
# may build its own few dependencies twice.
EXEMPT = {
    "fission-analysis-protocol": "protocol types; nothing but serde",
    "fission-evidence": "leaf (tests/integration/leaf.rs)",
    "fission-pcode-ir": "workspace leaf (fission-fuzz dependency_boundary.rs)",
    "fission-slacomp": "no third-party dependencies of its own",
    "fission-sleigh-specs": "data only, built under fission-core",
    "fission-util": "leaf: only OS bindings",
    # wasm-only consumer of fission-cli without its default features.
    "fission-wasm": "built for wasm32, which the hack leaves alone",
}


def parse(tree: str) -> dict[str, set[str]]:
    """`cargo tree --prefix none -f '{p}|{f}'` as package -> features."""
    found: dict[str, set[str]] = collections.defaultdict(set)
    for line in tree.splitlines():
        package, bar, features = line.partition("|")
        if not bar:
            continue
        # "name vX (proc-macro) (path) (*)": name and version identify it.
        name = " ".join(package.split()[:2])
        found[name] |= {f for f in features.removesuffix(" (*)").split(",") if f}
    return found


def missing(workspace: dict[str, set[str]], alone: dict[str, set[str]], members: set[str]):
    """Third-party features the workspace turns on and this selection does not."""
    for package, features in sorted(alone.items()):
        if package.split()[0] in members:
            continue
        lacking = workspace.get(package, set()) - features
        if lacking:
            yield package, sorted(lacking)


def tree(*selection: str) -> dict[str, set[str]]:
    command = [
        "cargo", "tree", "--locked", "-e", "normal,build,dev", "--prefix", "none",
        "-f", "{p}|{f}", "--target", TARGET, *selection,
    ]
    return parse(subprocess.check_output(command, text=True))


def self_test() -> None:
    workspace = parse("serde v1.0.0|rc,std\nfission-a v1.0.0 (/x)|extra\n")
    alone = parse("serde v1.0.0 (*)|std\nfission-a v1.0.0 (/x)|\n")
    assert list(missing(workspace, alone, {"fission-a"})) == [("serde v1.0.0", ["rc"])]
    assert list(missing(workspace, workspace, {"fission-a"})) == []


def main() -> int:
    self_test()
    metadata = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
            text=True,
        )
    )
    members = {package["name"] for package in metadata["packages"]}
    workspace = tree("--workspace")
    failures = []
    for name in sorted(members - set(EXEMPT) - {HACK}):
        for package, features in missing(workspace, tree("-p", name), members):
            failures.append(f"  -p {name}: {package} lacks {','.join(features)}")
    for failure in failures:
        print(failure)
    if failures:
        print(f"feature-unification: {len(failures)} differences; add them to {HACK}")
        return 1
    print("feature-unification: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
