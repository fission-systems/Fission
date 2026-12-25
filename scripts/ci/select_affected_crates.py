#!/usr/bin/env python3
"""Select Rust packages whose tests can be affected by changed paths."""

from __future__ import annotations

import json
import subprocess
import sys
import tomllib
from pathlib import Path

from change_plan import (
    COMPILED_IN,
    NOT_BUILD,
    PREMERGE,
    TEST_INPUTS,
    TEST_LANE,
    is_test_source,
    is_xtask_input,
    listed,
)
from gate_registry import package_flags, skipped_flags


ROOT = Path(__file__).resolve().parents[2]
CORE_FALLBACK = {
    "fission-analysis-db",
    "fission-loader",
    "fission-midend-core",
    "fission-midend-normalize",
    "fission-midend-structuring",
    "fission-midend-ssa",
    "fission-pcode",
    "fission-pcode-ir",
    "fission-cspec",
}
WORKSPACE_WIDE_PATHS = {
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain",
    "rust-toolchain.toml",
}


def _dependency_tables(manifest: dict):
    """Yield every dependency table (normal, dev, build, target-scoped)."""
    sections = ("dependencies", "dev-dependencies", "build-dependencies")
    for scope in (manifest, *manifest.get("target", {}).values()):
        for section in sections:
            table = scope.get(section)
            if table:
                yield table


def _member_dependencies(manifest: dict) -> list[dict[str, str]]:
    """Sorted unique dependency names declared by a Cargo manifest."""
    names = {
        spec["package"] if isinstance(spec, dict) and "package" in spec else key
        for table in _dependency_tables(manifest)
        for key, spec in table.items()
    }
    return [{"name": name} for name in sorted(names)]


def _cargo_metadata(root: Path) -> dict:
    return json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
            cwd=root,
            text=True,
        )
    )


def load_workspace_metadata(root: Path = ROOT) -> dict:
    """Read workspace member names, manifest paths and deps via stdlib tomllib.

    Matches `cargo metadata --no-deps --format-version 1 --locked` for the
    fields `affected_packages` reads (~7 ms vs ~600 ms locally) and lets CI's
    `Detect changes` job skip installing Rust. Falls back to `cargo metadata`
    if `workspace.members` uses glob syntax.
    """
    workspace_toml = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    members = workspace_toml.get("workspace", {}).get("members", [])
    if any(any(ch in member for ch in "*?[") for member in members):
        return _cargo_metadata(root)
    packages = []
    for member in members:
        manifest_path = root / member / "Cargo.toml"
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        packages.append(
            {
                "name": data["package"]["name"],
                "manifest_path": str(manifest_path),
                "dependencies": _member_dependencies(data),
            }
        )
    return {"packages": packages}


def affected_packages(
    changed_paths: list[str], metadata: dict | None = None, root: Path = ROOT
) -> set[str]:
    if metadata is None:
        metadata = load_workspace_metadata(root)
    packages = {package["name"]: package for package in metadata["packages"]}
    manifest_dirs = {
        Path(package["manifest_path"]).parent.relative_to(root).as_posix(): name
        for name, package in packages.items()
    }

    reverse_dependencies = {name: set() for name in packages}
    for package in packages.values():
        for dependency in package["dependencies"]:
            dependency_name = dependency["name"]
            if dependency_name in packages:
                reverse_dependencies[dependency_name].add(package["name"])

    owners: set[str] = set()
    # Crates whose own test sources changed: no dependent compiles those.
    tested: set[str] = set()
    test_lane = False
    full_workspace = False
    # `cargo xtask formal` loads the Python under formal/, and
    # `cargo xtask preflight` replays the other files' CI steps, and its tests
    # fail when a step drifts from what it runs (#1541 added an env var to the
    # nextest step; only the merge queue noticed). Added to, not instead of,
    # whatever else the change selects.
    xtask = "xtask" in packages and any(
        is_xtask_input(path.strip().removeprefix("./")) for path in changed_paths
    )

    for raw_path in changed_paths:
        path = raw_path.strip().removeprefix("./")
        if not path:
            continue

        if path in WORKSPACE_WIDE_PATHS or path.startswith(".cargo/"):
            full_workspace = True
            continue

        test_lane |= path.startswith(TEST_LANE + PREMERGE)

        if path.startswith("crates/fission-sleigh/specs/"):
            # The SLEIGH spec source (crate fission-sleigh-specs) is compiled
            # into the binary through fission-core, so its dependents follow
            # below. fission-slacomp's parity test compiles every spec against
            # compiled.sha256 without depending on that crate.
            owners.update(
                name for name in ("fission-sleigh-specs", "fission-slacomp") if name in packages
            )
            continue

        compiled, read = listed(path, COMPILED_IN), listed(path, TEST_INPUTS)
        if compiled or read:
            reader = COMPILED_IN[compiled] if compiled else TEST_INPUTS[read]
            if reader in packages:
                (owners if compiled else tested).add(reader)
            else:
                # A renamed reader must not leave its file untested.
                full_workspace = True
            continue
        if listed(path, NOT_BUILD):
            continue

        matching_dirs = [
            directory
            for directory in manifest_dirs
            if path == directory or path.startswith(directory + "/")
        ]
        if matching_dirs:
            owner_dir = max(matching_dirs, key=len)
            (tested if is_test_source(path) else owners).add(manifest_dirs[owner_dir])
            continue

        if path.startswith(("utils/", "crates/")):
            # Unknown checked-in resources or a deleted/new crate need the broad
            # workspace lane until an owner mapping is added here.
            full_workspace = True
        elif path.startswith((".github/", "docs/", "wiki/", "scripts/", "benchmark/", "vendor/", "formal/")) or path.endswith(".md"):
            continue
        else:
            # Unknown paths are rust-adjacent in the lane classifier. Preserve
            # that fail-safe behavior by running every workspace package.
            full_workspace = True

    if full_workspace:
        selected = set(packages)
    elif owners or tested:
        selected = set(owners)
        pending = list(owners)
        while pending:
            dependency = pending.pop()
            for dependent in reverse_dependencies[dependency] - selected:
                selected.add(dependent)
                pending.append(dependent)
        selected |= tested
    elif xtask and not test_lane:
        # CI scripts no Rust lane runs, or Lean proofs: only xtask's tests read them.
        selected = set()
    else:
        # A Rust lane without a crate or resource owner retains the previous
        # core package floor. Unknown paths are handled by full_workspace.
        selected = CORE_FALLBACK & set(packages)

    if xtask:
        selected.add("xtask")
    return selected


# Splitting nextest over two Linux jobs pays only where the tests, not their
# compilation, take the time, and that follows fission-cli (its CLI, quotient
# and fission-dir integration suites), not the number of packages. In 72 core
# jobs of 2026-12-20/22, unsplit sets of 4 to 7 packages with fission-cli ran
# their tests in 396-458 s (medians) after 238-300 s of compiling; sets without
# it ran theirs in 79 s, where a second job only compiles the same tests again.
#
# Large sets get three jobs, each with its own packages (split_packages.py), so
# the compilation is divided too. That needs enough work outside fission-cli,
# which cannot be divided. Simulated from unit timings and test times of
# 2026-12-22 for every set that a change to one crate selects, with all or none
# of the selected libraries cached, the slowest of three package parts finishes
# 29 to 146 s before the slowest of two count parts at 10 and 11 packages, and
# 16 to 209 s before the slowest of three count parts at 14 to 31. Sets of 7 and
# 8 gain 10 to 101 s for a third job, smaller ones can lose a minute.
THREE_WAY_MIN_PACKAGES = 10


def test_partitions(selected: set[str]) -> int:
    """Number of core test jobs for the selected packages (1 to 3).

    Each value above 1 needs its row in the matrix of
    .github/workflows/reusable-run-tests.yml.
    """
    if "fission-cli" not in selected:
        return 1
    return 3 if len(selected) >= THREE_WAY_MIN_PACKAGES else 2


def main() -> int:
    changed_paths = sys.stdin.read().splitlines()
    selected = affected_packages(changed_paths)
    ordered = sorted(selected)
    print(f"crates={','.join(ordered)}")
    print(f"test_partitions={test_partitions(selected)}")
    for flag, enabled in package_flags(selected).items():
        print(f"{flag}={str(enabled).lower()}")
    for flag, skipped in skipped_flags(selected).items():
        print(f"{flag}_skipped={str(skipped).lower()}")
    print(f"Selected affected packages: {', '.join(ordered)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
