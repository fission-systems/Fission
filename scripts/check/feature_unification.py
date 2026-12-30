#!/usr/bin/env python3
"""Check that `-p <crate>` builds no third-party unit `--workspace` does not (ADR 0042).

    feature_unification.py    report and exit 1 on any difference

A unit is a package, a target kind, host or target, and a feature set, as
Cargo's unit graph lists them. One that only a `-p` build has is compiled a
second time, with everything above it. The fix is an entry in
crates/fission-workspace-hack/Cargo.toml: under `[dependencies]` for a
`target` unit, under `[build-dependencies]` for a `host` one.

The unit graph is unstable Cargo output, read here through RUSTC_BOOTSTRAP;
nothing is compiled. Each run first checks the comparison on synthetic graphs.

Not covered: path packages (a workspace crate whose own features differ between
the two selections, as fission-script, fission-dynamic and fission-debug-native
do, is still built twice), and any graph but the x86-64 Linux test one.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

TARGET = "x86_64-unknown-linux-gnu"
HACK = "fission-workspace-hack"

# Packages this check skips, each for a reason. All but fission-wasm do not
# reach the hack, so selecting one alone may build its few dependencies twice.
EXEMPT = {
    "fission-analysis-protocol": "protocol types; nothing but serde",
    "fission-evidence": "leaf (tests/integration/leaf.rs)",
    "fission-mcp": "no Fission crate dependency but fission-util on Windows (docs/PROJECT_MAP.md)",
    "fission-model": "leaf contract",
    "fission-pcode-ir": "workspace leaf (fission-fuzz dependency_boundary.rs)",
    "fission-slacomp": "no third-party dependency but flate2, for its tests",
    "fission-sleigh-specs": "data only, built under fission-core",
    "fission-util": "leaf: only OS bindings",
    # Reaches the hack through fission-core, but the hack is empty there.
    "fission-wasm": "shipped for wasm32, where the hack has no dependencies",
}


def third_party(graph: dict) -> set[tuple[str, str, str, str]]:
    """(package, kind, side, features) of every unit that is not a path package."""
    # Two empty graphs would agree. A selection always has its own package.
    if not graph["units"]:
        raise ValueError("Cargo's unit graph is empty: nothing was compared")
    units = set()
    for unit in graph["units"]:
        package = unit["pkg_id"]
        if package.startswith("path+"):
            continue
        units.add((
            package,
            unit["target"]["kind"][0],
            "host" if unit["platform"] is None else "target",
            ",".join(unit["features"]),
        ))
    return units


def graph(*selection: str) -> set[tuple[str, str, str, str]]:
    command = [
        "cargo", "test", "--no-run", "--locked", "--unit-graph",
        "-Z", "unstable-options", "--target", TARGET, *selection,
    ]
    environment = {**os.environ, "RUSTC_BOOTSTRAP": "1"}
    return third_party(json.loads(subprocess.check_output(command, text=True, env=environment)))


def self_test() -> None:
    def unit(package, platform, *features):
        return {"pkg_id": package, "target": {"kind": ["lib"]}, "platform": platform,
                "features": list(features)}

    workspace = third_party({"units": [
        unit("registry+x#serde@1.0.0", TARGET, "rc", "std"),
        unit("path+file:///x/fission-a#1.0.0", TARGET, "extra"),
    ]})
    alone = third_party({"units": [
        unit("registry+x#serde@1.0.0", TARGET, "std"),
        unit("path+file:///x/fission-a#1.0.0", TARGET),
    ]})
    assert alone - workspace == {("registry+x#serde@1.0.0", "lib", "target", "std")}
    # The same features on the other side are a different unit.
    host = third_party({"units": [unit("registry+x#serde@1.0.0", None, "rc", "std")]})
    assert len(host - workspace) == 1
    assert not workspace - workspace
    try:
        third_party({"units": []})
    except ValueError:
        pass
    else:
        raise AssertionError("an empty unit graph was accepted")


def main() -> int:
    self_test()
    metadata = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
            text=True,
        )
    )
    members = {package["name"] for package in metadata["packages"]}
    workspace = graph("--workspace")
    failures = []
    for name in sorted(members - set(EXEMPT) - {HACK}):
        for package, kind, side, features in sorted(graph("-p", name) - workspace):
            failures.append(f"  -p {name}: {side} {kind} {package.rsplit('/', 1)[-1]} [{features}]")
    for failure in failures:
        print(failure)
    if failures:
        print(f"feature-unification: {len(failures)} units only a -p build has; see {HACK}")
        return 1
    print(f"feature-unification: ok (third-party units, {TARGET})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
