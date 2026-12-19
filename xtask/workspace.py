#!/usr/bin/env python3
"""Workspace inspection and deterministic catalog generation for cargo xtask."""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
CATALOG = "docs/WORKSPACE_CATALOG.md"


def metadata(root: Path) -> dict:
    return json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=root, text=True,
    ))


def graph(data: dict, root: Path) -> tuple[dict, list[dict]]:
    """Use workspace member IDs and local dependency paths, not names alone."""
    ids = set(data["workspace_members"])
    packages = {
        p["name"]: p for p in data["packages"] if p["id"] in ids
    }
    if len(packages) != len(ids):
        raise ValueError("workspace member identities are missing or ambiguous")
    dirs = {
        Path(p["manifest_path"]).parent.resolve(): name
        for name, p in packages.items()
    }
    members = {
        name: {
            "path": Path(p["manifest_path"]).parent.resolve().relative_to(root).as_posix(),
            "version": p["version"],
        }
        for name, p in sorted(packages.items())
    }
    edges = []
    for name, package in sorted(packages.items()):
        for dep in package["dependencies"]:
            path = dep.get("path")
            target = dirs.get(Path(path).resolve()) if path else None
            if target is None:
                continue
            edges.append({
                "from": name, "to": target,
                "kind": dep["kind"] or "normal",
                "optional": dep["optional"],
                "target": dep.get("target"),
                "rename": dep.get("rename"),
            })
    edges.sort(key=lambda e: (e["from"], e["to"], e["kind"], e["target"] or "",
                              e["rename"] or "", e["optional"]))
    return members, edges


def closure(start: str, edges: list[dict], reverse: bool = False) -> list[str]:
    adjacent = defaultdict(set)
    for edge in edges:
        a, b = edge["from"], edge["to"]
        if reverse:
            a, b = b, a
        adjacent[a].add(b)
    seen = {start}
    pending = [start]
    while pending:
        for neighbor in adjacent[pending.pop()] - seen:
            seen.add(neighbor)
            pending.append(neighbor)
    return sorted(seen - {start})


def dependencies(members: dict, edges: list[dict], package: str | None) -> dict:
    if package is not None and package not in members:
        raise ValueError(f"unknown workspace package: {package}")
    selected = sorted(members) if package is None else [package]
    return {
        "schema_version": 1,
        "scope": "workspace path dependencies; all declared kinds and targets, not resolved features",
        "workspace_members": len(members),
        "edges": edges if package is None else [
            e for e in edges if package in (e["from"], e["to"])
        ],
        "packages": {
            name: {
                **members[name],
                "dependencies": closure(name, edges),
                "dependents": closure(name, edges, reverse=True),
            }
            for name in selected
        },
    }


def physical_lines(content: bytes) -> int:
    """Count LF-delimited lines, including a final unterminated line."""
    return content.count(b"\n") + int(bool(content) and not content.endswith(b"\n"))


def source_stats(root: Path, members: dict) -> dict:
    raw = subprocess.check_output(["git", "ls-files", "-z", "--", "*.rs"], cwd=root)
    files = sorted(set(os.fsdecode(p) for p in raw.split(b"\0") if p))
    paths = sorted(
        ((Path(p["path"]), name) for name, p in members.items()),
        key=lambda pair: len(pair[0].parts), reverse=True,
    )
    counts = {name: {"files": 0, "physical_lines": 0} for name in members}
    unowned = {"files": 0, "physical_lines": 0}
    for file in files:
        relative = Path(file)
        actual = root / relative
        if not actual.is_file() or actual.is_symlink() or not actual.resolve().is_relative_to(root):
            raise ValueError(f"tracked Rust path is missing, non-regular or outside checkout: {file}")
        lines = physical_lines(actual.read_bytes())
        owner = next((name for path, name in paths if relative.is_relative_to(path)), None)
        row = counts[owner] if owner is not None else unowned
        row["files"] += 1
        row["physical_lines"] += lines
    return {
        "schema_version": 1,
        "scope": "Git-tracked .rs paths, working-tree bytes, physical lines including blanks/comments",
        "totals": {key: sum(r[key] for r in counts.values()) + unowned[key]
                   for key in unowned},
        "packages": counts,
        "unowned": unowned,
    }


def catalog(members: dict, edges: list[dict]) -> str:
    lines = [
        "# Workspace catalog",
        "",
        "<!-- Generated by cargo xtask codegen workspace-catalog; do not edit. -->",
        "",
        "Workspace path dependencies from Cargo metadata. Counts include all declared",
        "dependency kinds and targets, irrespective of active features. Direct counts",
        "deduplicate the destination package. Transitive dependents exclude self.",
        "",
        f"Packages: {len(members)}.",
        "",
        "| Package | Path | Direct dependencies | Transitive dependents |",
        "| --- | --- | ---: | ---: |",
    ]
    for name, member in sorted(members.items()):
        direct = {e["to"] for e in edges if e["from"] == name}
        lines.append(f"| {name} | {member['path']} | {len(direct)} | "
                     f"{len(closure(name, edges, reverse=True))} |")
    return "\n".join(lines) + "\n"


def codegen(root: Path, members: dict, edges: list[dict], check: bool) -> int:
    rendered = catalog(members, edges)
    if not check:
        print(rendered, end="")
        return 0
    path = root / CATALOG
    if not path.is_file() or path.read_bytes() != rendered.encode("utf-8"):
        print(f"{CATALOG} is missing or stale; regenerate with cargo xtask codegen workspace-catalog",
              file=sys.stderr)
        return 1
    print(f"{CATALOG}: up to date")
    return 0


def audit(root: Path, strict: bool) -> int:
    checks = [
        ("enforced", ["bash", "scripts/check/owner_boundaries.sh"]),
        ("enforced", ["python3", "scripts/check/phase_spec_anchors.py"]),
        ("strict" if strict else "advisory",
         ["python3", "scripts/audit/nir_boundary_scan.py", "--fail-on-violation"] if strict
         else ["python3", "scripts/audit/nir_boundary_scan.py"]),
        ("strict" if strict else "advisory",
         ["python3", "scripts/audit/arch_isolation_scan.py", "--fail-on-finding"] if strict
         else ["python3", "scripts/audit/arch_isolation_scan.py"]),
    ]
    passed = True
    for mode, command in checks:
        print(f"\n==> [{mode}] {' '.join(command)}", flush=True)
        try:
            passed &= subprocess.run(command, cwd=root, check=False).returncode == 0
        except OSError as error:
            print(error, file=sys.stderr)
            passed = False
    print("\naudit: " + ("selected checks completed" if passed else "one or more checks failed"))
    return 0 if passed else 1


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    deps = sub.add_parser("deps")
    deps.add_argument("-p", "--package")
    sub.add_parser("stats")
    audit_parser = sub.add_parser("audit")
    audit_parser.add_argument("--strict", action="store_true")
    generate = sub.add_parser("codegen")
    generate.add_argument("generator", choices=["workspace-catalog"])
    generate.add_argument("--check", action="store_true")
    sub.add_parser("self-test")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "self-test":
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
            return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
        if args.command == "audit":
            return audit(ROOT, args.strict)
        members, edges = graph(metadata(ROOT), ROOT)
        if args.command == "codegen":
            return codegen(ROOT, members, edges, args.check)
        report = (dependencies(members, edges, args.package)
                  if args.command == "deps" else source_stats(ROOT, members))
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"workspace: {error}", file=sys.stderr)
        return 1


class Tests(unittest.TestCase):
    def example(self):
        def package(name, dependencies):
            return {"id": name, "name": name, "version": "1.0.0",
                    "manifest_path": str(ROOT / name / "Cargo.toml"),
                    "dependencies": dependencies}

        def dep(name, path, kind=None, optional=False):
            return {"name": name, "path": path, "kind": kind, "optional": optional,
                    "target": None, "rename": None}

        return graph({
            "workspace_members": ["a", "b", "c"],
            "packages": [
                package("a", [dep("b", str(ROOT / "b")), dep("c", None)]),
                package("b", [dep("c", str(ROOT / "c"), "dev", True)]),
                package("c", [dep("a", str(ROOT / "a"), "dev")]),
                package("outside", []),
            ],
        }, ROOT)

    def test_membership_and_path_identity(self):
        members, edges = self.example()
        self.assertEqual(sorted(members), ["a", "b", "c"])
        self.assertEqual(len(edges), 3)
        self.assertEqual(edges[1]["kind"], "dev")
        self.assertTrue(edges[1]["optional"])

    def test_closure_handles_cycles_and_reverse_edges(self):
        members, edges = self.example()
        report = dependencies(members, edges, "a")
        self.assertEqual(report["packages"]["a"]["dependencies"], ["b", "c"])
        self.assertEqual(report["packages"]["a"]["dependents"], ["b", "c"])
        with self.assertRaises(ValueError):
            dependencies(members, edges, "unknown")

    def test_catalog_is_deterministic(self):
        members, edges = self.example()
        text = catalog(members, edges)
        self.assertEqual(text, catalog(dict(reversed(list(members.items()))), edges[::-1]))
        self.assertIn("| a | a | 1 | 2 |", text)

    def test_physical_line_counts(self):
        for content, expected in [(b"", 0), (b"x", 1), (b"x\n", 1),
                                  (b"x\r\n\r\n", 2), (b"\nx", 2)]:
            self.assertEqual(physical_lines(content), expected)

    def test_catalog_check_rejects_missing_or_stale_output(self):
        members, edges = self.example()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / CATALOG
            self.assertEqual(codegen(root, members, edges, True), 1)
            path.parent.mkdir()
            path.write_text("stale\n", encoding="utf-8")
            self.assertEqual(codegen(root, members, edges, True), 1)
            path.write_bytes(catalog(members, edges).encode("utf-8"))
            self.assertEqual(codegen(root, members, edges, True), 0)


if __name__ == "__main__":
    sys.exit(main())
