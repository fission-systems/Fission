#!/usr/bin/env python3
"""Refuse a release whose tag and binary disagree (#1208).

  check_identity.py source   --tag vX.Y.Z [--root .]
      The tag, without its `v`, equals the [package] version of
      crates/fission-cli/Cargo.toml. A prerelease tag (v0.5.0-rc.1) needs the
      same prerelease version in Cargo.toml. Run before any build.

  check_identity.py status   --tag vX.Y.Z --sha <commit> [--version X.Y.Z] < status.json
      The JSON of `fission_cli resources status --json` from a packaged
      binary: its embedded build tag and commit are the release's, and it
      resolved no resource bundle (manifest state "embedded"): the binary
      carries its resources (ADR 0022), and a bundle found beside it would
      override them.

Exit status 1 lists every disagreement. Stdlib only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


def cargo_version(root: Path) -> str:
    text = (root / "crates" / "fission-cli" / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'^\[package\][^\[]*?^version\s*=\s*"([^"]+)"', text, re.MULTILINE | re.DOTALL)
    if not m:
        raise SystemExit("check_identity: no [package] version in crates/fission-cli/Cargo.toml")
    return m.group(1)


def check_source(tag: str, root: Path) -> list[str]:
    version = cargo_version(root)
    if tag.removeprefix("v") != version:
        return [f"tag {tag} is not crates/fission-cli/Cargo.toml version {version}"]
    return []


def expect(problems: list[str], what: str, actual, wanted) -> None:
    if wanted is not None and actual != wanted:
        problems.append(f"{what} is {actual!r}, expected {wanted!r}")


def check_status(status: dict, tag: str, sha: str, version: str | None) -> list[str]:
    problems: list[str] = []
    build = status.get("build") or {}
    expect(problems, "binary tag", build.get("tag"), tag)
    expect(problems, "binary commit", build.get("sha"), sha)
    expect(problems, "binary version", build.get("version"), version)
    manifest = status.get("resource_manifest") or {}
    expect(problems, "resource manifest state", manifest.get("state"), "embedded")
    if manifest.get("state") != "embedded" and manifest.get("detail"):
        problems.append(f"resource manifest: {manifest['detail']}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_source = sub.add_parser("source")
    p_source.add_argument("--tag", required=True)
    p_source.add_argument("--root", type=Path, default=Path("."))
    p_status = sub.add_parser("status")
    p_status.add_argument("--tag", required=True)
    p_status.add_argument("--sha", required=True)
    p_status.add_argument("--version")
    args = parser.parse_args(argv)

    if args.cmd == "source":
        problems = check_source(args.tag, args.root)
    else:
        problems = check_status(json.load(sys.stdin), args.tag, args.sha, args.version)

    for problem in problems:
        print(f"check_identity {args.cmd}: {problem}", file=sys.stderr)
    if not problems:
        print(f"check_identity {args.cmd}: {args.tag} agrees")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
