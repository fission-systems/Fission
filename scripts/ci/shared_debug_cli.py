#!/usr/bin/env python3
"""Bind a shared debug CLI to the current CI run and checked-out source."""

import argparse
import hashlib
import json
import os
import platform
import subprocess
from pathlib import Path

BINARY = "fission_cli"
MANIFEST = "identity.json"


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def identity(root: Path) -> dict:
    sha = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=root, text=True
    ).strip()
    if sha != os.environ["GITHUB_SHA"]:
        raise ValueError("checkout does not match GITHUB_SHA")
    return {
        "schema": 1,
        "repository": os.environ["GITHUB_REPOSITORY"],
        "run_id": os.environ["GITHUB_RUN_ID"],
        "source_sha": sha,
        "profile": "debug",
        "features": "default",
        "os": platform.system(),
        "arch": platform.machine(),
        "cargo_lock_sha256": digest(root / "Cargo.lock"),
        "resources_lock_sha256": digest(root / "resources.lock"),
    }


def metadata(directory: Path, expected: dict) -> dict:
    binary = directory / BINARY
    regular = binary.is_file() and not binary.is_symlink()
    if not regular or binary.stat().st_size == 0:
        raise ValueError("missing, empty or non-regular shared CLI")
    return {**expected, "binary_sha256": digest(binary), "bytes": binary.stat().st_size}


def seal(directory: Path, expected: dict) -> None:
    manifest = directory / MANIFEST
    # Refuse to overwrite an existing manifest (including symlinks).
    with manifest.open("x", encoding="utf-8") as stream:
        json.dump(metadata(directory, expected), stream, sort_keys=True)
        stream.write("\n")


def verify(directory: Path, expected: dict) -> None:
    manifest = directory / MANIFEST
    if manifest.is_symlink():
        raise ValueError("shared CLI manifest must not be a symlink")
    actual = json.loads(manifest.read_text(encoding="utf-8"))
    if actual != metadata(directory, expected):
        raise ValueError("shared CLI identity or digest mismatch")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["seal", "verify"])
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        expected = identity(Path.cwd())
        if args.action == "seal":
            seal(args.directory, expected)
        else:
            verify(args.directory, expected)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Shared debug CLI rejected: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
