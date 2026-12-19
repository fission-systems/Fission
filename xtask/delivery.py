#!/usr/bin/env python3
"""Read-only delivery checks and explicit local archive packaging."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
TARGET = re.compile(r"[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+){2,}")
SHA256 = re.compile(r"[0-9a-f]{64}")


def resources(text: str) -> dict:
    entries = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) not in (4, 5) or (len(fields) == 5 and fields[4] != "optional"):
            raise ValueError(f"resources.lock:{number}: invalid fields or policy")
        name, version, digest, url = fields[:4]
        parsed = urlsplit(url)
        if (
            not TOKEN.fullmatch(name)
            or not TOKEN.fullmatch(version)
            or not SHA256.fullmatch(digest)
            or parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or name in entries
        ):
            raise ValueError(f"resources.lock:{number}: invalid or duplicate resource")
        entries[name] = {
            "version": version, "sha256": digest, "url": url,
            "optional": len(fields) == 5,
        }
    if not entries:
        raise ValueError("resources.lock contains no entries")
    return entries


def verify_archive(entries: dict, name: str, archive: Path) -> bool:
    if name not in entries:
        raise ValueError(f"unknown pinned resource: {name}")
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return digest == entries[name]["sha256"]


def package_plan(target: str, binary: Path, out: Path) -> dict:
    if not TARGET.fullmatch(target):
        raise ValueError("expected a target triple, not a path or option")
    windows = "windows" in target.split("-")
    expected = "fission_cli.exe" if windows else "fission_cli"
    if binary.name != expected or not binary.is_file() or binary.is_symlink():
        raise ValueError(f"expected an existing {expected} file")
    if out.exists() or out.is_symlink():
        raise ValueError("output directory must not already exist")
    if not out.parent.is_dir():
        raise ValueError("output parent must already exist")
    archive = f"fission-{target}" + (".zip" if windows else ".tar.gz")
    return {
        "target": target, "binary": str(binary.resolve()),
        "output": str(out.resolve()), "archive": archive,
        "checksum": archive + ".sha256",
        "note": "Packages an existing file; does not establish its target architecture or release identity.",
    }


def pack(plan: dict) -> int:
    out = Path(plan["output"])
    # Claim a new directory before the canonical packaging script writes.
    out.mkdir(exist_ok=False)
    subprocess.run(
        ["bash", "scripts/release/package.sh", "binary",
         plan["target"], plan["binary"], str(out)],
        cwd=ROOT, check=True,
    )
    archive = out / plan["archive"]
    checksum = out / plan["checksum"]
    with archive.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    expected = checksum.read_text(encoding="utf-8").split()
    if expected != [actual, archive.name]:
        raise ValueError("package checksum does not match produced archive")
    print(f"verified package checksum: {archive}")
    return 0


def run_script(path: str, args: list[str]) -> int:
    return subprocess.run([sys.executable, path, *args], cwd=ROOT, check=False).returncode


def docs_check(base: str, anchors_only: bool) -> int:
    result = run_script("scripts/check/phase_spec_anchors.py", [])
    if result or anchors_only:
        return result
    commit = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", base + "^{commit}"],
        cwd=ROOT, text=True,
    ).strip()
    return run_script("scripts/ci/check_docs.py", ["--base", commit])


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    commands = p.add_subparsers(dest="command", required=True)
    docs = commands.add_parser("docs").add_subparsers(dest="action", required=True)
    check = docs.add_parser("check")
    scope = check.add_mutually_exclusive_group()
    scope.add_argument("--base", default="origin/main")
    scope.add_argument("--anchors-only", action="store_true")
    dist = commands.add_parser("dist").add_subparsers(dest="action", required=True)
    for action in ("plan", "pack"):
        task = dist.add_parser(action)
        task.add_argument("--target", required=True)
        task.add_argument("--binary", type=Path, required=True)
        task.add_argument("--out", type=Path, required=True)
    res = commands.add_parser("resources").add_subparsers(dest="action", required=True)
    res.add_parser("list")
    res.add_parser("check")
    verify = res.add_parser("verify")
    verify.add_argument("name")
    verify.add_argument("--archive", required=True, type=Path)
    cov = commands.add_parser("coverage").add_subparsers(dest="action", required=True)
    summary = cov.add_parser("summary")
    summary.add_argument("--lcov", required=True, type=Path)
    summary.add_argument("--crate", default="fission-pcode")
    summary.add_argument("--threshold", required=True)
    summary.add_argument("--format", choices=["text", "json"], default="text")
    summary.add_argument("--generate-outcome", default="success",
                         choices=["success", "failure", "cancelled", "skipped"])
    commands.add_parser("self-test")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "self-test":
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
            return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
        if args.command == "docs":
            return docs_check(args.base, args.anchors_only)
        if args.command == "dist":
            plan = package_plan(args.target, args.binary, args.out)
            if args.action == "plan":
                print(json.dumps(plan, indent=2, sort_keys=True))
                return 0
            return pack(plan)
        if args.command == "resources":
            entries = resources((ROOT / "resources.lock").read_text(encoding="utf-8"))
            if args.action == "list":
                print(json.dumps(entries, indent=2, sort_keys=True))
            elif args.action == "check":
                print(f"resources.lock: {len(entries)} valid entries (format only)")
            else:
                if not verify_archive(entries, args.name, args.archive):
                    raise ValueError("archive digest does not match resources.lock")
                print(f"{args.name}: archive SHA-256 matches lock (not installed)")
            return 0
        coverage_args = [
            "--lcov", str(args.lcov.resolve()), "--target-crate", args.crate,
            "--threshold", args.threshold, "--generate-outcome", args.generate_outcome,
            "--step-summary", "", "--github-output", "",
        ]
        if args.format == "text":
            return run_script("scripts/ci/coverage_summary.py", coverage_args)
        # The existing CI checker owns the schema and evidence status. Its
        # Markdown output is deliberately not mixed with JSON on stdout.
        with tempfile.TemporaryDirectory(prefix="fission-coverage-") as temp:
            summary = Path(temp) / "summary.json"
            result = subprocess.run(
                [sys.executable, "scripts/ci/coverage_summary.py", *coverage_args,
                 "--json-out", str(summary)],
                cwd=ROOT, stdout=subprocess.DEVNULL, check=False,
            )
            if not summary.is_file():
                raise ValueError("coverage checker did not produce JSON evidence")
            print(summary.read_text(encoding="utf-8"), end="")
            return result.returncode

    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"delivery: {error}", file=sys.stderr)
        return 1


class Tests(unittest.TestCase):
    def test_docs_scope_and_verified_base(self):
        with patch(__name__ + ".run_script", return_value=0) as run:
            with patch("subprocess.check_output", return_value="abc123\n") as git:
                self.assertEqual(docs_check("origin/main", True), 0)
                git.assert_not_called()
                run.assert_called_once_with("scripts/check/phase_spec_anchors.py", [])
                run.reset_mock()
                self.assertEqual(docs_check("origin/main", False), 0)
                self.assertEqual(run.call_count, 2)
                run.assert_called_with("scripts/ci/check_docs.py", ["--base", "abc123"])
        with patch(__name__ + ".run_script", return_value=1) as run:
            self.assertEqual(docs_check("origin/main", False), 1)
            run.assert_called_once()

    def test_resource_policy_and_duplicate(self):
        row = "fid fid-1 " + "a" * 64 + " https://example.com/fid.tar.gz optional"
        self.assertTrue(resources(row)["fid"]["optional"])
        for malformed in (row + "\n" + row, row + " extra", row.replace("optional", "bad"),
                          row.replace("https://", "http://"), row.replace("a" * 64, "abc")):
            with self.assertRaises(ValueError):
                resources(malformed)

    def test_archive_hash(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp) / "archive"
            archive.write_bytes(b"fixture")
            digest = hashlib.sha256(b"fixture").hexdigest()
            entries = resources(f"fid fid-1 {digest} https://example.com/fixture")
            self.assertTrue(verify_archive(entries, "fid", archive))
            archive.write_bytes(b"changed")
            self.assertFalse(verify_archive(entries, "fid", archive))

    def test_pack_plan_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binary = root / "fission_cli"
            binary.write_bytes(b"fixture")
            out = root / "new"
            plan = package_plan("aarch64-apple-darwin", binary, out)
            self.assertEqual(plan["archive"], "fission-aarch64-apple-darwin.tar.gz")
            self.assertFalse(out.exists())
            for target in ("../other", "--foo", "bad", "x86_64-pc-windows-msvc"):
                with self.assertRaises(ValueError):
                    package_plan(target, binary, out)
            out.mkdir()
            with self.assertRaises(ValueError):
                package_plan("aarch64-apple-darwin", binary, out)


if __name__ == "__main__":
    sys.exit(main())
