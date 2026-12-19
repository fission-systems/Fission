#!/usr/bin/env python3
"""Developer onboarding, offline release notes and PGO planning."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
TRIPLE = re.compile(r"[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+){2,}")
TOOLS = (
    ("git", ["git", "--version"], True),
    ("rustc", ["rustc", "--version"], True),
    ("cargo", ["cargo", "--version"], True),
    ("python3", [sys.executable, "--version"], True),
    ("bash", ["bash", "--version"], True),
    ("nextest", ["cargo", "nextest", "--version"], True),
    ("machete", ["cargo", "machete", "--version"], False),
    ("mkdocs", ["mkdocs", "--version"], False),
    ("llvm-cov", ["cargo", "llvm-cov", "--version"], False),
    ("gh", ["gh", "--version"], False),
)


def setup_report() -> dict:
    rows = []
    for name, command, required in TOOLS:
        try:
            result = subprocess.run(command, cwd=ROOT, capture_output=True,
                                    text=True, timeout=10, check=False)
            lines = (result.stdout + "\n" + result.stderr).strip().splitlines()
            available = result.returncode == 0
            version = lines[0] if available and lines else None
        except (OSError, subprocess.TimeoutExpired):
            available, version = False, None
        rows.append({"name": name, "required": required, "available": available,
                     "version": version})
    return {"schema_version": 1, "tools": rows,
            "ready": all(r["available"] for r in rows if r["required"]),
            "note": "Availability probe only; CI may require additional tools."}


def setup_plan(report: dict) -> dict:
    missing = {r["name"] for r in report["tools"] if not r["available"]}
    actions = {
        "git": "Install Git with your operating system's package manager.",
        "rustc": "Install Rust via rustup using the repository's required toolchain.",
        "cargo": "Install Cargo with the selected Rust toolchain.",
        "python3": "Install Python 3.12 or newer.",
        "bash": "Install Bash using your operating system's package manager.",
        "nextest": "cargo install cargo-nextest --locked",
        "machete": "cargo install cargo-machete --locked",
        "mkdocs": "Install scripts/ci/doc-check-requirements.txt in an isolated Python environment.",
        "llvm-cov": "cargo install cargo-llvm-cov --locked",
        "gh": "Install GitHub CLI using its official distribution.",
    }
    return {"schema_version": 1, "actions": [
        {"tool": name, "instruction": actions[name]} for name in sorted(missing)
    ], "note": "Plan only; no installation or configuration changes."}


def rustc_info() -> tuple[str, str, Path]:
    version = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, text=True)
    host = next((line[6:] for line in version.splitlines() if line.startswith("host: ")), "")
    sysroot = Path(subprocess.check_output(
        ["rustc", "--print", "sysroot"], cwd=ROOT, text=True).strip())
    if not TRIPLE.fullmatch(host) or not sysroot.is_absolute():
        raise ValueError("cannot determine Rust host and sysroot")
    return host, version.strip(), sysroot


def pgo_plan(host: str, version: str, sysroot: Path, out: Path, jobs: int, root: Path) -> dict:
    if not TRIPLE.fullmatch(host) or not 1 <= jobs <= 4:
        raise ValueError("invalid native host or job limit")
    if out.exists() or out.is_symlink() or not out.parent.is_dir():
        raise ValueError("PGO output must be a fresh directory with an existing parent")
    out = out.resolve()
    if any(c in str(out) for c in ("\x00", "\x1f", "\n", "\r")):
        raise ValueError("PGO output contains an invalid separator")
    config = tomllib.loads((root / ".cargo/config.toml").read_text(encoding="utf-8"))
    flags = config.get("target", {}).get(host, {}).get("rustflags", [])
    if not isinstance(flags, list) or not all(isinstance(f, str) and "\x1f" not in f for f in flags):
        raise ValueError("expected explicit array of repository target rustflags")
    if any("profile-generate" in f or "profile-use" in f for f in flags):
        raise ValueError("repository target flags already contain PGO instrumentation")
    raw = out / "raw"
    merged = out / "merged.profdata"
    profdata = sysroot / "lib" / "rustlib" / host / "bin" / "llvm-profdata"
    if host.endswith("windows-msvc") or "windows" in host.split("-"):
        profdata = profdata.with_suffix(".exe")
    executable = "fission_cli.exe" if "windows" in host.split("-") else "fission_cli"
    build = ["cargo", "build", "--locked", "--release", "-p", "fission-cli",
             "--target", host, "--jobs", str(jobs)]

    def stage(name: str, extra: list[str]) -> dict:
        target_dir = out / name
        return {"argv": build.copy(),
                "env": {"CARGO_TARGET_DIR": str(target_dir),
                        "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(flags + extra)},
                "binary": str(target_dir / host / "release" / executable)}

    generate = stage("instrumented", ["-Cprofile-generate=" + str(raw)])
    use = stage("optimized", ["-Cprofile-use=" + str(merged),
                             "-Cllvm-args=-pgo-warn-missing-function"])
    return {
        "schema_version": 1, "status": "plan_only", "host": host,
        "rustc": version, "output": str(out), "jobs": jobs,
        "llvm_profdata": str(profdata), "llvm_profdata_present": profdata.is_file(),
        "baseline": stage("baseline", []), "instrumented": generate,
        "training": {"binary": generate["binary"], "profile_directory": str(raw),
                     "requirement": "Run representative authorized workloads; no workload is selected or executed."},
        "merge": {"argv": [str(profdata), "merge", "-o", str(merged), str(raw)]},
        "optimized": use,
        "requirements": [
            "Use a clean fixed revision, matching toolchain and identical features across all stages.",
            "Review inherited Cargo configuration and environment; encoded flags include only repository target rustflags.",
            "Create fresh output and raw directories, and use the matching llvm-tools-preview component.",
            "Run only on an approved build host; check semantic correctness and compare independent baseline measurements.",
        ],
        "note": "No directory created, no build, training or profile merge executed.",
    }


def render_notes(data: Path, version: str, previous: Path | None) -> int:
    # Existing release renderer owns the release-note classification and format.
    args = [sys.executable, "scripts/release/draft_notes.py", "render",
            "--data", str(data.resolve()), "--version", version, "--out", "-"]
    if previous is not None:
        args.extend(["--previous-notes", str(previous.resolve())])
    return subprocess.run(args, cwd=ROOT, check=False).returncode


def check_notes(data: Path, version: str) -> int:
    return subprocess.run(
        [sys.executable, "scripts/release/draft_notes.py", "bump",
         "--data", str(data.resolve()), "--version", version],
        cwd=ROOT, check=False,
    ).returncode


def ci_check() -> int:
    """Run the same bounded helper checks from CLI and the xtask test harness."""
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        return 1
    return subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "scripts/release",
         "-p", "test_draft_notes.py"],
        cwd=ROOT, check=False,
    ).returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("setup")
    setup.add_argument("action", choices=["check", "plan"])
    changelog = commands.add_parser("changelog").add_subparsers(dest="action", required=True)
    for action in ("render", "check"):
        task = changelog.add_parser(action)
        task.add_argument("--data", type=Path, required=True)
        task.add_argument("--version", required=True)
        if action == "render":
            task.add_argument("--previous-notes", type=Path)
    pgo = commands.add_parser("pgo")
    pgo.add_argument("action", choices=["plan"])
    pgo.add_argument("--out", type=Path, required=True)
    pgo.add_argument("--jobs", type=int, choices=range(1, 5), default=2)
    ci = commands.add_parser("ci")
    ci.add_argument("action", choices=["check"])
    args = parser.parse_args(argv)
    try:
        if args.command == "setup":
            report = setup_report()
            if args.action == "plan":
                print(json.dumps(setup_plan(report), indent=2))
                return 0
            print(json.dumps(report, indent=2))
            return 0 if report["ready"] else 1
        if args.command == "changelog":
            if args.action == "check":
                return check_notes(args.data, args.version)
            return render_notes(args.data, args.version, args.previous_notes)
        if args.command == "pgo":
            host, version, sysroot = rustc_info()
            print(json.dumps(pgo_plan(host, version, sysroot, args.out, args.jobs, ROOT),
                             indent=2))
            return 0
        return ci_check()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"lifecycle: {error}", file=sys.stderr)
        return 1


class Tests(unittest.TestCase):
    def test_setup_required_and_optional(self):
        with patch("subprocess.run") as run:
            run.side_effect = [
                subprocess.CompletedProcess([], 1 if name == "machete" else 0,
                                            stdout="version", stderr="")
                for name, _, _ in TOOLS
            ]
            report = setup_report()
            self.assertTrue(report["ready"])
            self.assertEqual([r["tool"] for r in setup_plan(report)["actions"]], ["machete"])

    def test_pgo_stage_flags_and_fresh_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / ".cargo").mkdir()
            (root / ".cargo/config.toml").write_text(
                '[target.aarch64-apple-darwin]\nrustflags = ["-C", "split-debuginfo=unpacked"]\n')
            out = root / "new"
            plan = pgo_plan("aarch64-apple-darwin", "fixture", root, out, 2, root)
            self.assertFalse(out.exists())
            self.assertEqual(plan["baseline"]["argv"], plan["optimized"]["argv"])
            self.assertEqual(plan["baseline"]["env"]["CARGO_ENCODED_RUSTFLAGS"],
                             "-C\x1fsplit-debuginfo=unpacked")
            self.assertIn("-Cprofile-generate=", plan["instrumented"]["env"]["CARGO_ENCODED_RUSTFLAGS"])
            self.assertIn("-Cprofile-use=", plan["optimized"]["env"]["CARGO_ENCODED_RUSTFLAGS"])
            self.assertEqual(len({plan[s]["env"]["CARGO_TARGET_DIR"]
                                  for s in ("baseline", "instrumented", "optimized")}), 3)
            out.mkdir()
            with self.assertRaises(ValueError):
                pgo_plan("aarch64-apple-darwin", "fixture", root, out, 2, root)

    def test_changelog_uses_existing_offline_renderer(self):
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0)) as run:
            self.assertEqual(render_notes(Path("prs.json"), "v1.2.0", None), 0)
            argv = run.call_args.args[0]
            self.assertEqual(argv[1:3], ["scripts/release/draft_notes.py", "render"])
            self.assertEqual(argv[-2:], ["--out", "-"])


if __name__ == "__main__":
    sys.exit(main())
