#!/usr/bin/env python3
"""Report each workspace crate's departures from the standard layout (ADR 0029).

    crate_layout.py                 report every crate, exit 0
    crate_layout.py --crate NAME    report one crate
    crate_layout.py --enforce       exit 1 when any crate departs from the layout
    crate_layout.py --self-test     check the checker against a synthetic tree

Report-only while the migration runs; CI switches to --enforce when the last
crate has moved.
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path

TEST_PURPOSES = {
    "integration", "regression", "invariants", "property", "differential",
    "boundary", "determinism", "compatibility", "concurrency", "roundtrip",
    "golden",
}
BENCH_PURPOSES = {
    "throughput", "latency", "scaling", "allocation", "memory", "cold_start",
    "parallelism",
}
TEST_RE = re.compile(r"#\[(?:[\w:]+::)?test\b")


def rs_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return sorted(p for p in path.rglob("*.rs") if p.is_file())


def has_test_fn(paths: list[Path]) -> bool:
    return any(TEST_RE.search(p.read_text(errors="replace")) for p in paths)


def harness_false_targets(manifest: str, kind: str) -> set[str]:
    """Names of `[[kind]]` tables that set `harness = false`."""
    names = set()
    for block in re.split(r"(?m)^\s*\[", manifest):
        if not block.startswith(f"[{kind}]]"):
            continue
        name = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', block)
        if name and re.search(r"(?m)^\s*harness\s*=\s*false", block):
            names.add(name.group(1))
    return names


def check_crate(crate: Path) -> list[str]:
    findings: list[str] = []
    manifest_path = crate / "Cargo.toml"
    manifest = manifest_path.read_text() if manifest_path.is_file() else ""

    if not (crate / "README.md").is_file():
        findings.append("missing README.md")
    if (crate / "testdata").exists():
        findings.append("testdata/ should be fixtures/")
    for keep in sorted(crate.rglob(".gitkeep")):
        if "target" not in keep.relative_to(crate).parts:
            findings.append(f"placeholder {keep.relative_to(crate)}")
    if re.search(r"(?m)^\s*\[profile\.", manifest):
        findings.append("defines its own [profile.*] (profiles live in the root Cargo.toml)")
    if manifest and not re.search(r"(?ms)^\s*\[lints\]\s*\n\s*workspace\s*=\s*true", manifest):
        findings.append("does not inherit [workspace.lints]")

    tests = crate / "tests"
    if (tests / "common.rs").is_file():
        findings.append("tests/common.rs should be tests/common/mod.rs")
    if tests.is_dir():
        harness_false = harness_false_targets(manifest, "test")
        for entry in sorted(tests.iterdir()):
            stem = entry.stem
            if entry.is_file() and entry.suffix == ".rs":
                body = [entry] + rs_files(tests / stem) if (tests / stem).is_dir() else [entry]
            elif entry.is_dir() and (entry / "main.rs").is_file():
                body = rs_files(entry)
            else:
                continue
            if stem == "common":
                continue
            if stem not in TEST_PURPOSES:
                findings.append(f"tests/{entry.name} is not named for a test purpose")
            if stem not in harness_false and not has_test_fn(body):
                findings.append(f"tests/{entry.name} defines no #[test]")

    benches = crate / "benches"
    if (benches / "common.rs").is_file():
        findings.append("benches/common.rs should be benches/common/mod.rs")
    if benches.is_dir():
        harness_false = harness_false_targets(manifest, "bench")
        for entry in sorted(benches.iterdir()):
            if not (entry.is_file() and entry.suffix == ".rs"):
                continue
            stem = entry.stem
            if stem not in BENCH_PURPOSES:
                findings.append(f"benches/{entry.name} is not named for a measurement")
            if stem not in harness_false:
                findings.append(f"benches/{entry.name} has no [[bench]] harness = false")
    return findings


def crates_under(root: Path) -> list[Path]:
    return sorted(p.parent for p in (root / "crates").glob("*/Cargo.toml"))


def report(root: Path, only: str | None) -> int:
    total = 0
    clean = 0
    crates = [c for c in crates_under(root) if only is None or c.name == only]
    if only is not None and not crates:
        print(f"no crate named {only}", file=sys.stderr)
        return -1
    for crate in crates:
        findings = check_crate(crate)
        total += len(findings)
        if not findings:
            clean += 1
            continue
        print(f"{crate.name}: {len(findings)}")
        for finding in findings:
            print(f"  - {finding}")
    print(f"\n{clean}/{len(crates)} crates follow the layout; {total} departures (ADR 0029)")
    return total


def self_test() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        good = root / "crates" / "good"
        (good / "src").mkdir(parents=True)
        (good / "tests" / "common").mkdir(parents=True)
        (good / "benches" / "common").mkdir(parents=True)
        (good / "fixtures").mkdir()
        (good / "README.md").write_text("# good\n")
        (good / "Cargo.toml").write_text(
            '[package]\nname = "good"\n\n[lints]\nworkspace = true\n\n'
            '[[bench]]\nname = "scaling"\nharness = false\n'
        )
        (good / "src" / "lib.rs").write_text("pub fn f() {}\n")
        (good / "tests" / "regression.rs").write_text("#[test]\nfn t() {}\n")
        (good / "tests" / "common" / "mod.rs").write_text("pub fn helper() {}\n")
        (good / "benches" / "scaling.rs").write_text("fn main() {}\n")
        (good / "benches" / "common" / "mod.rs").write_text("\n")
        # A heavy crate's single binary with purpose modules.
        (good / "tests" / "integration" / "invariants").mkdir(parents=True)
        (good / "tests" / "integration" / "main.rs").write_text("mod invariants;\n")
        (good / "tests" / "integration" / "invariants" / "mod.rs").write_text(
            "#[test]\nfn holds() {}\n"
        )

        bad = root / "crates" / "bad"
        (bad / "tests").mkdir(parents=True)
        (bad / "benches").mkdir()
        (bad / "testdata").mkdir()
        (bad / "Cargo.toml").write_text('[package]\nname = "bad"\n\n[profile.release]\nlto = true\n')
        (bad / "tests" / "common.rs").write_text("pub fn helper() {}\n")
        (bad / "tests" / "elf_headers.rs").write_text("#[test]\nfn t() {}\n")
        (bad / "tests" / "golden.rs").write_text("fn nothing() {}\n")
        (bad / "benches" / "bad_bench.rs").write_text("fn main() {}\n")
        (bad / "testdata" / ".gitkeep").write_text("")

        failures = []
        got_good = check_crate(good)
        if got_good:
            failures.append(f"good crate reported {got_good}")
        got_bad = check_crate(bad)
        expected = [
            "missing README.md",
            "testdata/ should be fixtures/",
            "placeholder testdata/.gitkeep",
            "defines its own [profile.*]",
            "does not inherit [workspace.lints]",
            "tests/common.rs should be tests/common/mod.rs",
            "tests/elf_headers.rs is not named for a test purpose",
            "tests/golden.rs defines no #[test]",
            "benches/bad_bench.rs is not named for a measurement",
            "benches/bad_bench.rs has no [[bench]] harness = false",
        ]
        for want in expected:
            if not any(f.startswith(want) for f in got_bad):
                failures.append(f"bad crate missed: {want}")
        if len(got_bad) != len(expected):
            failures.append(f"bad crate reported {len(got_bad)} findings, expected {len(expected)}: {got_bad}")
    for failure in failures:
        print(f"self-test FAILED: {failure}", file=sys.stderr)
    if not failures:
        print("self-test passed")
    return 1 if failures else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--crate", help="report only this crate (directory name)")
    parser.add_argument("--enforce", action="store_true", help="exit 1 on any departure")
    parser.add_argument("--self-test", action="store_true", help="test the checker itself")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    total = report(args.root, args.crate)
    if total < 0:
        return 2
    return 1 if args.enforce and total else 0


if __name__ == "__main__":
    sys.exit(main())
