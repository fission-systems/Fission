#!/usr/bin/env python3
"""Fail if crate Rust sources reference the repo benchmark corpus or its manifests.

Every `.rs` file under `crates/` counts: `src/`, `tests/`, `benches/`,
`examples/` and `build.rs` alike (AGENTS.md: "never reference the repo
`benchmark/` corpus from crate source, tests, or benches"). A reference is
either a known corpus token or a path into the repo's `benchmark/` directory,
spelled as a string (`"benchmark/..."`, `"../../benchmark"`) or as a path
component (`.join("benchmark")`). Comments are skipped.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


FORBIDDEN = (
    "benchmark/binary/",
    "samples/windows/",
    "test_functions.exe",
    "canonical_rows.json",
    "smoke_corpus.json",
    "release_corpus.json",
    "parity_corpus.json",
)

# `benchmark` as a whole path component inside a string literal: preceded by
# the opening quote or a `/`, followed by a `/` or the closing quote. Prose in
# a string ("for benchmark/operator batches") has a space before it and does
# not match; `microbenchmark/` or `freshbench` do not either.
BENCHMARK_DIR = re.compile(r'(?:"|/)benchmark(?:/|")')

# A bare `"benchmark"` (no `/` on either side) is a path only where a path is
# being built: `.join("benchmark")`, `.push(...)`, `Path::new(...)`,
# `PathBuf::from(...)`. Elsewhere it is an identifier (a clap argument id in
# `conflicts_with = "benchmark"`, a JSON key, a mode name) and says nothing
# about the corpus.
BARE_BENCHMARK = '"benchmark"'
PATH_CALL_BEFORE = re.compile(r'(?:\.join|\.push|Path::new|PathBuf::from)\(\s*$')

# Build output is not source.
SKIPPED_DIRS = {"target"}


def strip_line_comment(line: str) -> str | None:
    stripped = line.strip()
    if stripped.startswith("//"):
        return None
    if "//" in line:
        code, _, _rest = line.partition("//")
        return None if code.strip() == "" else code.rstrip("\n")
    return line.rstrip("\n")


def benchmark_dir_reference(code: str) -> str | None:
    for match in BENCHMARK_DIR.finditer(code):
        if match.group(0) != BARE_BENCHMARK or PATH_CALL_BEFORE.search(code[: match.start()]):
            return match.group(0)
    return None


def scan_file(path: Path) -> list[tuple[str, int]]:
    hits: list[tuple[str, int]] = []
    try:
        body = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SystemExit(f"cannot read {path}: {exc}") from exc
    for lineno, line in enumerate(body.splitlines(), start=1):
        kept = strip_line_comment(line)
        if kept is None or not kept.strip():
            continue
        needle = next((n for n in FORBIDDEN if n in kept), None)
        if needle is None:
            needle = benchmark_dir_reference(kept)
        if needle is not None:
            hits.append((needle, lineno))
    return hits


def crate_sources(crates: Path) -> list[Path]:
    return sorted(
        path
        for path in crates.rglob("*.rs")
        if path.is_file() and not SKIPPED_DIRS.intersection(path.relative_to(crates).parts)
    )


def find_failures(root: Path) -> list[str]:
    failures: list[str] = []
    for path in crate_sources(root / "crates"):
        for needle, lineno in scan_file(path):
            rel = path.relative_to(root)
            failures.append(f"{rel}:{lineno}: forbidden reference {needle!r}")
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="repository root",
    )
    args = parser.parse_args(argv)
    root: Path = args.root
    if not (root / "crates").is_dir():
        print(f"error: missing {root / 'crates'}", file=sys.stderr)
        return 2

    failures = find_failures(root)
    if failures:
        print(
            "crate sources must not reference the benchmark corpus or its manifests:\n",
            file=sys.stderr,
        )
        for line in failures:
            print(line, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
