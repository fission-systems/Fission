#!/usr/bin/env python3
"""Fail when docs/architecture/PHASES.md no longer matches the code it describes.

Three checks, all textual and cheap:

1. Every line of the anchors block (between the `phase-spec-anchors:begin` and
   `:end` markers) names a file that exists and an identifier that occurs in it
   as a whole word. A rename or a move that leaves the spec stale fails here.
2. Every backticked `crates/...` path anywhere in the file exists.
3. The `IrStage` and `IrInvariant` variant lists in the file equal the enums in
   `crates/fission-midend-core/src/ir/validation.rs`, in order.

Each run also checks itself: a made-up anchor and a made-up path must be
reported, so a checker that accepts everything cannot pass.

    python3 scripts/check/phase_spec_anchors.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = Path("docs/architecture/PHASES.md")
VALIDATION = Path("crates/fission-midend-core/src/ir/validation.rs")
ENUMS = ("IrStage", "IrInvariant")

ANCHORS = re.compile(
    r"<!-- phase-spec-anchors:begin -->(.*?)<!-- phase-spec-anchors:end -->", re.S
)
CRATE_PATH = re.compile(r"`(crates/[A-Za-z0-9_./-]+?)/?`")


def anchor_lines(spec: str) -> list[tuple[str, str]]:
    match = ANCHORS.search(spec)
    if not match:
        return []
    pairs = []
    for line in match.group(1).splitlines():
        line = line.strip()
        if not line or line.startswith("```"):
            continue
        parts = line.split()
        if len(parts) != 2:
            pairs.append((line, ""))
        else:
            pairs.append((parts[0], parts[1]))
    return pairs


def check_anchors(root: Path, spec: str) -> list[str]:
    pairs = anchor_lines(spec)
    if not pairs:
        return [f"{SPEC}: no anchors block"]
    errors = []
    for path, ident in pairs:
        if not ident:
            errors.append(f"{SPEC}: malformed anchor line {path!r} (want: <path> <identifier>)")
            continue
        file = root / path
        if not file.is_file():
            errors.append(f"{SPEC}: anchor file {path} does not exist")
            continue
        if not re.search(rf"(?<![A-Za-z0-9_]){re.escape(ident)}(?![A-Za-z0-9_])", file.read_text(errors="replace")):
            errors.append(f"{SPEC}: `{ident}` no longer occurs in {path}")
    return errors


def check_paths(root: Path, spec: str) -> list[str]:
    errors = []
    for path in sorted(set(CRATE_PATH.findall(spec))):
        if not (root / path).exists():
            errors.append(f"{SPEC}: path `{path}` does not exist")
    return errors


def enum_variants(source: str, name: str) -> list[str]:
    match = re.search(rf"pub enum {name}\s*\{{(.*?)\n\}}", source, re.S)
    if not match:
        return []
    body = re.sub(r"//[^\n]*", "", match.group(1))
    return re.findall(r"^\s*([A-Z][A-Za-z0-9]*)\s*[,({]", body, re.M)


def documented_variants(spec: str, name: str) -> list[str]:
    # A bullet "- `Name`: `A`, `B`, ..." that may wrap onto indented lines.
    match = re.search(rf"^- `{name}`:(.*?)(?=^\S|^- |\n\n)", spec, re.S | re.M)
    if not match:
        return []
    return re.findall(r"`([A-Z][A-Za-z0-9]*)`", match.group(1))


def check_enums(root: Path, spec: str) -> list[str]:
    source = (root / VALIDATION).read_text()
    errors = []
    for name in ENUMS:
        code = enum_variants(source, name)
        doc = documented_variants(spec, name)
        if not code:
            errors.append(f"{VALIDATION}: enum {name} not found")
        elif code != doc:
            errors.append(
                f"{SPEC}: `{name}` variants {doc} do not match {VALIDATION}: {code}"
            )
    return errors


def check(root: Path, spec: str) -> list[str]:
    return check_anchors(root, spec) + check_paths(root, spec) + check_enums(root, spec)


def self_test(root: Path, spec: str) -> list[str]:
    """The checker must reject a spec with a made-up anchor and a made-up path."""
    broken = spec.replace(
        "<!-- phase-spec-anchors:end -->",
        "crates/fission-midend-core/src/ir/validation.rs NoSuchIdentifierAnywhere\n"
        "<!-- phase-spec-anchors:end -->",
    ) + "\n`crates/no-such-crate/src/lib.rs`\n"
    found = check(root, broken)
    want = ("NoSuchIdentifierAnywhere", "crates/no-such-crate/src/lib.rs")
    return [
        f"self-test: the checker did not report {needle}"
        for needle in want
        if not any(needle in error for error in found)
    ]


def main() -> int:
    spec = (ROOT / SPEC).read_text()
    errors = self_test(ROOT, spec) + check(ROOT, spec)
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        print(
            f"{len(errors)} problem(s). Update {SPEC} (its tables and anchors) "
            "in the same change as the code.",
            file=sys.stderr,
        )
        return 1
    print(f"{SPEC}: {len(anchor_lines(spec))} anchors, paths and enum lists match the code")
    return 0


if __name__ == "__main__":
    sys.exit(main())
