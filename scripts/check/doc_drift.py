#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail when hand-maintained documentation drifts from the tree it describes.

    doc_drift.py            run every check, exit 1 on any finding
    doc_drift.py --list     print the checks and what each one compares

Checks (each reads files only; no build, no network):

  project-map     every `[workspace] members` path of the root Cargo.toml appears in
                  docs/PROJECT_MAP.md, and every `crates/<name>` that opens a row of
                  its tables is a directory that exists.
  adr-index       every docs/adr/NNNN-*.md (except the 0000 template) is linked from
                  docs/adr/README.md, every link there resolves, and the table lists
                  the numbers in increasing order.
  readme-parity   README.ko.md, README.ja.md and README.zh-CN.md keep the shape of
                  README.md: the same number of `##` / `###` headings, the same
                  number of fenced code blocks, and the same relative link targets
                  (the links between the language editions themselves are ignored).
                  Prose is not compared, so a translation can lag in wording; what
                  it cannot do unnoticed is lose or gain a section, an install
                  command or a link.

A finding names the file and the thing to change. The fix is always in the document.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

PROJECT_MAP = Path("docs/PROJECT_MAP.md")
ADR_DIR = Path("docs/adr")
ADR_INDEX = ADR_DIR / "README.md"
README_BASE = Path("README.md")
README_TRANSLATIONS = (
    Path("README.ko.md"),
    Path("README.ja.md"),
    Path("README.zh-CN.md"),
)

FENCE = re.compile(r"(?ms)^[ \t]*(```|~~~).*?^[ \t]*\1[ \t]*$")
LINK = re.compile(r"\]\(<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\)")
EXTERNAL = re.compile(r"^(?:[a-z][a-z0-9+.-]*:|#|//)", re.I)
ADR_FILE = re.compile(r"^(\d{4})-.+\.md$")
MAP_ROW_CRATE = re.compile(r"(?m)^\|\s*\[?`?(crates/[A-Za-z0-9_./-]+?)`?\]?\s*[(|]")


def strip_code(text: str) -> str:
    """Text without fenced code blocks, so a shell example is not read as a link."""
    return FENCE.sub("", text)


def read(root: Path, rel: Path) -> str:
    return (root / rel).read_text(encoding="utf-8")


def missing(rel: Path) -> list[str]:
    return [f"{rel}: missing"]


def workspace_members(root: Path) -> list[str]:
    manifest = tomllib.loads(read(root, Path("Cargo.toml")))
    return list(manifest.get("workspace", {}).get("members", []))


def mentions_path(text: str, path: str) -> bool:
    """`path` appears in `text` as a whole path (not as a prefix of a longer name)."""
    return re.search(rf"(?<![\w./-]){re.escape(path)}(?![\w-])", text) is not None


def relative_targets(text: str) -> list[str]:
    """Link targets of `text` that stay in the repository, without `#fragment`."""
    return [
        target.split("#", 1)[0]
        for target in LINK.findall(strip_code(text))
        if not EXTERNAL.match(target)
    ]


# --- project-map -------------------------------------------------------------


def undescribed_members(root: Path, text: str) -> list[str]:
    return [
        f"{PROJECT_MAP}: workspace member `{member}` is not described; "
        "add a row to the crate table"
        for member in workspace_members(root)
        if not mentions_path(text, member)
    ]


def rows_without_directory(root: Path, text: str) -> list[str]:
    paths = (m.group(1).rstrip("/") for m in MAP_ROW_CRATE.finditer(text))
    return [
        f"{PROJECT_MAP}: row names `{path}`, which is not a directory; "
        "remove or correct the row"
        for path in paths
        if not (root / path).is_dir()
    ]


def check_project_map(root: Path) -> list[str]:
    if not (root / PROJECT_MAP).is_file():
        return missing(PROJECT_MAP)
    text = read(root, PROJECT_MAP)
    return undescribed_members(root, text) + rows_without_directory(root, text)


# --- adr-index ---------------------------------------------------------------


def adr_files(root: Path) -> list[str]:
    return sorted(
        p.name
        for p in (root / ADR_DIR).glob("[0-9][0-9][0-9][0-9]-*.md")
        if not p.name.startswith("0000-")
    )


def unindexed_adrs(on_disk: list[str], linked: list[str]) -> list[str]:
    return [
        f"{ADR_INDEX}: {name} is not in the table; add a row"
        for name in on_disk
        if name not in linked
    ]


def dead_adr_links(root: Path, linked: list[str]) -> list[str]:
    return [
        f"{ADR_INDEX}: links {target}, which does not exist"
        for target in sorted(set(linked))
        if target.endswith(".md") and not (root / ADR_DIR / target).is_file()
    ]


def unordered_adr_rows(linked: list[str]) -> list[str]:
    matches = (ADR_FILE.match(t) for t in linked if t != "0000-template.md")
    numbers = [int(m.group(1)) for m in matches if m]
    if numbers == sorted(numbers):
        return []
    return [f"{ADR_INDEX}: table rows are not in increasing ADR number order"]


def duplicate_adr_numbers(on_disk: list[str]) -> list[str]:
    by_number: dict[str, list[str]] = {}
    for name in on_disk:
        by_number.setdefault(name[:4], []).append(name)
    return [
        f"{ADR_DIR}: number {number} is shared by {' and '.join(names)}"
        for number, names in sorted(by_number.items())
        if len(names) > 1
    ]


def check_adr_index(root: Path) -> list[str]:
    if not (root / ADR_INDEX).is_file():
        return missing(ADR_INDEX)
    linked = relative_targets(read(root, ADR_INDEX))
    on_disk = adr_files(root)
    return (
        unindexed_adrs(on_disk, linked)
        + dead_adr_links(root, linked)
        + unordered_adr_rows(linked)
        + duplicate_adr_numbers(on_disk)
    )


# --- readme-parity -----------------------------------------------------------

Shape = dict[str, "int | set[str]"]


def readme_shape(text: str) -> Shape:
    body = strip_code(text)
    editions = {README_BASE.name, *(p.name for p in README_TRANSLATIONS)}
    return {
        "`##` headings": len(re.findall(r"(?m)^## ", body)),
        "`###` headings": len(re.findall(r"(?m)^### ", body)),
        "fenced code blocks": len(FENCE.findall(text)),
        "relative links": {t for t in relative_targets(text) if Path(t).name not in editions},
    }


def set_difference(want: set[str], got: set[str]) -> str:
    parts = []
    if want - got:
        parts.append(f"missing {', '.join(sorted(want - got))}")
    if got - want:
        parts.append(f"extra {', '.join(sorted(got - want))}")
    return "; ".join(parts)


def describe_difference(key: str, want: "int | set[str]", got: "int | set[str]") -> str:
    if isinstance(want, set) and isinstance(got, set):
        return f"{key} differ from {README_BASE} ({set_difference(want, got)})"
    return f"{got} {key}, {README_BASE} has {want}; bring the translation level"


def shape_findings(rel: Path, base: Shape, shape: Shape) -> list[str]:
    return [
        f"{rel}: {describe_difference(key, want, shape[key])}"
        for key, want in base.items()
        if shape[key] != want
    ]


def translation_findings(root: Path, rel: Path, base: Shape) -> list[str]:
    if not (root / rel).is_file():
        return missing(rel)
    return shape_findings(rel, base, readme_shape(read(root, rel)))


def check_readme_parity(root: Path) -> list[str]:
    if not (root / README_BASE).is_file():
        return missing(README_BASE)
    base = readme_shape(read(root, README_BASE))
    return [
        finding
        for rel in README_TRANSLATIONS
        for finding in translation_findings(root, rel, base)
    ]


CHECKS = {
    "project-map": check_project_map,
    "adr-index": check_adr_index,
    "readme-parity": check_readme_parity,
}


def run(root: Path) -> dict[str, list[str]]:
    return {name: check(root) for name, check in CHECKS.items()}


def report(results: dict[str, list[str]]) -> int:
    for name, findings in results.items():
        print(f"doc-drift: {name}: {f'{len(findings)} finding(s)' if findings else 'ok'}")
        for finding in findings:
            print(f"  - {finding}")
    return 1 if any(results.values()) else 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--list", action="store_true", help="print the checks and exit")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root (default: this checkout)")
    args = parser.parse_args(argv)
    if args.list:
        print("\n".join(CHECKS))
        return 0
    return report(run(args.root))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
