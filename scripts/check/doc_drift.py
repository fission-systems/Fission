#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail when hand-maintained documentation drifts from the tree it describes.

    doc_drift.py            run every check, exit 1 on any finding
    doc_drift.py --list     print the checks and what each one compares

Checks (each reads files only; no build, no network):

  project-map     every `[workspace] members` path of the root Cargo.toml opens a row of
                  a table in docs/PROJECT_MAP.md (a child path such as
                  `crates/fission-sleigh/specs` does not stand in for its parent), and every
                  `crates/<name>` that opens a row is a directory that exists.
  adr-index       every docs/adr/NNNN-*.md (except the 0000 template) is linked from a
                  table row of docs/adr/README.md (`./` and `..` in the target are
                  folded), every link there resolves, and the table rows list the
                  numbers in increasing order; links in prose count for neither.
  readme-parity   README.ko.md, README.ja.md and README.zh-CN.md keep the shape of
                  README.md: the same number of `##` / `###` headings, the same
                  number of fenced code blocks, and the same relative link targets, `#section`
                  included (links between the language editions are ignored).
                  Prose is not compared, so a translation can lag in wording; what
                  it cannot do unnoticed is lose or gain a section, an install
                  command or a link.

A finding names the file and the thing to change. The fix is always in the document.
"""

from __future__ import annotations

import argparse
import posixpath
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
MAP_ROW_PATH = re.compile(r"(?m)^\|\s*\[?`([^`\n]+)`")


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


def relative_targets(text: str, keep_fragment: bool = False) -> list[str]:
    """Link targets of `text` that stay in the repository, with or without `#fragment`."""
    targets = (t for t in LINK.findall(strip_code(text)) if not EXTERNAL.match(t))
    return [t if keep_fragment else t.split("#", 1)[0] for t in targets]


# --- project-map -------------------------------------------------------------


def map_row_paths(text: str) -> list[str]:
    """The path that opens each table row (its first backticked text), without a trailing `/`."""
    return [m.group(1).rstrip("/") for m in MAP_ROW_PATH.finditer(text)]


def undescribed_members(root: Path, rows: list[str]) -> list[str]:
    return [
        f"{PROJECT_MAP}: workspace member `{member}` has no row; "
        "add a row to the crate table"
        for member in workspace_members(root)
        if member not in rows
    ]


def rows_without_directory(root: Path, rows: list[str]) -> list[str]:
    return [
        f"{PROJECT_MAP}: row names `{path}`, which is not a directory; "
        "remove or correct the row"
        for path in rows
        if path.startswith("crates/") and not (root / path).is_dir()
    ]


def check_project_map(root: Path) -> list[str]:
    if not (root / PROJECT_MAP).is_file():
        return missing(PROJECT_MAP)
    rows = map_row_paths(read(root, PROJECT_MAP))
    return undescribed_members(root, rows) + rows_without_directory(root, rows)


# --- adr-index ---------------------------------------------------------------


def adr_path(target: str) -> str:
    """A link target in docs/adr/README.md as a repository-relative path (`./` and `..` folded)."""
    return posixpath.normpath(posixpath.join(ADR_DIR.as_posix(), target.split("#", 1)[0]))


def adr_row_paths(index: str) -> list[str]:
    """The ADR file each table row of the index links to (the row's first local link)."""
    rows = (line for line in index.split("\n") if line.startswith("|"))
    firsts = (relative_targets(row)[:1] for row in rows)
    return [adr_path(first[0]) for first in firsts if first]


def adr_files(root: Path) -> list[str]:
    return sorted(
        p.name
        for p in (root / ADR_DIR).glob("[0-9][0-9][0-9][0-9]-*.md")
        if not p.name.startswith("0000-")
    )


def unindexed_adrs(on_disk: list[str], row_paths: list[str]) -> list[str]:
    return [
        f"{ADR_INDEX}: {name} is not in the table; add a row"
        for name in on_disk
        if f"{ADR_DIR}/{name}" not in row_paths
    ]


def dead_adr_links(root: Path, links: list[str]) -> list[str]:
    return [
        f"{ADR_INDEX}: links {path}, which does not exist"
        for path in sorted(set(links))
        if path.endswith(".md") and not (root / path).is_file()
    ]


def unordered_adr_rows(row_paths: list[str]) -> list[str]:
    matches = (ADR_FILE.match(posixpath.basename(p)) for p in row_paths)
    numbers = [int(m.group(1)) for m in matches if m and m.group(1) != "0000"]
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
    index = read(root, ADR_INDEX)
    row_paths = adr_row_paths(index)
    links = [adr_path(t) for t in relative_targets(index)]
    on_disk = adr_files(root)
    return (
        unindexed_adrs(on_disk, row_paths)
        + dead_adr_links(root, links)
        + unordered_adr_rows(row_paths)
        + duplicate_adr_numbers(on_disk)
    )


# --- readme-parity -----------------------------------------------------------

Shape = dict[str, "int | set[str]"]


def readme_shape(text: str) -> Shape:
    body = strip_code(text)
    editions = {README_BASE.name, *(p.name for p in README_TRANSLATIONS)}
    links = relative_targets(text, keep_fragment=True)
    return {
        "`##` headings": len(re.findall(r"(?m)^## ", body)),
        "`###` headings": len(re.findall(r"(?m)^### ", body)),
        "fenced code blocks": len(FENCE.findall(text)),
        "relative links": {t for t in links if Path(t.split("#", 1)[0]).name not in editions},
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
