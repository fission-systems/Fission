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


def workspace_members(root: Path) -> list[str]:
    manifest = tomllib.loads(read(root, Path("Cargo.toml")))
    return list(manifest.get("workspace", {}).get("members", []))


def mentions_path(text: str, path: str) -> bool:
    """`path` appears in `text` as a whole path (not as a prefix of a longer name)."""
    return re.search(rf"(?<![\w./-]){re.escape(path)}(?![\w-])", text) is not None


def check_project_map(root: Path) -> list[str]:
    findings: list[str] = []
    if not (root / PROJECT_MAP).is_file():
        return [f"{PROJECT_MAP}: missing"]
    text = read(root, PROJECT_MAP)
    for member in workspace_members(root):
        if not mentions_path(text, member):
            findings.append(
                f"{PROJECT_MAP}: workspace member `{member}` is not described; "
                "add a row to the crate table"
            )
    for match in MAP_ROW_CRATE.finditer(text):
        path = match.group(1).rstrip("/")
        if not (root / path).is_dir():
            findings.append(
                f"{PROJECT_MAP}: row names `{path}`, which is not a directory; "
                "remove or correct the row"
            )
    return findings


def check_adr_index(root: Path) -> list[str]:
    findings: list[str] = []
    index_rel = ADR_DIR / "README.md"
    if not (root / index_rel).is_file():
        return [f"{index_rel}: missing"]
    index = read(root, index_rel)
    linked = [
        target.split("#", 1)[0]
        for target in LINK.findall(strip_code(index))
        if not EXTERNAL.match(target)
    ]
    on_disk = sorted(
        p.name
        for p in (root / ADR_DIR).glob("[0-9][0-9][0-9][0-9]-*.md")
        if ADR_FILE.match(p.name) and not p.name.startswith("0000-")
    )
    for name in on_disk:
        if name not in linked:
            findings.append(f"{index_rel}: {name} is not in the table; add a row")
    for target in sorted(set(linked)):
        if target.endswith(".md") and not (root / ADR_DIR / target).is_file():
            findings.append(f"{index_rel}: links {target}, which does not exist")
    numbers = [int(m.group(1)) for t in linked if (m := ADR_FILE.match(t)) and t != "0000-template.md"]
    if numbers != sorted(numbers):
        findings.append(f"{index_rel}: table rows are not in increasing ADR number order")
    seen: dict[int, str] = {}
    for name in on_disk:
        number = int(name[:4])
        if number in seen:
            findings.append(
                f"{ADR_DIR}: number {number:04d} is used by both {seen[number]} and {name}"
            )
        seen[number] = name
    return findings


def readme_shape(text: str, own_name: str) -> dict[str, object]:
    fences = len(FENCE.findall(text))
    body = strip_code(text)
    editions = {README_BASE.name, *(p.name for p in README_TRANSLATIONS)}
    links = {
        target.split("#", 1)[0] or target
        for target in LINK.findall(body)
        if not EXTERNAL.match(target)
    }
    links = {t for t in links if Path(t).name not in editions}
    return {
        "`##` headings": len(re.findall(r"(?m)^## ", body)),
        "`###` headings": len(re.findall(r"(?m)^### ", body)),
        "fenced code blocks": fences,
        "relative links": links,
    }


def check_readme_parity(root: Path) -> list[str]:
    findings: list[str] = []
    if not (root / README_BASE).is_file():
        return [f"{README_BASE}: missing"]
    base = readme_shape(read(root, README_BASE), README_BASE.name)
    for rel in README_TRANSLATIONS:
        if not (root / rel).is_file():
            findings.append(f"{rel}: missing")
            continue
        shape = readme_shape(read(root, rel), rel.name)
        for key, want in base.items():
            got = shape[key]
            if got == want:
                continue
            if isinstance(want, set):
                missing = sorted(want - got)  # type: ignore[operator]
                extra = sorted(got - want)  # type: ignore[operator]
                detail = []
                if missing:
                    detail.append(f"missing {', '.join(missing)}")
                if extra:
                    detail.append(f"extra {', '.join(extra)}")
                findings.append(f"{rel}: {key} differ from {README_BASE} ({'; '.join(detail)})")
            else:
                findings.append(
                    f"{rel}: {got} {key}, {README_BASE} has {want}; bring the translation level"
                )
    return findings


CHECKS = {
    "project-map": check_project_map,
    "adr-index": check_adr_index,
    "readme-parity": check_readme_parity,
}


def run(root: Path) -> dict[str, list[str]]:
    return {name: check(root) for name, check in CHECKS.items()}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--list", action="store_true", help="print the checks and exit")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root (default: this checkout)")
    args = parser.parse_args(argv)
    if args.list:
        for name in CHECKS:
            print(name)
        return 0
    failed = False
    for name, findings in run(args.root).items():
        if findings:
            failed = True
            print(f"doc-drift: {name}: {len(findings)} finding(s)")
            for finding in findings:
                print(f"  - {finding}")
        else:
            print(f"doc-drift: {name}: ok")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
