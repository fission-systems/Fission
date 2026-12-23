#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scaffold the repository's recurring files and install the local push hook.

    cargo xtask new adr SLUG [--title T] [--status S] [--date YYYY-MM-DD]
    cargo xtask new proposal SLUG [--title T] [--decompiler] [--date YYYY-MM-DD]
    cargo xtask new crate fission-NAME --description TEXT [--no-catalog]
    cargo xtask install-hooks [--uninstall] [--force]

`new adr` takes the next ADR number, fills docs/adr/0000-template.md and adds the row to
docs/adr/README.md. `new proposal` writes docs/proposals/<date>-<slug>.md (with
`--decompiler`, from docs/templates/DECOMPILER_CHANGE_PROPOSAL.md, ADR 0006).

`new crate` writes a crate that already follows ADR 0029 (README.md with its L0-L4
obligations, `[lints] workspace = true`, `src/lib.rs`, a `benches/throughput.rs` with the
counting-allocator harness in `benches/common/mod.rs`) and registers it where the CI
checks look: the root Cargo.toml `members`, docs/PROJECT_MAP.md and
docs/WORKSPACE_CATALOG.md, and adds the member to Cargo.lock offline. It then
runs scripts/check/crate_layout.py and scripts/check/doc_drift.py on the result.

`install-hooks` writes a `pre-push` hook that runs scripts/check/doc_drift.py and
`cargo xtask preflight --fast`. It never replaces a hook it did not write (without
--force), and `git push --no-verify` or FISSION_SKIP_HOOKS=1 skips it.

Standard library only, like the rest of xtask. Nothing here touches the network.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

ADR_DIR = Path("docs/adr")
ADR_INDEX = ADR_DIR / "README.md"
ADR_TEMPLATE = ADR_DIR / "0000-template.md"
PROPOSALS = Path("docs/proposals")
PROPOSAL_TEMPLATE = Path("docs/templates/DECOMPILER_CHANGE_PROPOSAL.md")
PROJECT_MAP = Path("docs/PROJECT_MAP.md")
CATALOG = Path("docs/WORKSPACE_CATALOG.md")
VERSION_SOURCE = Path("crates/fission-core/Cargo.toml")

SLUG = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
CRATE_NAME = re.compile(r"^fission-[a-z0-9]+(?:-[a-z0-9]+)*$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ADR_FILE = re.compile(r"^(\d{4})-.+\.md$")
HOOK_MARKER = "# fission-xtask-hook"


class ScaffoldError(Exception):
    """A request the scaffolder refuses; the message says what to change."""


# --- shared helpers ----------------------------------------------------------


def today() -> str:
    return datetime.date.today().isoformat()


def check_slug(slug: str, kind: str) -> str:
    if not SLUG.match(slug):
        raise ScaffoldError(f"{kind} slug {slug!r} must be lowercase words joined by '-'")
    return slug


def check_date(value: str) -> str:
    if not DATE.match(value):
        raise ScaffoldError(f"date {value!r} must be YYYY-MM-DD")
    return value


def title_from(slug: str) -> str:
    words = slug.replace("-", " ")
    return words[:1].upper() + words[1:]


def write_new(path: Path, text: str) -> None:
    if path.exists():
        raise ScaffoldError(f"{path} already exists; nothing was overwritten")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def insert_after_last(lines: list[str], start: int, prefix: str, new: str) -> list[str]:
    """Insert `new` after the last line of the run of `prefix` lines that begins at/after `start`."""
    first = next((i for i in range(start, len(lines)) if lines[i].startswith(prefix)), None)
    if first is None:
        raise ScaffoldError(f"no line starting with {prefix!r} to append after")
    last = first
    while last + 1 < len(lines) and lines[last + 1].startswith(prefix):
        last += 1
    return lines[: last + 1] + [new] + lines[last + 1 :]


# --- new adr -----------------------------------------------------------------


def next_adr_number(root: Path) -> int:
    numbers = [
        int(m.group(1))
        for p in (root / ADR_DIR).glob("[0-9][0-9][0-9][0-9]-*.md")
        if (m := ADR_FILE.match(p.name))
    ]
    return max(numbers, default=0) + 1


@dataclasses.dataclass(frozen=True)
class Meta:
    """What a dated document (ADR, proposal) is written with: title, date, status."""

    title: str | None
    date: str
    status: str = "Proposed"


def render_adr(template: str, number: int, meta: Meta) -> str:
    text = template.replace("# ADR template", f"# ADR {number:04d}: {meta.title}", 1)
    text = re.sub(r"(?m)^\*\*Status:\*\*.*$", f"**Status:** {meta.status}, {meta.date}  ", text, count=1)
    text = re.sub(r"(?m)^\*\*Last verified:\*\*.*$", f"**Last verified:** {meta.date}", text, count=1)
    # The template's "## Title" stanza only explains what the title line is.
    return re.sub(r"(?s)## Title\n\n.*?\n\n", "", text, count=1)


def new_adr(root: Path, slug: str, meta: Meta) -> list[Path]:
    check_slug(slug, "ADR")
    check_date(meta.date)
    meta = dataclasses.replace(meta, title=meta.title or title_from(slug))
    template = (root / ADR_TEMPLATE).read_text(encoding="utf-8")
    number = next_adr_number(root)
    name = f"{number:04d}-{slug}.md"
    index_path = root / ADR_INDEX
    lines = index_path.read_text(encoding="utf-8").split("\n")
    row = f"| [{number:04d}]({name}) | {meta.title} ({meta.status}, {meta.date}) |"
    updated = insert_after_last(lines, 0, "| [", row)
    write_new(root / ADR_DIR / name, render_adr(template, number, meta))
    index_path.write_text("\n".join(updated), encoding="utf-8")
    return [root / ADR_DIR / name, index_path]


# --- new proposal ------------------------------------------------------------

PROPOSAL_SKELETON = """# {title}

**Status:** Draft, {date}
**Related:** (issues, ADRs, earlier proposals)

## Problem

What is wrong or missing, with the evidence (a measured row, a `verify` result, a
failing input), not the intuition.

## Proposal

What changes, at which owner, and what stays as it is.

## Validation

How the claim will be checked, the command that checks it, and what result
would show the proposal wrong.
"""


def new_proposal(root: Path, slug: str, meta: Meta, decompiler: bool) -> list[Path]:
    check_slug(slug, "proposal")
    check_date(meta.date)
    title = meta.title or title_from(slug)
    path = root / PROPOSALS / f"{meta.date}-{slug}.md"
    if decompiler:
        text = (root / PROPOSAL_TEMPLATE).read_text(encoding="utf-8")
        text = text.replace("# Decompiler Change Proposal", f"# Decompiler Change Proposal: {title}", 1)
    else:
        text = PROPOSAL_SKELETON.format(title=title, date=meta.date)
    write_new(path, text)
    return [path]


# --- new crate ---------------------------------------------------------------

CARGO_TOML = """[package]
name = "{name}"
version = "{version}"
edition = "2024"
authors = ["Fission Dev Team"]
description = "{description}"
repository = "https://github.com/fission-systems/Fission"
license = "Apache-2.0"
readme = "README.md"

[lints]
workspace = true

[[bench]]
name = "throughput"
harness = false
"""

README = """# {name}

{description}

## What it owns

- (name the types, functions and files this crate is the owner of)

## Who uses it

(name the crates or commands that depend on it; "nothing yet" is an answer)

## Verification (ADR 0029)

| Level | What | Command |
|---|---|---|
| L0 | format, lint, build | `cargo fmt --check`, `cargo clippy -p {name}`, `cargo check -p {name}` |
| L1 | unit tests beside the code; `tests/<purpose>.rs` for the public API | `cargo nextest run -p {name}`, `cargo test --doc -p {name}` |
| L2 | throughput benchmark (add `scaling` and `allocation` when the operation has an input size) | `cargo bench --profile quick-release -p {name} --bench throughput` |
| L3 | not applicable yet: no `unsafe`, no parser of untrusted input | (state here when that changes) |
| L4 | not applicable yet: no output reaches a user | (state here when that changes) |
"""

LIB_RS = """//! {description}

#![forbid(unsafe_code)]

/// The crate's package name, as Cargo reports it.
///
/// Replace this with the crate's first real item; `benches/throughput.rs` times it.
pub fn name() -> &'static str {{
    env!("CARGO_PKG_NAME")
}}

#[cfg(test)]
mod tests {{
    #[test]
    fn name_is_the_package_name() {{
        assert_eq!(super::name(), "{name}");
    }}
}}
"""

BENCH_THROUGHPUT = """//! Throughput of `{name}`'s primary operation (zero extra dependencies).
//!
//! Replace the case below with the crate's real operation. Add `scaling.rs` (the same
//! operation over several input sizes) and `allocation.rs` once it has an input size;
//! each is its own `[[bench]] harness = false` target that reuses `common`.
//!
//! Run with: `cargo bench --profile quick-release -p {name} --bench throughput`

mod common;

use std::hint::black_box;

fn main() {{
    common::header();
    common::measure("name", 200_000, || {{
        black_box({lib}::name());
    }});
}}
"""

BENCH_COMMON = """//! Timing loop and counting allocator shared by this crate's benches.
//!
//! Reports per-case mean, p50, p95, min and ops/s, and heap allocations per operation
//! (`allocs/op`, `bytes/op`, `deallocs/op`). Modeled on `crates/fission-mcp/benches`.

// Each bench target uses part of this module.
#![allow(dead_code)]

use std::alloc::{{GlobalAlloc, Layout, System}};
use std::sync::atomic::{{AtomicUsize, Ordering}};
use std::time::Instant;

pub struct CountingAllocator;

static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static DEALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every method forwards its arguments unchanged to `System` and returns its result.
// The only addition is atomic counter updates, which neither allocate nor unwind.
unsafe impl GlobalAlloc for CountingAllocator {{
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {{
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: `layout` is the caller's, passed on unchanged; the caller of
        // `GlobalAlloc::alloc` already guarantees the non-zero size `System.alloc` requires.
        unsafe {{ System.alloc(layout) }}
    }}

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {{
        DEALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `ptr` and `layout` are the pair the caller got from this allocator, which
        // only forwards to `System`, so they are valid for `System.dealloc`.
        unsafe {{ System.dealloc(ptr, layout) }}
    }}

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {{
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        // SAFETY: `ptr`, `layout` and `new_size` are the caller's, passed on unchanged; `ptr`
        // came from this allocator (that is, from `System`) with `layout`, and the caller of
        // `GlobalAlloc::realloc` guarantees `new_size` is non-zero and does not overflow.
        unsafe {{ System.realloc(ptr, layout, new_size) }}
    }}
}}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

pub fn header() {{
    println!(
        "{{:<28}} {{:>9}} {{:>9}} {{:>9}} {{:>9}} {{:>12}} {{:>9}} {{:>9}} {{:>9}}",
        "case",
        "mean ns",
        "p50 ns",
        "p95 ns",
        "min ns",
        "ops/s",
        "allocs/op",
        "bytes/op",
        "frees/op"
    );
}}

/// Time `f` `iters` times after a warmup and print one line. Setup belongs outside `f`.
pub fn measure(name: &str, iters: usize, mut f: impl FnMut()) {{
    for _ in 0..iters.min(50) {{
        f();
    }}
    let mut samples = Vec::with_capacity(iters);
    let (calls0, bytes0, frees0) = counters();
    for _ in 0..iters {{
        let start = Instant::now();
        f();
        samples.push(start.elapsed().as_nanos());
    }}
    let (calls1, bytes1, frees1) = counters();
    // The sample vector's own growth is excluded by reserving it above; what is left is `f`.
    samples.sort_unstable();
    let n = samples.len().max(1);
    let mean = samples.iter().sum::<u128>() / n as u128;
    let pick = |q: usize| samples[(n * q / 100).min(n - 1)];
    let ops = 1_000_000_000u128.checked_div(mean).unwrap_or(0);
    let per = |a: usize, b: usize| (b - a) / n;
    println!(
        "{{:<28}} {{:>9}} {{:>9}} {{:>9}} {{:>9}} {{:>12}} {{:>9}} {{:>9}} {{:>9}}",
        name,
        mean,
        pick(50),
        pick(95),
        samples.first().copied().unwrap_or(0),
        ops,
        per(calls0, calls1),
        per(bytes0, bytes1),
        per(frees0, frees1),
    );
}}

fn counters() -> (usize, usize, usize) {{
    (
        ALLOC_CALLS.load(Ordering::Relaxed),
        ALLOC_BYTES.load(Ordering::Relaxed),
        DEALLOC_CALLS.load(Ordering::Relaxed),
    )
}}
"""


def workspace_version(root: Path) -> str:
    text = (root / VERSION_SOURCE).read_text(encoding="utf-8")
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
    if not match:
        raise ScaffoldError(f"no package version in {VERSION_SOURCE}")
    return match.group(1)


def register_member(root: Path, name: str) -> Path:
    path = root / "Cargo.toml"
    text = path.read_text(encoding="utf-8")
    member = f'    "crates/{name}",\n'
    if member in text:
        raise ScaffoldError(f"crates/{name} is already a workspace member")
    anchor = '    "xtask",\n'
    if anchor not in text:
        raise ScaffoldError('Cargo.toml has no `"xtask",` member line to insert before')
    path.write_text(text.replace(anchor, member + anchor, 1), encoding="utf-8")
    return path


def register_in_project_map(root: Path, name: str, description: str) -> Path:
    path = root / PROJECT_MAP
    lines = path.read_text(encoding="utf-8").split("\n")
    heading = next((i for i, line in enumerate(lines) if line.startswith("## Workspace crates")), None)
    if heading is None:
        raise ScaffoldError(f"{PROJECT_MAP} has no '## Workspace crates' section")
    row = f"| `crates/{name}` | {description} |"
    path.write_text("\n".join(insert_after_last(lines, heading, "| ", row)), encoding="utf-8")
    return path


def crate_files(name: str, description: str, version: str) -> dict[str, str]:
    lib = name.replace("-", "_")
    values = {"name": name, "description": description, "version": version, "lib": lib}
    return {
        "Cargo.toml": CARGO_TOML.format(**values),
        "README.md": README.format(**values),
        "src/lib.rs": LIB_RS.format(**values),
        "benches/throughput.rs": BENCH_THROUGHPUT.format(**values),
        "benches/common/mod.rs": BENCH_COMMON.format(**values),
    }


def refresh_lockfile(root: Path) -> Path:
    """Add the new member to Cargo.lock, offline, so `cargo ... --locked` (CI) accepts it."""
    result = subprocess.run(
        ["cargo", "update", "--workspace", "--offline"],
        cwd=root, text=True, capture_output=True, check=False,
    )
    if result.returncode != 0:
        raise ScaffoldError(
            "could not update Cargo.lock; run `cargo update --workspace --offline`\n"
            + result.stderr.strip()
        )
    return root / "Cargo.lock"


def refresh_catalog(root: Path) -> Path:
    """Regenerate the workspace catalog from Cargo metadata."""
    result = subprocess.run(
        [sys.executable, str(root / "xtask" / "workspace.py"), "codegen", "workspace-catalog"],
        cwd=root, text=True, capture_output=True, check=False,
    )
    if result.returncode != 0:
        raise ScaffoldError(
            "could not regenerate the workspace catalog; run "
            f"`cargo xtask codegen workspace-catalog > {CATALOG}`\n{result.stderr.strip()}"
        )
    (root / CATALOG).write_text(result.stdout, encoding="utf-8")
    return root / CATALOG


def one_line_text(text: str) -> bool:
    return bool(text) and not set(text) & set('"\n')


def check_crate_request(root: Path, name: str, description: str) -> str:
    """Refuse a bad request before anything is written; return the cleaned description."""
    if not CRATE_NAME.match(name):
        raise ScaffoldError(f"crate name {name!r} must be 'fission-' and lowercase words joined by '-'")
    description = description.strip()
    if not one_line_text(description):
        raise ScaffoldError("--description must be one line of text without double quotes")
    if (root / "crates" / name).exists():
        raise ScaffoldError(f"crates/{name} already exists; nothing was overwritten")
    return description


def register_crate(root: Path, name: str, description: str, catalog: bool) -> list[Path]:
    written = [register_member(root, name), register_in_project_map(root, name, description)]
    if catalog:
        written += [refresh_lockfile(root), refresh_catalog(root)]
    return written


def new_crate(root: Path, name: str, description: str, catalog: bool) -> list[Path]:
    description = check_crate_request(root, name, description)
    files = crate_files(name, description, workspace_version(root))
    for rel, text in files.items():
        write_new(root / "crates" / name / rel, text)
    created = [root / "crates" / name / rel for rel in files]
    return created + register_crate(root, name, description, catalog)


def verify_crate(root: Path, name: str) -> list[str]:
    """Run the repository's own checkers on the new crate; return what they report."""
    findings = []
    for script, args in (
        ("scripts/check/crate_layout.py", ["--crate", name, "--enforce"]),
        ("scripts/check/doc_drift.py", []),
    ):
        path = root / script
        if not path.is_file():
            continue
        result = subprocess.run(
            [sys.executable, str(path), *args], cwd=root, text=True, capture_output=True, check=False
        )
        if result.returncode != 0:
            findings.append(f"{script}:\n{result.stdout}{result.stderr}".rstrip())
    return findings


# --- install-hooks -----------------------------------------------------------

HOOK = f"""#!/bin/sh
{HOOK_MARKER}
# Installed by `cargo xtask install-hooks`; remove with `cargo xtask install-hooks --uninstall`.
# Skip once with `git push --no-verify`, or set FISSION_SKIP_HOOKS=1.
[ -n "$FISSION_SKIP_HOOKS" ] && exit 0

# A push that only deletes branches has nothing to check.
run=0
while read -r _ local_sha _ _; do
    case "$local_sha" in *[!0]*) run=1 ;; esac
done
[ "$run" = 1 ] || exit 0

root=$(git rev-parse --show-toplevel) || exit 0
cd "$root" || exit 0
python3 scripts/check/doc_drift.py || exit 1
cargo xtask preflight --fast
"""


def hooks_dir(root: Path) -> Path:
    result = subprocess.run(
        ["git", "rev-parse", "--git-path", "hooks"], cwd=root, text=True, capture_output=True, check=False
    )
    if result.returncode != 0:
        raise ScaffoldError("not inside a git checkout")
    return (root / result.stdout.strip()).resolve()


def is_ours(hook: Path) -> bool:
    return hook.is_file() and HOOK_MARKER in hook.read_text(encoding="utf-8", errors="replace")


def remove_hook(hook: Path, ours: bool) -> str:
    if not hook.exists():
        return f"no pre-push hook at {hook}"
    if not ours:
        raise ScaffoldError(f"{hook} was not written by xtask; remove it by hand")
    hook.unlink()
    return f"removed {hook}"


def write_hook(hook: Path, ours: bool, force: bool) -> str:
    replaceable = ours or force
    if hook.exists() and not replaceable:
        raise ScaffoldError(f"{hook} exists and is not xtask's; pass --force to replace it")
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(HOOK, encoding="utf-8")
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return f"installed {hook}"


def install_hook(root: Path, force: bool, uninstall: bool) -> str:
    hook = hooks_dir(root) / "pre-push"
    ours = is_ours(hook)
    return remove_hook(hook, ours) if uninstall else write_hook(hook, ours, force)


# --- command line ------------------------------------------------------------


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    sub = p.add_subparsers(dest="command", required=True)
    new = sub.add_parser("new").add_subparsers(dest="kind", required=True)

    adr = new.add_parser("adr")
    adr.add_argument("slug")
    adr.add_argument("--title")
    adr.add_argument("--status", default="Proposed", choices=["Proposed", "Accepted", "Deprecated"])
    adr.add_argument("--date", default=None)

    proposal = new.add_parser("proposal")
    proposal.add_argument("slug")
    proposal.add_argument("--title")
    proposal.add_argument("--decompiler", action="store_true")
    proposal.add_argument("--date", default=None)

    crate = new.add_parser("crate")
    crate.add_argument("name")
    crate.add_argument("--description", required=True)
    crate.add_argument("--no-catalog", action="store_true", help="skip Cargo.lock and docs/WORKSPACE_CATALOG.md")

    hooks = sub.add_parser("install-hooks")
    hooks.add_argument("--uninstall", action="store_true")
    hooks.add_argument("--force", action="store_true")

    sub.add_parser("self-test")
    return p


def show(root: Path, written: list[Path]) -> None:
    for path in written:
        print(f"wrote {path.relative_to(root)}")


def run_adr(root: Path, args: argparse.Namespace) -> int:
    meta = Meta(args.title, args.date or today(), args.status)
    show(root, new_adr(root, args.slug, meta))
    print("Fill in Context, Decision and Consequences; the index row is already there.")
    return 0


def run_proposal(root: Path, args: argparse.Namespace) -> int:
    meta = Meta(args.title, args.date or today())
    show(root, new_proposal(root, args.slug, meta, args.decompiler))
    return 0


def run_crate(root: Path, args: argparse.Namespace) -> int:
    show(root, new_crate(root, args.name, args.description, not args.no_catalog))
    findings = verify_crate(root, args.name)
    for finding in findings:
        print(finding, file=sys.stderr)
    print("Next: replace `name()` with the crate's first real item, fill in README.md.")
    return 1 if findings else 0


RUNNERS = {"adr": run_adr, "proposal": run_proposal, "crate": run_crate}


def run_command(args: argparse.Namespace) -> int:
    if args.command == "install-hooks":
        print(install_hook(args.root, args.force, args.uninstall))
        return 0
    return RUNNERS[args.kind](args.root, args)


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "self-test":
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    try:
        return run_command(args)
    except (ScaffoldError, OSError) as error:
        print(f"scaffold: {error}", file=sys.stderr)
        return 1


# --- self-test ---------------------------------------------------------------


def fake_repo(root: Path) -> None:
    def put(rel: str, text: str) -> None:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    put("Cargo.toml", '[workspace]\nmembers = [\n    "crates/fission-core",\n    "xtask",\n]\n')
    put("crates/fission-core/Cargo.toml", '[package]\nname = "fission-core"\nversion = "9.8.7"\n')
    put(str(ADR_TEMPLATE), (ROOT / ADR_TEMPLATE).read_text(encoding="utf-8"))
    put("docs/adr/0001-first.md", "# ADR 0001: First\n")
    put("docs/adr/0002-second.md", "# ADR 0002: Second\n")
    put(
        str(ADR_INDEX),
        "# ADRs\n\n| ADR | Title |\n|-----|--------|\n"
        "| [0001](0001-first.md) | First |\n| [0002](0002-second.md) | Second |\n\n"
        "New decisions: copy the template.\n",
    )
    put(
        str(PROJECT_MAP),
        "# Map\n\n## Workspace crates (`crates/`)\n\n| Crate | Role |\n|---|---|\n"
        "| `crates/fission-core` | core |\n| `xtask` | tasks |\n\n## Top-level directories\n\n| Path | Purpose |\n|---|---|\n"
        "| `docs/` | docs |\n",
    )
    put(str(PROPOSAL_TEMPLATE), "# Decompiler Change Proposal\n\n## 1. Baseline\n")


class Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        fake_repo(self.root)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def read(self, rel: str) -> str:
        return (self.root / rel).read_text(encoding="utf-8")

    # adr
    def test_adr_takes_the_next_number_and_indexes_it(self) -> None:
        new_adr(self.root, "use-widgets", Meta("Use widgets", "2026-12-19"))
        body = self.read("docs/adr/0003-use-widgets.md")
        self.assertTrue(body.startswith("# ADR 0003: Use widgets\n"))
        self.assertIn("**Status:** Proposed, 2026-12-19", body)
        self.assertIn("**Last verified:** 2026-12-19", body)
        self.assertNotIn("## Title", body)
        self.assertIn("## Context", body)
        index = self.read(str(ADR_INDEX))
        self.assertIn("| [0003](0003-use-widgets.md) | Use widgets (Proposed, 2026-12-19) |", index)
        rows = [line for line in index.split("\n") if line.startswith("| [")]
        self.assertEqual([r[3:7] for r in rows], ["0001", "0002", "0003"])
        self.assertIn("New decisions: copy the template.", index)

    def test_adr_title_defaults_from_the_slug(self) -> None:
        new_adr(self.root, "pin-the-toolchain", Meta(None, "2026-12-19"))
        self.assertIn("# ADR 0003: Pin the toolchain", self.read("docs/adr/0003-pin-the-toolchain.md"))

    def test_adr_rejects_a_bad_slug_and_a_bad_date_without_writing(self) -> None:
        for slug, date in (("Bad Slug", "2026-12-19"), ("ok-slug", "19-12-2026")):
            with self.assertRaises(ScaffoldError):
                new_adr(self.root, slug, Meta(None, date))
        self.assertFalse((self.root / "docs/adr/0003-ok-slug.md").exists())

    # proposal
    def test_proposal_is_dated_and_never_overwrites(self) -> None:
        (path,) = new_proposal(self.root, "cheaper-heritage", Meta(None, "2026-12-19"), False)
        self.assertEqual(path.name, "2026-12-19-cheaper-heritage.md")
        self.assertIn("# Cheaper heritage", path.read_text(encoding="utf-8"))
        with self.assertRaises(ScaffoldError):
            new_proposal(self.root, "cheaper-heritage", Meta(None, "2026-12-19"), False)

    def test_decompiler_proposal_copies_the_adr_0006_template(self) -> None:
        (path,) = new_proposal(self.root, "fold-x", Meta("Fold x", "2026-12-19"), True)
        text = path.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# Decompiler Change Proposal: Fold x\n"))
        self.assertIn("## 1. Baseline", text)

    # crate
    def make_crate(self) -> list[Path]:
        return new_crate(self.root, "fission-widget", "Widgets for the demo.", catalog=False)

    def test_crate_files_registration_and_version(self) -> None:
        self.make_crate()
        manifest = self.read("crates/fission-widget/Cargo.toml")
        self.assertIn('version = "9.8.7"', manifest)
        self.assertIn("[lints]\nworkspace = true", manifest)
        self.assertNotIn("[profile", manifest)
        self.assertIn('"crates/fission-widget",\n    "xtask",', self.read("Cargo.toml"))
        self.assertIn("| `crates/fission-widget` | Widgets for the demo. |", self.read(str(PROJECT_MAP)))
        self.assertIn("fission_widget::name()", self.read("crates/fission-widget/benches/throughput.rs"))
        self.assertIn("mod common;", self.read("crates/fission-widget/benches/throughput.rs"))

    def test_crate_passes_the_layout_checker(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts" / "check"))
        try:
            import crate_layout  # type: ignore[import-not-found]
        finally:
            sys.path.pop(0)
        self.make_crate()
        self.assertEqual(crate_layout.check_crate(self.root / "crates" / "fission-widget"), [])

    def test_crate_is_a_drift_check_pass_after_registration(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts" / "check"))
        try:
            import doc_drift  # type: ignore[import-not-found]
        finally:
            sys.path.pop(0)
        self.assertEqual(doc_drift.check_project_map(self.root), [])
        self.make_crate()
        self.assertEqual(doc_drift.check_project_map(self.root), [])

    def test_crate_refuses_bad_input_and_writes_nothing(self) -> None:
        cases = [
            ("widget", "ok"),
            ("fission-Widget", "ok"),
            ("fission-widget", ""),
            ("fission-widget", 'has "quotes"'),
        ]
        for name, description in cases:
            with self.assertRaises(ScaffoldError, msg=(name, description)):
                new_crate(self.root, name, description, catalog=False)
        self.assertFalse((self.root / "crates/fission-widget").exists())
        self.assertNotIn("fission-widget", self.read("Cargo.toml"))

    def test_crate_refuses_an_existing_directory(self) -> None:
        with self.assertRaises(ScaffoldError):
            new_crate(self.root, "fission-core", "again", catalog=False)

    # hooks
    def init_git(self) -> None:
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def test_hook_installs_executable_and_uninstalls(self) -> None:
        self.init_git()
        install_hook(self.root, force=False, uninstall=False)
        hook = self.root / ".git" / "hooks" / "pre-push"
        self.assertTrue(os.access(hook, os.X_OK))
        self.assertIn(HOOK_MARKER, hook.read_text(encoding="utf-8"))
        install_hook(self.root, force=False, uninstall=False)  # idempotent
        install_hook(self.root, force=False, uninstall=True)
        self.assertFalse(hook.exists())

    def test_hook_never_replaces_a_foreign_hook_without_force(self) -> None:
        self.init_git()
        hook = self.root / ".git" / "hooks" / "pre-push"
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
        with self.assertRaises(ScaffoldError):
            install_hook(self.root, force=False, uninstall=False)
        with self.assertRaises(ScaffoldError):
            install_hook(self.root, force=False, uninstall=True)
        self.assertIn("echo mine", hook.read_text(encoding="utf-8"))
        install_hook(self.root, force=True, uninstall=False)
        self.assertIn(HOOK_MARKER, hook.read_text(encoding="utf-8"))

    def hook_result(self, stdin: str, skip: bool = False) -> subprocess.CompletedProcess[str]:
        """Run the hook text with `cargo`/`python3` stubbed to record that they ran."""
        bindir = self.root / "bin"
        bindir.mkdir(exist_ok=True)
        for tool in ("cargo", "python3"):
            stub = bindir / tool
            stub.write_text(f"#!/bin/sh\necho {tool} \"$@\" >> '{self.root}/ran'\n", encoding="utf-8")
            stub.chmod(0o755)
        script = self.root / "hook.sh"
        script.write_text(HOOK, encoding="utf-8")
        env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}"}
        env.pop("FISSION_SKIP_HOOKS", None)
        if skip:
            env["FISSION_SKIP_HOOKS"] = "1"
        return subprocess.run(
            ["sh", str(script)], cwd=self.root, input=stdin, text=True, env=env, capture_output=True, check=False
        )

    def test_hook_runs_the_checks_for_a_real_push(self) -> None:
        self.init_git()
        zero = "0" * 40
        result = self.hook_result(f"refs/heads/a {'1' * 40} refs/heads/a {zero}\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        ran = (self.root / "ran").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/check/doc_drift.py", ran)
        self.assertIn("cargo xtask preflight --fast", ran)

    def test_hook_skips_a_pure_deletion_and_the_skip_variable(self) -> None:
        self.init_git()
        zero = "0" * 40
        self.assertEqual(self.hook_result(f"(delete) {zero} refs/heads/a {'1' * 40}\n").returncode, 0)
        self.assertFalse((self.root / "ran").exists())
        self.assertEqual(self.hook_result(f"refs/heads/a {'1' * 40} refs/heads/a {zero}\n", skip=True).returncode, 0)
        self.assertFalse((self.root / "ran").exists())


if __name__ == "__main__":
    sys.exit(main())
