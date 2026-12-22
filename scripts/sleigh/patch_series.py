#!/usr/bin/env python3
"""Run the SLEIGH spec patch series from `patches.toml`.

    patch_series.py list
    patch_series.py apply  [--languages DIR] [--sleigh BIN] [--only ID ...]
    patch_series.py replay [--languages DIR] [--sleigh BIN] [--base DIR]
    patch_series.py self-test

`apply` runs the series in order, in place, on a languages tree (default: the checked-in
`crates/fission-sleigh/specs/languages`); use it on a fresh upstream tree when moving to a
new Ghidra release. `replay` applies the series to the pristine snapshot named by `[series]`
in `patches.toml` and requires the result to equal the checked-in tree, so the series is a
faithful, ordered record of the local deviations. It also runs each patch a second time
right after the first and requires that to change nothing (every script claims to be
idempotent; only at its place in the series, a later patch may rewrite what it matched), and
requires every `apply_*.py` here to be listed. Nothing here edits the digests: after a real
spec change follow `crates/fission-sleigh/specs/README.md` ("Changing a spec").

Standard library only (Python 3.11+ for `tomllib`).
"""
import argparse
import filecmp
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
REGISTRY = HERE / "patches.toml"
LANGUAGES = ROOT / "crates/fission-sleigh/specs/languages"
FORMS = ("in-out", "in-place")
BUILD_PROFILES = ("quick-release", "release", "debug")


@dataclass(frozen=True)
class Patch:
    id: str
    form: str
    args: tuple
    needs_sleigh: bool = False

    @property
    def script(self):
        return HERE / f"apply_{self.id}.py"

    def argv(self, languages, sleigh):
        paths = [str(Path(languages) / a) for a in self.args]
        if self.form == "in-out":
            paths = paths * 2
        extra = ["--sleigh", sleigh] if self.needs_sleigh else []
        return [sys.executable, str(self.script), *paths, *extra]


def parse_registry(text):
    """Parse and validate the registry text; return (series table, [Patch])."""
    data = tomllib.loads(text)
    patches = [
        Patch(p["id"], p["form"], tuple(p["args"]), p.get("needs_sleigh", False))
        for p in data.get("patch", [])
    ]
    problems = registry_problems(patches)
    if problems:
        raise SystemExit("patches.toml: " + "; ".join(problems))
    return data.get("series", {}), patches


def registry_problems(patches):
    seen, problems = set(), []
    for p in patches:
        if p.id in seen:
            problems.append(f"duplicate id {p.id}")
        seen.add(p.id)
        if p.form not in FORMS:
            problems.append(f"{p.id}: form must be one of {FORMS}")
        if p.form == "in-out" and len(p.args) != 1:
            problems.append(f"{p.id}: in-out takes exactly one path")
        if not p.args:
            problems.append(f"{p.id}: no args")
    return problems


def load_registry():
    return parse_registry(REGISTRY.read_text(encoding="utf-8"))


def unregistered_scripts(patches):
    """apply_*.py files in this directory that the registry does not list."""
    listed = {p.script.name for p in patches}
    return sorted(f.name for f in HERE.glob("apply_*.py") if f.name not in listed)


def built_slacomp():
    """The first fission_slacomp a cargo build left under target/, if any."""
    candidates = (ROOT / "target" / profile / "fission_slacomp" for profile in BUILD_PROFILES)
    return next((str(c) for c in candidates if c.exists()), None)


def find_sleigh(explicit):
    from_env = [os.environ[k] for k in ("SLEIGH", "FISSION_SLACOMP") if os.environ.get(k)]
    return explicit or next(iter(from_env), None) or built_slacomp() or "fission_slacomp"


def run_patch(patch, languages, sleigh):
    done = subprocess.run(patch.argv(languages, sleigh), capture_output=True, text=True)
    if done.returncode != 0:
        tail = (done.stderr or done.stdout).strip().splitlines()[-3:]
        raise SystemExit(f"{patch.id}: failed\n  " + "\n  ".join(tail))
    return done.stdout.strip().splitlines()[-1:] or [""]


def apply_series(patches, languages, sleigh, log=print):
    for patch in patches:
        note = run_patch(patch, languages, sleigh)
        log(f"{patch.id}: {note[0]}")


def fingerprint(languages, dirs):
    """Content hash of every file under `dirs`, keyed by relative path."""
    out = {}
    for d in dirs:
        for rel in tree_files(Path(languages) / d):
            data = (Path(languages) / d / rel).read_bytes()
            out[f"{d}/{rel}"] = hashlib.sha256(data).hexdigest()
    return out


def apply_checking_repeat(patches, languages, sleigh):
    """Apply each patch, then again; return the ids whose second run changed something."""
    unstable = []
    for patch in patches:
        run_patch(patch, languages, sleigh)
        dirs = top_dirs([patch])
        before = fingerprint(languages, dirs)
        run_patch(patch, languages, sleigh)
        if fingerprint(languages, dirs) != before:
            unstable.append(patch.id)
    return unstable


def top_dirs(patches):
    return sorted({Path(a).parts[0] for p in patches for a in p.args})


def tree_files(top):
    return sorted(str(f.relative_to(top)) for f in top.rglob("*") if f.is_file())


def same_file(a, b):
    return a.exists() and b.exists() and filecmp.cmp(a, b, shallow=False)


def diff_dir(left, right, name):
    """Relative paths under one directory that differ between two language trees."""
    a, b = Path(left) / name, Path(right) / name
    rels = sorted(set(tree_files(a)) | set(tree_files(b)))
    return [f"{name}/{rel}" for rel in rels if not same_file(a / rel, b / rel)]


def diff_trees(left, right, dirs):
    """Relative paths under `dirs` that differ between two language trees."""
    return [rel for name in dirs for rel in diff_dir(left, right, name)]


def copy_dirs(src, dst, dirs):
    for d in dirs:
        shutil.copytree(Path(src) / d, Path(dst) / d)


def git_tree(rev, path, dest):
    """Extract `path` as of `rev` into `dest`."""
    archive = subprocess.run(
        ["git", "archive", rev, path], cwd=ROOT, capture_output=True
    )
    if archive.returncode != 0:
        raise SystemExit(
            f"cannot read {rev}:{path} ({archive.stderr.decode().strip()}); "
            "the history is shallow? `git fetch --unshallow`, or pass --base DIR"
        )
    subprocess.run(["tar", "-x", "-C", str(dest)], input=archive.stdout, check=True)
    return Path(dest) / path


def copy_pristine(series, base, work, dirs):
    """Each of `dirs` before its first patch: from `base`, or from the commit that imported a
    language the upstream snapshot does not have."""
    imported = {d: source for d, source in series.get("imported", {}).items() if d in dirs}
    copy_dirs(base, work, [d for d in dirs if d not in imported])
    for name, source in imported.items():
        with tempfile.TemporaryDirectory() as tmp:
            copy_dirs(git_tree(source["rev"], f"{source['path']}/{name}", tmp).parent, work, [name])


def report_changes(label, changed):
    if not changed:
        return 0
    print(f"{label}:")
    for rel in changed[:20]:
        print(f"  {rel}")
    if len(changed) > 20:
        print(f"  ... and {len(changed) - 20} more")
    return 1


def cmd_list(_args):
    _, patches = load_registry()
    for i, p in enumerate(patches, 1):
        print(f"{i:2}. {p.id:44} {p.form:8} {' '.join(p.args)}")
    return 0


def cmd_apply(args):
    _, patches = load_registry()
    if args.only:
        unknown = set(args.only) - {p.id for p in patches}
        if unknown:
            raise SystemExit(f"unknown patch id: {', '.join(sorted(unknown))}")
        patches = [p for p in patches if p.id in args.only]
    apply_series(patches, args.languages, find_sleigh(args.sleigh))
    return 0


def cmd_replay(args):
    series, patches = load_registry()
    code = report_changes("apply_*.py scripts missing from patches.toml", unregistered_scripts(patches))
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(args.base) if args.base else git_tree(series["base_rev"], series["base_path"], tmp)
        work = Path(tmp) / "work"
        dirs = top_dirs(patches)
        copy_pristine(series, base, work, dirs)
        unstable = apply_checking_repeat(patches, work, find_sleigh(args.sleigh))
        code |= report_changes("not idempotent where applied", unstable)
        code |= report_changes(
            "replayed tree differs from the checked-in specs", diff_trees(args.languages, work, dirs)
        )
    print("replay:", "FAILED" if code else f"{len(patches)} patches reproduce the checked-in specs")
    return code


def build_parser():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("list", "apply", "replay", "self-test"):
        s = sub.add_parser(name)
        if name in ("apply", "replay"):
            s.add_argument("--languages", default=str(LANGUAGES))
            s.add_argument("--sleigh")
        if name == "apply":
            s.add_argument("--only", nargs="+")
        if name == "replay":
            s.add_argument("--base", help="pristine languages tree instead of the git snapshot")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "self-test":
        return run_self_test()
    commands = {"list": cmd_list, "apply": cmd_apply, "replay": cmd_replay}
    return commands[args.command](args)


def run_self_test():
    import unittest

    sys.path.insert(0, str(ROOT / "scripts/test"))
    import test_patch_series

    suite = unittest.defaultTestLoader.loadTestsFromModule(test_patch_series)
    return 0 if unittest.TextTestRunner(verbosity=1).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
