#!/usr/bin/env python3
"""FreshBench's other tracks in the nightly sweep, and its results site.

`freshbench sweep run` decompiles given function starts and scores the
output. FreshBench's site also reports two tracks the sweep does not run,
and a shard runs both on each piece's corpus view: the boundary track right
after the piece's `sweep run`, recompilation once every piece of the shard
has decompiled (by then FreshBench's build image has had the most time to
download):

* Function boundaries (`freshbench boundaries`): the tool lists the
  functions it finds in each stripped binary, given no addresses, once as
  built and once with the unwind tables removed. Rows go to
  `<run>/boundaries/<variant>.jsonl`, where `freshbench report --boundaries`
  and `freshbench speed` read them.
* Recompilation (`freshbench recompile`): each output, compiled as printed
  with its build's own compiler and flags, against the original
  instructions. The piece's outputs (its `sweep run` checkpoints) are
  written where `recompile` reads a tool's records, and `recompile` runs in
  FreshBench's build image, the one the corpus was built in. Its lines go to
  `<run>/rows/fission.recompile.jsonl`, the side file `freshbench report`
  attaches to the rows whose output text they recompiled.

Each piece records how long its tracks took in `<run>/tracks_timing.json`;
merged, a build's total is what the shard plan counts as its tracks' cost.

`merge_tracks` joins a build's pieces and keeps a track only when it covers
exactly the build: a boundary row for every binary in both variants, a
recompile line for every row with output and none for any other. `site`
renders FreshBench's results site from the merged runs the way FreshBench's
pages workflow does, all rows and renamed-clone-deduplicated, and leaves out
a track that is not complete for every build rather than show part of it.

Both tracks and the site use files of FreshBench at the commit
freshbench_corpus.py pins: the build image named in its ci/pins.env, and its
clone audits (corpus/m1/duplicates-<arch>.json).
"""

from __future__ import annotations

import gzip
import json
import os
import shutil
import subprocess
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import freshbench_corpus as corpus

TOOL = "fission"
VARIANTS = ("as-built", "no-unwind")
RECOMPILE_FILE = f"{TOOL}.recompile.jsonl"
# Seconds each track took on a piece (recompilation without the wait for the
# build image), in the piece's run directory and, summed, the merged build's.
TIMING_FILE = "tracks_timing.json"
# Binaries `freshbench boundaries` lists at once on a 4-core runner.
BOUNDARY_JOBS = 4
# Where the freshbench binary is mounted in the build image.
IMAGE_BIN = "/opt/freshbench-ci"


def pinned_url(path: str) -> str:
    return f"https://raw.githubusercontent.com/{corpus.FRESHBENCH_REPO}/{corpus.FRESHBENCH_COMMIT}/{path}"


def pinned_text(path: str, opener=urllib.request.urlopen) -> str:
    with opener(pinned_url(path), timeout=60) as response:
        return response.read().decode()


def build_image(pins_env: str) -> str:
    """The build image FreshBench's ci/pins.env names (BUILD_IMAGE_CROSS),
    pinned by digest."""
    for line in pins_env.splitlines():
        name, _, value = line.strip().partition("=")
        if name == "BUILD_IMAGE_CROSS" and "@sha256:" in value:
            return value
    raise SystemExit("FreshBench's ci/pins.env names no BUILD_IMAGE_CROSS pinned by digest")


# --- one piece -----------------------------------------------------------------


def write_records(run_dir: Path, root: Path, build: str) -> int:
    """Write the outputs a piece's `sweep run` checkpointed
    (`<run>/bin/<build>/<project>/<binary>.json`) where `freshbench recompile`
    reads a tool's records: `<root>/results/fission/<build>/<project>/
    records.jsonl.gz`, one gzip stream per project. Returns the records."""
    by_project: dict[str, list[dict]] = {}
    for checkpoint in sorted((run_dir / "bin" / build).glob("*/*.json")):
        by_project.setdefault(checkpoint.parent.name, []).extend(json.loads(checkpoint.read_text())["records"])
    base = root / "results" / TOOL / build
    if base.exists():
        shutil.rmtree(base)
    for project, records in sorted(by_project.items()):
        out = base / project / "records.jsonl.gz"
        out.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(out, "wt") as stream:
            stream.writelines(json.dumps(r) + "\n" for r in records)
    return sum(len(r) for r in by_project.values())


@dataclass(frozen=True)
class Tools:
    """What runs the tracks: the pinned scorer, the decompiler, and the
    build image (none: no recompilation)."""
    freshbench: Path
    cli: Path
    image: str | None = None


@dataclass(frozen=True)
class Piece:
    """One piece after `sweep run`: its corpus view (`<view>/m1`), its run
    directory and its build."""
    root: Path
    run_dir: Path
    build: str


def boundaries_command(tools: Tools, piece: Piece, variant: str) -> list[str]:
    return [str(tools.freshbench), "boundaries", str(piece.root), "--tool", TOOL, "--fission-cli", str(tools.cli),
            "--builds", piece.build, "--jobs", str(BOUNDARY_JOBS), "--variant", variant,
            "--out", str(piece.run_dir / "boundaries" / f"{variant}.jsonl")]


def recompile_command(tools: Tools, piece: Piece) -> list[str]:
    """`freshbench recompile` in the build image: the corpus view read-only,
    the scorer built on the runner, the side file written as the runner's
    user."""
    root, out_dir = piece.root.resolve(), (piece.run_dir / "rows").resolve()
    return ["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "--env", "HOME=/tmp",
            "--volume", f"{root}:{root}:ro", "--volume", f"{out_dir}:{out_dir}",
            "--volume", f"{tools.freshbench.resolve().parent}:{IMAGE_BIN}:ro", tools.image,
            f"{IMAGE_BIN}/{tools.freshbench.name}", "recompile", str(root), "--tool", TOOL,
            "--out", str(out_dir / RECOMPILE_FILE)]


def _note_time(piece: Piece, track: str, seconds: float) -> None:
    path = piece.run_dir / TIMING_FILE
    times = json.loads(path.read_text()) if path.exists() else {}
    times[track] = round(seconds, 1)
    path.write_text(json.dumps(times, indent=1, sort_keys=True) + "\n")


def _boundaries(piece: Piece, tools: Tools, variant: str, run) -> bool:
    t0 = time.monotonic()
    try:
        run(boundaries_command(tools, piece, variant), check=True, env=corpus.telemetry_free_env())
    except (subprocess.CalledProcessError, OSError) as err:
        print(f"::warning title=FreshBench boundaries {variant} failed::{piece.build}: {err}", flush=True)
        (piece.run_dir / "boundaries" / f"{variant}.jsonl").unlink(missing_ok=True)
        return False
    _note_time(piece, f"boundaries {variant}", time.monotonic() - t0)
    print(f"{piece.build}: boundaries {variant} in {time.monotonic() - t0:.0f} s", flush=True)
    return True


def _recompile(piece: Piece, tools: Tools, run) -> bool:
    t0 = time.monotonic()
    try:
        # The workflow starts the download while the shard decompiles; this
        # waits for it (or fetches the image if nothing did).
        run(["docker", "pull", "--quiet", tools.image], check=True, capture_output=True)
        t1 = time.monotonic()
        records = write_records(piece.run_dir, piece.root, piece.build)
        (piece.run_dir / "rows").mkdir(parents=True, exist_ok=True)
        run(recompile_command(tools, piece), check=True)
    except (subprocess.CalledProcessError, OSError) as err:
        print(f"::warning title=FreshBench recompile failed::{piece.build}: {err}", flush=True)
        (piece.run_dir / "rows" / RECOMPILE_FILE).unlink(missing_ok=True)
        return False
    _note_time(piece, "recompile", time.monotonic() - t1)
    print(f"{piece.build}: waited {t1 - t0:.0f} s for the build image, recompiled {records} records in "
          f"{time.monotonic() - t1:.0f} s", flush=True)
    return True


def run_boundaries(piece: Piece, tools: Tools, run=subprocess.run) -> list[str]:
    """Run the boundary track of one piece, both variants. Returns the
    variants that failed; a failed one leaves no file behind."""
    return [f"boundaries {v}" for v in VARIANTS if not _boundaries(piece, tools, v, run)]


def run_recompile(piece: Piece, tools: Tools, run=subprocess.run) -> list[str]:
    """Recompile one piece's outputs, given a build image (none: nothing to
    do). Returns ["recompile"] when it failed, leaving no file behind."""
    return [] if tools.image is None or _recompile(piece, tools, run) else ["recompile"]


# --- merging a build's pieces ---------------------------------------------------


def _jsonl(path: Path) -> list[str]:
    return [line for line in path.read_text().splitlines() if line.strip()] if path.exists() else []


def _key(r: dict) -> tuple:
    return (r["project"], r["arch"], r["compiler"], r["config"], r["binary"], r["function"])


def _boundary_keys(lines: list[str]) -> list[tuple] | None:
    """(project, binary) of each boundary row, or None when a line does not
    parse as one (a file cut short, say)."""
    try:
        return sorted((r["project"], r["binary"]) for r in map(json.loads, lines))
    except (ValueError, KeyError, TypeError):
        return None


def _recompile_keys(lines: list[str]) -> list[tuple] | None:
    """(row key, code_sha256) of each recompile line, or None when a line
    does not parse as one."""
    try:
        return sorted((_key(r), r["code_sha256"]) for r in map(json.loads, lines))
    except (ValueError, KeyError, TypeError):
        return None


def _boundaries_problem(shards: list[tuple[dict, Path]], variant: str) -> tuple[list[str], str]:
    """(the build's rows of one boundary variant, "") or ([], why not)."""
    lines: list[str] = []
    for shard, d in shards:
        path = d / "boundaries" / f"{variant}.jsonl"
        if not path.exists():
            return [], f"piece {shard['part']} of {shard['parts']} has no {variant} rows"
        piece = _jsonl(path)
        listed = _boundary_keys(piece)
        if listed is None:
            return [], f"piece {shard['part']} of {shard['parts']}: {variant} rows do not parse"
        staged = sorted((p, b) for p, b, _ in shard["corpus_lines"])
        if listed != staged:
            return [], f"piece {shard['part']} of {shard['parts']}: {variant} rows are not its binaries"
        lines += piece
    return lines, ""


def _recompile_problem(shards: list[tuple[dict, Path]]) -> tuple[list[str], str]:
    """(the build's recompile lines, "") or ([], why not): exactly one line
    for each row with output, recompiling that output."""
    lines: list[str] = []
    for shard, d in shards:
        path = d / "rows" / RECOMPILE_FILE
        if not path.exists():
            return [], f"piece {shard['part']} of {shard['parts']} has no recompile lines"
        piece = _jsonl(path)
        got = _recompile_keys(piece)
        if got is None:
            return [], f"piece {shard['part']} of {shard['parts']}: recompile lines do not parse"
        want = sorted((_key(r), r["code_sha256"]) for r in map(json.loads, _jsonl(d / "rows.jsonl"))
                      if r.get("code_sha256"))
        if got != want:
            return [], (f"piece {shard['part']} of {shard['parts']}: recompile lines are not one per output "
                        f"({len(got)} lines, {len(want)} outputs)")
        lines += piece
    return lines, ""


def _times(path: Path) -> dict[str, float]:
    try:
        times = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return times if isinstance(times, dict) and all(isinstance(v, (int, float)) for v in times.values()) else {}


def merge_times(shards: list[tuple[dict, Path]], out: Path) -> dict[str, float]:
    """Sum the pieces' track times into `out/tracks_timing.json`, for the
    tracks every piece timed (a track some piece lacks would undercount the
    build). Returns the sums."""
    times = [_times(d / TIMING_FILE) for _, d in shards]
    common = set.intersection(*(set(t) for t in times)) if times else set()
    total = {track: round(sum(t[track] for t in times), 1) for track in sorted(common)}
    if total:
        (out / TIMING_FILE).write_text(json.dumps(total, indent=1, sort_keys=True) + "\n")
    return total


def merge_tracks(shards: list[tuple[dict, Path]], out: Path) -> dict[str, str]:
    """Join the tracks of one build's pieces (already merged as one run in
    `out`) into `out/boundaries/<variant>.jsonl` and `out/rows/
    fission.recompile.jsonl`, and their times (merge_times). A track that
    does not cover exactly the build is left out. Returns the tracks left
    out, and why."""
    # A merge into a directory merged before must not keep a track it now
    # rejects.
    for stale in [out / "boundaries" / f"{v}.jsonl" for v in VARIANTS] + [out / "rows" / RECOMPILE_FILE,
                                                                          out / TIMING_FILE]:
        stale.unlink(missing_ok=True)
    merge_times(shards, out)
    problems = {}
    for variant in VARIANTS:
        lines, why = _boundaries_problem(shards, variant)
        if why:
            problems[f"boundaries {variant}"] = why
            continue
        lines.sort(key=lambda line: (json.loads(line)["project"], json.loads(line)["binary"]))
        target = out / "boundaries" / f"{variant}.jsonl"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("".join(line + "\n" for line in lines))
    lines, why = _recompile_problem(shards)
    if why:
        problems["recompile"] = why
    else:
        lines.sort(key=lambda line: _key(json.loads(line)))
        target = out / "rows" / RECOMPILE_FILE
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("".join(line + "\n" for line in lines))
    return problems


def _boundary_smoke(run_dir: Path, variant: str) -> list[str]:
    rows = [json.loads(line) for line in _jsonl(run_dir / "boundaries" / f"{variant}.jsonl")]
    if not rows:
        return [f"no {variant} boundary rows"]
    if not any(r["found"] and not r.get("error") for r in rows):
        return [f"no binary had {variant} functions found without error"]
    return []


def _recompile_smoke(run_dir: Path) -> list[str]:
    lines = [json.loads(line) for line in _jsonl(run_dir / "rows" / RECOMPILE_FILE)]
    if not lines:
        return ["no recompile lines"]
    if not any(line["recompile"]["compiles"] for line in lines):
        return ["no output recompiled"]
    return []


def smoke_problems(run_dir: Path) -> list[str]:
    """Reasons a merged smoke run did not exercise both tracks: a boundary
    row per variant that found functions without error, and a recompile
    line that compiled."""
    return [p for v in VARIANTS for p in _boundary_smoke(run_dir, v)] + _recompile_smoke(run_dir)


# --- the results site -----------------------------------------------------------


def complete_tracks(runs: dict[str, Path], expected: list[str]) -> tuple[list[str], list[str]]:
    """(tracks every expected build has, notes on the ones some build lacks)."""
    tracks = {f"boundaries {v}": Path("boundaries") / f"{v}.jsonl" for v in VARIANTS}
    tracks["recompile"] = Path("rows") / RECOMPILE_FILE
    have, notes = [], []
    for name, rel in tracks.items():
        lacking = [b for b in expected if b not in runs or not (runs[b] / rel).exists()]
        if lacking:
            notes.append(f"{name}: not shown, {len(lacking)} of {len(expected)} builds lack it "
                         f"({', '.join(lacking[:4])}{', ...' if len(lacking) > 4 else ''})")
        else:
            have.append(name)
    return have, notes


def _link(src: Path, dst: Path) -> None:
    # freshbench walks a tree by file type and skips symbolic links
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def site_input(runs: dict[str, Path], tracks: list[str], dest: Path) -> Path:
    """A tree `freshbench report` reads: each build's run, with only the
    tracks that are complete for every build."""
    if dest.exists():
        shutil.rmtree(dest)
    for build, run_dir in sorted(runs.items()):
        files = [Path(name) for name in ("meta.json", "rows.jsonl", "timing.jsonl") if (run_dir / name).exists()]
        files += [Path("boundaries") / f"{v}.jsonl" for v in VARIANTS if f"boundaries {v}" in tracks]
        files += [Path("rows") / RECOMPILE_FILE] if "recompile" in tracks else []
        for rel in files:
            _link(run_dir / rel, dest / build / rel)
    return dest


def site_meta(runs: dict[str, Path], run_ref: str, notes: list[str]) -> dict:
    """The page metadata (`report --meta`) from the runs' own provenance."""
    metas = [json.loads((d / "meta.json").read_text()) for _, d in sorted(runs.items())]
    first = metas[0] if metas else {}
    git = first.get("git") or {}
    commit = git.get("commit", "")
    pins = {"freshbench": corpus.FRESHBENCH_COMMIT, "scorer": first.get("scorer", ""),
            "fission": commit, "fission_cli sha256": first.get("cli_sha256", ""), "run": run_ref}
    mixed = sorted(f for f in ("scorer", "cli_sha256", "git") if any(m.get(f) != first.get(f) for m in metas))
    out_notes = ["one tool (fission) from the Fission repository's nightly FreshBench sweep: a CI measurement, "
                 "not a FreshBench evaluate run and not a ranking"]
    if mixed:
        out_notes.append(f"builds differ in {', '.join(mixed)}")
    return {"title": "Fission on FreshBench M1: nightly CI sweep (not an official ranking)",
            "corpus": f"M1 · dataset {corpus.REVISION}", "pins": pins, "notes": out_notes + notes}


@dataclass(frozen=True)
class SiteJob:
    """Where the site's inputs are and where it goes: the scorer, the corpus
    store (`<data>/m1`), the merged runs, the site, a scratch directory, and
    how the pages name the run."""
    freshbench: Path
    data: Path
    incoming: Path
    out: Path
    work: Path
    run_ref: str


@dataclass(frozen=True)
class SiteInput:
    """What `freshbench report` reads: the runs' tree, the page metadata, the
    tracks every build has, and the clone audits."""
    tree: Path
    meta: Path
    tracks: list[str]
    dedup: list[Path]


def report_commands(job: SiteJob, given: SiteInput) -> list[list[str]]:
    tree = str(given.tree)
    base = ["--meta", str(given.meta), "--corpus", str(job.data / "m1"), "--speed", tree]
    if any(t.startswith("boundaries") for t in given.tracks):
        base += ["--boundaries", tree]
    fb = str(job.freshbench)
    return [[fb, "report", tree, "--out", str(job.out), *base],
            [fb, "report", tree, "--out", str(job.out / "dedup"), *base,
             "--dedup-level", "renamed", "--dedup", *map(str, given.dedup)]]


def _rate_lines(name: str, rates: dict) -> list[str]:
    lines = [f"| start F1, {name} | {rates['start_f1']:.3f} |"]
    if name == "no-unwind":
        lines.append(f"| ends, no unwind | {rates['exact_rate']:.1%} |")
    return lines


def headline(summary: dict) -> str:
    """The site's main numbers, as markdown."""
    o = summary["summary"]["overall"][TOOL]
    d = summary["summary"]["distance"][TOOL]
    lines = ["### FreshBench site: main metrics (all M1 rows)\n", "| metric | value |", "|---|---:|",
             f"| GED distance, mean | {d['mean_lower_bound']:.1f}–{d['mean']:.1f} |",
             f"| rows at GED 0 | {d['at_zero']:,} of {d['rows']:,} ({o['perfect_rate']:.1%}) |",
             f"| with control flow at 0 | {d['branching_at_zero']:,} of {d['branching_rows']:,} |"]
    overall = (((summary.get("extras") or {}).get("boundaries") or {}).get("overall") or {})
    for variant in VARIANTS:
        if f"{TOOL} {variant}" in overall:
            lines += _rate_lines(variant, overall[f"{TOOL} {variant}"])
    if o.get("recompile_rows"):
        lines += [f"| recompiles | {o['recompile_compiles']:,} of {o['recompile_rows']:,} |",
                  f"| byte match | {o['recompile_exact']:,} of {o['recompile_rows']:,} |"]
    return "\n".join(lines) + "\n"


def _prepare(job: SiteJob, fetch, text) -> tuple[SiteInput, list[str]]:
    """Fetch the corpus's ground truth and the clone audits, choose the
    tracks, lay out the tree and write the metadata."""
    entries = corpus.manifest(job.data)
    truth = [e for e in entries if e["kind"] == "ground_truth"]
    fetch(truth, job.data)
    runs = {p.name: p for p in sorted(job.incoming.iterdir()) if (p / "meta.json").exists()}
    tracks, notes = complete_tracks(runs, sorted({corpus.build_of(e) for e in truth}))
    dedup = []
    for arch in sorted({e["arch"] for e in truth}):
        path = job.work / f"duplicates-{arch}.json"
        path.write_text(text(f"corpus/m1/duplicates-{arch}.json"))
        dedup.append(path)
    meta = job.work / "meta.json"
    meta.write_text(json.dumps(site_meta(runs, job.run_ref, notes), indent=2))
    return SiteInput(site_input(runs, tracks, job.work / "site-input"), meta, tracks, dedup), notes


def site(job: SiteJob, fetch, text=pinned_text, run=subprocess.run) -> str:
    """Render FreshBench's site for the merged runs into `job.out`
    (index.html, dedup/, speed.md, speed.json, summary.json). Returns the
    headline as markdown."""
    job.work.mkdir(parents=True, exist_ok=True)
    given, notes = _prepare(job, fetch, text)
    job.out.mkdir(parents=True, exist_ok=True)
    env = corpus.telemetry_free_env()
    for command in report_commands(job, given):
        run(command, check=True, env=env)
    for flag, name in (([], "speed.md"), (["--json"], "speed.json")):
        result = run([str(job.freshbench), "speed", str(given.tree), *flag], check=True, capture_output=True,
                     text=True, env=env)
        (job.out / name).write_text(result.stdout)
    summary = json.loads((job.out / "summary.json").read_text())
    return headline(summary) + "".join(f"\n- {note}" for note in notes) + ("\n" if notes else "")
