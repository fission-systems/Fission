#!/usr/bin/env python3
"""CI side of the FreshBench sweep (docs/CI_RELEASE_GATES.md "Nightly FreshBench").

The nightly sweep cuts every M1 build into pieces of measured cost
(freshbench_sweep_costs.json), packs the pieces of each architecture into
shards of about equal cost, and merges the pieces back into one run per build
before reporting. Fast Gate's smoke runs one binary through the same jobs when
the sweep's definition changes. The decompiling and scoring are `freshbench
sweep run`, built at the commit pinned in freshbench_corpus.py; this script
plans the shards, stages what each piece reads, and merges and reads the
results.

    freshbench_sweep.py plan [--build B] [--shards N]
                                                JSON list of shards, longest first
    freshbench_sweep.py archs [--build B]       JSON list of the architectures those builds are for
    freshbench_sweep.py fetch-sources --arch A [--build B [--only S]]
                                                the preprocessed sources every build of A shares
    freshbench_sweep.py run-shard --pieces JSON --view DIR --out DIR --freshbench F --cli C --score-base DIR
                                  [--image IMAGE]
                                                stage and `sweep run` each piece of one shard, then its
                                                boundary track and (with the build image) recompilation
    freshbench_sweep.py recompile-image         the build image FreshBench's pinned ci/pins.env names
    freshbench_sweep.py merge --parts DIR --out DIR
                                                one run per build from its shards' runs
    freshbench_sweep.py restore-score-cache --branch B [--branch B2] --exclude RUN [--build B]... --dest DIR
    freshbench_sweep.py merge-score-caches --parts DIR [--base DIR] --out DIR
    freshbench_sweep.py score-cache-runs --branch B [--branch B2] --exclude RUN < runs.json
                                                runs whose score cache a shard may restore
    freshbench_sweep.py smoke RUN               require every stage to have produced data
    freshbench_sweep.py costs RUNS... > freshbench_sweep_costs.json
                                                per-build and heavy per-binary costs from sweep runs
    freshbench_sweep.py report --freshbench F --input DIR [--parts DIR] [--baseline DIR] --out DIR
    freshbench_sweep.py site --freshbench F --input DIR --out DIR --work DIR [--run-ref TEXT]
                                                FreshBench's results site of the merged runs

`report` fails on a missing or incomplete build or on a row that had output on
the last passing main sweep and has none now; score deltas never fail it.

What a piece measures is what a one-build run measures: the same `sweep run`,
with the same `--jobs` and timeouts and the runner to itself, decompiles each
of its binaries with the same fission_cli call. A piece sees a corpus view
(`stage`) holding only its binaries: the hash-checked files, hard-linked, and
each project's targets.json cut down to those binaries. `merge` rebuilds the
build's run and refuses it unless the pieces' function sets add up to exactly
the build's, checked with freshbench's own `corpus_id` (`corpus_line`).

The function-boundary and recompilation tracks, and FreshBench's site, are in
freshbench_tracks.py.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import freshbench_corpus as corpus
import freshbench_tracks as tracks

COSTS = Path(__file__).with_name("freshbench_sweep_costs.json")

# Shards the nightly asks for. The organization runs 60 jobs at once; the
# sweep's other jobs have finished by the time its shards start.
DEFAULT_SHARDS = 56
# Binaries `sweep run` decompiles at once on a 4-core runner (its default
# `--jobs`, half the cores; each fission_cli gets the other half's threads).
SLOTS = 2
# A shard's time outside `sweep run`: checkout, artifact downloads, staging and
# uploads took 24-65 s, median 43 s, in nightly run 50000682962.
SETUP_S = 60.0
# Each further `sweep run` in a shard: corpus scan, score cache load.
PIECE_S = 15.0
# A piece is cut down to this share of a shard's work.
PIECE_SHARE = 0.8
# A build is never cut into more pieces than this.
MAX_PARTS = 16
# Binaries measured at this many seconds or more are listed in the cost table
# by themselves.
HEAVY_S = 5.0


def builds(entries: list[dict]) -> list[str]:
    return sorted({corpus.build_of(e) for e in entries if e["kind"] == "ground_truth"})


def arch_of(entries: list[dict], build: str) -> str:
    found = {e["arch"] for e in entries if e["kind"] == "ground_truth" and corpus.build_of(e) == build}
    if len(found) != 1:
        raise SystemExit(f"build {build!r} has {len(found)} architectures in the manifest, expected one")
    return found.pop()


def archs(entries: list[dict], build: str | None) -> list[str]:
    if build:
        return [arch_of(entries, build)]
    return sorted({e["arch"] for e in entries if e["kind"] == "ground_truth"})


def source_files(entries: list[dict], arch: str, build: str | None, only: str | None) -> list[dict]:
    """The sources a shard of `arch` reads. Every build of an architecture
    reads the same ones (88% of a shard's files), so one job per architecture
    fetches them for all its shards instead of each shard asking the dataset
    for them again. With `build`, only what that one shard can select."""
    if build:
        units = units_for(entries, build, only)
    else:
        units = {(corpus.build_of(e), e["project"]) for e in entries
                 if e["kind"] == "ground_truth" and e["arch"] == arch}
    return [e for e in corpus.scoring_files(entries, units) if e["kind"] == "source" and e["arch"] == arch]


def units_for(entries: list[dict], build: str, only: str | None) -> set[tuple[str, str]]:
    """The build's (build, project) units that `sweep run --builds build --only
    only` can select: `only` is a substring of `<build>/<project>/<binary>`,
    so a unit is needed when the substring could fall inside it."""
    chosen = set()
    for entry in entries:
        if entry["kind"] != "ground_truth" or corpus.build_of(entry) != build:
            continue
        unit = f"{build}/{entry['project']}"
        if only is None or only in unit or only.startswith(unit + "/") or "/" not in only:
            chosen.add((build, entry["project"]))
    return chosen


# --- costs and the shard plan ----------------------------------------------


def load_costs(path: Path = COSTS) -> dict:
    return json.loads(path.read_text())["builds"] if path.exists() else {}


def build_cost(costs: dict, build: str) -> dict:
    """A build's measured cost; a build never measured costs as much as the
    costliest one, so it is cut up rather than left to run long."""
    if build in costs:
        return costs[build]
    if not costs:
        return {"binary_s": 1.0, "score_s": 0.0, "max_s": 0.0, "per_function_s": 1.0, "heavy": {}}
    worst = max(costs.values(), key=lambda c: c["binary_s"])
    return {**worst, "heavy": {}}


def build_work(cost: dict) -> float:
    """Seconds one runner spends on a whole build: its binaries' decompile
    wall time, SLOTS at once, its scoring and its other tracks."""
    return cost["binary_s"] / SLOTS + after_decompile(cost)


def after_decompile(cost: dict) -> float:
    """A build's seconds past decompiling, split evenly over its pieces: the
    scoring and the other tracks (none in a table measured before them)."""
    return cost["score_s"] + cost.get("tracks_s", 0.0)


def piece_id(build: str, part: int, parts: int) -> str:
    return build if parts == 1 else f"{build}-{part}of{parts}"


def plan_items(cost: dict) -> list[float]:
    """The build's binaries' costs as the plan sees them, with no targets at
    hand: each heavy one by itself, the light ones sharing the rest."""
    heavy = sorted(cost["heavy"].values(), reverse=True)
    light = max(0, cost.get("binaries", len(heavy)) - len(heavy))
    rest = max(0.0, cost["binary_s"] - sum(heavy))
    return heavy + [rest / light] * light if light else heavy


def slot_loads(costs_s: list[float], parts: int) -> list[float]:
    """Each piece's decompile wall time when `partition` cuts these costs
    into `parts` pieces: its busiest slot."""
    loads = [0.0] * (parts * SLOTS)
    for c in sorted(costs_s, reverse=True):
        k = min(range(len(loads)), key=lambda i: (loads[i], i))
        loads[k] += c
    return [max(loads[k * SLOTS:(k + 1) * SLOTS]) for k in range(parts)]


def pieces(names: list[str], costs: dict, shards: int) -> list[dict]:
    """Every build cut into as few pieces as keep each under half a shard's
    share of the work (or as far down as its slowest binaries allow), so that
    packing them can even the shards out."""
    target = sum(build_work(build_cost(costs, b)) for b in names) / max(1, shards)
    out = []
    for b in names:
        cost = build_cost(costs, b)
        items, rest = plan_items(cost), after_decompile(cost)
        n, loads = 1, slot_loads(items, 1)
        while n < MAX_PARTS and max(loads) + rest / n > target * PIECE_SHARE:
            more = slot_loads(items, n + 1)
            # Down to its slowest binaries, another piece only adds overhead.
            if max(more) > 0.95 * max(loads):
                break
            n, loads = n + 1, more
        for k, decompile in enumerate(loads, 1):
            out.append({"build": b, "part": k, "parts": n,
                        "estimate_s": round(decompile + rest / n + PIECE_S, 1)})
    return out


def pack(items: list[dict], bins: int) -> list[list[dict]]:
    """Longest first onto the least loaded bin (LPT); deterministic."""
    loads = [0.0] * bins
    out: list[list[dict]] = [[] for _ in range(bins)]
    for item in sorted(items, key=lambda i: (-i["estimate_s"], i["build"], i["part"])):
        k = min(range(bins), key=lambda i: (loads[i], i))
        loads[k] += item["estimate_s"]
        out[k].append(item)
    return out


def plan(entries: list[dict], costs: dict, shards: int, build: str | None = None) -> list[dict]:
    """The sweep's shards, longest estimate first (a matrix starts its jobs in
    list order). A shard holds pieces of builds of one architecture, whose
    shared sources it takes as one artifact; each architecture gets shards
    one at a time, to the one whose shards would run longest."""
    if build:
        return [{"id": build, "arch": arch_of(entries, build), "estimate_s": 0.0,
                 "pieces": [{"build": build, "part": 1, "parts": 1}]}]
    by_arch: dict[str, list[dict]] = {}
    for piece in pieces(builds(entries), costs, shards):
        by_arch.setdefault(arch_of(entries, piece["build"]), []).append(piece)
    count = shard_counts(by_arch, shards)
    out = [_shard(arch, i, group)
           for arch in sorted(by_arch)
           for i, group in enumerate(pack(by_arch[arch], count[arch]), 1) if group]
    out.sort(key=lambda s: (-s["estimate_s"], s["id"]))
    return out


def shard_counts(by_arch: dict[str, list[dict]], shards: int) -> dict[str, int]:
    """Shards per architecture: one each, then one at a time to the one whose
    shards would run longest, while it has more pieces than shards."""
    count = {a: 1 for a in by_arch}
    work = {a: sum(p["estimate_s"] for p in ps) for a, ps in by_arch.items()}
    open_archs = [a for a in by_arch if count[a] < len(by_arch[a])]
    while open_archs and sum(count.values()) < shards:
        worst = max(open_archs, key=lambda a: (work[a] / count[a], a))
        count[worst] += 1
        open_archs = [a for a in by_arch if count[a] < len(by_arch[a])]
    return count


def _shard(arch: str, i: int, group: list[dict]) -> dict:
    return {"id": f"{arch}-{i:02d}", "arch": arch,
            "estimate_s": round(SETUP_S + sum(p["estimate_s"] for p in group), 1),
            "pieces": [{k: p[k] for k in ("build", "part", "parts")} for p in group]}


def binary_cost(cost: dict, project: str, binary: str, functions: int) -> float:
    """A heavy binary's measured time; any other was measured under HEAVY_S,
    and is estimated by its function count up to that."""
    return cost["heavy"].get(f"{project}/{binary}", min(HEAVY_S, cost["per_function_s"] * functions))


def partition(cost: dict, binaries: list[tuple[str, str, int]], parts: int) -> list[set[tuple[str, str]]]:
    """Split (project, binary, functions) into `parts` pieces of about equal
    decompile wall time: longest first onto the least loaded of the pieces'
    SLOTS * parts slots (LPT), piece k owning slots k*SLOTS.. A piece's wall
    time is its busiest slot's, so a piece with one very slow binary gets
    enough others to keep its other slot busy, and no more. Deterministic:
    every shard computes the same split from the same inputs."""
    loads = [0.0] * (parts * SLOTS)
    sets: list[set[tuple[str, str]]] = [set() for _ in range(parts)]
    for project, binary, functions in sorted(
            binaries, key=lambda b: (-binary_cost(cost, *b), b[0], b[1])):
        k = min(range(len(loads)), key=lambda i: (loads[i], i))
        loads[k] += binary_cost(cost, project, binary, functions)
        sets[k // SLOTS].add((project, binary))
    return sets


def costs_from_runs(runs: list[Path], heavy_s: float = None) -> dict:
    """Per build: the binaries' decompile wall time summed and at most, the
    score time, and seconds per function of the light binaries; each binary
    of `heavy_s` or more listed by itself. Over several runs, a binary costs
    the most any of them measured."""
    heavy_s = HEAVY_S if heavy_s is None else heavy_s
    wall: dict[str, dict[tuple[str, str], tuple[float, int]]] = {}
    score: dict[str, float] = {}
    track: dict[str, float] = {}
    for meta_path in (m for run in runs for m in sorted(run.glob("*/meta.json"))):
        build = meta_path.parent.name
        meta = json.loads(meta_path.read_text())
        # A merged run has one session per shard: their scoring adds up.
        score[build] = max(score.get(build, 0.0), sum(s["score_wall_s"] for s in meta["sessions"]))
        timed = meta_path.parent / tracks.TIMING_FILE
        if timed.exists():
            track[build] = max(track.get(build, 0.0), sum(json.loads(timed.read_text()).values()))
        bins = wall.setdefault(build, {})
        for t in map(json.loads, _jsonl(meta_path.parent / "timing.jsonl")):
            key = (t["project"], t["binary"])
            bins[key] = (max(bins.get(key, (0.0, 0))[0], t["wall_s"]), t["functions"])
    return {build: _build_costs(bins, (score[build], track.get(build, 0.0)), heavy_s)
            for build, bins in sorted(wall.items())}


def _build_costs(bins: dict[tuple[str, str], tuple[float, int]], after: tuple[float, float], heavy_s: float) -> dict:
    """`after`: the build's scoring and other tracks' seconds."""
    light = [(w, f) for w, f in bins.values() if w < heavy_s]
    return {
        "binary_s": round(sum(w for w, _ in bins.values()), 1),
        "binaries": len(bins),
        "max_s": round(max(w for w, _ in bins.values()), 1),
        "score_s": round(after[0], 1),
        "tracks_s": round(after[1], 1),
        "per_function_s": round(sum(w for w, _ in light) / max(1, sum(f for _, f in light)), 4),
        "heavy": {f"{p}/{b}": round(w, 1) for (p, b), (w, _) in sorted(bins.items()) if w >= heavy_s},
    }


# --- one shard's corpus view ------------------------------------------------


def binary_of(entry: dict) -> str:
    """`<binary>` of a `stripped|binaries/<build>/<project>/<binary>` path."""
    return "/".join(entry["path"].split("/")[3:])


def selected(build: str, targets: dict[str, dict], only: str | None) -> list[tuple[str, str, int]]:
    """(project, binary, functions) that `sweep run --builds build --only only`
    decompiles, in its order: units by project, binaries by name."""
    out = []
    for project in sorted(targets):
        for binary in sorted(targets[project]["binaries"]):
            if only is None or only in f"{build}/{project}/{binary}":
                out.append((project, binary, len(targets[project]["binaries"][binary]["functions"])))
    return out


def corpus_line(build: str, project: str, binary: str, prepared: dict) -> str:
    """The line `sweep run` hashes into `corpus_id` for one binary
    (sweep::corpus_id in freshbench): its id, stripped hash and function
    starts, a Thumb function requested at address | 1."""
    funcs: dict[int, str] = {}
    for f in prepared["functions"]:
        funcs[f["address"] | int(bool(f.get("thumb", False)))] = f["name"]
    return (f"{build}/{project}/{binary} {prepared['stripped_sha256']}"
            + "".join(f" {address:#x}:{name}" for address, name in sorted(funcs.items())) + "\n")


def corpus_id(lines: list[str]) -> str:
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def _link(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def stage(entries: list[dict], data: Path, view: Path, runs: Path, build: str, part: int, parts: int,
          only: str | None, fetch=None) -> dict:
    """Fetch what shard `part` of `parts` of `build` reads and lay out the
    corpus it sees under `<view>/m1`: its binaries, their projects' sources
    and targets cut down to them. Writes `<runs>/<build>/shard.json`, what
    `merge` needs to rebuild the build's run, and returns it."""
    fetch = fetch or fetch_or_annotate
    if not 1 <= part <= parts:
        raise SystemExit(f"part {part} of {parts}")
    units = units_for(entries, build, only)
    truth = [e for e in entries if e["kind"] == "ground_truth" and (corpus.build_of(e), e["project"]) in units]
    fetch(truth, data)
    targets = {e["project"]: json.loads((data / "m1" / e["path"]).read_text()) for e in truth}
    chosen = selected(build, targets, only)
    if not chosen:
        raise SystemExit(f"no binaries in build {build} for {only!r}")
    mine = partition(build_cost(load_costs(), build), chosen, parts)[part - 1]
    projects = {p for p, _ in mine}
    arch = arch_of(entries, build)
    files = [e for e in entries
             if (e["kind"] in ("stripped", "binary") and corpus.build_of(e) == build
                 and (e["project"], binary_of(e)) in mine)
             or (e["kind"] == "source" and e["arch"] == arch and e["project"] in projects)]
    fetch(files, data)
    m1 = view / "m1"
    if m1.exists():
        shutil.rmtree(m1)
    for e in files:
        _link(data / "m1" / e["path"], m1 / e["path"])
    for project in sorted(projects):
        cut = dict(targets[project])
        cut["binaries"] = {b: v for b, v in targets[project]["binaries"].items() if (project, b) in mine}
        path = m1 / "truth" / build / project / "targets.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(cut))
    lines = [[p, b, corpus_line(build, p, b, targets[p]["binaries"][b])] for p, b, _ in chosen]
    shard = {"build": build, "part": part, "parts": parts, "only": only,
             "build_corpus_id": corpus_id([text for _, _, text in lines]),
             "corpus_lines": [entry for entry in lines if (entry[0], entry[1]) in mine]}
    out = runs / build / "shard.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(shard) + "\n")
    print(f"{piece_id(build, part, parts)}: {len(mine)} of {len(chosen)} binaries, {len(projects)} projects, "
          f"{len(files)} files staged", flush=True)
    return shard


# --- merging shards ---------------------------------------------------------

# Meta fields every shard of a build must share: what was measured, how, and
# with what.
SAME_META = ("label", "corpus", "cli", "cli_sha256", "git", "scorer", "budget", "builds", "only", "host")


def _row_key(line: str) -> tuple:
    r = json.loads(line)
    return (r["project"], r["arch"], r["compiler"], r["config"], r["binary"], r["function"])


def _jsonl(path: Path) -> list[str]:
    return [line for line in path.read_text().splitlines() if line.strip()] if path.exists() else []


def _plan_problem(shards: list[tuple[dict, Path]]) -> str:
    """Why one build's shards are not the parts of one plan, or ""."""
    first = shards[0][0]
    parts = first["parts"]
    planned = (parts, first["only"], first["build_corpus_id"])
    if any((s["parts"], s["only"], s["build_corpus_id"]) != planned for s, _ in shards):
        return "its shards were planned differently"
    have = sorted(s["part"] for s, _ in shards)
    missing = sorted(set(range(1, parts + 1)) - set(have))
    if missing:
        return f"shard(s) {', '.join(map(str, missing))} of {parts} missing"
    if have != list(range(1, parts + 1)):
        return f"a shard reported twice ({have})"
    return ""


def _part_problem(shard: dict, d: Path) -> str:
    """Why one piece's run is not the run of what it staged, or ""."""
    where = f"shard {shard['part']} of {shard['parts']}"
    if not (d / "meta.json").exists() or not (d / "rows.jsonl").exists():
        return f"{where} has no results"
    if json.loads((d / "meta.json").read_text())["corpus_id"] != corpus_id(
            [text for _, _, text in shard["corpus_lines"]]):
        return (f"{where}: sweep run's function set is not the staged one "
                "(corpus_line no longer matches freshbench's corpus_id)")
    return ""


def merge_build(shards: list[tuple[dict, Path]]) -> tuple[dict | None, str]:
    """(merged run, "") for one build's shards, or (None, why not)."""
    why = _plan_problem(shards)
    if why:
        return None, why
    first = shards[0][0]
    shards = sorted(shards, key=lambda sd: sd[0]["part"])
    why = next((w for w in (_part_problem(s, d) for s, d in shards) if w), "")
    if why:
        return None, why
    metas = [json.loads((d / "meta.json").read_text()) for _, d in shards]
    lines = [line for s, _ in shards for line in s["corpus_lines"]]
    rows = [line for _, d in shards for line in _jsonl(d / "rows.jsonl")]
    timing = [line for _, d in shards for line in _jsonl(d / "timing.jsonl")]
    differing = next((f for f in SAME_META if any(m.get(f) != metas[0].get(f) for m in metas)), None)
    if differing:
        return None, f"its shards differ in {differing}"
    lines.sort(key=lambda entry: (entry[0], entry[1]))
    if corpus_id([text for _, _, text in lines]) != first["build_corpus_id"]:
        return None, "its shards do not add up to the build's function set"
    keyed = sorted(((_row_key(line), line) for line in rows), key=lambda kv: kv[0])
    if any(a[0] == b[0] for a, b in zip(keyed, keyed[1:])):
        return None, "two shards scored the same function"
    timing.sort(key=lambda line: tuple(json.loads(line)[k] for k in ("project", "binary")))
    meta = dict(metas[0])
    meta["corpus_id"] = first["build_corpus_id"]
    meta["binaries"] = sum(m["binaries"] for m in metas)
    meta["functions"] = sum(m["functions"] for m in metas)
    # Each shard's session as it ran: decompile wall time summed over them
    # is runner time, the shards ran side by side.
    meta["sessions"] = [session for m in metas for session in m["sessions"]]
    return {"meta": meta, "rows": [line for _, line in keyed], "timing": timing}, ""


def merge(parts_dir: Path, out: Path, track_problems: dict[str, dict[str, str]] | None = None) -> dict[str, str]:
    """Merge every piece's run under `parts_dir` (a `<build>/` directory with
    a shard.json, at any depth) into `<out>/<build>/`, with the tracks that
    cover the whole build (freshbench_tracks.merge_tracks). Returns the
    builds that could not be merged, and why; the tracks left out of a
    merged build go to `track_problems`."""
    found: dict[str, list[tuple[dict, Path]]] = {}
    for path in sorted(parts_dir.rglob("shard.json")):
        shard = json.loads(path.read_text())
        found.setdefault(shard["build"], []).append((shard, path.parent))
    problems = {}
    for build, shards in sorted(found.items()):
        run, why = merge_build(shards)
        if run is None:
            problems[build] = why
            continue
        target = out / build
        target.mkdir(parents=True, exist_ok=True)
        (target / "meta.json").write_text(json.dumps(run["meta"], indent=2))
        (target / "rows.jsonl").write_text("".join(line + "\n" for line in run["rows"]))
        (target / "timing.jsonl").write_text("".join(line + "\n" for line in run["timing"]))
        left_out = tracks.merge_tracks(sorted(shards, key=lambda sd: sd[0]["part"]), target)
        if left_out and track_problems is not None:
            track_problems[build] = left_out
    return problems


def _lines(path: Path) -> int:
    return len(_jsonl(path))


def run_shard(entries: list[dict], pieces_wanted: list[dict], data: Path, view: Path, out: Path,
              freshbench: Path, cli: Path, repo: Path, score_base: Path, only: str | None = None,
              run=subprocess.run, image: str | None = None) -> list[str]:
    """Stage and `sweep run` each piece of one shard, one after another (each
    with the runner to itself, as a one-build shard had it), and run its
    boundary track; then, given FreshBench's build image, recompile every
    piece's outputs (freshbench_tracks). A piece's run goes to
    `<out>/runs/<piece>/<build>/`, its corpus view, once swept, to
    `<view>/pieces/<piece>/m1`, and its score cache, the one the build left
    in the last sweep plus what this piece scored, to
    `<out>/score-cache/<piece>/<build>.jsonl`. A piece that fails does not
    stop the others, and a track that fails is only left out: the report
    names it and the pieces' decompile results stand. Returns the failed
    pieces."""
    failed, swept, left_out = [], [], []
    tools = tracks.Tools(freshbench, cli, image)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    for piece in pieces_wanted:
        build, part, parts = piece["build"], piece["part"], piece["parts"]
        name = piece_id(build, part, parts)
        runs = out / "runs" / name
        try:
            t0 = time.monotonic()
            stage(entries, data, view, runs, build, part, parts, only)
            cache = runs / "score-cache.jsonl"
            if (score_base / f"{build}.jsonl").exists():
                shutil.copy2(score_base / f"{build}.jsonl", cache)
            restored = _lines(cache)
            t1 = time.monotonic()
            command = [str(freshbench), "sweep", "run", str(view / "m1"), "--cli", str(cli), "--repo", str(repo),
                       "--label", build, "--builds", build, "--runs", str(runs)]
            if only:
                command += ["--only", only]
            # Measurements run with error reporting off; `sweep run` refuses otherwise.
            run(command, check=True, env=corpus.telemetry_free_env())
            print(f"{name}: staged in {t1 - t0:.0f} s, swept in {time.monotonic() - t1:.0f} s; score cache "
                  f"{restored} scores restored, {_lines(cache) - restored} computed.", flush=True)
            keep = out / "score-cache" / name / f"{build}.jsonl"
            keep.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cache, keep)
            # The next piece is staged at view/m1 (every run records that
            # path); this one's view moves aside for its tracks.
            kept = view / "pieces" / name / "m1"
            kept.parent.mkdir(parents=True, exist_ok=True)
            os.replace(view / "m1", kept)
            done = tracks.Piece(kept, runs / build, build)
            left_out += [f"{name} {track}" for track in tracks.run_boundaries(done, tools, run=run)]
            swept.append((name, done))
            if summary:
                text = run([str(freshbench), "sweep", "report", str(runs / build)], capture_output=True, text=True,
                           env=corpus.telemetry_free_env()).stdout
                with open(summary, "a") as stream:
                    stream.write(f"## {name}\n\n{text}\n")
        except (subprocess.CalledProcessError, SystemExit, OSError) as err:
            print(f"::error title=FreshBench piece {name} failed::{err}", flush=True)
            failed.append(name)
    for name, done in swept:
        left_out += [f"{name} {track}" for track in tracks.run_recompile(done, tools, run=run)]
    if left_out:
        print(f"::warning title=FreshBench tracks left out::{', '.join(left_out)}", flush=True)
    return failed


# --- the score cache --------------------------------------------------------
#
# `sweep run` keeps its scores in runs/score-cache.jsonl, keyed by everything a
# score is computed from (ScoreCache in freshbench), so a hit is the score the
# row would get again. A shard starts from its build's file of the last sweep
# and appends what it scores; the report job unions every shard's file per
# build into one artifact for the next sweep.

# The events a run of the nightly workflow can only have when someone with
# write access started it, on this repository's own code. A pull request,
# from a fork above all, can name its branch `main` and upload an artifact
# with the score cache's name; restored, its scores would stand for every row
# whose key they claim, and the carried file would keep them.
TRUSTED_SWEEP_EVENTS = ("schedule", "workflow_dispatch")


def score_cache_runs(runs: list[dict], branches: str | list[str], exclude: int) -> list[int]:
    """Runs of the nightly sweep workflow (a `workflow_runs` list from the
    REST API) a shard may take its score cache from: finished, on one of
    `branches` (in that order of preference, newest first within each),
    started by a trusted event, built from this repository and not a fork,
    and not the run asking."""
    if isinstance(branches, str):
        branches = [branches]
    ok = [r for r in runs
          if r.get("status") == "completed"
          and r.get("head_branch") in branches
          and r.get("event") in TRUSTED_SWEEP_EVENTS
          and r.get("id") != exclude
          and (r.get("head_repository") or {}).get("id") is not None
          and (r.get("head_repository") or {}).get("id") == (r.get("repository") or {}).get("id")]
    out: list[int] = []
    for branch in branches:
        for r in sorted((r for r in ok if r["head_branch"] == branch), key=lambda r: r["created_at"], reverse=True):
            if r["id"] not in out:
                out.append(r["id"])
    return out


def score_cache_name(build: str | None = None) -> str:
    """The artifact a sweep leaves its score caches in: one for every build
    (`<build>.jsonl` each); with `build`, the per-build artifact sweeps left
    before shards were cut by cost. A new scorer pin starts new names: old
    entries could never hit."""
    pin = corpus.FRESHBENCH_COMMIT[:12]
    return f"freshbench-score-cache-{build}-{pin}" if build else f"freshbench-score-cache-{pin}"


def _gh_download(repository: str, run: int, name: str, dest: Path) -> bool:
    return subprocess.run(["gh", "run", "download", str(run), "--repo", repository, "--name", name,
                           "--dir", str(dest)], capture_output=True).returncode == 0


def _gh_runs(repository: str, branch: str) -> list[dict]:
    out = subprocess.run(["gh", "api", "-X", "GET", f"repos/{repository}/actions/workflows/freshbench-sweep.yml/runs",
                          "-f", f"branch={branch}", "-f", "status=completed", "-f", "per_page=20"],
                         check=True, capture_output=True, text=True).stdout
    return json.loads(out)["workflow_runs"]


def restore_score_cache(runs: list[int], builds_wanted: list[str], dest: Path, download) -> dict[str, int]:
    """Copy into `dest/<build>.jsonl` the newest score cache of `runs` for
    each of `builds_wanted`. The one-artifact caches are read newest first
    until every build has one; a build none of them holds (one whose pieces
    all failed, or a sweep from before the one-artifact cache) takes the
    newest per-build artifact of older sweeps. Returns build -> run."""
    got: dict[str, int] = {}
    dest.mkdir(parents=True, exist_ok=True)
    for run in runs:
        if all(b in got for b in builds_wanted):
            break
        for build in _restore_combined(run, [b for b in builds_wanted if b not in got], dest, download):
            got[build] = run
    for build in (b for b in builds_wanted if b not in got):
        run = next((r for r in runs if _restore_legacy(r, build, dest, download)), None)
        if run is not None:
            got[build] = run
    return got


def _restore_combined(run: int, builds_wanted: list[str], dest: Path, download) -> list[str]:
    """The builds of `builds_wanted` that `run`'s one-artifact cache held,
    copied into `dest`."""
    with tempfile.TemporaryDirectory() as tmp:
        if not download(run, score_cache_name(), Path(tmp)):
            return []
        found = [f for f in sorted(Path(tmp).glob("*.jsonl")) if f.stem in builds_wanted]
        for f in found:
            shutil.copy2(f, dest / f.name)
        return [f.stem for f in found]


def _restore_legacy(run: int, build: str, dest: Path, download) -> bool:
    """Whether `run` had `build`'s per-build cache, copied into `dest`."""
    with tempfile.TemporaryDirectory() as tmp:
        cache = Path(tmp) / "score-cache.jsonl"
        if not (download(run, score_cache_name(build), Path(tmp)) and cache.exists()):
            return False
        shutil.copy2(cache, dest / f"{build}.jsonl")
        return True


def merge_score_caches(parts_dir: Path, base: Path | None, out: Path) -> dict[str, int]:
    """Per build, the union of the last sweep's file (`base/<build>.jsonl`)
    and every piece's (`<build>.jsonl` at any depth under `parts_dir`), first
    occurrence kept: each piece's file is the file it started from plus what
    it scored. Returns the lines per build."""
    names = {p.stem for p in parts_dir.rglob("*.jsonl")}
    if base and base.is_dir():
        names |= {p.stem for p in base.glob("*.jsonl")}
    out.mkdir(parents=True, exist_ok=True)
    counts = {}
    for build in sorted(names):
        sources = ([base / f"{build}.jsonl"] if base else []) + sorted(parts_dir.rglob(f"{build}.jsonl"))
        # First occurrence kept, in order: a dict keeps insertion order.
        kept = list(dict.fromkeys(line for src in sources for line in _jsonl(src)))
        (out / f"{build}.jsonl").write_text("".join(line + "\n" for line in kept))
        counts[build] = len(kept)
    return counts


# --- reading results ----------------------------------------------------------


def smoke(report: dict) -> list[str]:
    """Reasons a smoke run did not exercise every stage: decompiled functions,
    GED against a source CFG, a type score, and no failed tool call. A broken
    scorer shows up as rows with no scores, not as an error."""
    overall, timing = report["overall"], report["timing"]
    problems = []
    if not overall["rows"]:
        problems.append("no rows")
    if not overall["scored"]:
        problems.append("no row scored for GED")
    if not overall["types_perfect"]:
        problems.append("no row got a perfect type score")
    if timing["failed_calls"]:
        problems.append(f"{timing['failed_calls']} failed tool calls")
    return problems


def table(reports: dict[str, dict]) -> str:
    lines = ["| build | rows | perfect | distance | scored | types perfect | failed calls | CPU s |",
             "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for build, r in sorted(reports.items()):
        o, t = r["overall"], r["timing"]
        lines.append(f"| {build} | {o['rows']} | {o['perfect']} | {o['distance']:g} | {o['scored']} | "
                     f"{o['types_perfect']} | {t['failed_calls']} | {t['decompile_cpu_s']:.0f} |")
    total = {k: sum(r["overall"][k] for r in reports.values()) for k in ("rows", "perfect", "scored", "types_perfect")}
    distance = sum(r["overall"]["distance"] for r in reports.values())
    failed = sum(r["timing"]["failed_calls"] for r in reports.values())
    cpu = sum(r["timing"]["decompile_cpu_s"] for r in reports.values())
    lines.append(f"| **all** | {total['rows']} | {total['perfect']} | {distance:g} | {total['scored']} | "
                 f"{total['types_perfect']} | {failed} | {cpu:.0f} |")
    return "\n".join(lines) + "\n"


def run_json(freshbench: Path, *args: str) -> dict:
    out = subprocess.run([str(freshbench), *args, "--json"], check=True, capture_output=True, text=True,
                         env=corpus.telemetry_free_env()).stdout
    return json.loads(out)


def report(args) -> int:
    expected = builds(corpus.manifest(args.data))
    track_problems: dict[str, dict[str, str]] = {}
    problems = merge(args.parts, args.input, track_problems) if getattr(args, "parts", None) else {}
    runs = {p.name: p for p in sorted(args.input.iterdir()) if (p / "meta.json").exists()} \
        if args.input.is_dir() else {}
    reports = {name: run_json(args.freshbench, "sweep", "report", str(path)) for name, path in runs.items()}
    missing = [b for b in expected if b not in runs]
    args.out.mkdir(parents=True, exist_ok=True)
    has_baseline = bool(args.baseline and args.baseline.is_dir())
    diffs = _diffs(args.freshbench, args.baseline, runs) if has_baseline else {}
    text = ("### FreshBench M1 sweep\n\n" + table(reports) + _missing_text(missing, problems)
            + _tracks_text(track_problems)
            + (_diff_text(diffs) if has_baseline else "\nNo baseline sweep to compare with.\n"))
    compared = {n: d for n, d in diffs.items() if "error" not in d}
    lost_total = sum(d.get("lost_output", 0) for d in compared.values())
    lost_builds = sorted(n for n, d in compared.items() if d.get("lost_output"))
    # For the nightly's bisect: which build lost rows, and since when.
    _append(os.environ.get("GITHUB_OUTPUT"), f"lost={lost_total}\nlost_build={lost_builds[0] if lost_builds else ''}\n"
            f"baseline_commit={_baseline_commit(args.baseline, lost_builds)}\n")
    (args.out / "summary.json").write_text(json.dumps({"reports": reports, "diffs": diffs, "missing": missing,
                                                       "incomplete": problems, "tracks_left_out": track_problems,
                                                       "lost_output": lost_total}, indent=2) + "\n")
    (args.out / "summary.md").write_text(text)
    print(text)
    _append(os.environ.get("GITHUB_STEP_SUMMARY"), text)
    # Blocking: a missing or incomplete build, or a row that had output on the
    # last passing main sweep and has none now. Score deltas are reported,
    # never blocking.
    return 1 if missing or lost_total else 0


def _append(path: str | None, text: str) -> None:
    if path:
        with open(path, "a") as out:
            out.write(text)


def _missing_text(missing: list[str], problems: dict[str, str]) -> str:
    if not missing:
        return ""
    return (f"\n**Missing builds:** {', '.join(missing)}\n"
            + "".join(f"- {b}: {problems[b]}\n" for b in missing if b in problems))


def _tracks_text(track_problems: dict[str, dict[str, str]]) -> str:
    """Tracks a merged build left out (never blocking: FreshBench's site then
    shows none of that track)."""
    if not track_problems:
        return ""
    return "\n**Tracks left out:**\n" + "".join(
        f"- {build} {track}: {why}\n" for build, left in sorted(track_problems.items())
        for track, why in sorted(left.items()))


def _diffs(freshbench: Path, baseline: Path, runs: dict[str, Path]) -> dict[str, dict]:
    """`sweep diff` of each build against the baseline's, where it has one."""
    diffs = {}
    for name, path in runs.items():
        if not (baseline / name / "meta.json").exists():
            continue
        try:
            diffs[name] = run_json(freshbench, "sweep", "diff", str(baseline / name), str(path))
        except subprocess.CalledProcessError as err:
            # Different scorer: no comparison, said so instead.
            diffs[name] = {"error": (err.stderr or "").strip()[:500]}
    return diffs


def _diff_text(diffs: dict[str, dict]) -> str:
    changed = {n: d for n, d in sorted(diffs.items()) if "error" not in d}
    text = ""
    if changed:
        text += ("\n### Against the last passing main sweep\n\n"
                 "| build | changed outputs | perfect gained | perfect lost | distance delta |\n"
                 "|---|---:|---:|---:|---:|\n")
        text += "".join(f"| {n} | {d['changed_outputs']} | {d['perfect_gained']} | {d['perfect_lost']} | "
                        f"{d['distance_delta']:+g} |\n" for n, d in changed.items())
    refused = sorted(n for n, d in diffs.items() if "error" in d)
    if refused:
        text += f"\nNot compared (different scorer or function set): {', '.join(refused)}\n"
    lost = {n: d["lost_output"] for n, d in changed.items() if d["lost_output"]}
    if lost:
        text += "\n**Rows that had output on the baseline and lost it:** " + ", ".join(
            f"{n} ({count})" for n, count in sorted(lost.items())) + "\n"
    return text


def _baseline_commit(baseline: Path | None, lost_builds: list[str]) -> str:
    """The commit the baseline sweep measured, read from a build that lost rows."""
    metas = (baseline / name / "meta.json" for name in lost_builds) if baseline else ()
    meta = next((m for m in metas if m.exists()), None)
    return json.loads(meta.read_text()).get("git", {}).get("commit", "") if meta else ""


def fetch_or_annotate(files: list[dict], data: Path) -> None:
    """`corpus.fetch_all`, and a download that cannot be completed ends the
    step with a GitHub error annotation naming what failed, ahead of anything
    that would later look like a missing result."""
    try:
        corpus.fetch_all(files, data)
    except SystemExit as err:
        if os.environ.get("GITHUB_ACTIONS") and err.code not in (None, 0):
            print(f"::error title=FreshBench corpus fetch failed::{err.code}", flush=True)
        raise


def _json_documents(text: str) -> list[dict]:
    """Every JSON document in `text`, as `gh api` prints one after another."""
    decoder, docs, i = json.JSONDecoder(), [], 0
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        if i < len(text):
            doc, i = decoder.raw_decode(text, i)
            docs.append(doc)
    return docs


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=Path(os.environ.get("RUNNER_TEMP", ".")) / "freshbench-store",
                        help="where corpus files are downloaded and checked (<data>/m1/...)")
    sub = parser.add_subparsers(dest="command", required=True)
    plan_cmd = sub.add_parser("plan")
    plan_cmd.add_argument("--build")
    plan_cmd.add_argument("--shards", type=int, default=DEFAULT_SHARDS)
    arch_list = sub.add_parser("archs")
    arch_list.add_argument("--build")
    sources = sub.add_parser("fetch-sources")
    sources.add_argument("--arch", required=True)
    sources.add_argument("--build")
    sources.add_argument("--only")
    shard = sub.add_parser("run-shard")
    shard.add_argument("--pieces", required=True, help="the shard's `pieces` from `plan`, as JSON")
    shard.add_argument("--only")
    shard.add_argument("--view", type=Path, required=True, help="each piece's corpus is laid out in <view>/m1")
    shard.add_argument("--out", type=Path, required=True)
    shard.add_argument("--freshbench", type=Path, required=True)
    shard.add_argument("--cli", type=Path, required=True)
    shard.add_argument("--repo", type=Path, default=Path("."))
    shard.add_argument("--score-base", type=Path, required=True, help="restored `<build>.jsonl` score caches")
    shard.add_argument("--image", help="FreshBench's build image (`recompile-image`); without it, no recompilation")
    sub.add_parser("recompile-image")
    merge_cmd = sub.add_parser("merge")
    merge_cmd.add_argument("--parts", type=Path, required=True)
    merge_cmd.add_argument("--out", type=Path, required=True)
    restore = sub.add_parser("restore-score-cache")
    restore.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY", ""))
    restore.add_argument("--branch", action="append", required=True)
    restore.add_argument("--exclude", type=int, required=True)
    restore.add_argument("--build", action="append", help="default: every build")
    restore.add_argument("--dest", type=Path, required=True, help="directory for <build>.jsonl")
    caches = sub.add_parser("merge-score-caches")
    caches.add_argument("--parts", type=Path, required=True)
    caches.add_argument("--base", type=Path)
    caches.add_argument("--out", type=Path, required=True)
    check = sub.add_parser("smoke")
    check.add_argument("run", type=Path)
    check.add_argument("--freshbench", type=Path, required=True)
    cache_runs = sub.add_parser("score-cache-runs")
    cache_runs.add_argument("--branch", action="append", required=True)
    cache_runs.add_argument("--exclude", type=int, required=True)
    cost_cmd = sub.add_parser("costs")
    cost_cmd.add_argument("runs", type=Path, nargs="+")
    cost_cmd.add_argument("--note", default="")
    rep = sub.add_parser("report")
    rep.add_argument("--freshbench", type=Path, required=True)
    rep.add_argument("--input", type=Path, required=True)
    rep.add_argument("--parts", type=Path, help="shard runs to merge into --input first")
    rep.add_argument("--baseline", type=Path)
    rep.add_argument("--out", type=Path, required=True)
    site_cmd = sub.add_parser("site")
    site_cmd.add_argument("--freshbench", type=Path, required=True)
    site_cmd.add_argument("--input", type=Path, required=True, help="the merged runs (`report --input`)")
    site_cmd.add_argument("--out", type=Path, required=True)
    site_cmd.add_argument("--work", type=Path, required=True)
    site_cmd.add_argument("--run-ref", default=" ".join(filter(None, (
        os.environ.get("GITHUB_REPOSITORY"), "actions run", os.environ.get("GITHUB_RUN_ID")))))
    return parser


def _cmd_plan(args) -> int:
    print(json.dumps(plan(corpus.manifest(args.data), load_costs(), args.shards, args.build)))
    return 0


def _cmd_archs(args) -> int:
    print(json.dumps(archs(corpus.manifest(args.data), args.build)))
    return 0


def _cmd_fetch_sources(args) -> int:
    files = source_files(corpus.manifest(args.data), args.arch, args.build, args.only)
    if not files:
        raise SystemExit(f"no sources for {args.arch} (build {args.build!r}, only {args.only!r})")
    fetch_or_annotate(files, args.data)
    print(f"{args.arch}: {len(files)} source files, {sum(f['size'] for f in files) / 1e6:.0f} MB", flush=True)
    return 0


def _cmd_run_shard(args) -> int:
    failed = run_shard(corpus.manifest(args.data), json.loads(args.pieces), args.data, args.view, args.out,
                       args.freshbench, args.cli, args.repo, args.score_base, args.only, image=args.image)
    if failed:
        raise SystemExit(f"pieces failed: {', '.join(failed)}")
    return 0


def _cmd_merge(args) -> int:
    problems = merge(args.parts, args.out)
    for build, why in problems.items():
        print(f"{build}: not merged: {why}", file=sys.stderr)
    return 1 if problems else 0


def _cmd_restore_score_cache(args) -> int:
    runs = score_cache_runs([r for b in args.branch for r in _gh_runs(args.repository, b)], args.branch,
                            args.exclude)
    wanted = args.build or builds(corpus.manifest(args.data))
    got = restore_score_cache(runs, wanted, args.dest,
                              lambda run, name, dest: _gh_download(args.repository, run, name, dest))
    for build in wanted:
        print(f"Score cache of {build}: " + (f"restored from run {got[build]}." if build in got
              else f"none on {', '.join(args.branch)}; every row is scored."))
    return 0


def _cmd_merge_score_caches(args) -> int:
    counts = merge_score_caches(args.parts, args.base, args.out)
    print(f"Score caches: {len(counts)} builds, {sum(counts.values())} scores.")
    return 0


def _cmd_score_cache_runs(args) -> int:
    runs = [r for doc in _json_documents(sys.stdin.read()) for r in doc["workflow_runs"]]
    for run in score_cache_runs(runs, args.branch, args.exclude):
        print(run)
    return 0


def _cmd_recompile_image(args) -> int:
    print(tracks.build_image(tracks.pinned_text("ci/pins.env")))
    return 0


def _cmd_site(args) -> int:
    text = tracks.site(tracks.SiteJob(args.freshbench, args.data, args.input, args.out, args.work, args.run_ref),
                       fetch_or_annotate)
    print(text)
    _append(os.environ.get("GITHUB_STEP_SUMMARY"), text)
    return 0


def _cmd_smoke(args) -> int:
    problems = smoke(run_json(args.freshbench, "sweep", "report", str(args.run))) + tracks.smoke_problems(args.run)
    if problems:
        raise SystemExit("smoke run did not exercise every sweep stage: " + "; ".join(problems))
    print("smoke: every stage produced data")
    return 0


def _cmd_costs(args) -> int:
    print(json.dumps({"note": args.note, "builds": costs_from_runs(args.runs)}, indent=1, sort_keys=True))
    return 0


COMMANDS = {
    "plan": _cmd_plan, "archs": _cmd_archs, "fetch-sources": _cmd_fetch_sources, "run-shard": _cmd_run_shard,
    "merge": _cmd_merge, "restore-score-cache": _cmd_restore_score_cache,
    "merge-score-caches": _cmd_merge_score_caches, "score-cache-runs": _cmd_score_cache_runs,
    "smoke": _cmd_smoke, "costs": _cmd_costs, "report": report,
    "recompile-image": _cmd_recompile_image, "site": _cmd_site,
}


def main() -> int:
    args = _parser().parse_args()
    return COMMANDS[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
