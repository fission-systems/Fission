import gzip
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import freshbench_corpus
import freshbench_sweep


def truth(build, project, arch="x86_64"):
    return {"path": f"truth/{build}/{project}/targets.json", "kind": "ground_truth", "project": project, "arch": arch}


def report(rows=300, scored=241, types=89, failed=0):
    return {"overall": {"rows": rows, "perfect": 66, "scored": scored, "types_perfect": types, "distance": 6723.0},
            "timing": {"failed_calls": failed, "decompile_cpu_s": 11.0}}


def cost(binary_s=100.0, max_s=10.0, score_s=10.0, per_function_s=0.1, binaries=10, heavy=None):
    return {"binary_s": binary_s, "max_s": max_s, "score_s": score_s, "per_function_s": per_function_s,
            "binaries": binaries, "heavy": heavy or {}}


def prepared(*functions, stripped="s" * 64):
    """A PreparedBinary: functions as (name, address) or (name, address, thumb)."""
    funcs = []
    for f in functions:
        item = {"name": f[0], "address": f[1], "source": "", "high_pc": None, "selection_key": "", "tu_sha256": "",
                "source_path": f"sources/x86_64/p/{f[0]}.c"}
        if len(f) > 2 and f[2]:
            item["thumb"] = True
        funcs.append(item)
    return {"sha256": "u" * 64, "stripped_sha256": stripped, "strip_tool": "strip", "functions": funcs}


def targets_json(project, binaries, arch="x86_64", compiler="gcc", config="O2"):
    return {"project": project, "arch": arch, "compiler": compiler, "config": config, "flags": "-O2",
            "compiler_version": "1", "binaries": binaries}


class Corpus:
    """A tiny on-disk corpus store and its manifest, for staging without the network."""

    def __init__(self, root: Path, build="gcc-O2", arch="x86_64"):
        self.root, self.build, self.arch = root, build, arch
        self.entries: list[dict] = []
        self.targets: dict[str, dict] = {}

    def file(self, path, kind, project, data):
        target = self.root / "m1" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        self.entries.append({"path": path, "kind": kind, "project": project, "arch": self.arch,
                             "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})

    def project(self, project, binaries: dict[str, dict]):
        t = targets_json(project, binaries)
        self.targets[project] = t
        self.file(f"truth/{self.build}/{project}/targets.json", "ground_truth", project, json.dumps(t).encode())
        for name in binaries:
            self.file(f"stripped/{self.build}/{project}/{name}", "stripped", project, f"stripped {name}".encode())
            self.file(f"binaries/{self.build}/{project}/{name}", "binary", project, f"binary {name}".encode())
        self.file(f"sources/{self.arch}/{project}/tu.c", "source", project, f"source {project}".encode())


def code_of(function):
    return f"int {function}(void) {{ return 0; }}"


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def view_targets(root, build):
    return [json.loads(p.read_text()) for p in sorted((root / "truth" / build).glob("*/targets.json"))]


def fake_sweep_run(command, check=True, env=None, capture_output=False, text=False):
    """What freshbench writes, from the corpus it is pointed at. `sweep run`:
    one row per function, one timing line and one checkpoint per binary, and
    a meta whose corpus_id is computed the way freshbench does
    (sweep::corpus_id). `boundaries`: one row per binary. `recompile` (in the
    build image): one line per record with code."""
    if command[:2] == ["docker", "pull"]:
        return SimpleNamespace(returncode=0, stdout="")
    if command[0] == "docker":
        return fake_recompile(command[command.index("recompile"):])
    if command[1] == "boundaries":
        return fake_boundaries(command)
    if command[1:3] == ["sweep", "report"]:
        return SimpleNamespace(stdout="# report\n", returncode=0)
    root = Path(command[3])
    build = command[command.index("--builds") + 1]
    runs = Path(command[command.index("--runs") + 1])
    run = runs / build
    rows, timing, lines, functions = [], [], [], 0
    for t in view_targets(root, build):
        for binary in sorted(t["binaries"]):
            b = t["binaries"][binary]
            assert (root / "stripped" / build / t["project"] / binary).exists()
            lines.append(freshbench_sweep.corpus_line(build, t["project"], binary, b))
            functions += len(b["functions"])
            timing.append({"tool": "fission", "project": t["project"], "arch": t["arch"], "compiler": t["compiler"],
                           "config": t["config"], "binary": binary, "functions": len(b["functions"]), "wall_s": 1.0})
            records = [{"binary": binary, "function": f["name"], "address": f["address"], "code": code_of(f["name"]),
                        "error": None} for f in b["functions"]]
            checkpoint = run / "bin" / build / t["project"] / f"{binary}.json"
            checkpoint.parent.mkdir(parents=True, exist_ok=True)
            checkpoint.write_text(json.dumps({"stripped_sha256": b["stripped_sha256"], "wall_s": 1.0, "stats": {},
                                              "records": records}))
            for f in b["functions"]:
                rows.append({"project": t["project"], "arch": t["arch"], "compiler": t["compiler"],
                             "config": t["config"], "binary": binary, "function": f["name"], "outcome": "scored",
                             "code_sha256": sha(code_of(f["name"]))})
    rows.sort(key=lambda r: tuple(r[k] for k in ("project", "arch", "compiler", "config", "binary", "function")))
    run.mkdir(parents=True, exist_ok=True)
    meta = {"label": build, "corpus": str(root), "corpus_id": freshbench_sweep.corpus_id(lines),
            "binaries": len(lines), "functions": functions, "cli": "fission_cli", "cli_sha256": "c" * 64,
            "git": {"commit": "a" * 40, "dirty": False}, "scorer": "fb ged-budget=1", "budget": 1,
            "builds": [build], "only": None, "host": "linux x86_64 4 cores",
            "sessions": [{"decompile_wall_s": 2.0, "score_wall_s": 1.0, "wall_s": 3.0}]}
    (run / "meta.json").write_text(json.dumps(meta, indent=2))
    (run / "rows.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (run / "timing.jsonl").write_text("".join(json.dumps(t) + "\n" for t in timing))
    cache = runs / "score-cache.jsonl"
    with open(cache, "a") as out:
        out.write(json.dumps({"scored": [r["binary"] for r in rows][:1]}) + "\n")
    return SimpleNamespace(returncode=0, stdout="")


def fake_boundaries(command):
    root, build = Path(command[2]), command[command.index("--builds") + 1]
    variant, out = command[command.index("--variant") + 1], Path(command[command.index("--out") + 1])
    rows = []
    for t in view_targets(root, build):
        for binary, b in sorted(t["binaries"].items()):
            n = len(b["functions"])
            rows.append({"tool": "fission", "variant": variant, "project": t["project"], "arch": t["arch"],
                         "compiler": t["compiler"], "config": t["config"], "binary": binary,
                         "stripped_sha256": b["stripped_sha256"], "truth": n, "found": n, "start_match": n})
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return SimpleNamespace(returncode=0, stdout="")


def fake_recompile(command):
    root, out = Path(command[1]), Path(command[command.index("--out") + 1])
    lines = []
    for path in sorted((root / "results" / "fission").glob("*/*/records.jsonl.gz")):
        build, project = path.parent.parent.name, path.parent.name
        t = json.loads((root / "truth" / build / project / "targets.json").read_text())
        with gzip.open(path, "rt") as stream:
            for r in map(json.loads, stream):
                lines.append({"project": project, "arch": t["arch"], "compiler": t["compiler"], "config": t["config"],
                              "binary": r["binary"], "function": r["function"], "tool": "fission",
                              "code_sha256": sha(r["code"]),
                              "recompile": {"compiles": True, "similarity": 1.0, "exact": False,
                                            "original_insns": 3, "recompiled_insns": 4}})
    out.write_text("".join(json.dumps(line) + "\n" for line in lines))
    return SimpleNamespace(returncode=0, stdout="")


def no_fetch(files, data):
    for f in files:
        assert (data / "m1" / f["path"]).exists(), f["path"]


class PlanTests(unittest.TestCase):
    def entries(self):
        out = []
        for build, arch in (("gcc-O2", "x86_64"), ("gcc-O0", "x86_64"), ("i686-gcc-O2", "i686"),
                            ("armv7-clang-Os", "armv7")):
            out += [truth(build, "a", arch), truth(build, "b", arch)]
        return out

    def costs(self):
        return {"gcc-O2": cost(binary_s=2000, max_s=300, score_s=100,
                              heavy={"a/slow1": 300.0, "a/slow2": 290.0, "b/mid": 120.0}, binaries=120),
                "gcc-O0": cost(binary_s=300, max_s=20, score_s=40, binaries=100),
                "i686-gcc-O2": cost(binary_s=900, max_s=60, score_s=60, binaries=100),
                "armv7-clang-Os": cost(binary_s=200, max_s=10, score_s=30, binaries=100)}

    def test_every_build_is_cut_into_pieces_each_swept_exactly_once(self):
        shards = freshbench_sweep.plan(self.entries(), self.costs(), 6)
        pieces = [(p["build"], p["part"], p["parts"]) for s in shards for p in s["pieces"]]
        self.assertEqual(len(pieces), len(set(pieces)))
        by_build = {}
        for build, part, parts in pieces:
            by_build.setdefault(build, set()).add((part, parts))
        self.assertEqual(sorted(by_build), sorted(self.costs()))
        for build, got in by_build.items():
            parts = {n for _, n in got}
            self.assertEqual(len(parts), 1, build)
            self.assertEqual({k for k, _ in got}, set(range(1, parts.pop() + 1)), build)

    def test_a_shard_holds_one_architecture_and_the_plan_runs_longest_first(self):
        entries = self.entries()
        shards = freshbench_sweep.plan(entries, self.costs(), 6)
        self.assertLessEqual(len(shards), 6)
        for s in shards:
            self.assertEqual({freshbench_sweep.arch_of(entries, p["build"]) for p in s["pieces"]}, {s["arch"]})
        estimates = [s["estimate_s"] for s in shards]
        self.assertEqual(estimates, sorted(estimates, reverse=True))
        self.assertEqual(len({s["id"] for s in shards}), len(shards))

    def test_the_costly_build_is_cut_and_the_plan_is_deterministic(self):
        a = freshbench_sweep.plan(self.entries(), self.costs(), 6)
        b = freshbench_sweep.plan(self.entries(), self.costs(), 6)
        self.assertEqual(a, b)
        parts = {p["build"]: p["parts"] for s in a for p in s["pieces"]}
        self.assertGreater(parts["gcc-O2"], 1)
        self.assertEqual(parts["armv7-clang-Os"], 1)

    def test_a_build_with_no_measured_cost_is_still_swept(self):
        costs = self.costs()
        del costs["gcc-O0"]
        shards = freshbench_sweep.plan(self.entries(), costs, 6)
        self.assertIn("gcc-O0", {p["build"] for s in shards for p in s["pieces"]})

    def test_a_smoke_plan_is_one_piece_of_one_build(self):
        self.assertEqual(freshbench_sweep.plan(self.entries(), self.costs(), 6, build="i686-gcc-O2"),
                         [{"id": "i686-gcc-O2", "arch": "i686", "estimate_s": 0.0,
                           "pieces": [{"build": "i686-gcc-O2", "part": 1, "parts": 1}]}])

    def test_cutting_stops_at_the_slowest_binaries(self):
        # Two binaries take 300 s each and the rest is small: past the point
        # where a piece holds little but one of them, another piece only adds
        # overhead.
        c = cost(binary_s=700, max_s=300, score_s=0, heavy={"p/x": 300.0, "p/y": 300.0}, binaries=12)
        pieces = freshbench_sweep.pieces(["gcc-O2"], {"gcc-O2": c}, shards=40)
        self.assertLessEqual(len(pieces), 2)

    def test_the_other_tracks_count_toward_a_pieces_estimate_and_its_cutting(self):
        c = cost(binary_s=400, max_s=10, score_s=20, binaries=40)
        rest = {"gcc-O2": c, "gcc-O0": cost(binary_s=400, max_s=10, score_s=20, binaries=40)}
        without = freshbench_sweep.pieces(["gcc-O2", "gcc-O0"], rest, shards=4)
        rest["gcc-O2"] = {**c, "tracks_s": 600.0}
        with_tracks = [p for p in freshbench_sweep.pieces(["gcc-O2", "gcc-O0"], rest, shards=4)
                       if p["build"] == "gcc-O2"]
        self.assertGreater(len(with_tracks), len([p for p in without if p["build"] == "gcc-O2"]))
        n = len(with_tracks)
        decompile = freshbench_sweep.slot_loads(freshbench_sweep.plan_items(c), n)
        self.assertEqual([p["estimate_s"] for p in with_tracks],
                         [round(d + (20 + 600.0) / n + freshbench_sweep.PIECE_S, 1) for d in decompile])

    def test_a_piece_is_as_slow_as_its_busiest_slot(self):
        loads = freshbench_sweep.slot_loads([300, 300, 100, 100, 100, 100], 2)
        self.assertEqual(loads, [300, 200])
        self.assertEqual(freshbench_sweep.slot_loads([5, 5, 5, 5], 1), [10])


class PartitionTests(unittest.TestCase):
    def test_pieces_are_disjoint_cover_the_build_and_balance_the_slots(self):
        c = cost(per_function_s=1.0, heavy={"p/big": 40.0})
        binaries = [("p", "big", 1)] + [("p", f"b{i}", 1) for i in range(20)] + [("q", f"c{i}", 2) for i in range(10)]
        sets = freshbench_sweep.partition(c, binaries, 3)
        self.assertEqual(len(sets), 3)
        union = set().union(*sets)
        self.assertEqual(union, {(p, b) for p, b, _ in binaries})
        self.assertEqual(sum(len(s) for s in sets), len(binaries))
        self.assertEqual(sets, freshbench_sweep.partition(c, list(reversed(binaries)), 3))
        walls = []
        for s in sets:
            slots = freshbench_sweep.slot_loads(
                [freshbench_sweep.binary_cost(c, p, b, f) for p, b, f in binaries if (p, b) in s], 1)
            walls.append(slots[0])
        self.assertLessEqual(max(walls) - min(walls), 40.0)

    def test_the_pieces_are_the_ones_the_plan_estimated(self):
        # The plan packs pieces by the estimate `slot_loads` gives each; the
        # piece a shard then cuts must be that piece, not one of the same
        # size elsewhere in the order.
        heavy = {"p/x": 300.0, "p/y": 300.0, "p/a": 100.0, "p/b": 100.0, "p/c": 100.0, "p/d": 100.0}
        c = cost(binary_s=1000.0, max_s=300.0, binaries=6, heavy=heavy)
        binaries = [("p", name, 1) for name in "xyabcd"]
        estimates = freshbench_sweep.slot_loads(freshbench_sweep.plan_items(c), 2)
        self.assertEqual(estimates, [300.0, 200.0])
        for k, piece in enumerate(freshbench_sweep.partition(c, binaries, 2)):
            wall = freshbench_sweep.slot_loads(
                [freshbench_sweep.binary_cost(c, p, b, f) for p, b, f in binaries if (p, b) in piece], 1)[0]
            self.assertEqual(wall, estimates[k], k)

    def test_a_light_binary_costs_at_most_the_heavy_threshold(self):
        c = cost(per_function_s=0.5)
        self.assertEqual(freshbench_sweep.binary_cost(c, "p", "x", 4), 2.0)
        self.assertEqual(freshbench_sweep.binary_cost(c, "p", "x", 300), freshbench_sweep.HEAVY_S)
        self.assertEqual(freshbench_sweep.binary_cost(cost(heavy={"p/x": 77.0}), "p", "x", 300), 77.0)


class CorpusIdTests(unittest.TestCase):
    def test_the_line_is_freshbenchs_id_hash_and_sorted_function_starts(self):
        b = prepared(("main", 0x10), ("f", 0x9), ("t", 0x20, True))
        self.assertEqual(freshbench_sweep.corpus_line("armv7-gcc-O2", "proj", "bin", b),
                         f"armv7-gcc-O2/proj/bin {'s' * 64} 0x9:f 0x10:main 0x21:t\n")

    def test_a_repeated_start_keeps_the_last_name_as_a_btreemap_collect_does(self):
        b = prepared(("first", 0x40), ("second", 0x40))
        self.assertTrue(freshbench_sweep.corpus_line("gcc-O2", "p", "b", b).endswith(" 0x40:second\n"))

    def test_the_id_hashes_the_lines_in_order(self):
        self.assertEqual(freshbench_sweep.corpus_id(["a\n", "b\n"]), hashlib.sha256(b"a\nb\n").hexdigest())

    def test_the_id_is_the_one_the_pinned_freshbench_computed_for_a_real_piece(self):
        # The other tests check the line against this module's own reading of
        # freshbench; these ids were written by freshbench itself.
        golden = json.loads((Path(__file__).parent / "testdata" / "freshbench_sweep" / "corpus_ids.json").read_text())
        for piece in golden["pieces"]:
            build = piece["build"]
            targets = {}
            for b in piece["binaries"]:
                targets.setdefault(b["project"], {"binaries": {}})["binaries"][b["binary"]] = prepared(
                    *[(name, address, thumb) for address, name, thumb in b["functions"]], stripped=b["stripped_sha256"])
            lines = [freshbench_sweep.corpus_line(build, project, binary, targets[project]["binaries"][binary])
                     for project, binary, _ in freshbench_sweep.selected(build, targets, None)]
            with self.subTest(piece=piece["artifact"], build=build):
                self.assertEqual(freshbench_sweep.corpus_id(lines), piece["corpus_id"])


class StageAndMergeTests(unittest.TestCase):
    def corpus(self, tmp):
        c = Corpus(tmp / "store")
        c.project("alpha", {f"a{i}": prepared((f"fa{i}", 0x100 + i)) for i in range(5)})
        c.project("beta", {"b0": prepared(("g", 0x200), ("h", 0x300)), "b1": prepared(("k", 0x400))})
        return c

    def test_a_piece_sees_only_its_binaries_and_records_the_builds_function_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            c = self.corpus(tmp)
            with patch.object(freshbench_sweep, "load_costs", return_value={}):
                shard = freshbench_sweep.stage(c.entries, c.root, tmp / "view", tmp / "runs", "gcc-O2", 1, 2,
                                               None, fetch=no_fetch)
            mine = {(p, b) for p, b, _ in shard["corpus_lines"]}
            view = tmp / "view" / "m1"
            seen = set()
            for tpath in view.glob("truth/gcc-O2/*/targets.json"):
                t = json.loads(tpath.read_text())
                self.assertEqual({k: v for k, v in t.items() if k != "binaries"},
                                 {k: v for k, v in c.targets[t["project"]].items() if k != "binaries"})
                seen |= {(t["project"], b) for b in t["binaries"]}
            self.assertEqual(seen, mine)
            for p, b in mine:
                staged = view / "stripped" / "gcc-O2" / p / b
                self.assertEqual(staged.stat().st_ino, (c.root / "m1" / "stripped" / "gcc-O2" / p / b).stat().st_ino)
            all_lines = [freshbench_sweep.corpus_line("gcc-O2", p, b, c.targets[p]["binaries"][b])
                         for p in sorted(c.targets) for b in sorted(c.targets[p]["binaries"])]
            self.assertEqual(shard["build_corpus_id"], freshbench_sweep.corpus_id(all_lines))
            self.assertEqual(json.loads((tmp / "runs" / "gcc-O2" / "shard.json").read_text()), shard)

    def test_only_narrows_the_build_as_sweep_run_would(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            c = self.corpus(tmp)
            shard = freshbench_sweep.stage(c.entries, c.root, tmp / "view", tmp / "runs", "gcc-O2", 1, 1,
                                           "gcc-O2/beta/b1", fetch=no_fetch)
            self.assertEqual([(p, b) for p, b, _ in shard["corpus_lines"]], [("beta", "b1")])

    def sweep(self, tmp, c, parts):
        """Every piece of the build through run_shard, as the shards would."""
        out = tmp / f"out{parts}"
        failed = freshbench_sweep.run_shard(
            c.entries, [{"build": "gcc-O2", "part": k, "parts": parts} for k in range(1, parts + 1)],
            c.root, tmp / "view", out, Path("freshbench"), Path("fission_cli"), Path("."),
            tmp / "score-base", run=fake_sweep_run)
        self.assertEqual(failed, [])
        return out

    def test_merged_pieces_are_the_one_build_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            c = self.corpus(tmp)
            with patch.object(freshbench_sweep, "fetch_or_annotate", no_fetch), \
                    patch.object(freshbench_sweep, "load_costs", return_value={}), patch("builtins.print"):
                whole = self.sweep(tmp, c, 1)
                cut = self.sweep(tmp, c, 3)
            self.assertEqual(freshbench_sweep.merge(whole / "runs", tmp / "one"), {})
            self.assertEqual(freshbench_sweep.merge(cut / "runs", tmp / "three"), {})
            for name in ("rows.jsonl", "timing.jsonl"):
                self.assertEqual((tmp / "one" / "gcc-O2" / name).read_text(),
                                 (tmp / "three" / "gcc-O2" / name).read_text(), name)
            one = json.loads((tmp / "one" / "gcc-O2" / "meta.json").read_text())
            three = json.loads((tmp / "three" / "gcc-O2" / "meta.json").read_text())
            # Merged, the function set is the build's, exactly as a one-build run records it.
            self.assertEqual(three["corpus_id"], one["corpus_id"])
            self.assertEqual((three["binaries"], three["functions"]), (one["binaries"], one["functions"]))
            self.assertEqual(len(three["sessions"]), 3)
            self.assertEqual({k: v for k, v in three.items() if k != "sessions"},
                             {k: v for k, v in one.items() if k != "sessions"})

    def cut_run(self, tmp):
        c = self.corpus(tmp)
        with patch.object(freshbench_sweep, "fetch_or_annotate", no_fetch), \
                patch.object(freshbench_sweep, "load_costs", return_value={}), patch("builtins.print"):
            return self.sweep(tmp, c, 2) / "runs"

    def test_a_missing_piece_leaves_the_build_unmerged(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            runs = self.cut_run(tmp)
            for f in (runs / "gcc-O2-2of2").rglob("*"):
                if f.is_file():
                    f.unlink()
            problems = freshbench_sweep.merge(runs, tmp / "merged")
            self.assertEqual(problems, {"gcc-O2": "shard(s) 2 of 2 missing"})
            self.assertFalse((tmp / "merged" / "gcc-O2").exists())

    def test_pieces_that_do_not_add_up_to_the_build_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            runs = self.cut_run(tmp)
            shard = runs / "gcc-O2-2of2" / "gcc-O2" / "shard.json"
            s = json.loads(shard.read_text())
            s["build_corpus_id"] = "0" * 64
            shard.write_text(json.dumps(s))
            self.assertIn("planned differently", freshbench_sweep.merge(runs, tmp / "m")["gcc-O2"])
            first = json.loads((runs / "gcc-O2-1of2" / "gcc-O2" / "shard.json").read_text())
            first["build_corpus_id"] = "0" * 64
            (runs / "gcc-O2-1of2" / "gcc-O2" / "shard.json").write_text(json.dumps(first))
            self.assertIn("do not add up", freshbench_sweep.merge(runs, tmp / "m2")["gcc-O2"])

    def test_a_piece_whose_run_is_not_the_staged_function_set_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            runs = self.cut_run(tmp)
            meta_path = runs / "gcc-O2-1of2" / "gcc-O2" / "meta.json"
            meta = json.loads(meta_path.read_text())
            meta["corpus_id"] = "f" * 64
            meta_path.write_text(json.dumps(meta))
            self.assertIn("not the staged one", freshbench_sweep.merge(runs, tmp / "m")["gcc-O2"])

    def test_pieces_measured_differently_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            runs = self.cut_run(tmp)
            meta_path = runs / "gcc-O2-2of2" / "gcc-O2" / "meta.json"
            meta = json.loads(meta_path.read_text())
            meta["cli_sha256"] = "d" * 64
            meta_path.write_text(json.dumps(meta))
            self.assertEqual(freshbench_sweep.merge(runs, tmp / "m"), {"gcc-O2": "its shards differ in cli_sha256"})

    def test_two_pieces_scoring_one_function_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            runs = self.cut_run(tmp)
            a = runs / "gcc-O2-1of2" / "gcc-O2" / "rows.jsonl"
            b = runs / "gcc-O2-2of2" / "gcc-O2" / "rows.jsonl"
            b.write_text(b.read_text() + a.read_text().splitlines()[0] + "\n")
            self.assertIn("same function", freshbench_sweep.merge(runs, tmp / "m")["gcc-O2"])

    def test_a_failed_piece_does_not_stop_the_others(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            c = self.corpus(tmp)

            def flaky(command, **kwargs):
                if command[1:3] == ["sweep", "run"] and "gcc-O2-1of2" in command[command.index("--runs") + 1]:
                    raise subprocess.CalledProcessError(1, command)
                return fake_sweep_run(command, **kwargs)

            with patch.object(freshbench_sweep, "fetch_or_annotate", no_fetch), \
                    patch.object(freshbench_sweep, "load_costs", return_value={}), patch("builtins.print"):
                failed = freshbench_sweep.run_shard(
                    c.entries, [{"build": "gcc-O2", "part": k, "parts": 2} for k in (1, 2)], c.root,
                    tmp / "view", tmp / "out", Path("freshbench"), Path("fission_cli"), Path("."),
                    tmp / "score-base", run=flaky)
            self.assertEqual(failed, ["gcc-O2-1of2"])
            self.assertTrue((tmp / "out" / "runs" / "gcc-O2-2of2" / "gcc-O2" / "meta.json").exists())

    def test_each_piece_starts_from_its_builds_score_cache_and_keeps_what_it_scored(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            c = self.corpus(tmp)
            (tmp / "score-base").mkdir()
            (tmp / "score-base" / "gcc-O2.jsonl").write_text('{"old": 1}\n')
            with patch.object(freshbench_sweep, "fetch_or_annotate", no_fetch), \
                    patch.object(freshbench_sweep, "load_costs", return_value={}), patch("builtins.print"):
                out = self.sweep(tmp, c, 2)
            for k in (1, 2):
                kept = (out / "score-cache" / f"gcc-O2-{k}of2" / "gcc-O2.jsonl").read_text().splitlines()
                self.assertEqual(kept[0], '{"old": 1}')
                self.assertEqual(len(kept), 2)


class ScoreCacheTests(unittest.TestCase):
    def test_score_cache_comes_only_from_trusted_runs_of_this_repository(self):
        def run(i, event="schedule", branch="main", head=1, status="completed", created=None):
            return {"id": i, "event": event, "head_branch": branch, "status": status,
                    "created_at": created or f"2026-12-0{i % 9 + 1}T00:00:00Z",
                    "repository": {"id": 1}, "head_repository": None if head is None else {"id": head}}

        runs = [run(1), run(2, event="workflow_dispatch"), run(3, event="pull_request"),
                run(4, event="pull_request_target"), run(5, event="push"), run(6, head=2),
                run(7, head=None), run(8, branch="feature"), run(9, status="in_progress")]
        self.assertEqual(freshbench_sweep.score_cache_runs(runs, "main", exclude=99), [2, 1])
        self.assertEqual(freshbench_sweep.score_cache_runs(runs, "main", exclude=2), [1])
        self.assertEqual(freshbench_sweep.score_cache_runs(runs, "feature", exclude=99), [8])
        # A branch's own sweeps first, then main's; each run once.
        self.assertEqual(freshbench_sweep.score_cache_runs(runs + runs, ["feature", "main"], exclude=99), [8, 2, 1])
        self.assertEqual(freshbench_sweep.score_cache_runs(runs, ["main", "main"], exclude=99), [2, 1])

    def test_a_fork_named_main_never_supplies_the_score_cache(self):
        # A fork's branch is also `main`, and a fork can edit the workflow to
        # run on any trigger; neither makes its run a source.
        fork = {"id": 7, "event": "pull_request", "head_branch": "main", "status": "completed",
                "created_at": "2026-12-02T00:00:00Z", "repository": {"id": 1}, "head_repository": {"id": 2}}
        for event in ("pull_request", "pull_request_target", "schedule", "workflow_dispatch"):
            self.assertEqual(freshbench_sweep.score_cache_runs([dict(fork, event=event)], ["feature", "main"],
                                                               exclude=0), [])

    def test_score_cache_runs_reads_one_api_listing_after_another(self):
        def listing(i, branch):
            return {"total_count": 1, "workflow_runs": [
                {"id": i, "event": "schedule", "head_branch": branch, "status": "completed",
                 "created_at": "2026-12-02T00:00:00Z", "repository": {"id": 1}, "head_repository": {"id": 1}}]}

        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "runs.json"
            src.write_text(json.dumps(listing(5, "main"), indent=2) + "\n" + json.dumps(listing(6, "x")))
            with src.open() as stdin:
                out = subprocess.run([sys.executable, str(Path(freshbench_sweep.__file__)), "score-cache-runs",
                                      "--branch", "x", "--branch", "main", "--exclude", "9"],
                                     stdin=stdin, capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout, "6\n5\n")

    def downloader(self, artifacts):
        """`gh run download` over {(run, name): {file: text}}."""
        def download(run, name, dest):
            files = artifacts.get((run, name))
            if files is None:
                return False
            for fname, text in files.items():
                (dest / fname).write_text(text)
            return True
        return download

    def test_the_newest_one_artifact_cache_supplies_every_build_it_holds(self):
        combined, legacy = freshbench_sweep.score_cache_name(), freshbench_sweep.score_cache_name("gcc-O2")
        artifacts = {(3, legacy): {"score-cache.jsonl": "legacy\n"},
                     (2, combined): {"gcc-O2.jsonl": "two-a\n", "gcc-O0.jsonl": "two-b\n"},
                     (1, combined): {"gcc-O2.jsonl": "one-a\n", "gcc-O1.jsonl": "one-c\n"}}
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "base"
            got = freshbench_sweep.restore_score_cache([3, 2, 1], ["gcc-O2"], dest, self.downloader(artifacts))
            self.assertEqual(got, {"gcc-O2": 2})
            self.assertEqual((dest / "gcc-O2.jsonl").read_text(), "two-a\n")
            self.assertFalse((dest / "gcc-O0.jsonl").exists())
            # A build the newest one lacks comes from an older one, not cold.
            every = freshbench_sweep.restore_score_cache([3, 2, 1], ["gcc-O0", "gcc-O1", "gcc-O2"],
                                                         Path(tmp) / "all", self.downloader(artifacts))
            self.assertEqual(every, {"gcc-O2": 2, "gcc-O0": 2, "gcc-O1": 1})
            self.assertEqual((Path(tmp) / "all" / "gcc-O1.jsonl").read_text(), "one-c\n")

    def test_a_build_no_one_artifact_cache_holds_takes_its_per_build_one(self):
        combined, legacy = freshbench_sweep.score_cache_name(), freshbench_sweep.score_cache_name("gcc-O2")
        artifacts = {(3, combined): {"gcc-O0.jsonl": "three\n"},
                     (2, legacy): {"score-cache.jsonl": "two\n"}, (1, legacy): {"score-cache.jsonl": "one\n"}}
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            got = freshbench_sweep.restore_score_cache([3, 2, 1], ["gcc-O2", "gcc-O0", "gcc-O1"], dest,
                                                       self.downloader(artifacts))
            self.assertEqual(got, {"gcc-O0": 3, "gcc-O2": 2})
            self.assertEqual((dest / "gcc-O2.jsonl").read_text(), "two\n")
            self.assertFalse((dest / "gcc-O1.jsonl").exists())

    def test_reading_stops_once_every_build_has_a_cache(self):
        combined = freshbench_sweep.score_cache_name()
        artifacts = {(2, combined): {"gcc-O2.jsonl": "two\n"}, (1, combined): {"gcc-O2.jsonl": "one\n"}}
        asked = []
        download = self.downloader(artifacts)
        with tempfile.TemporaryDirectory() as tmp:
            freshbench_sweep.restore_score_cache([2, 1], ["gcc-O2"], Path(tmp),
                                                 lambda run, name, dest: asked.append(run) or download(run, name, dest))
        self.assertEqual(asked, [2])

    def test_the_next_sweeps_cache_is_the_last_one_plus_what_every_piece_scored(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "base").mkdir()
            (tmp / "base" / "gcc-O2.jsonl").write_text("a\nb\n")
            (tmp / "base" / "gcc-O0.jsonl").write_text("z\n")
            for piece, text in (("gcc-O2-1of2", "a\nb\nc\n"), ("gcc-O2-2of2", "a\nb\nd\nc\n")):
                path = tmp / "parts" / "freshbench-score-cache-part-x86_64-01" / piece / "gcc-O2.jsonl"
                path.parent.mkdir(parents=True)
                path.write_text(text)
            counts = freshbench_sweep.merge_score_caches(tmp / "parts", tmp / "base", tmp / "out")
            self.assertEqual(counts, {"gcc-O2": 4, "gcc-O0": 1})
            self.assertEqual((tmp / "out" / "gcc-O2.jsonl").read_text(), "a\nb\nc\nd\n")
            self.assertEqual((tmp / "out" / "gcc-O0.jsonl").read_text(), "z\n")


class CostTests(unittest.TestCase):
    def test_costs_take_the_most_any_run_measured_and_list_heavy_binaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for run, walls, score in (("r1", {"x": 2.0, "y": 50.0, "z": 1.0}, 30.0),
                                      ("r2", {"x": 3.0, "y": 40.0, "z": 1.0}, 20.0)):
                d = tmp / run / "gcc-O2"
                d.mkdir(parents=True)
                (d / "meta.json").write_text(json.dumps({"sessions": [{"score_wall_s": score / 2}] * 2}))
                if run == "r2":  # measured before the other tracks ran: r1 has no times
                    (d / "tracks_timing.json").write_text(json.dumps({"boundaries as-built": 7.5, "recompile": 4.5}))
                (d / "timing.jsonl").write_text("".join(
                    json.dumps({"project": "p", "binary": b, "functions": 10, "wall_s": w}) + "\n"
                    for b, w in walls.items()))
            c = freshbench_sweep.costs_from_runs([tmp / "r1", tmp / "r2"])["gcc-O2"]
        self.assertEqual(c, {"binary_s": 54.0, "binaries": 3, "max_s": 50.0, "score_s": 30.0, "tracks_s": 12.0,
                             "per_function_s": 0.2, "heavy": {"p/y": 50.0}})

    def test_the_committed_costs_cover_every_m1_build(self):
        costs = freshbench_sweep.load_costs()
        self.assertEqual(len(costs), 48)
        for build, c in costs.items():
            self.assertGreaterEqual(c["binary_s"], sum(c["heavy"].values()), build)
            self.assertEqual(c["max_s"], max(c["heavy"].values(), default=c["max_s"]), build)


class SweepTests(unittest.TestCase):
    def test_builds_are_every_build_with_targets(self):
        entries = [truth("gcc-O2", "a"), truth("gcc-O2", "b"), truth("i686-gcc-O0", "a"),
                   {"path": "stripped/armv7-gcc-O0/a/x", "kind": "stripped", "project": "a"}]
        self.assertEqual(freshbench_sweep.builds(entries), ["gcc-O2", "i686-gcc-O0"])

    def test_a_shard_fetches_only_the_units_its_filter_can_select(self):
        entries = [truth("gcc-O2", "a"), truth("gcc-O2", "b"), truth("gcc-O0", "a")]
        self.assertEqual(freshbench_sweep.units_for(entries, "gcc-O2", None), {("gcc-O2", "a"), ("gcc-O2", "b")})
        self.assertEqual(freshbench_sweep.units_for(entries, "gcc-O2", "gcc-O2/a"), {("gcc-O2", "a")})
        self.assertEqual(freshbench_sweep.units_for(entries, "gcc-O2", "gcc-O2/a/libx.so"), {("gcc-O2", "a")})
        # A bare binary-name filter could be in any unit of the build.
        self.assertEqual(freshbench_sweep.units_for(entries, "gcc-O2", "libx"), {("gcc-O2", "a"), ("gcc-O2", "b")})

    def test_every_build_belongs_to_one_architecture(self):
        entries = [truth("gcc-O2", "a"), truth("clang-O0", "a"), truth("i686-gcc-O0", "a", "i686"),
                   truth("i686-gcc-O0", "b", "i686")]
        self.assertEqual(freshbench_sweep.arch_of(entries, "clang-O0"), "x86_64")
        self.assertEqual(freshbench_sweep.archs(entries, None), ["i686", "x86_64"])
        self.assertEqual(freshbench_sweep.archs(entries, "i686-gcc-O0"), ["i686"])
        mixed = entries + [truth("gcc-O2", "b", "i686")]
        with self.assertRaises(SystemExit):
            freshbench_sweep.arch_of(mixed, "gcc-O2")

    def test_the_sources_one_job_fetches_are_the_ones_every_shard_of_that_arch_reads(self):
        def source(arch, project, name):
            return {"path": f"sources/{arch}/{project}/{name}", "kind": "source", "arch": arch, "project": project}

        entries = [truth("gcc-O2", "a"), truth("clang-O0", "b"), truth("i686-gcc-O0", "a", "i686"),
                   source("x86_64", "a", "1.c"), source("x86_64", "b", "2.c"), source("x86_64", "c", "3.c"),
                   source("i686", "a", "4.c")]
        paths = lambda files: {f["path"] for f in files}
        # Every project of the arch that some build compiles, nothing of another arch.
        self.assertEqual(paths(freshbench_sweep.source_files(entries, "x86_64", None, None)),
                         {"sources/x86_64/a/1.c", "sources/x86_64/b/2.c"})
        # A smoke run takes what its one build and filter can select.
        self.assertEqual(paths(freshbench_sweep.source_files(entries, "x86_64", "gcc-O2", "gcc-O2/a")),
                         {"sources/x86_64/a/1.c"})

    def test_a_download_that_cannot_finish_is_annotated_and_fails_the_step(self):
        with patch.dict("os.environ", {"GITHUB_ACTIONS": "true"}), \
                patch.object(freshbench_corpus, "fetch_all", side_effect=freshbench_corpus.DownloadError("HTTP 429 x")), \
                patch("builtins.print") as printed:
            with self.assertRaises(SystemExit):
                freshbench_sweep.fetch_or_annotate([], Path("."))
        self.assertIn("::error title=FreshBench corpus fetch failed::HTTP 429 x", printed.call_args.args[0])

    def test_smoke_requires_every_stage(self):
        self.assertEqual(freshbench_sweep.smoke(report()), [])
        self.assertIn("no row scored for GED", freshbench_sweep.smoke(report(scored=0)))
        self.assertIn("no row got a perfect type score", freshbench_sweep.smoke(report(types=0)))
        self.assertIn("2 failed tool calls", freshbench_sweep.smoke(report(failed=2)))
        self.assertIn("no rows", freshbench_sweep.smoke(report(rows=0)))

    def test_the_table_totals_every_shard(self):
        text = freshbench_sweep.table({"gcc-O2": report(), "gcc-O0": report(rows=100, scored=50)})
        self.assertIn("| **all** | 400 | 132 | 13446 | 291 |", text)

    def test_the_report_blocks_on_a_missing_build_or_a_row_that_lost_its_output(self):
        def diff(lost):
            return {"changed_outputs": lost, "perfect_gained": 0, "perfect_lost": 0,
                    "distance_delta": 0.0, "lost_output": lost}

        def run(builds_present, lost, problems=None):
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                for name in builds_present:
                    (tmp / "in" / name).mkdir(parents=True)
                    (tmp / "in" / name / "meta.json").write_text("{}")
                    (tmp / "base" / name).mkdir(parents=True)
                    (tmp / "base" / name / "meta.json").write_text("{}")

                def fake(freshbench, *args):
                    return diff(lost) if args[1] == "diff" else report()

                args = SimpleNamespace(data=tmp, freshbench=Path("fb"), input=tmp / "in", parts=tmp / "parts",
                                       baseline=tmp / "base", out=tmp / "out")
                with patch.object(freshbench_corpus, "manifest", return_value=[truth("gcc-O2", "a"), truth("gcc-O0", "a")]), \
                        patch.object(freshbench_sweep, "merge", return_value=problems or {}), \
                        patch.object(freshbench_sweep, "run_json", fake), patch("sys.stdout"):
                    code = freshbench_sweep.report(args)
                    return code, (tmp / "out" / "summary.md").read_text()

        self.assertEqual(run(["gcc-O2", "gcc-O0"], lost=0)[0], 0)
        self.assertEqual(run(["gcc-O2"], lost=0)[0], 1, "missing build")
        self.assertEqual(run(["gcc-O2", "gcc-O0"], lost=3)[0], 1, "rows lost their output")
        code, text = run(["gcc-O2"], lost=0, problems={"gcc-O0": "shard(s) 2 of 3 missing"})
        self.assertEqual(code, 1)
        self.assertIn("- gcc-O0: shard(s) 2 of 3 missing", text)


if __name__ == "__main__":
    unittest.main()
