import contextlib
import gzip
import io
import json
import os
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import freshbench_sweep
import freshbench_tracks
import test_freshbench_sweep as fake

IMAGE = "ghcr.io/fission-systems/freshbench-build-cross@sha256:" + "e" * 64


def corpus(tmp: Path):
    c = fake.Corpus(tmp / "store")
    c.project("alpha", {f"a{i}": fake.prepared((f"fa{i}", 0x100 + i)) for i in range(5)})
    c.project("beta", {"b0": fake.prepared(("g", 0x200), ("h", 0x300)), "b1": fake.prepared(("k", 0x400))})
    return c


def sweep(tmp: Path, parts: int, image=IMAGE, run=fake.fake_sweep_run):
    """Every piece of the corpus's gcc-O2 through run_shard."""
    c, out = corpus(tmp), tmp / f"out{parts}"
    with patch.object(freshbench_sweep, "load_costs", return_value={}):
        failed = freshbench_sweep.run_shard(
            c.entries, [{"build": "gcc-O2", "part": k, "parts": parts} for k in range(1, parts + 1)],
            c.root, tmp / "view", out, Path("bin/freshbench"), Path("fission_cli"), Path("."),
            tmp / "score-base", run=run, image=image)
    return out, failed


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def outputs(rows: list[dict]) -> list[tuple]:
    return sorted((freshbench_tracks._key(r), r["code_sha256"]) for r in rows)


def recorder(log: list):
    def run(command, **kwargs):
        log.append(list(command))
        return fake.fake_sweep_run(command, **kwargs)
    return run


def merged(out: Path, dest: Path) -> tuple[Path, dict]:
    left_out: dict = {}
    problems = freshbench_sweep.merge(out / "runs", dest, left_out)
    assert problems == {}, problems
    return dest / "gcc-O2", left_out.get("gcc-O2", {})


def after(command: list[str], flag: str) -> str:
    return command[command.index(flag) + 1]


def logged_sweep(tmp: Path) -> list[list[str]]:
    """The commands a clean two-piece sweep of gcc-O2 ran."""
    log: list[list[str]] = []
    _, failed = sweep(tmp, 2, run=recorder(log))
    assert failed == [], failed
    return log


class PieceTests(unittest.TestCase):
    def test_each_piece_lists_functions_in_both_variants(self):
        with tempfile.TemporaryDirectory() as tmp:
            bounds = [c for c in logged_sweep(Path(tmp)) if c[1:2] == ["boundaries"]]
            self.assertEqual(sorted(after(c, "--variant") for c in bounds),
                             ["as-built", "as-built", "no-unwind", "no-unwind"])
            self.assertEqual({(after(c, "--tool"), after(c, "--fission-cli"), after(c, "--builds")) for c in bounds},
                             {("fission", "fission_cli", "gcc-O2")})

    def test_each_piece_recompiles_in_the_build_image_with_the_corpus_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = logged_sweep(Path(tmp))
            self.assertEqual([c for c in log if c[:2] == ["docker", "pull"]], [["docker", "pull", "--quiet", IMAGE]] * 2)
            docker = [c for c in log if c[:2] == ["docker", "run"]]
            self.assertEqual(len(docker), 2)
            for c in docker:
                root = after(c, "recompile")
                self.assertIn(f"{root}:{root}:ro", c)
                self.assertEqual(after(c, "--tool"), "fission")
                self.assertEqual(after(c, IMAGE), f"{freshbench_tracks.IMAGE_BIN}/freshbench")

    def test_merged_tracks_cover_the_build_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out, _ = sweep(tmp, 3)
            build, left_out = merged(out, tmp / "merged")
            self.assertEqual(left_out, {})
            binaries = [("alpha", f"a{i}") for i in range(5)] + [("beta", "b0"), ("beta", "b1")]
            for variant in freshbench_tracks.VARIANTS:
                rows = read_jsonl(build / "boundaries" / f"{variant}.jsonl")
                self.assertEqual(sorted((r["project"], r["binary"]) for r in rows), binaries)
            self.assertEqual(outputs(read_jsonl(build / "rows" / "fission.recompile.jsonl")),
                             outputs(read_jsonl(build / "rows.jsonl")))

    def test_without_the_image_there_is_no_recompilation_and_the_build_says_so(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out, failed = sweep(tmp, 2, image=None)
            self.assertEqual(failed, [])
            build, left_out = merged(out, tmp / "merged")
            self.assertEqual(list(left_out), ["recompile"])
            self.assertFalse((build / "rows").exists())
            self.assertTrue((build / "boundaries" / "no-unwind.jsonl").exists())

    def test_recompilation_waits_for_every_piece_and_reads_each_pieces_own_view(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = logged_sweep(Path(tmp))
            swept = [i for i, c in enumerate(log) if c[1:3] == ["sweep", "run"]]
            docker = [i for i, c in enumerate(log) if c[:2] == ["docker", "run"]]
            self.assertLess(max(swept), min(docker))
            roots = [after(log[i], "recompile") for i in docker]
            self.assertEqual(roots, [str((Path(tmp) / "view" / "pieces" / freshbench_sweep.piece_id("gcc-O2", k, 2)
                                          / "m1").resolve()) for k in (1, 2)])

    def test_the_recompile_time_leaves_out_the_wait_for_the_image(self):
        now = [0.0]

        def slow_pull(command, **kwargs):
            if command[:2] == ["docker", "pull"]:
                now[0] += 100.0
            return fake.fake_sweep_run(command, **kwargs)
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(freshbench_tracks.time, "monotonic", side_effect=lambda: now[0]):
            out, _ = sweep(Path(tmp), 1, run=slow_pull)
            times = json.loads((out / "runs" / "gcc-O2" / "gcc-O2" / "tracks_timing.json").read_text())
        self.assertEqual(times["recompile"], 0.0)

    def test_a_failed_track_is_left_out_and_does_not_fail_the_shard(self):
        def fails_no_unwind(command, **kwargs):
            if command[1:2] == ["boundaries"] and "no-unwind" in command:
                fake.fake_sweep_run(command, **kwargs)
                raise subprocess.CalledProcessError(1, command)
            return fake.fake_sweep_run(command, **kwargs)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                out, failed = sweep(tmp, 1, run=fails_no_unwind)
            piece = freshbench_sweep.piece_id("gcc-O2", 1, 1)
            self.assertEqual(failed, [], "a track left out must not fail the shard")
            self.assertIn(f"::warning title=FreshBench tracks left out::{piece} boundaries no-unwind",
                          printed.getvalue())
            self.assertFalse((out / "runs" / piece / "gcc-O2" / "boundaries" / "no-unwind.jsonl").exists())
            build, left_out = merged(out, tmp / "merged")
            self.assertEqual(list(left_out), ["boundaries no-unwind"])
            self.assertTrue((build / "boundaries" / "as-built.jsonl").exists())

    def test_records_are_the_checkpointed_outputs_in_one_gzip_stream_per_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out, _ = sweep(tmp, 1, image=None)
            run_dir = out / "runs" / freshbench_sweep.piece_id("gcc-O2", 1, 1) / "gcc-O2"
            root = tmp / "records-root"
            self.assertEqual(freshbench_tracks.write_records(run_dir, root, "gcc-O2"), 8)
            path = root / "results" / "fission" / "gcc-O2" / "beta" / "records.jsonl.gz"
            # freshbench reads records with flate2's GzDecoder, which stops
            # after the first gzip member
            d = zlib.decompressobj(31)
            text = d.decompress(path.read_bytes()).decode()
            self.assertEqual(d.unused_data, b"")
            self.assertEqual(sorted((r["binary"], r["function"], r["code"]) for r in map(json.loads, text.splitlines())),
                             [("b0", "g", fake.code_of("g")), ("b0", "h", fake.code_of("h")),
                              ("b1", "k", fake.code_of("k"))])


class MergeTests(unittest.TestCase):
    def pieces(self, tmp):
        out, _ = sweep(tmp, 2)
        return out, sorted(out.glob("runs/*/gcc-O2"))

    def test_boundary_rows_that_are_not_the_pieces_binaries_are_left_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out, dirs = self.pieces(tmp)
            path = dirs[0] / "boundaries" / "as-built.jsonl"
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            path.write_text("".join(json.dumps(r) + "\n" for r in rows[1:]))
            build, left_out = merged(out, tmp / "merged")
            self.assertIn("are not its binaries", left_out["boundaries as-built"])
            self.assertFalse((build / "boundaries" / "as-built.jsonl").exists())

    def test_recompile_lines_must_be_one_per_output_of_that_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out, dirs = self.pieces(tmp)
            path = dirs[1] / "rows" / "fission.recompile.jsonl"
            lines = [json.loads(line) for line in path.read_text().splitlines()]
            lines[0]["code_sha256"] = "0" * 64
            path.write_text("".join(json.dumps(line) + "\n" for line in lines))
            build, left_out = merged(out, tmp / "merged")
            self.assertIn("not one per output", left_out["recompile"])
            self.assertFalse((build / "rows").exists())


    def test_track_times_add_up_over_the_pieces(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out, dirs = self.pieces(tmp)
            times = [json.loads((d / "tracks_timing.json").read_text()) for d in dirs]
            self.assertEqual([sorted(t) for t in times], [["boundaries as-built", "boundaries no-unwind", "recompile"]] * 2)
            build, _ = merged(out, tmp / "merged")
            self.assertEqual(json.loads((build / "tracks_timing.json").read_text()),
                             {k: round(times[0][k] + times[1][k], 1) for k in times[0]})

    def test_a_track_some_piece_did_not_time_is_not_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out, dirs = self.pieces(tmp)
            path = dirs[0] / "tracks_timing.json"
            path.write_text(json.dumps({k: v for k, v in json.loads(path.read_text()).items() if k != "recompile"}))
            build, _ = merged(out, tmp / "merged")
            self.assertEqual(sorted(json.loads((build / "tracks_timing.json").read_text())),
                             ["boundaries as-built", "boundaries no-unwind"])


    def test_a_track_file_cut_short_is_left_out_and_the_rest_merges(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out, dirs = self.pieces(tmp)
            for path in (dirs[0] / "boundaries" / "no-unwind.jsonl", dirs[1] / "rows" / "fission.recompile.jsonl"):
                text = path.read_text()
                path.write_text(text[:len(text) - 7])
            build, left_out = merged(out, tmp / "merged")
            self.assertIn("do not parse", left_out["boundaries no-unwind"])
            self.assertIn("do not parse", left_out["recompile"])
            self.assertTrue((build / "boundaries" / "as-built.jsonl").exists())
            self.assertTrue((build / "rows.jsonl").exists())

    def test_merging_again_drops_a_track_the_new_merge_rejects(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out, dirs = self.pieces(tmp)
            build, left_out = merged(out, tmp / "merged")
            self.assertEqual(left_out, {})
            (dirs[0] / "rows" / "fission.recompile.jsonl").unlink()
            (dirs[1] / "boundaries" / "as-built.jsonl").unlink()
            (dirs[1] / "tracks_timing.json").write_text("{")
            build, left_out = merged(out, tmp / "merged")
            self.assertEqual(sorted(left_out), ["boundaries as-built", "recompile"])
            self.assertFalse((build / "rows" / "fission.recompile.jsonl").exists())
            self.assertFalse((build / "boundaries" / "as-built.jsonl").exists())
            self.assertTrue((build / "boundaries" / "no-unwind.jsonl").exists())
            self.assertFalse((build / "tracks_timing.json").exists())


class SmokeTests(unittest.TestCase):
    def test_a_smoke_run_needs_both_tracks_to_have_worked(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out, _ = sweep(tmp, 1)
            build, _ = merged(out, tmp / "merged")
            self.assertEqual(freshbench_tracks.smoke_problems(build), [])
            path = build / "rows" / "fission.recompile.jsonl"
            lines = [json.loads(line) for line in path.read_text().splitlines()]
            for line in lines:
                line["recompile"]["compiles"] = False
            path.write_text("".join(json.dumps(line) + "\n" for line in lines))
            (build / "boundaries" / "no-unwind.jsonl").unlink()
            self.assertEqual(freshbench_tracks.smoke_problems(build),
                             ["no no-unwind boundary rows", "no output recompiled"])


class ImageTests(unittest.TestCase):
    def test_the_image_is_the_cross_image_freshbench_pins_by_digest(self):
        pins = "# comment\nBUILD_IMAGE=other@sha256:1\nBUILD_IMAGE_CROSS=" + IMAGE + "\nGHIDRA_DIR=x\n"
        self.assertEqual(freshbench_tracks.build_image(pins), IMAGE)
        with self.assertRaises(SystemExit):
            freshbench_tracks.build_image("BUILD_IMAGE_CROSS=ghcr.io/fission-systems/freshbench-build-cross:latest\n")

    def test_pinned_files_come_from_the_pinned_commit(self):
        seen = []

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self):
                return b"BUILD_IMAGE_CROSS=" + IMAGE.encode()

        def opener(url, timeout):
            seen.append(url)
            return Response()
        self.assertEqual(freshbench_tracks.build_image(freshbench_tracks.pinned_text("ci/pins.env", opener)), IMAGE)
        self.assertEqual(seen, [f"https://raw.githubusercontent.com/fission-systems/freshbench/"
                                f"{freshbench_sweep.corpus.FRESHBENCH_COMMIT}/ci/pins.env"])


SUMMARY = {
    "summary": {"overall": {"fission": {"perfect_rate": 0.385, "recompile_rows": 1000, "recompile_compiles": 600,
                                        "recompile_exact": 70}},
                "distance": {"fission": {"mean_lower_bound": 21.21, "mean": 29.99, "at_zero": 110126,
                                         "rows": 285875, "branching_at_zero": 30770, "branching_rows": 198867}}},
    "extras": {"boundaries": {"overall": {"fission as-built": {"start_f1": 0.9512, "exact_rate": 0.8},
                                          "fission no-unwind": {"start_f1": 0.9012, "exact_rate": 0.7531}}}},
}


class SiteTests(unittest.TestCase):
    def runs(self, tmp, with_recompile=("gcc-O2", "clang-O0")):
        runs = {}
        for build in ("clang-O0", "gcc-O2"):
            d = tmp / "incoming" / build
            (d / "boundaries").mkdir(parents=True)
            (d / "meta.json").write_text(json.dumps({"scorer": "fb ged-budget=1", "cli_sha256": "c" * 64,
                                                     "git": {"commit": "a" * 40}}))
            for name in ("rows.jsonl", "timing.jsonl", "boundaries/as-built.jsonl", "boundaries/no-unwind.jsonl"):
                (d / name).write_text("{}\n")
            if build in with_recompile:
                (d / "rows").mkdir()
                (d / "rows" / "fission.recompile.jsonl").write_text("{}\n")
            runs[build] = d
        return runs

    def test_a_track_some_build_lacks_is_not_shown_at_all(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            runs = self.runs(tmp, with_recompile=("gcc-O2",))
            tracks, notes = freshbench_tracks.complete_tracks(runs, ["clang-O0", "gcc-O2"])
            self.assertEqual(tracks, ["boundaries as-built", "boundaries no-unwind"])
            self.assertEqual(notes, ["recompile: not shown, 1 of 2 builds lack it (clang-O0)"])
            tree = freshbench_tracks.site_input(runs, tracks, tmp / "tree")
            self.assertFalse(any(p.name.endswith(".recompile.jsonl") for p in tree.rglob("*")))
            self.assertTrue((tree / "gcc-O2" / "boundaries" / "no-unwind.jsonl").exists())
            # freshbench walks the tree by file type and skips symbolic links
            self.assertFalse(any(p.is_symlink() for p in tree.rglob("*")))
            _, notes = freshbench_tracks.complete_tracks(runs, ["clang-O0", "gcc-O2", "gcc-O3"])
            self.assertEqual(len(notes), 3)

    def test_the_site_is_rendered_as_freshbenchs_pages_workflow_renders_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            self.runs(tmp)
            store = tmp / "store"
            entries = []
            for build, arch in (("clang-O0", "x86_64"), ("gcc-O2", "x86_64"), ("aarch64-gcc-O2", "aarch64")):
                entries.append({"path": f"truth/{build}/p/targets.json", "kind": "ground_truth", "project": "p",
                                "arch": arch})
            commands, fetched, asked = [], [], []

            def run(command, **_):
                commands.append(command)
                if command[1] == "report":
                    out = Path(command[command.index("--out") + 1])
                    out.mkdir(parents=True, exist_ok=True)
                    (out / "summary.json").write_text(json.dumps(SUMMARY))
                return SimpleNamespace(returncode=0, stdout="speed\n")

            def text_of(path):
                asked.append(path)
                return "{}"
            with patch.object(freshbench_tracks.corpus, "manifest", return_value=entries):
                job = freshbench_tracks.SiteJob(Path("freshbench"), store, tmp / "incoming", tmp / "site",
                                                tmp / "work", "repo actions run 7")
                headline = freshbench_tracks.site(job, lambda files, data: fetched.extend(files), text=text_of,
                                                  run=run)
            self.assertEqual(len(fetched), 3)
            self.assertEqual(asked, ["corpus/m1/duplicates-aarch64.json", "corpus/m1/duplicates-x86_64.json"])
            reports = [c for c in commands if c[1] == "report"]
            self.assertEqual([c[c.index("--out") + 1] for c in reports], [str(tmp / "site"), str(tmp / "site" / "dedup")])
            for c in reports:
                self.assertEqual(c[c.index("--corpus") + 1], str(store / "m1"))
                self.assertEqual(c[c.index("--speed") + 1], c[2])
                # one build of the corpus has no run, so no track is complete
                self.assertNotIn("--boundaries", c)
            self.assertEqual(reports[1][reports[1].index("--dedup-level") + 1], "renamed")
            self.assertEqual(reports[1][reports[1].index("--dedup") + 1:],
                             [str(tmp / "work" / "duplicates-aarch64.json"), str(tmp / "work" / "duplicates-x86_64.json")])
            meta = json.loads((tmp / "work" / "meta.json").read_text())
            self.assertEqual(meta["pins"]["run"], "repo actions run 7")
            self.assertEqual(meta["pins"]["fission"], "a" * 40)
            self.assertIn("aarch64-gcc-O2", " ".join(meta["notes"]))
            self.assertEqual((tmp / "site" / "speed.md").read_text(), "speed\n")
            self.assertIn("| start F1, no-unwind | 0.901 |", headline)
            self.assertIn("| ends, no unwind | 75.3% |", headline)
            self.assertIn("| byte match | 70 of 1,000 |", headline)

    def test_the_report_reads_boundary_rows_only_when_the_track_is_complete(self):
        def commands(tracks):
            job = freshbench_tracks.SiteJob(Path("fb"), Path("c"), Path("in"), Path("o"), Path("w"), "run")
            given = freshbench_tracks.SiteInput(Path("t"), Path("m"), tracks, [Path("d.json")])
            return freshbench_tracks.report_commands(job, given)
        self.assertTrue(all("--boundaries" not in c for c in commands(["recompile"])))
        for c in commands(["boundaries as-built", "boundaries no-unwind"]):
            self.assertEqual(c[c.index("--boundaries") + 1], "t")


if __name__ == "__main__":
    unittest.main()
