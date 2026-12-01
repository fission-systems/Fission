import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import freshbench_corpus
import freshbench_sweep


def truth(build, project):
    return {"path": f"truth/{build}/{project}/targets.json", "kind": "ground_truth", "project": project}


def report(rows=300, scored=241, types=89, failed=0):
    return {"overall": {"rows": rows, "perfect": 66, "scored": scored, "types_perfect": types, "distance": 6723.0},
            "timing": {"failed_calls": failed, "decompile_cpu_s": 11.0}}


class FreshbenchSweepTests(unittest.TestCase):
    def test_builds_are_every_build_with_targets(self):
        entries = [truth("gcc-O2", "a"), truth("gcc-O2", "b"), truth("i686-gcc-O0", "a"),
                   {"path": "stripped/armv7-gcc-O0/a/x", "kind": "stripped", "project": "a"}]
        self.assertEqual(freshbench_sweep.builds(entries), ["gcc-O2", "i686-gcc-O0"])

    def test_shards_start_longest_first_and_unmeasured_before_all(self):
        order = freshbench_sweep.shard_order(["gcc-Os", "gcc-O3", "new-build", "aarch64-gcc-O3", "gcc-O2"])
        self.assertEqual(order, ["new-build", "aarch64-gcc-O3", "gcc-O3", "gcc-O2", "gcc-Os"])

    def test_shard_order_keeps_every_build(self):
        names = sorted(freshbench_sweep.SHARD_MINUTES)
        self.assertEqual(sorted(freshbench_sweep.shard_order(names)), names)

    def test_a_shard_fetches_only_the_units_its_filter_can_select(self):
        entries = [truth("gcc-O2", "a"), truth("gcc-O2", "b"), truth("gcc-O0", "a")]
        self.assertEqual(freshbench_sweep.units_for(entries, "gcc-O2", None), {("gcc-O2", "a"), ("gcc-O2", "b")})
        self.assertEqual(freshbench_sweep.units_for(entries, "gcc-O2", "gcc-O2/a"), {("gcc-O2", "a")})
        self.assertEqual(freshbench_sweep.units_for(entries, "gcc-O2", "gcc-O2/a/libx.so"), {("gcc-O2", "a")})
        # A bare binary-name filter could be in any unit of the build.
        self.assertEqual(freshbench_sweep.units_for(entries, "gcc-O2", "libx"), {("gcc-O2", "a"), ("gcc-O2", "b")})

    def test_every_build_belongs_to_one_architecture(self):
        entries = [dict(truth("gcc-O2", "a"), arch="x86_64"), dict(truth("clang-O0", "a"), arch="x86_64"),
                   dict(truth("i686-gcc-O0", "a"), arch="i686"), dict(truth("i686-gcc-O0", "b"), arch="i686")]
        self.assertEqual(freshbench_sweep.arch_of(entries, "clang-O0"), "x86_64")
        self.assertEqual(freshbench_sweep.archs(entries, None), ["i686", "x86_64"])
        self.assertEqual(freshbench_sweep.archs(entries, "i686-gcc-O0"), ["i686"])
        mixed = entries + [dict(truth("gcc-O2", "b"), arch="i686")]
        with self.assertRaises(SystemExit):
            freshbench_sweep.arch_of(mixed, "gcc-O2")

    def test_the_sources_one_job_fetches_are_the_ones_every_shard_of_that_arch_reads(self):
        def source(arch, project, name):
            return {"path": f"sources/{arch}/{project}/{name}", "kind": "source", "arch": arch, "project": project}

        entries = [dict(truth("gcc-O2", "a"), arch="x86_64"), dict(truth("clang-O0", "b"), arch="x86_64"),
                   dict(truth("i686-gcc-O0", "a"), arch="i686"),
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


    def test_the_report_blocks_on_a_missing_shard_or_a_row_that_lost_its_output(self):
        def diff(lost):
            return {"changed_outputs": lost, "perfect_gained": 0, "perfect_lost": 0,
                    "distance_delta": 0.0, "lost_output": lost}

        def run(builds_present, lost):
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                for name in builds_present:
                    (tmp / "in" / name).mkdir(parents=True)
                    (tmp / "in" / name / "meta.json").write_text("{}")
                    (tmp / "base" / name).mkdir(parents=True)
                    (tmp / "base" / name / "meta.json").write_text("{}")

                def fake(freshbench, *args):
                    return diff(lost) if args[1] == "diff" else report()

                args = SimpleNamespace(data=tmp, freshbench=Path("fb"), input=tmp / "in",
                                       baseline=tmp / "base", out=tmp / "out")
                with patch.object(freshbench_corpus, "manifest", return_value=[truth("gcc-O2", "a"), truth("gcc-O0", "a")]), \
                        patch.object(freshbench_sweep, "run_json", fake), patch("sys.stdout"):
                    return freshbench_sweep.report(args)

        self.assertEqual(run(["gcc-O2", "gcc-O0"], lost=0), 0)
        self.assertEqual(run(["gcc-O2"], lost=0), 1, "missing shard")
        self.assertEqual(run(["gcc-O2", "gcc-O0"], lost=3), 1, "rows lost their output")


if __name__ == "__main__":
    unittest.main()
