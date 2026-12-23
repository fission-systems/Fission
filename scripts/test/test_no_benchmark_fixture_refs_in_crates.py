#!/usr/bin/env python3
"""Negative controls for no_benchmark_fixture_refs_in_crates.py.

The checker used to scan only `crates/**/src/**/*.rs` and to know the repo
corpus only as `benchmark/binary/`, so a `tests/` file reading
`../../benchmark/cfg_facts/fixtures`, or a `src/` test joining
`"../../benchmark"`, passed it. Each case below plants one such reference in a
scratch tree and expects the checker to name it.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import no_benchmark_fixture_refs_in_crates as checker  # noqa: E402


REPO_ROOT = Path(__file__).resolve().parents[2]


class NoBenchmarkFixtureRefsTests(unittest.TestCase):
    def scan(self, rel: str, body: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "crates" / "demo" / rel
            path.parent.mkdir(parents=True)
            path.write_text(body, encoding="utf-8")
            return checker.find_failures(root)

    def test_flags_benchmark_paths_outside_src(self) -> None:
        line = 'let dir = root.join("../../benchmark/cfg_facts/fixtures");\n'
        for rel in ("tests/integration/x.rs", "benches/throughput.rs", "examples/probe.rs", "build.rs"):
            with self.subTest(rel=rel):
                self.assertEqual(
                    self.scan(rel, line),
                    [f"crates/demo/{rel}:1: forbidden reference '/benchmark/'"],
                )

    def test_flags_benchmark_path_components(self) -> None:
        for line in (
            'Path::new(env!("CARGO_MANIFEST_DIR")).join("../../benchmark")\n',
            'root.join("benchmark").join("config")\n',
            'repo_root().join("benchmark/cfg_parity/fixtures")\n',
        ):
            with self.subTest(line=line):
                self.assertEqual(len(self.scan("src/lib.rs", line)), 1, line)

    def test_flags_corpus_tokens_in_tests(self) -> None:
        self.assertEqual(
            self.scan("tests/x.rs", 'let p = "samples/windows/a.exe";\n'),
            ["crates/demo/tests/x.rs:1: forbidden reference 'samples/windows/'"],
        )

    def test_ignores_comments_prose_and_other_benchmark_words(self) -> None:
        for line in (
            "// reads ../../benchmark/cfg_facts\n",
            "/// see benchmark/README.md\n",
            'let help = "use --addresses-file for benchmark/operator batches";\n',
            'let dir = "freshbench/runs";\n',
            'let dir = root.join("microbenchmark/out");\n',
            'let fixture = root.join("fixtures/x64_cfg_facts.elf");\n',
        ):
            with self.subTest(line=line):
                self.assertEqual(self.scan("tests/x.rs", line), [])

    def test_ignores_a_bare_benchmark_identifier(self) -> None:
        # A clap argument id or a JSON key, not a path: `decomp --no-stats`
        # declares `conflicts_with = "benchmark"` (#2559).
        for line in (
            '#[arg(long, visible_alias = "brief", conflicts_with = "benchmark")]\n',
            'obj.insert("benchmark".to_string(), value);\n',
            'let mode = if fast { "quick" } else { "benchmark" };\n',
        ):
            with self.subTest(line=line):
                self.assertEqual(self.scan("src/lib.rs", line), [])

    def test_flags_a_bare_benchmark_component_in_a_path_call(self) -> None:
        for line in (
            'let d = root.join( "benchmark");\n',
            'p.push("benchmark");\n',
            'let d = Path::new("benchmark");\n',
            'let d = PathBuf::from("benchmark");\n',
        ):
            with self.subTest(line=line):
                self.assertEqual(len(self.scan("src/lib.rs", line)), 1, line)

    def test_skips_build_output(self) -> None:
        self.assertEqual(self.scan("target/debug/build/out.rs", '"../../benchmark"\n'), [])

    def test_repository_is_clean(self) -> None:
        self.assertEqual(checker.find_failures(REPO_ROOT), [])


if __name__ == "__main__":
    unittest.main()
