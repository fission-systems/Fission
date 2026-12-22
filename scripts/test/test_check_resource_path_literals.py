#!/usr/bin/env python3
"""Controls for check_resource_path_literals.sh.

The guard used to run `rg ... || true`. CI runners have no `rg`, so it printed
"OK" there without searching anything. Each case runs a copy of the script in a
scratch tree with only the named tools on PATH.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("check_resource_path_literals.sh")
ALLOWED = "crates/fission-core/src/core/path_config.rs"
SUBSTRING = 'const DIR: &str = "./utils/signatures/fid/";\n'
JOINED = 'let dir = root.join("utils").join("signatures");\n'


class ResourcePathLiteralTests(unittest.TestCase):
    def run_guard(self, files: dict[str, str], tools: tuple[str, ...] = ("dirname", "grep")):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            script = root / "scripts" / "test" / SCRIPT.name
            script.parent.mkdir(parents=True)
            shutil.copy(SCRIPT, script)
            for rel, body in files.items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body, encoding="utf-8")
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            for tool in tools:
                (bin_dir / tool).symlink_to(shutil.which(tool))
            return subprocess.run(
                [shutil.which("bash"), str(script)],
                env={"PATH": str(bin_dir)},
                capture_output=True,
                text=True,
            )

    def test_flags_each_forbidden_form_without_rg(self) -> None:
        for body in (SUBSTRING, JOINED):
            for rel in ("crates/demo/src/lib.rs", "crates/demo/benches/throughput.rs"):
                with self.subTest(body=body, rel=rel):
                    result = self.run_guard({ALLOWED: SUBSTRING + JOINED, rel: body})
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    self.assertIn(rel, result.stdout)
                    self.assertNotIn(ALLOWED, result.stdout)

    def test_accepts_the_allowed_file_and_a_clean_tree(self) -> None:
        for files in ({ALLOWED: SUBSTRING + JOINED}, {"crates/demo/src/lib.rs": "fn f() {}\n"}):
            with self.subTest(files=files):
                result = self.run_guard(files)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("OK", result.stdout)

    def test_a_search_that_cannot_run_is_an_error(self) -> None:
        clean = {"crates/demo/src/lib.rs": "fn f() {}\n"}
        for name, files, tools in (
            ("no grep", clean, ("dirname",)),
            ("no crates directory", {}, ("dirname", "grep")),
        ):
            with self.subTest(name):
                result = self.run_guard(files, tools)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertNotIn("OK", result.stdout)


if __name__ == "__main__":
    unittest.main()
