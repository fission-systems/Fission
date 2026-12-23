#!/usr/bin/env python3
"""Negative controls for x86_fallback_literals.py.

The checker fails on an x86 register name written as a string literal in
shared decompiler/verifier code outside the owner files, and on a baseline
line that no longer reproduces. Each case plants a file in a scratch tree.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import x86_fallback_literals as checker  # noqa: E402


def plant(root: Path, rel: str, body: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


class FindTests(unittest.TestCase):
    def test_new_literal_in_shared_code_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plant(root, "crates/fission-midend-normalize/src/x.rs", 'let n = "rsp";\n')
            self.assertEqual(
                checker.find(root), [("crates/fission-midend-normalize/src/x.rs", "rsp")]
            )

    def test_each_token_is_reported_once_per_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plant(
                root,
                "crates/fission-pcode/src/midend/builder/y.rs",
                'match n { "ebp" | "rbp" => 1, "rbp" => 2, "xmm15" => 3, "xmm16" => 4, _ => 0 }\n',
            )
            self.assertEqual(
                checker.find(root),
                [
                    ("crates/fission-pcode/src/midend/builder/y.rs", "ebp"),
                    ("crates/fission-pcode/src/midend/builder/y.rs", "rbp"),
                    ("crates/fission-pcode/src/midend/builder/y.rs", "xmm15"),
                ],
            )

    def test_owner_file_is_not_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plant(root, "crates/fission-cspec/src/register_model.rs", 'let n = "rsp";\n')
            plant(root, "crates/fission-emulator/src/arch/x86.rs", 'let n = "rsp";\n')
            self.assertEqual(checker.find(root), [])

    def test_test_module_is_not_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plant(
                root,
                "crates/fission-midend-normalize/src/x.rs",
                'fn f() {}\n#[cfg(test)]\nmod tests {\n    fn g() { let n = "rsp"; }\n}\n',
            )
            plant(root, "crates/fission-midend-normalize/src/tests/case.rs", 'let n = "rsp";\n')
            self.assertEqual(checker.find(root), [])

    def test_code_after_a_test_module_is_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plant(
                root,
                "crates/fission-midend-normalize/src/x.rs",
                '#[cfg(test)]\nmod tests {\n    fn g() {}\n}\nfn f() { let n = "esp"; }\n',
            )
            self.assertEqual(
                checker.find(root), [("crates/fission-midend-normalize/src/x.rs", "esp")]
            )

    def test_comment_line_is_not_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plant(root, "crates/fission-midend-normalize/src/x.rs", '/// e.g. `"rsp"`\nfn f() {}\n')
            self.assertEqual(checker.find(root), [])


class MainTests(unittest.TestCase):
    def test_stale_baseline_line_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plant(root, "crates/fission-midend-normalize/src/x.rs", "fn f() {}\n")
            baseline = root / "baseline"
            baseline.write_text("crates/fission-midend-normalize/src/x.rs rsp\n", encoding="utf-8")
            self.assertEqual(checker.main(["--root", str(root), "--baseline", str(baseline)]), 1)

    def test_new_finding_fails_and_a_listed_one_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plant(root, "crates/fission-midend-normalize/src/x.rs", 'let n = "rsp";\n')
            baseline = root / "baseline"
            baseline.write_text("# header\n", encoding="utf-8")
            self.assertEqual(checker.main(["--root", str(root), "--baseline", str(baseline)]), 1)
            baseline.write_text("crates/fission-midend-normalize/src/x.rs rsp\n", encoding="utf-8")
            self.assertEqual(checker.main(["--root", str(root), "--baseline", str(baseline)]), 0)


if __name__ == "__main__":
    unittest.main()
