import unittest
from types import SimpleNamespace
import json

from free_ci_fix import diagnostic, failure_kind, marker, paths_allowed, validate_change


class FreeCIFixTests(unittest.TestCase):
    path = "crates/fission-example/src/lib.rs"

    def test_allowed_paths(self):
        f = dict(filename=self.path, status="modified", patch="+x")
        self.assertTrue(paths_allowed([f]))
        self.assertFalse(paths_allowed([dict(f, filename=".github/workflows/ci.yml")]))
        self.assertFalse(paths_allowed([dict(f, status="added")]))

    def test_failure_classification(self):
        def jobs(*names):
            return [{"conclusion": "failure", "steps": [
                {"name": name, "conclusion": "failure"} for name in names]}]
        self.assertEqual(failure_kind(jobs("Check Rust formatting")), "format")
        self.assertEqual(failure_kind(jobs("Lint with Clippy (Deny Warnings)")), "compile")
        self.assertIsNone(failure_kind(jobs("Tests", "Check Rust formatting")))

    def test_format_only(self):
        validate_change(self.path, "fn f(){}", "fn f() {}\n", "format")
        with self.assertRaises(ValueError):
            validate_change(self.path, "fn f(){}", "fn g() {}", "format")

    def test_compile_guard(self):
        validate_change(self.path, "let x = a;\n", "let x = a.clone();\n", "compile")
        for new in ("assert!(true);\n", "#[allow(warnings)]\n", "unsafe { a }\n"):
            with self.assertRaises(ValueError):
                validate_change(self.path, "let x = a;\n", new, "compile")

    def test_structured_diagnostic(self):
        event = dict(reason="compiler-message", message=dict(level="error", code={"code":"E0308"},
                     spans=[dict(is_primary=True, file_name=self.path, line_start=2, line_end=2)]))
        result = SimpleNamespace(returncode=1, stdout=json.dumps(event))
        self.assertEqual(diagnostic(result, [self.path]), (self.path, 2, 2, "E0308"))
        self.assertIsNone(diagnostic(result, []))

    def test_marker(self):
        self.assertTrue(marker("a"*40).endswith(" -->"))
        with self.assertRaises(ValueError):
            marker("main")


if __name__ == "__main__":
    unittest.main()
