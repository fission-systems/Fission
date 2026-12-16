import unittest
from free_ci_fix import classify, eligible, source, MARKER


class FreeCIFixTests(unittest.TestCase):
    def test_path_boundary(self):
        self.assertTrue(source("crates/foo/src/lib.rs"))
        for path in (".github/workflows/ci.yml", "crates/foo/src/../lib.rs",
                     "crates/foo/src/tests.rs", "crates/foo/src/tests/foo.rs",
                     "crates/foo/build.rs", "crates/foo/Cargo.toml"):
            self.assertFalse(source(path), path)

    def test_failure_step(self):
        jobs = [{"conclusion": "failure", "steps": [
            {"name": "Check Rust formatting", "conclusion": "failure"}]}]
        self.assertEqual(classify(jobs), "format")
        jobs[0]["steps"][0]["name"] = "Lint with Clippy (Deny Warnings)"
        self.assertEqual(classify(jobs), "compiler")
        jobs[0]["steps"][0]["name"] = "Tests nothing runs"
        self.assertIsNone(classify(jobs))

    def test_owner_and_head(self):
        repo = {"full_name": "fission-systems/Fission"}
        pr = dict(state="open", draft=False, user={"login": "sjkim1127"},
                  base=dict(ref="main", repo=repo),
                  head=dict(ref="fix/example", sha="a"*40, repo=repo))
        self.assertTrue(eligible(pr, "a"*40, "fix/example"))
        self.assertFalse(eligible(pr, "b"*40, "fix/example"))
        pr["draft"] = True
        self.assertFalse(eligible(pr, "a"*40, "fix/example"))


if __name__ == "__main__":
    unittest.main()
