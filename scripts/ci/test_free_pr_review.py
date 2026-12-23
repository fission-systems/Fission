import unittest
from free_pr_review import bounded_diff, validated, comment, parse_events


class FreePRReviewTests(unittest.TestCase):
    def setUp(self):
        self.file = dict(filename="crates/example/src/lib.rs", status="modified",
                         patch="@@ -1,1 +1,2 @@\n old\n+new", additions=1, deletions=0)
        self.data = dict(head="a"*40, base="b"*40, added={self.file["filename"]: [2]})
        self.finding = dict(path=self.file["filename"], line=2, severity="P2",
                            title="Example", explanation="Example consequence", test="Regression")

    def test_complete_diff(self):
        self.assertEqual(bounded_diff([self.file])[1], self.data["added"])

    def test_truncated_or_unsupported(self):
        self.assertIsNone(bounded_diff([dict(self.file, additions=2)]))
        self.assertIsNone(bounded_diff([dict(self.file, filename=".github/workflows/ci.yml")]))
        self.assertIsNone(bounded_diff([dict(self.file, patch=None)]))

    def test_anchors(self):
        self.assertEqual(validated({"findings":[self.finding]}, self.data), [self.finding])
        with self.assertRaises(ValueError):
            validated({"findings":[dict(self.finding, line=1)]}, self.data)

    def test_advisory_and_marker(self):
        result = {"model":"opencode/beam-free", "report":{"findings":[]}}
        text = comment(self.data, result)
        self.assertIn("free-pr-review:v1:"+"a"*40, text)
        self.assertIn("not approval", text)

    def test_parse_errors(self):
        with self.assertRaises(ValueError):
            parse_events('{"type":"error"}')


if __name__ == "__main__":
    unittest.main()
