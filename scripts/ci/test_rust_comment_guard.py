import subprocess
import unittest
from pathlib import Path

import rust_comment_guard as guard

ROOT = Path(__file__).resolve().parents[2]


def texts(source):
    return [t.text for t in guard.lex(source).tokens]


def docs(source):
    return [(c.style, c.text) for gap in guard.lex(source).comments for c in gap if c.style != "plain"]


def judge(old, new, path="crates/c/src/lib.rs"):
    tree = guard.Tree([path], lambda p: None)
    return guard.file_problems(path, old, new, tree, tree)


class LexerTests(unittest.TestCase):
    def test_comment_markers_inside_literals_are_not_comments(self):
        source = 'let a = "/* // */"; let b = r##"*/ "# /*"##; let c = b"//"; let d = \'/\'; let e = c"/*";'
        self.assertEqual(docs(source), [])
        self.assertEqual(len([g for g in guard.lex(source).comments if g]), 0)
        self.assertIn('r##"*/ "# /*"##', texts(source))

    def test_char_literals_and_lifetimes(self):
        self.assertEqual(texts("'a' 'a '\\'' '\"' b'x' 'static '_ 'r#async"),
                         ["'a'", "'a", "'\\''", "'\"'", "b'x'", "'static", "'_", "'r#async"])

    def test_doc_comment_kinds(self):
        source = "/// o\n//// p\n//! i\n/** o */\n/*** p */\n/**/\n/*! i */\n/* /* nested */ p */\nfn f() {}"
        self.assertEqual(docs(source), [("outer", "/// o"), ("inner", "//! i"), ("outer", "/** o */"),
                                        ("inner", "/*! i */")])

    def test_block_comments_nest(self):
        self.assertEqual(texts("/* a /* b */ c */ d /* /* */ */"), ["d"])

    def test_numbers_and_punctuation_stay_apart(self):
        self.assertEqual(texts("1.0 1. 0 1..2 x.0.1 1e-3_f32 0x1F_u8 a/=b"),
                         ["1.0", "1.", "0", "1", ".", ".", "2", "x", ".", "0.1", "1e-3_f32", "0x1F_u8",
                          "a", "/", "=", "b"])

    def test_raw_identifiers_are_one_token(self):
        self.assertEqual(texts("r#foo r # foo"), ["r#foo", "r", "#", "foo"])

    def test_it_fails_closed(self):
        for source in ('"open', "/* open", "fn f() {", "fn f() )", "a \\ b", "'", "r#", "x ` y"):
            with self.subTest(source):
                with self.assertRaises(guard.LexError):
                    guard.lex(source)

    def test_file_shapes_it_does_not_judge(self):
        self.assertIn("byte-order mark", guard.file_problem("\ufefffn f() {}"))
        self.assertIn("shebang", guard.file_problem("#!/usr/bin/env run\nfn f() {}"))
        self.assertIsNone(guard.file_problem("#![allow(x)]\nfn f() {}"))
        self.assertIn("carriage return", guard.file_problem("fn f() {}\r\n"))

    def test_every_tracked_rust_file_lexes(self):
        listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--", "*.rs"], capture_output=True)
        paths = [p for p in listed.stdout.decode().split("\0") if p]
        if listed.returncode or not paths:
            self.skipTest("not a git checkout")
        failed = []
        for path in paths:
            try:
                lexed = guard.lex((ROOT / path).read_text(encoding="utf-8"))
            except (guard.LexError, UnicodeDecodeError) as e:
                failed.append(f"{path}: {e}")
                continue
            rebuilt = "".join(g + t.text for g, t in zip(lexed.gaps, lexed.tokens)) + lexed.gaps[-1]
            if rebuilt != lexed.text:
                failed.append(f"{path}: tokens and gaps do not rebuild the file")
        self.assertEqual(failed, [])


class StrictRegionTests(unittest.TestCase):
    def strict_tokens(self, source):
        s = guard.stream(guard.lex(source))
        return [t.text for t, strict in zip(s.tokens, s.strict) if strict]

    def test_attributes_and_macro_groups_are_strict(self):
        self.assertEqual(self.strict_tokens("#[derive(A)] struct S;"), ["[", "derive", "(", "A", ")", "]"])
        self.assertEqual(self.strict_tokens("f(m!(a, b));"), ["(", "a", ",", "b", ")"])
        self.assertEqual(self.strict_tokens("macro_rules! m { () => {} }"),
                         ["m", "{", "(", ")", "=", ">", "{", "}", "}"])

    def test_ordinary_code_is_not(self):
        self.assertEqual(self.strict_tokens("if !(a) { b } else { c }"), ["(", "a", ")"])
        self.assertEqual(self.strict_tokens("struct S { a: u32 }"), [])


class MarkdownTests(unittest.TestCase):
    def test_lines_that_may_be_code(self):
        for line in ("```", "~~~rust", "  ```", "> ```", "- ```", "1. ```", "[^a]: ```", "    x", "\tx",
                     ">     x", "-     x", "\u3000x"):
            with self.subTest(line):
                self.assertTrue(guard.may_be_code(line))
        for line in ("", "   ", "text", "   x", "- item", "> quote", "see ```x``` inline", "`a`"):
            with self.subTest(line):
                self.assertFalse(guard.may_be_code(line))

    def test_unindent_matches_rustdoc(self):
        lines = [guard.Comment("outer", False, "/// " + x if x else "///", 1) for x in ("a", "", "    b")]
        self.assertEqual(guard.rustdoc_lines(lines), ["a", "", "    b"])
        lines = [guard.Comment("outer", False, x, 1) for x in ("///\ta", "///     b")]
        self.assertEqual(guard.rustdoc_lines(lines), ["a", "    b"])

    def test_prose_before_unchanged_code_may_change(self):
        tail = ["", "```", "x", "```"]
        self.assertIsNone(guard.markdown_problem(["Old."] + tail, ["New", "text."] + tail))
        self.assertIsNone(guard.markdown_problem([], ["Plain", "", "# Heading", "[link]: https://x"]))

    def test_changes_that_can_reach_code_are_refused(self):
        tail = ["", "```", "x", "```"]
        self.assertIn("touches", guard.markdown_problem(["a"] + tail, ["a"] + tail[:-1] + ["y", "```"]))
        self.assertIn("not blank", guard.markdown_problem(["a", "", "    x"], ["a", "    x"]))
        self.assertIn("not plain", guard.markdown_problem(["- a"] + tail, ["- b"] + tail))
        self.assertIn("not plain", guard.markdown_problem(["<pre>"] + tail, ["</pre>"] + tail))


class FileTests(unittest.TestCase):
    def test_a_comment_after_a_string_with_a_comment_opener_is_still_judged(self):
        self.assertTrue(judge('fn f() { let s = "/*"; a(); }\n', 'fn f() { let s = "/*"; b(); }\n'))

    def test_a_doc_comment_on_a_new_line_is_accepted(self):
        self.assertEqual(judge("struct S;\nfn f() {}\n", "struct S;\n/// Docs.\nfn f() {}\n"), [])

    def test_docs_across_attributes_are_one_document(self):
        # rustdoc joins an item's doc lines across its attributes: the fence above
        # `#[inline]` opens a code block for the line below it.
        old = "/// ```\n#[inline]\npub fn f() {}\n"
        self.assertTrue(judge(old, old.replace("#[inline]\n", "#[inline]\n/// assert!(false);\n")))

    def test_plain_comments_may_change_anywhere_outside_macros(self):
        self.assertEqual(judge("fn f() {\n    a();\n}\n", "fn f() {\n    // why\n    a(); // note\n}\n"), [])
        self.assertTrue(judge("m! {\n    a\n}\n", "m! {\n    // why\n    a\n}\n"))


if __name__ == "__main__":
    unittest.main()
