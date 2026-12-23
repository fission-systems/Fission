#!/usr/bin/env python3
"""Negative controls for scripts/check/doc_drift.py.

Each case builds a small consistent tree, confirms the checker is quiet, then
plants one drift and expects the checker to name it. The last case runs the
checker on this checkout, so a documentation edit that breaks a rule fails here
as well as in CI.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "check"))
import doc_drift as drift  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]

README = """# Demo

## Install

```bash
cargo install demo
```

## Docs

See [the guide](docs/guide.md), [its section](docs/guide.md#usage) and [the license](LICENSE).
"""


def write(root: Path, rel: str, body: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


def build_tree(root: Path) -> None:
    write(root, "Cargo.toml", '[workspace]\nmembers = ["crates/alpha", "crates/beta", "xtask"]\n')
    for member in ("crates/alpha", "crates/beta", "xtask"):
        write(root, f"{member}/Cargo.toml", "[package]\nname = \"x\"\n")
    write(
        root,
        "docs/PROJECT_MAP.md",
        "| Crate | Role |\n|---|---|\n"
        "| [`crates/alpha`](../crates/alpha) | first |\n"
        "| `crates/beta` | second |\n"
        "| [`xtask/`](../xtask) | tasks |\n",
    )
    write(root, "docs/adr/0000-template.md", "# template\n")
    write(root, "docs/adr/0001-first.md", "# one\n")
    write(root, "docs/adr/0002-second.md", "# two\n")
    write(
        root,
        "docs/adr/README.md",
        "| ADR | Title |\n|---|---|\n"
        "| [0001](0001-first.md) | First |\n"
        "| [0002](0002-second.md) | Second |\n"
        "\nCopy [`0000-template.md`](0000-template.md).\n",
    )
    write(root, "README.md", README)
    write(
        root,
        "README.ko.md",
        README.replace("Install", "설치").replace("Docs", "문서").replace("See", "참고")
        + "\nLanguages: [English](README.md)\n",
    )
    write(root, "README.ja.md", README.replace("Install", "インストール") + "\n[EN](README.md)\n")
    write(root, "README.zh-CN.md", README.replace("Install", "安装") + "\n[EN](README.md)\n")


class DocDriftTests(unittest.TestCase):
    def findings(self, mutate=None) -> dict[str, list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_tree(root)
            if mutate:
                mutate(root)
            return drift.run(root)

    def only(self, mutate, check: str) -> list[str]:
        result = self.findings(mutate)
        for name, found in result.items():
            if name != check:
                self.assertEqual(found, [], f"{name} should not react to a {check} drift")
        return result[check]

    def test_consistent_tree_is_quiet(self):
        self.assertEqual(self.findings(), {name: [] for name in drift.CHECKS})

    def test_new_workspace_member_must_be_in_project_map(self):
        def plant(root: Path) -> None:
            write(root, "Cargo.toml", '[workspace]\nmembers = ["crates/alpha", "crates/beta", "crates/gamma", "xtask"]\n')

        found = self.only(plant, "project-map")
        self.assertEqual(len(found), 1)
        self.assertIn("crates/gamma", found[0])

    def test_member_name_that_is_only_a_prefix_does_not_count(self):
        def plant(root: Path) -> None:
            write(root, "Cargo.toml", '[workspace]\nmembers = ["crates/alpha", "crates/alp"]\n')

        found = self.only(plant, "project-map")
        self.assertEqual(len(found), 1)
        self.assertIn("crates/alp`", found[0])

    def test_map_row_for_a_missing_crate(self):
        def plant(root: Path) -> None:
            path = root / "docs/PROJECT_MAP.md"
            path.write_text(path.read_text() + "| `crates/ghost` | gone |\n", encoding="utf-8")

        found = self.only(plant, "project-map")
        self.assertEqual(len(found), 1)
        self.assertIn("crates/ghost", found[0])

    def test_adr_missing_from_index(self):
        def plant(root: Path) -> None:
            write(root, "docs/adr/0003-third.md", "# three\n")

        found = self.only(plant, "adr-index")
        self.assertEqual(len(found), 1)
        self.assertIn("0003-third.md", found[0])

    def test_adr_index_link_to_a_missing_file(self):
        def plant(root: Path) -> None:
            path = root / "docs/adr/README.md"
            path.write_text(path.read_text() + "| [0009](0009-gone.md) | Gone |\n", encoding="utf-8")

        found = self.only(plant, "adr-index")
        self.assertTrue(any("0009-gone.md" in f for f in found), found)

    def test_adr_index_out_of_order(self):
        def plant(root: Path) -> None:
            write(
                root,
                "docs/adr/README.md",
                "| [0002](0002-second.md) | Second |\n| [0001](0001-first.md) | First |\n",
            )

        found = self.only(plant, "adr-index")
        self.assertEqual(len(found), 1)
        self.assertIn("order", found[0])

    def test_duplicate_adr_number(self):
        def plant(root: Path) -> None:
            write(root, "docs/adr/0002-other.md", "# dup\n")
            path = root / "docs/adr/README.md"
            path.write_text(path.read_text() + "| [0002](0002-other.md) | Other |\n", encoding="utf-8")

        found = self.only(plant, "adr-index")
        self.assertTrue(any("0002-second.md" in f and "0002-other.md" in f for f in found), found)

    def test_translation_loses_a_section(self):
        def plant(root: Path) -> None:
            path = root / "README.ja.md"
            path.write_text(path.read_text().replace("## Docs", "Docs"), encoding="utf-8")

        found = self.only(plant, "readme-parity")
        self.assertEqual(len(found), 1)
        self.assertIn("README.ja.md", found[0])
        self.assertIn("`##` headings", found[0])

    def test_translation_loses_a_code_block(self):
        def plant(root: Path) -> None:
            path = root / "README.zh-CN.md"
            path.write_text(path.read_text().replace("```bash\ncargo install demo\n```\n", ""), encoding="utf-8")

        found = self.only(plant, "readme-parity")
        self.assertEqual(len(found), 1)
        self.assertIn("fenced code blocks", found[0])

    def test_translation_loses_a_link(self):
        def plant(root: Path) -> None:
            path = root / "README.ko.md"
            path.write_text(path.read_text().replace("[the guide](docs/guide.md)", "the guide"), encoding="utf-8")

        found = self.only(plant, "readme-parity")
        self.assertEqual(len(found), 1)
        self.assertIn("docs/guide.md", found[0])

    def test_link_between_language_editions_is_ignored(self):
        def plant(root: Path) -> None:
            path = root / "README.ko.md"
            path.write_text(path.read_text() + "[日本語](README.ja.md)\n", encoding="utf-8")

        self.assertEqual(self.only(plant, "readme-parity"), [])

    def test_link_inside_a_code_block_is_not_a_link(self):
        def plant(root: Path) -> None:
            path = root / "README.md"
            path.write_text(path.read_text().replace("cargo install demo", "echo '[x](docs/none.md)'"), encoding="utf-8")
            for name in ("README.ko.md", "README.ja.md", "README.zh-CN.md"):
                other = root / name
                other.write_text(other.read_text().replace("cargo install demo", "echo '[x](docs/none.md)'"), encoding="utf-8")

        self.assertEqual(self.only(plant, "readme-parity"), [])

    def test_parent_row_cannot_hide_behind_its_child_path(self):
        def plant(root: Path) -> None:
            write(root, "Cargo.toml", '[workspace]\nmembers = ["crates/alpha", "crates/alpha/specs", "xtask"]\n')
            write(root, "crates/alpha/specs/Cargo.toml", "[package]\nname = \"s\"\n")
            path = root / "docs/PROJECT_MAP.md"
            text = path.read_text().replace("| [`crates/alpha`](../crates/alpha) | first |\n", "")
            path.write_text(text + "| `crates/alpha/specs` | specs |\n", encoding="utf-8")

        found = self.only(plant, "project-map")
        self.assertEqual(len(found), 1, found)
        self.assertIn("`crates/alpha`", found[0])

    def test_prose_mention_is_not_a_row(self):
        def plant(root: Path) -> None:
            path = root / "docs/PROJECT_MAP.md"
            text = path.read_text().replace("| `crates/beta` | second |\n", "")
            path.write_text(text + "\nSee also crates/beta.\n", encoding="utf-8")

        found = self.only(plant, "project-map")
        self.assertEqual(len(found), 1, found)
        self.assertIn("crates/beta", found[0])

    def test_adr_link_written_with_dot_slash_is_still_indexed(self):
        def plant(root: Path) -> None:
            path = root / "docs/adr/README.md"
            path.write_text(path.read_text().replace("](0001-first.md)", "](./0001-first.md)"), encoding="utf-8")

        self.assertEqual(self.only(plant, "adr-index"), [])

    def test_adr_prose_link_does_not_break_order_or_count_as_a_row(self):
        def plant(root: Path) -> None:
            path = root / "docs/adr/README.md"
            path.write_text(path.read_text() + "\nThe first decision is [ADR 1](0001-first.md).\n", encoding="utf-8")

        self.assertEqual(self.only(plant, "adr-index"), [])

        def plant_unindexed(root: Path) -> None:
            write(root, "docs/adr/0003-third.md", "# three\n")
            path = root / "docs/adr/README.md"
            path.write_text(path.read_text() + "\nSee [the third](0003-third.md).\n", encoding="utf-8")

        found = self.only(plant_unindexed, "adr-index")
        self.assertEqual(len(found), 1, found)
        self.assertIn("0003-third.md is not in the table", found[0])

    def test_translation_loses_a_section_link(self):
        def plant(root: Path) -> None:
            path = root / "README.ja.md"
            path.write_text(path.read_text().replace("[its section](docs/guide.md#usage)", "its section"), encoding="utf-8")

        found = self.only(plant, "readme-parity")
        self.assertEqual(len(found), 1, found)
        self.assertIn("docs/guide.md#usage", found[0])

    def test_translation_changes_a_section_anchor(self):
        def plant(root: Path) -> None:
            path = root / "README.ko.md"
            path.write_text(path.read_text().replace("guide.md#usage", "guide.md#other"), encoding="utf-8")

        found = self.only(plant, "readme-parity")
        self.assertEqual(len(found), 1, found)
        self.assertIn("missing docs/guide.md#usage", found[0])
        self.assertIn("extra docs/guide.md#other", found[0])

    def test_link_to_another_edition_with_a_fragment_is_ignored(self):
        def plant(root: Path) -> None:
            path = root / "README.zh-CN.md"
            path.write_text(path.read_text() + "[x](README.ko.md#install)\n", encoding="utf-8")

        self.assertEqual(self.only(plant, "readme-parity"), [])

    def test_this_checkout_has_no_drift(self):
        for name, found in drift.run(REPO_ROOT).items():
            self.assertEqual(found, [], f"{name}: {found}")


if __name__ == "__main__":
    unittest.main()
