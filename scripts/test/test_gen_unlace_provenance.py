#!/usr/bin/env python3
"""Tests for the Unlace provenance generator's source classification.

The generator (scripts/sleigh/gen_unlace_provenance.py) quotes, per imported
processor, what the snapshot's README says about GPL-licensed and LLVM
sources. A README that names such a source in words other than "GPL" or
"GNU binutils" was once skipped, so the record said nothing for processors
built from a binutils table. These tests pin the classification on
synthetic READMEs, and the committed PROVENANCE.md and NOTICE against it.
"""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GENERATOR = REPO_ROOT / "scripts" / "sleigh" / "gen_unlace_provenance.py"
LICENCE_DIR = REPO_ROOT / "crates" / "fission-resources" / "data" / "licenses" / "sleigh" / "unlace"


def load_generator():
    spec = importlib.util.spec_from_file_location("gen_unlace_provenance", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def provenance_section(name: str) -> str:
    text = (LICENCE_DIR / "PROVENANCE.md").read_text()
    start = text.index(f"\n## {name}\n")
    end = text.find("\n## ", start + 1)
    return text[start : end if end != -1 else len(text)]


class ReadmeClassificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.gen = load_generator()
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def readme(self, proc: str, text: str) -> None:
        directory = self.root / "specs" / "Ghidra" / "Processors" / proc
        directory.mkdir(parents=True)
        (directory / "README.md").write_text(text)

    def test_a_binutils_table_without_a_copy_statement_is_a_gpl_mention(self) -> None:
        self.readme(
            "P",
            "# P\n\nThe encodings of some rows were taken from the binutils `p-opc.txt` table"
            " (opcode and format only).\n",
        )
        not_copied, quotes = self.gen.gpl_statements(str(self.root), "P")
        self.assertFalse(not_copied)
        self.assertEqual(len(quotes), 1)
        self.assertIn("binutils `p-opc.txt`", quotes[0])

    def test_a_binutils_table_read_for_encodings_says_not_copied(self) -> None:
        self.readme(
            "P",
            "# P\n\nSources: the reference guide and the binutils 2.43 `p` opcode table"
            " (read for encodings only; no text copied).\n",
        )
        not_copied, quotes = self.gen.gpl_statements(str(self.root), "P")
        self.assertTrue(not_copied)
        self.assertEqual(len(quotes), 1)

    def test_cgen_and_gcc_are_gpl_sources(self) -> None:
        for word in ("the CGEN description `cpu/p.cpu`", "GCC `config/p`"):
            with self.subTest(word=word):
                self.tmp.cleanup()
                self.tmp = tempfile.TemporaryDirectory()
                self.root = Path(self.tmp.name)
                self.readme("P", f"# P\n\nRegister conventions follow {word}.\n")
                _, quotes = self.gen.gpl_statements(str(self.root), "P")
                self.assertEqual(len(quotes), 1, word)

    def test_a_readme_with_no_gpl_source_has_no_gpl_record(self) -> None:
        self.readme("P", "# P\n\nWritten from the manufacturer's manual.\n")
        self.assertEqual(self.gen.gpl_statements(str(self.root), "P"), (False, []))

    def test_data_extracted_from_llvm_is_llvm_derived(self) -> None:
        self.readme(
            "P",
            "# P\n\n`insts.json` lists every instruction of LLVM's P target, extracted from the"
            " TableGen records of LLVM release/22.x (Apache-2.0 with LLVM exceptions).\n",
        )
        not_copied, quotes = self.gen.llvm_statements(str(self.root), "P")
        self.assertFalse(not_copied)
        self.assertEqual(len(quotes), 1)

    def test_llvm_records_extracted_with_a_script_are_llvm_derived(self) -> None:
        self.readme(
            "P",
            "# P\n\n`more.json` lists the LLVM P records whose mnemonic is wanted, extracted with"
            " `python3 gen.py --extract dump.json` from the same TableGen dump.\n",
        )
        not_copied, quotes = self.gen.llvm_statements(str(self.root), "P")
        self.assertFalse(not_copied)
        self.assertEqual(len(quotes), 1)

    def test_llvm_used_with_a_no_copy_statement_is_not_derived(self) -> None:
        self.readme(
            "P",
            "# P\n\nThe opcode numbers were taken from LLVM's P back end as an encoder."
            " No LLVM or vendor text is copied.\n",
        )
        not_copied, quotes = self.gen.llvm_statements(str(self.root), "P")
        self.assertTrue(not_copied)
        self.assertEqual(quotes[0], "No LLVM or vendor text is copied.")

    def test_a_passing_llvm_mention_is_not_recorded(self) -> None:
        self.readme("P", "# P\n\nNo assembler for this core ships in LLVM.\n")
        self.assertEqual(self.gen.llvm_statements(str(self.root), "P"), (False, []))


class CommittedRecordTests(unittest.TestCase):
    """The committed records are the generator's output for the snapshot."""

    def test_promoted_processors_built_from_binutils_tables_have_gpl_records(self) -> None:
        self.assertIn("- GPL sources:", provenance_section("s390x"))
        self.assertIn("- GPL sources:", provenance_section("NiosII"))

    def test_s390x_llvm_data_is_attributed(self) -> None:
        section = provenance_section("s390x")
        self.assertIn("- LLVM-derived data", section)
        self.assertIn("`hfpdec_insts.json`", section)
        notice = (LICENCE_DIR / "NOTICE").read_text()
        self.assertIn("Apache License v2.0 with LLVM Exceptions", notice)
        self.assertIn("\n- s390x\n", notice)


if __name__ == "__main__":
    unittest.main()
