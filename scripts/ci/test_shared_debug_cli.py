"""Fail-closed evidence checks for the same-run debug CLI."""

import json
import tempfile
import unittest
from pathlib import Path

from shared_debug_cli import BINARY, MANIFEST, seal, verify


class SharedDebugCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.binary = self.directory / BINARY
        self.binary.write_bytes(b"example test binary")
        self.expected = {
            "schema": 1, "repository": "example/repo", "run_id": "123",
            "source_sha": "a" * 40, "profile": "debug", "features": "default",
            "os": "Linux", "arch": "x86_64",
            "cargo_lock_sha256": "b" * 64, "resources_lock_sha256": "c" * 64,
        }
        seal(self.directory, self.expected)

    def test_matching_identity_and_bytes(self):
        verify(self.directory, self.expected)

    def test_rejects_each_mismatched_identity_field(self):
        for field in self.expected:
            with self.subTest(field=field):
                with self.assertRaisesRegex(ValueError, "identity or digest"):
                    verify(self.directory, {**self.expected, field: "different"})

    def test_rejects_same_length_modified_binary(self):
        self.binary.write_bytes(b"X" * self.binary.stat().st_size)
        with self.assertRaisesRegex(ValueError, "identity or digest"):
            verify(self.directory, self.expected)

    def test_rejects_missing_empty_and_symlink_binary(self):
        self.binary.unlink()
        with self.assertRaises(ValueError):
            verify(self.directory, self.expected)
        self.binary.touch()
        with self.assertRaises(ValueError):
            verify(self.directory, self.expected)
        self.binary.unlink()
        self.binary.symlink_to(self.directory / MANIFEST)
        with self.assertRaises(ValueError):
            verify(self.directory, self.expected)

    def test_rejects_missing_or_malformed_manifest(self):
        manifest = self.directory / MANIFEST
        manifest.write_text("{")
        with self.assertRaises(ValueError):
            verify(self.directory, self.expected)
        manifest.unlink()
        with self.assertRaises(OSError):
            verify(self.directory, self.expected)

    def test_rejects_manifest_extra_field(self):
        manifest = self.directory / MANIFEST
        value = json.loads(manifest.read_text())
        value["unrecognized"] = True
        manifest.write_text(json.dumps(value))
        with self.assertRaises(ValueError):
            verify(self.directory, self.expected)

    def test_seal_never_overwrites_manifest(self):
        with self.assertRaises(FileExistsError):
            seal(self.directory, self.expected)


if __name__ == "__main__":
    unittest.main()
