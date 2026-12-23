#!/usr/bin/env python3
"""Hermetic tests for scripts/install-resources.sh and resources.lock.

Each test builds a resource archive locally, pins it in a temporary lock with a
file:// URL and installs into a temporary bundle, so nothing is downloaded.
"""

from __future__ import annotations

import hashlib
import io
import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER = REPO_ROOT / "scripts" / "install-resources.sh"
LOCK = REPO_ROOT / "resources.lock"


def _archive(path: Path, kind: str, packs: dict[str, bytes]) -> str:
    sums = "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(packs.items())
    ).encode()
    with tarfile.open(path, "w:gz") as tar:
        members = {f"signatures/{kind}/{name}": data for name, data in packs.items()}
        members[f"SHA256SUMS.{kind}"] = sums
        members["NOTICE"] = b"test notice\n"
        for name, data in sorted(members.items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return hashlib.sha256(path.read_bytes()).hexdigest()


class InstallResourcesTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.dest = self.tmp / "bundle"
        fid = self.tmp / "fid.tar.gz"
        native = self.tmp / "native.tar.gz"
        self.fid_line = (
            f"fid fid-1 {_archive(fid, 'fid', {'a.fn.fpk': b'fid'})} {fid.as_uri()} optional"
        )
        self.native_line = (
            f"native native-1 {_archive(native, 'functions', {'f.fpk': b'fn'})} {native.as_uri()}"
        )

    def install(self, lines: list[str], *names: str) -> subprocess.CompletedProcess[str]:
        lock = self.tmp / "resources.lock"
        lock.write_text("# test lock\n" + "\n".join(lines) + "\n", encoding="utf-8")
        env = dict(os.environ, FISSION_RESOURCES_LOCK=str(lock))
        env.pop("FISSION_RESOURCES_CACHE", None)
        return subprocess.run(
            ["sh", str(INSTALLER), "--dest", str(self.dest), *names],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_default_install_skips_optional_resources(self) -> None:
        result = self.install([self.fid_line, self.native_line])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.dest / "signatures" / "functions" / "f.fpk").is_file())
        self.assertFalse((self.dest / "signatures" / "fid").exists())
        self.assertIn("optional: fid", result.stdout)

    def test_default_install_with_only_optional_resources_installs_nothing(self) -> None:
        result = self.install([self.fid_line])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.dest / "signatures").exists())
        self.assertIn("install-resources.sh fid", result.stdout)

    def test_named_install_includes_optional_resource(self) -> None:
        result = self.install([self.fid_line, self.native_line], "fid")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.dest / "signatures" / "fid" / "a.fn.fpk").is_file())
        self.assertFalse((self.dest / "signatures" / "functions").exists())
        again = self.install([self.fid_line, self.native_line], "fid")
        self.assertIn("already installed", again.stdout)

    def test_unknown_name_is_rejected(self) -> None:
        result = self.install([self.fid_line], "fidd")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("fidd", result.stderr)

    def test_unknown_policy_is_rejected(self) -> None:
        result = self.install([self.fid_line.replace(" optional", " sometimes")])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("sometimes", result.stderr)

    def test_repository_lock_marks_fid_optional(self) -> None:
        entries = [
            line.split()
            for line in LOCK.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        fid = [fields for fields in entries if fields[0] == "fid"]
        self.assertEqual(len(fid), 1)
        self.assertEqual(fid[0][4:], ["optional"])


if __name__ == "__main__":
    unittest.main()
