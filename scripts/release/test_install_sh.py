#!/usr/bin/env python3
"""Tests for transactional, rollback-safe Unix installation in install.sh (#1207)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALL_SH = REPO_ROOT / "install.sh"
RESOURCE_DIRS = ("ghidra-data",)


def _digest_tree(path: Path) -> dict:
    lines = []
    for p in sorted(x for x in path.rglob("*") if x.is_file()):
        rel = p.relative_to(path).as_posix()
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        lines.append(f"{rel}\0{digest}\n")
    return {
        "files": len(lines),
        "sha256": hashlib.sha256("".join(lines).encode("utf-8")).hexdigest(),
    }


def _mock_cli_script(
    version: str,
    *,
    fail_pre_health: bool = False,
    fail_post_health: bool = False,
    embedded: bool = False,
    embedded_damaged: bool = False,
) -> str:
    return f"""#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

VERSION = {version!r}
FAIL_PRE = {fail_pre_health!r}
FAIL_POST = {fail_post_health!r}
# ADR 0022: the binary carries its resources and reports them as
# required_resources; a damaged embedded copy reports one missing.
EMBEDDED = {embedded!r}
EMBEDDED_DAMAGED = {embedded_damaged!r}

invoked = sys.argv[0]
resolved_exe = Path(__file__).resolve()
bundle = resolved_exe.parent.parent / "share" / "fission"

if FAIL_PRE and ".stage." in invoked:
    sys.stderr.write("injected pre-activation health check failure\\n")
    sys.exit(1)
if FAIL_POST and ".stage." not in invoked:
    sys.stderr.write("injected post-activation health check failure\\n")
    sys.exit(1)

# Test hook: the first post-activation call blocks briefly, so a test can signal
# install.sh while it is mid-activation. Only the first call, only post-activation.
_slow_marker = os.environ.get("FISSION_TEST_SLOW_MARKER")
if _slow_marker and ".stage." not in invoked and not Path(_slow_marker).exists():
    Path(_slow_marker).write_text("in-activation\\n", encoding="utf-8")
    import time
    time.sleep(3)

if sys.argv[1:2] == ["--version"]:
    # The real format: package version first, then the build tag. The tag need
    # not equal the package version (a dry-run candidate is v0.0.0-dryrun), and
    # the installer must still read the package version.
    print(f"fission_cli {{VERSION}} (v0.0.0-dryrun, commit 1.2.3abc)")
    sys.exit(0)

if sys.argv[1:4] == ["resources", "status", "--json"] and EMBEDDED:
    print(json.dumps({{
        "build": {{"version": VERSION, "tag": f"v{{VERSION}}", "sha": None}},
        "resource_manifest": {{"path": None, "state": "embedded", "version": None}},
        "required_resources": [
            {{"name": "sleigh_specs", "path": "cache", "present": True}},
            {{"name": "ghidra_data", "path": "embedded:ghidra-data", "present": not EMBEDDED_DAMAGED}},
        ],
        "resources": {{"signatures_base": None, "bundle_version": None}},
        "resolved_bundle": None,
    }}))
    sys.exit(0)

if sys.argv[1:4] == ["resources", "status", "--json"]:
    spec_ver_file = bundle / "ghidra-data" / "version.txt"
    spec_ver = spec_ver_file.read_text(encoding="utf-8").strip() if spec_ver_file.is_file() else None
    manifest_file = bundle / "fission-resources.json"
    state = "missing"
    man_ver = None
    if manifest_file.is_file():
        try:
            man = json.loads(manifest_file.read_text(encoding="utf-8"))
            man_ver = man.get("fission_version")
            state = "match" if man_ver == VERSION else "mismatch"
        except Exception:
            state = "invalid"
    payload = {{
        "build": {{"version": VERSION, "tag": f"v{{VERSION}}", "sha": None}},
        "resource_manifest": {{
            # The real binary recognises a bundle by its manifest (or, before
            # ADR 0022, by its signatures/ directory).
            "path": str(manifest_file) if manifest_file.is_file() or (bundle / "signatures").is_dir() else None,
            "state": state,
            "version": man_ver,
        }},
        "resources": {{
            "signatures_base": str(bundle / "signatures") if (bundle / "signatures").is_dir() else None,
            "bundle_version": spec_ver,
        }},
        "resolved_bundle": str(bundle),
    }}
    print(json.dumps(payload))
    sys.exit(0)

sys.stderr.write(f"unexpected args: {{sys.argv[1:]}}\\n")
sys.exit(2)
"""


def _add_file_to_tar(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int = 0o644) -> None:
    ti = tarfile.TarInfo(name=arcname)
    ti.size = len(data)
    ti.mode = mode
    tf.addfile(ti, io.BytesIO(data))


def build_release_archive(
    dest_dir: Path,
    version: str,
    *,
    filename: str | None = None,
    missing_dirs: set[str] | None = None,
    extra_dirs: tuple[str, ...] = (),
    manifest_version: str | None = None,
    include_manifest: bool = True,
    fail_pre_health: bool = False,
    fail_post_health: bool = False,
    write_sha256: bool = True,
    single_binary: bool = False,
    embedded_damaged: bool = False,
) -> Path:
    """An archive as release builds before ADR 0022 laid it out (bin/ beside
    share/fission/), or with `single_binary` as they do now: the binary and
    its paperwork, no share/."""
    missing = missing_dirs or set()
    archive_path = dest_dir / (filename or f"fission-{version}.tar.gz")
    with tempfile.TemporaryDirectory() as stage_tmp:
        root_name = f"fission-{version}-test"
        pkg_root = Path(stage_tmp) / root_name
        (pkg_root / "bin").mkdir(parents=True, exist_ok=True)
        share = pkg_root / "share" / "fission"
        if not single_binary:
            share.mkdir(parents=True, exist_ok=True)

        cli_path = pkg_root / "bin" / "fission_cli"
        cli_path.write_text(
            _mock_cli_script(
                version,
                fail_pre_health=fail_pre_health,
                fail_post_health=fail_post_health,
                embedded=single_binary,
                embedded_damaged=embedded_damaged,
            ),
            encoding="utf-8",
        )
        cli_path.chmod(0o755)

        if single_binary:
            for name in ("LICENSE", "NOTICE", "README.md", "THIRD_PARTY.md", "resources.lock"):
                (pkg_root / name).write_text(f"{name}\n", encoding="utf-8")
            missing = set(RESOURCE_DIRS) | set(extra_dirs)

        present_dirs = [d for d in (*RESOURCE_DIRS, *extra_dirs) if d not in missing]
        for d in present_dirs:
            d_path = share / d
            d_path.mkdir(parents=True, exist_ok=True)
            (d_path / "version.txt").write_text(f"{version}\n", encoding="utf-8")
            (d_path / f"{d}.dat").write_text(f"{d}-{version}\n", encoding="utf-8")

        if include_manifest and not missing and not single_binary:
            man_ver = manifest_version or version
            manifest = {
                "schema": 1,
                "fission_version": man_ver,
                "tag": f"v{man_ver}",
                "sha": None,
                "resources": {d: _digest_tree(share / d) for d in RESOURCE_DIRS},
            }
            (share / "fission-resources.json").write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )

        with tarfile.open(archive_path, "w:gz") as tf:
            tf.add(pkg_root, arcname=root_name)

    if write_sha256:
        digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
        (archive_path.with_name(archive_path.name + ".sha256")).write_text(
            f"{digest}  {archive_path.name}\n", encoding="utf-8"
        )
    return archive_path


class InstallShTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.fixtures = self.root / "fixtures"
        self.fixtures.mkdir()
        self.prefix = self.root / "prefix"

    def tearDown(self) -> None:
        # Restore permissions in case a failure-injection test chmod'd a directory.
        for p in self.root.rglob("*"):
            try:
                if p.is_dir():
                    p.chmod(0o755)
            except OSError:
                pass
        self.tmp.cleanup()

    def run_install(
        self,
        *args: str,
        env_extra: dict[str, str] | None = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop("FISSION_ROOT", None)
        env.pop("FISSION_RESOURCE_ROOT", None)
        env.pop("FISSION_ARCHIVE", None)
        env.pop("FISSION_CHECKSUM_FILE", None)
        env["FISSION_PREFIX"] = str(self.prefix)
        env["FISSION_LOCK_TIMEOUT"] = "1"
        if env_extra:
            env.update(env_extra)
        proc = subprocess.run(
            ["sh", str(INSTALL_SH), *args],
            cwd=str(self.root),
            env=env,
            text=True,
            capture_output=True,
        )
        if check and proc.returncode != 0:
            self.fail(
                f"install.sh {args} failed (rc={proc.returncode}):\n"
                f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        return proc

    def query_cli_status(self, cli_path: Path | None = None) -> dict:
        exe = cli_path or (self.prefix / "bin" / "fission_cli")
        proc = subprocess.run(
            [str(exe), "resources", "status", "--json"],
            text=True,
            capture_output=True,
            check=True,
        )
        return json.loads(proc.stdout)

    def assert_active_pair(self, expected_version: str) -> None:
        ver_proc = subprocess.run(
            [str(self.prefix / "bin" / "fission_cli"), "--version"],
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertIn(expected_version, ver_proc.stdout)
        status = self.query_cli_status()
        self.assertEqual(status["build"]["version"], expected_version)
        self.assertEqual(status["resources"]["bundle_version"], expected_version)
        self.assertEqual(status["resource_manifest"]["state"], "match")
        # Compatibility symlink / path resolves identically.
        self.assertEqual(
            (self.prefix / "share" / "fission" / "ghidra-data" / "version.txt")
            .read_text(encoding="utf-8")
            .strip(),
            expected_version,
        )

    def test_fresh_install_upgrade_concurrent_reader_and_rollback(self) -> None:
        v3 = build_release_archive(self.fixtures, "0.3.0")
        v4 = build_release_archive(self.fixtures, "0.4.0")

        self.run_install("--archive", str(v3), "--require-checksum")
        self.assert_active_pair("0.3.0")

        # Record the pinned canonical v0.3.0 executable (models an already-running process).
        pinned_v3_exe = (self.prefix / "bin" / "fission_cli").resolve()
        self.assertIn("releases", str(pinned_v3_exe))

        # Upgrade 0.3.0 -> 0.4.0 cleanly.
        self.run_install("--archive", str(v4), "--require-checksum")
        self.assert_active_pair("0.4.0")

        # Previously running v0.3.0 reader still resolves its own immutable v0.3.0 bundle.
        pinned_status = self.query_cli_status(pinned_v3_exe)
        self.assertEqual(pinned_status["build"]["version"], "0.3.0")
        self.assertEqual(pinned_status["resources"]["bundle_version"], "0.3.0")

        # Rollback restores BOTH binary and resources to 0.3.0.
        self.run_install("--rollback")
        self.assert_active_pair("0.3.0")

        # Rolling back again flips back to 0.4.0.
        self.run_install("--rollback")
        self.assert_active_pair("0.4.0")

    def test_pre_adr_0022_signatures_and_sleigh_specs_dirs_are_kept_then_retired(self) -> None:
        # Archives before ADR 0022 shipped share/fission/signatures and
        # share/fission/sleigh-specs; installing one still stages them, and
        # upgrading to an archive without them leaves no dangling link behind.
        legacy = ("signatures", "sleigh-specs")
        old = build_release_archive(self.fixtures, "0.3.0", extra_dirs=legacy)
        new = build_release_archive(self.fixtures, "0.4.0")
        share = self.prefix / "share" / "fission"

        self.run_install("--archive", str(old))
        self.assert_active_pair("0.3.0")
        for d in legacy:
            self.assertEqual((share / d / "version.txt").read_text(encoding="utf-8").strip(), "0.3.0", d)

        self.run_install("--archive", str(new))
        self.assert_active_pair("0.4.0")
        for d in legacy:
            self.assertFalse((share / d).exists() or (share / d).is_symlink(), d)

        self.run_install("--rollback")
        self.assert_active_pair("0.3.0")
        for d in legacy:
            self.assertTrue((share / d / "version.txt").is_file(), d)

    def assert_single_binary_active(self, expected_version: str) -> None:
        status = self.query_cli_status()
        self.assertEqual(status["build"]["version"], expected_version)
        self.assertEqual(status["resource_manifest"]["state"], "embedded")
        share = self.prefix / "share" / "fission"
        self.assertFalse(share.exists() or share.is_symlink(), "a single-binary release left share/fission")

    def test_single_binary_release_installs_without_share(self) -> None:
        # ADR 0022: the archive is the binary and its paperwork.
        v8 = build_release_archive(self.fixtures, "0.8.0", single_binary=True)
        self.run_install("--archive", str(v8), "--require-checksum")
        self.assert_single_binary_active("0.8.0")
        self.assertFalse((self.prefix / "share").exists(), "an empty share/ was created")
        gen = (self.prefix / "lib" / "fission" / "current").resolve()
        self.assertTrue((gen / "bin" / "fission_cli").is_file())
        self.assertFalse((gen / "share").exists())

    def test_upgrade_from_a_bundle_release_retires_share_and_rollback_restores_it(self) -> None:
        legacy = ("signatures", "sleigh-specs")
        old = build_release_archive(self.fixtures, "0.7.0", extra_dirs=legacy)
        new = build_release_archive(self.fixtures, "0.8.0", single_binary=True)
        share = self.prefix / "share" / "fission"

        self.run_install("--archive", str(old))
        self.assert_active_pair("0.7.0")
        self.run_install("--archive", str(new))
        self.assert_single_binary_active("0.8.0")

        # The previous generation is the bundle release; rolling back brings
        # its share/fission links back, and rolling forward removes them again.
        self.run_install("--rollback")
        self.assert_active_pair("0.7.0")
        for d in legacy:
            self.assertTrue((share / d / "version.txt").is_file(), d)
        self.run_install("--rollback")
        self.assert_single_binary_active("0.8.0")

    def test_upgrade_keeps_a_users_own_files_in_share(self) -> None:
        old = build_release_archive(self.fixtures, "0.7.0")
        new = build_release_archive(self.fixtures, "0.8.0", single_binary=True)
        share = self.prefix / "share" / "fission"
        self.run_install("--archive", str(old))
        (share / "my_custom.fid").write_text("user-signature-data\n", encoding="utf-8")

        self.run_install("--archive", str(new))
        self.assertEqual((share / "my_custom.fid").read_text(encoding="utf-8"), "user-signature-data\n")
        for item in (*RESOURCE_DIRS, "fission-resources.json"):
            self.assertFalse((share / item).exists() or (share / item).is_symlink(), item)

    def test_a_binary_missing_an_embedded_resource_is_refused(self) -> None:
        good = build_release_archive(self.fixtures, "0.8.0", single_binary=True)
        bad = build_release_archive(
            self.fixtures, "0.9.0", single_binary=True, embedded_damaged=True
        )
        self.run_install("--archive", str(good))
        res = self.run_install("--archive", str(bad), check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("health check", res.stderr)
        self.assert_single_binary_active("0.8.0")

    def test_single_binary_uninstall_leaves_nothing(self) -> None:
        v8 = build_release_archive(self.fixtures, "0.8.0", single_binary=True)
        self.run_install("--archive", str(v8))
        self.run_install("--uninstall")
        self.assertFalse(self.prefix.exists() and any(self.prefix.iterdir()), list(self.prefix.rglob("*")) if self.prefix.exists() else [])

    def test_downgrade_blocked_by_default_and_allowed_explicitly(self) -> None:
        v3 = build_release_archive(self.fixtures, "0.3.0")
        v4 = build_release_archive(self.fixtures, "0.4.0")

        self.run_install("--archive", str(v4))
        self.assert_active_pair("0.4.0")

        res = self.run_install("--archive", str(v3), check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("downgrade", res.stderr.lower())
        self.assert_active_pair("0.4.0")

        self.run_install("--archive", str(v3), "--allow-downgrade")
        self.assert_active_pair("0.3.0")

    def test_injected_failures_preserve_prior_complete_install(self) -> None:
        v3 = build_release_archive(self.fixtures, "0.3.0")
        self.run_install("--archive", str(v3))
        self.assert_active_pair("0.3.0")

        # 1. Missing required checksum when --require-checksum is set.
        v4_nosum = build_release_archive(
            self.fixtures, "0.4.0", filename="nosum-0.4.0.tar.gz", write_sha256=False
        )
        res = self.run_install("--archive", str(v4_nosum), "--require-checksum", check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assert_active_pair("0.3.0")

        # 2. Checksum mismatch.
        bad_sum = self.fixtures / "bad.sha256"
        bad_sum.write_text("0" * 64 + "  nosum-0.4.0.tar.gz\n", encoding="utf-8")
        res = self.run_install(
            "--archive", str(v4_nosum), "--checksum", str(bad_sum), check=False
        )
        self.assertNotEqual(res.returncode, 0)
        self.assert_active_pair("0.3.0")

        # 3. Corrupt / truncated archive.
        corrupt = self.fixtures / "corrupt.tar.gz"
        corrupt.write_bytes(b"not a gzip tar archive")
        res = self.run_install("--archive", str(corrupt), check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assert_active_pair("0.3.0")

        # 4. Path-traversal archive entry (`..`).
        traversal = self.fixtures / "traversal.tar.gz"
        with tarfile.open(traversal, "w:gz") as tf:
            _add_file_to_tar(tf, "fission-0.4.0/../evil.txt", b"pwned")
        res = self.run_install("--archive", str(traversal), check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse((self.prefix / "evil.txt").exists())
        self.assert_active_pair("0.3.0")

        # 5. Escaping symlink inside archive.
        symlink_tar = self.fixtures / "symlink.tar.gz"
        with tarfile.open(symlink_tar, "w:gz") as tf:
            ti = tarfile.TarInfo(name="fission-0.4.0/bin/fission_cli")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        res = self.run_install("--archive", str(symlink_tar), check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assert_active_pair("0.3.0")

        # 6. Missing resource directory (`ghidra-data`).
        missing_res = build_release_archive(
            self.fixtures,
            "0.4.0",
            filename="missing-res-0.4.0.tar.gz",
            missing_dirs={"ghidra-data"},
        )
        res = self.run_install("--archive", str(missing_res), check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assert_active_pair("0.3.0")

        # 7. Binary vs manifest version mismatch.
        mismatched = build_release_archive(
            self.fixtures,
            "0.4.0",
            filename="mismatch-0.4.0.tar.gz",
            manifest_version="0.9.9",
        )
        res = self.run_install("--archive", str(mismatched), check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assert_active_pair("0.3.0")

        # 8. Failing pre-activation health check.
        bad_pre = build_release_archive(
            self.fixtures,
            "0.4.0",
            filename="bad-pre-0.4.0.tar.gz",
            fail_pre_health=True,
        )
        res = self.run_install("--archive", str(bad_pre), check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assert_active_pair("0.3.0")

        # 9. Failing post-activation health check automatically rolls back to 0.3.0.
        bad_post = build_release_archive(
            self.fixtures,
            "0.4.0",
            filename="bad-post-0.4.0.tar.gz",
            fail_post_health=True,
        )
        res = self.run_install("--archive", str(bad_post), check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("rolled back", res.stderr.lower())
        self.assert_active_pair("0.3.0")

        # 10. Read-only releases directory (copy/commit failure) keeps 0.3.0 runnable.
        v4 = build_release_archive(self.fixtures, "0.4.0")
        releases_dir = self.prefix / "lib" / "fission" / "releases"
        with self.subTest("read-only releases directory"):
            if getattr(os, "geteuid", lambda: None)() == 0:
                self.skipTest("uid 0 can bypass the chmod-based write fault")
            releases_dir.chmod(0o555)
            try:
                res = self.run_install("--archive", str(v4), check=False)
                self.assertNotEqual(res.returncode, 0)
            finally:
                releases_dir.chmod(0o755)
        self.assert_active_pair("0.3.0")
        self.assertEqual(list((self.prefix / "lib" / "fission").glob(".stage.*")), [])

    def test_concurrent_lock_blocks_live_holder_and_reaps_stale_lock(self) -> None:
        v3 = build_release_archive(self.fixtures, "0.3.0")
        v4 = build_release_archive(self.fixtures, "0.4.0")
        self.run_install("--archive", str(v3))

        store = self.prefix / "lib" / "fission"
        lock_dir = store / ".install.lock"
        lock_dir.mkdir()
        # Hold lock with an active child process.
        sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
        try:
            (lock_dir / "pid").write_text(f"{sleeper.pid}\n", encoding="utf-8")
            res = self.run_install(
                "--archive",
                str(v4),
                env_extra={"FISSION_LOCK_TIMEOUT": "0"},
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("lock", res.stderr.lower())
            self.assert_active_pair("0.3.0")
        finally:
            sleeper.terminate()
            sleeper.wait(timeout=5)

        # Now `sleeper.pid` is dead; installer must reap the stale lock and succeed.
        self.run_install("--archive", str(v4), env_extra={"FISSION_LOCK_TIMEOUT": "0"})
        self.assert_active_pair("0.4.0")

    def test_legacy_migration_preserves_custom_user_data_and_uninstall_keeps_user_files(self) -> None:
        # Seed a legacy flat prefix matching pre-transactional install.sh layout.
        (self.prefix / "bin").mkdir(parents=True, exist_ok=True)
        (self.prefix / "bin" / "other_tool").write_text("#!/bin/sh\necho keep\n", encoding="utf-8")
        legacy_bin = self.prefix / "bin" / "fission_cli"
        legacy_bin.write_text(_mock_cli_script("0.3.0"), encoding="utf-8")
        legacy_bin.chmod(0o755)

        share = self.prefix / "share" / "fission"
        # A flat install predates ADR 0022, so it still has signatures/ and
        # sleigh-specs/.
        for d in (*RESOURCE_DIRS, "signatures", "sleigh-specs"):
            d_path = share / d
            d_path.mkdir(parents=True, exist_ok=True)
            (d_path / "version.txt").write_text("0.3.0\n", encoding="utf-8")

        custom_file = share / "my_custom.fid"
        custom_file.write_text("user-signature-data\n", encoding="utf-8")
        custom_dir = share / "user_notes"
        custom_dir.mkdir()
        (custom_dir / "readme.txt").write_text("do not delete\n", encoding="utf-8")

        # Pre-seed an abandoned staging directory to verify cleanup.
        abandoned = self.prefix / "lib" / "fission" / ".stage.999999.abandoned"
        abandoned.mkdir(parents=True, exist_ok=True)
        (abandoned / "junk").write_text("leftover", encoding="utf-8")

        v4 = build_release_archive(self.fixtures, "0.4.0")
        self.run_install("--archive", str(v4))
        self.assert_active_pair("0.4.0")
        self.assertFalse(abandoned.exists())

        # Custom user files preserved untouched.
        self.assertEqual(custom_file.read_text(encoding="utf-8"), "user-signature-data\n")
        self.assertEqual((custom_dir / "readme.txt").read_text(encoding="utf-8"), "do not delete\n")

        # Rollback restores the snapshotted legacy 0.3.0 binary and resources!
        self.run_install("--rollback")
        ver_proc = subprocess.run(
            [str(self.prefix / "bin" / "fission_cli"), "--version"],
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertIn("0.3.0", ver_proc.stdout)
        self.assertEqual(
            (self.prefix / "share" / "fission" / "ghidra-data" / "version.txt")
            .read_text(encoding="utf-8")
            .strip(),
            "0.3.0",
        )

        # Uninstall cleans Fission-managed links/store while keeping custom data & unrelated tools.
        self.run_install("--uninstall")
        self.assertFalse((self.prefix / "bin" / "fission_cli").exists())
        self.assertFalse((self.prefix / "lib" / "fission").exists())
        self.assertTrue((self.prefix / "bin" / "other_tool").is_file())
        self.assertEqual(custom_file.read_text(encoding="utf-8"), "user-signature-data\n")
        self.assertEqual((custom_dir / "readme.txt").read_text(encoding="utf-8"), "do not delete\n")

    def test_repeated_install_and_prune_keep_current_and_previous(self) -> None:
        v3 = build_release_archive(self.fixtures, "0.3.0")
        v4 = build_release_archive(self.fixtures, "0.4.0")
        v5 = build_release_archive(self.fixtures, "0.5.0")

        self.run_install("--archive", str(v3))
        self.run_install("--archive", str(v4))
        self.run_install("--archive", str(v4))  # repeated install of same version
        self.assert_active_pair("0.4.0")

        self.run_install("--archive", str(v5), "--keep", "2")
        self.assert_active_pair("0.5.0")

        releases_dir = self.prefix / "lib" / "fission" / "releases"
        kept_dirs = [p.name for p in releases_dir.iterdir() if p.is_dir()]
        self.assertEqual(len(kept_dirs), 2, f"expected 2 retained generations, got {kept_dirs}")
        self.run_install("--prune", "--keep", "2")
        kept_after_prune = [p.name for p in releases_dir.iterdir() if p.is_dir()]
        self.assertEqual(len(kept_after_prune), 2)


    # --- review findings on 66aa62923 (each reproduced before the fix) -------

    def _generation_version(self, link: str) -> str:
        gen = (self.prefix / "lib" / "fission" / link).resolve()
        text = (gen / ".fission-generation").read_text(encoding="utf-8")
        return next(l.split("=", 1)[1] for l in text.splitlines() if l.startswith("version="))

    def test_user_files_in_share_survive_upgrades_and_prune(self) -> None:
        archives = [build_release_archive(self.fixtures, f"0.{n}.0") for n in (3, 4, 5, 6)]
        self.run_install("--archive", str(archives[0]))

        share = self.prefix / "share" / "fission"
        # share/fission is a real directory; only the managed items are links.
        self.assertFalse(share.is_symlink())
        user_file = share / "my_custom.fid"
        user_file.write_text("user-signature-data\n", encoding="utf-8")
        user_dir = share / "user_notes"
        user_dir.mkdir()
        (user_dir / "readme.txt").write_text("do not delete\n", encoding="utf-8")

        # Three upgrades: the first release directory is pruned along the way.
        for archive in archives[1:]:
            self.run_install("--archive", str(archive), "--keep", "2")
        self.assert_active_pair("0.6.0")
        releases = list((self.prefix / "lib" / "fission" / "releases").iterdir())
        self.assertEqual(len(releases), 2, releases)

        self.assertEqual(user_file.read_text(encoding="utf-8"), "user-signature-data\n")
        self.assertEqual((user_dir / "readme.txt").read_text(encoding="utf-8"), "do not delete\n")

        self.run_install("--uninstall")
        self.assertEqual(user_file.read_text(encoding="utf-8"), "user-signature-data\n")

    def test_whole_directory_share_symlink_is_migrated_with_its_user_files(self) -> None:
        v3 = build_release_archive(self.fixtures, "0.3.0")
        v4 = build_release_archive(self.fixtures, "0.4.0")
        self.run_install("--archive", str(v3))

        # The layout an earlier revision of this installer made: share/fission is
        # one symlink into the active release, and the user kept a file in it.
        share = self.prefix / "share" / "fission"
        for entry in list(share.iterdir()):
            entry.unlink()
        share.rmdir()
        share.symlink_to("../lib/fission/current/share/fission")
        (share / "my_custom.fid").write_text("user-signature-data\n", encoding="utf-8")

        self.run_install("--archive", str(v4))
        self.assert_active_pair("0.4.0")
        self.assertFalse(share.is_symlink())
        self.assertEqual((share / "my_custom.fid").read_text(encoding="utf-8"), "user-signature-data\n")

    def test_failed_fresh_install_leaves_nothing_active(self) -> None:
        bad = build_release_archive(self.fixtures, "0.4.0", fail_post_health=True)
        res = self.run_install("--archive", str(bad), check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("health check failed", res.stderr)

        store = self.prefix / "lib" / "fission"
        self.assertFalse((store / "current").exists() or (store / "current").is_symlink())
        self.assertFalse((self.prefix / "bin" / "fission_cli").exists())
        self.assertFalse((self.prefix / "bin" / "fission_cli").is_symlink())
        share = self.prefix / "share" / "fission"
        for item in (*RESOURCE_DIRS, "fission-resources.json"):
            self.assertFalse((share / item).exists() or (share / item).is_symlink(), item)
        self.assertEqual([p for p in (store / "releases").iterdir()], [])

        # And a good install afterwards works from that clean state.
        good = build_release_archive(self.fixtures, "0.4.0", filename="good.tar.gz")
        self.run_install("--archive", str(good))
        self.assert_active_pair("0.4.0")

    def test_failed_upgrade_keeps_the_real_previous_generation(self) -> None:
        v3 = build_release_archive(self.fixtures, "0.3.0")
        v4 = build_release_archive(self.fixtures, "0.4.0")
        bad = build_release_archive(self.fixtures, "0.5.0", fail_post_health=True)
        self.run_install("--archive", str(v3))
        self.run_install("--archive", str(v4))

        res = self.run_install("--archive", str(bad), check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("rolled back", res.stderr)
        self.assert_active_pair("0.4.0")
        # `previous` still names 0.3.0, not the active 0.4.0 again.
        self.assertEqual(self._generation_version("current"), "0.4.0")
        self.assertEqual(self._generation_version("previous"), "0.3.0")
        self.assertNotEqual(
            (self.prefix / "lib" / "fission" / "current").resolve(),
            (self.prefix / "lib" / "fission" / "previous").resolve(),
        )

        self.run_install("--rollback")
        self.assert_active_pair("0.3.0")

        # The failed attempt must not have caused 0.3.0 to be pruned either.
        v5 = build_release_archive(self.fixtures, "0.5.0", filename="good5.tar.gz")
        self.run_install("--archive", str(v5), "--allow-downgrade")
        self.assert_active_pair("0.5.0")

    def test_sigterm_during_activation_exits_and_restores_the_previous_install(self) -> None:
        v3 = build_release_archive(self.fixtures, "0.3.0")
        v4 = build_release_archive(self.fixtures, "0.4.0")
        self.run_install("--archive", str(v3))

        marker = self.root / "in-activation.marker"
        env = os.environ.copy()
        for name in ("FISSION_ROOT", "FISSION_RESOURCE_ROOT", "FISSION_ARCHIVE", "FISSION_CHECKSUM_FILE"):
            env.pop(name, None)
        env.update(
            FISSION_PREFIX=str(self.prefix),
            FISSION_LOCK_TIMEOUT="1",
            FISSION_TEST_SLOW_MARKER=str(marker),
        )
        proc = subprocess.Popen(
            ["sh", str(INSTALL_SH), "--archive", str(v4)],
            cwd=str(self.root),
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 30
            while not marker.exists():
                self.assertIsNone(proc.poll(), "install exited before activation")
                self.assertLess(time.monotonic(), deadline, "never reached activation")
                time.sleep(0.05)
            proc.send_signal(signal.SIGTERM)
            out, err = proc.communicate(timeout=60)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()

        # A bare `trap cleanup TERM` let the install finish with exit 0.
        self.assertEqual(proc.returncode, 143, f"stdout={out}\nstderr={err}")
        self.assert_active_pair("0.3.0")
        store = self.prefix / "lib" / "fission"
        self.assertFalse((store / ".install.lock").exists(), "lock must be released")
        self.assertEqual(len(list((store / "releases").iterdir())), 1)

    def test_installer_is_shellcheck_clean(self) -> None:
        shellcheck = shutil.which("shellcheck")
        if shellcheck is None:
            self.skipTest("shellcheck not installed")
        proc = subprocess.run(
            [shellcheck, "-s", "sh", str(INSTALL_SH)], text=True, capture_output=True
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_unusable_python3_stub_does_not_break_the_install(self) -> None:
        # macOS without the Xcode command line tools: /usr/bin/python3 exists, so
        # `command -v` finds it, but running it for anything fails. Scripts that
        # the mock CLI runs still work (the stub only refuses -c / stdin use).
        stub_dir = self.root / "stub-bin"
        stub_dir.mkdir()
        stub = stub_dir / "python3"
        stub.write_text(
            "#!/bin/sh\n"
            'case "$1" in -c|-) echo "xcode-select: note: no developer tools were found" >&2; exit 1 ;; esac\n'
            f'exec "{sys.executable}" "$@"\n',
            encoding="utf-8",
        )
        stub.chmod(0o755)
        path = f"{stub_dir}{os.pathsep}{os.environ['PATH']}"

        v3 = build_release_archive(self.fixtures, "0.3.0")
        v4 = build_release_archive(self.fixtures, "0.4.0")
        res = self.run_install("--archive", str(v3), env_extra={"PATH": path})
        self.assertIn("python3 is not usable", res.stderr)
        self.run_install("--archive", str(v4), env_extra={"PATH": path})
        self.assert_active_pair("0.4.0")
        self.run_install("--rollback", env_extra={"PATH": path})
        self.assert_active_pair("0.3.0")


if __name__ == "__main__":
    unittest.main()
