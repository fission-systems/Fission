"""The macOS live debugger lane fails when it selects no test, as the other
lanes do with nextest's --no-tests=fail. libtest exits 0 on "running 0 tests".
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/macos/run-live-debugger-tests.sh"
BINARY = "target/debug/deps/compatibility-0"


def stub(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)


@unittest.skipIf(os.name == "nt", "a POSIX shell script")
class LiveDebuggerScriptTests(unittest.TestCase):
    def run_script(self, listing: str) -> subprocess.CompletedProcess:
        """Run the script with a cargo that "builds" a test binary listing
        `listing`, and a signing step that does nothing."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "scripts/macos").mkdir(parents=True)
            shutil.copy(SCRIPT, root / "scripts/macos" / SCRIPT.name)
            stub(root / "scripts/macos/sign-debugger.sh", "")
            stub(root / "bin/cargo", f'echo "  Executable tests/compatibility/main.rs ({BINARY})"\n')
            stub(root / BINARY, f'case "$*" in *--list*) printf \'%b\' \'{listing}\';; esac\n')
            path = f"{root / 'bin'}{os.pathsep}{os.environ['PATH']}"
            return subprocess.run(
                ["sh", str(root / "scripts/macos" / SCRIPT.name)],
                env={**os.environ, "PATH": path},
                capture_output=True,
                text=True,
                check=False,
            )

    def test_a_run_that_selects_no_test_fails(self):
        result = self.run_script("0 tests, 0 benchmarks\\n")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("no live debugger test", result.stderr)

    def test_a_run_that_selects_tests_succeeds(self):
        result = self.run_script("macos_live::attach: test\\n\\n1 test, 0 benchmarks\\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
