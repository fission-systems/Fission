"""Checks that hardware measurements reject incomplete and changed outputs."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

RUNNER = Path(__file__).with_name("hardware_profile.py")


@unittest.skipUnless(
    hasattr(os, "wait4"), "requires Unix per-process resource accounting"
)
class HardwareProfileTests(unittest.TestCase):
    def invoke(self, mode):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        binary = root / "input.bin"
        binary.write_bytes(b"fixture")
        addresses = root / "addresses.txt"
        addresses.write_text("0x10\n")
        cli = root / "cli"
        cli.write_text(
            f"#!{sys.executable}\n"
            + """import os,json
worker = os.environ.get('RAYON_NUM_THREADS')
mode = """
            + repr(mode)
            + """
code = 'changed' if mode == 'changed' and worker == '4' else 'same'
rows = [] if mode == 'missing' and worker == '4' else [{'address':'0x10','code':code,'decomp_sec':int(worker or 1)}]
print('[log] before JSON')
print(json.dumps(rows))
"""
        )
        cli.chmod(0o755)
        manifest = root / "manifest.json"
        manifest.write_text(
            json.dumps(
                [
                    {
                        "cell": "example",
                        "binary": str(binary),
                        "addresses": [16],
                        "addresses_file": str(addresses),
                        "stripped_sha256": hashlib.sha256(
                            binary.read_bytes()
                        ).hexdigest(),
                    }
                ]
            )
        )
        command = [
            sys.executable,
            str(RUNNER),
            "--cli",
            str(cli),
            "--resource-root",
            str(root),
            "--inputs",
            str(manifest),
            "--output",
            str(root / "results"),
            "--configs",
            "auto:auto,4:4",
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        data = json.loads((root / "results/measurements.json").read_text())
        return result, data, command

    def test_timing_changes_and_leading_logs_preserve_parity(self):
        result, data, command = self.invoke("same")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(data["runs"]), 2)
        self.assertTrue(all(row["parity"] for row in data["runs"]))
        repeated = subprocess.run(command, capture_output=True, text=True, timeout=15)
        self.assertNotEqual(repeated.returncode, 0)
        self.assertIn("fresh directory", repeated.stderr)

    def test_changed_code_is_retained_and_rejected(self):
        result, data, _ = self.invoke("changed")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(data["runs"][0]["parity"])
        self.assertFalse(data["runs"][1]["parity"])

    def test_reference_output_is_checked(self):
        result, data, command = self.invoke("same")
        self.assertEqual(result.returncode, 0, result.stderr)
        output_index = command.index("--output") + 1
        previous_output = Path(command[output_index])
        reference = previous_output / "measurements.json"
        command[output_index] = str(previous_output.with_name("reference-check"))
        command += ["--reference", str(reference)]
        checked = subprocess.run(command, capture_output=True, text=True, timeout=15)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        for row in data["runs"]:
            row["output_sha256"] = "0" * 64
        reference.write_text(json.dumps(data))
        command[output_index] = str(previous_output.with_name("wrong-reference"))
        checked = subprocess.run(command, capture_output=True, text=True, timeout=15)
        self.assertNotEqual(checked.returncode, 0)

    def test_missing_function_is_rejected(self):
        result, data, _ = self.invoke("missing")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("returned addresses", data["runs"][1]["validation_error"])


if __name__ == "__main__":
    unittest.main()
