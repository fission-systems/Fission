"""What the gate lists take from crate sources and manifests.

The skips and mappings in this directory hold only while the crates say what
they assume. A Rust-only change can break that and does not run Script Checks,
so ci.yml's "Detect changes" job runs this file on every change.
"""

import os
import re
import tomllib
import unittest
from pathlib import Path

from change_plan import NOT_BUILD, SENTRY, SHARED
from gate_registry import GATES
from select_affected_crates import affected_packages

REPO = Path(__file__).resolve().parents[2]


def rust_sources():
    return [*REPO.glob("crates/*/**/*.rs"), *REPO.glob("xtask/**/*.rs")]


def names_file(entry):
    """A string literal that ends at this `NOT_BUILD` entry, under any prefix."""
    tail = re.escape(entry.rstrip("/")) + (r'(?:/[^"\n]*)?' if entry.endswith("/") else "")
    return re.compile(r'"(?:[^"\n]*/)?' + tail + '"')


def compiled_in_from_outside():
    """(repository path, crate) for each file outside `crates/` a crate compiles in.

    `include_str!` and `include_bytes!` are how a crate compiles a file in.
    Markdown is documentation to the gates.
    """
    reach = re.compile(r'include(?:_str|_bytes)?!\(\s*"([^"]+)"')
    found = set()
    for source in rust_sources():
        parts = source.relative_to(REPO).parts
        owner = parts[1] if parts[0] == "crates" else parts[0]
        targets = reach.findall(source.read_text(errors="replace"))
        paths = [Path(os.path.normpath(source.parent / t)).relative_to(REPO).as_posix() for t in targets]
        found |= {(path, owner) for path in paths
                  if not path.startswith("crates/") and not path.endswith(".md")}
    return found


class GateInputTests(unittest.TestCase):
    def test_fission_cli_defaults_enable_what_its_selection_replaces(self):
        # `unless_package` and `covered_by` rest on this: with fission-cli in a
        # command, Cargo builds these features anyway.
        manifest = tomllib.loads((REPO / "crates/fission-cli/Cargo.toml").read_text())
        enabled, pending = set(), ["default"]
        while pending:
            feature = pending.pop()
            if feature not in enabled:
                enabled.add(feature)
                pending += manifest["features"].get(feature, [])
        self.assertLessEqual({"debugger", "dep:fission-dynamic", "dep:fission-debug-native",
                              "fission-script/emulator"}, enabled)
        self.assertIn("interactive_runtime", manifest["dependencies"]["fission-dynamic"]["features"])
        self.assertEqual({gate.flag for gate in GATES if gate.unless_package == "fission-cli"},
                         {"run_interactive_runtime_tests", "run_script_emulator_tests"})
        # The debugger job asks for nothing more than that.
        workflow = (REPO / ".github/workflows/ci.yml").read_text()
        job = workflow.split("\n  test-linux-debugger:\n", 1)[1].split("\n  cli-smoke-linux:\n", 1)[0]
        covered = next(gate.covered_by for gate in GATES if gate.flag == "run_debugger_tests")
        self.assertIn('crates: "fission-dynamic,fission-debug-native,fission-cli"', job)
        self.assertEqual(set(covered), {"fission-dynamic", "fission-debug-native", "fission-cli"})
        self.assertIn('features: "fission-dynamic/interactive_runtime,fission-cli/debugger"', job)

    def test_every_sentry_cfg_file_is_a_sentry_input(self):
        files = [*REPO.glob("crates/**/*.rs"), *REPO.glob("crates/**/Cargo.toml"), REPO / "Cargo.toml"]
        self.assertGreater(len(files), 500)
        found = sorted(f.relative_to(REPO).as_posix() for f in files
                       if 'feature = "sentry"' in f.read_text(errors="replace"))
        self.assertIn("crates/fission-cli/src/lib.rs", found)
        self.assertEqual([path for path in found if not path.startswith(SENTRY)], [])
        # An entry that matches nothing is a renamed file nobody noticed.
        for prefix in set(SENTRY) - SHARED:
            self.assertTrue(list(REPO.glob(prefix + "*")), prefix)

    def test_every_compiled_in_file_outside_crates_selects_its_reader(self):
        metadata = {"packages": [
            {"name": f.parent.name, "manifest_path": str(f), "dependencies": []}
            for f in [*REPO.glob("crates/*/Cargo.toml"), REPO / "xtask/Cargo.toml"]
        ]}
        found = compiled_in_from_outside()
        self.assertIn(("NOTICE", "fission-cli"), found)
        self.assertIn(("fission.toml", "fission-core"), found)
        for path, owner in sorted(found):
            self.assertIn(owner, affected_packages([path], metadata, REPO), path)

    def test_no_source_names_a_file_listed_as_not_built(self):
        # A test can read a repository file at run time (skill_cli.rs's
        # `repo_file`), which the include! scan above does not see. A crate that
        # names such a file moves it from NOT_BUILD to TEST_INPUTS.
        self.assertTrue(names_file("CITATION.cff").search('repo_file("CITATION.cff")'))
        self.assertTrue(names_file("packaging/nix/").search('concat!(dir, "/../../packaging/nix/x.nix")'))
        self.assertFalse(names_file("install.sh").search('"uninstall.sh"'))
        patterns = {entry: names_file(entry) for entry in NOT_BUILD}
        found = set()
        for source in rust_sources():
            text = source.read_text(errors="replace")
            found |= {(source.relative_to(REPO).as_posix(), entry)
                      for entry, pattern in patterns.items() if pattern.search(text)}
        # These write a .gitignore of their own into a temporary repository.
        self.assertEqual(found, {(f"xtask/src/{name}.rs", ".gitignore")
                                 for name in ("cleanup", "preflight", "remote")})


if __name__ == "__main__":
    unittest.main()
