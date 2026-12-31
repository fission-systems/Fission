import json
import os
import random
import re
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

from select_affected_crates import THREE_WAY_MIN_PACKAGES
from split_packages import SECONDS, WITH_CLI, package_part

REPO = Path(__file__).resolve().parents[2]


def manifests():
    for path in [*sorted(REPO.glob("crates/**/Cargo.toml")), REPO / "xtask/Cargo.toml"]:
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
        if "package" in manifest:
            yield manifest


MANIFESTS = {manifest["package"]["name"]: manifest for manifest in manifests()}
WORKSPACE = set(MANIFESTS)


def dependency_tables(manifest):
    for scope in [manifest, *manifest.get("target", {}).values()]:
        for table in ("dependencies", "dev-dependencies", "build-dependencies"):
            yield scope.get(table, {})


def requested_features():
    """(asker, package, feature) for every feature of another workspace package
    that is on when the packages are built with their default features, as the
    split test jobs build them. An opt-in feature (`jit = ["fission-emulator/jit"]`)
    turns on nothing until someone asks for it."""
    asked = set()
    enabled = {(name, "default") for name in WORKSPACE}
    for name, manifest in MANIFESTS.items():
        for table in dependency_tables(manifest):
            for key, spec in table.items():
                if isinstance(spec, dict):
                    asked |= {(name, spec.get("package", key), feature)
                              for feature in spec.get("features", [])}
    enabled |= {(package, feature) for _, package, feature in asked}
    pending = list(enabled)
    while pending:
        name, feature = pending.pop()
        for item in MANIFESTS.get(name, {}).get("features", {}).get(feature, []):
            package, slash, wanted = item.partition("/")
            package = package.rstrip("?") if slash else name
            wanted = wanted or item
            if slash:
                asked.add((name, package, wanted))
            if (package, wanted) not in enabled:
                enabled.add((package, wanted))
                pending.append((package, wanted))
    return {(name, package, feature) for name, package, feature in asked
            if package in WORKSPACE and package != name}


class SplitPackagesTests(unittest.TestCase):
    def parts(self, packages, count=3):
        return [package_part(packages, k, count) for k in range(1, count + 1)]

    def assert_whole(self, packages):
        parts = self.parts(packages)
        self.assertEqual(sorted(p for part in parts for p in part), sorted(packages))
        self.assertTrue(all(parts), parts)
        # Built apart from fission-cli these lose the features it turns on,
        # and with them the tests behind those features.
        self.assertLessEqual(WITH_CLI & set(packages), set(parts[0]))

    def test_every_package_is_in_exactly_one_part(self):
        self.assertGreater(len(WORKSPACE), 30)
        self.assert_whole(WORKSPACE)
        rng = random.Random(0)
        others = sorted(WORKSPACE - {"fission-cli"})
        for _ in range(300):
            size = rng.randint(THREE_WAY_MIN_PACKAGES - 1, len(others))
            self.assert_whole({"fission-cli", *rng.sample(others, size)})

    def test_a_package_without_a_measurement_is_still_tested(self):
        self.assert_whole(WORKSPACE | {"fission-brand-new"})

    def test_the_split_does_not_depend_on_the_input_order(self):
        names = sorted(WORKSPACE)
        self.assertEqual(self.parts(names), self.parts(names[::-1]))

    def test_the_long_suites_run_apart(self):
        parts = self.parts(WORKSPACE)
        home = {name: k for k, part in enumerate(parts) for name in part}
        self.assertEqual(len({home[n] for n in ("fission-cli", "fission-emulator", "fission-sleigh")}), 3)
        load = [sum(SECONDS.get(name, 0) for name in part) for part in parts]
        self.assertLess(max(load), 1.15 * sum(load) / 3)

    def test_an_empty_part_is_an_error(self):
        with self.assertRaises(ValueError):
            package_part({"fission-cli", "fission-dynamic"}, 2, 3)
        with self.assertRaises(ValueError):
            package_part(WORKSPACE, 4, 3)

    def test_measurements_name_workspace_packages(self):
        self.assertLessEqual(set(SECONDS) | WITH_CLI, WORKSPACE)

    def test_packages_that_set_each_others_features_stay_together(self):
        # What a split by package rests on: Cargo unifies features over the
        # packages of one command, so a package whose features another one
        # turns on must be built with it, or its tests change.
        asked = requested_features()
        self.assertIn(("fission-cli", "fission-dynamic", "provider"), asked)
        # Through `default` -> `debugger`, not directly.
        self.assertIn(("fission-cli", "fission-script", "emulator"), asked)
        self.assertNotIn(("fission-cli", "fission-emulator", "jit"), asked)
        apart = {ask for ask in asked if not set(ask[:2]) <= WITH_CLI}
        self.assertEqual(apart, set())


def cargo_packages(result):
    """The packages of the test commands the stub cargo received."""
    return [name for line in result.stdout.splitlines() if line.startswith("ARGS ")
            for name in re.findall(r"-p (\S+)", line)]


class TestCratesPartitionTests(unittest.TestCase):
    def run_script(self, crates, partition, mode="nextest"):
        """The cargo command test_crates.sh runs, from a stub cargo whose
        workspace has a library in every package but xtask."""
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "cargo"
            stub.write_text('#!/bin/sh\n'
                            'if [ "$1" = metadata ]; then cat "$(dirname "$0")/metadata.json"\n'
                            'else echo "ARGS $*"; fi\n')
            stub.chmod(0o755)
            metadata = {"packages": [{"name": name, "targets": [{"kind": ["bin" if name == "xtask" else "lib"]}]}
                                     for name in sorted(WORKSPACE)]}
            (Path(tmp) / "metadata.json").write_text(json.dumps(metadata))
            env = {**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}", "CRATES": ",".join(crates),
                   "PARTITION": partition, "RETRIES": "1", "PROFILE": "debug", "FEATURES": ""}
            return subprocess.run(["bash", str(REPO / "scripts/ci/test_crates.sh"), mode],
                                  env=env, capture_output=True, text=True, check=False)

    def doctested(self, crates, partition):
        result = self.run_script(crates, partition, "doc")
        self.assertEqual(result.returncode, 0, result.stderr)
        return cargo_packages(result)

    def test_a_package_split_runs_each_crates_doctests_exactly_once(self):
        crates = sorted(WORKSPACE)
        ran = []
        for part in (1, 2, 3):
            partition = f"packages:{part}/3"
            doctested = self.doctested(crates, partition)
            # The job's own nextest packages: doctests reuse that build.
            built = cargo_packages(self.run_script(crates, partition))
            self.assertEqual(doctested, [name for name in built if name != "xtask"], partition)
            ran += doctested
        self.assertEqual(sorted(ran), sorted(WORKSPACE - {"xtask"}))
        # The two crates with doctests that run.
        self.assertEqual([ran.count(name) for name in ("fission-core", "fission-presentation")], [1, 1])

    def test_a_count_split_runs_doctests_in_part_one_only(self):
        crates = ["fission-cli", "fission-wasm", "xtask"]
        self.assertEqual(self.doctested(crates, "1/2"), ["fission-cli", "fission-wasm"])
        self.assertEqual(self.doctested(crates, "2/2"), [])
        # One job runs them all.
        self.assertEqual(self.doctested(crates, ""), ["fission-cli", "fission-wasm"])

    def test_a_bad_partition_fails_the_doctests_too(self):
        for crates, partition in ((["fission-cli", "fission-dynamic"], "packages:4/3"),
                                  (["fission-cli", "fission-dynamic"], "package:1/3"),
                                  (["fission-cli"], "packages:2/3")):
            result = self.run_script(crates, partition, "doc")
            self.assertNotEqual(result.returncode, 0, partition)
            self.assertEqual(cargo_packages(result), [], partition)

    def test_the_parts_run_every_package_whole(self):
        crates = sorted(WORKSPACE)
        ran = []
        for part in (1, 2, 3):
            result = self.run_script(crates, f"packages:{part}/3")
            self.assertEqual(result.returncode, 0, result.stderr)
            command = next(line for line in result.stdout.splitlines() if line.startswith("ARGS "))
            ran += re.findall(r"-p (\S+)", command)
            self.assertNotIn("--partition", command)
            self.assertIn("--no-tests=fail", command)
        self.assertEqual(sorted(ran), crates)

    def test_a_count_split_still_runs_every_package_in_each_part(self):
        result = self.run_script(["fission-cli", "fission-wasm"], "2/2")
        self.assertIn("-p fission-cli -p fission-wasm --locked --partition count:2/2 --no-tests=warn", result.stdout)

    def test_a_bad_partition_fails_the_job(self):
        for partition in ("packages:4/3", "packages:x", "package:1/3", "packages:2/3 "):
            result = self.run_script(["fission-cli", "fission-dynamic"], partition)
            self.assertNotEqual(result.returncode, 0, partition)
            self.assertNotIn("ARGS", result.stdout, partition)
        # A part with no package must not pass as an empty run.
        self.assertNotEqual(self.run_script(["fission-cli"], "packages:2/3").returncode, 0)


if __name__ == "__main__":
    unittest.main()
