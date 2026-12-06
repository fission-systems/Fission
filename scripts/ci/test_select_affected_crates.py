import unittest
from pathlib import Path

from select_affected_crates import CORE_FALLBACK, PARTITION_MIN_PACKAGES, affected_packages, test_partitions

ROOT = Path("/repo")


def package(name, directory, deps=()):
    return {
        "name": name,
        "manifest_path": str(ROOT / directory / "Cargo.toml"),
        "dependencies": [{"name": dep} for dep in deps],
    }


# leaf <- mid <- top, plus an unrelated crate and the core fallback set.
METADATA = {
    "packages": [
        package("leaf", "crates/leaf"),
        package("mid", "crates/mid", ["leaf"]),
        package("top", "crates/top", ["mid"]),
        package("alone", "crates/alone"),
        package("xtask", "xtask"),
        package("fission-sleigh-specs", "crates/fission-sleigh/specs"),
        package("fission-sleigh", "crates/fission-sleigh", ["fission-sleigh-specs"]),
        package("fission-slacomp", "crates/fission-slacomp"),
        *(package(name, f"crates/{name}") for name in sorted(CORE_FALLBACK)),
    ]
}


def select(*paths):
    return affected_packages(list(paths), METADATA, ROOT)


class AffectedPackagesTests(unittest.TestCase):
    def test_a_crate_change_selects_its_reverse_dependents(self):
        self.assertEqual(select("crates/leaf/src/lib.rs"), {"leaf", "mid", "top"})
        # Positive control for the closure: the top crate has no dependents.
        self.assertEqual(select("crates/top/src/lib.rs"), {"top"})

    def test_a_top_level_member_is_its_own_owner(self):
        self.assertEqual(select("xtask/src/main.rs"), {"xtask"})

    def test_workspace_files_select_every_package(self):
        everything = {p["name"] for p in METADATA["packages"]}
        self.assertEqual(select("Cargo.lock"), everything)
        self.assertEqual(select(".cargo/config.toml"), everything)
        self.assertEqual(select("crates/new-crate/src/lib.rs"), everything)

    def test_ci_steps_preflight_mirrors_select_xtask(self):
        for path in (".github/workflows/reusable-run-tests.yml", ".github/workflows/ci.yml",
                     "scripts/ci/test_crates.sh"):
            self.assertEqual(select(path), CORE_FALLBACK | {"xtask"}, path)
        self.assertEqual(select("crates/leaf/src/lib.rs", "scripts/ci/x.py"), {"leaf", "mid", "top", "xtask"})
        self.assertEqual(select(".github/workflows/fuzz.yml"), CORE_FALLBACK)

    def test_a_spec_change_selects_its_dependents_and_the_compiler_parity_test(self):
        self.assertEqual(
            select("crates/fission-sleigh/specs/languages/x86/ia.sinc"),
            {"fission-sleigh-specs", "fission-sleigh", "fission-slacomp"},
        )
        # The specs crate's own code is owned by it, not by fission-sleigh.
        self.assertEqual(
            select("crates/fission-sleigh/specs/src/lib.rs"),
            {"fission-sleigh-specs", "fission-sleigh", "fission-slacomp"},
        )
        self.assertEqual(select("crates/fission-sleigh/src/lib.rs"), {"fission-sleigh"})

    def test_non_rust_paths_fall_back_to_the_core_floor(self):
        self.assertEqual(select("docs/x.md", "wiki/y.md"), CORE_FALLBACK)

    def test_only_large_cli_sets_split_their_tests(self):
        others = {f"crate-{n}" for n in range(PARTITION_MIN_PACKAGES - 1)}
        self.assertEqual(test_partitions(others | {"fission-cli"}), 2)
        self.assertEqual(test_partitions(set(list(others)[:-1]) | {"fission-cli"}), 1)
        self.assertEqual(test_partitions(others | {"fission-pcode"}), 1)
        self.assertEqual(test_partitions({"fission-cli"}), 1)


if __name__ == "__main__":
    unittest.main()
