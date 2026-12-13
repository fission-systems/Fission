"""Tests for the per-channel renderers (Homebrew, AUR, Scoop, winget).

The channels' install smokes live in cd.yml; these pin what the rendered
files download and how versions map, which the smokes cannot see (a dry run
installs from local files, not from the release URL).
"""

import json
import re
import tempfile
import unittest
from pathlib import Path

import render_aur_pkgbuild
import render_homebrew_formula
import render_windows_manifests

HERE = Path(__file__).resolve().parent
CD = (HERE.parents[1] / ".github" / "workflows" / "cd.yml").read_text(encoding="utf-8")
ATTACHED = set(re.search(r"targets=\(\n(.*?)\n\s*\)", CD, re.DOTALL).group(1).split())


def checksum_dir(names: list[str]) -> tempfile.TemporaryDirectory:
    tmp = tempfile.TemporaryDirectory()
    for i, name in enumerate(names):
        Path(tmp.name, f"{name}.sha256").write_text(f"{i:064x}  {name}\n", encoding="utf-8")
    return tmp


class AurTests(unittest.TestCase):
    def render(self, tag: str = "v1.2.3", base_url: str | None = None) -> str:
        names = [f"fission-{t}.tar.gz" for t in render_aur_pkgbuild.ARCHES.values()]
        with checksum_dir(names) as tmp:
            shas = {
                arch: render_aur_pkgbuild.read_sha(Path(tmp), target)
                for arch, target in render_aur_pkgbuild.ARCHES.items()
            }
        return render_aur_pkgbuild.render(tag, "o/r", shas, base_url)

    def test_sources_are_release_assets_of_the_tag(self):
        text = self.render()
        urls = re.findall(r"::(https://[^\"]+)\"", text)
        self.assertEqual(len(urls), 2)
        for url in urls:
            self.assertTrue(url.startswith("https://github.com/o/r/releases/download/v1.2.3/"), url)
            self.assertIn(url.rsplit("/", 1)[1], ATTACHED)

    def test_each_arch_gets_its_own_checksum(self):
        text = self.render()
        self.assertIn(f"sha256sums_x86_64=('{0:064x}')", text)
        self.assertIn(f"sha256sums_aarch64=('{1:064x}')", text)

    def test_pkgver_has_only_characters_pacman_allows(self):
        self.assertEqual(render_aur_pkgbuild.pkgver("v1.2.3"), "1.2.3")
        self.assertEqual(render_aur_pkgbuild.pkgver("v1.2.3-rc.1"), "1.2.3rc1")
        self.assertEqual(render_aur_pkgbuild.pkgver("v0.0.0-dryrun"), "0.0.0dryrun")
        with self.assertRaises(SystemExit):
            render_aur_pkgbuild.pkgver("main")

    def test_base_url_only_changes_where_sources_come_from(self):
        published = self.render()
        local = self.render(base_url="file:///dist")
        self.assertIn("::file:///dist/fission-x86_64-unknown-linux-gnu.tar.gz", local)
        strip = lambda t: re.sub(r"::[^\"]+/", "::", t)  # noqa: E731
        self.assertEqual(strip(published), strip(local))

    def test_installs_only_the_binary_and_its_paperwork(self):
        # ADR 0022: the binary carries its resources; no share/fission tree.
        text = self.render()
        self.assertNotIn("share/fission", text)
        self.assertIn('"${pkgdir}/usr/bin/fission_cli"', text)
        self.assertIn('"${dir}/NOTICE" "${dir}/THIRD_PARTY.md"', text)


class HomebrewTests(unittest.TestCase):
    def test_installs_only_the_binary_and_tests_the_embedded_resources(self):
        shas = {key: f"{i:064x}" for i, key in enumerate(render_homebrew_formula.TARGETS)}
        text = render_homebrew_formula.render("v1.2.3", "o/r", shas)
        self.assertNotIn("share/fission", text)
        self.assertIn('bin.install "bin/fission_cli"', text)
        self.assertIn('doc.install "THIRD_PARTY.md"', text)
        self.assertIn('assert_match "embedded:ghidra-data", status', text)



class WindowsManifestTests(unittest.TestCase):
    SHA = "ab" * 32

    def test_scoop_installs_the_release_zip_and_shims_the_cli(self):
        manifest = json.loads(render_windows_manifests.scoop("v1.2.3", "o/r", self.SHA, "https://x/dl"))
        self.assertEqual(manifest["version"], "1.2.3")
        url = manifest["architecture"]["64bit"]["url"]
        self.assertIn(url.rsplit("/", 1)[1], ATTACHED)
        self.assertEqual(manifest["architecture"]["64bit"]["hash"], self.SHA)
        self.assertEqual(manifest["extract_dir"], "fission-x86_64-pc-windows-msvc")
        self.assertEqual(manifest["bin"], "bin\\fission_cli.exe")
        # Scoop's own autoupdate must find the same asset for a later tag.
        auto = manifest["autoupdate"]["architecture"]["64bit"]["url"]
        self.assertEqual(auto, "https://github.com/o/r/releases/download/v$version/" + url.rsplit("/", 1)[1])

    def test_scoop_suggests_the_vc_runtime_the_binary_imports(self):
        # fission_cli.exe imports VCRUNTIME140.dll; Scoop's buckets name the
        # redistributable as a suggestion, not a dependency.
        manifest = json.loads(render_windows_manifests.scoop("v1.2.3", "o/r", self.SHA, "https://x/dl"))
        self.assertEqual(manifest["suggest"], {"vcredist": "extras/vcredist2022"})
        self.assertNotIn("depends", manifest)

    def test_winget_installer_depends_on_the_vc_runtime(self):
        files = render_windows_manifests.winget("v1.2.3", "o/r", self.SHA, "https://x/dl")
        installer = files["FissionSystems.FissionCli.installer.yaml"]
        # Root level (column 0), so it covers every installer entry.
        self.assertIn(
            "\nDependencies:\n"
            "  PackageDependencies:\n"
            "    - PackageIdentifier: Microsoft.VCRedist.2015+.x64\n"
            "Installers:\n",
            installer,
        )
        for name, text in files.items():
            if name != "FissionSystems.FissionCli.installer.yaml":
                self.assertNotIn("Dependencies", text, name)

    def test_winget_manifests_agree_on_identity_and_point_at_the_zip(self):
        files = render_windows_manifests.winget("v1.2.3-rc.1", "o/r", self.SHA, "https://x/dl")
        self.assertEqual(
            sorted(files),
            sorted(f"FissionSystems.FissionCli{s}.yaml" for s in ("", ".installer", ".locale.en-US")),
        )
        for name, text in files.items():
            self.assertIn("PackageIdentifier: FissionSystems.FissionCli\n", text, name)
            self.assertIn("PackageVersion: 1.2.3-rc.1\n", text, name)
            self.assertIn("ManifestVersion: 1.6.0\n", text, name)
        installer = files["FissionSystems.FissionCli.installer.yaml"]
        self.assertIn(f"InstallerSha256: {self.SHA.upper()}\n", installer)
        self.assertIn("InstallerUrl: https://x/dl/fission-x86_64-pc-windows-msvc.zip\n", installer)
        self.assertIn("RelativeFilePath: fission-x86_64-pc-windows-msvc\\bin\\fission_cli.exe\n", installer)

    def test_every_rendered_windows_file_is_attached(self):
        names = {"fission-cli.scoop.json"} | set(
            render_windows_manifests.winget("v1.2.3", "o/r", self.SHA, "https://x/dl")
        )
        self.assertLessEqual(names, ATTACHED)

    def test_a_tag_without_v_is_refused(self):
        with self.assertRaises(SystemExit):
            render_windows_manifests.version_of("1.2.3")

if __name__ == "__main__":
    unittest.main()
