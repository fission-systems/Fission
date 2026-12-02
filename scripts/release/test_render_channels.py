"""Tests for the per-channel renderers (AUR, and the package asset names).

The channels' install smokes live in cd.yml; these pin what the rendered
files download and how versions map, which the smokes cannot see (a dry run
installs from local files, not from the release URL).
"""

import re
import tempfile
import unittest
from pathlib import Path

import render_aur_pkgbuild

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


if __name__ == "__main__":
    unittest.main()
