"""Tests for build_mcpb.py: the MCP bundle and its registry entry.

cd.yml builds the real bundle from the release binaries (and so runs the real
`fission_cli mcp`); these pin what the files say, with a stand-in server.
"""

import json
import re
import stat
import sys
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

import build_mcpb

HERE = Path(__file__).resolve().parent
CD = (HERE.parents[1] / ".github" / "workflows" / "cd.yml").read_text(encoding="utf-8")
ATTACHED = set(re.search(r"targets=\(\n(.*?)\n\s*\)", CD, re.DOTALL).group(1).split())

FAKE_SERVER = textwrap.dedent(
    """\
    #!{python}
    import json, sys
    if sys.argv[1:] != ["mcp"]:
        sys.exit(2)
    for line in sys.stdin:
        msg = json.loads(line)
        if msg.get("method") == "initialize":
            out = {{"protocolVersion": "2025-06-18", "capabilities": {{"tools": {{}}}},
                   "serverInfo": {{"name": "fission", "version": "0"}}}}
        elif msg.get("method") == "tools/list":
            out = {{"tools": {tools}}}
        else:
            continue
        print(json.dumps({{"jsonrpc": "2.0", "id": msg["id"], "result": out}}), flush=True)
    """
)


def fake_server(directory: Path, tools: list) -> Path:
    path = directory / "fission_cli"
    path.write_text(FAKE_SERVER.format(python=sys.executable, tools=repr(tools)), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


TOOLS = [{"name": "info", "description": "Binary info"},
         {"name": "decompile", "description": "Decompile"}]


class BundleTests(unittest.TestCase):
    def build(self, tools=TOOLS, tag="v1.2.3"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        server = fake_server(d, tools)
        for name in ("linux_bin", "win.exe", "icon.png", "LICENSE"):
            (d / name).write_bytes(name.encode())
        out = d / build_mcpb.ASSET
        argv = ["bundle", tag, "--darwin", str(server), "--linux", str(d / "linux_bin"),
                "--win32", str(d / "win.exe"), "--icon", str(d / "icon.png"),
                "--license", str(d / "LICENSE"), "--out", str(out)]
        build_mcpb.main(argv)
        return out

    def test_manifest_declares_the_tools_the_server_lists(self):
        with zipfile.ZipFile(self.build()) as z:
            manifest = json.loads(z.read("manifest.json"))
        self.assertEqual([t["name"] for t in manifest["tools"]], ["info", "decompile"])
        self.assertEqual(manifest["version"], "1.2.3")
        self.assertEqual(manifest["server"]["type"], "binary")
        self.assertEqual(manifest["server"]["mcp_config"]["args"], ["mcp"])

    def test_every_platform_command_is_a_file_in_the_bundle(self):
        with zipfile.ZipFile(self.build()) as z:
            names = set(z.namelist())
            config = json.loads(z.read("manifest.json"))["server"]["mcp_config"]
        commands = [config["command"]] + [o["command"] for o in config["platform_overrides"].values()]
        self.assertEqual(set(config["platform_overrides"]), {"darwin", "win32"})
        for command in commands:
            self.assertTrue(command.startswith("${__dirname}/"), command)
            self.assertIn(command.removeprefix("${__dirname}/"), names)
        self.assertIn("icon.png", names)

    def test_binaries_are_executable_and_the_bytes_are_reproducible(self):
        first = self.build()
        with zipfile.ZipFile(first) as z:
            for info in z.infolist():
                mode = info.external_attr >> 16
                self.assertEqual(bool(mode & 0o111), info.filename.startswith("server/"), info.filename)
        again = self.build()  # same input bytes in a fresh directory
        self.assertEqual(build_mcpb.sha256(first), build_mcpb.sha256(again))

    def test_a_server_without_tools_fails_the_build(self):
        with self.assertRaises(SystemExit):
            self.build(tools=[])

    def test_the_output_name_is_the_attached_asset(self):
        self.assertIn(build_mcpb.ASSET, ATTACHED)
        self.assertIn("mcp", build_mcpb.ASSET)  # the registry requires it in the URL


class ServerJsonTests(unittest.TestCase):
    def test_entry_points_at_the_release_asset_with_its_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp, build_mcpb.ASSET)
            bundle.write_bytes(b"bundle")
            entry = build_mcpb.server_json("v1.2.3", bundle, "o/r")
            digest = build_mcpb.sha256(bundle)
        self.assertEqual(entry["name"], "io.github.fission-systems/fission")
        self.assertEqual(entry["version"], "1.2.3")
        (package,) = entry["packages"]
        self.assertEqual(package["registryType"], "mcpb")
        self.assertEqual(package["identifier"],
                         f"https://github.com/o/r/releases/download/v1.2.3/{build_mcpb.ASSET}")
        self.assertEqual(package["fileSha256"], digest)
        self.assertEqual(package["transport"], {"type": "stdio"})

    def test_description_fits_the_registry_limit(self):
        self.assertLessEqual(len(build_mcpb.SHORT), 100)

    def test_only_release_tags_are_accepted(self):
        self.assertEqual(build_mcpb.version_of("v0.8.0-rc.1"), "0.8.0-rc.1")
        for bad in ("0.8.0", "main", "v0.8"):
            with self.assertRaises(SystemExit):
                build_mcpb.version_of(bad)


if __name__ == "__main__":
    unittest.main()
