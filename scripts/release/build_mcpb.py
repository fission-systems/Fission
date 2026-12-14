#!/usr/bin/env python3
"""Build the MCP bundle (`fission-mcp.mcpb`) and its MCP Registry entry.

    build_mcpb.py bundle <tag> --darwin BIN --linux BIN --win32 BIN.exe
                         --icon PNG --license FILE --out fission-mcp.mcpb
    build_mcpb.py server-json <tag> <fission-mcp.mcpb> [--repo owner/name]

An MCPB file is a zip with a `manifest.json` (spec:
https://github.com/modelcontextprotocol/mcpb/blob/main/MANIFEST.md). Claude
Desktop and other MCPB clients install it in one step, and the official MCP
Registry (registry.modelcontextprotocol.io) lists a Rust server through one
attached to a GitHub release. This bundle runs `fission_cli mcp` from the
release binaries: one per platform key MCPB clients know (darwin, linux,
win32). The darwin one is a universal binary (arm64 and x86_64, joined with
`lipo` before this script runs); linux is x86_64 only, because MCPB selects
by OS and not by CPU.

`bundle` asks the darwin binary for its tools (`initialize`, then
`tools/list`) and declares exactly those in the manifest, so the declared
list cannot drift from the server. That call is also the bundle's smoke: a
binary that cannot serve MCP fails the build.

`server-json` prints the registry entry for the bundle attached to <tag>.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

SERVER_NAME = "io.github.fission-systems/fission"
ASSET = "fission-mcp.mcpb"
SCHEMA = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
# The registry caps `description` at 100 characters.
SHORT = "Binary analysis for ELF, PE and Mach-O: disassemble, decompile to C, emulate, and verify by running."
LONG = (
    "Fission is an open-source binary analysis toolkit written in Rust, with a "
    "decompiler to C. This extension runs "
    "`fission_cli mcp`, which gives an agent the CLI's production commands as "
    "tools: info, list_functions, decompile, xrefs, verify, disassemble, strings, "
    "search and more, plus call, sandbox and fuzz, which run guest code only in "
    "Fission's own emulator (verify compares the original machine code with the "
    "decompiled function on the same inputs); nothing runs natively, and patch "
    "writes only a new file. "
    "The binary is analysed on your machine and never uploaded."
)
# Fixed zip timestamps: the same inputs give the same bytes.
EPOCH = (1980, 1, 1, 0, 0, 0)
TAG_RE = re.compile(r"^v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$")


def version_of(tag: str) -> str:
    match = TAG_RE.match(tag)
    if not match:
        raise SystemExit(f"not a release tag: {tag!r}")
    return match.group(1)


def list_tools(binary: str, timeout: float = 120) -> list[dict]:
    """Run `<binary> mcp`, initialize it and return its `tools/list` result."""
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "build_mcpb", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    stdin = "".join(json.dumps(r) + "\n" for r in requests)
    done = subprocess.run([binary, "mcp"], input=stdin, capture_output=True,
                          text=True, timeout=timeout, check=False)
    replies = {}
    for line in done.stdout.splitlines():
        line = line.strip()
        if line:
            message = json.loads(line)
            replies[message.get("id")] = message
    if 1 not in replies or "result" not in replies[1]:
        raise SystemExit(f"{binary} mcp: no initialize result (exit {done.returncode}): "
                         f"{done.stderr.strip()[-400:]}")
    tools = replies.get(2, {}).get("result", {}).get("tools")
    if not tools or not all(isinstance(t.get("name"), str) for t in tools):
        raise SystemExit(f"{binary} mcp: no tools in tools/list: {replies.get(2)}")
    return tools


def manifest(tag: str, tools: list[dict], repo: str) -> dict:
    command = "${__dirname}/server/linux/fission_cli"
    return {
        "manifest_version": "0.3",
        "name": "fission",
        "display_name": "Fission",
        "version": version_of(tag),
        "description": SHORT,
        "long_description": LONG,
        "author": {"name": "Fission Systems", "url": "https://fission-systems.dev"},
        "repository": {"type": "git", "url": f"https://github.com/{repo}"},
        "homepage": "https://fission-systems.dev",
        "documentation": "https://docs.fission-systems.dev",
        "support": f"https://github.com/{repo}/issues",
        "icon": "icon.png",
        "license": "Apache-2.0",
        "keywords": ["decompiler", "reverse-engineering", "binary-analysis",
                     "elf", "pe", "mach-o"],
        "server": {
            "type": "binary",
            "entry_point": "server/linux/fission_cli",
            "mcp_config": {
                "command": command,
                "args": ["mcp"],
                "env": {},
                "platform_overrides": {
                    "darwin": {"command": "${__dirname}/server/darwin/fission_cli"},
                    "win32": {"command": "${__dirname}/server/win32/fission_cli.exe"},
                },
            },
        },
        "tools": [{"name": t["name"], "description": t.get("description", "")} for t in tools],
        "compatibility": {"platforms": ["darwin", "linux", "win32"]},
    }


def write_bundle(out: Path, files: dict[str, Path], manifest_json: dict) -> None:
    """Zip `files` (archive name -> source) plus manifest.json, deterministically."""
    entries = {"manifest.json": (json.dumps(manifest_json, indent=2) + "\n").encode()}
    for name, source in files.items():
        entries[name] = source.read_bytes()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name in sorted(entries):
            info = zipfile.ZipInfo(name, date_time=EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            executable = name.startswith("server/")
            info.external_attr = ((0o755 if executable else 0o644) | 0o100000) << 16
            info.create_system = 3  # Unix, so the mode above is honoured
            archive.writestr(info, entries[name])


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def server_json(tag: str, bundle: Path, repo: str) -> dict:
    version = version_of(tag)
    return {
        "$schema": SCHEMA,
        "name": SERVER_NAME,
        "title": "Fission",
        "description": SHORT,
        "repository": {"url": f"https://github.com/{repo}", "source": "github"},
        "websiteUrl": "https://fission-systems.dev",
        "version": version,
        "packages": [{
            "registryType": "mcpb",
            "identifier": f"https://github.com/{repo}/releases/download/{tag}/{ASSET}",
            "version": version,
            "fileSha256": sha256(bundle),
            "transport": {"type": "stdio"},
        }],
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("bundle")
    b.add_argument("tag")
    for key in ("darwin", "linux", "win32", "icon", "license", "out"):
        b.add_argument(f"--{key}", required=True, type=Path)
    b.add_argument("--repo", default="fission-systems/Fission")
    s = sub.add_parser("server-json")
    s.add_argument("tag")
    s.add_argument("bundle", type=Path)
    s.add_argument("--repo", default="fission-systems/Fission")
    args = parser.parse_args(argv)

    if args.command == "bundle":
        if args.out.name != ASSET:
            raise SystemExit(f"--out must be named {ASSET} (the registry needs 'mcp' in the URL)")
        tools = list_tools(str(args.darwin))
        write_bundle(args.out, {
            "server/darwin/fission_cli": args.darwin,
            "server/linux/fission_cli": args.linux,
            "server/win32/fission_cli.exe": args.win32,
            "icon.png": args.icon,
            "LICENSE": args.license,
        }, manifest(args.tag, tools, args.repo))
        print(f"{args.out}: {len(tools)} tools ({', '.join(t['name'] for t in tools)})")
    else:
        print(json.dumps(server_json(args.tag, args.bundle, args.repo), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
