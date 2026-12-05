#!/usr/bin/env python3
"""Exercise the isolated MCP endpoint with an owned ELF fixture on Linux."""

import argparse
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time


def request(port, message, token=None, **extra_headers):
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        **extra_headers,
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=25)) as connection:
        connection.request("POST", "/mcp", json.dumps(message), headers)
        response = connection.getresponse()
        data = response.read()
        return response.status, data


def rpc(method, params=None):
    message = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        message["params"] = params
    return message


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("elf", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="fission-http-") as scratch:
        directory = Path(scratch)
        root = directory / "input"
        root.mkdir()
        shutil.copyfile(args.elf, root / "sample.elf")
        (root / "link.elf").symlink_to(args.elf.resolve())
        os.mkfifo(root / "not-a-file")
        token_path = directory / "token"
        token = secrets.token_hex(32)
        fd = os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(f"{token}\n")

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = dict(os.environ,
                   FISSION_MCP_HTTP_PORT=str(port),
                   FISSION_MCP_HTTP_ROOT=str(root),
                   FISSION_MCP_HTTP_TOKEN_FILE=str(token_path))
        token_path.chmod(0o644)
        insecure = subprocess.run(
            [args.cli.resolve(), "mcp"], env=env, capture_output=True, timeout=10,
        )
        assert insecure.returncode != 0
        assert b"HTTP token file must be a regular file" in insecure.stderr
        token_path.chmod(0o600)

        with (directory / "server.log").open("w+") as log:
            with subprocess.Popen([args.cli.resolve(), "mcp"], env=env, stderr=log) as process:
                try:
                    wait_for_listener(process, port, log)
                    exercise(port, token, token_path)
                finally:
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            raise
    print("isolated HTTP smoke passed")


def wait_for_listener(process, port, log):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            log.seek(0)
            raise RuntimeError(f"HTTP server exited: {log.read()}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("HTTP server did not start")


def exercise(port, token, token_path):
    assert request(port, rpc("ping"))[0] == 401
    assert request(port, rpc("ping"), "0" * 64)[0] == 401
    for header in ({"Host": "example.invalid"}, {"Origin": "https://example.invalid"}):
        assert request(port, rpc("ping"), token, **header)[0] in (400, 403, 421)
    status, data = request(port, rpc("initialize", {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "smoke", "version": "1"},
    }), token)
    assert status == 200, data
    assert json.loads(data)["result"]["serverInfo"]["name"] == "fission"
    status, data = request(port, rpc("tools/list"), token)
    assert status == 200, data
    assert len(json.loads(data)["result"]["tools"]) == 5

    for path in ("../token", str(token_path), "link.elf", "not-a-file", "missing"):
        status, data = request(port, rpc("tools/call", {
            "name": "info", "arguments": {"binary": path},
        }), token)
        assert status == 200, data
        result = json.loads(data)["result"]
        assert result["isError"], result
        assert "configured input directory" in result["content"][0]["text"], result
    status, data = request(port, rpc("tools/call", {
        "name": "info", "arguments": {"binary": "sample.elf"},
    }), token)
    assert status == 200, data
    result = json.loads(data)["result"]
    assert not result["isError"], result
    assert json.loads(result["content"][0]["text"])["ok"]
    status, data = request(port, rpc("tools/call", {
        "name": "list_functions", "arguments": {"binary": "sample.elf"},
    }), token)
    assert status == 200, data
    result = json.loads(data)["result"]
    assert not result["isError"], result
    envelope = json.loads(result["content"][0]["text"])
    assert envelope["ok"] and envelope["data"], envelope
    assert request(port, rpc("ping", {"padding": "x" * (1024 * 1024)}), token)[0] == 413


if __name__ == "__main__":
    main()
