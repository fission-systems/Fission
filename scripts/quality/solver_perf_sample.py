#!/usr/bin/env python3
"""Sample official SMT-LIB archives without extracting untrusted paths.

Stratify by logic, declared status (or SMT-COMP BenchExec metadata), and byte
size (<4 KiB, 4..64 KiB). Select lowest SHA-256 of source member name in each
stratum. A gzip prefix is explicitly incomplete; only intact members count.
"""
import argparse
import collections
import gzip
import hashlib
import json
import re
import subprocess
import tarfile
from pathlib import Path


def sample(archive, out, per_stratum, prefix):
    zstd = None
    if archive.suffix == ".zst":
        zstd = subprocess.Popen(["zstd", "-dc", str(archive)], stdout=subprocess.PIPE)
        stream = zstd.stdout
    else:
        stream = gzip.open(archive)
    metadata = {}
    groups = collections.defaultdict(list)
    # Competition metadata may occur after its SMT2 file. Keep the bounded
    # prefix's eligible members in memory until their status is known.
    members = []
    total = 0
    try:
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for member in tar:
                if not member.isfile():
                    continue
                parts = member.name.split("/")
                if len(parts) < 3:
                    continue
                logic = parts[1]
                if not re.fullmatch(r"[A-Za-z0-9_]+", logic):
                    raise ValueError(f"invalid logic directory: {logic!r}")
                if member.name.endswith(".yml") and prefix and member.size < 65536:
                    content = tar.extractfile(member).read()
                    name = re.search(rb"input_files: ['\"]?([^'\"\n ]+)", content)
                    status = re.search(rb"expected_verdict: (true|false)", content)
                    if name and status:
                        metadata[(logic, name[1].decode())] = "sat" if status[1] == b"true" else "unsat"
                if not member.name.endswith(".smt2"):
                    continue
                total += 1
                if member.size > 65536:
                    continue
                content = tar.extractfile(member).read()
                if len(content) != member.size:
                    raise EOFError("incomplete member")
                status = re.search(rb"\(set-info\s+:status\s+(sat|unsat|unknown)\s*\)", content)
                entry = (logic, member.name, content, status[1].decode() if status else "missing")
                if prefix:
                    members.append(entry)
                else:
                    add(groups, entry, per_stratum)
    except (EOFError, tarfile.ReadError):
        if not prefix:
            raise
    finally:
        stream.close()
        if zstd is not None and zstd.wait() != 0:
            raise RuntimeError("zstd failed")
    for logic, name, data, status in members:
        status = metadata.get((logic, name.rsplit("/", 1)[-1]), status)
        add(groups, (logic, name, data, status), per_stratum)
    manifest = []
    for key, entries in sorted(groups.items()):
        logic, status, _ = key
        for rank, name, content in entries:
            dest = out / logic / (rank[:12] + ".smt2")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
            manifest.append({"file": str(dest.relative_to(out)), "source": name,
                             "sha256": hashlib.sha256(content).hexdigest(),
                             "bytes": len(content), "status": status})
    print(archive.name, "SMT2 headers", total, "selected", len(manifest))
    return manifest


def add(groups, item, count):
    logic, name, data, status = item
    key = logic, status, "small" if len(data) < 4096 else "medium"
    rank = hashlib.sha256(name.encode()).hexdigest()
    groups[key].append((rank, name, data))
    groups[key] = sorted(groups[key], key=lambda row: row[0])[:count]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("archives", type=Path, nargs="+")
    parser.add_argument("--per-stratum", type=int, default=3)
    parser.add_argument("--prefix", action="store_true", help="allow incomplete competition gzip prefix")
    args = parser.parse_args()
    if args.per_stratum < 1:
        parser.error("per-stratum must be positive")
    args.out.mkdir(parents=True, exist_ok=True)
    rows = []
    for archive in args.archives:
        rows.extend(sample(archive, args.out, args.per_stratum, args.prefix))
    (args.out / "manifest.json").write_text(json.dumps(rows, indent=2) + "\n")
