#!/usr/bin/env python3
"""Throwaway experiment: is cachegrind Ir the same when runs execute concurrently?

Runs speed_compare's sample with one CLI standing in for both base and head
(separate SLEIGH caches, as in the real step), through speed_compare.costs(),
and logs every valgrind run: Ir, wall seconds, peak RSS, how many functions
timed out, and a hash of the decompiled code (so equal output can be told
apart from equal work).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import freshbench_corpus as corpus
import speed_compare

LOG: list[dict] = []
LOCK = threading.Lock()


def make_instructions(timeout_ms: int | None):
    def instructions(cli: Path, binary: Path, resources: Path, cache: Path | None = None) -> int:
        env = dict(os.environ, RAYON_NUM_THREADS="1", FISSION_BENCHMARK_NO_CACHE="1")
        if cache is not None:
            env["FISSION_SLEIGH_CACHE_DIR"] = str(cache)
        extra = [] if timeout_ms is None else ["--timeout-ms", str(timeout_ms)]
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "cachegrind.out"
            times = Path(temp) / "time"
            stdout = Path(temp) / "stdout.json"
            started = time.monotonic()
            with open(stdout, "wb") as sink:
                subprocess.run(
                    ["/usr/bin/time", "-f", "%M", "-o", str(times),
                     "valgrind", "--tool=cachegrind", "--cache-sim=no", f"--cachegrind-out-file={out}",
                     str(cli), "--resource-root", str(resources), "--no-db", "decomp", str(binary),
                     "--all", "--limit", str(speed_compare.LIMIT), "--json", "--no-header", "--no-warnings",
                     *extra],
                    stdout=sink, stderr=subprocess.DEVNULL, env=env, check=True, timeout=3600,
                )
            wall = time.monotonic() - started
            ir = next(int(l.split()[1]) for l in out.read_text().splitlines() if l.startswith("summary:"))
            text = stdout.read_text()
            timed_out = text.count("timed out")
            try:
                entries = json.loads(text)
                code = hashlib.sha256(json.dumps(
                    [(e.get("address"), e.get("code"), e.get("fallback_reason")) for e in entries]).encode()).hexdigest()[:12]
            except Exception:  # noqa: BLE001
                code = "unparsed"
            rss_kb = int(times.read_text().split()[-1])
        with LOCK:
            LOG.append({"cli": str(cli), "cache": str(cache), "binary": binary.name, "ir": ir,
                        "wall_s": round(wall, 1), "rss_mb": rss_kb // 1024, "timed_out": timed_out,
                        "code": code, "finished": round(time.monotonic() - T0, 1)})
            print(json.dumps(LOG[-1]), flush=True)
        return ir
    return instructions


T0 = time.monotonic()


def main() -> int:
    global T0
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--jobs", type=int, required=True)
    parser.add_argument("--timeout-ms", type=int)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    speed_compare.instructions = make_instructions(args.timeout_ms)
    caches = Path(tempfile.mkdtemp(prefix="exp-sleigh-cache-"))
    resources = corpus.REPO / "utils"
    entries = sorted(corpus.stripped(corpus.manifest(args.data)), key=lambda e: e["sha256"])[: speed_compare.BINARIES]
    binaries = [corpus.fetch(e, args.data) for e in entries]
    tasks = []
    for binary in binaries:
        tasks.append((args.cli, binary, resources, caches / "base"))
        tasks.append((args.cli, binary, resources, caches / "head"))
    T0 = time.monotonic()
    mins = speed_compare.costs(tasks, jobs=args.jobs)
    elapsed = time.monotonic() - T0
    result = {"jobs": args.jobs, "timeout_ms": args.timeout_ms, "elapsed_s": round(elapsed, 1),
              "cpu": corpus_cpu(), "nproc": os.cpu_count(),
              "mins": [{"binary": t[1].name, "side": Path(t[3]).name, "ir": m} for t, m in zip(tasks, mins)],
              "runs": LOG}
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "experiment.json").write_text(json.dumps(result, indent=1) + "\n")
    print(f"elapsed {elapsed:.0f} s")
    return 0


def corpus_cpu() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return "unknown"


if __name__ == "__main__":
    raise SystemExit(main())
