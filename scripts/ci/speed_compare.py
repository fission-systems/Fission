#!/usr/bin/env python3
"""Compare two CLIs' decompile cost by instructions executed, not seconds.

Wall time on a shared CI runner moves 10-20% between identical runs, more
than most regressions. Instructions executed (valgrind cachegrind, `Ir`)
measure the work itself. Measured on one fixture, eight runs: the first run
is ~3% high (a cold start), the rest within 1.3% of each other. So each binary
is decompiled once to warm up and then RUNS times, and the minimum is kept;
both CLIs run on the same runner in the same job, because library code can
pick different instructions on different CPUs.

Instructions only measure the work if the same work is done every time. On
`aarch64-clang-O0/.../grainex` one commit counted 20.4e9-28.6e9 (3 of 4 runs)
for two reasons:

- Each function has a 30 s wall-clock budget (`--timeout-ms`). Valgrind is
  ~50x slower than native, so a function that takes 0.6 s natively runs out of
  it, is abandoned, and the Ir counts only the work done before that. Which
  functions run out depends on the runner's speed. `--timeout-ms 0` removes the
  budget, and a run in which any function still fails is refused, not compared.
- `RAYON_NUM_THREADS=1` does not make `decomp --all` single-threaded. The batch
  runs one decompile worker per CPU (`resolve_worker_count`), and valgrind runs
  them all on one core; with the budget on, the timed-out workers also held
  their slots and the next functions failed with "quota exhausted".
  `FISSION_RUST_DECOMP_WORKERS=1` gives one worker. With no budget, four
  workers measured 36.5e9 (0.3% spread, 3 runs) and one worker 33.7e9 (0.2%).

The sample is fixed by rule: the first BINARIES stripped FreshBench M1
binaries in sha256 order (freshbench_corpus.py), up to LIMIT function addresses
selected once from the base CLI and reused by both CLIs, with one
decompile worker, no per-function timeout, and static. That bounds the cost: under valgrind one run of 40 functions took
25-76 s, and start-up alone (load, SLEIGH frontend) is ~3.7e9 instructions,
which stays in the count on purpose -- it is paid on every CLI call. Linux only.

Each run has no per-function time limit (`--timeout-ms 0`). The default
limit is 30 s of wall clock, which valgrind's slowdown turns into a cut-off
for functions the native CLI finishes: they were abandoned at a point set by
the runner's speed, and one binary's count moved between 25e9 and 40e9 on the
same commit, with different output each time. Without the limit every run
decompiles the same thing, and the count is the work the native CLI does.

That also makes the runs independent of each other's speed, so default_jobs()
of them run at once (4 on a 4-vCPU runner). Measured on one CLI standing in
for both base and head: the step took ~16 min instead of ~42, and base and
head differed by at most 0.9% on any binary (serial: up to 2.4%).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import freshbench_corpus as corpus

RUNS = 2
BINARIES = 6
LIMIT = 15
THRESHOLD = 0.03
# Peak RSS of one valgrind run was at most 3.05 GB (warm-ups, which compile
# the SLEIGH frontend); a 4-vCPU runner has ~14.3 GiB available.
RUN_MEMORY = 3.5 * 2**30
# Lines of a failed run's stderr kept in the error.
STDERR_LINES = 20


def default_jobs() -> int:
    """Runs at a time: one per CPU, as many as fit in available memory."""
    cpus = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count() or 1
    try:
        with open("/proc/meminfo") as meminfo:
            available = next(int(line.split()[1]) * 1024 for line in meminfo if line.startswith("MemAvailable:"))
    except (OSError, StopIteration, ValueError):
        return 1
    return max(1, min(cpus, int(available // RUN_MEMORY)))


def measurement_env(cache: Path | None = None) -> dict[str, str]:
    env = dict(os.environ, RAYON_NUM_THREADS="1", FISSION_RUST_DECOMP_WORKERS="1",
               FISSION_BENCHMARK_NO_CACHE="1")
    if cache is not None:
        # Keep each CLI's compiled SLEIGH frontends separate.
        env["FISSION_SLEIGH_CACHE_DIR"] = str(cache)
    return env


def decomp_command(cli: Path, binary: Path, resources: Path, selection: list[str]) -> list[str]:
    return [str(cli), "--resource-root", str(resources), "--no-db", "decomp", str(binary),
            *selection, "--timeout-ms", "0", "--json", "--no-header", "--no-warnings"]


def output_addresses(output: bytes, binary: Path) -> tuple[int, ...]:
    require_complete(output, binary)
    records = json.loads(output)
    if not isinstance(records, list) or not records:
        raise RuntimeError(f"{binary.name}: no function rows in decompile sample")
    try:
        addresses = tuple(
            int(record["address"], 16) if isinstance(record["address"], str) else int(record["address"])
            for record in records
        )
    except (KeyError, TypeError, ValueError) as error:
        raise RuntimeError(f"{binary.name}: invalid decompile sample address") from error
    if len(set(addresses)) != len(addresses) or any(address < 0 for address in addresses):
        raise RuntimeError(f"{binary.name}: duplicate or invalid decompile sample addresses")
    return addresses


def sample_addresses(cli: Path, binary: Path, resources: Path, cache: Path | None) -> tuple[int, ...]:
    """Resolve the baseline workload outside the measured runs."""
    result = subprocess.run(
        decomp_command(cli, binary, resources, ["--all", "--limit", str(LIMIT)]),
        capture_output=True, env=measurement_env(cache), check=False, timeout=3600,
    )
    if result.returncode:
        raise RuntimeError(f"{cli} on {binary.name}: cannot determine baseline sample: "
                           + result.stderr.decode("utf-8", "replace")[-2000:])
    return output_addresses(result.stdout, binary)


def paired_tasks(base: tuple, head: tuple) -> tuple[tuple[int, ...], list[tuple]]:
    """A baseline and candidate task share exactly one selected workload."""
    addresses = sample_addresses(*base)
    return addresses, [(*base, addresses), (*head, addresses)]


def instructions(cli: Path, binary: Path, resources: Path, cache: Path | None = None,
                 addresses: tuple[int, ...] | None = None) -> int:
    env = measurement_env(cache)
    with tempfile.TemporaryDirectory() as temp:
        out = Path(temp) / "cachegrind.out"
        decompiled = Path(temp) / "decompiled.json"
        errors = Path(temp) / "stderr.txt"
        selection = ["--all", "--limit", str(LIMIT)]
        if addresses is not None:
            address_file = Path(temp) / "addresses.txt"
            address_file.write_text("".join(f"0x{address:x}\n" for address in addresses))
            selection = ["--addresses-file", str(address_file)]
        with open(decompiled, "wb") as stdout, open(errors, "wb") as stderr:
            result = subprocess.run(
                ["valgrind", "--tool=cachegrind", "--cache-sim=no", f"--cachegrind-out-file={out}",
                 *decomp_command(cli, binary, resources, selection)],
                stdout=stdout, stderr=stderr, env=env, check=False, timeout=3600,
            )
        if result.returncode != 0:
            # The CLI's own error is the only clue to why a run failed; a bare
            # exit status left three red nights with nothing to act on.
            tail = errors.read_bytes().decode("utf-8", "replace").splitlines()[-STDERR_LINES:]
            raise RuntimeError(
                f"{cli} on {binary.name} exited with {result.returncode}:\n" + "\n".join(tail)
            )
        output = decompiled.read_bytes()
        if addresses is None:
            require_complete(output, binary)
        elif set(output_addresses(output, binary)) != set(addresses):
            raise RuntimeError(f"{binary.name}: decompile output does not match the fixed address sample")
        for line in out.read_text().splitlines():
            if line.startswith("summary:"):
                return int(line.split()[1])
    raise RuntimeError(f"no cachegrind summary for {binary}")


def require_complete(output: bytes, binary: Path) -> None:
    """Refuse a run in which a function failed.

    Instructions executed by a run that gave up on some functions (a timeout,
    a worker quota, a crash) count what it did before giving up, which says
    nothing about what the decompiler costs and differs run to run.
    """
    failed = [
        f"{record.get('address', '?')}: {record['error']}"
        for record in json.loads(output)
        if isinstance(record, dict) and record.get("error")
    ]
    if failed:
        raise RuntimeError(
            f"{binary.name}: {len(failed)} function(s) failed, so the instruction count does not "
            f"measure the full sample: " + "; ".join(failed[:3])
        )


def cost(cli: Path, binary: Path, resources: Path, runs: int = RUNS, cache: Path | None = None) -> int:
    return costs([(cli, binary, resources, cache)], runs=runs, jobs=1)[0]


def costs(tasks: list[tuple], runs: int = RUNS, jobs: int = 1) -> list[int]:
    """cost() of each (cli, binary, resources, cache) task, `jobs` valgrind runs at a time.

    A task's measured runs start only after its own warm-up has finished, so
    they find the SLEIGH frontend it compiled; the cache writes by rename, so
    two warm-ups of one CLI and architecture can run side by side.
    """
    pool = ThreadPoolExecutor(max_workers=jobs)
    try:
        warm_ups = {pool.submit(instructions, *task): i for i, task in enumerate(tasks)}
        measured: dict[int, list] = {}
        for warm_up in as_completed(warm_ups):
            warm_up.result()  # discarded; raises if the run failed
            i = warm_ups[warm_up]
            measured[i] = [pool.submit(instructions, *tasks[i]) for _ in range(runs)]
        return [min(run.result() for run in measured[i]) for i in range(len(tasks))]
    finally:
        pool.shutdown(wait=True, cancel_futures=True)


def compare(rows: list[dict], threshold: float = THRESHOLD) -> dict:
    base = sum(r["base"] for r in rows)
    head = sum(r["head"] for r in rows)
    change = (head - base) / base if base else 0.0
    slower = [r["binary"] for r in rows if r["base"] and (r["head"] - r["base"]) / r["base"] >= threshold]
    return {"base": base, "head": head, "change": change, "regressed": change >= threshold,
            "slower_binaries": slower, "rows": rows, "threshold": threshold}


def markdown(report: dict, title: str) -> str:
    lines = [f"### {title}", "",
             f"Total instructions: {report['base']:,} → {report['head']:,} "
             f"(**{report['change']:+.2%}**; flagged at +{report['threshold']:.0%})", "",
             "| binary | functions | base Ir | head Ir | change |", "|---|---|---|---|---|"]
    for r in report["rows"]:
        delta = (r["head"] - r["base"]) / r["base"] if r["base"] else 0.0
        lines.append(f"| `{r['binary']}` | {r['functions']} | {r['base']:,} | {r['head']:,} | {delta:+.2%} |")
    lines += ["", "Instructions executed under valgrind cachegrind, one decompile worker per CLI, no per-function "
              f"time limit, minimum of {RUNS} runs after a warm-up; independent measurements are bounded by CPU "
              "and memory, and identical CLIs differ by up to ~0.9% per binary."]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--base-cli", type=Path, required=True)
    parser.add_argument("--head-cli", type=Path, required=True)
    parser.add_argument("--base-resources", type=Path)
    parser.add_argument("--head-resources", type=Path)
    parser.add_argument("--binaries", type=int, default=BINARIES)
    parser.add_argument("--jobs", type=int, help="valgrind runs at a time (default: default_jobs())")
    parser.add_argument("--title", default="Decompile cost (instructions executed)")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--fail-on-regression", action="store_true")
    args = parser.parse_args()

    head_resources = args.head_resources or corpus.REPO / "utils"
    base_resources = args.base_resources or head_resources
    caches = Path(tempfile.mkdtemp(prefix="speed-sleigh-cache-"))
    entries = sorted(corpus.stripped(corpus.manifest(args.data)), key=lambda e: e["sha256"])[: args.binaries]
    tasks, samples = [], []
    for entry in entries:
        binary = corpus.fetch(entry, args.data)
        addresses, pair = paired_tasks(
            (args.base_cli, binary, base_resources, caches / "base"),
            (args.head_cli, binary, head_resources, caches / "head"),
        )
        tasks.extend(pair)
        samples.append(addresses)
    counts = costs(tasks, jobs=args.jobs or default_jobs())
    rows = []
    for i, entry in enumerate(entries):
        row = {"binary": entry["path"], "functions": len(samples[i]), "base": counts[2 * i], "head": counts[2 * i + 1]}
        rows.append(row)
        print(f"{row['binary']}: {row['base']:,} -> {row['head']:,}", flush=True)
    report = compare(rows)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "speed.json").write_text(json.dumps(report, indent=2) + "\n")
    text = markdown(report, args.title)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            out.write(text)
    if report["regressed"]:
        print(f"::warning title=Decompile cost::{report['change']:+.2%} instructions executed over the sample")
        if args.fail_on_regression:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
