"""Measure isolated CLI processes with per-process CPU/RSS and output parity."""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import signal
import subprocess
import sys
import time

TIME_KEYS = {
    "build_duration_ms",
    "render_duration_ms",
    "structuring_duration_ms",
    "normalize_duration_ms",
    "decomp_sec",
    "postprocess_sec",
    "total_time_ms",
}


def normalize(value):
    if isinstance(value, dict):
        return {k: normalize(v) for k, v in value.items() if k not in TIME_KEYS}
    if isinstance(value, list):
        return [normalize(v) for v in value]
    return value


def measure(command, environment, prefix, timeout):
    with (
        prefix.with_suffix(".stdout.json").open("wb") as stdout,
        prefix.with_suffix(".stderr").open("wb") as stderr,
    ):
        started = time.monotonic()
        process = subprocess.Popen(
            command,
            env=environment,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )
        timed_out = False
        while True:
            pid, status, usage = os.wait4(process.pid, os.WNOHANG)
            if pid:
                process.returncode = os.waitstatus_to_exitcode(status)
                break
            if time.monotonic() - started > timeout:
                timed_out = True
                os.killpg(process.pid, signal.SIGKILL)
                _, status, usage = os.wait4(process.pid, 0)
                process.returncode = os.waitstatus_to_exitcode(status)
                break
            time.sleep(0.01)
        wall = time.monotonic() - started
    return {
        "exit": process.returncode,
        "timeout": timed_out,
        "wall_seconds": wall,
        "cpu_seconds": usage.ru_utime + usage.ru_stime,
        "effective_cpu_cores": (usage.ru_utime + usage.ru_stime) / wall,
        "max_rss_bytes": usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024),
        "minor_faults": usage.ru_minflt,
        "major_faults": usage.ru_majflt,
        "voluntary_context_switches": usage.ru_nvcsw,
        "involuntary_context_switches": usage.ru_nivcsw,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--resource-root", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--reference",
        type=Path,
        help="Previously validated measurements for cross-binary output parity",
    )
    parser.add_argument(
        "--cells", help="Comma-separated manifest cell IDs; default is every entry"
    )
    parser.add_argument("--configs", default="auto:auto,4:4,8:8,14:14")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    cli = args.cli.resolve()
    binary_hash = hashlib.sha256(cli.read_bytes()).hexdigest()
    inputs = json.loads(args.inputs.read_text())
    if args.cells:
        selected = set(args.cells.split(","))
        inputs = [row for row in inputs if row["cell"] in selected]
        if {row["cell"] for row in inputs} != selected:
            parser.error("one or more requested cells are absent from the manifest")
    if not inputs or args.repeat < 1 or args.timeout < 1:
        parser.error("inputs, repeat count and timeout must be nonempty and positive")
    if (out / "measurements.json").exists():
        parser.error("output already contains measurements; choose a fresh directory")
    configs = [tuple(item.split(":")) for item in args.configs.split(",")]
    if any(
        len(pair) != 2
        or any(
            value != "auto" and (not value.isdecimal() or int(value) < 1)
            for value in pair
        )
        for pair in configs
    ):
        parser.error("configs must be RAYON:WORKERS pairs of positive integers or auto")
    rows = []
    reference = {}
    if args.reference:
        for row in json.loads(args.reference.read_text())["runs"]:
            if not row.get("parity") or not row.get("output_sha256"):
                parser.error("reference includes a failed or unverified run")
            digest = row["output_sha256"]
            if reference.setdefault(row["cell"], digest) != digest:
                parser.error("reference has inconsistent function outputs")
        if any(item["cell"] not in reference for item in inputs):
            parser.error("reference does not cover every requested cell")
    for repeat in range(args.repeat):
        for item in inputs:
            source = Path(item["binary"])
            if (
                hashlib.sha256(source.read_bytes()).hexdigest()
                != item["stripped_sha256"]
            ):
                raise SystemExit(f"input hash mismatch: {source}")
            ordered = configs if repeat % 2 == 0 else list(reversed(configs))
            for rayon, workers in ordered:
                tag = f"{item['cell']}-{rayon}-{workers}-{repeat}"
                env = dict(
                    os.environ, FISSION_BENCHMARK_NO_CACHE="1", DECBENCH_NO_CACHE="1"
                )
                for name, value in [
                    ("RAYON_NUM_THREADS", rayon),
                    ("FISSION_RUST_DECOMP_WORKERS", workers),
                ]:
                    env.pop(name, None)
                    if value != "auto":
                        env[name] = value
                command = [
                    str(cli),
                    "--resource-root",
                    str(args.resource_root.resolve()),
                    "decomp",
                    str(source),
                    "--addresses-file",
                    item["addresses_file"],
                    "--json",
                    "--no-db",
                    "--layer",
                    "nir",
                    "--no-header",
                    "--no-warnings",
                    "--timeout-ms",
                    "30000",
                ]
                result = measure(command, env, out / tag, args.timeout)
                result.update(
                    cell=item["cell"],
                    input_sha256=item["stripped_sha256"],
                    rayon=rayon,
                    workers=workers,
                    repeat=repeat,
                    command=command,
                )
                try:
                    text = (out / tag).with_suffix(".stdout.json").read_text()
                    candidates = [
                        match.start() for match in re.finditer(r"(?m)^[\[{]", text)
                    ]
                    data = None
                    for start in candidates:
                        try:
                            data = json.loads(text[start:])
                            break
                        except ValueError:
                            pass
                    if data is None:
                        raise ValueError("no complete root JSON document")
                    functions = data if isinstance(data, list) else data["functions"]
                    actual = [
                        int(f["address"], 0)
                        if isinstance(f["address"], str)
                        else f["address"]
                        for f in functions
                    ]
                    if (
                        hashlib.sha256(source.read_bytes()).hexdigest()
                        != item["stripped_sha256"]
                    ):
                        raise ValueError("input changed during measurement")
                    result["returned_addresses"] = actual
                    result["function_errors"] = [
                        f.get("error") for f in functions if f.get("error")
                    ]
                    if (
                        result["exit"] != 0
                        or result["timeout"]
                        or result["function_errors"]
                    ):
                        raise ValueError(
                            "CLI failed, timed out, or returned function errors"
                        )
                    if sorted(actual) != sorted(item["addresses"]):
                        raise ValueError(
                            "returned addresses differ from the requested manifest"
                        )
                    canonical = json.dumps(
                        normalize(functions), sort_keys=True, separators=(",", ":")
                    ).encode()
                    digest = hashlib.sha256(canonical).hexdigest()
                    reference.setdefault(item["cell"], digest)
                    result["output_sha256"] = digest
                    result["parity"] = digest == reference[item["cell"]]
                except (KeyError, ValueError, TypeError) as error:
                    result["parity"] = False
                    result["validation_error"] = repr(error)
                rows.append(result)
                (out / "measurements.json").write_text(
                    json.dumps(
                        {"cli": str(cli), "cli_sha256": binary_hash, "runs": rows},
                        indent=2,
                    )
                    + "\n"
                )
                print(tag, json.dumps(result, sort_keys=True), flush=True)
                if not result["parity"]:
                    raise SystemExit(
                        "failed run or output mismatch; raw outputs retained"
                    )
    if hashlib.sha256(cli.read_bytes()).hexdigest() != binary_hash:
        raise SystemExit(
            "CLI changed during measurement; results are not from one immutable binary"
        )


if __name__ == "__main__":
    main()
