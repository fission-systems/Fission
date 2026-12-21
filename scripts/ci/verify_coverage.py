#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify coverage on the FreshBench sample: how much of what Fission prints
`fission_cli verify` can decide at all (ADR 0021, roadmap item 5).

The sample is the one the per-PR output diff decompiles: the (build, project)
units `output_diff.units()` picks from the pinned M1 corpus. `run` asks
`verify` about every sample function, one stripped binary at a time, and
writes the result layout `verify_gate.py` reads, so `verify_gate.py delta`
compares two runs. `report` turns a result directory into coverage numbers.

The ground-truth tier runs each function's machine code in Fission's
emulator. No corpus binary is executed natively. Report-only: nothing here is
a gate, and a `diverged` here is untriaged until someone classifies it.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import freshbench_corpus as corpus
import output_diff


@dataclass(frozen=True)
class SampleBinary:
    """One stripped corpus binary and the sample functions asked of it."""

    path: str  # manifest path: stripped/<build>/<project>/<binary>
    arch: str
    compiler: str
    config: str
    addresses: tuple[int, ...]  # sorted, distinct; Thumb entries carry bit 0

    @property
    def slug(self) -> str:
        # The rule of verify_gate.Fixture.slug.
        return re.sub(r"[^A-Za-z0-9_.-]", "_", self.path)


def binaries_from_targets(targets: dict, truth: dict, stripped_paths: set[str]) -> list[SampleBinary]:
    """The binaries one `targets.json` names. `truth` is its manifest entry.

    A Thumb function is requested as `address | 1`, FreshBench's convention.
    Two names at one address (aliases) are one request."""
    build = corpus.build_of(truth)
    binaries = []
    for name, binary in targets["binaries"].items():
        path = f"stripped/{build}/{targets['project']}/{name}"
        if path not in stripped_paths:
            raise ValueError(f"{truth['path']} names {name}, but the manifest has no {path}")
        addresses = {f["address"] | 1 if f.get("thumb") else f["address"] for f in binary["functions"]}
        binaries.append(SampleBinary(path, truth["arch"], truth["compiler"], truth["config"],
                                     tuple(sorted(addresses))))
    return sorted(binaries, key=lambda b: b.path)


def sample_binaries(entries: list[dict], root: Path, budget: int) -> list[SampleBinary]:
    """The sample's binaries, fetched under `<root>/m1/`."""
    chosen = output_diff.units(entries, root, budget)
    stripped = {e["path"]: e for e in corpus.stripped(entries)}
    binaries = []
    for truth in entries:
        if truth["kind"] != "ground_truth" or (corpus.build_of(truth), truth["project"]) not in chosen:
            continue
        targets = json.loads(corpus.fetch(truth, root).read_text())
        binaries += binaries_from_targets(targets, truth, set(stripped))
    binaries.sort(key=lambda b: b.path)
    corpus.fetch_all([stripped[b.path] for b in binaries], root)
    return binaries


def run_binary(cli: Path, sample: SampleBinary, root: Path, out: Path, *, tier: str, runs: int | None,
               seed: int | None, timeout: int, resource_root: Path | None) -> dict:
    """Run `verify` on the sample functions of one binary and write its result
    in `verify_gate.py`'s layout: `<slug>.verify.jsonl`, `<slug>.stderr` and
    `<slug>.meta.json`. A timeout is recorded, not raised: the functions of a
    binary that timed out still count, as `absent`."""
    addresses = out / f"{sample.slug}.addresses.txt"
    requested = [f"0x{address:x}" for address in sample.addresses]
    addresses.write_text("".join(f"{a}\n" for a in requested))
    command = [str(cli)] + (["--resource-root", str(resource_root)] if resource_root else [])
    command += ["verify", str(root / "m1" / sample.path), "--addresses-file", str(addresses),
                "--tier", tier, "--json"]
    if runs is not None:
        command += ["--runs", str(runs)]
    if seed is not None:
        command += ["--seed", str(seed)]
    exit_code, timed_out = None, False
    start = time.monotonic()
    with (out / f"{sample.slug}.verify.jsonl").open("wb") as stdout, \
            (out / f"{sample.slug}.stderr").open("wb") as stderr:
        try:
            exit_code = subprocess.run(command, stdout=stdout, stderr=stderr, timeout=timeout, check=False,
                                       env=corpus.telemetry_free_env()).returncode
        except subprocess.TimeoutExpired:
            timed_out = True
    meta = {"binary": sample.path, "arch": sample.arch, "compiler": sample.compiler, "config": sample.config,
            "tier": tier, "runs": runs, "seed": seed, "requested": requested, "exit_code": exit_code,
            "timed_out": timed_out, "seconds": round(time.monotonic() - start, 2)}
    (out / f"{sample.slug}.meta.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    return meta
