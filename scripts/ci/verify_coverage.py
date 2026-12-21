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
