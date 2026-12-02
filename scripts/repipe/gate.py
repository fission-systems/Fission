"""The two-arm gate: decide by replay whether a tester's observation is real.

An LLM's narrative never reaches a builder. An observation is admitted only if,
on one pinned ``fission_cli`` build,

* its **probe** (asserting the current bad behaviour) PASSES, and
* its **acceptance** (asserting the desired behaviour) FAILS.

Verdicts, in the order they are decided:

=====================  ==========================================================
``unprobeable``        no probe or no acceptance; kept in the ledger, never built
``unrunnable``         malformed, outside the allowlist, or the target's sha256
                       does not match its pin -- refuses instead of guessing
``overspecified``      an assertion spells an auto-generated name (``uVar3``,
                       ``FUN_...``); renumbering would flip it with no fix
``flaky``              repeats disagreed; not evidence either way
``not-reproducible``   the probe does not fire
``already-supported``  the acceptance already passes: the tester was wrong
``admitted``           real, reproducible, and not already possible
=====================  ==========================================================

``already-supported`` and ``not-reproducible`` are the gate working, not noise:
a round in which every observation is admitted means the gate is not testing
anything.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import probe as probe_mod

CATEGORIES = ("missing", "wrong", "slow", "costly", "confusing")
VERDICTS = ("admitted", "already-supported", "not-reproducible", "flaky",
            "overspecified", "unrunnable", "unprobeable")


def load_targets(targets_dir: Path) -> dict:
    manifest = json.loads((targets_dir / "manifest.json").read_text())
    return {name: {"path": str(targets_dir / t["file"]), "sha256": t["sha256"]}
            for name, t in manifest["targets"].items()}


def build_identity(cli: Path, repo: Path) -> dict:
    def git(*args):
        try:
            return subprocess.run(["git", "-C", str(repo), *args], capture_output=True,
                                  text=True, check=True).stdout.strip()
        except (subprocess.CalledProcessError, OSError):
            return None
    return {"cli_sha256": probe_mod.sha256_file(str(cli)), "git_head": git("rev-parse", "HEAD"),
            "git_dirty": bool(git("status", "--porcelain", "--", "crates", "Cargo.lock"))}


def validate_observation(obs) -> list:
    """Schema problems with a harvested observation (empty when valid)."""
    errs = []
    if not isinstance(obs, dict):
        return ["observation is not an object"]
    for key in ("id", "target", "category", "title", "expectation", "actual"):
        if not isinstance(obs.get(key), str) or not obs.get(key).strip():
            errs.append(f"missing or empty {key}")
    if obs.get("category") not in CATEGORIES:
        errs.append(f"category must be one of {', '.join(CATEGORIES)}")
    return errs


def gate_one(obs: dict, cli: str, targets: dict, runner=probe_mod.spawn) -> dict:
    out = {"id": obs.get("id"), "target": obs.get("target"), "category": obs.get("category")}
    errs = validate_observation(obs)
    if errs:
        return {**out, "verdict": "unrunnable", "reason": "; ".join(errs)}
    if not isinstance(obs.get("probe"), dict) or not isinstance(obs.get("acceptance"), dict):
        return {**out, "verdict": "unprobeable",
                "reason": "no machine-checkable probe/acceptance pair"}
    target = targets.get(obs["target"])
    if target is None:
        return {**out, "verdict": "unrunnable", "reason": f"unknown target {obs['target']!r}"}
    try:
        probe = probe_mod.normalize(obs["probe"])
        accept = probe_mod.normalize(obs["acceptance"])
    except probe_mod.Unrunnable as e:
        return {**out, "verdict": "unrunnable", "reason": str(e)}
    out["probe_id"] = probe_mod.probe_id(probe)
    out["acceptance_id"] = probe_mod.probe_id(accept)
    out["evidence"] = strongest(probe_mod.evidence_tier(probe), probe_mod.evidence_tier(accept))
    # A probe and an acceptance on different subcommands can each be true about
    # *different* defects (round 1: a decomp spelling probe paired with a verify
    # divergence caused by an unrelated dropped call). Not a rejection -- a
    # verifier acceptance is the strongest kind -- but the builder must know the
    # two arms may not describe one defect.
    out["split_predicate"] = probe_mod.subcommand(probe["cmd"]) != probe_mod.subcommand(accept["cmd"])
    names = probe_mod.overspecified(probe) + probe_mod.overspecified(accept)
    if names:
        return {**out, "verdict": "overspecified",
                "reason": "asserts auto-generated names: " + ", ".join(sorted(set(names)))}
    try:
        p = probe_mod.check(probe, cli, target["path"], target["sha256"], runner=runner)
        out["probe_result"] = p.to_json()
        if p.flaky:
            return {**out, "verdict": "flaky", "reason": "probe repeats disagreed"}
        if not p.passed:
            return {**out, "verdict": "not-reproducible", "reason": "probe does not fire"}
        a = probe_mod.check(accept, cli, target["path"], target["sha256"], runner=runner)
        out["acceptance_result"] = a.to_json()
    except probe_mod.Unrunnable as e:
        return {**out, "verdict": "unrunnable", "reason": str(e)}
    if a.flaky:
        return {**out, "verdict": "flaky", "reason": "acceptance repeats disagreed"}
    if a.passed:
        return {**out, "verdict": "already-supported", "reason": "acceptance already passes"}
    return {**out, "verdict": "admitted", "reason": "probe passes and acceptance fails"}


EVIDENCE_RANK = {"verifier": 3, "emulator": 2, "static": 1}


def strongest(*tiers) -> str:
    return max(tiers, key=lambda t: EVIDENCE_RANK.get(t, 0))


def gate_round(observations: list, cli: str, targets: dict, identity: dict,
               runner=probe_mod.spawn) -> dict:
    results = [gate_one(o, cli, targets, runner) for o in sorted(observations, key=lambda o: str(o.get("id")))]
    counts = {v: 0 for v in VERDICTS}
    for r in results:
        counts[r["verdict"]] += 1
    return {"schema": "fission-repipe/gate/v1", "build": identity, "counts": counts, "results": results}
