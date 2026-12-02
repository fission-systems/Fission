"""Collapse admitted observations into needs. Deterministic, no agent involved.

The key is ``(category, subcommand, the command's flag set, the acceptance's
clause shape)``: what kind of gap, on which surface, and what "fixed" has to
look like -- with every literal value elided, so two testers who hit the same
gap on different targets land in one need. Free text never decides a merge on
its own; it only splits two observations that share a key but whose titles have
nothing in common (a word-overlap tie-breaker), so unrelated defects that
happen to share a shape are not merged.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import needs as needs_mod
import probe as probe_mod

STOP = frozenset("a an the of to in on for is are be with and or not no it its this that "
                 "when should does do from as at by".split())
SPLIT_BELOW = 0.15  # Jaccard overlap of title words below which a shared key is split


def clause_shape(clause: dict) -> str:
    if "path" in clause:
        path = re.sub(r"\[-?\d+\]", "[]", clause["path"])
        return f"path:{path}:{clause['op']}"
    for k in ("exit", "exit_in"):
        if k in clause:
            return k
    for k in ("stdout", "stderr", "wall_ms", "stdout_bytes"):
        if k in clause:
            return f"{k}:{clause[k]}"
    return "?"


def cluster_key(obs: dict) -> str:
    accept = probe_mod.normalize(obs["acceptance"])
    cmd = accept["cmd"]
    flags = sorted({t.split("=", 1)[0] for t in cmd if t.startswith("--")})
    shape = sorted(clause_shape(c) for c in accept["expect"])
    core = [obs["category"], probe_mod.subcommand(cmd), flags, shape]
    return hashlib.sha256(probe_mod.canonical(core).encode()).hexdigest()[:10]


def words(title: str) -> set:
    return {w for w in re.findall(r"[a-z0-9_]+", title.lower()) if w not in STOP and len(w) > 2}


def jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a | b else 1.0


def slug(title: str) -> str:
    ws = [w for w in re.findall(r"[a-z0-9]+", title.lower()) if w not in STOP][:5]
    return "-".join(ws) or "need"


def track_of(category: str, subcommand: str) -> str:
    if category in ("slow", "costly"):
        return "perf"
    if category == "wrong" and subcommand in ("decomp", "verify"):
        return "quality"
    return "tooling"


def cluster(observations: list, gate: dict, needs_dir: Path, round_no: int) -> dict:
    """Merge the round's admitted observations into ``needs_dir``. Returns a
    summary of which needs were created or bumped."""
    admitted = {r["id"]: r for r in gate["results"] if r["verdict"] == "admitted"}
    by_id = {o["id"]: o for o in observations}
    existing = needs_mod.load_all(needs_dir)
    (needs_dir / "probes").mkdir(parents=True, exist_ok=True)
    created, bumped = [], []

    for oid in sorted(admitted):
        obs = by_id[oid]
        key = cluster_key(obs)
        mine = words(obs["title"])
        match = None
        for nid, rec in sorted(existing.items()):
            if rec["meta"].get("cluster_key") != key:
                continue
            insts = rec["instances"] if "instances" in rec else _instances_from_body(rec)
            titles = [rec["meta"]["title"]] + [i["title"] for i in insts]
            if max(jaccard(mine, words(t)) for t in titles) >= SPLIT_BELOW:
                match = nid
                break
        if match is None:
            base = slug(obs["title"])
            nid = f"{base}-{key[:6]}"
            n = 2
            while nid in existing:
                nid = f"{base}-{key[:6]}-{n}"
                n += 1
            probe = probe_mod.normalize(obs["probe"])
            accept = probe_mod.normalize(obs["acceptance"])
            sub = probe_mod.subcommand(accept["cmd"])
            meta = {
                "need_id": nid, "title": obs["title"].strip(), "status": "open",
                "category": obs["category"], "track": track_of(obs["category"], sub),
                "subcommand": sub, "evidence": admitted[oid]["evidence"],
                "instances": 0, "targets": [], "observations": [],
                "first_round": round_no, "last_round": round_no, "cluster_key": key,
                "split_predicate": bool(admitted[oid].get("split_predicate")),
                "probe": f"probes/{nid}.probe.json", "acceptance": f"probes/{nid}.acceptance.json",
                "gated_at": gate["build"],
            }
            (needs_dir / meta["probe"]).write_text(
                json.dumps({"target": obs["target"], **probe}, indent=2, sort_keys=True) + "\n")
            (needs_dir / meta["acceptance"]).write_text(
                json.dumps({"target": obs["target"], **accept}, indent=2, sort_keys=True) + "\n")
            existing[nid] = {"meta": meta, "instances": [], "history": [],
                             "probe": probe, "acceptance": accept, "new": True}
            created.append(nid)
            match = nid
        rec = existing[match]
        meta = rec["meta"]
        if oid in meta["observations"]:
            continue
        if not rec.get("new"):
            rec.setdefault("instances", _instances_from_body(rec))
            rec.setdefault("history", _history_from_body(rec))
            rec.setdefault("probe", json.loads((needs_dir / meta["probe"]).read_text()))
            rec.setdefault("acceptance", json.loads((needs_dir / meta["acceptance"]).read_text()))
            if match not in bumped:
                bumped.append(match)
        meta["observations"] = sorted(set(meta["observations"]) | {oid})
        meta["targets"] = sorted(set(meta["targets"]) | {obs["target"]})
        meta["instances"] = len(meta["observations"])
        meta["last_round"] = max(meta["last_round"], round_no)
        meta["evidence"] = _stronger(meta["evidence"], admitted[oid]["evidence"])
        rec["instances"].append({k: obs.get(k) for k in
                                 ("id", "target", "title", "command", "expectation", "actual", "hypothesis")})
        rec["history"].append(f"round {round_no}: `{oid}` admitted at "
                              f"`{(gate['build'].get('git_head') or '?')[:12]}`")

    for nid in created + bumped:
        rec = existing[nid]
        probe = {k: v for k, v in rec["probe"].items() if k != "target"}
        accept = {k: v for k, v in rec["acceptance"].items() if k != "target"}
        body = needs_mod.render_body(rec["meta"], rec["instances"], probe, accept, rec["history"])
        body += _machine_block(rec["instances"], rec["history"])
        needs_mod.write(needs_dir, rec["meta"], body)
    return {"created": created, "bumped": bumped}


def _stronger(a, b):
    rank = {"verifier": 3, "emulator": 2, "static": 1}
    return a if rank.get(a, 0) >= rank.get(b, 0) else b


# The rendered body is for people; the instance list and history round-trip
# through one machine-readable comment so a re-cluster never re-parses prose.
_MARK = "<!-- repipe-state "


def _machine_block(instances, history) -> str:
    return "\n" + _MARK + json.dumps({"instances": instances, "history": history}, sort_keys=True) + " -->\n"


def _state(rec):
    body = rec.get("body", "")
    i = body.rfind(_MARK)
    if i < 0:
        return {"instances": [], "history": []}
    return json.loads(body[i + len(_MARK):body.index(" -->", i)])


def _instances_from_body(rec):
    return _state(rec)["instances"]


def _history_from_body(rec):
    return _state(rec)["history"]
