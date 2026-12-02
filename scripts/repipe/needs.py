"""Need records in ``docs/re-needs/``: one Markdown file per need.

Front matter is ``key: <JSON value>`` per line between ``---`` fences -- valid
YAML for every value written here, parsed here with the standard library only.
The probe and acceptance live beside the record as JSON so a builder, the
acceptance suite and CI all run the exact bytes the gate ran.

Status lifecycle::

    open ──(acceptance passes on main, probe stopped firing)──> closed
    closed ──(acceptance fails again)──> regressed   (outranks everything)
    open ──(design-only draft PR for a large change)──> proposal
"""

from __future__ import annotations

import json
from pathlib import Path

STATUSES = ("open", "proposal", "closed", "regressed")
FIELD_ORDER = ("need_id", "title", "status", "category", "track", "subcommand", "evidence",
               "split_predicate",
               "instances", "targets", "observations", "first_round", "last_round",
               "cluster_key", "probe", "acceptance", "gated_at", "closed_at")


def parse(text: str) -> tuple[dict, str]:
    if not text.startswith("---\n"):
        raise ValueError("need record has no front matter")
    end = text.index("\n---\n", 4)
    meta = {}
    for line in text[4:end].splitlines():
        if not line.strip():
            continue
        key, _, raw = line.partition(":")
        meta[key.strip()] = json.loads(raw.strip())
    return meta, text[end + 5:]


def front_matter(meta: dict) -> str:
    keys = [k for k in FIELD_ORDER if k in meta] + sorted(k for k in meta if k not in FIELD_ORDER)
    lines = [f"{k}: {json.dumps(meta[k], sort_keys=True)}" for k in keys]
    return "---\n" + "\n".join(lines) + "\n---\n"


def load_all(needs_dir: Path) -> dict:
    out = {}
    for f in sorted(needs_dir.glob("*.md")):
        if f.name == "README.md":
            continue
        meta, body = parse(f.read_text())
        out[meta["need_id"]] = {"meta": meta, "body": body, "path": f}
    return out


def render_body(meta: dict, instances: list, probe: dict, acceptance: dict, history: list) -> str:
    first = instances[0]
    parts = [f"# {meta['title']}\n",
             "## Symptom\n",
             f"**Expected:** {first['expectation'].strip()}\n",
             f"**Actual:** {first['actual'].strip()}\n",
             "## Probe — current bad behaviour (PASSES at filing)\n",
             "```json\n" + json.dumps(probe, indent=2, sort_keys=True) + "\n```\n",
             "## Acceptance — desired behaviour (FAILS at filing; a fix flips it)\n",
             "```json\n" + json.dumps(acceptance, indent=2, sort_keys=True) + "\n```\n",
             "## Instances\n"]
    for inst in instances:
        cmd = f" — `{inst['command']}`" if inst.get("command") else ""
        parts.append(f"- `{inst['id']}` ({inst['target']}){cmd}: {inst['title'].strip()}")
    parts.append("")
    parts.append("## Hypothesis (advisory, not binding on the builder)\n")
    hyps = [i["hypothesis"].strip() for i in instances if i.get("hypothesis")]
    parts.append("\n".join(f"- {h}" for h in hyps) if hyps else "_None recorded._")
    parts.append("")
    if meta.get("split_predicate"):
        parts.append("> **Split predicate:** the probe and the acceptance run different subcommands, so "
                     "each can be true about a *different* defect. Confirm that the acceptance fails "
                     "for the reason in the symptom before building against it.\n")
    parts.append("## Track notes\n")
    parts.append(TRACK_NOTES[meta["track"]])
    parts.append("")
    parts.append("## History\n")
    parts.extend(f"- {h}" for h in history)
    return "\n".join(parts) + "\n"


TRACK_NOTES = {
    "tooling": ("A missing or broken capability of the CLI surface. Fix at the owning crate; "
                "emitted pseudocode must not change. Done when the acceptance flips to PASS "
                "(`scripts/repipe/repipe.py needs check --need <id>`) with all gates green."),
    "quality": ("The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality "
                "Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the "
                "owner-native invariant, and a before/after FreshBench run. A flipped acceptance "
                "is necessary, not sufficient; a correctness claim needs correctness evidence "
                "(`verify --tier ground-truth`, native replay)."),
    "perf": ("Too slow or too costly. Before/after timing on the same build configuration with "
             "a stated noise floor; output must stay byte-identical unless the need says otherwise."),
}


def write(needs_dir: Path, meta: dict, body: str):
    (needs_dir / f"{meta['need_id']}.md").write_text(front_matter(meta) + "\n" + body)
