#!/usr/bin/env python3
"""Fission's RE-friction loop: find where fission_cli fails an agent, gate it, file it.

Runbook: docs/RE_FRICTION_LOOP.md. Stdlib only. Every subcommand that spends
money requires an explicit cap and ``--confirm``; nothing here schedules
itself or loops.

    repipe.py preflight
    repipe.py targets-check                         # reproducible build + grader calibration
    repipe.py round  --round 1 --usd-per-tester 1.00 [--targets a,b|all] [--variants O0,O2,Os]
                     [--arch x86_64,aarch64] [--auth login|keychain]
                     [--max-round-usd N] [--parallel N<=4] [--confirm]
    repipe.py gate   --round 1
    repipe.py cluster --round 1
    repipe.py report --round 1
    repipe.py needs list [--json]
    repipe.py needs check [--need ID] [--write]     # acceptance suite (builder's "done")
    repipe.py brief  --need ID                      # builder prompt for one need
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import arena as arena_mod  # noqa: E402
import cluster as cluster_mod  # noqa: E402
import gate as gate_mod  # noqa: E402
import grade as grade_mod  # noqa: E402
import needs as needs_mod  # noqa: E402
import probe as probe_mod  # noqa: E402
import tester as tester_mod  # noqa: E402

REPO = HERE.parent.parent
NEEDS = REPO / "docs" / "re-needs"
DEFAULT_CLI = REPO / "target" / "release" / "fission_cli"
DEFAULT_STATE = Path(os.environ.get("FISSION_REPIPE_STATE",
                                    Path.home() / ".cache" / "fission-repipe"))


def round_dir(n: int) -> Path:
    return NEEDS / "rounds" / f"{n:03d}"


def read_jsonl(path: Path) -> list:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def cmd_preflight(a):
    problems = arena_mod.preflight(a.cli) + tester_mod.offered_tool_problems(a.model, a.auth)
    for tool in ("claude", "git"):
        if subprocess.run(["/usr/bin/which", tool], capture_output=True).returncode:
            problems.append(f"{tool} not on PATH")
    print(json.dumps({"ok": not problems, "problems": problems}, indent=2))
    return 1 if problems else 0


def select_targets(index: dict, targets: str, variants: str, arches: str,
                   include_ungradeable: bool = False) -> list:
    """Resolve a selection to manifest keys.

    ``targets`` is ``all``, or a comma list whose items are either a manifest key
    with a dot (``vault.O2.aarch64``: taken as is) or a program name (expanded
    over ``variants`` x ``arches``, so ``vault`` with the defaults is round 1's
    build). ``variants`` and ``arches`` are comma lists
    or ``all``; the defaults (``base``, ``x86_64``) select round 1's four builds.
    Entries the emulator cannot grade (``targets/ungradeable.json``) are left out
    of an expansion unless ``include_ungradeable``; a manifest key named outright
    is always honoured."""
    programs = sorted({e["base"] for e in index.values()})
    all_variants = sorted({e["variant"] for e in index.values()})
    all_arches = sorted({e["arch"] for e in index.values()})
    want_v = all_variants if variants == "all" else [v for v in variants.split(",") if v]
    want_a = all_arches if arches == "all" else [x for x in arches.split(",") if x]
    for kind, want, known in (("variant", want_v, all_variants), ("arch", want_a, all_arches)):
        bad = [w for w in want if w not in known]
        if bad:
            raise SystemExit(f"unknown {kind}: {bad}; known: {known}")
    items = programs if targets in ("", "all") else [t for t in targets.split(",") if t]
    chosen = []
    for item in items:
        if item in index and "." in item:
            chosen.append(item)
        elif item in programs:
            chosen += [k for k, e in index.items()
                       if e["base"] == item and e["variant"] in want_v and e["arch"] in want_a
                       and (e["gradeable"] or include_ungradeable)]
        else:
            raise SystemExit(f"unknown target: {item!r}; programs: {programs}")
    return sorted(set(chosen))


def calibrate(cli, name: str, t: dict) -> str:
    key = grade_mod.load_answer(name)
    return grade_mod.grade(cli, t["path"], t["sha256"], key, key["accepts"][0])["verdict"]


def cmd_targets_check(a):
    """Reproducible build, and every entry calibrated: the right answer accepted
    and every wrong input rejected by the emulator, or the entry is listed in
    ``targets/ungradeable.json`` and still fails to calibrate."""
    rc = subprocess.run([str(HERE / "targets" / "build.sh"), "--check"]).returncode
    index = grade_mod.targets_index()
    known = grade_mod.ungradeable()
    unknown = sorted(set(known) - set(index))
    with ThreadPoolExecutor(max_workers=6) as pool:
        verdicts = dict(zip(sorted(index), pool.map(lambda n: calibrate(a.cli, n, index[n]), sorted(index))))
    problems = []
    for n, v in verdicts.items():
        if n in known and v == "emulator-accepts":
            problems.append(f"{n}: now calibrates; remove it from ungradeable.json")
        elif n not in known and v != "emulator-accepts":
            problems.append(f"{n}: {v}")
    problems += [f"{n}: listed in ungradeable.json but not in manifest.json" for n in unknown]
    out = {"reproducible": rc == 0, "entries": len(index),
           "calibrated": sorted(n for n, v in verdicts.items() if v == "emulator-accepts"),
           "known_ungradeable": {n: {"verdict": verdicts[n], "reason": known[n]}
                                 for n in sorted(known) if n in verdicts},
           "problems": problems}
    out["calibrated"] = len(out["calibrated"])
    print(json.dumps(out, indent=2))
    return 0 if rc == 0 and not problems else 1


def cmd_round(a):
    index = grade_mod.targets_index()
    sel = select_targets(index, a.targets, a.variants, a.arch, a.include_ungradeable)
    prior = [m["meta"]["title"] for m in needs_mod.load_all(NEEDS).values()
             if m["meta"]["status"] == "closed"] if NEEDS.exists() else []
    res = tester_mod.run_round(a.round, sel, a.model, a.usd_per_tester, a.timeout, a.cli, REPO,
                               a.state, round_dir(a.round), a.parallel, a.confirm, prior,
                               auth=a.auth, max_round_usd=a.max_round_usd)
    print(json.dumps(res, indent=2))
    if res.get("dry_run"):
        print("\nDry run: nothing spent. Re-run with --confirm to start the testers.", file=sys.stderr)
    return 0


def cmd_gate(a):
    rd = round_dir(a.round)
    obs = read_jsonl(rd / "observations.jsonl")
    identity = gate_mod.build_identity(a.cli, REPO)
    if identity["git_dirty"] and not a.allow_dirty:
        raise SystemExit("crates/ or Cargo.lock has uncommitted changes: the gate must run on a "
                         "pinned build (pass --allow-dirty to record it anyway)")
    res = gate_mod.gate_round(obs, str(a.cli), grade_mod.targets_index(), identity)
    (rd / "gate.json").write_text(json.dumps(res, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"counts": res["counts"], "build": res["build"]}, indent=2))
    return 0


def cmd_cluster(a):
    rd = round_dir(a.round)
    res = cluster_mod.cluster(read_jsonl(rd / "observations.jsonl"),
                              json.loads((rd / "gate.json").read_text()), NEEDS, a.round)
    print(json.dumps(res, indent=2))
    return 0


def cmd_report(a):
    rd = round_dir(a.round)
    testers = json.loads((rd / "testers.json").read_text())
    gate = json.loads((rd / "gate.json").read_text())
    obs = {o["id"]: o for o in read_jsonl(rd / "observations.jsonl")}
    needs = needs_mod.load_all(NEEDS)
    owner = {oid: nid for nid, n in needs.items() for oid in n["meta"]["observations"]}
    lines = [f"# RE-friction round {a.round}\n",
             f"Gated on `{(gate['build'].get('git_head') or '?')[:12]}` "
             f"(fission_cli sha256 `{gate['build']['cli_sha256'][:12]}`).\n",
             "## Testers\n",
             "| target | model | outcome | grade | cost (USD) | turns | wall (s) | fission calls | refused | reports |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for s in sorted(testers, key=lambda s: s["target"]):
        r = s.get("report") or {}
        lines.append(f"| {s['target']} | {s['model']} | {r.get('outcome', '—')} | {s['grade']['verdict']} | "
                     f"{round(s['cost_usd'], 4) if s.get('cost_usd') is not None else '—'} | {s.get('num_turns')} | "
                     f"{s['wall_s']} | {s['toolcalls']['calls']} | {s['toolcalls']['refused']} | "
                     f"{s.get('observation_files', 0)} |")
    total = sum(s.get("cost_usd") or 0 for s in testers)
    lines += ["", f"Total tester cost: USD {total:.4f}."]
    lines += ["", "## Gate\n", "| verdict | count |", "|---|---|"]
    lines += [f"| {v} | {c} |" for v, c in gate["counts"].items()]
    lines += ["", "## Observations\n", "| id | category | verdict | need | title |", "|---|---|---|---|---|"]
    for r in gate["results"]:
        o = obs.get(r["id"], {})
        need = f"[{owner[r['id']]}](../../{owner[r['id']]}.md)" if r["id"] in owner else "—"
        title = (o.get("title") or "").replace("|", "\\|")
        lines.append(f"| `{r['id']}` | {r['category']} | {r['verdict']} | {need} | {title} |")
    lines += ["", "Reasons for every non-admitted verdict are in `gate.json`.", ""]
    (rd / "README.md").write_text("\n".join(lines))
    print(rd / "README.md")
    return 0


def cmd_needs(a):
    needs = needs_mod.load_all(NEEDS) if NEEDS.exists() else {}
    if a.action == "list":
        rows = [n["meta"] for n in needs.values()]
        if a.json:
            print(json.dumps(rows, indent=2, sort_keys=True))
        else:
            for m in rows:
                print(f"{m['status']:9} {m['track']:8} {m['evidence']:8} x{m['instances']} {m['need_id']}")
        return 0
    # check: re-run acceptance (and probe) on the current build
    targets = grade_mod.targets_index()
    sel = [needs[a.need]] if a.need else list(needs.values())
    out, rc = [], 0
    for n in sel:
        m = n["meta"]
        acc = json.loads((NEEDS / m["acceptance"]).read_text())
        prb = json.loads((NEEDS / m["probe"]).read_text())
        t = targets[acc.pop("target")]
        prb.pop("target")
        ar = probe_mod.check(acc, str(a.cli), t["path"], t["sha256"])
        pr = probe_mod.check(prb, str(a.cli), t["path"], t["sha256"])
        if ar.flaky or pr.flaky:
            state = "indeterminate"
        elif ar.passed:
            state = "flipped" if not pr.passed else "flipped-probe-still-fires"
        else:
            state = "open"
        new_status = m["status"]
        if state == "flipped" and m["status"] in ("open", "proposal", "regressed"):
            new_status = "closed"
        elif not ar.passed and not ar.flaky and m["status"] == "closed":
            new_status = "regressed"
        out.append({"need_id": m["need_id"], "status": m["status"], "acceptance": state,
                    "would_become": new_status})
        if a.write and new_status != m["status"]:
            m["status"] = new_status
            if new_status == "closed":
                m["closed_at"] = gate_mod.build_identity(a.cli, REPO)
            needs_mod.write(NEEDS, m, n["body"])
        if a.need and state != "flipped":
            rc = 1
    print(json.dumps(out, indent=2))
    return rc


def cmd_brief(a):
    needs = needs_mod.load_all(NEEDS)
    n = needs[a.need]
    text = (HERE / "builder_prompt.md").read_text()
    print(text.replace("{{NEED_ID}}", a.need).replace("{{NEED_PATH}}",
                                                      str(n["path"].relative_to(REPO)))
          .replace("{{TRACK}}", n["meta"]["track"]))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cli", type=Path, default=DEFAULT_CLI)
    sub = ap.add_subparsers(dest="cmd", required=True)
    pf = sub.add_parser("preflight")
    pf.add_argument("--model", choices=tester_mod.MODEL_ALIASES, default=tester_mod.TESTER_MODEL,
                    help="fixed: testers run on Haiku 5.5 only")
    pf.add_argument("--auth", choices=tester_mod.AUTH_MODES, default="login",
                    help="keychain also checks, for free, that claude offers the tester its tools")
    sub.add_parser("targets-check")
    r = sub.add_parser("round")
    r.add_argument("--round", type=int, required=True)
    r.add_argument("--usd-per-tester", type=float, required=True)
    r.add_argument("--targets", default="", help="'all', program names or manifest keys, comma-separated "
                   "(default: round 1's four builds)")
    r.add_argument("--variants", default="base", help="'base' (round 1's builds), O0, O2, Os or 'all'; comma list")
    r.add_argument("--arch", default="x86_64", help="x86_64, aarch64 or 'all'; comma list")
    r.add_argument("--include-ungradeable", action="store_true",
                   help="also select entries the emulator cannot grade (see targets/ungradeable.json)")
    r.add_argument("--model", choices=tester_mod.MODEL_ALIASES, default=tester_mod.TESTER_MODEL,
                   help="fixed: testers run on Haiku 5.5 only")
    r.add_argument("--auth", choices=tester_mod.AUTH_MODES, default="login",
                   help="login: the operator's claude login (default); keychain: an API key read from the "
                   f"macOS keychain item '{tester_mod.KEYCHAIN_SERVICE}' at run time")
    r.add_argument("--max-round-usd", type=float, default=None,
                   help="hard cap: the plan is refused if testers x --usd-per-tester exceeds it "
                   "(required with --auth keychain)")
    r.add_argument("--timeout", type=int, default=1800, help="wall-clock seconds per tester")
    r.add_argument("--parallel", type=int, default=1, help="concurrent testers, 1-4")
    r.add_argument("--state", type=Path, default=DEFAULT_STATE)
    r.add_argument("--confirm", action="store_true", help="actually spend; otherwise print the plan")
    for name in ("gate", "cluster", "report"):
        p = sub.add_parser(name)
        p.add_argument("--round", type=int, required=True)
        if name == "gate":
            p.add_argument("--allow-dirty", action="store_true")
    n = sub.add_parser("needs")
    n.add_argument("action", choices=["list", "check"])
    n.add_argument("--need")
    n.add_argument("--json", action="store_true")
    n.add_argument("--write", action="store_true", help="record status transitions")
    b = sub.add_parser("brief")
    b.add_argument("--need", required=True)
    a = ap.parse_args(argv)
    a.cli = a.cli.resolve()
    return {"preflight": cmd_preflight, "targets-check": cmd_targets_check, "round": cmd_round,
            "gate": cmd_gate, "cluster": cmd_cluster, "report": cmd_report, "needs": cmd_needs,
            "brief": cmd_brief}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
