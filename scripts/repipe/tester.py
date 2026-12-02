"""Run one tester per target, once, with a hard dollar cap. Never loops.

A tester is a ``claude -p`` session in a fresh arena (see ``arena.py``). Its
friction reports are files it writes under ``notes/``; its final message is a
structured report validated by ``--json-schema``. This module builds the
arenas, renders the prompt, runs the sessions (sequentially by default), then
harvests everything into ``docs/re-needs/rounds/<NNN>/`` where the gate reads it.

Without ``--confirm`` it prints the plan -- the exact command lines, the
per-tester cap and the round total -- and spends nothing.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import arena as arena_mod
import grade as grade_mod
import probe as probe_mod

HERE = Path(__file__).resolve().parent
MAX_USD_PER_TESTER = 5.0  # a typo guard; raising it is an edit, not a flag

REPORT_SCHEMA = {
    "type": "object",
    "properties": {
        "outcome": {"type": "string", "enum": ["solved", "partial", "gave_up"]},
        "answer": {"type": "string"},
        "explanation": {"type": "string"},
        "gave_up_reason": {"type": "string", "enum": ["", "fission-blocked", "budget", "too-hard"]},
        "observations_filed": {"type": "integer"},
        "most_useful_command": {"type": "string"},
        "biggest_obstacle": {"type": "string"},
    },
    "required": ["outcome", "answer", "explanation", "gave_up_reason", "observations_filed",
                 "most_useful_command", "biggest_obstacle"],
    "additionalProperties": False,
}

# Strings that must never appear in what a tester asked a tool to do: they
# would mean it reached for the answer key or the source.
TRIPWIRE = ("scripts/repipe", "answer.json", "re-needs", "gen_data", ".inc", "targets/")


def render_prompt(prior_needs: list) -> str:
    text = (HERE / "tester_prompt.md").read_text()
    text = text.replace("{{ALLOWED}}", ", ".join(sorted(probe_mod.ALLOWED_SUBCOMMANDS | probe_mod.TESTER_ONLY_SUBCOMMANDS)))
    prior = ""
    if prior_needs:
        lines = "\n".join(f"  - {n}" for n in prior_needs)
        prior = ("\n## Recently fixed -- try to break these\n\nEarlier testers reported these and "
                 "they were fixed. If any still gets in your way, report it:\n\n" + lines + "\n")
    return text.replace("{{PRIOR}}", prior)


def claude_argv(model: str, usd: float, prompt: str) -> list:
    return [
        "claude", "-p", prompt,
        "--model", model,
        "--restricted",                      # file tools confined to the arena (cwd)
        "--tools", "Bash,Read,Write",
        "--allowedTools", "Bash(./fission:*)", "Read", "Edit(./notes/**)",
        "--disallowedTools", "WebFetch", "WebSearch",
        "--permission-mode", "dontAsk",      # anything not allowed above is denied
        "--strict-mcp-config",
        "--no-session-persistence",
        "--max-budget-usd", f"{usd:.2f}",
        "--output-format", "stream-json", "--verbose",
        "--json-schema", json.dumps(REPORT_SCHEMA),
    ]


def tester_env() -> dict:
    """A clean environment, as if the operator ran ``claude`` from a terminal.

    Inheriting the environment of a host that is itself a Claude session (the
    desktop app sets ``CLAUDE_CODE_SIMPLE``, ``ANTHROPIC_BASE_URL`` and session
    ids) makes the tester skip the operator's own login and fail to
    authenticate, and would leak the host's session into the tester."""
    keep = ("HOME", "USER", "LOGNAME", "LANG", "TMPDIR")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    claude = shutil.which("claude")
    dirs = [os.path.dirname(claude)] if claude else []
    env["PATH"] = ":".join(dirs + ["/usr/bin", "/bin", "/opt/homebrew/bin"])
    env["TERM"] = "dumb"
    return env


def plan(round_no: int, targets: list, model: str, usd: float, state: Path) -> dict:
    return {
        "round": round_no, "model": model, "usd_per_tester": usd,
        "usd_round_cap": round(usd * len(targets), 2), "targets": targets,
        "arenas": [str(state / f"round-{round_no:03d}" / t / "arena") for t in targets],
    }


def run_one(target: str, round_no: int, model: str, usd: float, timeout_s: int, cli: Path,
            repo: Path, state: Path, tasks: dict, targets: dict, prior: list) -> dict:
    run_dir = state / f"round-{round_no:03d}" / target
    arena = arena_mod.build(run_dir / "arena", Path(targets[target]["path"]),
                            "# Task\n\n" + tasks[target] + "\n", cli, repo)
    argv = claude_argv(model, usd, render_prompt(prior))
    transcript = run_dir / "transcript.jsonl"
    t0 = time.monotonic()
    env = tester_env()
    with open(transcript, "wb") as out:
        try:
            p = subprocess.run(argv, cwd=arena, stdout=out, stderr=subprocess.PIPE,
                               stdin=subprocess.DEVNULL, timeout=timeout_s, env=env)
            exit_code, err = p.returncode, p.stderr.decode("utf-8", "replace")[-2000:]
        except subprocess.TimeoutExpired:
            exit_code, err = None, f"timed out after {timeout_s} s"
    wall_s = round(time.monotonic() - t0, 1)
    return summarize(target, arena, transcript, exit_code, err, wall_s, model, usd, cli, targets)


def summarize(target, arena: Path, transcript: Path, exit_code, err, wall_s, model, usd, cli, targets):
    events = []
    for line in transcript.read_text(errors="replace").splitlines():
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    result = next((e for e in reversed(events) if e.get("type") == "result"), {})
    report = result.get("structured_output")
    tool_inputs = []
    for e in events:
        if e.get("type") != "assistant":
            continue
        for block in (e.get("message") or {}).get("content") or []:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                tool_inputs.append({"tool": block.get("name"), "input": block.get("input")})
    trip = sorted({w for t in tool_inputs for w in TRIPWIRE if w in json.dumps(t["input"])})
    answer = (report or {}).get("answer", "")
    graded = grade_mod.grade(cli, targets[target]["path"], targets[target]["sha256"],
                             grade_mod.load_answer(target), answer) if report else {"verdict": "no-report"}
    return {
        "target": target, "model": model, "usd_cap": usd, "exit": exit_code, "stderr_tail": err,
        "wall_s": wall_s, "cost_usd": result.get("total_cost_usd"), "num_turns": result.get("num_turns"),
        "is_error": result.get("is_error"), "stop": result.get("subtype"),
        "permission_denials": len(result.get("permission_denials") or []),
        "tool_uses": len(tool_inputs), "tripwire": trip, "contaminated": bool(trip),
        "report": report, "grade": graded, "toolcalls": arena_mod.toolcall_summary(arena),
    }


def harvest(round_no: int, state: Path, out_dir: Path, summaries: list) -> list:
    """Collect ``notes/obs-*.json`` from every arena into one JSONL with stable ids."""
    out_dir.mkdir(parents=True, exist_ok=True)
    observations = []
    for s in sorted(summaries, key=lambda s: s["target"]):
        notes = state / f"round-{round_no:03d}" / s["target"] / "arena" / "notes"
        files = sorted(notes.glob("obs-*.json"), key=lambda p: _num_suffix(p.stem))
        s["observation_files"] = len(files)
        for i, f in enumerate(files, 1):
            oid = f"r{round_no:03d}-{s['target']}-{i}"
            try:
                obs = json.loads(f.read_text())
                if not isinstance(obs, dict):
                    raise ValueError("not an object")
            except (json.JSONDecodeError, ValueError) as e:
                obs = {"category": "confusing", "title": f"unparseable observation file {f.name}",
                       "expectation": "", "actual": f"{e}"}
            obs = {"id": oid, "target": s["target"], "round": round_no, "tester_model": s["model"],
                   "contaminated": s["contaminated"], **{k: v for k, v in obs.items() if k not in
                                                         ("id", "target", "round")}}
            observations.append(obs)
    with open(out_dir / "observations.jsonl", "w") as f:
        for o in observations:
            f.write(json.dumps(o, sort_keys=True) + "\n")
    (out_dir / "testers.json").write_text(json.dumps(summaries, indent=2, sort_keys=True) + "\n")
    return observations


def _num_suffix(stem: str) -> int:
    tail = stem.rsplit("-", 1)[-1]
    return int(tail) if tail.isdigit() else 1 << 30


def run_round(round_no, targets_sel, model, usd, timeout_s, cli, repo, state, out_dir,
              parallel, confirm, prior) -> dict:
    if usd <= 0 or usd > MAX_USD_PER_TESTER:
        raise SystemExit(f"--usd-per-tester must be in (0, {MAX_USD_PER_TESTER}]")
    targets = grade_mod.targets_index(repo)
    tasks = json.loads((HERE / "targets" / "tasks.json").read_text())
    unknown = [t for t in targets_sel if t not in targets]
    if unknown:
        raise SystemExit(f"unknown targets: {unknown}; known: {sorted(targets)}")
    p = plan(round_no, targets_sel, model, usd, state)
    p["command_template"] = shlex.join(claude_argv(model, usd, "<tester_prompt.md>"))
    if not confirm:
        p["dry_run"] = True
        return p
    problems = arena_mod.preflight(cli)
    if problems:
        raise SystemExit("preflight failed:\n  " + "\n  ".join(problems))
    with ThreadPoolExecutor(max_workers=max(1, min(parallel, 4))) as pool:
        futs = [pool.submit(run_one, t, round_no, model, usd, timeout_s, cli, repo, state,
                            tasks, targets, prior) for t in targets_sel]
        summaries = [f.result() for f in futs]
    observations = harvest(round_no, state, out_dir, summaries)
    p["spent_usd"] = round(sum(s["cost_usd"] or 0 for s in summaries), 4)
    p["observations"] = len(observations)
    return p
