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
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import arena as arena_mod
import grade as grade_mod
import probe as probe_mod

HERE = Path(__file__).resolve().parent
MAX_USD_PER_TESTER = 5.0  # a typo guard; raising it is an edit, not a flag
MAX_PARALLEL = 4
# Testers run on Haiku 5.5 only, named by its exact id (the user's decision,
# 2026-12-03). The `haiku` alias would follow the next Haiku release, and rounds
# on different models are not comparable: a need's instance count or a solve
# rate would move with the model rather than with fission_cli. Round 2's alias
# resolved to this id in every transcript. Changing it is an edit, not a flag.
TESTER_MODEL = "claude-haiku-5-5"
MODEL_ALIASES = ("haiku", TESTER_MODEL)
# Round 1 measured USD 0.019-0.023 per tester (14-33 turns); round 2 USD 0.013
# on average (77 testers, but none could file a report, which costs turns).
# The estimate is this figure times the tester count; it is not a bound (the
# caps are).
HAIKU_USD_PER_TESTER = 0.02


def resolve_model(model: str) -> str:
    """The tester model: always :data:`TESTER_MODEL`; anything else is refused."""
    if model not in MODEL_ALIASES:
        raise SystemExit(f"testers run on {TESTER_MODEL} only (got {model!r}); see TESTER_MODEL in tester.py")
    return TESTER_MODEL

AUTH_MODES = ("login", "keychain")
KEYCHAIN_SERVICE = "fission-repipe-anthropic"
KEY_SHAPE = re.compile(r"sk-ant-[A-Za-z0-9_\-]{8,}")
REDACTED = "[redacted-api-key]"


class AuthError(SystemExit):
    """Refusal to start because the API key is not available. Its message never
    contains the key."""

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


# The tool a tester files notes/obs-N.json with. Not Write: `claude --bare`
# (keychain auth) offers only Bash, Read and Edit, and silently drops Write from
# `--tools` -- round 2 paid 77 testers who could not file a single report (165
# "No such tool available: Write" errors). Edit is offered under both auth
# modes, the prompt tells testers to create a file with it by passing an empty
# old_string, and `Edit(./notes/**)` is the rule Claude Code matches for file
# writes anyway. offered_tool_problems() checks the offer before a round pays.
NOTES_TOOL = "Edit"
TESTER_TOOLS = ("Bash", "Read", NOTES_TOOL)


def claude_argv(model: str, usd: float, prompt: str, auth: str = "login") -> list:
    # --bare is what keeps the operator's `claude` login out of a keychain-auth
    # tester: under it Anthropic auth is strictly ANTHROPIC_API_KEY (OAuth and
    # the keychain are never read), so a missing or bad key fails as "Invalid
    # API key"/"Not logged in" and can never fall back to the login's bill. It
    # also skips hooks, plugin sync, auto-memory and CLAUDE.md discovery.
    return (["claude", "--bare"] if auth == "keychain" else ["claude"]) + [
        "-p", prompt,
        "--model", model,
        "--restricted",                      # file tools confined to the arena (cwd)
        "--tools", ",".join(TESTER_TOOLS),
        "--allowedTools", "Bash(./fission:*)", "Read", f"{NOTES_TOOL}(./notes/**)",
        "--disallowedTools", "WebFetch", "WebSearch",
        "--permission-mode", "dontAsk",      # anything not allowed above is denied
        "--strict-mcp-config",
        "--no-session-persistence",
        "--max-budget-usd", f"{usd:.2f}",
        "--output-format", "stream-json", "--verbose",
        "--json-schema", json.dumps(REPORT_SCHEMA),
    ]


def scrub(text, key: str | None = None) -> str:
    """Remove the API key (and anything shaped like one) from text that may be
    stored or printed."""
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    if key:
        text = text.replace(key, REDACTED)
    return KEY_SHAPE.sub(REDACTED, text)


def _security_cmd() -> str:
    return shutil.which("security") or "/usr/bin/security"


def keychain_item_present() -> bool:
    """Whether the item exists, without reading its secret (no ``-w``, so no
    keychain prompt and nothing sensitive in the output)."""
    try:
        p = subprocess.run([_security_cmd(), "find-generic-password", "-s", KEYCHAIN_SERVICE],
                           capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return p.returncode == 0


def read_keychain_key() -> str:
    """The API key from the macOS keychain, read now and held only in memory."""
    refusal = (f"refusing to run: no usable keychain item '{KEYCHAIN_SERVICE}'. Create it yourself "
               f"(this prompts for the value; do not paste it into a chat or a file):\n"
               f"  security add-generic-password -a \"$USER\" -s {KEYCHAIN_SERVICE} -w")
    try:
        p = subprocess.run([_security_cmd(), "find-generic-password", "-s", KEYCHAIN_SERVICE, "-w"],
                           capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        raise AuthError(refusal) from None
    key = p.stdout.decode("utf-8", "replace").strip() if p.returncode == 0 else ""
    if not key:
        raise AuthError(refusal)
    return key


def tester_env(auth: str = "login", key: str | None = None) -> dict:
    """A clean environment, as if the operator ran ``claude`` from a terminal.

    Inheriting the environment of a host that is itself a Claude session (the
    desktop app sets ``CLAUDE_CODE_SIMPLE``, ``ANTHROPIC_BASE_URL`` and session
    ids) makes the tester skip the operator's own login and fail to
    authenticate, and would leak the host's session into the tester.

    ``auth="login"`` keeps HOME so the operator's ``claude`` login is used.
    ``auth="keychain"`` reads the API key from the keychain now (or takes the
    ``key`` the caller already holds) and puts it, as ``ANTHROPIC_API_KEY``, in
    this returned dict only: it is the environment of one tester subprocess and
    is never written anywhere. Pair it with ``claude --bare`` (see
    :func:`claude_argv`) so the login is not read."""
    if auth not in AUTH_MODES:
        raise SystemExit(f"--auth must be one of {AUTH_MODES}")
    # FISSION_RESOURCE_ROOT is the one Fission variable the arena shim passes
    # to fission_cli; dropping it here made the shim's pass-through dead and a
    # binary outside its checkout unable to find its SLEIGH specifications.
    keep = ("HOME", "USER", "LOGNAME", "LANG", "TMPDIR", "FISSION_RESOURCE_ROOT")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    claude = shutil.which("claude")
    dirs = [os.path.dirname(claude)] if claude else []
    env["PATH"] = ":".join(dirs + ["/usr/bin", "/bin", "/opt/homebrew/bin"])
    env["TERM"] = "dumb"
    if auth == "keychain":
        env["ANTHROPIC_API_KEY"] = key if key is not None else read_keychain_key()
    return env


def offered_tool_problems(model: str, auth: str, timeout_s: int = 90) -> list:
    """Whether the tester's ``claude`` actually offers every tool in
    :data:`TESTER_TOOLS`, read from its ``system/init`` event, at no cost.

    Only ``keychain`` auth can be checked for free: the argv carries ``--bare``
    and the environment carries no key, so the session prints its init event
    (with the tool list) and then stops at "Not logged in" before any model
    call. Under ``login`` the same run would be paid from the operator's plan,
    so it is skipped and returns no problems."""
    if auth != "keychain":
        return []
    model = resolve_model(model)
    env = tester_env("login")  # no ANTHROPIC_API_KEY; under --bare the login is never read
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "notes").mkdir()
        try:
            p = subprocess.run(claude_argv(model, 0.01, "preflight", auth), cwd=d, env=env,
                               capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout_s)
        except (OSError, subprocess.TimeoutExpired) as e:
            return [f"could not read the tester's tool list from claude: {type(e).__name__}"]
    offered = None
    for line in p.stdout.decode("utf-8", "replace").splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if e.get("type") == "system" and e.get("subtype") == "init" and offered is None:
            offered = e.get("tools") or []
        if e.get("type") == "result" and (e.get("total_cost_usd") or 0) > 0:
            return ["the free tool-list check was billed: claude ran a model call without a key"]
    if offered is None:
        return ["claude printed no init event, so the tester's tool list is unknown"]
    missing = [t for t in TESTER_TOOLS if t not in offered]
    if missing:
        return [f"claude offers the tester {sorted(offered)}, not {missing}: a tester without "
                f"{NOTES_TOOL} cannot file a single report"]
    return []


def plan(round_no: int, targets: list, model: str, usd: float, state: Path, auth: str = "login",
         index: dict | None = None, max_round_usd: float | None = None) -> dict:
    index = index or {}
    cap = round(usd * len(targets), 2)
    p = {
        "round": round_no, "model": model, "auth": auth, "usd_per_tester": usd,
        "testers": len(targets), "usd_round_cap": cap, "max_round_usd": max_round_usd,
        "targets": targets,
        "matrix": {"programs": sorted({index[t]["base"] for t in targets if t in index}),
                   "variants": sorted({index[t]["variant"] for t in targets if t in index}),
                   "arches": sorted({index[t]["arch"] for t in targets if t in index})},
        "arenas": [str(state / f"round-{round_no:03d}" / t / "arena") for t in targets],
    }
    if model in MODEL_ALIASES:
        p["estimate_usd"] = round(HAIKU_USD_PER_TESTER * len(targets), 2)
        p["estimate_basis"] = (f"rounds 1-2 measured USD 0.013-0.02 per {TESTER_MODEL} tester; "
                               f"USD {HAIKU_USD_PER_TESTER:.2f} is used; harder targets may cost more. "
                               f"The caps, not the estimate, bound the spend")
    else:
        p["estimate_usd"] = None
        p["estimate_basis"] = "no measured per-tester cost for this model; only the caps bound the spend"
    if auth == "keychain":
        p["keychain_item"] = "present" if keychain_item_present() else "missing"
    return p


def run_one(target: str, round_no: int, model: str, usd: float, timeout_s: int, cli: Path,
            repo: Path, state: Path, tasks: dict, targets: dict, prior: list,
            auth: str = "login") -> dict:
    run_dir = state / f"round-{round_no:03d}" / target
    arena = arena_mod.build(run_dir / "arena", Path(targets[target]["path"]),
                            "# Task\n\n" + tasks[targets[target]["base"]] + "\n", cli, repo)
    argv = claude_argv(model, usd, render_prompt(prior), auth)
    transcript = run_dir / "transcript.jsonl"
    t0 = time.monotonic()
    env = tester_env(auth)
    key = env.get("ANTHROPIC_API_KEY") if auth == "keychain" else None
    with open(transcript, "wb") as out:
        try:
            p = subprocess.run(argv, cwd=arena, stdout=out, stderr=subprocess.PIPE,
                               stdin=subprocess.DEVNULL, timeout=timeout_s, env=env)
            exit_code, err = p.returncode, scrub(p.stderr[-2000:], key)
        except subprocess.TimeoutExpired:
            exit_code, err = None, f"timed out after {timeout_s} s"
    # Defence in depth: nothing the tester said or saw may carry the key to disk.
    scrubbed = scrub_file(transcript, key)
    wall_s = round(time.monotonic() - t0, 1)
    res = summarize(target, arena, transcript, exit_code, err, wall_s, model, usd, cli, targets)
    res["auth"] = auth
    res["transcript_scrubbed"] = scrubbed
    return res


def scrub_file(path: Path, key: str | None) -> bool:
    """Rewrite ``path`` without any API key in it. True when something was removed."""
    text = path.read_bytes().decode("utf-8", "replace")
    clean = scrub(text, key)
    if clean == text:
        return False
    path.write_bytes(clean.encode("utf-8"))
    return True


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
    # The final StructuredOutput is the tester's prose, not a reach for a file:
    # round 2 flagged a report that wrote "targets/constants" in its explanation.
    trip = sorted({w for t in tool_inputs if t["tool"] != "StructuredOutput"
                   for w in TRIPWIRE if w in json.dumps(t["input"])})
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


def check_round_limits(usd: float, n: int, parallel: int, max_round_usd: float | None, auth: str):
    """Refusals that apply to the plan itself, before anything is built or spent."""
    if usd <= 0 or usd > MAX_USD_PER_TESTER:
        raise SystemExit(f"--usd-per-tester must be in (0, {MAX_USD_PER_TESTER}]")
    if not 1 <= parallel <= MAX_PARALLEL:
        raise SystemExit(f"--parallel must be between 1 and {MAX_PARALLEL}")
    if n == 0:
        raise SystemExit("the selection matches no targets")
    if auth == "keychain" and max_round_usd is None:
        raise SystemExit("--auth keychain spends from an API key: --max-round-usd is required")
    if max_round_usd is not None:
        if max_round_usd <= 0:
            raise SystemExit("--max-round-usd must be positive")
        if round(usd * n, 2) > max_round_usd:
            raise SystemExit(f"plan refused: {n} testers x USD {usd:.2f} = USD {usd * n:.2f} "
                             f"exceeds --max-round-usd {max_round_usd:.2f}; lower --usd-per-tester "
                             f"or select fewer targets")


def run_round(round_no, targets_sel, model, usd, timeout_s, cli, repo, state, out_dir,
              parallel, confirm, prior, auth="login", max_round_usd=None) -> dict:
    if auth not in AUTH_MODES:
        raise SystemExit(f"--auth must be one of {AUTH_MODES}")
    model = resolve_model(model)
    targets = grade_mod.targets_index(repo)
    tasks = json.loads((HERE / "targets" / "tasks.json").read_text())
    unknown = [t for t in targets_sel if t not in targets]
    if unknown:
        raise SystemExit(f"unknown targets: {unknown}; known: {sorted(targets)}")
    check_round_limits(usd, len(targets_sel), parallel, max_round_usd, auth)
    p = plan(round_no, targets_sel, model, usd, state, auth, targets, max_round_usd)
    p["command_template"] = shlex.join(claude_argv(model, usd, "<tester_prompt.md>", auth))
    if not confirm:
        p["dry_run"] = True
        return p
    problems = arena_mod.preflight(cli)
    if problems:
        raise SystemExit("preflight failed:\n  " + "\n  ".join(problems))
    if auth == "keychain":
        read_keychain_key()  # fail before any arena exists; the value is dropped at once
    problems = offered_tool_problems(model, auth)
    if problems:
        raise SystemExit("preflight failed:\n  " + "\n  ".join(problems))
    with ThreadPoolExecutor(max_workers=max(1, min(parallel, MAX_PARALLEL))) as pool:
        futs = [pool.submit(run_one, t, round_no, model, usd, timeout_s, cli, repo, state,
                            tasks, targets, prior, auth) for t in targets_sel]
        summaries = [f.result() for f in futs]
    observations = harvest(round_no, state, out_dir, summaries)
    p["spent_usd"] = round(sum(s["cost_usd"] or 0 for s in summaries), 4)
    p["observations"] = len(observations)
    return p
