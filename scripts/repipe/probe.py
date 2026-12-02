"""Executable predicates about ``fission_cli`` behaviour.

A *probe* is one ``fission_cli`` invocation plus a conjunction of assertions
about what it printed. Two probes define a need: the **probe** asserts the
current bad behaviour and must PASS when the need is filed; the **acceptance**
asserts the desired behaviour and must FAIL. A fix is done when the acceptance
flips to PASS. Everything else in the loop -- the gate, the dedup key, the
builder's definition of done -- reduces to :func:`check` returning the right
boolean, so it is strict rather than forgiving:

* every clause must hold on every repeat; an empty ``expect`` is rejected,
  because a probe that asserts nothing always passes and is not evidence;
* repeats that disagree make the probe ``flaky``, which is never a pass;
* a clause that cannot be evaluated (stdout is not JSON, a path is missing
  where a value was required) fails -- it never passes by default;
* a timeout or a failed spawn is recorded as a run, not raised. Only a
  structural problem (malformed probe, unknown target, sha256 mismatch,
  subcommand outside the allowlist) raises :class:`Unrunnable`, because
  "the probe could not be run" must never be confused with "the behaviour is
  not there".

Probe JSON (``schema`` optional, defaults to v1)::

    {
      "cmd": ["decomp", "{{BIN}}", "--addr", "0x401130", "--json"],
      "contract": true,          # prefix --contract v1 (only valid with --json)
      "timeout_s": 120,
      "repeat": 2,
      "expect": [
        {"exit": 0},
        {"path": "data.functions[*].name", "op": "contains", "value": "main"},
        {"stdout": "not_contains", "value": "halt_baddata"},
        {"wall_ms": "le", "value": 2000},
        {"stdout_bytes": "le", "value": 200000}
      ]
    }

``{{BIN}}`` is replaced by the target binary. Nothing else is substituted.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field

SCHEMA = "fission-repipe/probe/v1"

# Subcommands a probe (and a tester) may run. Deliberately excludes anything that
# executes the target natively (`debug` drives a native debugger unless told
# otherwise), talks to the network, or writes outside a work dir by default.
# `sandbox`, `call` and `verify` run the target only inside Fission's emulator.
ALLOWED_SUBCOMMANDS = frozenset({
    "info", "list", "disasm", "decomp", "strings", "hex", "search", "xrefs", "callgraph",
    "identify", "types", "whatis", "api", "similar", "raw-pcode", "pcode-stages", "nir-stats",
    "pcode-topology", "script", "verify", "sandbox", "call", "quotient", "languages", "schema",
    "skill",
})
# Testers may also record durable decisions (`db name/sig/note`, stored beside
# the arena's copy of the target). Probes may not: they run against the pinned
# target in the repository, and a probe is one command, not a session.
TESTER_ONLY_SUBCOMMANDS = frozenset({"db"})

# Global flags that may precede the subcommand, and whether they take a value.
GLOBAL_FLAGS = {"--no-db": False, "--language": True, "--base": True, "--entry": True}

EVIDENCE_BY_SUBCOMMAND = {"verify": "verifier", "sandbox": "emulator", "call": "emulator"}

PATH_OPS = frozenset({
    "exists", "absent", "eq", "ne", "lt", "le", "gt", "ge",
    "len_eq", "len_ge", "len_le", "contains", "not_contains",
    "matches", "not_matches", "is_null", "not_null",
})
TEXT_OPS = frozenset({"contains", "not_contains", "matches", "not_matches"})
NUM_OPS = frozenset({"le", "ge"})

# Auto-generated identifiers. A predicate that spells one of these asserts a
# rendering, not a property: renumber one local and an over-specified *probe*
# stops matching and reports the defect fixed when it is not, while an
# over-specified *acceptance* keeps finished work looking open forever.
AUTONAME = re.compile(
    r"\b(?:[a-z]{1,3}Var\d+|FUN_[0-9A-Fa-f]{4,}|sub_[0-9A-Fa-f]{4,}|DAT_[0-9A-Fa-f]{4,}"
    r"|LAB_[0-9A-Fa-f]{4,}|local_[0-9A-Fa-f]+|param_\d+|in_[a-z]{2,4}\d*|unaff_[a-z0-9]+"
    r"|extraout_[a-z0-9]+|fission_agg\d+|tmp_[0-9A-Fa-f]{4,})\b"
)


class Unrunnable(Exception):
    """The probe is structurally unusable; it says nothing about behaviour."""


@dataclass
class Run:
    exit: int | None
    timed_out: bool
    wall_ms: int
    stdout: bytes
    stderr: bytes
    spawn_error: str | None = None


@dataclass
class Result:
    probe_id: str
    passed: bool
    flaky: bool
    runs: list = field(default_factory=list)  # per repeat: list of (clause, held, detail)
    walls_ms: list = field(default_factory=list)
    exits: list = field(default_factory=list)

    def to_json(self):
        return {
            "probe_id": self.probe_id, "passed": self.passed, "flaky": self.flaky,
            "exits": self.exits, "walls_ms": self.walls_ms,
            "clauses": [[{"clause": c, "held": h, "detail": d} for c, h, d in run] for run in self.runs],
        }


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def probe_id(probe: dict) -> str:
    """Identity of a probe: its unsubstituted command and its assertions."""
    core = {"cmd": probe.get("cmd"), "contract": bool(probe.get("contract", False)),
            "expect": probe.get("expect")}
    return hashlib.sha256(canonical(core).encode()).hexdigest()[:12]


def subcommand(cmd: list) -> str | None:
    i = 0
    while i < len(cmd):
        tok = cmd[i]
        if tok in GLOBAL_FLAGS:
            i += 2 if GLOBAL_FLAGS[tok] else 1
            continue
        return tok
    return None


def evidence_tier(probe: dict) -> str:
    return EVIDENCE_BY_SUBCOMMAND.get(subcommand(probe.get("cmd") or []), "static")


def normalize(probe) -> dict:
    """Validate a probe and fill defaults. Raises :class:`Unrunnable`."""
    if not isinstance(probe, dict):
        raise Unrunnable("probe is not an object")
    cmd = probe.get("cmd")
    if not isinstance(cmd, list) or not cmd or not all(isinstance(t, str) for t in cmd):
        raise Unrunnable("cmd must be a non-empty list of strings")
    if cmd[0] in ("fission_cli", "./fission", "fission"):
        cmd = cmd[1:]
    if "--contract" in cmd:
        raise Unrunnable("use \"contract\": true instead of spelling --contract in cmd")
    sub = subcommand(cmd)
    if sub not in ALLOWED_SUBCOMMANDS:
        raise Unrunnable(f"subcommand {sub!r} is not in the allowlist")
    if "{{BIN}}" not in cmd and sub not in ("api", "languages", "schema", "skill"):
        raise Unrunnable("cmd does not name the target as {{BIN}}")
    contract = bool(probe.get("contract", False))
    if contract and "--json" not in cmd:
        raise Unrunnable("contract mode requires --json in cmd")
    expect = probe.get("expect")
    if not isinstance(expect, list) or not expect:
        raise Unrunnable("expect must be a non-empty list: a probe that asserts nothing is not evidence")
    for clause in expect:
        _validate_clause(clause)
    repeat = probe.get("repeat", 2)
    timeout = probe.get("timeout_s", 120)
    if not isinstance(repeat, int) or not 1 <= repeat <= 5:
        raise Unrunnable("repeat must be an integer in 1..5")
    if not isinstance(timeout, (int, float)) or not 0 < timeout <= 900:
        raise Unrunnable("timeout_s must be in (0, 900]")
    return {"schema": SCHEMA, "cmd": cmd, "contract": contract, "timeout_s": timeout,
            "repeat": repeat, "expect": expect}


def _validate_clause(c):
    if not isinstance(c, dict):
        raise Unrunnable(f"clause is not an object: {c!r}")
    if "exit" in c:
        if not isinstance(c["exit"], int) or len(c) != 1:
            raise Unrunnable(f"bad exit clause: {c!r}")
        return
    if "exit_in" in c:
        if not isinstance(c["exit_in"], list) or not c["exit_in"] or len(c) != 1:
            raise Unrunnable(f"bad exit_in clause: {c!r}")
        return
    if "path" in c:
        if c.get("op") not in PATH_OPS or not isinstance(c["path"], str):
            raise Unrunnable(f"bad path clause: {c!r}")
        if c["op"] not in ("exists", "absent", "is_null", "not_null") and "value" not in c:
            raise Unrunnable(f"path op {c['op']} needs a value: {c!r}")
        if c["op"] in ("matches", "not_matches"):
            _compile(c["value"])
        _parse_path(c["path"])
        return
    for stream in ("stdout", "stderr"):
        if stream in c:
            if c[stream] not in TEXT_OPS or not isinstance(c.get("value"), str):
                raise Unrunnable(f"bad {stream} clause: {c!r}")
            if c[stream] in ("matches", "not_matches"):
                _compile(c["value"])
            return
    for metric in ("wall_ms", "stdout_bytes"):
        if metric in c:
            if c[metric] not in NUM_OPS or not isinstance(c.get("value"), (int, float)):
                raise Unrunnable(f"bad {metric} clause: {c!r}")
            return
    raise Unrunnable(f"unknown clause: {c!r}")


def _compile(pattern):
    try:
        return re.compile(pattern)
    except (re.error, TypeError) as e:
        raise Unrunnable(f"bad regex {pattern!r}: {e}") from e


def overspecified(probe: dict) -> list:
    """String literals in the assertions that spell an auto-generated name."""
    hits = []
    for c in probe.get("expect", []):
        vals = []
        v = c.get("value")
        if isinstance(v, str):
            vals.append(v)
        elif isinstance(v, list):
            vals.extend(x for x in v if isinstance(x, str))
        for s in vals:
            hits.extend(m.group(0) for m in AUTONAME.finditer(s))
    return sorted(set(hits))


# --- JSON paths -----------------------------------------------------------------

_SEG = re.compile(r"([^.\[\]]+)|\[(\*|-?\d+)\]")
_MISSING = object()


def _parse_path(path: str):
    if not path:
        return []
    segs, pos = [], 0
    for part in path.split("."):
        if not part:
            raise Unrunnable(f"bad path {path!r}")
        for m in _SEG.finditer(part):
            if m.group(1) is not None:
                segs.append(("key", m.group(1)))
            elif m.group(2) == "*":
                segs.append(("all", None))
            else:
                segs.append(("idx", int(m.group(2))))
        rebuilt = "".join(m.group(0) for m in _SEG.finditer(part))
        if rebuilt != part:
            raise Unrunnable(f"bad path {path!r}")
        pos += 1
    return segs


def resolve(doc, path: str):
    """Resolve ``path`` in ``doc``. ``[*]`` maps over a list and yields a list;
    a missing key yields ``_MISSING`` (or is dropped under ``[*]``)."""
    def walk(node, segs):
        if not segs:
            return node
        kind, arg = segs[0]
        rest = segs[1:]
        if kind == "key":
            if isinstance(node, dict) and arg in node:
                return walk(node[arg], rest)
            return _MISSING
        if kind == "idx":
            if isinstance(node, list) and -len(node) <= arg < len(node):
                return walk(node[arg], rest)
            return _MISSING
        if not isinstance(node, list):
            return _MISSING
        out = [walk(x, rest) for x in node]
        return [x for x in out if x is not _MISSING]
    return walk(doc, _parse_path(path))


def _num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def eval_path(doc, clause):
    op, want = clause["op"], clause.get("value")
    got = resolve(doc, clause["path"])
    if op == "exists":
        return got is not _MISSING, f"resolved={got is not _MISSING}"
    if op == "absent":
        return got is _MISSING, f"resolved={got is not _MISSING}"
    if got is _MISSING:
        return False, "path did not resolve"
    short = canonical(got)[:200]
    if op == "is_null":
        return got is None, short
    if op == "not_null":
        return got is not None, short
    if op == "eq":
        return got == want, short
    if op == "ne":
        return got != want, short
    if op in ("lt", "le", "gt", "ge"):
        if not (_num(got) and _num(want)):
            return False, f"not numeric: {short}"
        return {"lt": got < want, "le": got <= want, "gt": got > want, "ge": got >= want}[op], short
    if op in ("len_eq", "len_ge", "len_le"):
        if not isinstance(got, (list, str, dict)):
            return False, f"no length: {short}"
        n = len(got)
        return {"len_eq": n == want, "len_ge": n >= want, "len_le": n <= want}[op], f"len={n}"
    if op in ("contains", "not_contains"):
        if isinstance(got, str):
            hit = isinstance(want, str) and want in got
        elif isinstance(got, list):
            hit = want in got
        elif isinstance(got, dict):
            hit = want in got
        else:
            return False, f"not a container: {short}"
        return (hit if op == "contains" else not hit), short
    # matches / not_matches: a string, or any string element of a list
    rx = re.compile(want)
    items = got if isinstance(got, list) else [got]
    strs = [x for x in items if isinstance(x, str)]
    if not strs:
        return False, f"no strings to match: {short}"
    hit = any(rx.search(s) for s in strs)
    return (hit if op == "matches" else not hit), short


def eval_clause(clause, run: Run, doc):
    if "exit" in clause:
        return run.exit == clause["exit"], f"exit={run.exit}"
    if "exit_in" in clause:
        return run.exit in clause["exit_in"], f"exit={run.exit}"
    if "wall_ms" in clause:
        v = clause["value"]
        ok = run.wall_ms <= v if clause["wall_ms"] == "le" else run.wall_ms >= v
        return ok, f"wall_ms={run.wall_ms}"
    if "stdout_bytes" in clause:
        n, v = len(run.stdout), clause["value"]
        return (n <= v if clause["stdout_bytes"] == "le" else n >= v), f"stdout_bytes={n}"
    for stream in ("stdout", "stderr"):
        if stream in clause:
            text = (run.stdout if stream == "stdout" else run.stderr).decode("utf-8", "replace")
            op, want = clause[stream], clause["value"]
            if op in ("contains", "not_contains"):
                hit = want in text
            else:
                hit = re.search(want, text) is not None
            return (hit if op in ("contains", "matches") else not hit), f"{stream}_len={len(text)}"
    # path clause
    if doc is _MISSING:
        return False, "stdout is not JSON"
    return eval_path(doc, clause)


def build_argv(cli: str, probe: dict, binary: str | None) -> list:
    cmd = [binary if (tok == "{{BIN}}" and binary) else tok for tok in probe["cmd"]]
    head = [cli]
    if probe.get("contract"):
        head += ["--contract", "v1"]
    return head + cmd


def spawn(argv: list, timeout_s: float, cwd: str | None = None) -> Run:
    t0 = time.monotonic()
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout_s, cwd=cwd,
                           stdin=subprocess.DEVNULL)
        return Run(p.returncode, False, int((time.monotonic() - t0) * 1000), p.stdout, p.stderr)
    except subprocess.TimeoutExpired as e:
        return Run(None, True, int((time.monotonic() - t0) * 1000), e.stdout or b"", e.stderr or b"")
    except OSError as e:
        return Run(None, False, int((time.monotonic() - t0) * 1000), b"", b"", str(e))


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check(probe: dict, cli: str, binary: str | None, expect_sha256: str | None = None,
          runner=spawn, cwd: str | None = None) -> Result:
    """Run ``probe`` ``repeat`` times and decide. ``runner(argv, timeout, cwd)`` is
    injectable so the decision logic is testable without a Fission build."""
    p = normalize(probe)
    if binary is not None:
        if not os.path.isfile(binary):
            raise Unrunnable(f"target {binary} does not exist")
        if expect_sha256 and sha256_file(binary) != expect_sha256:
            raise Unrunnable(f"target {binary} does not match the pinned sha256")
    argv = build_argv(cli, p, binary)
    verdicts, runs, walls, exits = [], [], [], []
    for _ in range(p["repeat"]):
        run = runner(argv, p["timeout_s"], cwd)
        try:
            doc = json.loads(run.stdout.decode("utf-8")) if run.stdout.strip() else _MISSING
        except (UnicodeDecodeError, json.JSONDecodeError):
            doc = _MISSING
        outcome = []
        if run.spawn_error:
            outcome.append(({"run": "spawn"}, False, run.spawn_error))
        if run.timed_out:
            # A timeout satisfies only clauses that assert slowness; everything
            # else about the output is unknown and therefore does not hold.
            for c in p["expect"]:
                held = "wall_ms" in c and c["wall_ms"] == "ge" and run.wall_ms >= c["value"]
                outcome.append((c, held, f"timed out after {run.wall_ms} ms"))
        else:
            for c in p["expect"]:
                held, detail = eval_clause(c, run, doc)
                outcome.append((c, bool(held), detail))
        verdicts.append(all(h for _, h, _ in outcome))
        runs.append(outcome)
        walls.append(run.wall_ms)
        exits.append(run.exit)
    flaky = len(set(verdicts)) > 1
    return Result(probe_id(p), all(verdicts) and not flaky, flaky, runs, walls, exits)
