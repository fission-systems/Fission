#!/usr/bin/env python3
"""Four-way knowledge-base ablation of fission_cli, measured with a pinned FreshBench.

    kb_ablation.py run CORPUS --freshbench FB --cli FISSION_CLI --label NAME \\
        --legacy-resource-root DIR --fkb-generation DIR [--runs runs] \\
        [--freshbench-repo DIR] [--repo DIR] [--jobs N] [--builds B,...] [--only S] \\
        [--binary-timeout-s S] [--function-timeout-s S] [--budget N] [--force] \\
        [--skip-provenance-overhead]
    kb_ablation.py report RUNS/NAME     rebuild ablation.json/md from the saved runs

Variants, all on the same corpus, fission_cli, function set, jobs, timeouts and
scorer (docs/KB_ABLATION.md):

    baseline           clean staged resource root, no FKB
    legacy             staged root with the legacy FunctionDB/TypeDB, no FKB
    fkb                clean staged root, FISSION_FKB_GENERATION set
    combined           legacy root and FISSION_FKB_GENERATION
    combined-prov-off  combined with FISSION_KNOWLEDGE_PROVENANCE=0: a control
                       for provenance overhead and non-interference, not an arm

FreshBench is an external measuring tool here (dependency direction Fission ->
FreshBench only). Each variant is one `freshbench sweep run` with
`--resource-root` pointing at the staged root; the per-variant environment is
the environment `freshbench` is started with, which it passes on to
fission_cli unchanged. Accuracy, time and peak RSS come from FreshBench's own
files (`sweep report --json`, `rows.jsonl`, checkpoints). FreshBench does not
keep fission_cli's `knowledge_provenance` field, so `--cli` is a capture shim
that runs the real fission_cli with the same arguments and environment and
keeps a copy of its stdout; the provenance metrics are computed here from that
copy, tied to each scored row by binary hash, address and identical code.

The results are Fission-internal diagnostics. They are never FreshBench
results or rankings.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

SCHEMA = "fission/kb-ablation/1"
REPO = Path(__file__).resolve().parents[2]

# FreshBench refuses to measure with telemetry on; so does this runner, and it
# never sets these itself.
TELEMETRY_ENV = ("FRESHBENCH_SENTRY", "FISSION_SENTRY", "SENTRY_DSN")

# Ambient Fission resource and knowledge settings removed from every variant,
# so that only the staged root and the variant's own variables decide what
# fission_cli loads.
CLEAN_ENV_REMOVE = (
    "FISSION_RESOURCE_ROOT",
    "FISSION_SIGNATURE_PATH",
    "FISSION_ROOT",
    "FISSION_SLEIGH_SPEC_DIR",
    "FISSION_GHIDRA_DATA_DIR",
    "FISSION_CONFIG",
    "FISSION_FKB_GENERATION",
    "FISSION_KNOWLEDGE_PROVENANCE",
    "FISSION_KNOWLEDGE_PROVENANCE_LEGACY",
)

# Read by the capture shim, and unset by it before fission_cli starts.
SHIM_CLI_ENV = "KB_ABLATION_CLI"
SHIM_CAPTURE_ENV = "KB_ABLATION_CAPTURE"

LEGACY_RESOURCE_DIRS = ("functions", "types")
LEGACY_FINGERPRINT_DIRS = ("databases/functions", "databases/types", "signatures/functions", "signatures/types")
STATUSES = ("candidate", "eligible", "applied", "rejected", "ambiguous", "superseded")


@dataclass(frozen=True)
class Variant:
    name: str
    legacy: bool
    fkb: bool
    provenance: bool


VARIANTS = (
    Variant("baseline", legacy=False, fkb=False, provenance=True),
    Variant("legacy", legacy=True, fkb=False, provenance=True),
    Variant("fkb", legacy=False, fkb=True, provenance=True),
    Variant("combined", legacy=True, fkb=True, provenance=True),
)
PROVENANCE_OFF = Variant("combined-prov-off", legacy=True, fkb=True, provenance=False)


def variants(provenance_overhead: bool) -> list[Variant]:
    return [*VARIANTS, PROVENANCE_OFF] if provenance_overhead else list(VARIANTS)


# --- hashing and staging ----------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def list_files(directory: Path) -> list[tuple[str, Path]]:
    """(relative path with `/`, path) of every file under `directory`, sorted."""
    if not directory.is_dir():
        return []
    out = [(p.relative_to(directory).as_posix(), p) for p in directory.rglob("*") if p.is_file()]
    return sorted(out)


def dir_fingerprint(directory: Path) -> tuple[int, str]:
    """(file count, sha256 over each file's relative path and content hash)."""
    files = list_files(directory)
    text = "".join(f"{rel}\0{sha256_file(path)}\n" for rel, path in files)
    return len(files), sha256_bytes(text.encode())


def reset_dir(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)


def copy_tree(src: Path, dst: Path) -> None:
    for rel, path in list_files(src):
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)


def stage_resource_root(root: Path, legacy: Path | None) -> dict:
    """A resource root holding nothing optional (`legacy` None) or the legacy
    FunctionDB/TypeDB of `legacy` as `databases/{functions,types}`, plus its
    whole `signatures/` tree. `signatures/fid` always exists, empty unless the
    legacy root brings FID packs. Returns the root and the fingerprint of
    everything staged in it."""
    reset_dir(root)
    for d in ("databases/functions", "databases/types", "signatures/fid"):
        (root / d).mkdir(parents=True, exist_ok=True)
    if legacy is not None:
        for kind in LEGACY_RESOURCE_DIRS:
            # PathConfig's precedence: `databases/<kind>` wins over
            # `signatures/<kind>`, even when empty. The staged root always has
            # the former, so a legacy root's databases must be staged there.
            for src in (legacy / "databases" / kind, legacy / "signatures" / kind):
                if src.is_dir():
                    copy_tree(src, root / "databases" / kind)
                    break
        if (legacy / "signatures").is_dir():
            reset_dir(root / "signatures")
            copy_tree(legacy / "signatures", root / "signatures")
            (root / "signatures/fid").mkdir(parents=True, exist_ok=True)
    files, sha = dir_fingerprint(root)
    return {"root": str(root.resolve()), "files": files, "sha256": sha}


def legacy_fingerprint(legacy: Path) -> str:
    parts = []
    for rel in LEGACY_FINGERPRINT_DIRS:
        files, sha = dir_fingerprint(legacy / rel)
        if files:
            parts.append(f"{rel}:{files}:{sha}")
    return sha256_bytes("\n".join(parts).encode())


# --- environment ------------------------------------------------------------

def telemetry_set(env: dict[str, str]) -> list[str]:
    return [k for k in TELEMETRY_ENV if env.get(k)]


def refuse_telemetry(env: dict[str, str]) -> None:
    """Fail, naming the variables (never their values), when telemetry is on."""
    found = telemetry_set(env)
    if found:
        raise SystemExit(f"kb ablation is a measurement and runs with telemetry off, but "
                         f"{', '.join(found)} {'is' if len(found) == 1 else 'are'} set; unset and run again")


def variant_env(variant: Variant, fkb_generation: str) -> dict[str, str]:
    """The variables a variant sets for fission_cli (on top of the removals)."""
    on = "1" if variant.provenance else "0"
    env = {"FISSION_KNOWLEDGE_PROVENANCE": on, "FISSION_KNOWLEDGE_PROVENANCE_LEGACY": on}
    if variant.fkb:
        env["FISSION_FKB_GENERATION"] = fkb_generation
    return env


def child_env(base: dict[str, str], variant_vars: dict[str, str], cli: Path, capture: Path) -> dict[str, str]:
    """The environment `freshbench` is started with: `base` without telemetry
    and ambient Fission resource settings, plus the variant's variables and the
    capture shim's two."""
    refuse_telemetry(base)
    env = {k: v for k, v in base.items() if k not in CLEAN_ENV_REMOVE}
    env.update(variant_vars)
    env[SHIM_CLI_ENV] = str(cli)
    env[SHIM_CAPTURE_ENV] = str(capture)
    return env


# The same bytes for every variant, so FreshBench's `cli_sha256` names the
# shim and is equal across variants; the real fission_cli is hashed here.
SHIM = """#!/bin/sh
# KB ablation capture shim (scripts/ci/kb_ablation.py): runs the real
# fission_cli with the same arguments and environment, keeps a copy of its
# stdout, prints it unchanged and exits with its status.
real=$KB_ABLATION_CLI
dir=$KB_ABLATION_CAPTURE
unset KB_ABLATION_CLI KB_ABLATION_CAPTURE
if [ -z "$real" ] || [ -z "$dir" ]; then
  echo "kb-ablation shim: KB_ABLATION_CLI and KB_ABLATION_CAPTURE must be set" >&2
  exit 97
fi
out=$(mktemp "$dir/call.XXXXXXXX") || exit 97
for a in "$@"; do printf '%s\\0' "$a"; done > "$out.argv"
"$real" "$@" > "$out"
rc=$?
cat "$out"
echo "$rc" > "$out.rc"
exit "$rc"
"""


def write_shim(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(SHIM)
    path.chmod(0o755)
    return path


# --- captured fission_cli output --------------------------------------------

@dataclass
class Item:
    """One function of one captured fission_cli answer."""
    binary: str
    address: int
    code: str
    name: str | None
    events: list | None
    malformed: bool


def decomp_binary(argv: list[str]) -> str | None:
    """The binary of a `fission_cli ... decomp BINARY ...` call, or None."""
    if "decomp" not in argv:
        return None
    i = argv.index("decomp")
    return argv[i + 1] if i + 1 < len(argv) else None


def valid_events(value) -> bool:
    return isinstance(value, list) and all(
        isinstance(e, dict) and all(isinstance(e.get(k), str) for k in ("kind", "status", "source"))
        for e in value)


def parse_answer(stdout: bytes, binary: str) -> list[Item]:
    """The functions of one fission_cli JSON answer (the shapes FreshBench
    accepts: an array, or an object with `functions` or `results`)."""
    value = json.loads(stdout)
    if isinstance(value, dict):
        value = value.get("functions", value.get("results"))
    if not isinstance(value, list):
        raise ValueError("no results array")
    out = []
    for it in value:
        if not isinstance(it, dict):
            raise ValueError("result entry is not an object")
        address, code = it.get("address"), it.get("code")
        if not isinstance(address, str) or not isinstance(code, str):
            continue
        events = it.get("knowledge_provenance")
        malformed = events is not None and not valid_events(events)
        name = it.get("name") if isinstance(it.get("name"), str) else None
        out.append(Item(binary, int(address, 16), code, name, None if malformed else events, malformed))
    return out


def load_captures(capture: Path) -> tuple[list[Item], dict]:
    """Every function answer captured under `capture`, and call counts."""
    stats = {"calls": 0, "decomp_calls": 0, "incomplete_calls": 0, "failed_calls": 0, "unreadable_calls": 0}
    items: list[Item] = []
    if not capture.is_dir():
        return items, stats
    for argv_path in sorted(capture.glob("call.*.argv")):
        stats["calls"] += 1
        out = argv_path.with_suffix("")
        argv = [a for a in argv_path.read_bytes().decode("utf-8", "surrogateescape").split("\0") if a]
        binary = decomp_binary(argv)
        if binary is None:
            continue
        stats["decomp_calls"] += 1
        rc_path = out.with_name(out.name + ".rc")
        if not rc_path.exists():
            stats["incomplete_calls"] += 1
            continue
        if rc_path.read_text().strip() != "0":
            stats["failed_calls"] += 1
            continue
        try:
            items.extend(parse_answer(out.read_bytes(), binary))
        except (ValueError, json.JSONDecodeError):
            stats["unreadable_calls"] += 1
    return items, stats


def checkpoints(run: Path):
    """(build, project, checkpoint) of every `sweep run` checkpoint, sorted."""
    root = run / "bin"
    for path in sorted(root.glob("*/*/*.json")):
        yield path.parent.parent.name, path.parent.name, json.loads(path.read_text())


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def join_records(run: Path, items: list[Item], binary_sha) -> tuple[list[dict], dict]:
    """FreshBench's checkpointed records, each with the name and provenance of
    the captured answer that produced its code. An answer belongs to a record
    when its binary's sha256 is the record's stripped binary, its address is
    the record's, and its code is the record's code byte for byte."""
    index: dict[tuple[str, int], list[Item]] = {}
    for it in items:
        index.setdefault((binary_sha(it.binary), it.address), []).append(it)
    stats = {"records": 0, "records_with_code": 0, "matched": 0, "unmatched": 0, "inconsistent": 0,
             "malformed_provenance": 0}
    out = []
    for build, project, cp in checkpoints(run):
        for r in cp["records"]:
            stats["records"] += 1
            rec = {"build": build, "project": project, "binary": r["binary"], "function": r["function"],
                   "address": r["address"], "code": r.get("code"), "name": None, "events": None,
                   "capture": "no_output"}
            code = r.get("code")
            if code is not None:
                stats["records_with_code"] += 1
                found = []
                # a Thumb function is requested as address | 1
                for address in (r["address"], r["address"] & ~1) if r["address"] & 1 else (r["address"],):
                    found = [it for it in index.get((cp["stripped_sha256"], address), []) if it.code == code]
                    if found:
                        break
                answers = {canonical([it.name, it.events, it.malformed]) for it in found}
                if not found:
                    rec["capture"] = "unmatched"
                elif len(answers) > 1:
                    rec["capture"] = "inconsistent"
                elif found[0].malformed:
                    rec["capture"] = "malformed_provenance"
                else:
                    rec["capture"] = "matched"
                    rec["name"], rec["events"] = found[0].name, found[0].events
                stats[rec["capture"]] += 1
            out.append(rec)
    return out, stats


# --- C signatures ------------------------------------------------------------

_TOKEN = re.compile(r"[A-Za-z_]\w*|\d[\w.]*|\.\.\.|->|\S")
QUALIFIERS = {"const", "volatile", "restrict", "__restrict", "__restrict__", "__const", "__volatile",
              "__volatile__", "_Atomic"}
STORAGE = {"static", "extern", "inline", "__inline", "__inline__", "_Noreturn", "__extension__", "register",
           "auto", "_Thread_local", "thread_local"}
ATTRIBUTE_CALLS = {"__attribute__", "__attribute", "__asm__", "__asm", "asm", "__declspec"}
TYPE_WORDS = {"void", "char", "short", "int", "long", "signed", "unsigned", "float", "double", "_Bool", "bool",
              "__int128", "_Complex"}
TAGS = {"struct", "union", "enum"}
# The type of a function-pointer parameter: callback signatures are not compared.
CALLBACK = "(*)()"


def strip_c(text: str) -> str:
    """C text without comments, preprocessor lines and literal contents."""
    out, i, n = [], 0, len(text)
    line_start = True
    while i < n:
        c = text[i]
        if line_start and c == "#":
            while i < n and not (text[i] == "\n" and text[i - 1] != "\\"):
                i += 1
            continue
        if c == "\n":
            line_start = True
            out.append(c)
            i += 1
            continue
        if not c.isspace():
            line_start = False
        if text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            out.append(" ")
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            out.append(c + c)
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _match(tokens: list[str], i: int, open_: str, close: str) -> int:
    """Index of the token closing the group opened at `i`, or -1."""
    depth = 0
    for j in range(i, len(tokens)):
        if tokens[j] == open_:
            depth += 1
        elif tokens[j] == close:
            depth -= 1
            if depth == 0:
                return j
    return -1


def _drop_attributes(tokens: list[str]) -> list[str] | None:
    out, i = [], 0
    while i < len(tokens):
        t = tokens[i]
        if t in ATTRIBUTE_CALLS:
            if i + 1 < len(tokens) and tokens[i + 1] == "(":
                end = _match(tokens, i + 1, "(", ")")
                if end < 0:
                    return None
                i = end + 1
            else:
                i += 1
            continue
        if t not in STORAGE and t not in QUALIFIERS:
            out.append(t)
        i += 1
    return out


def _is_ident(t: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z_]\w*", t))


def normalize_type(base: list[str], stars: int) -> str:
    return " ".join(base) + "*" * stars


def _param(tokens: list[str]) -> tuple[str, str] | None:
    """(type, name) of one parameter declaration; name "" when abstract."""
    tokens = _drop_attributes(tokens)
    if not tokens:
        return None
    if "(" in tokens:
        # a function pointer: `base *(*name)(...)` gives (CALLBACK, name)
        i = tokens.index("(")
        end = _match(tokens, i, "(", ")")
        inner = tokens[i + 1:end]
        if end < 0 or any(t in "()[]" for t in inner) or inner[:1] != ["*"] or not _is_ident(inner[-1]):
            return None
        if any(t != "*" for t in inner[:-1]):
            return None
        return (CALLBACK, inner[-1]) if any(t != "*" for t in tokens[:i]) else None
    array = "[" in tokens
    if array:
        i = tokens.index("[")
        if tokens[-1] != "]":
            return None
        tokens = tokens[:i]
    stars = tokens.count("*")
    words = [t for t in tokens if t != "*"]
    if not words or not all(_is_ident(w) for w in words):
        return None
    name = ""
    if len(words) >= 2 and words[-1] not in TYPE_WORDS and words[-2] not in TAGS:
        name, words = words[-1], words[:-1]
    return normalize_type(words, stars + int(array)), name


def _header(tokens: list[str]) -> tuple[str, dict] | None:
    """(name, signature) of the tokens before a function body, or None."""
    tokens = _drop_attributes(tokens)
    if not tokens or tokens[-1] != ")":
        return None
    depth, start = 0, -1
    for j in range(len(tokens) - 1, -1, -1):
        depth += {")": 1, "(": -1}.get(tokens[j], 0)
        if depth == 0:
            start = j
            break
    if start < 1 or not _is_ident(tokens[start - 1]):
        return None
    name, before, inner = tokens[start - 1], tokens[:start - 1], tokens[start + 1:-1]
    if any(t in "()[]=;{}" for t in before):
        return None
    base = [t for t in before if t != "*"]
    # every `*` of the return type follows its type words
    if not base or not all(_is_ident(t) for t in base) or before[:len(base)] != base:
        return None
    params, cur, depth = [], [], 0
    for t in inner:
        if t == "," and depth == 0:
            params.append(cur)
            cur = []
            continue
        depth += {"(": 1, "[": 1, ")": -1, "]": -1}.get(t, 0)
        cur.append(t)
    if cur:
        params.append(cur)
    if params == [["void"]]:
        params = []
    parsed = []
    for p in params:
        if p == ["..."]:
            continue
        one = _param(p)
        if one is None:
            return None
        parsed.append({"type": one[0], "name": one[1]})
    return name, {"return_type": normalize_type(base, before.count("*")), "params": parsed}


def definitions(text: str) -> dict[str, dict | None]:
    """Signature of every function defined at file scope; None for a name
    defined more than once (ambiguous)."""
    tokens = _TOKEN.findall(strip_c(text))
    out: dict[str, dict | None] = {}
    start, i = 0, 0
    while i < len(tokens):
        t = tokens[i]
        if t == ";":
            start = i + 1
        elif t == "{":
            end = _match(tokens, i, "{", "}")
            head = _header(tokens[start:i])
            if head is not None:
                name, sig = head
                out[name] = None if name in out else sig
            if end < 0:
                break
            # a function body ends its definition, also one whose header this
            # parser declines (old-style parameters leave it empty, a complex
            # declarator ends it with `)`); a struct or initializer ends at `;`
            if head is not None or start == i or tokens[i - 1] == ")":
                start = end + 1
            i = end
        i += 1
    return out


def output_signature(code: str, function: str) -> dict | None:
    """The output's definition named `function`, else its only definition."""
    defs = definitions(code)
    if function in defs:
        return defs[function]
    found = [s for s in defs.values() if s is not None]
    return found[0] if len(found) == 1 else None


# --- type comparison ---------------------------------------------------------

def split_type(t: str) -> tuple[str, int]:
    t = t.rstrip()
    stars = len(t) - len(t.rstrip("*"))
    return t[:len(t) - stars].strip(), stars


def canonical_builtin(base: str) -> str | None:
    words = base.split()
    allowed = TYPE_WORDS - {"__int128", "_Complex"} | QUALIFIERS
    if not words or not all(w in allowed for w in words):
        return None
    if len(words) > 1 and "int" in words:
        words = [w for w in words if w != "int"]
    if len(words) > 1 and "signed" in words and "char" not in words:
        words = [w for w in words if w != "signed"]
    return " ".join(sorted(words)) if words else "int"


def type_equivalence(left: str, right: str) -> str:
    """`equal`, `different` or `unknown` (a typedef, tag or pair of callbacks
    the comparison cannot resolve)."""
    (lb, ls), (rb, rs) = split_type(left), split_type(right)
    if CALLBACK in (lb, rb):
        # a built-in type is never a function pointer
        other = rb if lb == CALLBACK else lb
        return "unknown" if canonical_builtin(other) is None else "different"
    if lb == rb:
        return "equal" if ls == rs else "different"
    lc, rc = canonical_builtin(lb), canonical_builtin(rb)
    if lc is None or rc is None:
        return "unknown"
    return "equal" if lc == rc and ls == rs else "different"


def combine(current: str, nxt: str) -> str:
    if "different" in (current, nxt):
        return "different"
    if "unknown" in (current, nxt):
        return "unknown"
    return "equal"


# --- knowledge events --------------------------------------------------------

def is_sha256(value) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdefABCDEF" for c in value)


def _filled(value) -> bool:
    return isinstance(value, str) and value.strip() != ""


def provenance_complete(p) -> bool:
    """Generation, entity, original shard claims, evidence, attestation, target
    context and trust decision are all present."""
    if not isinstance(p, dict):
        return False
    trust = p.get("trust")
    if not (_filled(p.get("generation_id")) and is_sha256(p.get("generation_manifest_sha256"))
            and _filled(p.get("entity_id")) and _filled(p.get("record_id")) and p.get("claims")
            and p.get("evidence_refs") and p.get("target_context") and isinstance(trust, dict)
            and _filled(trust.get("verification")) and _filled(trust.get("consumer_policy"))):
        return False
    claims = p["claims"]
    claims_ok = all(isinstance(c, dict) and _filled(c.get("dataset_id")) and _filled(c.get("record_id"))
                    and is_sha256(c.get("claim_sha256")) and is_sha256(c.get("record_sha256"))
                    and is_sha256(c.get("shard_manifest_sha256")) and c.get("attestation_refs")
                    for c in claims)
    attested = bool(p.get("attestation_refs")) or any(c.get("attestation_refs") for c in claims)
    return claims_ok and attested


def event_trace_complete(e: dict) -> bool:
    """A complete chain, and for an applied prototype or struct layout also a
    complete structural claim."""
    if not provenance_complete(e.get("provenance")):
        return False
    if e["status"] == "applied" and e["kind"] in ("prototype", "struct_fields"):
        return provenance_complete(e.get("structural_provenance"))
    return True


def is_legacy(e: dict) -> bool:
    return e["source"].startswith("legacy_")


def is_fkb(e: dict) -> bool:
    return e["source"] == "fkb"


def applications(e: dict) -> list[dict]:
    return [a for a in e.get("applications") or [] if isinstance(a, dict)]


def token_in_text(text: str, token: str) -> bool:
    return bool(token) and re.search(rf"(?<![A-Za-z0-9_]){re.escape(token)}(?![A-Za-z0-9_])", text) is not None


def prototype_event_correct(e: dict, source: dict, output: dict) -> bool | None:
    result, covered = "equal", set()
    sp, op = source["params"], output["params"]
    if len(sp) != len(op):
        return False
    for app in applications(e):
        location, index = app.get("location"), app.get("parameter_index")
        if location in ("param_name", "param_type"):
            if not isinstance(index, int) or index >= len(sp):
                return False
            if location == "param_name":
                claimed = app.get("field_name")
                if sp[index]["name"] and claimed != sp[index]["name"]:
                    return False
                if op[index]["name"] and claimed != op[index]["name"]:
                    return False
            else:
                result = combine(result, type_equivalence(sp[index]["type"], op[index]["type"]))
            covered.add(index)
        elif location == "return_type":
            result = combine(result, type_equivalence(source["return_type"], output["return_type"]))
        else:
            return False
    if len(covered) != len(sp):
        return False
    return {"equal": True, "different": False}.get(result)


def prototype_correct(e: dict, row: dict | None, source: dict | None, output: dict | None) -> bool | None:
    if source is not None and output is not None:
        return prototype_event_correct(e, source, output)
    # No parsable source or output definition (a macro-only definition, say):
    # fall back to the parameter count FreshBench scored against DWARF.
    types = (row or {}).get("types")
    if not isinstance(types, dict):
        return None
    return types.get("params_output") == types.get("params_truth")


def applied_correct(e: dict, rec: dict, row: dict | None, source: dict | None, output: dict | None) -> bool | None:
    """Whether an applied event is right: True, False, or None (unchecked)."""
    if e["kind"] == "function_name":
        claimed = e.get("name") or ""
        return claimed == rec["function"] and (rec["name"] is None or rec["name"] == claimed)
    if e["kind"] == "prototype":
        return prototype_correct(e, row, source, output)
    if e["kind"] == "struct_fields":
        fields = [a["field_name"] for a in applications(e) if isinstance(a.get("field_name"), str)]
        if not fields:
            return None
        # a promoted layout lists every field of the aggregate, also those the
        # function never touches: one rendered field is enough
        return any(token_in_text(rec["code"] or "", f) for f in fields)
    return None


def attribution_verified(e: dict, rec: dict) -> bool:
    if e["kind"] not in ("function_name", "prototype", "struct_fields"):
        return False
    target = e.get("target_address")
    target_ok = target is None or target == rec["address"]
    if is_fkb(e):
        p = e.get("provenance")
        source_ok = isinstance(p, dict) and bool(p.get("entity_id")) and bool(p.get("record_id")) \
            and bool(p.get("claims")) and is_sha256(p.get("generation_manifest_sha256"))
    else:
        source_ok = is_legacy(e)
    location_ok = _filled(e.get("location"))
    name_ok = True
    if e["kind"] == "function_name":
        name_ok = e.get("name") is not None and rec["name"] is not None and e.get("name") == rec["name"]
    apps_ok = e["kind"] == "function_name" or bool(applications(e))
    return target_ok and source_ok and location_ok and name_ok and apps_ok


def is_conflict(e: dict) -> bool:
    if e["status"] == "ambiguous":
        return True
    if e["status"] in ("superseded", "rejected"):
        return "conflict" in (e.get("reason") or "").lower()
    return False


def rate(num: int, den: int) -> float | None:
    return num / den if den else None


def new_status() -> dict[str, int]:
    return {s: 0 for s in STATUSES}


def knowledge_metrics(records: list[dict], rows: dict, source_sigs: dict) -> dict:
    """Knowledge metrics over every record of a run (docs/KB_ABLATION.md).
    `rows` maps a record's row key to its FreshBench row; `source_sigs` maps it
    to the source definition's signature (None when it could not be parsed)."""
    m = {"functions": len(records), "functions_with_provenance": 0, "functions_with_knowledge_events": 0,
         "functions_with_applied": 0, "events": 0, "status": new_status(), "by_source": {}, "by_kind": {},
         "application_sites": 0, "applications_by_location": {}, "duplicate_events": 0, "applied_checked": 0,
         "applied_correct": 0, "applied_unchecked": 0, "eligible_items": 0, "applied_correct_items": 0,
         "attribution_verified": 0, "trace_complete_records": 0, "trace_complete_applied": 0,
         "conflict_functions": 0, "conflict_events": 0}
    eligible, correct_items, seen = set(), set(), set()
    for rec in records:
        events = rec["events"]
        if not events:
            continue
        key = row_key(rec)
        m["functions_with_provenance"] += 1
        m["functions_with_knowledge_events"] += 1
        any_applied = any_conflict = False
        source = source_sigs.get(key)
        output = None
        if any(e["status"] == "applied" and e["kind"] == "prototype" for e in events) and rec["code"]:
            output = output_signature(rec["code"], rec["function"])
        for e in events:
            m["events"] += 1
            status = e["status"]
            for table, k in ((m["by_source"], e["source"]), (m["by_kind"], e["kind"])):
                counts = table.setdefault(k, new_status())
                if status in counts:
                    counts[status] += 1
            if status in m["status"]:
                m["status"][status] += 1
            p = e.get("provenance")
            entity = f"{p.get('entity_id', '')}:{p.get('record_id', '')}" if isinstance(p, dict) else ""
            identity = (key, e["kind"], status, e["source"], e.get("name") or "", entity)
            if identity in seen:
                m["duplicate_events"] += 1
            seen.add(identity)
            complete = event_trace_complete(e)
            m["trace_complete_records"] += complete
            if is_conflict(e):
                any_conflict = True
                m["conflict_events"] += 1
            item = (key, e["kind"], e.get("name") or "")
            if status == "eligible":
                eligible.add(item)
            if status != "applied":
                continue
            any_applied = True
            apps = applications(e)
            m["application_sites"] += len(apps)
            for a in apps:
                loc = str(a.get("location"))
                m["applications_by_location"][loc] = m["applications_by_location"].get(loc, 0) + 1
            m["trace_complete_applied"] += complete
            m["attribution_verified"] += attribution_verified(e, rec)
            verdict = applied_correct(e, rec, rows.get(key), source, output)
            if verdict is None:
                m["applied_unchecked"] += 1
            else:
                m["applied_checked"] += 1
                if verdict:
                    m["applied_correct"] += 1
                    correct_items.add(item)
        m["functions_with_applied"] += any_applied
        m["conflict_functions"] += any_conflict
    m["eligible_items"] = len(eligible)
    m["applied_correct_items"] = len(correct_items & eligible)
    m["knowledge_precision"] = rate(m["applied_correct"], m["applied_checked"])
    m["knowledge_recall"] = rate(m["applied_correct_items"], m["eligible_items"])
    m["application_rate"] = rate(m["functions_with_applied"], m["functions"]) or 0.0
    m["attribution_accuracy"] = rate(m["attribution_verified"], m["status"]["applied"])
    m["conflict_rate"] = rate(m["conflict_functions"], m["functions_with_knowledge_events"])
    m["conflict_event_rate"] = rate(m["conflict_events"], m["events"])
    m["trace_completeness"] = rate(m["trace_complete_records"], m["events"])
    m["trace_completeness_applied"] = rate(m["trace_complete_applied"], m["status"]["applied"])
    m["wrong_knowledge_rate"] = None if m["knowledge_precision"] is None else 1.0 - m["knowledge_precision"]
    return m


# --- FreshBench files ---------------------------------------------------------

def build_name(arch: str, compiler: str, config: str) -> str:
    """FreshBench's build directory name: unprefixed on x86-64."""
    return f"{compiler}-{config}" if arch == "x86_64" else f"{arch}-{compiler}-{config}"


def row_key(rec: dict) -> tuple[str, str, str, str]:
    return rec["build"], rec["project"], rec["binary"], rec["function"]


def read_rows(run: Path) -> dict:
    out = {}
    for line in (run / "rows.jsonl").read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            out[(build_name(r["arch"], r["compiler"], r["config"]), r["project"], r["binary"], r["function"])] = r
    return out


def source_signatures(corpus: Path, records: list[dict]) -> dict:
    """Source signature of every record with an applied prototype, from the
    source file FreshBench's `truth/<build>/<project>/targets.json` names."""
    wanted = {row_key(r) for r in records
              if any(e["status"] == "applied" and e["kind"] == "prototype" for e in r["events"] or [])}
    targets, parsed, out = {}, {}, {}
    for key in sorted(wanted):
        build, project, binary, function = key
        if (build, project) not in targets:
            path = corpus / "truth" / build / project / "targets.json"
            targets[(build, project)] = json.loads(path.read_text()) if path.exists() else {}
        funcs = targets[(build, project)].get("binaries", {}).get(binary, {}).get("functions", [])
        source_path = next((f.get("source_path") for f in funcs if f.get("name") == function), None)
        if not source_path:
            out[key] = None
            continue
        if source_path not in parsed:
            file = corpus / source_path
            parsed[source_path] = definitions(file.read_text(errors="replace")) if file.exists() else {}
        out[key] = parsed[source_path].get(function)
    return out


def quality(rep: dict) -> dict:
    o = rep["overall"]
    return {"rows": o["rows"], "scored": o["scored"], "perfect": o["perfect"],
            "perfect_rate": rate(o["perfect"], o["rows"]), "branching_rows": o.get("branching_rows", 0),
            "branching_perfect": o.get("branching_perfect", 0), "strict_perfect": o.get("strict_perfect", 0),
            "joern_perfect": o.get("joern_perfect", 0), "types_perfect": o["types_perfect"],
            "types_perfect_rate": rate(o["types_perfect"], o["rows"]), "distance": o["distance"],
            "unscored": rep.get("unscored", 0), "failures": rep.get("failures", {})}


def cost(rep: dict) -> dict:
    t = rep["timing"]
    return {"decompile_wall_s": t["decompile_wall_s"], "decompile_cpu_s": t["decompile_cpu_s"],
            "cpu_ms_per_function": t["cpu_ms_per_function"], "peak_rss_mb": t["max_rss_mb"],
            "score_wall_s": t.get("score_wall_s", 0.0), "tool_calls": t.get("tool_calls", 0),
            "failed_calls": t.get("failed_calls", 0)}


def same_output(x: dict | None, y: dict | None) -> bool:
    return x is not None and y is not None and all(
        x.get(f) == y.get(f) for f in ("outcome", "code_sha256", "failure"))


def outputs_identical(a: dict, b: dict) -> tuple[bool, int, int]:
    """(no row changed, rows compared, rows whose outcome, output hash or
    failure differ or that only one side has)."""
    keys = set(a) | set(b)
    changed = sum(not same_output(a.get(k), b.get(k)) for k in keys)
    return changed == 0, len(keys), changed


def provenance_overhead(on: dict, off: dict, rows_on: dict, rows_off: dict) -> dict:
    identical, compared, changed = outputs_identical(rows_on, rows_off)
    c_on, c_off = on["cost"], off["cost"]
    delta = c_on["cpu_ms_per_function"] - c_off["cpu_ms_per_function"]
    return {"on_label": "combined", "off_label": "combined-prov-off", "rows_compared": compared,
            "rows_identical": rows_on == rows_off, "outputs_identical": identical, "changed_outputs": changed,
            "cpu_ms_per_function_on": c_on["cpu_ms_per_function"],
            "cpu_ms_per_function_off": c_off["cpu_ms_per_function"], "cpu_ms_per_function_delta": delta,
            "cpu_overhead_pct": 100.0 * delta / c_off["cpu_ms_per_function"] if c_off["cpu_ms_per_function"] > 0
            else None,
            "wall_s_on": c_on["decompile_wall_s"], "wall_s_off": c_off["decompile_wall_s"],
            "wall_s_delta": c_on["decompile_wall_s"] - c_off["decompile_wall_s"],
            "peak_rss_mb_on": c_on["peak_rss_mb"], "peak_rss_mb_off": c_off["peak_rss_mb"],
            "peak_rss_mb_delta": c_on["peak_rss_mb"] - c_off["peak_rss_mb"],
            "provenance_events_on": on["knowledge"]["events"], "provenance_events_off": off["knowledge"]["events"]}


# --- the ablation -------------------------------------------------------------

def git_state(repo: Path | None) -> dict | None:
    if repo is None:
        return None

    def git(*args):
        r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else None
    status = git("status", "--porcelain", "--untracked-files=no")
    return {"commit": git("rev-parse", "HEAD") or "", "dirty": bool(status)}


def pinned_freshbench_commit() -> str | None:
    try:
        import freshbench_corpus
    except ImportError:
        return None
    return freshbench_corpus.FRESHBENCH_COMMIT


def freshbench_identity(freshbench: Path, repo: Path | None) -> dict:
    version = subprocess.run([str(freshbench), "--version"], capture_output=True, text=True)
    git = git_state(repo)
    pinned = pinned_freshbench_commit()
    return {"path": str(freshbench), "sha256": sha256_file(freshbench), "version": version.stdout.strip(),
            "commit": git["commit"] if git else None, "dirty": git["dirty"] if git else None,
            "pinned_commit": pinned, "matches_pin": (git["commit"] == pinned) if git and pinned else None}


def layout(base: Path, name: str) -> dict[str, Path]:
    return {"run": base / name, "input": base / "inputs" / f"{name}.json",
            "capture": base / "capture" / name, "report": base / "reports" / f"{name}.json"}


def sweep_command(a: dict, variant: str, shim: Path, base: Path, resource_root: str) -> list[str]:
    cmd = [a["freshbench"], "sweep", "run", a["corpus"], "--cli", str(shim), "--repo", a["repo"],
           "--label", variant, "--runs", str(base), "--resource-root", resource_root,
           "--jobs", str(a["jobs"]), "--binary-timeout-s", str(a["binary_timeout_s"]),
           "--function-timeout-s", str(a["function_timeout_s"])]
    if a["budget"] is not None:
        cmd += ["--budget", str(a["budget"])]
    if a["builds"]:
        cmd += ["--builds", ",".join(a["builds"])]
    if a["only"]:
        cmd += ["--only", a["only"]]
    if a["force"]:
        cmd.append("--force")
    return cmd


def run(args: argparse.Namespace, environ: dict[str, str] | None = None) -> Path:
    environ = dict(os.environ if environ is None else environ)
    refuse_telemetry(environ)
    base = (args.runs / args.label).resolve()
    base.mkdir(parents=True, exist_ok=True)
    cli = args.cli.resolve()
    fkb = args.fkb_generation.resolve()
    manifest = fkb / "generation.json"
    if not manifest.is_file():
        raise SystemExit(f"FKB generation {fkb} has no generation.json")
    legacy = args.legacy_resource_root.resolve()
    if not any((legacy / d).is_dir() for d in LEGACY_FINGERPRINT_DIRS):
        raise SystemExit(f"legacy resource root {legacy} has no legacy databases/functions or databases/types")
    cli_sha = sha256_file(cli)
    config = {
        "schema": SCHEMA, "label": args.label, "corpus": str(args.corpus.resolve()),
        "freshbench": str(args.freshbench.resolve()), "repo": str(args.repo.resolve()),
        "cli": str(cli), "cli_sha256": cli_sha, "jobs": args.jobs, "builds": args.builds, "only": args.only,
        "binary_timeout_s": args.binary_timeout_s, "function_timeout_s": args.function_timeout_s,
        "budget": args.budget, "force": args.force, "provenance_overhead": not args.skip_provenance_overhead,
        "legacy_resource_root": str(legacy), "legacy_resource_root_sha256": legacy_fingerprint(legacy),
        "fkb_generation": str(fkb), "fkb_generation_manifest_sha256": sha256_file(manifest),
        "fkb_generation_id": json.loads(manifest.read_text()).get("generation_id", ""),
        "freshbench_identity": freshbench_identity(args.freshbench.resolve(), args.freshbench_repo),
        "fission_git": git_state(args.repo.resolve()),
    }
    stages = {False: stage_resource_root(base / "resources/empty", None),
              True: stage_resource_root(base / "resources/legacy", legacy)}
    shim = write_shim(base / "shim" / "fission_cli")
    for v in variants(config["provenance_overhead"]):
        paths = layout(base, v.name)
        vars_ = variant_env(v, config["fkb_generation"])
        vin = {"label": v.name, "resource_root": stages[v.legacy], "legacy": v.legacy, "fkb": v.fkb,
               "provenance": v.provenance, "env": vars_, "env_remove": list(CLEAN_ENV_REMOVE),
               "cli": str(cli), "cli_sha256": cli_sha,
               "legacy_resource_root_sha256": config["legacy_resource_root_sha256"],
               "fkb_generation": config["fkb_generation"],
               "fkb_generation_manifest_sha256": config["fkb_generation_manifest_sha256"],
               "freshbench_sha256": config["freshbench_identity"]["sha256"]}
        if not args.force and paths["input"].is_file() and json.loads(paths["input"].read_text()) != vin:
            raise SystemExit(f"variant {v.name} in {base} was made with other resources, environment, "
                             "fission_cli or freshbench; use another --label or --force")
        if args.force and paths["capture"].exists():
            shutil.rmtree(paths["capture"])
        paths["capture"].mkdir(parents=True, exist_ok=True)
        # recorded before decompiling, so that checkpoints an interrupted
        # session leaves behind are never resumed under other inputs
        paths["input"].parent.mkdir(parents=True, exist_ok=True)
        paths["input"].write_text(json.dumps(vin, indent=2, sort_keys=True) + "\n")
        env = child_env(environ, vars_, cli, paths["capture"])
        cmd = sweep_command(config, v.name, shim, base, stages[v.legacy]["root"])
        print(f"kb ablation {args.label}: {v.name}", file=sys.stderr, flush=True)
        if subprocess.run(cmd, env=env).returncode != 0:
            raise SystemExit(f"freshbench sweep run failed for variant {v.name}")
        report = subprocess.run([config["freshbench"], "sweep", "report", str(paths["run"]), "--json"],
                                env=env, capture_output=True, text=True)
        if report.returncode != 0:
            raise SystemExit(f"freshbench sweep report failed for variant {v.name}: {report.stderr.strip()}")
        rep = report.stdout
        paths["report"].parent.mkdir(parents=True, exist_ok=True)
        paths["report"].write_text(rep)
    if sha256_file(cli) != cli_sha:
        raise SystemExit(f"{cli} changed while the ablation ran; its results are void")
    (base / "config.json").write_text(json.dumps(config, indent=2, sort_keys=True) + "\n")
    write_report(base)
    return base


def build_report(base: Path) -> dict:
    """The ablation report of the variant runs under `base`, from files only."""
    config = json.loads((base / "config.json").read_text())
    corpus = Path(config["corpus"])
    hashes: dict[str, str] = {}

    def binary_sha(path: str) -> str:
        if path not in hashes:
            hashes[path] = sha256_file(Path(path)) if Path(path).is_file() else ""
        return hashes[path]

    out_variants, all_rows, identity = {}, {}, None
    for v in variants(config["provenance_overhead"]):
        paths = layout(base, v.name)
        rep = json.loads(paths["report"].read_text())
        rows = read_rows(paths["run"])
        items, call_stats = load_captures(paths["capture"])
        records, join_stats = join_records(paths["run"], items, binary_sha)
        sigs = source_signatures(corpus, records)
        this = (rep["cli_sha256"], rep["scorer"], rep["corpus_id"])
        if identity is None:
            identity = this
        elif this != identity:
            raise SystemExit(f"variant {v.name} differs from the others in fission_cli shim, scorer or "
                             "function set; the variants are not comparable")
        capture = {**call_stats, **join_stats}
        capture["complete"] = all(capture[k] == 0 for k in ("unmatched", "inconsistent", "malformed_provenance",
                                                            "unreadable_calls"))
        out_variants[v.name] = {"label": v.name, "quality": quality(rep), "cost": cost(rep),
                                "knowledge": knowledge_metrics(records, rows, sigs), "capture": capture}
        all_rows[v.name] = rows
    overhead = None
    if config["provenance_overhead"]:
        overhead = provenance_overhead(out_variants["combined"], out_variants["combined-prov-off"],
                                       all_rows["combined"], all_rows["combined-prov-off"])
    keep = ("label", "corpus", "cli", "cli_sha256", "jobs", "builds", "only", "binary_timeout_s",
            "function_timeout_s", "budget", "legacy_resource_root", "legacy_resource_root_sha256",
            "fkb_generation", "fkb_generation_manifest_sha256", "fkb_generation_id", "freshbench_identity",
            "fission_git")
    report = {"schema": SCHEMA, **{k: config[k] for k in keep},
              "shim_sha256": identity[0], "scorer": identity[1], "corpus_id": identity[2],
              "variants": out_variants, "provenance_overhead": overhead}
    return report


def write_report(base: Path) -> dict:
    report = build_report(base)
    (base / "ablation.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    (base / "ablation.md").write_text(render_report(report))
    return report


def pct(v) -> str:
    return "-" if v is None else f"{100.0 * v:.1f}%"


def ratio(v) -> str:
    return "-" if v is None else f"{v:.3f}"


DEFINITIONS = """Metric definitions (docs/KB_ABLATION.md):
- application rate: functions with at least one applied knowledge event / all functions
- precision: correct checked applied events / checked applied events (names exact; prototypes against source \
signatures; struct fields rendered)
- recall: distinct (function, kind, name) items eligible and correctly applied / distinct eligible items
- attribution: applied events whose source/target/location/application sites verify / applied events
- conflict rate: functions with an ambiguous or conflict-reason superseded/rejected event / functions with \
knowledge events
- trace completeness: events with a complete provenance chain / all knowledge events
- wrong knowledge rate: 1 - precision over checked applied events
"""


def render_report(r: dict) -> str:
    fb = r["freshbench_identity"]
    git = r["fission_git"] or {}
    s = (f"# KB ablation {r['label']}\n\n"
         "Fission-internal diagnostic. Not a FreshBench result and not a ranking.\n\n"
         f"- schema `{r['schema']}`\n"
         f"- corpus `{r['corpus']}` (function set `{r['corpus_id']}`)\n"
         f"- fission_cli sha256 `{r['cli_sha256'][:16]}` at `{git.get('commit', '')}`"
         f"{' (dirty)' if git.get('dirty') else ''}\n"
         f"- FreshBench `{fb['version']}`, sha256 `{fb['sha256'][:16]}`, commit `{fb['commit'] or 'unknown'}`"
         f"{' (dirty)' if fb['dirty'] else ''}; Fission's pin `{fb['pinned_commit']}`"
         f"{'' if fb['matches_pin'] else ' (NOT the pinned commit)' if fb['matches_pin'] is False else ''}\n"
         f"- scorer `{r['scorer']}`, budget {r['budget'] if r['budget'] is not None else 'default'}, "
         f"{r['jobs']} job(s)\n"
         f"- legacy resource root `{r['legacy_resource_root']}` (sha256 `{r['legacy_resource_root_sha256']}`)\n"
         f"- FKB generation `{r['fkb_generation_id']}` (`{r['fkb_generation']}`, manifest "
         f"`{r['fkb_generation_manifest_sha256'][:16]}`)\n\n")
    s += ("| variant | rows | scored | perfect | perfect % | types perfect % | mean GED | CPU ms/fn | peak RSS MB "
          "| app rate | precision | recall | attribution | conflict | trace | wrong KB |\n")
    s += "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n"
    for name, v in r["variants"].items():
        q, k, c = v["quality"], v["knowledge"], v["cost"]
        mean = q["distance"] / q["scored"] if q["scored"] else 0.0
        s += (f"| {name} | {q['rows']} | {q['scored']} | {q['perfect']} | {pct(q['perfect_rate'])} | "
              f"{pct(q['types_perfect_rate'])} | {mean:.1f} | {c['cpu_ms_per_function']:.1f} | "
              f"{c['peak_rss_mb']:.1f} | {pct(k['application_rate'])} | {ratio(k['knowledge_precision'])} | "
              f"{ratio(k['knowledge_recall'])} | {ratio(k['attribution_accuracy'])} | {ratio(k['conflict_rate'])} | "
              f"{ratio(k['trace_completeness'])} | {ratio(k['wrong_knowledge_rate'])} |\n")
    s += ("\n## Knowledge events\n\n| variant | functions | with events | with applied | events | candidate | eligible "
          "| applied | rejected | ambiguous | superseded | application sites | duplicate events |\n"
          "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
    for name, v in r["variants"].items():
        k, st = v["knowledge"], v["knowledge"]["status"]
        s += (f"| {name} | {k['functions']} | {k['functions_with_knowledge_events']} | {k['functions_with_applied']} "
              f"| {k['events']} | " + " | ".join(str(st[x]) for x in STATUSES)
              + f" | {k['application_sites']} | {k['duplicate_events']} |\n")
    s += ("\n## Events by source\n\n| variant | source | " + " | ".join(STATUSES) + " |\n|---|---|"
          + "---:|" * len(STATUSES) + "\n")
    for name, v in r["variants"].items():
        for source, st in sorted(v["knowledge"]["by_source"].items()):
            s += f"| {name} | {source} | " + " | ".join(str(st[x]) for x in STATUSES) + " |\n"
    s += ("\n## Capture\n\nEach record of FreshBench's checkpoints is tied to the fission_cli answer that produced "
          "its code. Knowledge metrics of a variant whose capture is not complete are partial.\n\n"
          "| variant | decomp calls | failed | incomplete | unreadable | records | with code | matched | unmatched "
          "| inconsistent | malformed provenance | complete |\n|---|" + "---:|" * 10 + "---|\n")
    for name, v in r["variants"].items():
        c = v["capture"]
        s += (f"| {name} | {c['decomp_calls']} | {c['failed_calls']} | {c['incomplete_calls']} | "
              f"{c['unreadable_calls']} | {c['records']} | {c['records_with_code']} | {c['matched']} | "
              f"{c['unmatched']} | {c['inconsistent']} | {c['malformed_provenance']} | "
              f"{'yes' if c['complete'] else 'PARTIAL'} |\n")
    o = r["provenance_overhead"]
    if o:
        overhead = "-" if o["cpu_overhead_pct"] is None else f"{o['cpu_overhead_pct']:+.1f}%"
        s += (f"\n## Provenance overhead\n\n- compared `{o['on_label']}` vs `{o['off_label']}`: {o['rows_compared']} "
              f"rows, outputs identical: {str(o['outputs_identical']).lower()}, rows identical: "
              f"{str(o['rows_identical']).lower()}, changed outputs: {o['changed_outputs']}\n"
              f"- CPU ms/function: {o['cpu_ms_per_function_on']:.1f} on vs {o['cpu_ms_per_function_off']:.1f} off "
              f"(delta {o['cpu_ms_per_function_delta']:+.1f} ms, {overhead}); wall: {o['wall_s_on']:.2f}s vs "
              f"{o['wall_s_off']:.2f}s; peak RSS: {o['peak_rss_mb_on']:.1f} MB vs {o['peak_rss_mb_off']:.1f} MB\n"
              f"- provenance events: {o['provenance_events_on']} on vs {o['provenance_events_off']} off\n")
    s += "\n" + DEFINITIONS
    s += "\nCost figures include the capture shim (one `sh` and one copy of stdout per fission_cli call).\n"
    return s


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run every variant and write ablation.json/md")
    r.add_argument("corpus", type=Path, help="FreshBench corpus root (the directory `sweep run` reads)")
    r.add_argument("--freshbench", type=Path, required=True, help="the pinned freshbench binary")
    r.add_argument("--freshbench-repo", type=Path, help="the FreshBench checkout it was built from (commit)")
    r.add_argument("--cli", type=Path, required=True, help="the fission_cli to measure")
    r.add_argument("--repo", type=Path, default=REPO, help="the Fission checkout the CLI was built from")
    r.add_argument("--label", required=True, help="results go to <runs>/<label>")
    r.add_argument("--runs", type=Path, default=Path("runs"))
    r.add_argument("--legacy-resource-root", type=Path, required=True,
                   help="legacy FunctionDB/TypeDB resource root (databases/, signatures/)")
    r.add_argument("--fkb-generation", type=Path, required=True,
                   help="verified FKB generation directory (holding generation.json)")
    r.add_argument("--jobs", type=int, default=0)
    r.add_argument("--builds", type=lambda s: [b for b in s.split(",") if b], default=[])
    r.add_argument("--only")
    r.add_argument("--binary-timeout-s", type=int, default=1800)
    r.add_argument("--function-timeout-s", type=int, default=300)
    r.add_argument("--budget", type=int, help="GED budget (default: FreshBench's)")
    r.add_argument("--force", action="store_true", help="decompile again what is checkpointed")
    r.add_argument("--skip-provenance-overhead", action="store_true", help="skip the combined-prov-off control")
    rep = sub.add_parser("report", help="rebuild ablation.json/md from a finished ablation directory")
    rep.add_argument("base", type=Path)
    args = p.parse_args(argv)
    base = run(args) if args.cmd == "run" else args.base
    if args.cmd == "report":
        write_report(base)
    print((base / "ablation.md").read_text(), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
