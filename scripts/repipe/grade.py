"""Grade a tester's answer by running the target in Fission's emulator.

Never natively: the answer is passed to ``fission_cli sandbox`` and the guest's
captured stdout and exit status decide. The solve rate is a *secondary* metric
of this loop -- the primary output is gated needs -- and the grade says how
much it can be trusted:

* ``emulator-accepts``: the emulated program printed its success text and
  exited 0, and every known-wrong input in the answer key was rejected by the
  same emulator (a negative control, so an emulator that "accepts everything"
  cannot grade a solve);
* ``emulator-rejects``: it ran to a guest exit without the success text;
* ``ungradeable``: the emulator did not reach a guest exit, called a libc
  function it has no model for (``metrics.hle_misses``), or the controls
  failed -- the emulator's verdict is not evidence for this target;
* ``no-answer``.
"""

from __future__ import annotations

import json
from pathlib import Path

import probe as probe_mod

HERE = Path(__file__).resolve().parent
TARGETS = HERE / "targets"
MAX_INST = 2_000_000


def targets_index(repo: Path | None = None) -> dict:
    """Every manifest entry by key. An entry is a program (``base``) built at one
    ``variant`` (``base`` for the round-1 builds, else the -O level) for one
    ``arch``; the task statement and answer key belong to the program."""
    manifest = json.loads((TARGETS / "manifest.json").read_text())
    known = ungradeable()
    return {n: {"path": str(TARGETS / t["file"]), "sha256": t["sha256"],
                "base": t.get("base", n), "variant": t.get("variant", "base"),
                "arch": t.get("arch", "x86_64"), "gradeable": n not in known}
            for n, t in manifest["targets"].items()}


def ungradeable() -> dict:
    """Entries whose answer the emulator cannot grade today, with the reason.

    ``targets-check`` keeps this list honest in both directions: an entry that is
    not listed must calibrate, and a listed entry that starts to calibrate must
    be removed. A round never selects a listed entry unless asked to."""
    path = TARGETS / "ungradeable.json"
    return json.loads(path.read_text()) if path.exists() else {}


def load_answer(target: str) -> dict:
    """The answer key of a program; ``target`` may be a manifest key (variant)."""
    base = targets_index().get(target, {}).get("base", target)
    return json.loads((TARGETS / base / "answer.json").read_text())


def emulate(cli, binary: str, arg: str, runner=probe_mod.spawn) -> dict:
    argv = [str(cli), "--no-db", "sandbox", binary, "--json", "--max-inst", str(MAX_INST),
            "--fail-on-budget", "--", arg]
    run = runner(argv, 120, None)
    if run.exit != 0:
        return {"ran": False, "why": f"sandbox exit {run.exit}", "stderr": run.stderr[-500:].decode("utf-8", "replace")}
    try:
        report = json.loads(run.stdout)
    except json.JSONDecodeError:
        return {"ran": False, "why": "sandbox stdout is not JSON"}
    # A libc call the emulator has no model for returns a fallback value and the
    # run carries on to a clean exit, so the guest's verdict is not the
    # program's: serial_check -O0 on AArch64 accepted a wrong prefix through an
    # unmodelled memcmp. Such a run is not evidence either way.
    misses = sorted(((report.get("metrics") or {}).get("hle_misses") or {}))
    if misses:
        return {"ran": False, "why": f"the emulator has no model for {', '.join(misses)}"}
    out = (report.get("guest_output") or {}).get("stdout")
    if out is None or report.get("exit_code") is None:
        return {"ran": False, "why": "no guest exit or no captured stdout"}
    return {"ran": True, "exit_code": report["exit_code"], "stdout": bytes(out).decode("utf-8", "replace")}


def accepted(res: dict, success_text: str) -> bool:
    return res["ran"] and res["exit_code"] == 0 and success_text in res["stdout"]


def grade(cli, binary: str, sha256: str, key: dict, answer: str, runner=probe_mod.spawn) -> dict:
    if not answer:
        return {"verdict": "no-answer"}
    if probe_mod.sha256_file(binary) != sha256:
        return {"verdict": "ungradeable", "why": "target does not match its pinned sha256"}
    controls = []
    for bad in key.get("rejects", []):
        r = emulate(cli, binary, bad, runner)
        controls.append(r)
        if not r["ran"] or accepted(r, key["success_text"]):
            return {"verdict": "ungradeable", "why": f"negative control {bad!r} not rejected", "control": r}
    r = emulate(cli, binary, answer, runner)
    if not r["ran"]:
        return {"verdict": "ungradeable", "why": r["why"]}
    verdict = "emulator-accepts" if accepted(r, key["success_text"]) else "emulator-rejects"
    return {"verdict": verdict, "guest_stdout": r["stdout"][:200], "guest_exit": r["exit_code"],
            "controls": len(controls)}
