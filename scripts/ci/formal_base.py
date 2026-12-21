"""Recheck the reviewed FVI-12 baseline after the December Cargo.lock updates."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
LOCK = Path("formal/registry/review.json")
PIN = ROOT / "formal/registry/base-revalidation.json"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check_pin(pin, original, proposal):
    require(hashlib.sha256(original).hexdigest() == pin["review_sha256"],
            "unreviewed base lock")
    approved = json.loads(original)
    require(approved["source_sha256"] != pin["source_sha256"], "expected a new digest")
    approved["source_sha256"] = pin["source_sha256"]
    require(json.dumps(approved, sort_keys=True) == json.dumps(proposal, sort_keys=True),
            "unreviewed base inputs or proof changes")


def verify_checkout(base, anchor, revision):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=base, text=True).strip()

    require(base != ROOT and git("rev-parse", "--abbrev-ref", "HEAD") == "HEAD",
            "expected a detached base worktree")
    require(git("rev-parse", "HEAD") == revision and not git("status", "--porcelain"),
            "unexpected base revision or local changes")
    git("merge-base", "--is-ancestor", anchor, revision)
    paths = ["formal", "Cargo.toml", "Cargo.lock", "crates/fission-solver", "xtask/formal.py"]
    require(git("diff", "--name-only", anchor, revision, "--", *paths) == "Cargo.lock",
            "expected only Cargo.lock to change in the formal inputs")


def rerun(base, out, revision):
    def run(name, *args):
        with (out / name).open("x") as log:
            subprocess.run([sys.executable, "xtask/formal.py", *args, "--json"],
                           cwd=base, stdout=log, check=True)
        report = json.loads((out / name).read_bytes())
        require(report["status"] == "passed" and report["source_revision"] == revision,
                "unsuccessful base verification")
        return report

    proof = run("prove.json", "prove", "--replay")
    require(proof["leanchecker"], "empty base replay")
    evidence = str(out / "scalar")
    run("conformance.json", "conformance", "--output", evidence)
    result = run("report.json", "report", "--evidence", evidence)
    require(result["profile"] == "strict" and result["metrics"]["stale_proofs"] == 0
            and result["conformance"]["status"] == "passed", "incomplete base report")


def revalidate(base, out, revision):
    pin = json.loads(PIN.read_bytes())
    stale = json.loads((out / "stale.json").read_bytes())
    require(stale["status"] == "stale" and stale["source_revision"] == revision,
            "expected a stale audit for this base")
    verify_checkout(base, pin["anchor"], revision)
    original = (base / LOCK).read_bytes()
    proposal = out / "proposal.json"
    proc = subprocess.run([sys.executable, "formal/registry/check.py", "--json",
                           "--candidate", str(proposal)], cwd=base, stdout=subprocess.PIPE)
    require(proc.returncode == 1 and json.loads(proc.stdout)["status"] == "candidate",
            "base inspection failed")
    check_pin(pin, original, json.loads(proposal.read_bytes()))
    try:
        (base / LOCK).write_bytes(proposal.read_bytes())
        rerun(base, out, revision)
    finally:
        (base / LOCK).write_bytes(original)
    verify_checkout(base, pin["anchor"], revision)


if __name__ == "__main__":
    revalidate(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), sys.argv[3])
