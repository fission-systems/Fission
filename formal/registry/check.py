#!/usr/bin/env python3
"""Audit the solver registry and emit a fresh, revision-bound coverage report."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from catalog import HERE, PREFIX, fingerprint, load, ordered, read, require, scalar
from evidence import conformance, inputs, inspect, retry, review

LOCK = HERE / "review.json"
CRITERIA = ("registered", "specified", "proven", "conformance_tested",
            "refined", "implementation_verified")


def proof_status(t):
    if t["theorems"]:
        return "passed"
    return "unsupported" if t["id"] == PREFIX + "dag.opaque" else "not_run"


def maturity(proof, reasons, tested):
    if reasons or proof != "passed":
        return 0
    return 3 if tested else 2


def target_status(t, reasons, attempt):
    proof = proof_status(t)
    status = attempt["status"] if t["test_ids"] else "not_run"
    stale = bool(t["test_ids"]) and attempt["stale"]
    level = maturity(proof, reasons, status == "passed" and not stale)
    return dict(**t, verification_level=f"F{level}", proof_status=proof,
                conformance_status=status, conformance_stale=stale,
                implementation_link="tested" if level == 3 else "none",
                stale=bool(reasons), stale_inputs=reasons)


def shared_changes(expected, current, targets):
    require(expected.keys() == current.keys(), "unknown review fields")
    require(expected["targets"].keys() == targets.keys(), "missing or extra reviewed IDs")
    names = current["theorems"]
    require(expected["theorems"].keys() == names.keys(), "unreviewed theorem binding")
    return [k for k in current if k not in ("targets", "theorems")
            and scalar.canonical(expected[k]) != scalar.canonical(current[k])]


def classify(targets, expected, current, attempt):
    """Consumers inherit stale evidence in dependency order."""
    shared = shared_changes(expected, current, targets)
    names = current["theorems"]
    results = {}
    for key in ordered(targets):
        t = targets[key]
        reasons = shared.copy()
        if expected["targets"][key] != current["targets"][key]:
            reasons.append("target definition")
        reasons.extend(n for n in t["theorems"] if names[n] != expected["theorems"][n])
        reasons.extend(d for d in t["dependencies"] if results[d]["stale"])
        results[key] = target_status(t, reasons, attempt)
    return dict(sorted(results.items()))


def coverage(results):
    levels = {k: int(t["verification_level"][1:]) for k, t in results.items()}
    metrics, missing = thresholds(levels)
    metrics["stale_proofs"] = sum(t["stale"] and bool(t["theorems"]) for t in results.values())
    metrics["conditional_fact_consumers"] = sum(
        levels[k] >= 2 and k.startswith((PREFIX + "known.", PREFIX + "range.")) for k in results)
    metrics["unsupported"] = sum(t["proof_status"] == "unsupported" for t in results.values())
    metrics["remaining_proof_obligations"] = len(missing["proven"])
    return metrics, missing


def validate_base(base):
    digest = fingerprint({k: v for k, v in base.items() if k != "report_sha256"})
    require(base["schema_version"] == 1 and base["report_sha256"] == digest, "changed base report")
    history = base["failures"].copy()
    require(all(k == fingerprint(v) for k, v in history.items()), "modified failure")
    return history


def level_changes(old, results):
    require(old.keys() <= results.keys(), "removed targets require a retirement migration")
    changed = {}
    for key in sorted(old):
        before = old[key]["verification_level"]
        after = results[key]["verification_level"]
        if before != after:
            changed[key] = [before, after]
    return dict(original_denominator=len(old), added=sorted(results.keys() - old.keys()),
                removed=[], changed_levels=changed)


def check_rerun(previous, history, attempt):
    if previous["status"] in ("passed", "not_run"):
        require(not (history and previous.get("stale")), "stale pass cannot retire a failure")
        return
    key = fingerprint(previous)
    require(history.get(key) == previous, "deleted failure")
    require(attempt["status"] != "not_run", "missing rerun after failure")
    require(attempt.get("rerun_of") == key, "use --retry-output for a fresh rerun")
    require(not attempt["stale"], "stale rerun")
    check_population(previous["report"], attempt["report"])


def check_population(previous, current):
    for key in ("seed", "wire_sha256", "semantics_version"):
        if key in previous:
            require(current.get(key) == previous[key], f"rerun changed {key}")


def current_attempt(args, targets, meta, lean):
    base = read(args.base) if args.base else None
    rerun = None
    if getattr(args, "retry_output", None):
        require(base is not None, "retry requires a trusted base")
        validate_base(base)
        rerun = retry(args, base["conformance"])
    attempt = conformance(args, targets, meta, lean)
    if rerun:
        attempt["rerun_of"] = rerun
    return base, attempt


def compare_base(base, results, attempt):
    """Never import success from another run. Keep earlier failures for audit."""
    history = {}
    delta = None
    if base is not None:
        history = validate_base(base)
        delta = level_changes(base["targets"], results)
        check_rerun(base["conformance"], history, attempt)
    if attempt["status"] not in ("passed", "not_run"):
        history[fingerprint(attempt)] = attempt
    return delta, history


def audit_status(attempt, results, delta):
    if attempt["status"] not in ("passed", "not_run"):
        return attempt["status"]
    if attempt["stale"] or any(t["stale"] for t in results.values()):
        return "stale"
    if delta and any(old > new for old, new in delta["changed_levels"].values()):
        return "regression"
    return "passed"


def write_candidate(args, meta, current):
    require(args.candidate.resolve() != LOCK, "write candidates outside the review lock")
    require(meta == inputs(args.timeout), "inputs changed during inspection")
    with args.candidate.open("x") as out:
        json.dump(current, out, indent=2, sort_keys=True)
        out.write("\n")
    return {"status": "candidate", "reason": "requires independent review"}, 1


def check(args):
    meta = inputs(args.timeout)
    targets = load()
    lean, proofs = inspect(targets, args.timeout)
    current = review(targets, meta, proofs)
    if args.candidate:
        return write_candidate(args, meta, current)
    expected = read(LOCK)
    base, attempt = current_attempt(args, targets, meta, lean)
    results = classify(targets, expected, current, attempt)
    metrics, missing = coverage(results)
    delta, history = compare_base(base, results, attempt)
    require(meta == inputs(args.timeout) and expected == read(LOCK), "inputs changed during audit")
    status = audit_status(attempt, results, delta)
    report = dict(schema_version=1, status=status, **meta, lean=lean,
                  profile=current["profile"], review_sha256=fingerprint(expected),
                  theorems=proofs, targets=results, metrics=metrics, missing=missing,
                  conformance=attempt, failures=history, delta=delta)
    report["report_sha256"] = fingerprint(report)
    return report, {"passed": 0, "timeout": 3, "tool_error": 2}.get(status, 1)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit the full report")
    parser.add_argument("--timeout", type=int, default=300, help="seconds per subprocess")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--retry-output", type=Path, help="rerun a failed base into a new directory")
    mode.add_argument("--evidence", type=Path, help="FVI-05 output directory")
    parser.add_argument("--base", type=Path, help="prior full registry report")
    parser.add_argument("--candidate", type=Path, help="write review proposal only (exit 1)")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("use a positive timeout")
    if args.candidate and any((args.evidence, args.base, args.retry_output)):
        parser.error("use a positive timeout and generate review candidates separately")
    return args


def main():
    args = parse_args()
    try:
        report, code = check(args)
    except subprocess.TimeoutExpired as error:
        report, code = dict(status="timeout", reason=str(error)), 3
    except subprocess.CalledProcessError as error:
        report, code = dict(status="tool_error", reason=f"{error} {error.output or ''}"), 2
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        report, code = dict(status="invalid", reason=str(error)), 2
    if args.json:
        print(scalar.canonical(report), end="")
    else:
        print_summary(report)
    return code


def print_summary(report):
    print("Registry", report["status"])
    if "reason" in report:
        print(report["reason"])
    if "metrics" in report:
        print_metrics(report)


def print_metrics(report):
    print(report["source_revision"], report["lean"])
    print("Scalar", report["conformance"]["status"], report["conformance"]["reason"])
    for name, count in report["metrics"].items():
        print(name, count)
    for key in report["missing"]["proven"]:
        print(key, results_reason(report["targets"][key]))


def results_reason(target):
    return ", ".join(target["stale_inputs"]) or target["proof_status"]


def thresholds(levels):
    metrics, missing = {}, {}
    for threshold, name in enumerate(CRITERIA):
        below = [key for key, n in levels.items() if n < threshold]
        metrics[name] = len(levels) - len(below)
        if threshold:
            missing[name] = below
    return metrics, missing


if __name__ == "__main__":
    sys.exit(main())
