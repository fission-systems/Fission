"""Run optional Fission verification. Paths are relative to the caller."""

import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FORMAL = ROOT / "formal"
sys.path.insert(0, str(FORMAL / "registry"))

try:
    import catalog
    import check
    import evidence
except ImportError as error:
    BACKEND_ERROR = str(error)
else:
    BACKEND_ERROR = None

OPERATIONS = ("check", "prove", "conformance", "audit", "coverage", "impact", "report")
TCB = [
    "Reviewed model, assumptions, rule bindings and axiom profile",
    "Lean kernel, compiler, Lake and build inputs",
    "Rust toolchain, scalar adapters, Python comparator and integer oracle",
    "Git identity, trusted base, artifact producer and retention",
]


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def parse(argv):
    parser = Parser(prog="cargo xtask formal", description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=OPERATIONS)
    parser.add_argument("--json", action="store_true", help="emit a single versioned object")
    parser.add_argument("--timeout", type=int, default=300, help="seconds per external command")
    parser.add_argument("--base", help="impact or check: compare to a local Git ref")
    parser.add_argument("--base-report", type=Path, help="compare with a prior full report")
    parser.add_argument("--evidence", type=Path, help="replay a scalar evidence directory")
    parser.add_argument("--output", type=Path, help="new scalar directory for conformance or check --base")
    parser.add_argument("--seed", type=int, help="u64 scalar seed (default 504)")
    parser.add_argument("--replay", action="store_true", help="prove: run Lean's leanchecker")
    args = parser.parse_args(argv)
    run_scalar = args.command == "conformance" or (args.command == "check" and args.base is not None)
    if args.timeout <= 0 or args.timeout > 2**31 - 1:
        parser.error("expected a positive timeout of at most 2147483647 seconds")
    if args.base is not None and (not args.base or args.command not in ("check", "impact")):
        parser.error("--base requires check or impact and a nonempty ref")
    if args.replay and args.command != "prove":
        parser.error("--replay requires prove")
    if args.command == "impact" and (args.evidence or args.base_report):
        parser.error("impact takes a Git base only")
    if run_scalar:
        if args.evidence:
            parser.error("cannot substitute saved evidence for a requested run")
        if args.seed is None:
            args.seed = 504
        if args.output is None:
            args.output = ROOT / "target" / "formal" / f"scalar-{args.seed}"
        if not 0 <= args.seed < 2**64:
            parser.error("expected a u64 seed")
    elif args.output or args.seed is not None:
        parser.error("--output and --seed require conformance or check --base")
    return args


def select(targets, files, previous, current):
    """Shared sources invalidate all IDs. Narrow only a reviewed target-only change."""
    if not files:
        return set(), "no relevant changes"
    if files <= {"formal/registry/rules.tsv", "formal/registry/review.json"}:
        if (previous.keys() == current.keys() and previous["targets"].keys() == targets.keys()
                and all(previous[k] == current[k] for k in current if k != "targets")):
            changed = {k for k in targets if previous["targets"][k] != current["targets"][k]}
            if changed:
                for key in catalog.ordered(targets):
                    if changed.intersection(targets[key]["dependencies"]):
                        changed.add(key)
                return changed, "target changes and dependent claims"
    return set(targets), "shared or uncertain inputs"


def impact(ref, timeout):
    targets = catalog.load()
    catalog.require(targets, "empty inventory")
    head = evidence.capture(["git", "rev-parse", "HEAD"], timeout)
    paths = ["formal", "crates/fission-solver", "Cargo.toml", "Cargo.lock", ".cargo",
             "rust-toolchain", "rust-toolchain.toml", "xtask", ".github/workflows"]

    def git(*args):
        return catalog.scalar.command(["git", *args], ROOT, timeout, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE).decode()

    base, files = None, set()
    try:
        commit = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip()
        base = git("merge-base", commit, head).strip()
        if not base:
            raise ValueError("no merge base")
        for command in (("diff", "--no-renames", "--name-only", "-z", base),
                        ("ls-files", "--others", "--exclude-standard", "-z")):
            files.update(filter(None, git(*command, "--", *paths).split("\0")))
        previous, current = {}, {}
        if files and files <= {"formal/registry/rules.tsv", "formal/registry/review.json"}:
            previous = json.loads(git("show", base + ":formal/registry/review.json"),
                                  object_pairs_hook=catalog.unique)
            current = catalog.read(check.LOCK)
            if current != evidence.review(targets, evidence.inputs(timeout), current["theorems"]):
                raise ValueError("unreviewed change")
        selected, reason = select(targets, files, previous, current)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError) as exc:
        selected = set(targets)
        reason = "impact unavailable, full fallback (" + type(exc).__name__ + ")"
    return dict(base=ref, merge_base=base, source_revision=head, changed_files=sorted(files),
                selected=sorted(selected), full=len(selected) == len(targets), reason=reason)


def run_scalar(out, seed, timeout):
    """Preserve FVI-05's native artifacts, including interrupted attempts."""
    out.mkdir(parents=True, exist_ok=False)
    record = {"status": "error", "stage": "startup"}
    try:
        catalog.scalar.run(out.resolve(), seed, timeout, record)
    except subprocess.TimeoutExpired as error:
        record.update(status="timeout", error=str(error))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        record.update(status="error", error=str(error))
    with (out / "report.json").open("x") as stream:
        stream.write(catalog.scalar.canonical(record))
    return record


def replay(timeout):
    lake = os.environ.get("FISSION_LAKE", "lake")
    modules = []
    for family in ("Foundation", "Solver"):
        directory = FORMAL / "FissionFormal" / family
        sources = sorted(directory.glob("*.lean"))
        catalog.require(sources, f"empty {family} replay")
        for path in sources:
            name = ".".join(path.relative_to(FORMAL).with_suffix("").parts)
            evidence.capture([lake, "env", "leanchecker", name], timeout, FORMAL)
            modules.append(name)
    return modules


def audit_tests(timeout):
    suites = []
    for suite in ("registry", "conformance"):
        code = ["-m", "unittest", "discover", "-s", str(FORMAL / suite)]
        out = evidence.capture([sys.executable, *code], timeout)
        if "Ran 0 tests" in out or not out.endswith("OK"):
            raise ValueError(f"incomplete {suite} self-tests")
        suites.append(suite)
    return suites


def execute(args):
    plan = None
    if args.command == "impact" or args.base is not None:
        plan = impact(args.base or "origin/main", args.timeout)
        if args.command == "impact":
            return dict(status="planned", **plan), 0
    if args.command == "conformance" or (plan and plan["selected"]):
        result = run_scalar(args.output, args.seed, args.timeout)
        if result["status"] != "pass":
            state, code = {"error": ("tool_error", 2), "timeout": ("timeout", 3),
                           "fail": ("failed", 1)}[result["status"]]
            return dict(status=state, scalar=result, impact=plan,
                        reason=result.get("error", "scalar mismatch")), code
        args.evidence = args.output

    options = argparse.Namespace(timeout=args.timeout, base=args.base_report,
                                 evidence=args.evidence, candidate=None)
    record, code = check.check(options)
    if plan is not None:
        record["impact"] = plan
    metrics = record["metrics"]
    if not code and (not metrics["registered"] or not metrics["proven"]
                     or (args.evidence and not metrics["conformance_tested"])):
        record.update(status="incomplete", reason="empty required verification population")
        return record, 4
    if not code and args.replay:
        record["leanchecker"] = replay(args.timeout)
    if not code and args.command == "audit":
        record["self_tests"] = audit_tests(args.timeout)
    if args.command == "report":
        record["trusted_computing_base"] = TCB
        record["toolchain"] = (FORMAL / "lean-toolchain").read_text().strip()
        record["python"] = platform.python_version()
        record["driver_sha256"] = catalog.fingerprint({
            name: catalog.scalar.digest(HERE / name)
            for name in ("formal.py", "src/formal.rs", "src/main.rs")})
    if args.replay or args.command == "audit":
        meta = evidence.inputs(args.timeout)
        catalog.require(all(record[k] == v for k, v in meta.items()), "inputs changed during checks")
    if record["status"] == "stale":
        code = 4
    return record, code


def human(record):
    print("formal", record["command"], record["status"])
    if "reason" in record:
        print(record["reason"])
    if "source_revision" in record:
        print("revision", record["source_revision"])
    plan = record if "selected" in record else record.get("impact")
    if plan:
        print("selected", len(plan["selected"]), "full" if plan["full"] else "partial")
        if plan is not record:
            print(plan["reason"])
        else:
            for key in plan["selected"]:
                print(key)
    if "metrics" not in record:
        return
    print(record["lean"])
    print("profile", record["profile"])
    attempt = record["conformance"]
    print("scalar", attempt["status"], attempt["reason"])
    if "artifact" in attempt:
        print("evidence", attempt["artifact"])
    for name, count in sorted(record["metrics"].items()):
        print(name, count)
    for field in ("leanchecker", "self_tests", "trusted_computing_base"):
        for value in record.get(field, []):
            print(field, value)
    if record["command"] == "coverage":
        for key, target in record["targets"].items():
            print(target["verification_level"], key)
    else:
        for key in record["missing"]["proven"]:
            print(key, check.results_reason(record["targets"][key]))
    print("report_sha256", record["report_sha256"])


def main(argv):
    command = argv[0] if argv and argv[0] in OPERATIONS else None
    try:
        args = parse(argv)
        command = args.command
        if BACKEND_ERROR:
            raise ImportError(BACKEND_ERROR)
        record, code = execute(args)
    except subprocess.TimeoutExpired as error:
        record, code = dict(status="timeout", reason=str(error)), 3
    except subprocess.CalledProcessError as error:
        reason = f"{error} {error.output or ''}"
        if (error.cmd[1:3] in (["env", "leanchecker"], ["-m", "unittest"])
                or "registry/Inspect.lean" in error.cmd):
            record, code = dict(status="failed", reason=reason), 1
        else:
            record, code = dict(status="tool_error", reason=reason), 2
    except (ImportError, FileNotFoundError, PermissionError) as error:
        record, code = dict(status="tool_error", reason=str(error)), 2
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        record, code = dict(status="invalid", reason=str(error)), 2
    record.update(schema_version=1, command=command)
    if "report_sha256" in record:
        del record["report_sha256"]
        record["report_sha256"] = catalog.fingerprint(record)
    if "--json" in argv:
        print(json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False))
    else:
        human(record)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
