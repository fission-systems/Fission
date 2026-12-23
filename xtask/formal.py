"""Run optional Fission verification. Paths are relative to the caller."""

import argparse
import csv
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
    if sys.version_info < (3, 10):
        raise ImportError("formal requires Python 3.10 or newer")
    import catalog
    import check
    import evidence
    import pcode_run
    import replay_run
except ImportError as error:
    BACKEND_ERROR = str(error)
else:
    BACKEND_ERROR = None

SHARED_PATHS = ["formal", "crates/fission-solver", "Cargo.toml", "Cargo.lock", ".cargo",
                "rust-toolchain", "rust-toolchain.toml", "xtask", ".github/workflows"]
# What each suite of the emulator runs: the interpreter and its operand types,
# and for `replay` also the recorder and the decoder. The emulator's other
# dependencies load binaries, which no compared program is. Nightly runs both
# suites regardless.
PCODE_PATHS = [*SHARED_PATHS, "crates/fission-emulator", "crates/fission-pcode-ir",
               "scripts/ci/formal.sh"]
EMULATOR_PATHS = dict(pcode=PCODE_PATHS,
                      replay=[*PCODE_PATHS, "crates/fission-ttd", "crates/fission-sleigh"])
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
    parser.add_argument("--suite", choices=("solver", *EMULATOR_PATHS), default="solver",
                        help="conformance: which comparison to run")
    parser.add_argument("--base", help="impact, check or a suite of the emulator: compare to a local Git ref")
    parser.add_argument("--base-report", type=Path, help="compare with a prior full report")
    parser.add_argument("--evidence", type=Path, help="replay a scalar evidence directory")
    parser.add_argument("--output", type=Path, help="new directory for conformance or check --base")
    parser.add_argument("--seed", type=int, help="u64 seed (default 504)")
    parser.add_argument("--replay", action="store_true", help="prove: run Lean's leanchecker")
    args = parser.parse_args(argv)
    validate_options(args, parser)
    configure_scalar(args, parser)
    return args


def validate_options(args, parser):
    if not 0 < args.timeout < 2**31:
        parser.error("expected a positive timeout of at most 2147483647 seconds")
    validate_base(args, parser)
    if args.replay and args.command != "prove":
        parser.error("--replay requires prove")
    if args.suite in EMULATOR_PATHS and (args.command != "conformance" or args.base_report):
        parser.error(f"--suite {args.suite} requires conformance and takes no registry report")


def validate_base(args, parser):
    accepts_base = args.command in ("check", "impact") or args.suite in EMULATOR_PATHS
    if args.base is not None and not all((args.base, accepts_base)):
        parser.error("--base requires check, impact or a suite of the emulator, and a nonempty ref")
    if args.command == "impact" and any((args.evidence, args.base_report)):
        parser.error("impact takes a Git base only")


def configure_scalar(args, parser):
    requested = args.command == "conformance" or (args.command == "check" and args.base is not None)
    if not requested:
        if args.output or args.seed is not None:
            parser.error("--output and --seed require conformance or check --base")
        return
    scalar_defaults(args, parser)


def scalar_defaults(args, parser):
    if args.evidence:
        parser.error("cannot substitute saved evidence for a requested run")
    if args.seed is None:
        args.seed = 504
    if args.output is None:
        name = "scalar" if args.suite == "solver" else args.suite
        args.output = ROOT / "target" / "formal" / f"{name}-{args.seed}"
    if not 0 <= args.seed < 2**64:
        parser.error("expected a u64 seed")


TARGET_FILES = {"formal/registry/rules.tsv", "formal/registry/review.json"}


def shared_inputs(review):
    return {key: value for key, value in review.items() if key != "targets"}


def changed_targets(targets, previous, current):
    if previous.keys() != current.keys() or previous["targets"].keys() != targets.keys():
        return set()
    if shared_inputs(previous) != shared_inputs(current):
        return set()
    return {k for k in targets if previous["targets"][k] != current["targets"][k]}


def select(targets, files, previous, current):
    """Shared sources invalidate all IDs. Narrow only a reviewed target-only change."""
    if not files:
        return set(), "no relevant changes"
    if files <= TARGET_FILES:
        changed = changed_targets(targets, previous, current)
        if changed:
            return with_dependents(targets, changed), "target changes and dependent claims"
    return set(targets), "shared or uncertain inputs"


def with_dependents(targets, changed):
    for key in catalog.ordered(targets):
        if changed.intersection(targets[key]["dependencies"]):
            changed.add(key)
    return changed


def reviewed_inputs(git, base, targets, timeout):
    previous = json.loads(git("show", base + ":formal/registry/review.json"),
                          object_pairs_hook=catalog.unique)
    current = catalog.read(check.LOCK)
    if current != evidence.review(targets, evidence.inputs(timeout), current["theorems"]):
        raise ValueError("unreviewed change")
    return previous, current


UNAVAILABLE = (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError)


def changed_files(git, ref, head, paths):
    """The merge base with `ref` and every path changed since, uncommitted work included."""
    commit = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip()
    base = git("merge-base", commit, head).strip()
    if not base:
        raise ValueError("no merge base")
    files = set()
    for command in (("diff", "--no-renames", "--name-only", "-z", base),
                    ("ls-files", "--others", "--exclude-standard", "-z")):
        files.update(filter(None, git(*command, "--", *paths).split("\0")))
    return base, files


def local_git(timeout):
    def git(*args):
        return catalog.scalar.command(["git", *args], ROOT, timeout, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE).decode()
    return git


def impact(ref, timeout):
    targets = catalog.load()
    catalog.require(targets, "empty inventory")
    head = evidence.capture(["git", "rev-parse", "HEAD"], timeout)
    git = local_git(timeout)
    base, files = None, set()
    try:
        base, files = changed_files(git, ref, head, SHARED_PATHS)
        previous, current = {}, {}
        if files and files <= TARGET_FILES:
            previous, current = reviewed_inputs(git, base, targets, timeout)
        selected, reason = select(targets, files, previous, current)
    except UNAVAILABLE as exc:
        selected = set(targets)
        reason = "impact unavailable, full fallback (" + type(exc).__name__ + ")"
    return dict(base=ref, merge_base=base, source_revision=head, changed_files=sorted(files),
                selected=sorted(selected), full=len(selected) == len(targets), reason=reason)


def run_suite(runner, out, seed, timeout):
    """Preserve a runner's native artifacts, including interrupted attempts."""
    out.mkdir(parents=True, exist_ok=False)
    record = {"status": "error", "stage": "startup"}
    try:
        runner(out.resolve(), seed, timeout, record)
    except subprocess.TimeoutExpired as error:
        record.update(status="timeout", error=str(error))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        record.update(status="error", error=str(error))
    with (out / "report.json").open("x") as stream:
        stream.write(catalog.scalar.canonical(record))
    return record


def emulator(args):
    """The claims of these suites have their own lists and never enter the solver registry."""
    name = args.suite
    if args.base is not None:
        git = local_git(args.timeout)
        try:
            head = git("rev-parse", "HEAD").strip()
            base, files = changed_files(git, args.base, head, EMULATOR_PATHS[name])
        except UNAVAILABLE:
            files = None  # An unknown diff never excuses the run.
        if files == set():
            return dict(status="not_required", suite=name, source_revision=head, merge_base=base,
                        reason=f"no input of the {name} suite changed, nothing was compared"), 0
    suite = dict(pcode=pcode_run, replay=replay_run)[name].SUITE
    result = run_suite(suite.run, args.output, args.seed, args.timeout)
    state, code = {"pass": ("passed", 0), **FAILURES}[result["status"]]
    record = {"status": state, "suite": name, name: result, "artifact": str(args.output)}
    if "source_revision" in result:
        record["source_revision"] = result["source_revision"]
    record["reason"] = result.get("error") or "{} mismatches in {} cases, {} claims at F3".format(
        result["mismatches"], result["count"], len(result.get("levels", ())))
    return record, code


class Incomplete(Exception):
    """A mandatory verification population was empty."""


def replay(timeout):
    lake = os.environ.get("FISSION_LAKE", "lake")
    modules = []
    for family in ("Foundation", "Solver", "PCode", "Replay"):
        directory = FORMAL / "FissionFormal" / family
        sources = sorted(directory.glob("*.lean"))
        if not sources:
            raise Incomplete(f"empty {family} replay")
        if family == "PCode":
            sources.insert(0, directory.with_suffix(".lean"))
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
        if "Ran 0 tests" in out:
            raise Incomplete(f"empty {suite} self-tests")
        if not out.endswith("OK"):
            raise ValueError(f"incomplete {suite} self-tests")
        suites.append(suite)
    return suites


def needs_scalar(command, plan):
    return command == "conformance" or bool(plan and plan["selected"])


def execute(args):
    if args.suite in EMULATOR_PATHS:
        return emulator(args)
    plan = None
    if args.command == "impact":
        return dict(status="planned", **impact(args.base or "origin/main", args.timeout)), 0
    if args.base is not None:
        plan = impact(args.base, args.timeout)
    if needs_scalar(args.command, plan):
        result = run_suite(catalog.scalar.run, args.output, args.seed, args.timeout)
        if result["status"] != "pass":
            return scalar_failure(result, plan)
        args.evidence = args.output

    return verify(args, plan)


FAILURES = {"error": ("tool_error", 2), "timeout": ("timeout", 3), "fail": ("failed", 1),
            "stale": ("stale", 4)}


def scalar_failure(result, plan):
    state, code = FAILURES[result["status"]]
    return dict(status=state, scalar=result, impact=plan,
                reason=result.get("error", "scalar mismatch")), code


def complete(metrics, require_scalar):
    if not metrics["registered"] or not metrics["proven"]:
        return False
    return not require_scalar or metrics["conformance_tested"] > 0


def verify(args, plan):
    options = argparse.Namespace(timeout=args.timeout, base=args.base_report,
                                 evidence=args.evidence, candidate=None)
    record, code = check.check(options)
    if plan is not None:
        record["impact"] = plan
    if not code and not complete(record["metrics"], args.evidence):
        record.update(status="incomplete", reason="empty required verification population")
        return record, 4
    if not code:
        run_checks(args, record)
    finish_report(args, record)
    return record, 4 if record["status"] == "stale" else code


def finish_report(args, record):
    if args.command == "report":
        add_provenance(record)
    if args.replay or args.command == "audit":
        check_inputs(record, args.timeout)


def check_inputs(record, timeout):
    meta = evidence.inputs(timeout)
    catalog.require(all(record[k] == v for k, v in meta.items()), "inputs changed during checks")


def run_checks(args, record):
    if args.replay:
        record["leanchecker"] = replay(args.timeout)
    if args.command == "audit":
        record["self_tests"] = audit_tests(args.timeout)


def add_provenance(record):
    record["trusted_computing_base"] = TCB
    record["toolchain"] = (FORMAL / "lean-toolchain").read_text().strip()
    record["python"] = platform.python_version()
    record["driver_sha256"] = catalog.fingerprint({
        name: catalog.scalar.digest(HERE / name)
        for name in ("formal.py", "src/formal.rs", "src/main.rs", "src/registry.rs")})


def print_plan(plan, standalone):
    print("selected", len(plan["selected"]), "full" if plan["full"] else "partial")
    if standalone:
        for key in plan["selected"]:
            print(key)
    else:
        print(plan["reason"])


def human(record):
    print("formal", record["command"], record["status"])
    if "reason" in record:
        print(record["reason"])
    if "source_revision" in record:
        print("revision", record["source_revision"])
    plan = record if "selected" in record else record.get("impact")
    if plan:
        print_plan(plan, plan is record)
    if "metrics" in record:
        print_metrics(record)
        print_targets(record)
        print("report_sha256", record["report_sha256"])


def print_metrics(record):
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


def print_targets(record):
    if record["command"] == "coverage":
        for key, target in record["targets"].items():
            print(target["verification_level"], key)
        return
    for key in record["missing"]["proven"]:
        print(key, check.results_reason(record["targets"][key]))


def failure(error):
    reason = f"{error} {error.output or ''}"
    if (error.cmd[1:3] in (["env", "leanchecker"], ["-m", "unittest"])
            or "registry/Inspect.lean" in error.cmd):
        return dict(status="failed", reason=reason), 1
    return dict(status="tool_error", reason=reason), 2


def initial_command(argv):
    return argv[0] if argv and argv[0] in OPERATIONS else None


def main(argv):
    command = initial_command(argv)
    try:
        args = parse(argv)
        command = args.command
        if BACKEND_ERROR:
            raise ImportError(BACKEND_ERROR)
        record, code = execute(args)
    except subprocess.TimeoutExpired as error:
        record, code = dict(status="timeout", reason=str(error)), 3
    except subprocess.CalledProcessError as error:
        record, code = failure(error)
    except (ImportError, FileNotFoundError, PermissionError) as error:
        record, code = dict(status="tool_error", reason=str(error)), 2
    except Incomplete as error:
        record, code = dict(status="incomplete", reason=str(error)), 4
    except (OSError, ValueError, KeyError, TypeError, AttributeError, csv.Error) as error:
        record, code = dict(status="invalid", reason=str(error)), 2
    emit(record, command, "--json" in argv)
    return code


def emit(record, command, as_json):
    record.update(schema_version=1, command=command)
    if "report_sha256" in record:
        del record["report_sha256"]
        record["report_sha256"] = catalog.fingerprint(record)
    if as_json:
        print(json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False))
    else:
        human(record)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
