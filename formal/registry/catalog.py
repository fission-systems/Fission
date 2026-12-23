"""Expand reviewed families and reconcile the independent rule inventory."""

import csv
from graphlib import TopologicalSorter
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
FORMAL = HERE.parent
ROOT = FORMAL.parent
sys.path.insert(0, str(FORMAL / "conformance"))
import run as scalar
from vectors import PREFIX, VERSION, generate

SEMANTICS = 1
PENDING = {"dag.opaque"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate key {key}")
        result[key] = value
    return result


def read(path):
    return json.loads(path.read_text(), object_pairs_hook=unique)


def fingerprint(obj):
    return hashlib.sha256(scalar.canonical(obj).encode()).hexdigest()


def expand(pattern):
    group = re.search(r"\{([a-z_,]+)\}", pattern)
    if group:
        for item in group[1].split(","):
            yield from expand(pattern[:group.start()] + item + pattern[group.end():])
    else:
        require(re.fullmatch(r"[a-z_]+(\.[a-z_]+)+", pattern), f"bad ID {pattern}")
        yield pattern


def inventory():
    """Check the human rule map, including the analysis eligibility table."""
    text = (FORMAL / "SOLVER_REWRITES.md").read_text().split("## FVI-04 evidence")[0]
    rows = re.findall(r"^\| \x60([^\x60]+)\x60 \|", text, re.M)
    ids = [key for row in rows for key in expand(row)]
    table = text.split("| Opcodes |")[-1].split("These are")[0]
    ids.extend(consumer_ids(table))
    require(len(ids) == len(set(ids)), "duplicate ID in rule map")
    return set(ids)


def consumer_ids(table):
    for names, known in re.findall(r"^\| ([A-Z]\w*(?:, \w+)*) \| ([^|]+) \|", table, re.M):
        for op in names.lower().split(", "):
            yield f"range.{op}.singleton"
            if "Excluded" not in known:
                yield f"known.{op}.constant"


def check_dispatch(ids, source):
    """Drift alarm for the three dispatch tables. Helper guards still need review."""
    def operations(symbol, stop="\n}"):
        body = source.split(f"fn {symbol}(", 1)
        require(len(body) == 2 and stop in body[1], f"unrecognized dispatcher {symbol}")
        return {op.lower() for op in re.findall(r"DagOp::(\w+)", body[1].split(stop, 1)[0])}

    positive = {k.split(".")[0] for k in ids} - {"known", "range", "dag", "pass", "structural", "transfer", "interval", "equation", "circuit"}
    require(positive == operations("rewrite_dag_op_existing", "DagOp::Const"),
            "structural dispatch drift")
    for group, symbol in (("known", "rewrite_with_known_bits"), ("range", "range_rewriteable")):
        covered = {k.split(".")[1] for k in ids if k.startswith(group + ".")} - {"decline"}
        require(covered == operations(symbol), f"{group} dispatch drift")


def common_assumptions(family, op):
    assumptions = ["Valid DAG metadata, stable IDs and faithful projection to typed values",
                   "Earlier guards missed, literals masked to width, arithmetic modulo 2^w"]
    if family in ("known", "range"):
        assumptions.append("Conditional consumer only. Supplied facts contain every evaluation "
                           "and agree with the semantic width")
        if op in ("udiv", "urem", "sdiv", "srem", "smod"):
            assumptions.append("Helper implication only. Production reachability pending")
    elif family in ("dag", "pass"):
        assumptions.append("Abstract roots and sound prior cache only. No mutable DAG refinement")
    return assumptions


def uses_max_width(family, op):
    return family == "range" and op in "add sub mul udiv urem and or xor eq neq ult ule".split()


def needs_equal_width(family, op):
    return family not in ("dag", "pass", "structural") and op != "decline"


def width_assumptions(key, family, op):
    assumptions = []
    if op == "extract":
        assumptions.append("Nonempty in-bounds slice on every visit")
    elif op == "concat":
        assumptions.append("Checked sum of widths at most 64")
    elif op == "ite" or key.startswith("dag.ite_"):
        assumptions.append("One-bit condition, maximum arm width result")
    elif uses_max_width(family, op):
        assumptions.append("Zero extension to maximum operand width")
    elif needs_equal_width(family, op):
        assumptions.append("Equal operand widths including inspected nested operands")
    return assumptions


def circuit_scope(op):
    if op in ("unit", "proof"):
        return {"sort": "signed clause lists"}, [
            "Explicit active clause hints and exact list deletion",
            "No parser, buffer, search completeness or general RAT claim",
        ]
    assumptions = [
        "Append-only acyclic arena with bounded edges and no constant gate operands",
        "Successful lowering within index and resource limits. Total Boolean inputs",
        "Finite bit formulas over earlier wires. Word helpers consume little-endian slices",
    ]
    if op in ("rename", "gate", "assert", "delta", "graph", "project", "sat", "query", "refute"):
        assumptions.append("Stable positive injective names on represented IDs. Total model")
    if op == "refute":
        assumptions.append("Accepted hinted RUP trace for exactly the encoded assertions")
    return {"sort": "Boolean circuit"}, assumptions


def scope(key):
    family, op, *_ = key.split(".")
    if family == "circuit":
        return circuit_scope(op)
    if family == "equation":
        return {"sort": "pure bitvector", "min_width": 1, "max_width": 64}, [
            "Typed equalities with stable variable IDs and width-consistent terms",
            "Validated scalar fragment. Resource, cache and cost decisions are external",
            "Scoped substitutions require retained definitions and finite expansion",
        ]
    if family == "interval":
        return {"sort": "pure bitvector", "min_width": 1, "max_width": 64}, [
            "Typed scalar operands and results, in-bounds slices and checked width sums",
            "Child facts contain their values. Widen mixed unsigned operands and Ite arms",
            "Mathematical endpoints and gap scans. No buffer, limb or mutable cache refinement",
        ]
    if family == "transfer":
        scalar = op in ("bounds", "pass")
        domain = {"sort": "pure bitvector", "min_width": 1, "max_width": 64 if scalar else 512}
        return domain, [
            "Typed operands and in-range results. Rust masks projected bit for bit",
            "Child facts contain the operands. No range reduction or mutable cache",
            "Mixed arithmetic and Ite arms zero-extend. Shift operands have equal width",
        ]
    if family not in ("known", "range", "dag", "pass"):
        op = family
    assumptions = common_assumptions(family, op)
    assumptions.extend(width_assumptions(key, family, op))
    if ".merge_" in key:
        assumptions.append("Merged zero returns the remaining child, otherwise emit the operation")
    if key == "dag.facts":
        assumptions = [
            "Typed scalar materializations with stable variable identities and ordered children",
            "Canonical keys after rewrite and alias misses. External pristine flag and absolute budget",
            "Abstract persistent maps and optional facts. No refinement of Rust storage or traversal",
        ]
    if key == "dag.opaque":
        return {"sort": "opaque, wide, array or FP"}, ["Outside typed scalar model"]
    return {"sort": "pure bitvector", "min_width": 1, "max_width": 64}, assumptions


def target(key, row):
    source, symbol = rust_binding(key, row)
    proofs = proof_names(key, row)
    domain, assumptions = scope(key)
    deps = row["dependencies"]
    return dict(id=PREFIX + key, component="fission-solver", owner="FVI",
                kind="circuit" if key.startswith("circuit.") else
                     "equation" if key.startswith("equation.") else
                     "analysis" if key.startswith(("transfer.", "interval.")) else
                     "pass" if key.startswith("pass.") else
                     "dag" if key.startswith("dag.") else "rewrite_rule",
                rust_source=str(source), rust_symbol=symbol, scope=domain,
                assumptions=assumptions, matcher=row["matcher"], before=row["before"],
                after=row["after"], semantics_version=SEMANTICS, theorems=proofs,
                dependencies=[] if deps == "-" else [PREFIX + d for d in deps.split()],
                test_ids=[])


def ordered(targets):
    graph = {key: t["dependencies"] for key, t in targets.items()}
    for key, deps in graph.items():
        require(set(deps) <= graph.keys(), f"dangling dependency for {key}")
        if targets[key]["theorems"]:
            require(all(targets[d]["theorems"] for d in deps), f"unproved dependency for {key}")
    return list(TopologicalSorter(graph).static_order())


def add_family(targets, row):
    require(None not in row and all(row.values()), "invalid or incomplete row")
    for key in expand(row["suffix"]):
        require(PREFIX + key not in targets, f"duplicate ID {key}")
        targets[PREFIX + key] = target(key, row)


def read_targets(path):
    targets = {}
    with path.open(newline="") as stream:
        rows = csv.DictReader(stream, delimiter="\t")
        require(rows.fieldnames == "suffix rust matcher before after theorems dependencies".split(),
                "invalid registry columns")
        for row in rows:
            add_family(targets, row)
    return targets


def bind_tests(targets):
    # Bind every positive and negative theorem reference in the adapter population.
    for case in generate(504):
        key = PREFIX + case.rule
        require(key in targets and case.vector(0)["theorem"] in targets[key]["theorems"],
                f"unbound conformance case {key}")
        if case.family == "circuit":
            require(targets[key]["kind"] == "circuit", f"unexpected circuit binding {key}")
            targets[key]["test_ids"] = ["circuit-v1/" + key]
        elif case.family != "budget":
            targets[key]["test_ids"] = ["scalar-v1/" + key]
    tested = [t for t in targets.values() if t["test_ids"]]
    require(sum(t["kind"] != "circuit" for t in tested) == 23, "scalar ID drift")
    require(sum(t["kind"] == "circuit" for t in tested) == 21, "circuit ID drift")


def load(path=HERE / "rules.tsv"):
    require(SEMANTICS == VERSION, "conformance semantics changed")
    targets = read_targets(path)
    ids = inventory()
    check_dispatch(ids, (ROOT / "crates/fission-solver/src/simplify.rs").read_text())
    expected = {PREFIX + key for key in ids}
    require(expected == targets.keys(), f"inventory drift {sorted(expected ^ targets.keys())}")
    structural = sorted(k for k in targets if not k.removeprefix(PREFIX).startswith(
        ("known.", "range.", "dag.", "pass.", "transfer.", "interval.", "equation.", "circuit.")))
    for t in targets.values():
        if t["dependencies"] == [PREFIX + "@structural"]:
            t["dependencies"] = structural
    ordered(targets)
    bind_tests(targets)
    return dict(sorted(targets.items()))


def rust_binding(key, row):
    module, _, symbol = row["rust"].replace("{op}", key.split(".")[0]).rpartition(".")
    require(module in ("", "aig", "expr_dag", "known_bits", "range", "equations", "cnf", "sat") and symbol.isidentifier(), f"bad source {key}")
    source = Path("crates/fission-solver/src") / ((module or "simplify") + ".rs")
    if module == "aig":
        require_one_definition(source, symbol)
    else:
        require(re.search(rf"\bfn {symbol}\b", (ROOT / source).read_text()), f"missing {symbol}")
    return source, symbol


def require_one_definition(source, symbol):
    """A module split into `<module>.rs` and `<module>/*.rs` keeps the former as its source."""
    files = [ROOT / source, *sorted((ROOT / source.with_suffix("")).glob("*.rs"))]
    definition = rf"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?fn {symbol}\b"
    found = sum(len(re.findall(definition, f.read_text(), re.M)) for f in files)
    require(found, f"missing {symbol}")
    require(found == 1, f"duplicate definition of {symbol}")


def proof_names(key, row):
    names = row["theorems"]
    require((names == "-") == (key in PENDING), f"unexpected proof obligation {key}")
    return [] if names == "-" else ["Fission.Solver." + n for n in names.split()]
