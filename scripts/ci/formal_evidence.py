"""Validate the historical optimizer population and the actual replay sample."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

# SHA-256 over ordered, LF-separated statement digests (no final LF).
INVENTORY = "f929b43e6aa03d3da293d088f4a1c09874b0fe20571dada663988949b85af600"
COUNT = 1649
SAMPLE = 24
# The last 21 entries are seven BoolAnd, seven BoolOr and seven BoolXor.
# Indices are zero-based and meaningful only with the frozen inventory.
REFUTED = {1628, 1631, 1632, 1635, 1636, 1637, 1643, 1644}
OPEN = {1638, 1639, 1645, 1646}
SKIPPED = {"IntDiv: op 0": 100, "IntRem: op 0": 100, "IntSRight: op 0": 112}
KERNELS = {"LeanDefault", "LeanParanoid", "Lean4Lean", "Nanoda", "ConLeche", "ConRon"}
PROFILES = ("lean", "independent", "paranoid")
HEX = r"[0-9a-f]{64}"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def rows(log, kind, pattern):
    for line in log.splitlines():
        _, marker, row = line.partition("FVI " + kind + " ")
        if marker:
            match = re.fullmatch(pattern, row)
            require(match, f"malformed {kind} record")
            yield match.groups()


def validate_controls(controls):
    require(list(rows(controls, "inventory", f"({HEX})")) == [(INVENTORY,)],
            "control population changed")
    for name in ("the_checker_accepts_proofs_and_refuses_everything_else",
                 "malicious_or_stale_inputs_never_establish_assurance",
                 "real_rewrites_are_replayed_by_independent_kernels",
                 "lean_semantics_agree_with_the_emulator",
                 "wrong_rewrites_are_refused_and_their_counterexamples_reproduced"):
        require(f"::{name} ..." in controls, f"missing control {name}")


def check_outcome(i, outcome, witness):
    require((witness == "true") == (i in REFUTED), f"changed witness at {i}")
    if i in REFUTED:
        require(outcome == "Neither", f"accepted or misclassified refutation at {i}")
    elif i in OPEN:
        require(outcome == "NativeRefused", f"unexpected axiom outcome at {i}")
    else:
        require(outcome in ("Kernel", "NativeClean"), f"lost strict proof at {i}")


def validate_cases(corpus):
    cases = {}
    counts = Counter()
    for index, digest, outcome, witness in rows(
            corpus, "case", rf"(\d+) ({HEX}) (\w+) (true|false)"):
        i = int(index)
        require(i < COUNT and i not in cases, f"duplicate or invalid case {i}")
        cases[i] = digest
        check_outcome(i, outcome, witness)
        counts[outcome] += 1
    require(len(cases) == COUNT, f"checked {len(cases)} of {COUNT}")
    ordered = [cases[i] for i in range(COUNT)]
    require(hashlib.sha256("\n".join(ordered).encode()).hexdigest() == INVENTORY,
            "optimizer statements changed")
    return ordered, counts


def validate_totals(corpus, counts):
    totals = re.findall(
        r"total: (\d+) rewrites checked of (\d+) stated; kernel (\d+), bv_decide clean (\d+), "
        r"bv_decide refused (\d+), neither (\d+), refuted (\d+); skipped (.*)", corpus)
    require(len(totals) == 1, "missing or duplicate summary")
    expected = [COUNT, COUNT, counts["Kernel"], counts["NativeClean"], len(OPEN),
                len(REFUTED), len(REFUTED)]
    require(list(map(int, totals[0][:-1])) == expected and json.loads(totals[0][-1]) == SKIPPED,
            "corpus totals or skipped population changed")



def validate_replay(replay, ordered):
    kernels = list(rows(replay, "kernel", rf"(\w+) ({HEX})"))
    require(len(kernels) == len(KERNELS) and dict(kernels).keys() == KERNELS,
            "incomplete kernel identities")
    candidates = [digest for i, digest in enumerate(ordered) if i not in REFUTED]
    sample = candidates[::len(candidates) // SAMPLE][:SAMPLE]
    expected_replays = [(profile, digest, "Established") for digest in sample for profile in PROFILES]
    actual = list(rows(replay, "replay", rf"(\w+) ({HEX}) (.+)"))
    require(actual == expected_replays, "incomplete, changed or unestablished replay sample")
    return dict(kernels), sample


def validate(controls, corpus, replay):
    validate_controls(controls)
    ordered, counts = validate_cases(corpus)
    validate_totals(corpus, counts)
    kernels, sample = validate_replay(replay, ordered)
    return dict(schema_version=1, inventory_sha256=INVENTORY, checked=COUNT, outcomes=dict(counts),
                refuted=sorted(REFUTED), unproved_axiom=sorted(OPEN), skipped=SKIPPED,
                kernel_identities=kernels, sample=sample, profiles=PROFILES)


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    report = validate(*((folder / f"{name}.log").read_text()
                        for name in ("controls", "corpus", "replay")))
    with (folder / "kernels.json").open("x") as out:
        json.dump(report, out, indent=2, sort_keys=True)
        out.write("\n")
    print(f"Optimizer: {COUNT} checked, {len(REFUTED)} refuted, {len(OPEN)} axiom refusals.")
    print(f"Independent replay: {SAMPLE} statements established under each of {len(PROFILES)} profiles.")
