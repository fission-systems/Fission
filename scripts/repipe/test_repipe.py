"""Tests for the gate, the cluster step and the predicate evaluator.

No Fission build is needed: ``probe.check`` takes an injectable runner, so each
test scripts exactly what ``fission_cli`` "printed" and asserts the decision.

    python3 -m unittest discover -s scripts/repipe -p 'test_*.py'
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import arena as arena_mod  # noqa: E402
import cluster as cluster_mod  # noqa: E402
import gate as gate_mod  # noqa: E402
import needs as needs_mod  # noqa: E402
import probe as probe_mod  # noqa: E402

IDENTITY = {"cli_sha256": "0" * 64, "git_head": "a" * 40, "git_dirty": False}


class Scripted:
    """A fake fission_cli: maps a subcommand to a list of runs to return in order."""

    def __init__(self, table):
        self.table = {k: list(v) for k, v in table.items()}
        self.calls = []

    def __call__(self, argv, timeout, cwd):
        self.calls.append(argv)
        sub = probe_mod.subcommand([a for a in argv[1:] if a not in ("--contract", "v1")])
        queue = self.table[sub]
        out = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(out, probe_mod.Run):
            return out
        stdout = out if isinstance(out, bytes) else json.dumps(out).encode()
        return probe_mod.Run(0, False, 10, stdout, b"")


def make_target(tmp: Path):
    b = tmp / "t.elf"
    b.write_bytes(b"\x7fELF fake")
    return {"t": {"path": str(b), "sha256": hashlib.sha256(b.read_bytes()).hexdigest()}}


def obs(oid="r001-t-1", category="missing", title="list omits a called function", probe=None,
        acceptance=None, **kw):
    return {"id": oid, "target": "t", "category": category, "title": title,
            "expectation": "e", "actual": "a",
            "probe": probe if probe is not None else {
                "cmd": ["list", "{{BIN}}", "--json"],
                "expect": [{"path": "functions", "op": "len_le", "value": 1}]},
            "acceptance": acceptance if acceptance is not None else {
                "cmd": ["list", "{{BIN}}", "--json"],
                "expect": [{"path": "functions", "op": "len_ge", "value": 2}]},
            **kw}


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.targets = make_target(self.tmp)
        self.bin = self.targets["t"]["path"]
        self.sha = self.targets["t"]["sha256"]

    def check(self, probe, runner):
        return probe_mod.check(probe, "fission_cli", self.bin, self.sha, runner=runner)

    def test_empty_expect_is_unrunnable(self):
        with self.assertRaises(probe_mod.Unrunnable):
            probe_mod.normalize({"cmd": ["list", "{{BIN}}"], "expect": []})

    def test_subcommand_outside_allowlist_is_unrunnable(self):
        for sub in ("debug", "patch", "db", "evidence", "rm"):
            with self.assertRaises(probe_mod.Unrunnable, msg=sub):
                probe_mod.normalize({"cmd": [sub, "{{BIN}}"], "expect": [{"exit": 0}]})

    def test_sha_mismatch_refuses_instead_of_answering(self):
        p = {"cmd": ["list", "{{BIN}}"], "expect": [{"exit": 0}]}
        with self.assertRaises(probe_mod.Unrunnable):
            probe_mod.check(p, "fission_cli", self.bin, "f" * 64, runner=Scripted({"list": [{}]}))

    def test_every_clause_on_every_repeat(self):
        p = {"cmd": ["list", "{{BIN}}", "--json"], "repeat": 2,
             "expect": [{"exit": 0}, {"path": "functions[*].name", "op": "contains", "value": "main"}]}
        self.assertTrue(self.check(p, Scripted({"list": [{"functions": [{"name": "main"}]}]})).passed)
        r = self.check(p, Scripted({"list": [{"functions": [{"name": "main"}]}, {"functions": []}]}))
        self.assertFalse(r.passed)
        self.assertTrue(r.flaky)

    def test_non_json_stdout_fails_path_clauses(self):
        p = {"cmd": ["list", "{{BIN}}", "--json"], "repeat": 1,
             "expect": [{"path": "functions", "op": "absent"}]}
        # "absent" on a document that is not JSON must not pass by default.
        self.assertFalse(self.check(p, Scripted({"list": [b"not json"]})).passed)

    def test_timeout_only_satisfies_slowness(self):
        slow = probe_mod.Run(None, True, 5000, b"", b"")
        p_slow = {"cmd": ["decomp", "{{BIN}}"], "repeat": 1, "expect": [{"wall_ms": "ge", "value": 4000}]}
        p_exit = {"cmd": ["decomp", "{{BIN}}"], "repeat": 1, "expect": [{"exit_in": [0, 1]}]}
        self.assertTrue(self.check(p_slow, Scripted({"decomp": [slow]})).passed)
        self.assertFalse(self.check(p_exit, Scripted({"decomp": [slow]})).passed)

    def test_contract_prefix(self):
        p = probe_mod.normalize({"cmd": ["list", "{{BIN}}", "--json"], "contract": True,
                                 "expect": [{"path": "ok", "op": "eq", "value": True}]})
        self.assertEqual(probe_mod.build_argv("cli", p, "/x")[:4], ["cli", "--contract", "v1", "list"])
        with self.assertRaises(probe_mod.Unrunnable):
            probe_mod.normalize({"cmd": ["list", "{{BIN}}"], "contract": True, "expect": [{"exit": 0}]})

    def test_probe_id_ignores_substitution(self):
        p = {"cmd": ["list", "{{BIN}}"], "expect": [{"exit": 0}]}
        self.assertEqual(probe_mod.probe_id(p), probe_mod.probe_id(dict(p)))
        self.assertNotEqual(probe_mod.probe_id(p),
                            probe_mod.probe_id({"cmd": ["list", "{{BIN}}"], "expect": [{"exit": 1}]}))

    def test_overspecified_names(self):
        self.assertEqual(probe_mod.overspecified(
            {"expect": [{"stdout": "contains", "value": "secret(uVar3);"}]}), ["uVar3"])
        self.assertEqual(probe_mod.overspecified(
            {"expect": [{"stdout": "not_contains", "value": "uchar tmp_1003a00;"}]}), ["tmp_1003a00"])
        self.assertEqual(probe_mod.overspecified(
            {"expect": [{"stdout": "not_contains", "value": "halt_baddata"}]}), [])

    def test_evidence_tier(self):
        self.assertEqual(probe_mod.evidence_tier({"cmd": ["verify", "{{BIN}}"]}), "verifier")
        self.assertEqual(probe_mod.evidence_tier({"cmd": ["--no-db", "sandbox", "{{BIN}}"]}), "emulator")
        self.assertEqual(probe_mod.evidence_tier({"cmd": ["decomp", "{{BIN}}"]}), "static")


class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.targets = make_target(self.tmp)

    def gate(self, o, table):
        return gate_mod.gate_one(o, "fission_cli", self.targets, runner=Scripted(table))

    def test_admitted_when_probe_passes_and_acceptance_fails(self):
        r = self.gate(obs(), {"list": [{"functions": [{"name": "main"}]}]})
        self.assertEqual(r["verdict"], "admitted", r)

    def test_already_supported_when_acceptance_passes(self):
        # probe and acceptance disagree about the same output: with two
        # functions the probe does not fire...
        r = self.gate(obs(), {"list": [{"functions": [{}, {}]}]})
        self.assertEqual(r["verdict"], "not-reproducible")
        # ...and with a probe that fires *and* an acceptance that holds, the
        # tester was wrong: the capability already exists.
        o = obs(probe={"cmd": ["list", "{{BIN}}", "--json"], "expect": [{"exit": 0}]})
        self.assertEqual(self.gate(o, {"list": [{"functions": [{}, {}]}]})["verdict"], "already-supported")

    def test_flaky_probe_is_not_evidence(self):
        r = self.gate(obs(), {"list": [{"functions": [{}]}, {"functions": [{}, {}, {}]}]})
        self.assertEqual(r["verdict"], "flaky")

    def test_unprobeable_without_predicates(self):
        o = obs()
        del o["acceptance"]
        self.assertEqual(self.gate(o, {})["verdict"], "unprobeable")

    def test_unrunnable_cases(self):
        self.assertEqual(self.gate(obs(category="ugly"), {})["verdict"], "unrunnable")
        o = obs()
        o["target"] = "elsewhere"
        self.assertEqual(self.gate(o, {})["verdict"], "unrunnable")
        o = obs(probe={"cmd": ["debug", "{{BIN}}"], "expect": [{"exit": 0}]})
        self.assertEqual(self.gate(o, {})["verdict"], "unrunnable")

    def test_overspecified_is_rejected_before_running(self):
        o = obs(acceptance={"cmd": ["decomp", "{{BIN}}"],
                            "expect": [{"stdout": "contains", "value": "check(param_1)"}]})
        runner = Scripted({})
        r = gate_mod.gate_one(o, "fission_cli", self.targets, runner=runner)
        self.assertEqual(r["verdict"], "overspecified")
        self.assertEqual(runner.calls, [])

    def test_strongest_evidence_recorded(self):
        o = obs(probe={"cmd": ["decomp", "{{BIN}}"], "expect": [{"exit": 0}]},
                acceptance={"cmd": ["verify", "{{BIN}}", "--json"],
                            "expect": [{"path": "outcome", "op": "eq", "value": "equivalent"}]})
        r = self.gate(o, {"decomp": [b"x"], "verify": [{"outcome": "diverged"}]})
        self.assertEqual((r["verdict"], r["evidence"]), ("admitted", "verifier"))
        self.assertTrue(r["split_predicate"])
        self.assertFalse(self.gate(obs(), {"list": [{"functions": [{}]}]})["split_predicate"])

    def test_round_counts_every_verdict(self):
        obs_list = [obs("r001-t-1"), obs("r001-t-2", category="nope")]
        res = gate_mod.gate_round(obs_list, "fission_cli", self.targets, IDENTITY,
                                  runner=Scripted({"list": [{"functions": [{}]}]}))
        self.assertEqual(res["counts"]["admitted"], 1)
        self.assertEqual(res["counts"]["unrunnable"], 1)
        self.assertEqual(sum(res["counts"].values()), 2)


class ArenaTests(unittest.TestCase):
    """The shim's own checks, with /bin/echo standing in for fission_cli."""

    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        elf = tmp / "t.elf"
        elf.write_bytes(b"\x7fELF")
        self.arena = arena_mod.build(tmp / "arena", elf, "task", Path("/bin/echo"), tmp,
                                     use_sandbox=False)

    def shim(self, *args):
        p = subprocess.run(["./fission", *args], cwd=self.arena, capture_output=True, text=True)
        return p.returncode, p.stdout

    def test_allowed_call_runs_and_is_metered(self):
        code, out = self.shim("info", "challenge.elf", "--json")
        self.assertEqual((code, out.strip()), (0, "info challenge.elf --json"))
        self.assertEqual(arena_mod.toolcall_summary(self.arena)["by_subcommand"], {"info": 1})

    def test_refusals(self):
        for args in (["debug", "session", "challenge.elf"], ["patch", "challenge.elf"],
                     ["strings", "/etc/passwd"], ["strings", "../../outside.elf"],
                     ["decomp", "challenge.elf", "--output", "challenge.c"]):
            self.assertEqual(self.shim(*args)[0], 126, args)
        self.assertEqual(arena_mod.toolcall_summary(self.arena)["refused"], 5)
        self.assertEqual(self.shim("decomp", "challenge.elf", "--output", "notes/out.c")[0], 0)

    def test_target_is_not_executable(self):
        self.assertFalse(os.access(self.arena / "challenge.elf", os.X_OK))

    def test_profile_denies_every_checkout(self):
        prof = arena_mod.sandbox_profile(Path("/a"), Path("/c/fission_cli"), [])
        for rule in ("(deny network*)", '(deny process-exec (require-not (literal "/c/fission_cli")))',
                     "/scripts/repipe(/|$)", "/docs/re-needs(/|$)"):
            self.assertIn(rule, prof)


class ClusterTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def run_cluster(self, observations, round_no=1):
        gate = {"build": IDENTITY, "results": [
            {"id": o["id"], "verdict": "admitted", "evidence": "static"} for o in observations]}
        return cluster_mod.cluster(observations, gate, self.dir, round_no)

    def test_same_gap_on_two_targets_is_one_need(self):
        a = obs("r001-a-1", title="list omits functions reached only by call")
        b = obs("r001-b-1", title="list omits functions reached by call")
        b["target"] = "b"
        b["acceptance"] = {"cmd": ["list", "{{BIN}}", "--json"],
                           "expect": [{"path": "functions", "op": "len_ge", "value": 9}]}
        res = self.run_cluster([a, b])
        self.assertEqual(len(res["created"]), 1)
        meta = needs_mod.load_all(self.dir)[res["created"][0]]["meta"]
        self.assertEqual((meta["instances"], meta["targets"]), (2, ["b", "t"]))

    def test_different_shape_is_a_different_need(self):
        a = obs("r001-t-1")
        b = obs("r001-t-2", acceptance={"cmd": ["list", "{{BIN}}", "--json"],
                                        "expect": [{"path": "functions[*].name", "op": "contains",
                                                    "value": "main"}]})
        self.assertEqual(len(self.run_cluster([a, b])["created"]), 2)

    def test_shared_key_unrelated_titles_split(self):
        a = obs("r001-t-1", title="list omits a called function")
        b = obs("r001-t-2", title="stripped binary entry point mislabelled")
        self.assertEqual(len(self.run_cluster([a, b])["created"]), 2)

    def test_recluster_is_idempotent_and_bumps_across_rounds(self):
        a = obs("r001-t-1")
        first = self.run_cluster([a])
        again = self.run_cluster([a])
        self.assertEqual(again, {"created": [], "bumped": []})
        later = obs("r002-t-1", title="list omits a function it calls")
        res = self.run_cluster([later], round_no=2)
        self.assertEqual(res, {"created": [], "bumped": first["created"]})
        meta = needs_mod.load_all(self.dir)[first["created"][0]]["meta"]
        self.assertEqual((meta["instances"], meta["first_round"], meta["last_round"]), (2, 1, 2))

    def test_only_admitted_observations_become_needs(self):
        a = obs("r001-t-1")
        gate = {"build": IDENTITY, "results": [{"id": a["id"], "verdict": "already-supported"}]}
        self.assertEqual(cluster_mod.cluster([a], gate, self.dir, 1), {"created": [], "bumped": []})

    def test_track_routing(self):
        self.assertEqual(cluster_mod.track_of("wrong", "decomp"), "quality")
        self.assertEqual(cluster_mod.track_of("slow", "decomp"), "perf")
        self.assertEqual(cluster_mod.track_of("missing", "xrefs"), "tooling")

    def test_front_matter_round_trips(self):
        meta = {"need_id": "x", "title": "a: b", "targets": ["t"], "gated_at": IDENTITY}
        parsed, body = needs_mod.parse(needs_mod.front_matter(meta) + "\nbody\n")
        self.assertEqual(parsed, meta)
        self.assertEqual(body, "\nbody\n")


if __name__ == "__main__":
    unittest.main()
