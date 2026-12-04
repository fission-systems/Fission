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
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import arena as arena_mod  # noqa: E402
import cluster as cluster_mod  # noqa: E402
import gate as gate_mod  # noqa: E402
import grade as grade_mod  # noqa: E402
import needs as needs_mod  # noqa: E402
import probe as probe_mod  # noqa: E402
import repipe as repipe_mod  # noqa: E402
import tester as tester_mod  # noqa: E402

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


class PreflightResourceTests(unittest.TestCase):
    """preflight runs ``fission_cli languages`` the way the shim does."""

    def fake_cli(self, body):
        d = Path(tempfile.mkdtemp())
        f = d / "fission_cli"
        f.write_text("#!/bin/sh\n" + body)
        f.chmod(0o755)
        return f

    def resource_problems(self, cli):
        return [p for p in arena_mod.preflight(cli) if "SLEIGH languages" in p]

    def test_a_cli_that_cannot_load_languages_is_refused(self):
        cli = self.fake_cli('echo "failed to read language manifest at ./utils/x.json" >&2; exit 1\n')
        with unittest.mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FISSION_RESOURCE_ROOT", None)
            probs = self.resource_problems(cli)
        self.assertEqual(len(probs), 1)
        self.assertIn("failed to read language manifest", probs[0])

    def test_a_cli_that_loads_languages_passes(self):
        cli = self.fake_cli('[ "$1" = languages ] && echo "Languages (181):" && exit 0\nexit 2\n')
        self.assertEqual(self.resource_problems(cli), [])

    def test_runs_from_an_empty_directory_with_the_resource_root_passed_through(self):
        # succeeds only from a cwd without utils/ and with FISSION_RESOURCE_ROOT set,
        # so it fails if preflight runs in the caller's cwd or drops the variable
        cli = self.fake_cli('[ -e utils ] && exit 3\n[ -n "$FISSION_RESOURCE_ROOT" ] || exit 4\n'
                            '[ -z "$SECRET_FROM_CALLER" ] || exit 5\nexit 0\n')
        caller = Path(tempfile.mkdtemp())
        (caller / "utils").mkdir()  # a checkout-like cwd the check must not run in
        here = os.getcwd()
        os.chdir(caller)
        try:
            with unittest.mock.patch.dict(os.environ, {"FISSION_RESOURCE_ROOT": "/somewhere/utils",
                                                       "SECRET_FROM_CALLER": "x"}):
                self.assertEqual(self.resource_problems(cli), [])
        finally:
            os.chdir(here)
        with unittest.mock.patch.dict(os.environ, {"SECRET_FROM_CALLER": "x"}):
            os.environ.pop("FISSION_RESOURCE_ROOT", None)
            self.assertEqual(len(self.resource_problems(cli)), 1)


class OfferedToolsTests(unittest.TestCase):
    """Round 2 ran 77 keychain testers under `claude --bare`, which dropped Write
    from `--tools Bash,Read,Write`; none could file a report."""

    def fake_claude(self, init_tools, cost=0):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        init = json.dumps({"type": "system", "subtype": "init", "tools": init_tools})
        result = json.dumps({"type": "result", "subtype": "success", "total_cost_usd": cost})
        f = d / "claude"
        f.write_text(f"#!/bin/sh\necho '{init}'\necho '{result}'\n")
        f.chmod(0o755)
        p = unittest.mock.patch.dict(os.environ, {"PATH": f"{d}:{os.environ.get('PATH', '')}"})
        p.start()
        self.addCleanup(p.stop)

    def test_argv_asks_for_the_notes_tool_and_allows_it_only_under_notes(self):
        argv = tester_mod.claude_argv("haiku", 0.05, "p", "keychain")
        self.assertEqual(argv[argv.index("--tools") + 1], "Bash,Read,Edit")
        self.assertIn("Edit(./notes/**)", argv)
        self.assertNotIn("Write", argv[argv.index("--tools") + 1])

    def test_bare_tool_list_without_edit_is_refused(self):
        # what claude 2.1.334 --bare actually printed for --tools Bash,Read,Write
        self.fake_claude(["Bash", "Read"])
        problems = tester_mod.offered_tool_problems("haiku", "keychain")
        self.assertEqual(len(problems), 1)
        self.assertIn("Edit", problems[0])

    def test_full_tool_list_passes(self):
        self.fake_claude(["Bash", "Edit", "Read"])
        self.assertEqual(tester_mod.offered_tool_problems("haiku", "keychain"), [])

    def test_a_billed_check_is_refused(self):
        self.fake_claude(["Bash", "Edit", "Read"], cost=0.01)
        problems = tester_mod.offered_tool_problems("haiku", "keychain")
        self.assertEqual(len(problems), 1)

    def test_login_mode_is_not_checked_because_it_would_be_billed(self):
        self.fake_claude(["Bash"])
        self.assertEqual(tester_mod.offered_tool_problems("haiku", "login"), [])

    def test_the_check_carries_no_key(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        rec = d / "env"
        f = d / "claude"
        f.write_text(f'#!/bin/sh\necho "${{ANTHROPIC_API_KEY-unset}}" > {rec}\n')
        f.chmod(0o755)
        with unittest.mock.patch.dict(os.environ, {"PATH": f"{d}:{os.environ.get('PATH', '')}",
                                                    "ANTHROPIC_API_KEY": "sk-ant-should-not-pass"}):
            tester_mod.offered_tool_problems("haiku", "keychain")
        self.assertEqual(rec.read_text().strip(), "unset")


class GradeHleMissTests(unittest.TestCase):
    """An unmodelled libc call returns a fallback, so the guest's verdict is not
    the program's (serial_check -O0 AArch64 accepted a wrong prefix)."""

    def runner(self, misses):
        def run(argv, timeout, cwd):
            accepted = argv[-1].startswith("FSN")
            report = {"exit_code": 0 if accepted or misses else 1,
                      "guest_output": {"stdout": list(b"license accepted" if accepted or misses else b"no")},
                      "metrics": {"hle_misses": misses}}
            return probe_mod.Run(0, False, 1, json.dumps(report).encode(), b"")
        return run

    def setUp(self):
        self.elf = Path(tempfile.mkdtemp()) / "t.elf"
        self.elf.write_bytes(b"\x7fELF fake")
        self.sha = probe_mod.sha256_file(str(self.elf))
        self.key = {"rejects": ["XYZ-1"], "success_text": "license accepted"}

    def test_a_run_with_hle_misses_is_not_evidence(self):
        r = grade_mod.emulate("cli", str(self.elf), "FSN-1", self.runner({"memcmp": 1}))
        self.assertFalse(r["ran"])
        self.assertIn("memcmp", r["why"])
        g = grade_mod.grade("cli", str(self.elf), self.sha, self.key, "FSN-1", self.runner({"memcmp": 1}))
        self.assertEqual(g["verdict"], "ungradeable")

    def test_a_clean_run_still_grades(self):
        g = grade_mod.grade("cli", str(self.elf), self.sha, self.key, "FSN-1", self.runner({}))
        self.assertEqual(g["verdict"], "emulator-accepts")


class TripwireTests(unittest.TestCase):
    def summarize(self, tool, text):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        (d / "arena").mkdir()
        t = d / "transcript.jsonl"
        t.write_text(json.dumps({"type": "assistant", "message": {"content": [
            {"type": "tool_use", "name": tool, "input": {"x": text}}]}}) + "\n")
        with unittest.mock.patch.object(tester_mod.arena_mod, "toolcall_summary", return_value={}):
            return tester_mod.summarize("t", d / "arena", t, 0, "", 1.0, "haiku", 0.05, "cli", {})

    def test_prose_in_the_final_report_does_not_trip(self):
        self.assertFalse(self.summarize("StructuredOutput", "tables not resolved to targets/constants")["contaminated"])

    def test_a_tool_reaching_for_the_sources_trips(self):
        self.assertTrue(self.summarize("Read", "../../scripts/repipe/targets/x.c")["contaminated"])


class TesterModelTests(unittest.TestCase):
    """Testers are pinned to one Haiku id so rounds stay comparable."""

    def test_the_alias_resolves_to_the_pinned_id(self):
        self.assertEqual(tester_mod.resolve_model("haiku"), "claude-haiku-5-5")
        self.assertEqual(tester_mod.resolve_model("claude-haiku-5-5"), "claude-haiku-5-5")

    def test_any_other_model_is_refused(self):
        for m in ("sonnet", "opus", "claude-sonnet-5-5", "claude-haiku-4-5-20251001"):
            with self.assertRaises(SystemExit):
                tester_mod.resolve_model(m)

    def test_the_cli_refuses_another_model_before_planning(self):
        with self.assertRaises(SystemExit):
            repipe_mod.main(["round", "--round", "9", "--usd-per-tester", "0.05", "--model", "sonnet"])

    def test_a_dry_run_names_the_pinned_id(self):
        p = tester_mod.run_round(9, ["serial_check"], "haiku", 0.05, 60, Path("/bin/echo"),
                                 tester_mod.HERE.parent.parent, Path(tempfile.mkdtemp()), None,
                                 1, False, [])
        self.assertEqual(p["model"], "claude-haiku-5-5")
        self.assertIn("--model claude-haiku-5-5", p["command_template"])


class TesterEnvTests(unittest.TestCase):
    def test_resource_root_reaches_the_tester_and_host_session_state_does_not(self):
        host = {"FISSION_RESOURCE_ROOT": "/ck/utils", "ANTHROPIC_BASE_URL": "http://host",
                "CLAUDE_CODE_SIMPLE": "1", "HOME": "/h"}
        with unittest.mock.patch.dict(os.environ, host):
            env = tester_mod.tester_env("login")
        self.assertEqual(env.get("FISSION_RESOURCE_ROOT"), "/ck/utils")
        self.assertNotIn("ANTHROPIC_BASE_URL", env)
        self.assertNotIn("CLAUDE_CODE_SIMPLE", env)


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


FAKE_KEY = "sk-ant-api03-FAKEFAKEFAKEFAKE-unit-test-key"

FAKE_SECURITY = """#!/bin/sh
# Stands in for /usr/bin/security: only `find-generic-password -s NAME [-w]`.
if [ "$FAKE_SECURITY_MODE" = missing ]; then
  echo "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain." >&2
  exit 44
fi
case " $* " in
  *" -s fission-repipe-anthropic "*) ;;
  *) exit 44 ;;
esac
case " $* " in
  *" -w "*) echo "$FAKE_SECURITY_KEY" ;;
  *) echo 'keychain: "fission-repipe-anthropic"' ;;
esac
"""

# A claude that records what it was given and then leaks the key into its own
# transcript and stderr, as a careless tool could.
FAKE_CLAUDE = """#!/bin/sh
printf '%s\\n' "$@" > "$FAKE_RECORD.argv"
printf '%s' "${ANTHROPIC_API_KEY:-unset}" > "$FAKE_RECORD.env"
echo '{"type":"assistant","message":{"content":[{"type":"text","text":"key is '"$ANTHROPIC_API_KEY"'"}]}}'
echo '{"type":"result","subtype":"success","total_cost_usd":0.01,"num_turns":1,"is_error":false}'
echo "debug: $ANTHROPIC_API_KEY" >&2
"""


class FakeBin:
    """A temp dir with fake `security` and `claude` first on PATH."""

    def __init__(self, test, mode="present"):
        self.dir = Path(tempfile.mkdtemp())
        test.addCleanup(lambda: __import__("shutil").rmtree(self.dir, ignore_errors=True))
        self.record = str(self.dir / "rec")
        # The tester's environment is built from scratch, so the record path is baked in.
        for name, body in (("security", FAKE_SECURITY),
                           ("claude", FAKE_CLAUDE.replace("$FAKE_RECORD", self.record))):
            f = self.dir / name
            f.write_text(body)
            f.chmod(0o755)
        patcher = unittest.mock.patch.dict(os.environ, {
            "PATH": f"{self.dir}:{os.environ.get('PATH', '')}", "FAKE_SECURITY_KEY": FAKE_KEY,
            "FAKE_SECURITY_MODE": mode})
        patcher.start()
        test.addCleanup(patcher.stop)


class AuthTests(unittest.TestCase):
    def test_key_reaches_only_the_tester_env(self):
        FakeBin(self)
        env = tester_mod.tester_env("keychain")
        self.assertEqual(env["ANTHROPIC_API_KEY"], FAKE_KEY)
        self.assertNotIn("ANTHROPIC_API_KEY", tester_mod.tester_env("login"))
        self.assertNotIn("FAKE_SECURITY_KEY", env)

    def test_login_mode_never_touches_the_keychain(self):
        FakeBin(self, mode="missing")
        self.assertNotIn("ANTHROPIC_API_KEY", tester_mod.tester_env("login"))

    def test_missing_item_refuses_with_instructions_and_no_key(self):
        FakeBin(self, mode="missing")
        with self.assertRaises(tester_mod.AuthError) as cm:
            tester_mod.tester_env("keychain")
        msg = str(cm.exception)
        self.assertIn('security add-generic-password -a "$USER" -s fission-repipe-anthropic -w', msg)
        self.assertNotIn(FAKE_KEY, msg)

    def test_empty_item_is_missing(self):
        FakeBin(self)
        with unittest.mock.patch.dict(os.environ, {"FAKE_SECURITY_KEY": "  "}):
            with self.assertRaises(tester_mod.AuthError):
                tester_mod.read_keychain_key()

    def test_keychain_argv_uses_bare_and_never_carries_the_key(self):
        FakeBin(self)
        argv = tester_mod.claude_argv("haiku", 0.05, "prompt", "keychain")
        self.assertEqual(argv[:2], ["claude", "--bare"])
        self.assertNotIn("--bare", tester_mod.claude_argv("haiku", 0.05, "prompt", "login"))
        self.assertNotIn(FAKE_KEY, " ".join(argv))

    def test_scrub_removes_the_key_and_key_shaped_strings(self):
        text = f"boom {FAKE_KEY} and sk-ant-oat01-abcdefghijklmnop end"
        out = tester_mod.scrub(text, FAKE_KEY)
        self.assertNotIn(FAKE_KEY, out)
        self.assertNotIn("sk-ant-", out)
        self.assertEqual(tester_mod.scrub(b"plain", None), "plain")

    def test_dry_run_plan_records_auth_and_no_key(self):
        FakeBin(self)
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        res = tester_mod.run_round(1, ["serial_check"], "haiku", 0.05, 60, Path("/bin/echo"),
                                   tmp, tmp, tmp / "out", 1, False, [], auth="keychain",
                                   max_round_usd=1.0)
        self.assertEqual(res["auth"], "keychain")
        self.assertEqual(res["keychain_item"], "present")
        self.assertIn("--bare", res["command_template"])
        self.assertNotIn(FAKE_KEY, json.dumps(res))
        self.assertFalse(any(tmp.iterdir()))  # nothing was created

    def test_confirmed_round_without_the_item_stops_before_any_arena(self):
        FakeBin(self, mode="missing")
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        with unittest.mock.patch.object(arena_mod, "preflight", return_value=[]):
            with self.assertRaises(tester_mod.AuthError):
                tester_mod.run_round(1, ["serial_check"], "haiku", 0.05, 60, Path("/bin/echo"),
                                     tmp, tmp / "state", tmp / "out", 1, True, [],
                                     auth="keychain", max_round_usd=1.0)
        self.assertFalse((tmp / "state").exists())

    def test_the_key_is_in_no_recorded_artifact(self):
        """Run a tester through a fake claude that leaks the key into its
        transcript and stderr, then look for the key in everything on disk."""
        fake = FakeBin(self)
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        elf = tmp / "t.elf"
        elf.write_bytes(b"\x7fELF fake")
        targets = {"t": {"path": str(elf), "sha256": hashlib.sha256(elf.read_bytes()).hexdigest(),
                         "base": "t", "variant": "base", "arch": "x86_64", "gradeable": True}}
        state = tmp / "state"
        res = tester_mod.run_one("t", 1, "haiku", 0.05, 60, Path("/bin/echo"), tmp, state,
                                 {"t": "task"}, targets, [], auth="keychain")
        # the tester saw the key (so the test would notice a broken fake) ...
        self.assertEqual(Path(fake.record + ".env").read_text(), FAKE_KEY)
        self.assertIn("--bare", Path(fake.record + ".argv").read_text())
        # ... and it is nowhere afterwards
        self.assertTrue(res["transcript_scrubbed"])
        self.assertEqual(res["auth"], "keychain")
        self.assertNotIn(FAKE_KEY, json.dumps(res))
        harvested = tester_mod.harvest(1, state, tmp / "out", [res])
        self.assertEqual(harvested, [])
        leaks = [str(p) for p in list(state.rglob("*")) + list(tmp.glob("out/*")) if p.is_file()
                 and FAKE_KEY.encode() in p.read_bytes()]
        self.assertEqual(leaks, [])
        # the shim's environment is built from scratch and forwards no secrets
        self.assertNotIn("ANTHROPIC_API_KEY", (state / "round-001" / "t" / "arena" / "fission").read_text())


class PlanLimitTests(unittest.TestCase):
    def test_per_tester_cap_is_hard(self):
        with self.assertRaises(SystemExit):
            tester_mod.check_round_limits(5.01, 1, 1, None, "login")
        with self.assertRaises(SystemExit):
            tester_mod.check_round_limits(0, 1, 1, None, "login")
        tester_mod.check_round_limits(5.0, 1, 1, None, "login")

    def test_parallel_is_at_most_four(self):
        for bad in (0, 5, 16):
            with self.assertRaises(SystemExit):
                tester_mod.check_round_limits(0.1, 3, bad, None, "login")
        tester_mod.check_round_limits(0.1, 3, 4, None, "login")

    def test_round_total_cap_refuses_a_plan_over_it(self):
        with self.assertRaises(SystemExit) as cm:
            tester_mod.check_round_limits(0.10, 78, 4, 7.0, "login")
        self.assertIn("exceeds --max-round-usd", str(cm.exception))
        tester_mod.check_round_limits(0.10, 70, 4, 7.0, "login")  # exactly at the cap is allowed

    def test_keychain_requires_a_round_cap_and_a_selection(self):
        with self.assertRaises(SystemExit):
            tester_mod.check_round_limits(0.1, 3, 1, None, "keychain")
        with self.assertRaises(SystemExit):
            tester_mod.check_round_limits(0.1, 0, 1, 1.0, "login")

    def test_estimate_is_the_round_one_figure_for_haiku_only(self):
        p = tester_mod.plan(2, ["a", "b", "c", "d"], "haiku", 0.1, Path("/s"), "login", {}, 1.0)
        self.assertEqual(p["estimate_usd"], 0.08)
        self.assertEqual(p["usd_round_cap"], 0.4)
        self.assertIn("rounds 1-2 measured", p["estimate_basis"])
        self.assertIsNone(tester_mod.plan(2, ["a"], "sonnet", 0.1, Path("/s"))["estimate_usd"])


class MatrixTests(unittest.TestCase):
    def setUp(self):
        self.index = grade_mod.targets_index()

    def test_default_selection_is_round_one(self):
        sel = repipe_mod.select_targets(self.index, "", "base", "x86_64")
        self.assertEqual(sel, ["frame_parser", "serial_check", "tiny_vm", "vault"])

    def test_full_matrix(self):
        sel = repipe_mod.select_targets(self.index, "all", "O0,O2,Os", "x86_64,aarch64", True)
        programs = {e["base"] for e in self.index.values()}
        self.assertEqual(len(sel), len(programs) * 6)
        self.assertEqual(sel, sorted(sel))

    def test_ungradeable_entries_are_left_out_unless_asked(self):
        bad = [k for k, e in self.index.items() if not e["gradeable"]]
        sel = repipe_mod.select_targets(self.index, "all", "O0,O2,Os", "x86_64,aarch64")
        self.assertTrue(bad and not set(bad) & set(sel))
        self.assertEqual(repipe_mod.select_targets(self.index, bad[0], "all", "all"), [bad[0]])

    def test_manifest_key_and_filters(self):
        self.assertEqual(repipe_mod.select_targets(self.index, "vault.O2.aarch64", "base", "x86_64"),
                         ["vault.O2.aarch64"])
        sel = repipe_mod.select_targets(self.index, "vault,crc_gate", "Os", "aarch64")
        self.assertEqual(sel, ["crc_gate.Os.aarch64", "vault.Os.aarch64"])
        for bad in (("nope", "base", "x86_64"), ("vault", "O9", "x86_64"), ("vault", "O2", "mips")):
            with self.assertRaises(SystemExit):
                repipe_mod.select_targets(self.index, *bad)

    def test_every_entry_has_a_task_an_answer_and_pinned_bytes(self):
        tasks = json.loads((grade_mod.TARGETS / "tasks.json").read_text())
        for name, e in self.index.items():
            with self.subTest(name):
                self.assertIn(e["base"], tasks)
                key = grade_mod.load_answer(name)
                self.assertTrue(key["accepts"] and key["rejects"] and key["success_text"])
                self.assertEqual(probe_mod.sha256_file(e["path"]), e["sha256"])

    def test_no_target_can_run_natively_on_macos(self):
        """Every target is a Linux ELF of an ISA macOS does not run; none is Mach-O."""
        for name, e in self.index.items():
            head = Path(e["path"]).read_bytes()[:20]
            with self.subTest(name):
                self.assertEqual(head[:4], b"\x7fELF")
                self.assertEqual(head[7], 0)  # System V ABI (Linux), never a Mach-O or PE
                machine = int.from_bytes(head[18:20], "little")
                self.assertEqual(machine, {"x86_64": 62, "aarch64": 183}[e["arch"]])
        self.assertFalse(any(Path(e["path"]).read_bytes()[:4] in
                             (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"MZ\x90\x00")
                             for e in self.index.values()))


if __name__ == "__main__":
    unittest.main()
