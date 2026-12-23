import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import kb_ablation as kb

SHA = "a" * 64
POSIX = os.name == "posix"


def provenance(domain="function", record_kind="implementation"):
    return {"generation_id": "phase1/test", "generation_manifest_sha256": SHA,
            "entity_id": f"entity:{domain}:{record_kind}", "record_id": f"record:{domain}:{record_kind}",
            "domain": domain, "record_kind": record_kind, "schema": "test", "sharing": "build_scoped",
            "claims": [{"dataset_id": "phase1/test/O2", "record_id": "record", "claim_sha256": SHA,
                        "record_sha256": SHA, "attestation_refs": ["attestation:test"],
                        "shard_manifest_sha256": SHA}],
            "dataset_ids": ["phase1/test/O2"], "build_refs": ["build:test"],
            "target_context": [{"architecture": "x86_64"}], "evidence_refs": ["evidence:test"],
            "attestation_refs": ["attestation:test"],
            "trust": {"verification": "tested", "consumer_policy": "strong_hint", "scope_id": "scope",
                      "reason": None},
            "language": "c"}


def event(status, source, name, prov=None, kind="function_name", apps=None, reason=None):
    e = {"kind": kind, "status": status, "source": source, "name": name, "target_address": 0x10,
         "location": kind}
    if prov is not None:
        e["provenance"] = prov
    if apps is not None:
        e["applications"] = apps
    if reason is not None:
        e["reason"] = reason
    return e


def record(function, code, name, events, binary="b", address=0x10):
    return {"build": "gcc-O2", "project": "p", "binary": binary, "function": function, "address": address,
            "code": code, "name": name, "events": events, "capture": "matched"}


def key(function, binary="b"):
    return ("gcc-O2", "p", binary, function)


class Staging(unittest.TestCase):
    def test_empty_root_is_clean_and_legacy_root_copies_only_legacy_resources(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            legacy = d / "legacy"
            (legacy / "databases/functions").mkdir(parents=True)
            (legacy / "databases/types").mkdir(parents=True)
            (legacy / "databases/other").mkdir(parents=True)
            (legacy / "databases/functions/a.fpk").write_bytes(b"fn")
            (legacy / "databases/types/t.fpk").write_bytes(b"ty")
            (legacy / "databases/other/x.bin").write_bytes(b"no")
            empty = kb.stage_resource_root(d / "empty", None)
            self.assertEqual(empty["files"], 0)
            for sub in ("databases/functions", "databases/types", "signatures/fid"):
                self.assertTrue((d / "empty" / sub).is_dir())
            staged = kb.stage_resource_root(d / "staged", legacy)
            self.assertEqual(staged["files"], 2)
            self.assertEqual((d / "staged/databases/functions/a.fpk").read_bytes(), b"fn")
            self.assertEqual((d / "staged/databases/types/t.fpk").read_bytes(), b"ty")
            self.assertFalse((d / "staged/databases/other").exists())
            self.assertTrue((d / "staged/signatures/fid").is_dir())

    def test_restaging_clears_old_files_and_fingerprint_follows_content(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            legacy = d / "legacy"
            (legacy / "databases/functions").mkdir(parents=True)
            (legacy / "databases/functions/a.fpk").write_bytes(b"one")
            first = kb.stage_resource_root(d / "root", legacy)
            (d / "root/stray").write_bytes(b"left over")
            again = kb.stage_resource_root(d / "root", legacy)
            self.assertEqual(first, again)
            (legacy / "databases/functions/a.fpk").write_bytes(b"two")
            changed = kb.stage_resource_root(d / "root", legacy)
            self.assertNotEqual(first["sha256"], changed["sha256"])
            self.assertNotEqual(kb.legacy_fingerprint(legacy), "")

    def test_legacy_signatures_tree_is_copied_whole(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            legacy = d / "legacy"
            (legacy / "signatures/functions").mkdir(parents=True)
            (legacy / "signatures/functions/f.fpk").write_bytes(b"f")
            kb.stage_resource_root(d / "root", legacy)
            self.assertEqual((d / "root/signatures/functions/f.fpk").read_bytes(), b"f")
            self.assertTrue((d / "root/signatures/fid").is_dir())

    def test_legacy_databases_are_staged_where_fission_resolves_them(self):
        # fission_cli takes a resource root's databases/<kind> over its
        # signatures/<kind>, even when empty
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            legacy = d / "legacy"
            for rel in ("signatures/functions/f.fpk", "signatures/types/t.fpk"):
                (legacy / rel).parent.mkdir(parents=True)
                (legacy / rel).write_bytes(b"sig")
            kb.stage_resource_root(d / "root", legacy)
            self.assertEqual([r for r, _ in kb.list_files(d / "root/databases/functions")], ["f.fpk"])
            self.assertEqual([r for r, _ in kb.list_files(d / "root/databases/types")], ["t.fpk"])
            # a legacy databases/<kind> wins, as it would without staging
            (legacy / "databases/functions").mkdir(parents=True)
            (legacy / "databases/functions/a.fpk").write_bytes(b"db")
            kb.stage_resource_root(d / "root", legacy)
            self.assertEqual([r for r, _ in kb.list_files(d / "root/databases/functions")], ["a.fpk"])
            self.assertEqual([r for r, _ in kb.list_files(d / "root/databases/types")], ["t.fpk"])


class Environment(unittest.TestCase):
    def test_variant_variables(self):
        envs = {v.name: kb.variant_env(v, "/g") for v in kb.variants(True)}
        self.assertEqual(envs["baseline"], {"FISSION_KNOWLEDGE_PROVENANCE": "1",
                                            "FISSION_KNOWLEDGE_PROVENANCE_LEGACY": "1"})
        self.assertNotIn("FISSION_FKB_GENERATION", envs["legacy"])
        self.assertEqual(envs["fkb"]["FISSION_FKB_GENERATION"], "/g")
        self.assertEqual(envs["combined"]["FISSION_FKB_GENERATION"], "/g")
        self.assertEqual(envs["combined-prov-off"], {"FISSION_KNOWLEDGE_PROVENANCE": "0",
                                                     "FISSION_KNOWLEDGE_PROVENANCE_LEGACY": "0",
                                                     "FISSION_FKB_GENERATION": "/g"})
        self.assertEqual([v.name for v in kb.variants(False)], ["baseline", "legacy", "fkb", "combined"])

    def test_child_environment_drops_ambient_resources_and_sets_the_shim(self):
        base = {"PATH": "/bin", "FISSION_RESOURCE_ROOT": "/elsewhere", "FISSION_FKB_GENERATION": "/old",
                "FISSION_KNOWLEDGE_PROVENANCE": "0", "FISSION_CONFIG": "/c"}
        env = kb.child_env(base, {"FISSION_KNOWLEDGE_PROVENANCE": "1"}, Path("/cli"), Path("/cap"))
        self.assertEqual(env, {"PATH": "/bin", "FISSION_KNOWLEDGE_PROVENANCE": "1",
                               kb.SHIM_CLI_ENV: "/cli", kb.SHIM_CAPTURE_ENV: "/cap"})

    def test_telemetry_is_refused_by_name_never_by_value(self):
        for var in kb.TELEMETRY_ENV:
            with self.assertRaises(SystemExit) as e:
                kb.child_env({var: "secret-value"}, {}, Path("/cli"), Path("/cap"))
            self.assertIn(var, str(e.exception))
            self.assertNotIn("secret-value", str(e.exception))
        kb.refuse_telemetry({"SENTRY_DSN": ""})


def executable(path: Path, text: str) -> Path:
    path.write_text(text)
    path.chmod(0o755)
    return path


@unittest.skipUnless(POSIX, "the capture shim is a POSIX shell script")
class Shim(unittest.TestCase):
    def test_shim_passes_through_and_keeps_a_copy(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            cli = executable(d / "cli", "#!/bin/sh\n"
                             '[ -z "$KB_ABLATION_CLI$KB_ABLATION_CAPTURE" ] || exit 81\n'
                             'printf \'[{"address":"0x10","code":"x"}]\'\n'
                             'echo "err:$KEEP" >&2\nexit 3\n')
            shim = kb.write_shim(d / "shim/fission_cli")
            cap = d / "cap"
            cap.mkdir()
            env = {"PATH": os.environ["PATH"], "KEEP": "kept", kb.SHIM_CLI_ENV: str(cli),
                   kb.SHIM_CAPTURE_ENV: str(cap)}
            r = subprocess.run([str(shim), "--no-db", "decomp", "bin with space", "--json"], env=env,
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 3)
            self.assertEqual(r.stdout, '[{"address":"0x10","code":"x"}]')
            self.assertEqual(r.stderr, "err:kept\n")
            argv = next(cap.glob("call.*.argv"))
            self.assertEqual(argv.read_bytes(), b"--no-db\0decomp\0bin with space\0--json\0")
            items, stats = kb.load_captures(cap)
            self.assertEqual((items, stats["failed_calls"], stats["decomp_calls"]), ([], 1, 1))

    def test_shim_refuses_without_its_variables(self):
        with tempfile.TemporaryDirectory() as d:
            shim = kb.write_shim(Path(d) / "fission_cli")
            r = subprocess.run([str(shim)], env={"PATH": os.environ["PATH"]}, capture_output=True)
            self.assertEqual(r.returncode, 97)

    def test_shim_bytes_do_not_depend_on_the_variant(self):
        with tempfile.TemporaryDirectory() as d:
            a = kb.write_shim(Path(d) / "a")
            b = kb.write_shim(Path(d) / "b")
            self.assertEqual(kb.sha256_file(a), kb.sha256_file(b))


def capture_call(cap: Path, n: int, argv: list[str], stdout, rc=0):
    out = cap / f"call.{n:08d}"
    out.write_bytes(stdout if isinstance(stdout, bytes) else json.dumps(stdout).encode())
    (cap / f"call.{n:08d}.argv").write_bytes(b"".join(a.encode() + b"\0" for a in argv))
    if rc is not None:
        (cap / f"call.{n:08d}.rc").write_text(f"{rc}\n")


class Join(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.binary = d / "stripped" / "b"
        self.binary.parent.mkdir(parents=True)
        self.binary.write_bytes(b"ELF")
        self.run_dir = d / "run"
        self.cap = d / "cap"
        self.cap.mkdir()
        records = [{"binary": "b", "function": f, "address": a, "code": c, "error": None if c else "crash"}
                   for f, a, c in (("one", 0x10, "int one(void){}"), ("two", 0x20, "int two(void){}"),
                                   ("thumb", 0x31, "int thumb(void){}"), ("gone", 0x40, None),
                                   ("lost", 0x50, "int lost(void){}"), ("odd", 0x60, "int odd(void){}"))]
        cp = self.run_dir / "bin/gcc-O2/p/b.json"
        cp.parent.mkdir(parents=True)
        cp.write_text(json.dumps({"stripped_sha256": kb.sha256_bytes(b"ELF"), "records": records}))

    def tearDown(self):
        self.tmp.cleanup()

    def test_records_are_tied_to_answers_by_binary_address_and_code(self):
        argv = ["--no-db", "decomp", str(self.binary), "--json"]
        ev = [event("applied", "fkb", "one", provenance())]
        capture_call(self.cap, 1, argv, [
            {"address": "0x10", "code": "int one(void){}", "name": "one", "knowledge_provenance": ev},
            {"address": "0x20", "code": "int two(void){}", "name": "two"},
            {"address": "0x30", "code": "int thumb(void){}", "name": "thumb"},
            {"address": "0x50", "code": "int lost(void){ /* other text */ }", "name": "lost"},
            {"address": "0x60", "code": "int odd(void){}", "name": "odd"}])
        # the same function answered again, alone, after a bisection: same answer
        capture_call(self.cap, 2, argv, [{"address": "0x10", "code": "int one(void){}", "name": "one",
                                          "knowledge_provenance": ev}])
        # a different provenance for identical code makes the row inconsistent
        capture_call(self.cap, 3, argv, [{"address": "0x60", "code": "int odd(void){}", "name": "odd",
                                          "knowledge_provenance": ev}])
        capture_call(self.cap, 4, argv, b"not json")
        capture_call(self.cap, 5, argv, b"", rc=None)
        capture_call(self.cap, 6, ["--no-db", "list", str(self.binary)], [])
        items, calls = kb.load_captures(self.cap)
        self.assertEqual(calls, {"calls": 6, "decomp_calls": 5, "incomplete_calls": 1, "failed_calls": 0,
                                 "unreadable_calls": 1})
        records, stats = kb.join_records(self.run_dir, items, kb.sha256_file)
        by = {r["function"]: r for r in records}
        self.assertEqual(by["one"]["capture"], "matched")
        self.assertEqual(by["one"]["events"], ev)
        self.assertEqual(by["one"]["name"], "one")
        self.assertEqual(by["two"]["events"], None)
        self.assertEqual(by["thumb"]["capture"], "matched")
        self.assertEqual(by["gone"]["capture"], "no_output")
        self.assertEqual(by["lost"]["capture"], "unmatched")
        self.assertEqual(by["odd"]["capture"], "inconsistent")
        self.assertEqual(stats, {"records": 6, "records_with_code": 5, "matched": 3, "unmatched": 1,
                                 "inconsistent": 1, "malformed_provenance": 0})

    def test_an_answer_for_another_binary_never_matches(self):
        other = self.binary.with_name("other")
        other.write_bytes(b"ELF2")
        capture_call(self.cap, 1, ["--no-db", "decomp", str(other)],
                     [{"address": "0x10", "code": "int one(void){}", "name": "one"}])
        items, _ = kb.load_captures(self.cap)
        records, stats = kb.join_records(self.run_dir, items, kb.sha256_file)
        self.assertEqual(next(r for r in records if r["function"] == "one")["capture"], "unmatched")

    def test_an_answer_with_a_non_object_entry_is_unreadable(self):
        argv = ["--no-db", "decomp", str(self.binary)]
        capture_call(self.cap, 1, argv, [None])
        capture_call(self.cap, 2, argv, {"results": ["text"]})
        capture_call(self.cap, 3, argv, [{"address": "0x10", "code": "int one(void){}", "name": "one"}])
        items, calls = kb.load_captures(self.cap)
        self.assertEqual(calls["unreadable_calls"], 2)
        self.assertEqual([it.name for it in items], ["one"])

    def test_malformed_provenance_is_reported_not_used(self):
        capture_call(self.cap, 1, ["--no-db", "decomp", str(self.binary)],
                     [{"address": "0x10", "code": "int one(void){}", "knowledge_provenance": [{"kind": 1}]}])
        items, _ = kb.load_captures(self.cap)
        records, stats = kb.join_records(self.run_dir, items, kb.sha256_file)
        self.assertEqual(stats["malformed_provenance"], 1)
        self.assertIsNone(next(r for r in records if r["function"] == "one")["events"])


class Signatures(unittest.TestCase):
    SOURCE = r'''
# 1 "lib.c"
/* int fake(void) { */
typedef struct { int a; } S;
struct s { int a; } v = { 1 };
static const char *greet(const char *name, unsigned int n, ...) { return "}"; }
int sum(int a[], int (*cb)(int, char *), struct foo *p) { return 0; }
unsigned long long big(void) { return 0; }
int kr(a, b) int a; int b; { return a; }
int dup(int x) { return x; }
int dup(int y) { return y; }
__attribute__((noinline)) static inline long attr(long x) __attribute__((cold)) { return x; }
char *(*getfn(int k))(void) { return 0; }
void abstract(int, size_t) {}
int after(char c) { return c; }
'''

    def test_definitions(self):
        defs = kb.definitions(self.SOURCE)
        self.assertEqual(defs["greet"], {"return_type": "char*", "params": [
            {"type": "char*", "name": "name"}, {"type": "unsigned int", "name": "n"}]})
        self.assertEqual(defs["sum"]["params"], [{"type": "int*", "name": "a"}, {"type": kb.CALLBACK, "name": "cb"},
                                                 {"type": "struct foo*", "name": "p"}])
        # a parameter of function type is not read as a parameter named `int`
        self.assertNotIn("f", kb.definitions("void f(int cb(int)) {}"))
        self.assertEqual(defs["big"], {"return_type": "unsigned long long", "params": []})
        self.assertEqual(defs["attr"]["return_type"], "long")
        self.assertEqual(defs["abstract"]["params"], [{"type": "int", "name": ""}, {"type": "size_t", "name": ""}])
        self.assertEqual(defs["after"]["params"], [{"type": "char", "name": "c"}])
        self.assertIsNone(defs["dup"])
        for declined in ("kr", "getfn", "fake", "S", "v"):
            self.assertNotIn(declined, defs)

    def test_output_signature_falls_back_to_the_only_definition(self):
        code = "int FUN_1(int param_1) { return param_1; }"
        self.assertEqual(kb.output_signature(code, "sum")["params"], [{"type": "int", "name": "param_1"}])
        self.assertIsNone(kb.output_signature(code + "\nint g(void) { return 0; }", "sum"))

    def test_type_equivalence(self):
        self.assertEqual(kb.type_equivalence("unsigned int", "unsigned"), "equal")
        self.assertEqual(kb.type_equivalence("long int", "long"), "equal")
        self.assertEqual(kb.type_equivalence("signed char", "char"), "different")
        self.assertEqual(kb.type_equivalence("char*", "char**"), "different")
        self.assertEqual(kb.type_equivalence("uLong", "unsigned long"), "unknown")
        self.assertEqual(kb.type_equivalence("uLong*", "uLong*"), "equal")


class Metrics(unittest.TestCase):
    def test_counts_applied_eligible_conflicts_and_trace(self):
        # fission-systems/freshbench#246's metrics_count_applied_eligible_conflicts_and_trace
        recs = [record("target", "int target(int x) { return x; }", "target", [
            event("candidate", "fkb", "target", provenance()),
            event("eligible", "fkb", "target", provenance()),
            event("applied", "fkb", "target", provenance()),
            event("superseded", "legacy_functiondb", "target")])]
        m = kb.knowledge_metrics(recs, {}, {})
        self.assertEqual((m["functions"], m["functions_with_applied"]), (1, 1))
        self.assertEqual((m["status"]["applied"], m["status"]["superseded"]), (1, 1))
        self.assertEqual((m["applied_checked"], m["applied_correct"]), (1, 1))
        self.assertEqual(m["knowledge_precision"], 1.0)
        self.assertEqual(m["knowledge_recall"], 1.0)
        self.assertEqual(m["trace_completeness"], 0.75)
        self.assertEqual(m["conflict_rate"], 0.0)
        self.assertEqual(m["by_source"]["legacy_functiondb"]["superseded"], 1)

    def test_wrong_name_and_missing_chain_reduce_precision_and_trace(self):
        # fission-systems/freshbench#246's wrong_name_and_missing_chain_reduce_precision_and_trace
        recs = [record("target", "int target(int x) { return x; }", "target", [
            event("eligible", "legacy_functiondb", "target", provenance()),
            event("applied", "legacy_functiondb", "wrong"),
            event("applied", "fkb", "target", provenance())])]
        m = kb.knowledge_metrics(recs, {}, {})
        self.assertEqual((m["applied_checked"], m["applied_correct"]), (2, 1))
        self.assertEqual(m["knowledge_precision"], 0.5)
        self.assertEqual(m["wrong_knowledge_rate"], 0.5)
        self.assertEqual(m["attribution_verified"], 1)
        self.assertEqual(m["attribution_accuracy"], 0.5)
        self.assertEqual(m["trace_complete_records"], 2)
        self.assertEqual(m["events"], 3)

    def test_recall_counts_only_eligible_items_and_items_are_per_function(self):
        # two binaries, the same address and name: two items, not one
        recs = [record("f", "int f(void){}", "f", [event("eligible", "fkb", "f", provenance()),
                                                     event("applied", "fkb", "f", provenance())], binary="a"),
                record("f", "int f(void){}", "f", [event("eligible", "fkb", "f", provenance())], binary="b"),
                # applied without an eligible event: precision counts it, recall cannot
                record("g", "int g(void){}", "g", [event("applied", "fkb", "g", provenance())], binary="c")]
        m = kb.knowledge_metrics(recs, {}, {})
        self.assertEqual((m["eligible_items"], m["applied_correct_items"]), (2, 1))
        self.assertEqual(m["knowledge_recall"], 0.5)
        self.assertEqual(m["knowledge_precision"], 1.0)
        self.assertEqual(m["duplicate_events"], 0)

    def test_duplicate_events_within_a_function(self):
        e = event("applied", "fkb", "f", provenance())
        m = kb.knowledge_metrics([record("f", "int f(void){}", "f", [e, dict(e)])], {}, {})
        self.assertEqual(m["duplicate_events"], 1)

    def test_application_rate_and_conflicts_over_all_functions(self):
        recs = [record("f", "int f(void){}", "f", [event("applied", "fkb", "f", provenance())]),
                record("g", "int g(void){}", None, [event("ambiguous", "legacy_functiondb", "g")]),
                record("h", "int h(void){}", None,
                       [event("rejected", "fkb", "h", provenance(), reason="Conflict with legacy")]),
                record("i", None, None, None)]
        m = kb.knowledge_metrics(recs, {}, {})
        self.assertEqual(m["application_rate"], 0.25)
        self.assertEqual(m["conflict_rate"], 2 / 3)
        self.assertEqual(m["conflict_event_rate"], 2 / 3)

    def test_prototype_against_the_source_signature(self):
        source = {"return_type": "unsigned long", "params": [{"type": "char*", "name": "buf"},
                                                             {"type": "unsigned int", "name": "len"}]}
        apps = [{"location": "return_type"}, {"location": "param_name", "parameter_index": 0, "field_name": "buf"},
                {"location": "param_type", "parameter_index": 1}]
        e = event("applied", "fkb", "crc", provenance(), kind="prototype", apps=apps)

        def verdict(code, sig=source):
            rec = record("crc", code, "crc", [e])
            return kb.knowledge_metrics([rec], {}, {key("crc"): sig})

        good = verdict("unsigned long crc(char *buf, unsigned len) { return 0; }")
        self.assertEqual((good["applied_checked"], good["applied_correct"]), (1, 1))
        wrong = verdict("unsigned long crc(char *buf, int len) { return 0; }")
        self.assertEqual((wrong["applied_checked"], wrong["applied_correct"]), (1, 0))
        typedef = verdict("uLong crc(char *buf, unsigned len) { return 0; }")
        self.assertEqual((typedef["applied_checked"], typedef["applied_unchecked"]), (0, 1))
        renamed = verdict("unsigned long crc(char *data, unsigned len) { return 0; }")
        self.assertEqual(renamed["applied_correct"], 0)
        # a parameter left uncovered by the event is not a correct prototype
        partial = kb.prototype_event_correct(event("applied", "fkb", "crc", kind="prototype",
                                                   apps=[{"location": "return_type"}]), source, source)
        self.assertFalse(partial)

    def test_prototype_with_another_parameter_count_is_wrong(self):
        e = event("applied", "fkb", "f", kind="prototype", apps=[{"location": "param_type", "parameter_index": 0}])
        one = kb.definitions("int f(int x) {}")["f"]
        two = kb.definitions("int f(int x, int extra) {}")["f"]
        self.assertIs(kb.prototype_event_correct(e, one, one), True)
        self.assertIs(kb.prototype_event_correct(e, one, two), False)
        self.assertIs(kb.prototype_event_correct(e, two, one), False)

    def test_callback_parameters_are_never_counted_as_correct(self):
        e = event("applied", "fkb", "f", kind="prototype", apps=[{"location": "param_type", "parameter_index": 0}])

        def verdict(source, output):
            sig = lambda p: kb.definitions("void f(%s) {}" % p)["f"]
            return kb.prototype_event_correct(e, sig(source), sig(output))

        # a data pointer or a scalar is wrong, whichever side has the callback
        self.assertIs(verdict("int (*cb)(int)", "int *cb"), False)
        self.assertIs(verdict("void (*cb)(void)", "void *cb"), False)
        self.assertIs(verdict("int *cb", "int (*cb)(int)"), False)
        self.assertIs(verdict("int (*cb)(int)", "long cb"), False)
        # signatures are not compared, and a typedef may name the callback type
        self.assertIsNone(verdict("int (*cb)(int)", "int (*cb)(char *, long)"))
        self.assertIsNone(verdict("int (*cb)(int)", "int (*cb)(int)"))
        self.assertIsNone(verdict("int (*cb)(int)", "handler_t cb"))

    def test_prototype_falls_back_to_the_scored_parameter_count(self):
        e = event("applied", "fkb", "m", provenance(), kind="prototype", apps=[{"location": "return_type"}])
        rec = record("m", "garbage that does not parse", "m", [e])
        rows = {key("m"): {"types": {"params_truth": 2, "params_output": 2}}}
        self.assertEqual(kb.knowledge_metrics([rec], rows, {key("m"): None})["applied_correct"], 1)
        rows = {key("m"): {"types": {"params_truth": 2, "params_output": 1}}}
        self.assertEqual(kb.knowledge_metrics([rec], rows, {key("m"): None})["applied_correct"], 0)
        self.assertEqual(kb.knowledge_metrics([rec], {}, {})["applied_unchecked"], 1)

    def test_struct_fields_need_one_rendered_field_and_a_structural_claim(self):
        apps = [{"location": "field", "field_name": "next", "field_offset": 0},
                {"location": "field", "field_name": "unused", "field_offset": 8}]
        e = event("applied", "fkb", "node", provenance(), kind="struct_fields", apps=apps)
        m = kb.knowledge_metrics([record("f", "void f(node *p) { p->next = 0; }", "f", [e])], {}, {})
        self.assertEqual((m["applied_correct"], m["trace_complete_records"]), (1, 0))
        e["structural_provenance"] = provenance("type", "layout")
        m = kb.knowledge_metrics([record("f", "void f(node *p) { p->nextval = 0; }", "f", [e])], {}, {})
        self.assertEqual((m["applied_checked"], m["applied_correct"], m["trace_complete_records"]), (1, 0, 1))

    def test_attribution_needs_the_final_name_and_a_matching_target(self):
        e = event("applied", "fkb", "f", provenance())
        self.assertTrue(kb.attribution_verified(e, record("f", "", "f", [])))
        self.assertFalse(kb.attribution_verified(e, record("f", "", "FUN_10", [])))
        self.assertFalse(kb.attribution_verified(e, record("f", "", "f", [], address=0x20)))
        self.assertFalse(kb.attribution_verified(event("applied", "other", "f"), record("f", "", "f", [])))

    def test_no_events_means_no_rates_not_perfect_ones(self):
        m = kb.knowledge_metrics([record("f", "int f(void){}", "f", None)], {}, {})
        self.assertEqual(m["application_rate"], 0.0)
        for k in ("knowledge_precision", "knowledge_recall", "attribution_accuracy", "conflict_rate",
                  "trace_completeness", "wrong_knowledge_rate"):
            self.assertIsNone(m[k], k)


class Overhead(unittest.TestCase):
    def test_changed_or_missing_rows_are_counted(self):
        row = {"outcome": "scored", "code_sha256": "x", "failure": None, "ged": {"value": 1}}
        same = {"k1": row, "k2": dict(row)}
        self.assertEqual(kb.outputs_identical(same, dict(same)), (True, 2, 0))
        self.assertEqual(kb.outputs_identical(same, {"k1": row, "k2": {**row, "code_sha256": "y"}}), (False, 2, 1))
        self.assertEqual(kb.outputs_identical(same, {"k1": row}), (False, 2, 1))


def fake_freshbench(path: Path) -> Path:
    return executable(path, f"""#!{sys.executable}
import hashlib, json, os, subprocess, sys
from pathlib import Path
a = sys.argv[1:]
if a == ["--version"]:
    print("freshbench 0.0.0-test"); sys.exit(0)
if any(os.environ.get(v) for v in ("FRESHBENCH_SENTRY", "FISSION_SENTRY", "SENTRY_DSN")):
    sys.exit(90)
opt = lambda n: a[a.index(n) + 1] if n in a else None
sha = lambda b: hashlib.sha256(b).hexdigest()
if a[:2] == ["sweep", "run"] and os.environ.get("FAKE_FRESHBENCH_CRASH"):
    sys.exit(1)
if a[:2] == ["sweep", "run"]:
    root, cli, run = Path(a[2]), opt("--cli"), Path(opt("--runs")) / opt("--label")
    targets = json.loads((root / "truth/gcc-O2/p/targets.json").read_text())
    rows = []
    for name, b in sorted(targets["binaries"].items()):
        cp = run / "bin/gcc-O2/p" / (name + ".json")
        if cp.exists() and "--force" not in a:
            recs = json.loads(cp.read_text())["records"]
        else:
            af = run / "addrs.txt"; run.mkdir(parents=True, exist_ok=True)
            af.write_text("".join(hex(f["address"]) + "\\n" for f in b["functions"]))
            out = subprocess.run([cli, "--no-db", "decomp", str(root / "stripped/gcc-O2/p" / name), "--json",
                                  "--no-header", "--no-warnings", "--addresses-file", str(af), "--timeout-ms",
                                  "1000", "--resource-root", opt("--resource-root")], capture_output=True)
            if out.returncode:
                sys.exit("fission_cli failed: " + out.stderr.decode())
            got = {{int(i["address"], 16): i["code"] for i in json.loads(out.stdout)}}
            recs = [{{"binary": name, "function": f["name"], "address": f["address"],
                      "code": got.get(f["address"]), "error": None}} for f in b["functions"]]
            cp.parent.mkdir(parents=True, exist_ok=True)
            cp.write_text(json.dumps({{"stripped_sha256": b["stripped_sha256"], "wall_s": 0.1,
                                       "stats": {{}}, "records": recs}}))
        for r in recs:
            rows.append({{"project": "p", "arch": "x86_64", "compiler": "gcc", "config": "O2", "binary": name,
                         "function": r["function"], "tool": "fission", "outcome": "scored",
                         "code_sha256": sha(r["code"].encode()), "failure": None,
                         "perfect": not r["code"].startswith("int FUN_"),
                         "types": {{"params_truth": 1, "params_output": 1}}}})
    (run / "rows.jsonl").write_text("".join(json.dumps(r) + "\\n" for r in rows))
    (run / "meta.json").write_text(json.dumps({{"cli_sha256": sha(Path(cli).read_bytes()), "scorer": "s1",
                                                 "corpus_id": "c1"}}))
elif a[:2] == ["sweep", "report"] and "--json" in a:
    run = Path(a[2])
    meta = json.loads((run / "meta.json").read_text())
    rows = [json.loads(l) for l in (run / "rows.jsonl").read_text().splitlines()]
    perfect = sum(r["perfect"] for r in rows)
    print(json.dumps({{"cli_sha256": meta["cli_sha256"], "scorer": meta["scorer"], "corpus_id": meta["corpus_id"],
                      "overall": {{"rows": len(rows), "scored": len(rows), "perfect": perfect,
                                  "types_perfect": perfect, "distance": float(len(rows) - perfect)}},
                      "failures": {{}}, "unscored": 0,
                      "timing": {{"decompile_wall_s": 1.0, "decompile_cpu_s": 2.0, "cpu_ms_per_function": 10.0,
                                 "max_rss_mb": 100.0, "score_wall_s": 0.5, "tool_calls": 1, "failed_calls": 0}}}}))
else:
    sys.exit("unexpected arguments: " + " ".join(a))
""")


def fake_fission_cli(path: Path, provenance_record: dict) -> Path:
    return executable(path, f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
a = sys.argv[1:]
if any(k in os.environ for k in ("FISSION_RESOURCE_ROOT", "FISSION_CONFIG", "KB_ABLATION_CLI",
                                 "KB_ABLATION_CAPTURE")):
    sys.exit(81)
addrs = [int(l, 16) for l in Path(a[a.index("--addresses-file") + 1]).read_text().split()]
root = Path(a[a.index("--resource-root") + 1])
legacy = any((root / "databases/functions").iterdir())
fkb = bool(os.environ.get("FISSION_FKB_GENERATION"))
on = lambda v, d: os.environ.get(v, d) not in ("0", "", "false", "off", "no")
prov, legacy_prov = on("FISSION_KNOWLEDGE_PROVENANCE", "1"), on("FISSION_KNOWLEDGE_PROVENANCE_LEGACY", "")
items = []
for addr in addrs:
    name = {{16: "target", 32: "helper"}}[addr] if fkb or legacy else "FUN_%x" % addr
    events = []
    if fkb and prov:
        events.append({{"kind": "function_name", "status": "applied", "source": "fkb", "name": name,
                        "target_address": addr, "location": "function_name",
                        "provenance": {provenance_record!r}}})
    if legacy and prov and legacy_prov:
        events.append({{"kind": "function_name", "status": "superseded" if fkb else "applied",
                        "source": "legacy_functiondb", "name": name, "target_address": addr,
                        "location": "function_name", "reason": "conflict: fkb preferred" if fkb else None}})
    item = {{"address": hex(addr), "code": "int %s(int x) {{ return x; }}" % name, "name": name}}
    if events:
        item["knowledge_provenance"] = events
    items.append(item)
print(json.dumps(items))
""")


@unittest.skipUnless(POSIX, "runs the capture shim and executable fakes")
class EndToEnd(unittest.TestCase):
    """The whole runner against a fake freshbench and a fake fission_cli."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.d = Path(self.tmp.name)
        corpus = d / "corpus"
        (corpus / "stripped/gcc-O2/p").mkdir(parents=True)
        (corpus / "stripped/gcc-O2/p/b").write_bytes(b"\x7fELF stripped")
        (corpus / "truth/gcc-O2/p").mkdir(parents=True)
        (corpus / "truth/gcc-O2/p/targets.json").write_text(json.dumps({
            "project": "p", "arch": "x86_64", "compiler": "gcc", "config": "O2",
            "binaries": {"b": {"stripped_sha256": hashlib.sha256(b"\x7fELF stripped").hexdigest(),
                               "functions": [{"name": "target", "address": 0x10, "source_path": "sources/p/t.c"},
                                             {"name": "helper", "address": 0x20, "source_path": "sources/p/t.c"}]}}}))
        legacy = d / "legacy"
        (legacy / "databases/functions").mkdir(parents=True)
        (legacy / "databases/functions/a.fpk").write_bytes(b"fn")
        fkb = d / "fkb"
        fkb.mkdir()
        (fkb / "generation.json").write_text(json.dumps({"generation_id": "gen-1"}))
        self.args = ["run", str(corpus), "--freshbench", str(fake_freshbench(d / "freshbench")),
                     "--cli", str(fake_fission_cli(d / "fission_cli", provenance())), "--label", "t",
                     "--runs", str(d / "runs"), "--legacy-resource-root", str(legacy),
                     "--fkb-generation", str(fkb), "--repo", str(d)]
        self.env = {"PATH": os.environ["PATH"], "FISSION_RESOURCE_ROOT": "/ambient", "FISSION_CONFIG": "/ambient"}

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, args, env):
        saved = dict(os.environ)
        try:
            os.environ.clear()
            os.environ.update(env)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                kb.main(args)
        finally:
            os.environ.clear()
            os.environ.update(saved)

    def test_ablation_end_to_end(self):
        self.run_main(self.args, self.env)
        base = self.d / "runs/t"
        report = json.loads((base / "ablation.json").read_text())
        v = report["variants"]
        self.assertEqual(list(v), ["baseline", "combined", "combined-prov-off", "fkb", "legacy"])
        self.assertEqual(v["baseline"]["knowledge"]["events"], 0)
        self.assertEqual(v["baseline"]["quality"]["perfect"], 0)
        fkb = v["fkb"]["knowledge"]
        self.assertEqual((fkb["application_rate"], fkb["knowledge_precision"], fkb["trace_completeness"],
                          fkb["attribution_accuracy"]), (1.0, 1.0, 1.0, 1.0))
        self.assertEqual(v["legacy"]["knowledge"]["by_source"]["legacy_functiondb"]["applied"], 2)
        self.assertEqual(v["legacy"]["knowledge"]["trace_completeness"], 0.0)
        self.assertEqual(v["combined"]["knowledge"]["conflict_rate"], 1.0)
        for name in v:
            self.assertTrue(v[name]["capture"]["complete"], name)
            self.assertEqual(v[name]["capture"]["matched"], 2, name)
        o = report["provenance_overhead"]
        self.assertTrue(o["outputs_identical"] and o["rows_identical"])
        self.assertEqual((o["provenance_events_on"], o["provenance_events_off"]), (4, 0))
        self.assertEqual(report["cli_sha256"], kb.sha256_file(self.d / "fission_cli"))
        self.assertEqual(report["shim_sha256"], kb.sha256_file(base / "shim/fission_cli"))
        self.assertEqual(report["freshbench_identity"]["version"], "freshbench 0.0.0-test")
        self.assertEqual(report["fkb_generation_id"], "gen-1")
        md = (base / "ablation.md").read_text()
        self.assertIn("Not a FreshBench result and not a ranking", md)

        # identical inputs give byte-identical reports
        before = ((base / "ablation.json").read_bytes(), (base / "ablation.md").read_bytes())
        self.run_main(["report", str(base)], {"PATH": os.environ["PATH"]})
        self.assertEqual(before, ((base / "ablation.json").read_bytes(), (base / "ablation.md").read_bytes()))

        # a resume with another FKB generation is refused, not mixed in
        (self.d / "fkb/generation.json").write_text(json.dumps({"generation_id": "gen-2"}))
        with self.assertRaises(SystemExit) as e:
            self.run_main(self.args, self.env)
        self.assertIn("another --label or --force", str(e.exception))

    def test_a_malformed_answer_marks_the_capture_partial(self):
        self.run_main(self.args, self.env)
        base = self.d / "runs/t"
        capture_call(base / "capture/fkb", 1, ["--no-db", "decomp", str(self.d / "corpus/stripped/gcc-O2/p/b")], [None])
        self.run_main(["report", str(base)], {"PATH": os.environ["PATH"]})
        capture = json.loads((base / "ablation.json").read_text())["variants"]["fkb"]["capture"]
        self.assertEqual((capture["unreadable_calls"], capture["complete"]), (1, False))
        self.assertIn("PARTIAL", (base / "ablation.md").read_text())

    def test_an_interrupted_session_still_guards_its_checkpoints(self):
        with self.assertRaises(SystemExit):
            self.run_main(self.args, {**self.env, "FAKE_FRESHBENCH_CRASH": "1"})
        self.assertTrue((self.d / "runs/t/inputs/baseline.json").exists())
        (self.d / "fkb/generation.json").write_text(json.dumps({"generation_id": "gen-2"}))
        with self.assertRaises(SystemExit) as e:
            self.run_main(self.args, self.env)
        self.assertIn("another --label or --force", str(e.exception))

    def test_telemetry_stops_the_run_before_anything_runs(self):
        with self.assertRaises(SystemExit) as e:
            self.run_main(self.args, {**self.env, "FISSION_SENTRY": "1"})
        self.assertIn("FISSION_SENTRY", str(e.exception))
        self.assertFalse((self.d / "runs/t/resources").exists())


if __name__ == "__main__":
    unittest.main()
