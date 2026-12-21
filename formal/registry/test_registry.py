"""Negative controls. Integration with real Lean and Rust is documented separately."""

from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import catalog
from catalog import HERE, PREFIX, fingerprint, scalar
import check
import evidence
from vectors import Case


class RegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.targets = catalog.load()
        cls.lock = catalog.read(check.LOCK)

    def test_inventory_and_lock(self):
        self.assertEqual(len(self.targets), 221)
        self.assertEqual(self.lock["targets"], {k: fingerprint(t) for k, t in self.targets.items()})
        self.assertEqual(set(self.lock["theorems"]),
                         {n for t in self.targets.values() for n in t["theorems"]})

    def test_duplicate_missing_and_unknown_source(self):
        data = (HERE / "rules.tsv").read_text()
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.tsv"
            for bad, reason in ((data + data.splitlines()[1], "duplicate"),
                                (data[:data.rindex("pass.{")], "inventory"),
                                (data.replace("simplify_mul", "missing_fn"), "missing"),
                                (data.replace("Word.hostFold_sound", "Word.missing"), "unbound")):
                path.write_text(bad)
                with self.assertRaisesRegex(ValueError, reason):
                    catalog.load(path)

    def test_dispatch_drift(self):
        src = (catalog.ROOT / "crates/fission-solver/src/simplify.rs").read_text()
        with self.assertRaisesRegex(ValueError, "dispatch drift"):
            catalog.check_dispatch(catalog.inventory(), src.replace("DagOp::Mul", "DagOp::New"))

    def test_bad_references_and_cycles(self):
        targets = deepcopy(self.targets)
        for dep, message in (("missing.rule", "dangling"), ("dag.opaque", "unproved"),
                             ("pass.materialize", "cycle")):
            targets[PREFIX + "add.fold"]["dependencies"] = [PREFIX + dep]
            with self.assertRaisesRegex(ValueError, message):
                catalog.ordered(targets)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            json.loads('{"id":1,"id":2}', object_pairs_hook=catalog.unique)

    def levels(self, status, current=None, stale=False):
        return check.classify(self.targets, self.lock, current or self.lock,
                              dict(status=status, stale=stale))

    def test_scoped_promotion(self):
        results = self.levels("passed")
        metrics, missing = check.coverage(results)
        self.assertEqual(metrics["conformance_tested"], 44)
        self.assertEqual(metrics["conditional_fact_consumers"], 57)
        self.assertEqual(metrics["implementation_verified"], 0)
        self.assertEqual(missing["proven"], [PREFIX + "dag.opaque"])
        self.assertEqual(results[PREFIX + "pass.intern_failure"]["verification_level"], "F2")
        self.assertIn("Conditional", " ".join(results[PREFIX + "known.add.constant"]["assumptions"]))

    def test_cached_facts_need_live_transfers_and_trace(self):
        key = PREFIX + "dag.facts"
        row = self.levels("passed")[key]
        self.assertEqual(row["verification_level"], "F2")
        self.assertEqual(row["implementation_link"], "none")
        self.assertEqual(row["test_ids"], [])
        for name in ("DAG.trace_sound", "DAG.old_value", "DAG.pass_after",
                     "Product.reduce_sound", "Bits.ripple_sound", "Cache.insert_sound"):
            with self.subTest(name=name):
                changed = deepcopy(self.lock)
                changed["theorems"]["Fission.Solver.Word." + name]["statement_sha256"] = "changed"
                stale = self.levels("passed", changed)
                self.assertTrue(stale[key]["stale"])
                self.assertEqual(stale[key]["verification_level"], "F0")
                self.assertFalse(stale[PREFIX + "equation.scope"]["stale"])

    def test_known_bits_is_a_separate_model_claim(self):
        results = self.levels("passed")
        for key, width in (("transfer.tree", 512), ("transfer.bounds", 64), ("transfer.pass", 64)):
            row = results[PREFIX + key]
            self.assertEqual(row["scope"]["max_width"], width)
            self.assertEqual(row["verification_level"], "F2")
            self.assertEqual(row["implementation_link"], "none")
        changed = deepcopy(self.lock)
        changed["theorems"]["Fission.Solver.Word.Bits.ripple_sound"]["statement_sha256"] = "changed"
        stale = self.levels("passed", changed)
        for suffix in ("add", "sub", "tree", "pass"):
            self.assertTrue(stale[PREFIX + "transfer." + suffix]["stale"])
        self.assertFalse(stale[PREFIX + "pass.materialize"]["stale"])

    def test_interval_claims_and_reduction_dependencies(self):
        results = self.levels("passed")
        rows = [v for k, v in results.items() if k.startswith(PREFIX + "interval.")]
        self.assertEqual(len(rows), 22)
        for row in rows:
            self.assertEqual(row["kind"], "analysis")
            self.assertEqual(row["scope"]["max_width"], 64)
            self.assertEqual(row["verification_level"], "F2")
            self.assertEqual(row["implementation_link"], "none")
        changed = deepcopy(self.lock)
        changed["theorems"]["Fission.Solver.Word.Range.intersect_exact"]["statement_sha256"] = "changed"
        stale = self.levels("passed", changed)
        for suffix in ("intersect", "reduce", "tree", "pass"):
            self.assertTrue(stale[PREFIX + "interval." + suffix]["stale"])
        for suffix in ("interval.union", "transfer.pass", "pass.materialize"):
            self.assertFalse(stale[PREFIX + suffix]["stale"])

    def test_equation_claims_depend_on_the_odd_inverse(self):
        results = self.levels("passed")
        rows = [v for k, v in results.items() if k.startswith(PREFIX + "equation.")]
        self.assertEqual(len(rows), 13)
        for row in rows:
            self.assertEqual(row["kind"], "equation")
            self.assertEqual(row["scope"]["max_width"], 64)
            self.assertEqual(row["verification_level"], "F2")
            self.assertEqual(row["implementation_link"], "none")
        changed = deepcopy(self.lock)
        inverse = "Fission.Solver.Word.Equation.inverse_sound"
        changed["theorems"][inverse]["statement_sha256"] = "changed"
        stale = self.levels("passed", changed)
        for suffix in ("classes", "isolate", "rewrite", "scope", "query"):
            self.assertTrue(stale[PREFIX + "equation." + suffix]["stale"])
        for suffix in ("equation.factor", "interval.pass", "pass.materialize"):
            self.assertFalse(stale[PREFIX + suffix]["stale"])

    def test_circuit_encoding_and_proof_dependencies(self):
        results = self.levels("passed")
        rows = [v for k, v in results.items() if k.startswith(PREFIX + "circuit.")]
        self.assertEqual(len(rows), 21)
        untested = self.levels("not_run")
        for row in rows:
            key = row["id"]
            self.assertEqual(row["kind"], "circuit")
            self.assertEqual(row["verification_level"], "F3")
            self.assertEqual(row["implementation_link"], "tested")
            self.assertEqual(row["test_ids"], ["circuit-v1/" + key])
            self.assertEqual(untested[key]["verification_level"], "F2")
            self.assertEqual(untested[key]["implementation_link"], "none")
        changed = deepcopy(self.lock)
        changed["theorems"]["Fission.Solver.AIG.three_clauses"]["statement_sha256"] = "changed"
        stale = self.levels("passed", changed)
        for suffix in ("gate", "graph", "delta", "project", "sat", "query", "refute"):
            self.assertTrue(stale[PREFIX + "circuit." + suffix]["stale"])
        for suffix in ("circuit.proof", "circuit.blast", "pass.materialize", "equation.scope"):
            self.assertFalse(stale[PREFIX + suffix]["stale"])

    def test_no_fallback(self):
        for status in ("not_run", "failed", "timeout", "unknown", "unsupported", "tool_error"):
            circuit = self.levels(status)[PREFIX + "circuit.refute"]
            self.assertEqual(circuit["verification_level"], "F2")
            self.assertEqual(circuit["conformance_status"], status)
            self.assertEqual(circuit["implementation_link"], "none")
            row = self.levels(status)[PREFIX + "add.fold"]
            self.assertEqual(row["conformance_status"], status)
            self.assertEqual(row["implementation_link"], "none")
        self.assertEqual(check.coverage(self.levels("passed", stale=True))[0]["conformance_tested"], 0)

    def test_source_and_semantics_changes(self):
        for field in ("source_sha256", "semantics_version", "profile", "inspector_sha256"):
            results = self.levels("passed", {**self.lock, field: "different"})
            metrics, _ = check.coverage(results)
            self.assertEqual(metrics["stale_proofs"], 220)
            self.assertEqual(metrics["proven"], 0)
        with self.assertRaisesRegex(ValueError, "unknown review"):
            self.levels("passed", {**self.lock, "verification_level": "F5"})

    def test_statement_and_dependency_invalidation(self):
        changed = deepcopy(self.lock)
        changed["theorems"]["Fission.Solver.Word.nested_slice"]["statement_sha256"] = "weaker"
        results = self.levels("passed", changed)
        for suffix in ("extract.nested", "extract.residual", "pass.materialize"):
            self.assertTrue(results[PREFIX + suffix]["stale"])
        self.assertFalse(results[PREFIX + "add.fold"]["stale"])

    def test_base_keeps_failures_and_denominator(self):
        results = self.levels("failed")
        failure = {"status": "failed", "report": {"mismatches": 1, "seed": 505, "wire_sha256": "wire"}}
        base = dict(schema_version=1, targets=results, conformance=failure, failures={})
        base["report_sha256"] = fingerprint(base)
        with self.assertRaisesRegex(ValueError, "deleted failure"):
            check.compare_base(base, results, {"status": "passed"})
        del base["report_sha256"]
        base["failures"][fingerprint(failure)] = failure
        base["report_sha256"] = fingerprint(base)
        with self.assertRaisesRegex(ValueError, "missing rerun"):
            check.compare_base(base, results, {"status": "not_run"})
        with self.assertRaisesRegex(ValueError, "removed targets"):
            check.compare_base(base, {}, {"status": "passed"})
        fresh = dict(status="passed", stale=False, rerun_of=fingerprint(failure),
                     report=dict(seed=505, wire_sha256="wire"))
        for change in [dict(stale=True), dict(rerun_of=None),
                       dict(report=dict(seed=504, wire_sha256="wire")),
                       dict(report=dict(seed=505, wire_sha256="other"))]:
            with self.assertRaisesRegex(ValueError, "rerun"):
                check.compare_base(base, self.levels("passed"), {**fresh, **change})
        delta, history = check.compare_base(base, self.levels("passed"), fresh)
        self.assertEqual(delta["original_denominator"], 221)
        self.assertEqual(len(delta["changed_levels"]), 44)
        self.assertEqual(history, base["failures"])

    def test_stale_pass_cannot_clear_failure(self):
        failed = dict(status="failed", report=dict(seed=505))
        base = dict(schema_version=1, targets={}, conformance=dict(status="passed", stale=True),
                    failures={fingerprint(failed): failed})
        base["report_sha256"] = fingerprint(base)
        with self.assertRaisesRegex(ValueError, "stale"):
            check.compare_base(base, {}, dict(status="not_run"))

    def test_retry_runs_the_failed_seed_in_a_new_directory(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "attempt"
            prior = dict(status="failed", report=dict(seed=505))
            args = SimpleNamespace(timeout=10, evidence=None, retry_output=path)
            with patch.object(scalar, "run") as run:
                evidence.retry(args, prior)
                run.assert_called_once()
                self.assertEqual(run.call_args.args[:3], (path.resolve(), 505, 10))
                self.assertEqual(args.evidence, path)
                args.evidence = None
                with self.assertRaises(FileExistsError):
                    evidence.retry(args, prior)
                run.assert_called_once()

    def test_timeout_and_error_are_distinct(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp)
            for state, status in (("timeout", "timeout"), ("error", "tool_error")):
                (out / "report.json").write_text(json.dumps(dict(status=state, error="rust")))
                args = SimpleNamespace(evidence=out, timeout=1)
                attempt = evidence.conformance(args, self.targets, {}, "")
                self.assertEqual(attempt["status"], status)
                self.assertEqual(attempt["reason"], "rust")

    def test_replay_rejects_tampered_failure_and_counts(self):
        case = Case("boundary", "add", 8, 8, 255, 1, "add.fold", "const")
        meta = dict(source_revision="a" * 40, source_sha256="b" * 64, semantics_version=1,
                    schema_version=1, seed=504)
        with TemporaryDirectory() as tmp, patch("evidence.generate", return_value=[case]):
            out = Path(tmp)
            (out / "input.txt").write_text(case.wire(0))
            (out / "vectors.jsonl").write_text(scalar.canonical({**meta, **case.vector(0)}))
            (out / "rust.txt").write_text("0 add.fold const 8 1\n")
            (out / "lean.txt").write_text("0 add.fold const 8 0\n")
            stats = scalar.compare([case], out, meta)
            report = dict(**meta, **stats, status="fail", wire_sha256=scalar.digest(out / "input.txt"),
                          vectors_sha256=scalar.digest(out / "vectors.jsonl"),
                          results_sha256=scalar.digest(out / "results.jsonl"))
            evidence.replay(out, report, self.targets)
            for change in (dict(status="pass"), dict(mismatches=0), dict(hits={"fake": 2})):
                with self.assertRaisesRegex(ValueError, "incorrect"):
                    evidence.replay(out, {**report, **change}, self.targets)
            (out / "failures.jsonl").write_text("")
            with self.assertRaisesRegex(ValueError, "failures.jsonl"):
                evidence.replay(out, report, self.targets)


if __name__ == "__main__":
    unittest.main()
