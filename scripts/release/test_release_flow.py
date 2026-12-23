#!/usr/bin/env python3
"""Tests for scripts/release/release_flow.py: one case per rule, the collectors on canned
API answers, and the rules agreeing with what release-tag.yml checks."""
import base64
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import release_flow as rf  # noqa: E402

SHA = "a" * 40
TAG = "v1.4.0"


def pr(**kw):
    base = dict(number=7, state="open", merged=False, head_sha="b" * 40, merge_sha="", merged_at="")
    return rf.Pr(**{**base, **kw})


def merged_pr():
    return pr(state="closed", merged=True, merge_sha=SHA, merged_at="2026-12-01T00:00:00Z")


def facts(**kw):
    return rf.Facts(tag=TAG, **kw)


class DecideTests(unittest.TestCase):
    def code(self, **kw):
        return rf.decide(facts(**kw)).code

    def test_no_pr_means_prepare_and_names_the_dispatch(self):
        step = rf.decide(facts())
        self.assertEqual((step.code, step.kind), ("prepare", "dispatch"))
        self.assertEqual(step.command, f'gh workflow run "Prepare Release PR" --ref main -f version={TAG}')

    def test_a_pr_closed_without_merging_stops(self):
        self.assertEqual(self.code(pr=pr(state="closed")), "pr-closed")

    def test_notes_missing_and_todos_come_before_ci_and_merge(self):
        self.assertEqual(self.code(pr=pr(), notes_todos=None), "notes-missing")
        self.assertEqual(self.code(pr=pr(), notes_todos=2, pr_checks="success"), "fill-notes")

    def test_open_pr_by_check_state(self):
        for checks, code in (("none", "start-ci"), ("running", "ci-running"), ("failure", "ci-failed"), ("success", "merge")):
            self.assertEqual(self.code(pr=pr(), notes_todos=0, pr_checks=checks), code)

    def test_merge_is_a_manual_step_never_a_dispatch(self):
        step = rf.decide(facts(pr=pr(), notes_todos=0, pr_checks="success"))
        self.assertEqual((step.kind, step.command), ("manual", None))

    def test_merged_pr_waits_for_l0_and_stops_when_it_failed(self):
        self.assertEqual(self.code(pr=merged_pr(), notes_todos=0, main_sha=SHA), "l0-pending")
        self.assertEqual(self.code(pr=merged_pr(), notes_todos=0, l0="running"), "l0-running")
        self.assertEqual(self.code(pr=merged_pr(), notes_todos=0, l0="failure"), "l0-failed")

    def test_heavy_is_dispatched_only_while_main_is_still_at_the_merge_commit(self):
        ok = rf.decide(facts(pr=merged_pr(), notes_todos=0, l0="success", main_sha=SHA))
        self.assertEqual((ok.code, ok.command), ("heavy", 'gh workflow run "CI Heavy Validation" --ref main'))
        moved = rf.decide(facts(pr=merged_pr(), notes_todos=0, l0="success", main_sha="c" * 40))
        self.assertEqual((moved.code, moved.kind), ("heavy-moved", "stop"))

    def test_heavy_running_and_failed(self):
        for l1, code in (("running", "l1-running"), ("failure", "l1-failed")):
            self.assertEqual(self.code(pr=merged_pr(), notes_todos=0, l0="success", l1=l1), code)

    def test_tag_is_dispatched_on_the_merge_sha_once_both_gates_passed(self):
        step = rf.decide(facts(pr=merged_pr(), notes_todos=0, l0="success", l1="success"))
        self.assertEqual(step.code, "tag")
        self.assertEqual(step.command, f'gh workflow run "Release Tag (CI green)" --ref main -f ref={SHA}')

    def test_tag_is_not_dispatched_over_a_running_run_or_unfilled_notes(self):
        base = dict(pr=merged_pr(), l0="success", l1="success")
        self.assertEqual(self.code(notes_todos=0, tag_run="running", **base), "tag-running")
        self.assertEqual(self.code(notes_todos=3, **base), "notes-todo-after-merge")

    def test_a_staged_tag_or_draft_waits_and_a_failed_run_after_it_is_retried_on_the_same_sha(self):
        base = dict(pr=merged_pr(), notes_todos=0, l0="success", l1="success")
        self.assertEqual(self.code(tag_exists=True, **base), "publishing")
        retry = rf.decide(facts(release="draft", tag_run="failure", **base))
        self.assertEqual((retry.code, retry.kind), ("retry-publication", "manual"))
        self.assertIn(f"ref={SHA}", retry.command)

    def test_a_public_release_is_done_and_reports_downstream(self):
        for state, word in (("success", "finished"), ("failure", "failed"), ("running", "running"), ("none", "not run")):
            step = rf.decide(facts(release="public", tag_exists=True, downstream=state))
            self.assertEqual((step.code, step.kind), ("published", "done"))
            self.assertIn(word, step.text)


class StateTests(unittest.TestCase):
    def test_run_state(self):
        done = {"status": "completed", "conclusion": "success"}
        bad = {"status": "completed", "conclusion": "failure"}
        live = {"status": "in_progress", "conclusion": None}
        self.assertEqual(rf.run_state([]), "none")
        self.assertEqual(rf.run_state([bad]), "failure")
        self.assertEqual(rf.run_state([bad, live]), "running")
        self.assertEqual(rf.run_state([bad, done]), "success")  # a later success is what counts

    def test_check_state(self):
        ok = {"status": "completed", "conclusion": "success"}
        skip = {"status": "completed", "conclusion": "skipped"}
        self.assertEqual(rf.check_state([]), "none")
        self.assertEqual(rf.check_state([ok, skip]), "success")
        self.assertEqual(rf.check_state([ok, {"status": "queued", "conclusion": None}]), "running")
        self.assertEqual(rf.check_state([ok, {"status": "completed", "conclusion": "failure"}]), "failure")


class FakeApi:
    """Answers `api(path, **params)` from a dict keyed by path; records what was asked."""

    def __init__(self, answers):
        self.answers, self.asked = answers, []

    def __call__(self, path, **params):
        self.asked.append((path, params))
        return self.answers.get(path)


REPO = "o/r"


def notes(text):
    return {"content": base64.b64encode(text.encode()).decode()}


def run(event, conclusion="success", status="completed", created="2026-12-02T00:00:00Z"):
    return {"event": event, "conclusion": conclusion, "status": status, "created_at": created}


class CollectTests(unittest.TestCase):
    def api(self, **extra):
        answers = {
            f"repos/{REPO}/pulls": [
                {"number": 7, "state": "closed", "merged_at": "2026-12-01T00:00:00Z", "merge_commit_sha": SHA, "head": {"sha": "b" * 40}}
            ],
            f"repos/{REPO}/commits/main": {"sha": SHA},
            f"repos/{REPO}/contents/docs/changelog/{TAG}.md": notes("# notes\n"),
            f"repos/{REPO}/actions/workflows/ci.yml/runs": {"workflow_runs": [run("push")]},
            f"repos/{REPO}/actions/workflows/ci-heavy.yml/runs": {"workflow_runs": [run("schedule")]},
            f"repos/{REPO}/actions/workflows/release-tag.yml/runs": {"workflow_runs": []},
            f"repos/{REPO}/releases": [],
        }
        answers.update(extra)
        return FakeApi(answers)

    def test_a_merged_pr_with_green_gates_decides_to_tag(self):
        api = self.api()
        found = rf.collect(api, REPO, TAG)
        self.assertEqual((found.l0, found.l1, found.notes_todos), ("success", "success", 0))
        self.assertEqual(rf.decide(found).code, "tag")

    def test_l0_ignores_a_run_that_is_not_a_push_and_l1_a_run_that_is_not_scheduled_or_dispatched(self):
        api = self.api(**{
            f"repos/{REPO}/actions/workflows/ci.yml/runs": {"workflow_runs": [run("pull_request")]},
            f"repos/{REPO}/actions/workflows/ci-heavy.yml/runs": {"workflow_runs": [run("push")]},
        })
        found = rf.collect(api, REPO, TAG)
        self.assertEqual((found.l0, found.l1), ("none", "none"))

    def test_gates_are_asked_for_the_exact_sha_and_ci_on_main(self):
        api = self.api()
        rf.collect(api, REPO, TAG)
        calls = [p for path, p in api.asked if path.endswith("/ci.yml/runs")]
        self.assertEqual(calls[0]["head_sha"], SHA)
        self.assertEqual(calls[0]["branch"], "main")
        heavy = [p for path, p in api.asked if path.endswith("ci-heavy.yml/runs")][0]
        self.assertEqual(heavy["head_sha"], SHA)
        self.assertNotIn("branch", heavy)

    def test_todos_in_the_merged_notes_are_counted(self):
        text = "a TODO(release) b\nTODO(release)\n"
        api = self.api(**{f"repos/{REPO}/contents/docs/changelog/{TAG}.md": notes(text)})
        self.assertEqual(rf.collect(api, REPO, TAG).notes_todos, 2)

    def test_a_tag_run_before_the_merge_does_not_count(self):
        old = run("workflow_dispatch", "failure", created="2026-11-01T00:00:00Z")
        api = self.api(**{f"repos/{REPO}/actions/workflows/release-tag.yml/runs": {"workflow_runs": [old]}})
        self.assertEqual(rf.collect(api, REPO, TAG).tag_run, "none")

    def test_no_pr_reads_nothing_about_gates_or_tag_runs(self):
        api = FakeApi({f"repos/{REPO}/pulls": [], f"repos/{REPO}/releases": []})
        found = rf.collect(api, REPO, TAG)
        self.assertEqual((found.pr, found.l0, found.tag_run), (None, "none", "none"))
        self.assertEqual(rf.decide(found).code, "prepare")


class AgreementWithTheTagWorkflow(unittest.TestCase):
    """release-tag.yml is the authority; the gates this tool reads must be its gates."""

    def test_the_workflow_reads_the_same_gates(self):
        text = (HERE.parents[1] / ".github/workflows/release-tag.yml").read_text()
        self.assertIn('["ci.yml", ["push"]]', text)
        self.assertIn('["ci-heavy.yml", ["schedule", "workflow_dispatch"]]', text)
        self.assertIn("`release/${tag}`", text)
        self.assertIn(rf.TODO_MARKER, (HERE / "draft_notes.py").read_text())

    def test_the_commands_name_workflows_that_exist(self):
        for name in ("Prepare Release PR", "CI Heavy Validation", "Release Tag (CI green)"):
            found = [p for p in (HERE.parents[1] / ".github/workflows").glob("*.yml")
                     if re.search(rf"^name: {re.escape(name)}$", p.read_text(), re.M)]
            self.assertEqual(len(found), 1, name)


if __name__ == "__main__":
    unittest.main()
