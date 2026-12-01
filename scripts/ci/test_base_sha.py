import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import base_sha


def git(repo, *args):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True,
                          env=env).stdout.strip()


def commit(repo, name):
    (Path(repo) / name).write_text(name)
    git(repo, "add", name)
    git(repo, "commit", "-qm", name)
    return git(repo, "rev-parse", "HEAD")


class BaseShaTests(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.repo = Path(self._dir.name)
        git(self.repo, "init", "-q", "-b", "main")
        self.fork = commit(self.repo, "fork")
        # The PR branches here, then main moves on: the PR is behind.
        git(self.repo, "checkout", "-q", "-b", "pr")
        self.pr_head = commit(self.repo, "pr-change")
        git(self.repo, "checkout", "-q", "main")
        commit(self.repo, "main-1")
        self.main_tip = commit(self.repo, "main-2")

    def merge_ref(self):
        """What actions/checkout leaves for refs/pull/N/merge: a merge commit
        of the PR head into the current base tip, checked out detached."""
        git(self.repo, "checkout", "-q", "--detach", self.main_tip)
        git(self.repo, "merge", "-q", "--no-ff", "-m", "merge ref", self.pr_head)
        return git(self.repo, "rev-parse", "HEAD")

    def test_the_base_is_the_main_tip_the_merge_ref_was_built_on(self):
        self.merge_ref()
        self.assertEqual(base_sha.first_parent(self.repo), self.main_tip)

    def test_the_stale_merge_base_is_not_the_base(self):
        # pull_request.base.sha is the fork point; main's two later commits
        # would be credited to the PR if it were used.
        self.merge_ref()
        self.assertNotEqual(base_sha.first_parent(self.repo), self.fork)
        self.assertEqual(git(self.repo, "merge-base", "main", "pr"), self.fork)

    def test_the_base_to_head_diff_is_only_the_prs_change(self):
        self.merge_ref()
        base = base_sha.first_parent(self.repo)
        self.assertEqual(git(self.repo, "diff", "--name-only", base, "HEAD").split(), ["pr-change"])
        # Against the stale base the same diff also holds main's commits.
        stale = git(self.repo, "diff", "--name-only", self.fork, "HEAD").split()
        self.assertEqual(sorted(stale), ["main-1", "main-2", "pr-change"])

    def test_a_queue_entry_is_compared_with_the_commit_it_was_built_on(self):
        # merge_group: a commit on top of the base (here a fast-forwarded
        # entry), not a merge. Its parent is still what it was built on.
        git(self.repo, "checkout", "-q", "--detach", self.main_tip)
        entry = commit(self.repo, "queued")
        self.assertEqual(base_sha.first_parent(self.repo), self.main_tip)
        self.assertEqual(git(self.repo, "rev-parse", "HEAD"), entry)

    def test_no_parent_fails_instead_of_picking_another_base(self):
        git(self.repo, "checkout", "-q", "--detach", self.fork)
        with self.assertRaises(base_sha.NoBase):
            base_sha.first_parent(self.repo)

    def test_the_summary_names_the_base_and_the_declared_one_it_replaced(self):
        self.merge_ref()
        line = base_sha.describe(self.repo, self.main_tip, self.fork)
        self.assertIn(self.main_tip, line)
        self.assertIn(self.fork, line)
        self.assertIn("2 commits ahead", line)
        self.assertIn("not used", line)
        self.assertNotIn("not used", base_sha.describe(self.repo, self.main_tip, self.main_tip))
        self.assertNotIn("not used", base_sha.describe(self.repo, self.main_tip, None))

    def test_main_exports_the_base_and_writes_the_summary(self):
        self.merge_ref()
        with tempfile.TemporaryDirectory() as tmp:
            env_file, summary = Path(tmp, "env"), Path(tmp, "summary")
            env = {"GITHUB_ENV": str(env_file), "GITHUB_STEP_SUMMARY": str(summary)}
            argv = ["base_sha.py", "--repo", str(self.repo), "--declared", self.fork, "--github-env"]
            with patch.dict(os.environ, env), patch("sys.argv", argv):
                self.assertEqual(base_sha.main(), 0)
            self.assertEqual(env_file.read_text(), f"BASE_SHA={self.main_tip}\n")
            self.assertIn(self.main_tip, summary.read_text())


if __name__ == "__main__":
    unittest.main()
