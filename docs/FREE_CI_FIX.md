# Free CI fix (initial scope)

Runs on completed failed CI Fast Gate pull_request runs, not main, merge groups,
forks or CD. Only current owner-owned same-repository PRs targeting main qualify.
A PR containing a prior free-ci-fix commit is not repaired again. The first
version requires all changed files to be existing or added ordinary crate Rust
sources (at most 12 files and 120 KB). Workflow, build, manifest, fixture and
test paths are not eligible.

A failed Check Rust formatting step permits a deterministic rustfmt-only
commit on the existing PR branch, after checking the run and exact head again.
No PR code is executed and no cache is written. It uses the existing
REVIEW_BOT_PUSH_TOKEN, never a new paid API key. The existing push token needs Contents: write; the workflow read token
is used for Actions and PR metadata. Token and comment equality and strict
macro/attribute gaps are checked before pushing. A normal non-forced ref update is used and regular CI
must run again. No token means no push. Existing branch protections apply.

For failed Linux Clippy steps, OpenCode Zen allow-listed free models may
produce a bounded advisory repair candidate in the Actions artifact.
No raw CI logs or credentials are included. Only structured compiler error codes and locations from matching check
annotations are collected, when available; a candidate may say evidence is insufficient.
Model output is never automatically executed or applied. No paid fallback.
Test failures, semantic regressions, infrastructure and CD failures remain
manual until a separate verified repair policy exists.

The workflow activates after merge; end-to-end behavior and permissions must
be checked on a qualifying failed PR.
