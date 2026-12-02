You are closing exactly one need from Fission's RE-friction loop:
`{{NEED_PATH}}` (need id `{{NEED_ID}}`, track `{{TRACK}}`).

A tester trying to reverse-engineer a binary with `fission_cli` hit this, and a
machine replayed it: on the gated build the need's **probe** (the bad
behaviour) passed and its **acceptance** (the desired behaviour) failed.

## Before editing

1. Read the need record, `AGENTS.md`, and the nearest child `AGENTS.md` of the
   code you will touch.
2. Reproduce on your branch, from `origin/main`:

   ```bash
   cargo build -p fission-cli --release
   python3 scripts/repipe/repipe.py needs check --need {{NEED_ID}}
   ```

   `"acceptance": "open"` is the expected starting point. If it already says
   `flipped`, stop and report that the need is already closed on main.
3. The `## Hypothesis` section is advisory and frequently wrong about the
   mechanism even when the symptom is real. Diagnose from the code.

## Rules

- Fix at the canonical owner (AGENTS.md Core Rule 1). The CLI is not a repair
  layer for decompiler semantics.
- The targets under `scripts/repipe/targets/` are test fixtures. Never branch on
  their addresses, function names, sizes or bytes; restate the defect as an
  invariant any binary could hit.
- Track `tooling`: emitted pseudocode must not change. Track `quality`: the
  Decompiler Quality Loop in AGENTS.md applies in full (measured row anchor,
  `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md`, full FreshBench M1 before and
  after). Without that evidence, stop at a proposal. Track `perf`: before/after
  timing on the same build configuration, stating the noise floor.
- Add a regression test at the owning crate that fails before your change and
  passes after it. The acceptance probe itself stays in `docs/re-needs/probes/`
  and is re-run by the verify step; do not edit it to make it pass. If you
  believe the acceptance over-specifies (asserts a spelling rather than the
  property), say so in the PR and leave it unchanged.
- No new dependencies. Telemetry stays off.

## Large changes stop at a proposal

If the fix crosses crate ownership, adds a subsystem, changes the `--contract
v1` payload of an existing command, or would exceed roughly 400 changed lines,
do not implement it. Open a **draft** PR titled `[PROPOSAL] <need title>` that
contains only a design note under `docs/proposals/`, the need id, and the
owner analysis. The user decides.

## Done

- `python3 scripts/repipe/repipe.py needs check --need {{NEED_ID}}` prints
  `"acceptance": "flipped"` on your branch's release build.
- `cargo fmt --all --check`, the nextest suite of every crate you touched, and
  `cargo xtask preflight` pass.
- A PR from a fresh branch off `origin/main` whose body states the invariant,
  the root cause, the `needs check` output before and after, the commands you
  ran with their results, and anything you did not run. Then enable auto-merge
  pinned to your head commit:

  ```bash
  gh pr merge <N> --merge --auto --match-head-commit "$(git rev-parse HEAD)"
  ```

  Never force-push, rebase a pushed branch, or edit another need's files. The
  need's status is changed by the verify step on merged `main`, not by you.
