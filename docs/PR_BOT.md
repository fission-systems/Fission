# PR bot (Claude Managed Agents)

A Claude Managed Agents session reviews one PR, or fixes the findings of its
last review on that PR's branch. It is advisory: CI, the verify gate and a
human (or a pinned reviewer) still decide what lands.

| File | Role |
|---|---|
| `.github/review-bot/config.json` | model, effort, per-session budget and deadline, network allow-list |
| `.github/review-bot/system-prompt.md` | the agent's instructions |
| `scripts/ci/review_bot.py` | `sync` (agent + environment), `run` (one session), `check-fix` (bundle check), `cleanup` (temporary branches) |
| `scripts/ci/review-bot-requirements.{in,txt}` | the pinned SDK; the `.txt` lists the whole dependency set with hashes and is installed with `--require-hashes` |
| `.github/workflows/review-bot.yml` | trigger, session job, post/push job |
| `.github/workflows/review-bot-sync.yml` | applies config and prompt changes after they merge to main |

## Who and when

Only PRs opened by `sjkim1127` from a branch of this repository. Everything
else is skipped before any money is spent.

- `gh workflow run review-bot.yml -R fission-systems/Fission -f pr=<n> -f mode=review`
  (or the Actions tab) reviews the current head. Only `sjkim1127` can start it.
- `-f mode=fix [-f request="..."]` fixes the findings of the bot's last review
  comment on the PR.
- With the repository variable `REVIEW_BOT_AUTO=true`, a PR is reviewed when it
  is opened or marked ready for review. Pushes do not re-trigger it.

There is no comment trigger on purpose: an `issue_comment` workflow hands
secrets to a run that whoever can comment starts.

## What the agent can and cannot do

- The repository is mounted at `main`. The agent fetches the PR head and reads
  it as data. A mounted repository's root `.claude/skills` load when the
  session starts, so mounting the PR head would let the PR inject instructions.
- Its git token is `REVIEW_BOT_READ_TOKEN`, a PAT with Contents: read only.
  It cannot push, comment, approve or merge. The job token is not used for
  this: it can dispatch workflows, and the git proxy forwards REST calls with
  the session's token.
- Heavy builds and tests go to a GitHub runner via the custom tool
  `run_cargo_on_runner`, the `cargo xtask remote` path:
  - The agent asks; the workflow job answers.
  - Only `nextest`, `test`, `check`, `clippy`, `build`, `fmt` and `doc` are
    allowed. Toolchain, `-Z`, `--config`, manifest-path and target-dir
    overrides are refused.
  - The job pushes the commit to run on to a temporary
    `remote/bot<pr>-<run id>-<n>-<random>` branch with `REVIEW_BOT_PUSH_TOKEN`
    and dispatches `remote.yml` (read-only token, no secrets) on that branch,
    as `cargo xtask remote` does. Never on main: a run dispatched on main
    would put PR code in main's cache scope. The commit is the PR head
    (`target: head`), or the agent's own commits (`target: fix`) after
    `check-fix` passes on the agent's newest bundle. Before that check the
    job fetches the current `main` (read token, in the environment), so a fix
    that merged a `main` newer than the job's checkout is judged against it;
    if the fetch fails, the run is refused with a fixed message.
  - The branch is deleted after the run. An `if: always()` step deletes any
    of this run's branches a cancel or timeout left behind; the run id in the
    name keeps it from touching other runs' branches.
  - Without `REVIEW_BOT_PUSH_TOKEN` the tool is unavailable: every call gets
    an error result saying so, and the agent reports what it could not run.
  - A fine-grained token without the Workflows permission may be refused
    when the commit changes `.github/workflows/`; the tool then says it could
    not push, and nothing runs.
  - The agent gets back the exit status and the log tail. Refusals and
    errors go back as error results (`is_error`).
  - Limits: `runner.max_runs` runs per session, each at most
    `runner.timeout_minutes`, and never past the session deadline.
- Network: deny by default; package registries and the hosts in `config.json`
  (Rust toolchain and crates) are open. Web search and fetch are off.
- A tool call the platform holds for approval is denied: nobody is watching.
- In `fix` mode the agent returns a git bundle. The post job pushes it to the
  PR's head branch only when:
  - it fast-forwards the head the fix started from;
  - every merge in it brings in only `main`;
  - net from the head to the tip, every `.github/` path that changed holds
    `main`'s own version at the tip (merges included, paths compared
    NUL-separated, so neither an evil merge nor a quoted non-ASCII path gets
    through; an honest merge of `main` that brings in `main`'s own CI
    changes passes). The top-level name is matched case-insensitively and
    without trailing dots or spaces, so `.GITHUB/...` or `.github./...`,
    which a macOS or Windows checkout puts under `.github/`, counts too;
  - the PR targets `main` and its head branch is not `main`, `master`,
    `release*`, `hotfix*`, `gh-pages`, `remote/*`, `v<digit>*` or an unusual
    name.
- The push uses `REVIEW_BOT_PUSH_TOKEN`, so CI runs on the new head. Without
  that secret, the bundle stays in the run's artifacts.
- The push token reaches git only through `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_0`/
  `GIT_CONFIG_VALUE_0`, never the command line. A failed git or gh call is
  reported to the session with a fixed message, never with its command line
  or stderr, and the job masks the token's base64 form in the log.
- Reports are model output. The workflow defuses `@`-mentions before it posts
  them as a PR comment.
- The agent creates `report.md` early and rewrites it after each finding or
  check. A review starts it with `VERDICT: PENDING`; a fix starts it with
  `STATUS: IN PROGRESS`. Whatever stops the session, the newest copy is a
  usable partial report.
- If the session stopped early (budget, deadline, or anything but a normal
  end), or was asked to wrap up, and the report still has no final verdict,
  the comment labels it **Partial report**. It quotes the line it found, or
  says there is none, and never fills in a verdict.
- The comment's first lines give the list cost and the session's cumulative
  tokens from `sessions.retrieve(...).usage`, in this form:
  `Tokens: in X (cache read Y, cache write Z), out W`. `in` counts uncached
  input. A count the API does not report is left out, never shown as zero.

## Cost

Each session has a hard list-cost cap (`budget_cents`: review $2.00, fix
$8.00) and a deadline (review 90 min, fix 150 min). The session is created
with a soft cap of 80% of that budget (`WRAP_UP_PERCENT` in the script).
When it stops there (`budget_reached`), the bot does two things once: it
raises the cap to the full budget (`sessions.update`, which is allowed while
the session is idle), and it sends the agent a message to stop starting new
checks, finish its report and end its turn. The comment notes that this
happened. If the raise is refused, the session ends at the soft cap.
An in-flight request can overshoot a cap: one review stopped at $2.06 on a
$2.00 cap. Runner runs add GitHub
Actions minutes (macOS minutes cost the most), not API spend. List cost is model tokens
at list price plus $0.08 per session-hour. A session that reaches its cap
pauses, and the comment says so. If the event loop ends with an error (a
4xx, an unexpected transport error) or the job is cancelled (SIGINT, then
SIGTERM), the script sends the session a `user.interrupt` on its way out.
That is best effort: a cancel's grace period may end before the call does,
so runs on one PR still queue instead of cancelling. The deadline is
checked whenever an event arrives or the stream drops, not on a timer: a
session that goes silent is bounded by the job's `timeout-minutes` instead.
A read timeout would not help, because the server's SSE pings keep the
connection busy (the SDK drops them after they arrive).

The cost of a typical run has not been measured yet; record it here after the
first runs.

The container's CPU, memory and disk are not documented, so the prompt
sends builds and test suites to `run_cargo_on_runner` rather than the
container.

## Setup (repository owner)

1. Create a Console API key, preferably in its own workspace with a spend
   limit. Store it as the repository secret `ANTHROPIC_API_KEY`:
   `gh secret set ANTHROPIC_API_KEY -R fission-systems/Fission` (it prompts
   for the value).
2. Create a fine-grained PAT for this repository only, with **Contents:
   Read-only** and nothing else. Store it as `REVIEW_BOT_READ_TOKEN`. Without
   it the bot skips every run.
3. Run the **PR bot sync** workflow once (Actions tab, or
   `gh workflow run review-bot-sync.yml -R fission-systems/Fission`). It
   creates the environment and the agent, and updates them after each merged
   change to `.github/review-bot/` or the script.
4. Optional, for `fix` pushes and for every runner run (both go through a
   branch push): create a fine-grained PAT for this repository only, with
   **Contents: Read and write** and nothing else (no Workflows). Store it as
   `REVIEW_BOT_PUSH_TOKEN`. Without it the bot still reviews and fixes, but
   cannot run cargo on a runner and leaves fixes in the artifacts.
5. Try one review: `gh workflow run review-bot.yml -R fission-systems/Fission -f pr=<n> -f mode=review`.
6. Optional: `gh variable set REVIEW_BOT_AUTO -R fission-systems/Fission --body true`
   turns on automatic reviews of new PRs.

If the API key is in a workspace other than Default, set `console_workspace`
in `config.json` to that workspace's ID so the session links in comments open.

To move the SDK pin, edit `scripts/ci/review-bot-requirements.in` and
regenerate the hashed lockfile with the command at the top of that file.
