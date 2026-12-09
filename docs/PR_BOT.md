# PR bot (Claude Managed Agents)

A Claude Managed Agents session reviews one PR, or fixes the findings of its
last review on that PR's branch. It is advisory: CI, the verify gate and a
human (or a pinned reviewer) still decide what lands.

| File | Role |
|---|---|
| `.github/review-bot/config.json` | model, effort, per-session budget and deadline, network allow-list |
| `.github/review-bot/system-prompt.md` | the agent's instructions |
| `scripts/ci/review_bot.py` | `sync` (agent + environment), `run` (one session), `check-fix` (bundle check) |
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
  - The job dispatches main's `remote.yml` (read-only token, no secrets) on
    the PR head (`target: head`). For the agent's own commits
    (`target: fix`), it first runs `check-fix` on the agent's bundle, then
    pushes it to a temporary `remote/*` branch and deletes that branch after
    the run.
  - The agent gets back the exit status and the log tail.
  - Limits: `runner.max_runs` runs per session, each at most
    `runner.timeout_minutes`, and never past the session deadline.
- Network: deny by default; package registries and the hosts in `config.json`
  (Rust toolchain and crates) are open. Web search and fetch are off.
- A tool call the platform holds for approval is denied: nobody is watching.
- In `fix` mode the agent returns a git bundle. The post job pushes it to the
  PR's head branch only when:
  - it fast-forwards the head the fix started from;
  - every merge in it brings in only `main`;
  - none of the bot's own commits touch `.github/`.
- The push uses `REVIEW_BOT_PUSH_TOKEN`, so CI runs on the new head. Without
  that secret, the bundle stays in the run's artifacts.
- Reports are model output. The workflow defuses `@`-mentions before it posts
  them as a PR comment.

## Cost

Each session has a hard list-cost cap (`budget_cents`: review $2.00, fix
$8.00) and a deadline (review 90 min, fix 150 min). Runner runs add GitHub
Actions minutes (macOS minutes cost the most), not API spend. List cost is model tokens
at list price plus $0.08 per session-hour. A session that reaches its cap
pauses, and the comment says so. A cancelled workflow run does not stop its
session, so runs on one PR queue instead of cancelling.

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
4. Optional, for `fix` and for runner runs on fix commits: create a fine-grained PAT for this repository only,
   with **Contents: Read and write** and nothing else (no Workflows). Store it
   as `REVIEW_BOT_PUSH_TOKEN`.
5. Try one review: `gh workflow run review-bot.yml -R fission-systems/Fission -f pr=<n> -f mode=review`.
6. Optional: `gh variable set REVIEW_BOT_AUTO -R fission-systems/Fission --body true`
   turns on automatic reviews of new PRs.

If the API key is in a workspace other than Default, set `console_workspace`
in `config.json` to that workspace's ID so the session links in comments open.
