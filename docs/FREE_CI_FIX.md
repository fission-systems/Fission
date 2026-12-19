# Free CI repair

Independent of Copilot and Claude. Runs every 30 minutes and supports owner-only manual dispatch from main. Selects one current failed CI Fast Gate run of an open non-draft same-repository owner PR targeting main. Forks, merge groups, CD, test failures and unsupported paths are skipped. Only modifications to up to eight existing Rust source files are eligible.

Rustfmt: deterministic stdin formatting, one file per attempt. Clippy step failures: reproduce an allow-listed Rust compiler error with scoped cargo check and send a small public source span and error code (no raw log) to an allow-listed OpenCode Zen free model. At most two model calls. No paid fallback. Candidate must pass scoped cargo check. No claim of full CI or semantic correctness.

An advisory PR comment links to the JSON artifact containing the original and replacement source. One reported attempt per head, at most three per PR. Required checks unchanged.

Automatic push is opt-in: set repository variable FREE_CI_FIX_AUTO_PUSH=true and configure REVIEW_BOT_PUSH_TOKEN (repository Contents write, no Workflows). Only independently reproduced deterministic rustfmt changes are pushed, by a non-force Git API update after rechecking head and base. A PAT is needed to trigger normal CI. AI patches remain artifact-only in v1 and require review before application. No push token in repair job, no PR code execution in publisher, no shared build cache, no direct main or release pushes.

Existing PR reviewers are unchanged. Provider failures and unsupported checks require human intervention. This is not a general test, security, semantic or deployment repair agent.
