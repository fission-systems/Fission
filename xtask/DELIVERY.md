# Delivery tooling

Commands reuse the repository's existing documentation, packaging and coverage
checks. The commands are Rust (standard library only; SHA-256 is built in).
`docs check` and `coverage summary` run repository Python scripts, so they need
Python 3 (3.12+ for the CI checkers); `resources` and `dist` do not. No new
Rust or Python package dependencies are introduced.

| Command | Purpose |
| --- | --- |
| `cargo xtask docs check [--base REF]` | Check phase anchors and compare MkDocs diagnostics against a verified local Git commit (default origin/main). |
| `cargo xtask docs check --anchors-only` | Run just the phase-anchor check, without MkDocs. |
| `cargo xtask dist plan --target TRIPLE --binary FILE --out NEW_DIR` | Preview packaging an existing CLI file, without writing output. |
| `cargo xtask dist pack --target TRIPLE --binary FILE --out NEW_DIR` | Explicitly package the file via the canonical release script and verify the emitted SHA-256. |
| `cargo xtask resources list` | JSON inventory of pinned external resources. |
| `cargo xtask resources check` | Validate every resource lock row, including optional rows and duplicate names. |
| `cargo xtask resources verify NAME --archive FILE` | Compare a local file against the pinned archive digest; do not install it. |
| `cargo xtask coverage summary --lcov FILE --threshold PERCENT [--crate NAME] [--format text or json]` | Summarize existing LCOV using the CI checker. |

Full documentation link checking needs MkDocs and the dependencies in
`scripts/ci/doc-check-requirements.txt`; no dependencies are automatically
installed. The docs command does not run executable evaluation examples or
CLI contract schema smoke tests; CI still owns those checks.

Packaging requires an existing file named `fission_cli` (Windows:
`fission_cli.exe`) and a new output directory whose parent exists. Plan mode
does not build or write archives. Pack mode writes a local archive and
checksum only. On failure a partially produced output directory is retained
for inspection rather than automatically removed or overwritten. Packaging
does not prove target ABI, binary authenticity, release identity or runtime
correctness; release CI and its canonical identity and smoke checks remain
required. The CLI does not create tags, publish or dispatch workflows.

Resource checks validate the checked-in lock, not installed bundles. Verify
reads only a named local archive and checks its digest; it does not fetch or
extract it.

Coverage defaults to the existing CI target crate, fission-pcode. A threshold
is explicit and advisory: measured coverage below it returns 0, whereas
missing, malformed or failed evidence returns nonzero. Specify
`--generate-outcome failure` (or cancelled/skipped) when the producer did not
succeed. The summary command does not run instrumented tests or authenticate
the origin of the input; JSON mode retains the CI checker's own schema.
