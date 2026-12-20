# Offline qualification and developer evidence

These commands are read-only inspection tools for developers and agents. They
do not execute workloads, change worktrees, remove caches, or publish releases.
They are written in Rust (standard library only).

| Command | Result |
| --- | --- |
| `cargo xtask arch matrix --report probe.jsonl` | Aggregate an existing support_matrix_probe.py report by architecture, format and bit width. Without a report, return incomplete. |
| `cargo xtask workspace status` | Current checkout status and registered Git worktrees, without paths or scanning other checkouts. |
| `cargo xtask cache stats --limit 1000` | Bounded logical file size inventory under this checkout's target directory. |
| `cargo xtask corpus check` | WBCQ manifest and declared C source identity against HEAD, including SHA-256. |
| `cargo xtask qualify --commit HEAD --stage pre-tag --evidence FILE` | Inspect a caller-supplied release gate checklist for a specific commit. |
| `cargo xtask dashboard summary REPORT...` | Aggregate local version-1 evidence envelopes by kind and reported status. |
| `cargo xtask repro plan --record DIR` | Inspect a previously recorded manifest/result and log availability, without replaying its arguments. |

Each command emits a version-1 JSON envelope documented in
[qualification.schema.json](qualification.schema.json). Detailed worktree and
architecture group listings are capped at 200. Cache traversal defaults to
1,000 entries (maximum 10,000). Each input file is capped at 32 MiB and the
dashboard accepts at most 32 reports. Reports may still contain repository
branch names or other local metadata; review before sharing.

## Release evidence input

Provide a JSON object with schema_version 1, a full commit SHA, and a checks
object. Each entry requires the same commit, a status (passed, failed, pending,
or skipped) and a nonempty evidence reference. For example, with a synthetic
SHA:

```json
{
  "schema_version": 1,
  "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "checks": {
    "fast_gate_main": {
      "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "status": "passed",
      "reference": "local evidence reference"
    }
  }
}
```

The pre-tag checklist requires fast_gate_main, heavy, release_pr_identity,
release_only_diff and release_notes_review. Publish adds release_e2e,
five_platform_packages, artifact_provenance and draft_attachment_verification.
These checklist labels summarize the existing CI_RELEASE_GATES.md policy; the
release workflows remain authoritative. This tool does not authenticate GitHub
runs, validate release identity itself, or authorize publishing. Missing,
invalid, skipped and pending evidence is not a pass. Even reported_complete
means only that the caller supplied a complete passing checklist.

## Interpreting evidence

- Exit 0: inspection completed; inspect status and limitations. Partial
  observations and review-only reproduction plans are not qualification.
- Exit 1: supplied evidence reports a failed/pending/skipped release check or
  changed corpus bytes.
- Exit 2: invalid command-line syntax.
- Exit 3: absent, invalid or incomplete evidence.

Architecture rows report observations only, not semantic correctness or a
complete ISA support tier. Lifter, emulator, symbolic execution and equivalence
are explicitly unmeasured by the existing support probe. A missing/failed
architecture identification is not attributed to a guessed ISA. The corpus
command covers only the WBCQ declared source inventory; it is not a semantic
test, binary replay or FreshBench corpus check. Cache byte counts are logical
sizes, not unique disk allocation, remote cache hits or reclaimable space.

Dashboard totals preserve the producer's reported status, never infer a
combined pass verdict, and reject duplicate byte-identical reports. Reproduction
checks recorded metadata, commit equality, current dirtiness and the existence
of logs; it omits raw arguments and does not attest input identity or launch any
command. Record generation is provided by the separately developed control-plane
PR. The reproduction command accepts existing version-1 records regardless of
whether that producer is installed in the current checkout.
