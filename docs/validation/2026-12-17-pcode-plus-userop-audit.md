# P-code+ P0-1: UserOp capability audit

P-code+ is a program to extend the existing `fission-pcode-ir` semantics
contracts, not a new IR, language, crate, or registry. This change is
independent of PR #2635. It does not change backend behavior.

## Baseline (source inventory, main at 0518461b97157f0e69093109aa496ec78feac7bd)

| Metric | Count |
| --- | ---: |
| Processor keys | 177 |
| Manifest entries | 394 |
| Canonical language IDs | 449 |
| Distinct aliases | 6 |
| Distinct language strings including aliases | 455 |
| Promoted imported entries | 244 |
| Pinned compiled entries | 381 |
| Entries without compiled digests (Toy) | 13 |

These counts come from the checked-in manifest, promotion list and pinned
digests. Promoted entries are a subset, not all executable candidates.
Language aliases are not separate audit identities.

Initial source observations (not a per-language execution audit):

| Owner | Observed contract or gap | Qualification |
| --- | --- | --- |
| `fission-sleigh/src/runtime/sla_maps.rs` | Existing compiled SLA map and version-scoped registry APIs | Table extraction, not execution |
| `fission-sleigh/src/runtime/intrinsics.rs` | Typed declarations for a subset of x86/AArch64 userops | Declaration only |
| `fission-emulator/src/os/env.rs:88-107` | Default unanswered dispatch warns, counts the miss and continues | Concrete zero-fallback path exists; per-userop reachability unclassified |
| `fission-dir/src/emu_driver.rs` | Unanswered counts are consumed by verification | Review existing guards before P0-2 |
| `fission-dir/tests/integration/ground_truth_unhandled_userop.rs` | Regression fixture for unanswered userops | Existing test source, not a newly run result |

## Run the inventory

From a clean checkout with the normal packaged resource resolution:

```sh
cargo run --locked -p fission-sleigh --example userop_capability_audit -- \
  > /tmp/userop-audit.json
```

For a bounded smoke run, add `--language x86:LE:64:default`. Repeat
`--language` to select multiple canonical IDs. The report records its scope.
The program loads the embedded manifest and uses existing checked SLA table
APIs, not regular expressions over names. Failed extraction is distinct
from an extracted empty table. The report is emitted before returning a
nonzero status on pinned table errors; never count missing tables as empty.
Toy entries without a pinned digest are listed but not counted as extracted.

The JSON `userops` array is the table, with identity (canonical Language ID,
entry, processor, version-scoped numeric ID/name), signature, effect contract,
provenance, declaration source and independent concrete/symbolic/abstract
capabilities. A table entry without a typed declaration is an unresolved
registry candidate, not proof of missing execution support. Unknown is the
initial status until reviewed evidence is available. Presence in the SLA
table is not evidence that a specific lifted instruction reaches the userop.

## All-language extraction result (revision `e662ba012`)

Initial baseline run on 2026-12-17 with the command above (no `--evidence`,
no `--language` filter):

| Metric | Result |
| --- | ---: |
| Manifest processors / entries | 177 / 394 |
| Canonical Language IDs / aliases | 449 / 6 |
| Languages selected | 449 |
| Languages with extracted SLA UserOp table | 436 |
| Languages with pinned digest absent (`Toy`) | 13 |
| Table extraction errors | 0 |
| Extracted languages with zero UserOps | 28 |
| UserOp rows (unique version-scoped keys) | 52,752 |
| Languages with at least one UserOp row | 408 |
| Processors with at least one UserOp row | 164 |
| Distinct UserOp names | 13,671 |
| Typed intrinsic declarations | 50 |
| Undeclared `CALLOTHER` UserOp rows | 52,702 |
| Reviewed backend observations | 0 (all backends unknown) |

Typed declarations cover only 9 UserOp names and 11 languages: x86
(`syscall`, `LOCK`, `UNLOCK`, `rdtsc`, `crc32` across 6 language variants)
and AARCH64 (`CallSupervisor`, `crc32b`, `crc32w`, `DataMemoryBarrier`
across 5 variants). The remaining 52,702 rows are table members without a
typed declaration, not proof that every one is emitted by a lifted
instruction. Production extraction succeeded for all 381 pinned entries;
unpinned `Toy` entries were listed separately rather than counted as empty.

The full JSON report is approximately 57 MB and is intentionally not
checked in. Re-run the command to regenerate it at the target revision.

## Reviewed backend evidence

Optionally supply `--evidence /path/reviewed.json`. It must contain
`revision` and an `observations` array. Each observation has:

- `key`: exact `key` object from a previous report (language, processor,
  entry, spec version, userop ID and name).
- `concrete`, `symbolic`, `abstract_backend`: objects containing
  `status` (full, partial, zero_fallback [concrete only], unsupported,
  unknown), nullable `handler_present`, `evidence` array of source/test/
  oracle references and `limitations` array.
- `caqp_scope`: row, entry or profile. A profile-level reference is not
  itself proof that every row is supported.

A missing observation remains unknown. A reviewed declaration with
`handler_present: false` distinguishes no handler from a handler with
limited coverage. Partial requires limitations. Claims require evidence;
unmatched or duplicate keys and stale revisions are rejected. The tool
validates the shape and identity, not the semantic truth of manual evidence.
Do not call an implementation full until its complete claimed domain has
independent evidence. A zero fallback is not a legitimate implementation.

## Work remaining

- Initial all-language extraction completed on revision `e662ba012`; the
  remaining work is per-userop backend review, not another table-only count.
  No newly run oracle or handler-semantic result is claimed yet.
- Review interpreter/JIT (if present), OS/environment dispatch, vector
  handlers, symbolic and abstract consumers; populate version-scoped evidence.
- Distinguish source `define pcodeop` declarations, emitted CALLOTHER
  call sites, table membership and typed registry declarations in follow-ups.
- P0-2: remove silent zero fallback in strict execution and propagate
  Unsupported/Unknown; retain diagnostic counts. P0-3: unify capability
  contracts in their existing owner. Only introduce ExtendedOp/side-table
  when a concrete representational gap has been established.

Validation commands: `cargo fmt --all --check`,
`cargo test --locked -p fission-sleigh --example userop_capability_audit`,
`cargo clippy --locked -p fission-sleigh --example userop_capability_audit -- -D warnings`.
