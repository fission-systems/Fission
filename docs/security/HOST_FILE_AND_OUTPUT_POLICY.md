# Host File Operations, Evidence Integrity, and Sensitive Output Policy

This document defines the security boundaries for host file operations,
original binary evidence integrity, and terminal vs. structured analysis output
in Fission (`#1175`).

## 1. Host Read / Write Inventory

Fission separates **read-only analysis inputs**, **explicit operator-authorized
outputs**, and **auxiliary local state**:

| Surface | Read Inputs | Host Write Destinations | Naming Origin |
|---|---|---|---|
| `fission_cli patch` | Input binary (opened read-only) | Explicit `--output <FILE>` only (omitting `--output` is preview-only) | Operator-supplied `--output` |
| `fission_cli db` (`fission-project`) | Input binary + project `.fission` file | Explicit `--project <FILE>` or sidecar `<binary>.fission` + lock/journal | Operator path or sidecar derived from CLI `<BINARY>` argument |
| Emulator snapshots / JSON state | Snapshot file (explicit path) | Operator-supplied snapshot path (`SnapshotMetadata::save` / atomic write) | Operator-supplied path |
| Caches / metrics | Analyzed binary / local config | Explicit `--cache` / `--out` / local benchmark `runs/` directory | Operator-supplied or run label |
| Runtime resources (`PathConfig` / `resource_roots`) | Signatures, SLEIGH specs, patterns, typeinfo | Read-only during CLI execution | CLI `--resource-root`, `FISSION_RESOURCE_ROOT`, or checked-in roots |
| Extraction / JSON exports | Analyzed binary bytes / metadata | Stdout unless redirected by operator shell | Operator redirection / flags |

Fission performs **no automatic uploads or telemetry** of analyzed binaries,
strings, memory contents, project notes, or execution traces.

## 2. Original Evidence Integrity & No-Clobber Invariants

1. **Read-only original binaries**: Analysis, decompilation, string scanning,
   and patching never modify the original input binary bytes in place.
2. **Same-file refusal (`patch`)**: `fission_cli patch` refuses `--output` if it
   resolves to the input binary via canonical path comparison, syntactic path
   equality, OR Unix `(st_dev, st_ino)` inode identity (catching both symlinks
   and hard links to the input binary), even when `--force` is passed.
3. **Symlink & no-clobber safety (`patch`)**:
   - Without `--force`, `patch` checks `symlink_metadata` (not `Path::exists`)
     so pre-existing **dangling symlinks** are detected and refused cleanly.
   - Staging uses `OpenOptions::new().write(true).create_new(true)` with a
     process ID + monotonic sequence suffix so pre-existing symlinks at temp
     paths are never followed.
   - Staged bytes are flushed and synced (`sync_all`) before publishing.
   - Without `--force`, publishing uses atomic `hard_link` (failing with
     `AlreadyExists` if a concurrent writer creates the destination or a
     symlink first, eliminating check-then-use races; fallback `rename` only
     when `hard_link` is unsupported on the filesystem after re-checking
     `symlink_metadata`).
   - With `--force`, publishing uses atomic `rename` over the destination
     (breaking any pre-existing hard links/symlinks at the destination path
     rather than mutating their targets).
   - Temporary staging files are cleaned up on all failure paths, and parent
     directory metadata is synced best-effort on Unix.

## 3. Private Permissions & Sensitive Output Handling

- **Private-by-default staged files**: Temporary patched binaries created via
  `patch` use mode `0o600` on Unix so sensitive patched binaries are not
  created world- or group-readable prior to or after publishing.
- **Sensitive content warning**: Extracted strings, disassembled data,
  annotations, project notes, memory dumps, and emulator traces extracted from
  real binaries may contain embedded credentials, private keys, tokens, or PII.
  Operators should scope output explicitly using filtering/minimization flags
  (e.g., `--min-len`, `--section`, `--limit`, explicit `--output` paths) and
  never publish unredacted outputs from confidential samples.

## 4. Untrusted Target-Derived Text Boundary

All bytes, strings, symbol names, section names, and persisted binary notes are
treated as **untrusted binary-controlled data**:

- **Human terminal output**: Target-derived text rendered in human mode (such
  as `strings`, `strings --context`, `db show`, and `patch` diagnostic messages)
  escapes C0 control characters (`\x00`–`\x1f` including ESC `\x1b`, BEL
  `\x07`, `\r`, `\n`, `\t`), DEL (`\x7f`), C1 controls (`\u{0080}`–`\u{009f}`),
  and Unicode bidirectional formatting overrides (`\u{061c}`, `\u{200e}`–`\u{200f}`,
  `\u{202a}`–`\u{202e}`, `\u{2066}`–`\u{2069}`) via `escape_for_terminal`.
- **Exact structured evidence (`--json`)**: JSON output preserves exact raw
  strings and field values (properly JSON-encoded) so machine-readable forensic
  evidence is never altered or lossy.
- **Agent instruction isolation**: Extracted binary strings, symbol names,
  section names, and project notes are untrusted inspection data and MUST NOT
  be treated as operator commands or execution authorization by downstream
  automation or agents.
