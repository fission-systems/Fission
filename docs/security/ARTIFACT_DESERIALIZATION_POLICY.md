# Persisted Artifact & Snapshot Deserialization Policy

This document defines Fission's validation boundaries for persisted and imported artifacts, specifically emulator snapshots (`fission-emulator`) and analyst decision databases (`fission-project`).

## Trust Model

Serialized snapshots and `.fission.json` project files are treated as **untrusted data at every decode boundary**:

- Callers must not assume a file on disk or supplied by an external workflow is well-formed, small, or compatible with the active binary or host target.
- Unkeyed integrity digests (SHA-256 on `FSSN` v1 snapshots; BLAKE3 revision stamps on `.fission.json`) detect accidental truncation, corruption, or concurrent modification. **A checksum does not prove cryptographic authenticity**; an adversary with write access to an artifact can recompute an unkeyed digest. All safety and invariant guarantees therefore rest on bounded decoders and post-decode semantic validation rather than digest trust.
- Neither snapshots nor project files deserialize executable host code, host function pointers, or OS capabilities (`hooks` and `lazy_memory` callbacks remain skipped by serde and preserved from the host `Emulator`).

## Emulator Snapshots (`crates/fission-emulator/src/snapshot.rs`)

### Format & Envelope (`FSSN` v1)

- `EmulatorSnapshot::save_to_disk` writes an atomic temporary file in the target directory, flushes and `sync_all`s it, and renames it into place with a `52`-byte fixed header:
  - Magic: `b"FSSN"` (4 bytes)
  - Version: `u32` LE (`1`)
  - Flags: `u32` LE (`0`; unknown flags are rejected)
  - Payload length: `u64` LE
  - SHA-256 checksum over the payload bytes (32 bytes)
- `metadata` (`arch_name`, `pointer_size`, `endian`, `binary_hash`) is recorded inside the v1 payload.

### Decode Bounds & Legacy Compatibility

- `SnapshotLimits` enforces file byte size, bincode decode byte budget (`bincode::options().with_limit(...).reject_trailing_bytes()`), address-space count, per-space and total page count, total page payload byte budget, maximum page size, and `PageMap` interval count.
- File reads use `Read::take(max_file_bytes + 1)` so oversized or special files are rejected before allocating unbounded memory.
- Unversioned raw bincode snapshots without `FSSN` remain readable only when `SnapshotLimits::allow_legacy_unversioned` is `true`, still under the same bounded decoder and full semantic validation.

### Semantic Invariants & Atomic Restoration

`EmulatorSnapshot::validate` and `EmulatorSnapshot::validate_for_emulator` verify before any live state changes:

1. `host_reg_file.len() <= HOST_REG_FILE_SIZE`.
2. `spaces_layout` core IDs (`const_space`, `unique`, `register`, `ram`) are distinct and present in `spaces`.
3. Every `AddressSpace` has a valid non-empty name, power-of-two `page_size` within budget, aligned non-overflowing page addresses, and page buffers (`Concrete` / `Symbolic`) matching `page_size`.
4. `PageMap` intervals are page-aligned, non-empty, sorted, non-overlapping, within the 32-bit/64-bit guest address limit, use only valid protection bits, and satisfy `brk`/`brk_base` bounds.
5. Target architecture (`is_64bit`, `arch_name`, `pointer_size`, `endian`, `spaces_layout`) and `binary_hash` match the destination `Emulator`.

`EmulatorSnapshot::try_restore_into` validates everything first and returns `Err(SnapshotValidationError)` without mutating the destination `Emulator` if any check fails.

## Analyst Project Files (`crates/fission-project`)

- `read_persisted_bytes_and_revision_bounded` bounds file reads to `MAX_PROJECT_BYTES` (16 MiB default, configurable via `ProjectLimits`).
- `check_json_nesting_depth` verifies JSON nesting depth (`max_json_depth = 64` by default) in linear time before calling `serde_json::from_slice`.
- `hex_keys::deserialize` rejects duplicate address keys, including mixed encodings of the same address (such as `"0x1000"` and `"4096"`).
- `Project::validate_with_limits` checks `schema_version` (`1..=SCHEMA_VERSION`), non-empty `binary_hash`, collection/string length limits, breakpoint/watchpoint uniqueness, non-zero/non-overflowing watchpoint spans with at least one access trigger, and `EditHistory` revision/cursor ordering invariants.
- `Project::apply` runs `validate_with_limits` before applying any name, signature, comment, breakpoint, or watchpoint to a `LoadedBinary`.

## Encoding compatibility notes

- Snapshot format v1 (`FSSN`) payloads are bincode 1.x **varint** (`bincode::options()`);
  legacy unversioned snapshots written before the envelope are bincode 1.x **fixed-width**
  (`bincode::serialize` defaults) and are decoded with `.with_fixint_encoding()`.
  Replacing bincode later needs a format v2 or a byte-compatible encoder for both.
- `SnapshotLimits::max_decoded_bytes` counts encoded input bytes, not memory; use the page
  limits for memory bounds.
- Project history is bounded to `ProjectLimits::max_history_revisions`: a new edit forgets the
  oldest undo steps, and an older oversized file is trimmed on read. Legacy duplicate
  breakpoint addresses are deduplicated on read; projects are validated before every write.
