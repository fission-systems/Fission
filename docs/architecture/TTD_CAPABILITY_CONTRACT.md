# TTD backend capability contract

TTD consumers must distinguish a backend's operations from the evidence it
stores. `TtdCapabilities` describes operations and data types a backend can
provide. `TraceCompleteness` describes retention of snapshots already emitted
to the current history. Neither field silently upgrades a snapshot cursor to
machine-state restoration or deterministic replay.

## Shared types

- `CapabilitySupport` uses `Available`, `Partial`, `Unsupported`, and
  `Unknown`. Use `Unknown` when a backend cannot prove a guarantee; do not
  infer support from the existence of a method with a similar name.
- `TimelinePositionKind` distinguishes instruction counts, debugger event
  ordinals, native trace positions, backend-defined positions, and unknown
  position domains. Existing APIs still accept integer positions, so callers
  must check this field before comparing positions from different backends.
- `TraceCompleteness` reports the retained range, snapshot count, external
  input count, and known eviction counts as optional values. A zero eviction
  count means all emitted items of that kind remain in this recorder. It does
  not mean every instruction, event, memory access, or external input was
  captured.

## Current reports

| Backend | Position | Navigation and restore | Replay and inputs | Captured data |
|---|---|---|---|---|
| `TTDRecorder` | Backend-defined | Snapshot lookup only; no machine restore | No deterministic replay or external-input capture | Stores register snapshots and accepts memory/shadow deltas |
| Fission `Emulator` | Instruction count | Versioned checkpoints restore interpreter state, simulated files, stdin buffer, and time counters; in-memory timeline snapshots restore registers, memory/shadow deltas, VFS, stdin buffer, virtual time counters, Windows last-error, and exit state. File buffers are copy-on-write. Symbolic solver history and opaque HLE/device state are not included | Host stdin bytes/EOF/errors and host-backed VFS file bytes are journaled; strict replay can consume a complete same-recording archive journal; other external inputs are not yet journaled | Registers, memory/shadow deltas, and in-memory emulator runtime state |
| Internal `fission-dynamic::Timeline` | Backend-defined | Snapshot cursor navigation only | No process-state restore or deterministic replay | Register snapshots in the current adapter |
| Linux Mozilla RR adapter | Native trace position | Native seek, reverse-step, reverse-continue, and state restore | Native deterministic replay with recorded external inputs | Current Fission adapter exposes register snapshots; memory/shadow delta and provenance queries are unsupported |

The RR adapter's native trace may contain more information than its normalized
`ExecutionSnapshot` view exposes. Capability reports describe the interface
available through Fission, not undocumented reach-through to the native trace.

The `TraceArchive` format does not yet persist the emulator's per-snapshot
runtime-state sidecar. Seeking an imported archive snapshot without a matching
in-memory sidecar therefore fails with an explicit unavailable-state error;
archive checkpoint binding remains a separate contract gap.

## Evolution rules

1. Backend adapters report `Unknown` rather than inventing completeness.
2. Snapshot retention, event coverage, full machine restoration, and
   deterministic replay remain separate claims.
3. `TraceArchive` persists backend identity, retained snapshots and external
   inputs, and known retention counts. Position kind and versioned capability
   reports still need to be added to the archive contract.
4. Each backend's checkpoint and input-replay path must validate that its
   checkpoint and journal belong to the same recording. A backend must keep
   unsupported state explicit rather than silently reporting full restore.
