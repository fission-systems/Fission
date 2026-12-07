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
- Emulator and recorder histories share the `debug.max_ttd_memory_bytes`
  retention budget (512 MiB by default). It estimates snapshot-owned data,
  decoded backend state, and external-input events. VFS sidecar estimates use
  allocation capacities without walking file bytes and conservatively count
  shared copy-on-write buffers per retained state. When space is needed, the
  oldest retained snapshot or input event is evicted first. The
  external-input journal also has a 16 MiB cap; an individual event larger
  than that cap is dropped and counted as an eviction. The eviction counters
  and retained range expose lost history; if a new item exceeds the overall
  byte budget by itself, recording stops and reports `Partial` capability.

## Current reports

| Backend | Position | Navigation and restore | Replay and inputs | Captured data |
|---|---|---|---|---|
| `TTDRecorder` | Backend-defined | Snapshot lookup only; no machine restore | No deterministic replay; accepts externally observed input events through the common recording method, but cannot prove that the journal is complete or replay it | Stores register snapshots, external-input events, and memory/shadow deltas |
| Fission `Emulator` | Instruction count | Common versioned checkpoints restore interpreter state, guest page mappings/protections and brk state, simulated files, stdin buffer, exact external-input cursor, time counters, Windows last-error, halt, and exit state. In-memory timeline snapshots and archive sidecars also preserve these runtime values alongside registers and memory/shadow deltas. File buffers are copy-on-write. Archives preserve the portable expression arena referenced by shadow node IDs; solver assertions, model/SAT internals, and opaque HLE/device state are not included | Host stdin bytes/EOF/errors, host-backed VFS file bytes, failed Linux `openat` and Windows `CreateFile`/CRT `fopen` lookups, and Windows CRT host-file size queries are journaled; strict replay requires a checkpoint paired with a complete same-recording archive journal. Other external inputs are not yet journaled | Registers, memory/shadow deltas, per-snapshot emulator runtime-state sidecars, and the archive's portable solver expression arena |
| Internal `fission-dynamic::Timeline` | Backend-defined | Snapshot cursor navigation only | No process-state restore or deterministic replay | Register snapshots in the current adapter |
| Linux Mozilla RR adapter | Native trace position | Native seek, reverse-step, reverse-continue, and state restore; common checkpoints are partial local-trace locators | Native deterministic replay with recorded external inputs; common replay uses the native RR trace and does not consume a Fission archive | Current Fission adapter exposes register snapshots; memory/shadow delta and provenance queries are unsupported |

The RR adapter's native trace may contain more information than its normalized
`ExecutionSnapshot` view exposes. Capability reports describe the interface
available through Fission, not undocumented reach-through to the native trace.

RR checkpoints store the canonical local trace directory and native position,
not a copy of the trace. Moving the checkpoint without the original RR trace
directory makes restore unavailable. `TraceArchive` stores Fission snapshots,
external input events, completeness counts, recording identity, and optional
opaque per-snapshot backend state. It still does not contain the initial
machine image or execution environment, so an archive alone is not a replayable
recording; the matching checkpoint is required for emulator replay. Emulator
runtime-state sidecar schema v7 includes guest page mappings and protections as
well as the solver expression arena for shadow node IDs. Legacy sidecars
through v6 remain readable for history inspection, but emulator seek rejects
them because they cannot restore mapping and protection state completely.
Solver assertions, models, and SAT backend state remain outside the checkpoint
and archive contract.

The common `TtdBackend` contract exposes capability and completeness reports,
the retained backend-neutral external-input journal when one is available,
an operation to append externally observed events, checkpoint creation and
restoration, and replay from a checkpoint. The event source must supply the
observed result at the instruction position where it became available; a
backend that cannot retain events rejects the operation explicitly. RR keeps
its input events inside the native trace and does not expose them as individual
`ExternalInputEvent` values. The replay
operation accepts an optional Fission archive: archive-backed backends require
one, while native replay backends identify their trace through the checkpoint.
The emulator sandbox's JSON output includes a versioned `ttd_status` object
whenever a TTD option is used. It contains the backend capability report and
retained-history counts. RR's common checkpoint and replay methods are
available to Rust consumers but do not yet have a CLI workflow.

## Evolution rules

1. Backend adapters report `Unknown` rather than inventing completeness.
2. Snapshot retention, event coverage, full machine restoration, and
   deterministic replay remain separate claims.
3. `TraceArchive` persists backend identity, retained snapshots, external
   inputs, opaque per-snapshot state, recording identity, known retention
   counts, position kind, the versioned capability report, and (for emulator
   traces) the portable expression arena required to resolve shadow node IDs.
4. Each backend's checkpoint and input-replay path must validate that its
   checkpoint and journal belong to the same recording. Emulator archive replay
   enforces this pairing. RR's locator binds to a native trace directory and
   uses the native trace's own replay semantics. Backends must keep unsupported
   state explicit rather than silently reporting full restore.
