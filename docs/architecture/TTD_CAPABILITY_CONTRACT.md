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
- `TraceCompleteness` reports the retained range, retained snapshot count, and
  known front-eviction count as optional values. A zero eviction count means
  all emitted snapshots remain in this recorder. It does not mean every
  instruction, event, memory access, or external input was captured.

## Current reports

| Backend | Position | Navigation and restore | Replay and inputs | Captured data |
|---|---|---|---|---|
| `TTDRecorder` | Backend-defined | Snapshot lookup only; no machine restore | No deterministic replay or external-input capture | Stores register snapshots and accepts memory/shadow deltas |
| Fission `Emulator` | Instruction count | Can seek and restore recorded CPU/memory/shadow state and, per snapshot, the simulated VFS, stdin buffer, virtual clocks, Windows last-error, exit/halt state and guest page map; allocator, thread scheduler, signal/TLS and device state are not included | Deterministic recomputation is partial; arbitrary external inputs are not recorded | Registers, memory deltas, and shadow deltas |
| Internal `fission-dynamic::Timeline` | Backend-defined | Snapshot cursor navigation only | No process-state restore or deterministic replay | Register snapshots in the current adapter |
| Linux Mozilla RR adapter | Native trace position | Native reverse-step and reverse-continue; seek and state restore Partial (the adapter now rejects GDB/MI `^error` replies and reports the event rr says it reached, tested against a scripted GDB; no run against a live rr yet) | Deterministic replay Partial for the same reason (no live-rr evidence); external inputs recorded natively | Current Fission adapter exposes register snapshots; memory/shadow delta and provenance queries are unsupported |

The RR adapter's native trace may contain more information than its normalized
`ExecutionSnapshot` view exposes. Capability reports describe the interface
available through Fission, not undocumented reach-through to the native trace.

## Evolution rules

1. Backend adapters report `Unknown` rather than inventing completeness.
2. Snapshot retention, event coverage, full machine restoration, and
   deterministic replay remain separate claims.
3. A later persistent trace format should preserve position kind, retention
   state, capture completeness, backend identity, and capability versions.
4. Checkpoint restore and nondeterministic input recording are subsequent
   backend-specific implementations. They must not be inferred from this
   metadata contract.
