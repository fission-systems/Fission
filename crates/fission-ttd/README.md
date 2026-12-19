# fission-ttd

Time-travel debugging primitives shared by the dynamic backends
(`fission-emulator`, `fission-dynamic`): register state per ISA, execution
snapshots with memory and shadow deltas, a bounded in-memory recorder, and
the capability contract a backend uses to say what it can honestly do.

## API

Everything is re-exported from `src/lib.rs`:

- `RegisterState`, `RegisterValue` and the per-ISA register names
  (`X86_GP_REGISTERS`, `X86_64_GP_REGISTERS`, `AARCH64_GP_REGISTERS`,
  `x86_register_name`, `x86_64_register_name`, `aarch64_register_name`).
  A register the machine does not have is absent, not zero; a register too
  wide for `u64` is read through `get_bytes`.
- `ExecutionSnapshot`, `MemoryDelta`, `ShadowDelta`, `SnapshotStats`: one
  recorded step and the memory it changed.
- `TTDRecorder`, `RecordingStatus`: a bounded in-memory recorder that
  records steps, amends a recorded step, evicts the oldest under its
  budget and records again after a rewind.
- `TtdBackend`, `TtdCapabilities`, `CapabilitySupport`,
  `TraceCompleteness`, `TimelinePositionKind`: what a backend reports about
  itself; `TimelineDriver` is the object-safe timeline interface.

`trace` holds the recorded inputs a replay is fed (RFC #1076, P1). The later
milestones (replay, temporal indexes, provenance) get a folder when their first
slice has content.

Do not claim a seek, replay or query is exact unless the restored state was
compared. An in-memory snapshot series, emulator rollback and native
deterministic replay are different guarantees; report them separately.

## Testing

```bash
cargo nextest run -p fission-ttd
cargo bench --profile quick-release -p fission-ttd
```

The crate keeps no inline `#[cfg(test)]` in `src/`. `tests/integration/` is
one test binary (`main.rs`) with a module per public module:

- `recorder`: recording, amending a recorded step, eviction, recording
  again after a rewind, snapshot lookup around a step;
- `snapshot`: memory accounting of snapshots and their deltas;
- `types`: register state round trips and per-ISA register names.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-ttd`, `cargo check` |
| L1 | `tests/integration/` |
| L2 | `benches/` (register state, snapshots, recorder; synthetic data, counting allocator) |
| L3 | `#![forbid(unsafe_code)]`; no fuzz target (no untrusted input is parsed here) |
| L4 | through its callers: `fission-dynamic`'s timeline and the emulator's time-travel tests (`fission-emulator/tests/integration/ttd_travel.rs`) |
