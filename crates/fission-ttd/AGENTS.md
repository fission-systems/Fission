# fission-ttd

Time-travel primitives shared by the emulator and debugger backends. Public API is re-exported from `src/lib.rs`; modules are folders so each can grow on its own.

| Folder | Role |
|---|---|
| `src/capability/` | what a backend can honestly report (support, completeness, position kind) |
| `src/recorder/` | bounded in-memory `TTDRecorder` |
| `src/snapshot/` | `ExecutionSnapshot` and its memory/shadow deltas |
| `src/types/` | register state and names per ISA |
| `src/trace/` | recorded inputs a replay is fed (RFC #1076 P1); a folder is added when its first slice has content, not before |
| `tests/integration/` | all tests, one binary (`main.rs`) with a module per public module, through the public API only; no inline `#[cfg(test)]` in `src/` |

Do not claim a seek, replay or query is exact unless the state it restored was compared. An in-memory snapshot series, emulator rollback and native deterministic replay are different guarantees; report them separately.
