# Project: Fission NIR Transformation Pipeline Refactoring

Updated: 2026-07-19 — corrected against actual code state (previous revision
predated implementation and had drifted from reality; see track split below).

This is the index to the historical pipeline-refactoring working log. The entries
below retain the original July 2026 notes and their order; they are not a
statement of the current implementation or support matrix.

## Working log

- [Pipeline architecture and initial migration](docs/project/pipeline-architecture.md)
- [Performance and determinism investigations](docs/project/performance-and-determinism.md)
- [Type facts, signatures and Ghidra parity investigations](docs/project/type-facts-and-parity.md)
- [Historical emulator JIT experiments — initial implementation](docs/project/emulator-jit-origins.md)
- [Migration backlog, milestones and interface contracts](docs/project/migration-milestones-and-contracts.md)
- [Historical DIR/HIR verification experiments](docs/project/dir-verification.md)
- [Historical emulator JIT experiments — follow-up work](docs/project/emulator-jit-followups.md)

For the current user-facing behavior and architecture, see [CLI reference](docs/CLI.md),
[ADR index](docs/adr/README.md), and the relevant crate's `AGENTS.md`.
