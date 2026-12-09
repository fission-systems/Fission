# Goal: trustworthy, persistent, deterministic TTD for the Fission emulator

You are working in fission-systems/Fission (Rust). Read `AGENTS.md` at the repo root, `crates/fission-emulator/AGENTS.md`, and RFC issue #1076 before you start.

## Goal

Make time-travel debugging on the Fission emulator a guarantee rather than a best effort. A user should be able to:

1. record an emulated user-mode run once,
2. replay it deterministically,
3. jump to any instruction position,
4. ask "who last wrote these bytes?", and get an answer that can be checked.

Here, "deterministic" means every replay of a recording reaches the same machine state at every position. "Checkable" means each answer comes with the position, the PC and the instruction that did the write, and a brute-force replay agrees with it.

Native process replay (the optional Linux rr adapter) is out of scope. Leave it as it is, behind the common capability contract.

## Where you start

- PR #1926 (draft) adds the backend-neutral contract in `fission-ttd`: `TtdBackend`, `TtdCapabilities`, `CapabilitySupport` and `TraceCompleteness`.
- PR #1927 (draft, stacked on #1926) adds in-memory emulator checkpoints (`MachineState`, VFS/stdin, time counters) and a bounded external-input journal. Only host stdin is wired so far, and the capability is reported as `Partial`.
- Issue #1509 (open) is a confirmed bug on the 1.0 checklist. A seek that has to execute discards the run outcome and its error, and returns `Ok` even when the target position was not reached. The debugger then reports `Stepped`.

## Milestones (one or more small PRs each, in this order)

**M0: seek tells the truth (#1509).** Do this first; nothing later is trustworthy without it.
- Use the outcome-aware run API and propagate errors.
- Restore the temporary limits on every path.
- A seek succeeds only if `inst_count == target`. Otherwise return a typed result with the requested and reached positions, the PC, and the stop reason: deadline, breakpoint, watchpoint, exit, fault or error.
- Make the debugger keep the true stop reason.
- Add the six regressions listed in #1509.
- Document whether a failed seek leaves the machine partly advanced or rolls it back.

**M1: land #1926 and #1927.**
- Merge `origin/main` into both branches.
- Answer the review.
- Each capability field must be backed by a test that fails if the backend overstates it.

**M2: complete the input journal.** Journal every source of nondeterminism the emulator's OS/HLE layer reads, then replay it:
- wall and monotonic clocks, and tick counters (`clock_gettime`, `gettimeofday`, `time`, `GetTickCount*`, `QueryPerformanceCounter`, `GetSystemTime*`);
- `rdtsc` and `rdrand`/`rdseed`;
- randomness (`getrandom`, `/dev/urandom`, `BCryptGenRandom` and similar);
- host-backed file and directory reads;
- environment and process identity (pid, tid);
- thread scheduling decisions;
- signal and exception delivery.

Then add an exhaustive classification test. It walks the HLE syscall and API tables and requires every entry to be classified as one of: deterministic (pure function of guest state), journaled, or unsupported-under-replay. Under replay, an unsupported entry is a typed error, never silently live.

A replay request that does not match the journal (a different source, position or size) must fail loudly.

Report the capability as `Full` only when no entry is left unclassified.

**M3: checkpoint the OS/HLE state.**
- Bring the emulator's opaque OS/HLE state into checkpoints: handle and fd tables, heap allocator state, thread table and TLS, the virtual clock, and the pending signal queue.
- For anything you cannot capture, report it explicitly in `TraceCompleteness`. Never assume it is restored.
- Equivalence test: run to N, checkpoint, run to M, then restore and run to M again. Register, memory and HLE-state hashes must be equal at M. Do this on owned fixtures for x86-64, x86-32, AArch64 and ARM/Thumb.

**M4: persistent trace store.** Write it in-house. Use no new crates; reuse the workspace's existing serialization.
- A versioned on-disk format: manifest, periodic keyframes, register, memory and shadow deltas, and the input journal.
- Data in chunks, each with a checksum.
- Detect truncation and corruption and report it; never replay past a bad chunk.
- Memory must stay bounded while recording a long run.
- Tests: round trip; a flipped byte and a truncated file are each rejected with a precise error; and a recording made in one process replays to identical hashes in another process.

**M5: temporal index and query.**
- Bounded indexes over position, PC and byte-range writes, plus reads where they are captured.
- Queries: "last writer of `[addr, addr+len)` at or before position T" and "every write to a range within a window".
- Check every query answer in tests against brute-force replay.
- If the index is incomplete for a range (eviction, an unsupported source), the answer says so. It never returns a confident wrong writer.

**M6: surface.**
- Expose record, replay, seek and last-writer as CLI commands. Mark them experimental: outside `--contract v1` and outside the 1.0 promise.
- Document them in `docs/CLI.md`.
- Link the last-writer answer to Fission's p-code at that address, so a user can open the instruction in `disasm` and `decomp`.
- Ask the owner before adding anything to `--contract v1`.

## Invariants (true after every PR)

- **No overstated capability.** A capability report claims only what a test demonstrates.
- **Replay determinism.** Recording a fixture and replaying it twice gives identical register, memory and HLE-state hashes at every checkpoint.
- **Seek fidelity.** Seeking to position P gives the same state hash as a fresh, uninterrupted run to P.
- **Rollback fidelity.** After a rollback, shadow and taint state matches the target position (the #877 class of bugs).

## Rules

- Never rebase or force-push. Update a branch by merging `origin/main`.
- Open draft PRs only. Never merge, never mark ready, never push to main. Stacking PRs is fine.
- Add no new dependencies, C/C++ bindings, or shelling out. The owner wants external dependencies cut, not added. `vendor/` (rr, QEMU, PANDA) is a read-only reference: learn invariants from it, never copy, link or call it.
- The emulator is an interpreter only. The JIT was removed in #1607; do not reintroduce one.
- Stay ISA-agnostic. Implement each rule once, as a shared invariant, and put per-ISA facts in cspec/SLEIGH. Do not write x86/ARM copies of the same rule.
- Never run corpus or third-party binaries natively. Use owned, checked-in fixtures and run them only through Fission's emulator.
- Every PR adds tests that fail without its change. Break the fix, watch the test fail for the stated reason, restore it, and say so in the PR body.
- Every PR body has three sections: what changed; the exact commands and their results; and what is still not covered. Do not write "deterministic replay" until M2 and M3 are done and tested.
- Run these on every PR:
  - `cargo fmt --all --check`
  - `cargo clippy -p <crate> --locked -- -D warnings -A clippy::style -A clippy::complexity`
  - `cargo nextest run -p fission-ttd -p fission-emulator -p fission-dynamic`
  - `cargo check -p fission-emulator --features softfloat`
  - `cargo test --doc` for the touched crates
- The dev Mac is shared. Use `cargo xtask remote nextest run ...` for heavy or Linux-only runs.

## Stop and ask the owner when

- an on-disk format or CLI shape would become a public promise;
- a new dependency looks unavoidable;
- a change would alter `fission_cli verify` verdicts or the verify gate baseline;
- a milestone turns out to need a different order or a design this goal does not cover.

## Done

M0 through M5 have landed. The "who last wrote these bytes" query works end to end on owned fixtures for 4 ISAs, and every answer is cross-checked by replay. The capability report says `Full` only where a test proves it. #1509 is closed with merged evidence. The CLI surface (M6) is documented as experimental.
