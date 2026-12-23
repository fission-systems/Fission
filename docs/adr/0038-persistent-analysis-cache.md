# ADR 0038: Derived analysis results are kept between runs, under a key that covers everything they depend on

**Status:** Proposed
**Last verified:** 2026-12-21

## Context

Every `fission_cli` invocation is a new process. It loads the program,
rediscovers its functions, recomputes the program-wide facts (the no-return
set, the control-flow facts) and renders every function it is asked for, and
nothing of that outlives the process. A second `decomp --all` on an unchanged
program costs what the first one did, and so does every `xrefs`, `callgraph`
or single-function `decomp` an agent or a script issues against the same
file.

Those answers change only when the program, the tool or its configuration
changes. Keeping them is the one change that makes a repeated command cost
less by orders of magnitude; the same pull request made the analysis itself
faster, and that moved a first run by about a tenth (Consequences).

A cache is also the easiest way to print a wrong answer that no test of the
analysis would catch:

- Standard output is the contract. FreshBench compares output hashes, the
  golden corpus and the verify gate compare text and verdicts. An answer
  served under a key that misses one of its inputs is silently stale.
- A measurement that reads a cache times the lookup (`docs/PERFORMANCE_BASELINE.md`,
  ADR 0019).
- ADR 0010 keeps canonical program metadata in the analysis database and
  forbids parallel fact maps. A cache must not become a second place facts
  are read from.
- Core rule 5 allows no new production dependency.

## Decision

1. **A cache changes how long a command takes, never what it prints to
   standard output.** An answer is reused only under a key that covers
   everything it was computed from. Where that cannot be shown, the cache is
   off.
2. **A key is three digests.** The tool and its environment (the running
   executable's path, size, timestamps and inode; the package version; the
   loaded configuration; the resolved resource paths; the working directory;
   a listing of every resource directory on disk), the loaded program
   (`LoadedBinary::state_fingerprint`, a digest of the loader's whole result
   taken by destructuring the state exhaustively, so that a new field does
   not compile until it is hashed or named as left out), and the question.
3. **What a key cannot see turns the cache off.** Any `FISSION_*` variable
   that is not on a short list of variables argued to be neutral, and the
   `--resource-root` and `--signature-path` options, refuse the store for the
   process. A new variable is therefore off by default until someone shows it
   cannot change an answer.
4. **A measurement never reads it.** `FISSION_BENCHMARK_NO_CACHE` (any value
   but empty or `0`) and `--benchmark` turn it off. The repository's cargo
   configuration sets the variable for every test, bench and xtask run;
   FreshBench's adapter and the measurement scripts already set it.
5. **The host turns it on.** `fission_core::analysis_cache` is off until a
   host calls `enable`. `fission_cli` does, for commands that analyse a
   program. A program that links the crates (the wasm workbench, an SDK
   embedder, a test) gets no cache.
6. **Each owner keeps its own answers; `fission-core` owns only the store.**
   Discovery, the no-return set and the control-flow facts are kept by
   `fission-static`, `decomp` rows and the output of `xrefs` and `callgraph`
   by `fission-cli`. The store holds opaque bytes under a namespace and a
   key. A kept value is a memo of a deterministic computation, returned to
   the code that would have computed it; nothing reads the store as a source
   of facts (ADR 0010).
7. **An answer about the run is never kept.** A wall-clock timeout, a
   cancelled or unstarted task, a worker failure, a panicked render and every
   row finished after the first panic of the process, the rows of a
   debug-bundle run, and the output of a failed command are computed again.
   A row that stops at a work budget is kept: a budget stops the same input
   at the same place on any machine.
8. **A replayed mutation is checked before it is stored.** Discovery changes
   the loaded program. Its outcome is stored only after it was decoded from
   its own encoding, replayed on a copy of the program as it was before
   discovery, and seen to reach the fingerprint discovery itself reached.
9. **Failure is a miss.** A missing, damaged, truncated or foreign entry is
   a miss and is removed; a failed write is ignored. Entries are renamed into
   place; pack files only grow, one checksummed record per write. The store
   is bounded (thirty days, 4 GiB) at most once an hour, after a command that
   wrote to it. Deleting the directory at any time is safe.
10. **The entry layout is private.** It is versioned and never migrated: a
    layout change makes old entries foreign. No dependency is added; the
    digest is the BLAKE3 the workspace already carries.

Not part of this decision:

- **No snapshot of the loaded program.** The loader runs on every command;
  its result is an input of every key. A command that only loads a program is
  as fast as before.
- **No kept verdicts.** `verify`, `sandbox`, `quotient` and the other
  commands reuse the shared static layers and keep nothing of their own.
- **No shared or remote cache.** A key holds the executable's path and
  inode; entries are not portable between machines or checkouts.
- **No `--no-cache` flag.** The environment variable is the switch. A global
  flag grows the CLI contract (capabilities, `ignored_flags`, MCP
  pass-through) and is left to the owner.

## Consequences

- A repeated whole-program command prints from the store in the time it
  takes to load the program. On a 4.6 MB x86-64 shared object with 4,261
  functions, `decomp --all --json --no-stats` took 12.7 s to 23.7 s of wall
  time and 144 s to 210 s of CPU time before, depending on what else the
  machine was doing, and 0.11 s of wall time and 0.09 s of CPU time on a
  filled store. Over the largest binary of each of the 48 M1 builds the same
  command took 257.6 s of wall time and 1,410.6 s of CPU time before, and
  3.2 s and 2.5 s on a filled store, with identical standard output
  throughout (shared development machine, 2026-12-21; the pull request
  carries the method, and none of this is an off-machine figure in the sense
  of `docs/PERFORMANCE_BASELINE.md`). The first run is not faster for the
  cache, and a single short command is bounded below by process start and
  the loader.
- **Diagnostics and durations are those of the run that computed an
  answer.** A reused answer prints no warnings on standard error, and the
  durations inside a JSON row are the first run's. `--no-stats` leaves them
  out.
- **Files outside the program are identified by `stat`, not by content.** The
  executable is identified by path, size, timestamps and inode, a resource
  directory by the path, size and modification time of each file. An edit
  that keeps all of them is not seen. The program itself and the files the
  loader read beside it are hashed.
- **A missed input is a silently stale answer.** This is the cost of the
  design and the reason for decisions 2, 3 and 8. A change that makes an
  analysis depend on something new (a file, a variable, a global) must put
  it in a key or refuse the store; reviewers of such a change check this.
- **Analysed programs leave derived output on disk.** The store holds
  decompiled text and derived facts of every program analysed, in the user's
  cache directory, for up to thirty days after the last write. On a machine
  where that is not acceptable, set `FISSION_BENCHMARK_NO_CACHE=1` or point
  `FISSION_ANALYSIS_CACHE_DIR` at storage with the right lifetime.
- **Up to 4 GiB of disk** in the user's cache directory.
- **A comparison that forgets the switch is void.** Every before/after
  measurement sets `FISSION_BENCHMARK_NO_CACHE=1` or uses `--benchmark`
  (`docs/PERFORMANCE_BASELINE.md`, `docs/ANALYSIS_CACHE.md`).

Open for the owner: whether the cache is on by default or opt-in for the
first release that carries it, and whether a `--no-cache` flag is worth the
contract growth.
