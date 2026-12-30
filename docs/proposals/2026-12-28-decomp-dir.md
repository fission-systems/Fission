# `decomp-dir`: decompile every binary in a folder

Status: implemented, 2026-12-28. Measured under [Result](#result).

"Owner" marks a decision the owner made. "Author call" marks a choice the owner
has not decided; object to it before implementation.

## Intent

A user has a folder of binaries (an extracted firmware root, a package, a build
output) and wants all of it decompiled with one command.

Owner: all binaries run in one process with a shared thread budget, because
when a run gets stuck we must be able to see where, so it can be fixed.

## Goals

- One command decompiles every binary under a folder, recursively.
- One binary that cannot be loaded or decompiled does not stop the others.
- When the run hangs or dies, the user learns which binary and function did it
  and gets the single-binary command that reproduces it.
- A rerun continues instead of starting over.
- Each binary's output is the same as decompiling that file alone.
- Owner: a folder finishes sooner than decompiling its files one by one,
  because a process starts once and cores stay busy. The cost of decompiling one
  function does not change. Measured before and after; no figure is promised.

## Non-goals

- Making FreshBench faster. `freshbench sweep run` already runs several
  binaries at once.
- Expanding containers (ZIP, `ar`, gzip, ...). They are reported as skipped.
- Cross-binary analysis (resolving calls from one file into another).
- Any change to decompiled output.
- A child process per binary.

Anti-goal: an output that silently differs from the single-file output because
another binary was in the same process. That is worse than not having the
command.

## What the user sees

```
fission_cli decomp-dir <DIR> -o <OUT> [--jobs N] [--json] [--skip PATH]... [--force]
```

`--skip` leaves a file (path relative to `DIR`) out of the run.

```
ok       bin/busybox        -> out/files/bin/busybox.c
partial  lib/libx.so        -> out/files/lib/libx.so.c   (2 functions timed out)
failed   lib/foo.ko         (reason)
skipped  etc/passwd         (not a program)
```

`--timeout-ms`, `--work-limit`, `--no-warnings`, `--include-nonuser-functions`
and `--no-stats` mean what they mean in `decomp`. `--resource-root`,
`--signature-path` and `--library-path` apply to every binary. `--language`,
`--arch`, `--base`, `--entry` and `--db FILE` cannot apply to a whole folder:
they warn, as the CLI does for any global flag a command cannot honor.

## Rules

### What is decompiled

- Regular files the loader recognizes as a program. Other files are `skipped`.
  A recognized program that fails to load is `failed`.
- Symbolic links are not followed; they are `skipped`.
- A universal Mach-O uses the slice `decomp` uses by default.
- `OUT` must not be `DIR` or lie inside it, and `OUT/files` must not overlap
  `DIR`, which would overwrite inputs.

### Output

- `<OUT>/files/<relative path>.c` (`.json` with `--json`), written to a
  temporary file and renamed, so a file that exists is complete.
- C mode equals `decomp <file> --project`. JSON mode equals
  `decomp <file> --all --json`. Fields that record time may differ.
- `<OUT>/summary.json`: an object with `results` (one row per attempted file:
  path, status `ok`, `partial`, `failed` or `crashed`, function counts (total,
  failed, timed out), output path, input content hash, Fission build identity,
  elapsed time, and `error` on `failed` and `crashed` rows) and `skipped` (path
  and reason). Skipped files are kept out of `results` so that a stray text file
  cannot hide that every binary failed.
- With `--json`, stdout is the summary.
- Author call: v1 writes C only in text mode; `--lang` is not offered.

### Failures and exit code

Without `--contract v1` the exit code is non-zero only when every attempted
file is `failed` or `crashed`. Under `--contract v1` the existing batch codes
apply to `results`: `all_items_failed`, and `partial_failure` when
`--fail-on-partial` is given. A panic while loading, discovering or assembling
one binary fails that binary only. A panic in one function fails that function,
as it does today.

## Where it gets stuck

A stack overflow, an abort or an out-of-memory kill ends the whole process and
names nothing. The run therefore records what is in flight.

- `<OUT>/journal.jsonl`: a line before and after each unit of work. Units are a
  binary's load, discovery, fact build and output write, and each function. The
  start line is handed to the OS before the work begins, so it survives the
  process dying. Power loss is out of scope.
- A run that finishes or is interrupted writes a closing line. On a rerun after
  a run without one, units with a start and no end are **suspects**. Each
  suspect runs alone first, with nothing else in flight.
- A suspect that kills the process while running alone is proven. The next run
  marks it `crashed`, does not run it, and prints how to reproduce it:
  `fission_cli decomp <file> --project`, which renders under the same
  whole-binary facts, and `--addr 0x...` as a faster try that may not reproduce,
  because a single-address render builds fewer facts.
- Ctrl-C, SIGTERM and SIGHUP (unless ignored, as under `nohup`) are
  interrupts, not crashes, and condemn nothing. `kill -9` and the OOM killer
  cannot be told from a crash. Before exiting, the run prints every unit in flight with how long it has been running,
  so a hang is located at once; `--skip` gets past it.
- If a crashed unit is a function, the rest of its binary is still written and
  the row is `partial`. If it is a binary-level stage, the binary is `crashed`.
- If every suspect passes alone (for example, memory exhaustion from the
  combination), the summary says which units were in flight and that none
  reproduced alone.
- While running, a progress line on stderr every 10 seconds names the binaries
  and functions done and the longest-running function (binary, address, name,
  seconds). A function that exceeds its watchdog is reported as `timed_out`, as
  today.

Author call: a proven crash therefore costs three runs (crash, crash alone,
finish). Nothing restarts the process automatically.

### Resume

Only `ok` results are reused, and only for the same input content hash, the same
Fission build identity, the same output-affecting options, the same saved
decisions and debug files (PDB, split DWARF, split parts) beside the file, and
only while the output file still holds what was written. `partial` and
`failed` files are tried again, so a timeout on a busy machine does not stick.
`crashed` entries are remembered under the same three keys. A rebuilt Fission
redoes everything. `--force` redoes all.

## Execution model

- `--jobs N` (default: all cores) is the most functions rendering at once,
  across all binaries. One shared permit gate, acquired by every per-binary
  fan-out. A function's watchdog starts after it has a permit.
- A function that exceeds its watchdog gives its permit back, as today, even
  though its thread may still be running. The limit on such abandoned threads
  stays per binary, so one binary's hangs cannot fail another's functions. So
  `N` bounds the renders inside their deadline, not every live thread. The
  journal keeps an abandoned function open until its thread exits, and the
  summary names those still running at the end.
- The Rayon pool used by whole-program analysis is sized to `N` as well.
- The next binary is loaded when permits would otherwise sit idle, with a hard
  cap of 4 binaries in flight, or `N` when smaller (see below).
- Per binary, reuse the existing single-binary path (load, discover, apply the
  analysis database, decompile) with its output directed to a file.

## Shared process state

Today one `decomp` process handles one binary. Audit this before anything else.

| State | Where | Concern |
|---|---|---|
| Caches keyed by binary content hash (caller returns, callee summaries, forwarded arity, type rules, userops, Thumb call targets) | `crates/fission-decompiler/src/` | Built to hold several binaries, but the CLI has never exercised it |
| Some of those keys are only content hash and address, so they do not see sidecar decisions | same | Two identical files with different decisions must not share entries or be in flight together |
| `THUMB_CALL_TARGETS` | `pipeline/rust_sleigh/arm_thumb_heuristic.rs` | No eviction; grows with every binary |
| Snapshot caches that keep 4 entries | `SEEDED_OPTIONS` (`fission-cspec`), `PREVIEW_RENDER_OPTIONS` | More than 4 binaries in flight thrashes them |
| `decomp` warnings on stderr | `fission-cli` `rust_decomp/` | Need a binary path prefix |
| Panic counter that disables kept rows | `rust_decomp/row_cache.rs` | Process-wide |

The list comes from a search for process-wide statics, not from a full audit.

## Constraints

- No new production dependency. Repository text is English.
- A new subcommand goes into `CANONICAL_SUBCOMMANDS`, the `docs/CLI.md`
  summary table and the capabilities schema.
- Author call: `decomp-dir` is a top-level command. The CLI crate guide puts
  batch controls under `inventory`, which is the operator surface; this is a
  user command.

## Approaches considered

| Approach | Gains | Costs |
|---|---|---|
| A. Child process per binary | A crash is isolated and attributed by construction; memory returns after each binary | Startup cost per binary (not measured); thread split fixed when a child starts |
| **B. One process, shared budget** (chosen) | Idle cores go to whatever is left; startup once | A crash ends the run; attribution needs the journal and solo reruns |
| C. Shell loop over `decomp` | No code | No summary, no resume, no type filter |

The author recommended A. The owner chose B to see directly where a run gets
stuck.

## Baseline

MEASURED, 2026-12-28, at `9f4bb07e5` (`fission_cli` SHA-256 `cc22296f…`,
`quick-release`), before any of `decomp-dir` existed.

Machine: a GCP `n2d-standard-8` VM, AMD EPYC 7B13, 8 vCPUs (4 cores), 31 GB.
Inputs: 40 ELF files taken evenly by size from the 715 files of at most 2 MB in
its `/usr/bin` (7,094,872 bytes), only read. Analysis cache off, `--no-db`.
Medians of three runs.

| How the 40 files are decompiled | Wall | CPU (user) |
|---|---|---|
| One `decomp --project` after another | 214.94 s | 1315 s |
| 4 processes at once, `--jobs 2` each, by name | 215.34 s | 1303 s |
| 2 processes at once, largest first, no thread limit | 192.01 s | 1451 s |
| 4 processes at once, largest first, no thread limit | 200.09 s | 1572 s |
| 8 processes at once, largest first, no thread limit | 202.44 s | 1592 s |

All outputs are identical and none failed. One function-less program takes
0.06 s, so starting a process is not what the loop pays for.

The last three rows are what overlapping files gave with separate processes:
**at best 11% less wall time**, for 10% more CPU time. One `decomp` already keeps about six
of the eight vCPUs busy (1315 s / 215 s), so there is little idle time for a
second file to use. A larger gain has to come from making one function or one
binary cheaper, which this command does not do.

## Result

MEASURED, 2026-12-29, at `2e12d8fd3` (`fission_cli` SHA-256 `18fae977…`,
`quick-release`), against the base build of [Baseline](#baseline). Same machine
type, inputs and flags, on a second VM, so the loop was run again. The loop and
`decomp-dir` (`--jobs` default, 8) alternated; medians of three runs.

| | Wall | CPU (user) | Peak RSS |
|---|---|---|---|
| Shell loop of `decomp --project`, base build | 209.70 s | 1296 s | 1.34 GiB |
| `decomp-dir` | 179.83 s | 1390 s | 2.37 GiB |
| Change | 14% less | 7% more | 77% more |

All 40 outputs are byte-identical to the loop's in every run, and all 40 files
are `ok`.

The gain is larger than any of the separate-process arrangements in the
baseline gave, so their 11% was not a ceiling. It is still a scheduling gain:
CPU time went up, not down, and one function costs what it did.

Other `--jobs` values, one run each, at `630ae886c` (before the review fixes,
which leave the scheduling at these values unchanged):

| `--jobs` | Wall | CPU (user) | Peak RSS |
|---|---|---|---|
| 4 | 224.16 s | 984 s | 1.56 GiB |
| 16 | 197.83 s | 1526 s | 2.70 GiB |

So the default is the best of the three on this machine, and `--jobs 4` is
slower than the loop. One sample of 40 small ELF files on one machine type: it
says nothing about large binaries or other formats.

## Verification

1. Isolation and determinism: a folder with at least two different binaries of
   different architectures plus an identical copy. Every output equals the
   single-file command, at `--jobs 1` and `--jobs 8`, in either order.
2. A text file is skipped, a binary that does not load fails, the others succeed, a
   symlink is not followed, `OUT` inside `DIR` is refused.
3. No more than `N` functions inside their deadline render at once.
4. Resume: finished files are skipped; a changed input is redone; a journal with
   an unfinished start and no closing line leads to a solo rerun, and a second
   unfinished solo start to `crashed`; an interrupted run condemns nothing. One
   real abort through a test-only hook.
5. Before any speed claim: wall time, CPU time and peak RSS on a real folder,
   compared with a shell loop of `decomp --project`, not on the shared Mac.

Crate tests use synthetic inputs, never the `benchmark/` corpus.

## Left to the builder

Module layout, journal field names, the progress line's wording, the order
binaries are processed in (outputs must not depend on it), and how the permit
gate is threaded into `rust_decomp/workers.rs`.
