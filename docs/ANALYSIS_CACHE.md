# Analysis cache

`fission_cli` keeps the answers of its expensive analyses between runs. A
command that asks a question an earlier run already answered, about the same
program with the same tool, prints the earlier answer instead of computing it
again.

The cache changes how long a command takes. It does not change what a command
prints to standard output: an answer is served only under a key that covers
everything it was computed from, and what cannot be covered turns the cache
off ([below](#when-the-cache-is-off)). The decision and what it costs:
[ADR 0039](adr/0039-persistent-analysis-cache.md).

```bash
fission_cli decomp app.exe --all --json       # renders every function
fission_cli decomp app.exe --all --json       # prints the rows the first run kept
fission_cli decomp app.exe --all --json --verbose 2>&1 >/dev/null | grep 'Analysis cache'
```

`--verbose` reports the cache on standard error: where it is or why it is
off, and how many answers the command reused, computed and stored.

## What is kept

| Answer | Kept by | Reused by |
|---|---|---|
| The functions discovery adds to a program | `fission-static` (`function_discovery/persisted.rs`) | Every command that runs discovery |
| The set of functions that never return | `fission-static` (`noreturn`) | Every analysis that asks for it |
| The program-wide control-flow facts | `fission-static` (`control_flow_facts`) | Every analysis that asks for them |
| One `decomp` row per function | `fission-cli` (`rust_decomp/row_cache.rs`) | `decomp` in JSON and text form |
| The output of `xrefs` and `callgraph` | `fission-cli` (`oneshot/kept_output.rs`) | The same command line on the same program |

A `decomp` row is kept in the text it was printed in, per function, so a
request for a subset of functions reuses rows a larger request rendered and
the other way round, as long as both ask the same kind of question
([what a key holds](#what-a-key-holds)). A row is kept as soon as it is
rendered: a batch that is interrupted leaves what it finished to the next
run.

## What a key holds

Every key is a BLAKE3 digest over three things.

1. **The tool and its environment**: the path, size, timestamps and inode of
   the running executable, the package version, the loaded configuration
   (`fission.toml`), the resolved resource paths, the working directory, and
   a listing (path, size, modification time) of every resource directory on
   disk. A symbolic link counts as what it leads to, as the resource walks
   follow it. A rebuilt binary, an edited configuration or a changed
   signature directory starts from an empty cache.
2. **The loaded program**: a digest of the loader's whole result
   (`LoadedBinary::state_fingerprint`), which covers the file's bytes and
   everything the loader read from the files beside it (debug information,
   sidecar symbols, the analysis database).
3. **The question**: for a `decomp` row, the text of the user's
   `<binary>.fission.json` (renames and structures, read outside the loader),
   the flags that shape a render
   (`--ghidra-compat`, `--no-warnings`, `--prehir`, `--lang`, `--no-stats`,
   `--project`, the work limits, JSON or text), what the facts shared by the batch cover
   (a request for several functions matches signatures across the program,
   and `--project` adds the call arities), the function and the address it
   was asked for at; for `xrefs` and `callgraph`, the whole command line.

The program and the files the loader read beside it are identified by their
content. The executable and the resource directories are identified by what
`stat` reports (path, size, timestamps, and the executable's inode): an edit
that keeps all of those is not seen. Replacing a resource file in place with
one of the same size and modification time needs a cleared cache.

`--timeout-ms` and `--jobs` are not part of a `decomp` row's key. A render
the wall-clock watchdog stops is never kept, and one it does not stop does
not depend on it; the number of workers changes the order rows finish in,
never a row.

## What is never kept

- A row that reports how the run went rather than what the function is: a
  wall-clock timeout, a cancelled or unstarted task, a worker failure.
- A row whose render panicked, and every row finished after the first panic
  in the process.
- Rows of a run that asks for the debug bundle (`--debug-decomp`,
  `--debug-decomp-bundle`).
- The output of a command that failed.

A row that stops at a work budget is kept: a budget stops the same input at
the same place on any machine.

## What a reused answer does not repeat

- **Diagnostics on standard error.** Warnings, `--verbose` progress and
  tracing output belong to the run that computed an answer. A reused answer
  prints none of them.
- **Timings inside a row.** The `preview_build_stats` of a JSON row carry
  durations. A reused row is the row as it was first printed, with the
  durations of the run that rendered it. `--no-stats` leaves them out.
- **Counters of the discovery report.** The `SLEIGH function discovery`
  line of `--verbose` shows the counters of the run that discovered the
  functions.

## When the cache is off

The cache is on for commands that analyse a program, and off when any of
these holds:

| Condition | Why |
|---|---|
| `FISSION_BENCHMARK_NO_CACHE` is set to anything but `0` or the empty string | A measurement times the analysis, not the cache |
| `--benchmark` | The same: its timings would be those of a lookup |
| Any other `FISSION_*` variable is set, except the ones listed below | They select diagnostics, experiments and resource overrides whose effect a key cannot see |
| `--resource-root` or `--signature-path` | The files behind them are outside the key |
| No user cache directory, no identity for the running executable, or a resource directory that exists but cannot be listed | The key would leave out something an answer depends on, or there is nowhere to keep it |
| The command analyses no program (`resources`, `schema`, `languages`, `mcp`, ...) | There is nothing to keep |

`FISSION_*` variables that leave the cache on, because they cannot change an
answer: `FISSION_ANALYSIS_CACHE_DIR`, `FISSION_CONTRACT`,
`FISSION_CONTRACT_CHILD`, `FISSION_CONTRACT_RECORD_NONCE`,
`FISSION_MCP_CALL_TIMEOUT_SECS`, `FISSION_RUST_DECOMP_WORKERS`,
`FISSION_SENTRY`, `FISSION_SLEIGH_CACHE_DIR`.

The cache is a property of the CLI process. A program that links the Fission
crates gets no cache unless it calls
`fission_core::analysis_cache::enable` itself, and the test suites never do.

## Measuring

Benchmarks, FreshBench sweeps and before/after comparisons run with
`FISSION_BENCHMARK_NO_CACHE=1`, the variable the measurement scripts and the
CLI integration tests already set. A comparison that leaves it unset
measures the lookup on every run after the first.

To measure the cache itself, point `FISSION_ANALYSIS_CACHE_DIR` at an empty
directory, run once (cold), and run again (warm). Compare the outputs with
`--no-stats`: the durations inside JSON rows differ between any two renders.

## Where it lives

`<cache>/analysis`, where `<cache>` is `fission/cache` in the platform cache
directory (`~/Library/Caches` on macOS, `$XDG_CACHE_HOME` or `~/.cache` on
Linux, `%LOCALAPPDATA%` on Windows). `FISSION_ANALYSIS_CACHE_DIR` names
another directory.

On Unix the files and directories the cache creates are for their owner only
(`0600`, `0700`), whatever the umask would allow; a directory that already
exists keeps its mode. On Windows they take the access list of the directory
above them.

```text
analysis/
  <namespace>/<hh>/<key>.fac          one answer
  <namespace>/packs/<group>/<id>.fap  the answers of one request, together
  .maintained                         when the directory was last bounded
```

A request for sixteen functions or more keeps its rows together in one pack
file: opening thousands of small files costs more than anything else a run
that renders nothing does. Smaller requests keep one file per row. Both kinds
of request read both.

The directory is bounded after a command that wrote to it, at most once an
hour: entries older than thirty days go first, then the oldest until at most
4 GiB remain. Deleting the directory, or any file in it, at any time is safe.

The directory holds decompiled text and derived facts of every program a
command analysed, and it outlives the analysed file. Where that must not
stay on disk, run with `FISSION_BENCHMARK_NO_CACHE=1`, or point
`FISSION_ANALYSIS_CACHE_DIR` at storage with the right lifetime. Entries are
not portable: a key holds the executable's path and inode, so another
machine or another checkout starts from an empty cache.

## Failure

A missing, damaged, truncated or foreign entry is a miss, never an error, and
it is removed. A failed write means the next run computes again. Entries are
written beside their final name and renamed into place. A pack file only
grows, one whole record per write, and each record carries its own checksum,
so a reader of a file that is still being written, or that a crash cut
short, takes the whole records in front and ignores the rest. Two processes
never write the same file.

The checksum guards against a damaged disk or an interrupted write, not
against someone who can write the cache directory: that user can already
replace the executable's resources.
