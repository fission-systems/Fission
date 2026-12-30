# `decomp-dir` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `fission_cli decomp-dir <DIR> -o <OUT>` decompiles every program under a folder in one process, and says which binary and function did it when a run hangs or dies.

**Architecture:** Each binary goes through the same `execute_command` path `decomp` uses, with a small hooks object that gates function renders, records units of work and filters functions. A scheduler keeps up to 4 binaries in flight over one shared render gate. A JSON-lines journal is the only record of state: resume, crash suspects and `summary.json` are all derived from it.

**Tech Stack:** Rust 2024, clap, serde_json, `fission_util` (SHA-256, temp dirs), libc (`flock`, signals), rayon 1.10.

**Spec:** `docs/proposals/2026-12-28-decomp-dir.md`

## Global Constraints

- Repository text is English.
- No new third-party crate. `rayon = "1.10"` becomes a direct dependency of `fission-cli`; it is already in `Cargo.lock`.
- Outputs equal `decomp <file> --project` (C) and `decomp <file> --all --json` (JSON); fields that record time may differ.
- `--jobs` defaults to all cores. At most 4 binaries are in flight (`MAX_FILES_IN_FLIGHT = 4`).
- No change to decompiled output, and `decomp` behaves as before.
- Tests build their inputs or use existing crate fixtures; never `benchmark/`. Input binaries are never executed.
- Before each commit: `cargo fmt --all --check`, `cargo clippy -p fission-cli --locked -- -D warnings -A clippy::style -A clippy::complexity`, and the task's tests.

## Review Focus

1. Two runs on the same `OUT` at once: the second refuses to start (Task 4).
2. The journal or an output cannot be written (disk full): the run stops with an error and never reports `ok` (Task 5).
3. An unreadable file or subdirectory: reported with its reason, the walk goes on (Task 2).
4. Names with spaces or non-UTF-8 bytes: each gets its own output, none overwrites another (Task 2).
5. A folder with no program in it: exit 0 and a summary that says so, not `all_items_failed` (Task 5).

## File Structure

All paths are under `crates/fission-cli/src/cli/` unless written in full.

| File | Holds |
|---|---|
| `args/decomp_dir.rs` (new) | `DecompDirArgs` |
| `oneshot/decomp_dir/mod.rs` (new) | `run_decomp_dir`, per-file run, rows, exit code |
| `oneshot/decomp_dir/scan.rs` (new) | walk, classify, output paths |
| `oneshot/decomp_dir/journal.rs` (new) | records, lock, replay |
| `oneshot/decomp_dir/scheduler.rs` (new) | admission of files, driver threads |
| `oneshot/decomp_dir/progress.rs` (new) | in-flight table, progress and interrupt lines |
| `oneshot/rust_decomp/hooks.rs` (new) | `DecompHooks`, `UnitGuard`, `RenderGate` |
| `oneshot/rust_decomp/{mod,workers}.rs`, `oneshot/mod.rs` | pass the hooks through |
| `crates/fission-cli/tests/integration/decomp_dir_cli.rs` (new) | end-to-end tests; declare in `main.rs` |

---

### Task 1: Measure the baseline

The owner expects this design to make a real speed improvement. It can remove process startup and idle cores; it does not make one function cheaper. Measure before writing code.

First data point (installed v1.1.0, shared Mac under load, 2026-12-28): a one-function binary takes 1.0e9 instructions end to end, `/bin/cat` 3.6e9, `/bin/ls` 2.1e10. So startup saves at most about 1.0e9 instructions per binary.

**Files:**
- Modify: `docs/proposals/2026-12-28-decomp-dir.md` (add a `## Baseline` section)

- [ ] **Step 1:** On a throwaway GCP VM (`fission-cloud gcp up`, n2d-standard-8), build `cargo build --profile quick-release -p fission-cli` at this branch's base.
- [ ] **Step 2:** Copy 40 ELF executables of mixed sizes from the VM's `/usr/bin` into a new, empty directory. Keep the file list.
- [ ] **Step 3:** With `FISSION_BENCHMARK_NO_CACHE=1`, run `/usr/bin/time -v` three times over a shell loop of `fission_cli --no-db decomp "$f" --project -o out/"$(basename "$f")".c`. Record wall, user+sys and max RSS; also the same for one tiny one-function binary.
- [ ] **Step 4:** Write the machine, commit, file count and the medians into `## Baseline`. Keep the loop's outputs for Task 8.
- [ ] **Step 5: Commit** `docs: record decomp-dir baseline`

---

### Task 2: Scan a folder

**Files:**
- Create: `oneshot/decomp_dir/mod.rs` (module declarations only), `oneshot/decomp_dir/scan.rs`
- Modify: `oneshot/mod.rs` (`mod decomp_dir;`)

**Interfaces (produces):**

```rust
pub(crate) enum FileClass { Program, Skipped(String), Unloadable(String) }
pub(crate) struct ScanEntry {
    pub rel: PathBuf,
    pub path: PathBuf,
    pub class: FileClass,
    pub hash: String, // SHA-256 hex of the bytes; empty when unread
    pub size: u64,
}
pub(crate) fn classify(bytes: &[u8]) -> FileClass;
pub(crate) fn scan(dir: &Path, skip: &[PathBuf]) -> anyhow::Result<Vec<ScanEntry>>; // sorted by `rel` bytes
pub(crate) fn check_output_location(dir: &Path, out: &Path) -> anyhow::Result<()>;
pub(crate) fn output_path(out: &Path, rel: &Path, json: bool) -> PathBuf; // <out>/files/<rel>.c|.json
```

`classify` uses `fission_loader::loader::pipeline::LoaderPipeline::route`: `Executable` is `Program`; `Container` is `Skipped`; `KnownUnsupported` is `Unloadable`; an error is `Skipped("not a program")`. An `ar` archive (`containers::archive::is_archive`), also as the default slice of a universal file, is `Skipped`.

- [ ] **Step 1: Write the failing tests** in `scan.rs`

```rust
#[test]
fn classify_tells_programs_containers_and_text_apart() {
    let elf = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/typedb_project_x86_64.so")).unwrap();
    assert!(matches!(classify(&elf), FileClass::Program));
    assert!(matches!(classify(b"PK\x03\x04rest of a zip"), FileClass::Skipped(_)));
    assert!(matches!(classify(b"!<arch>\nmember"), FileClass::Skipped(_)));
    assert!(matches!(classify(b"just some notes\n"), FileClass::Skipped(r) if r == "not a program"));
}
```

Also:
- `scan_is_sorted_skips_symlinks_and_honors_skip`: tree `b/x`, `a`, `link -> a`, `gone` listed in `skip`; assert order of `rel`, `link` is `Skipped("symbolic link")`, `gone` is `Skipped("--skip")`.
- `output_inside_the_input_is_refused`: `OUT == DIR` and `DIR/out` error; a sibling is accepted.
- `an_unreadable_entry_is_reported_and_the_walk_goes_on` (unix, returns early as root): a mode-000 file and a mode-000 subdirectory appear as `Skipped` naming the OS error; a readable sibling is still listed.
- `odd_names_get_distinct_outputs` (unix): `a b`, `a_b`, and two names differing only in non-UTF-8 bytes give four distinct `output_path` results.

- [ ] **Step 2:** `cargo nextest run -p fission-cli scan` — expect compile failure, then failures.
- [ ] **Step 3:** Implement. Walk with `std::fs::read_dir` and `symlink_metadata`; append the extension to the `OsString`, never `with_extension`.
- [ ] **Step 4:** Same command passes.
- [ ] **Step 5: Commit** `cli: scan a folder for decompilable programs`

---

### Task 3: Render gate and decomp hooks

**Files:**
- Create: `oneshot/rust_decomp/hooks.rs`
- Modify: `oneshot/rust_decomp/mod.rs`, `oneshot/rust_decomp/workers.rs`, `oneshot/mod.rs`

**Interfaces (produces):**

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Phase { Load, Discover, Facts, Assemble }

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FunctionCounts { pub total: u64, pub failed: u64, pub timed_out: u64 }

/// Runs its closure when dropped; `UnitGuard::none()` does nothing.
pub(crate) struct UnitGuard(Option<Box<dyn FnOnce() + Send>>);

pub(crate) struct RenderGate { .. }
pub(crate) struct RenderPermit { .. } // returns the permit on drop
pub(crate) struct GateSnapshot { pub idle: usize, pub waiting: usize, pub peak: usize }
impl RenderGate {
    pub(crate) fn new(permits: usize) -> Arc<Self>;
    pub(crate) fn acquire(self: &Arc<Self>) -> Option<RenderPermit>; // blocks; None once closed
    pub(crate) fn close(&self);
    pub(crate) fn snapshot(&self) -> GateSnapshot;
}

pub(crate) trait DecompHooks: Send + Sync {
    fn acquire(&self) -> Option<RenderPermit>;
    fn phase(&self, _phase: Phase) -> UnitGuard { UnitGuard::none() }
    fn function(&self, _address: u64, _name: &str) -> UnitGuard { UnitGuard::none() }
    fn includes(&self, _address: u64) -> bool { true }
    fn keeps_rows(&self) -> bool { true }
    fn counts(&self, _counts: FunctionCounts) {}
    fn diagnostic(&self, line: &str) { eprintln!("{line}") }
}
pub(crate) type Hooks = Option<Arc<dyn DecompHooks>>;
```

Signature changes: `execute_command_with(cli: &OneShotArgs, hooks: Hooks)` (`execute_command` passes `None`); `run_decompilation_rust_sleigh`, `run_worker_fanout_fanin` and `run_sequential_batch` take `hooks: Hooks` last.

Where the hooks are called:
- `execute_command_with`: a `phase(Load)` guard around `load_program`, `phase(Discover)` around `discover_functions_with_runtime`.
- `run_decompilation_rust_sleigh`: after `functions_to_render`, drop functions (with their requested addresses) that `includes` refuses.
- `run_with_functions`: `phase(Facts)` around `shared_fact_store`; `counts` from the batch report; `phase(Assemble)` from there to the end; open `RowCache` only if `keeps_rows()`; every `eprintln!` about the binary goes through `diagnostic`; project diagnostics get a `"binary"` key when hooks are set.
- `workers.rs`: in the supervisor loop, `acquire()` after `recv` and before `try_claim` (`None` breaks), held until the result is sent; in `run_sequential_batch`, acquire before `render_on_large_stack_with_pool`. So a watchdog never counts time spent waiting.
- The `function` guard is created and dropped inside a `render_fn` wrapper, on the render thread, so an abandoned thread stays open until it really ends.
- With hooks set, the fan-out prints no progress of its own (`progress_interval: None`).

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn the_gate_never_hands_out_more_than_its_permits() {
    let gate = RenderGate::new(2);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                let _permit = gate.acquire().expect("open gate");
                std::thread::sleep(Duration::from_millis(20));
            });
        }
    });
    assert_eq!((gate.snapshot().peak, gate.snapshot().idle), (2, 2));
}
```

Also:
- `closing_the_gate_wakes_waiters_with_none`.
- In `workers.rs` tests, `every_render_takes_a_permit_and_is_announced`: recording hooks over a gate of 1, 4 functions, fan-out of 3 workers and then the sequential path; assert gate peak 1, 4 `function` guards opened and 4 dropped, each on the thread that ran `render_fn`.
- `an_abandoned_render_returns_its_permit`: one render sleeps past a 50 ms timeout; the next function still renders, and the slow one's guard is not yet dropped when it does.

- [ ] **Step 2:** `cargo nextest run -p fission-cli gate permit announced abandoned` fails.
- [ ] **Step 3:** Implement as above.
- [ ] **Step 4:** `cargo nextest run -p fission-cli` passes in full (unchanged `decomp` behavior).
- [ ] **Step 5: Commit** `cli: add decomp hooks and a shared render gate`

---

### Task 4: Journal and replay

**Files:**
- Create: `oneshot/decomp_dir/journal.rs`

**Interfaces:**
- Consumes: `hooks::Phase`.
- Produces:

```rust
pub(crate) enum Unit { Phase(Phase), Function(u64) }
pub(crate) enum Status { Ok, Partial, Failed, Crashed } // serialized lowercase
pub(crate) struct FileRow {
    pub path: String, pub status: Status,
    pub functions_total: u64, pub functions_failed: u64, pub functions_timed_out: u64,
    pub output: Option<String>, pub hash: String, pub build: String, pub elapsed_ms: u64,
    pub error: Option<String>, // always serialized, null when fine
    pub crashed_functions: Vec<String>, pub reproduce: Vec<String>,
}
pub(crate) enum RunEndReason { Done, Interrupted }
pub(crate) enum Record {
    RunStart { build: String, options: String },
    Start { file: String, hash: String, unit: Unit, solo: bool },
    End { file: String, hash: String, unit: Unit },
    Result(FileRow),
    RunEnd { reason: RunEndReason },
}
pub(crate) struct Journal { .. }
impl Journal {
    pub(crate) fn open(path: &Path) -> anyhow::Result<(Journal, Vec<Record>)>; // exclusive lock
    pub(crate) fn append(&self, record: &Record) -> std::io::Result<()>;       // one write_all per line
    pub(crate) fn truncate(&self) -> std::io::Result<()>;                      // for --force
}
pub(crate) struct UnitRef { pub file: String, pub hash: String, pub unit: Unit }
pub(crate) struct History {
    pub suspects: Vec<UnitRef>,
    pub crashed: Vec<UnitRef>,
    pub ok: BTreeMap<(String, String), FileRow>, // (path, hash)
}
pub(crate) fn replay(records: &[Record], build: &str, options: &str) -> History;
```

`replay` rules: only runs whose `RunStart` matches `build` and `options` count. A run with no `RunEnd` was killed: each of its unfinished `solo` starts goes to `crashed`, each other unfinished start to `suspects`. A later `End` of the same unit, or a later `ok` result for the file, clears a suspect. `crashed` stays. The lock is `flock(LOCK_EX | LOCK_NB)` on unix and `share_mode(0)` on Windows; no `fsync`.

- [ ] **Step 1: Write the failing tests**

```rust
fn start(unit: Unit, solo: bool) -> Record {
    Record::Start { file: "a".into(), hash: "h".into(), unit, solo }
}
fn run() -> Record {
    Record::RunStart { build: "b".into(), options: "o".into() }
}

#[test]
fn an_unfinished_solo_start_is_proven() {
    let f = Unit::Function(0x1000);
    let records = [run(), start(f, false), run(), start(f, true)];
    let history = replay(&records, "b", "o");
    assert_eq!(history.crashed.len(), 1);
    assert!(history.suspects.is_empty());
}
```

Also, each asserting `suspects` / `crashed` lengths: `an_unfinished_start_is_a_suspect` (1/0); `an_interrupted_run_condemns_nothing` (0/0); `a_later_end_clears_a_suspect` (0/0); `another_build_or_options_sees_no_history` (empty, including `ok`); `a_half_written_last_line_is_ignored` (through `open`); `a_second_open_of_the_same_journal_is_refused` (the error names the path).

- [ ] **Step 2:** `cargo nextest run -p fission-cli journal` fails.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Passes.
- [ ] **Step 5: Commit** `cli: journal units of work and replay them`

---

### Task 5: The `decomp-dir` command, one binary at a time

First working command: files run one after another, functions in parallel.

**Files:**
- Create: `args/decomp_dir.rs`, `docs/schemas/cli-decomp-dir-data.v1.schema.json`, `crates/fission-cli/tests/integration/decomp_dir_cli.rs`
- Modify: `oneshot/decomp_dir/mod.rs`, `args/mod.rs` (`CliCommand::DecompDir`, `ParsedInvocation::DecompDir`, `CANONICAL_SUBCOMMANDS`, load flags, the invocation matches), `args/ignored_flags.rs` (`--language`, `--arch`, `--member`, `--base`, `--entry`, `--db`), `oneshot/mod.rs` (dispatch), `contract/capabilities.rs` (category `decompilation`, effects `read`, `write`), `contract/schema.rs`, `contract/supervisor.rs`, `docs/CLI.md` (summary row and section), `tests/integration/main.rs`

**Interfaces:**
- Consumes: `scan`, `output_path`, `check_output_location`, `Journal`, `replay`, `DecompHooks`, `RenderGate`, `execute_command_with`.
- Produces:

```rust
pub struct DecompDirArgs {
    pub dir: PathBuf, pub output: PathBuf,  // -o, required
    pub jobs: Option<usize>, pub json: bool, pub skip: Vec<PathBuf>, pub force: bool,
    pub timeout_ms: Option<u64>, pub work_limit: Vec<WorkLimitFlag>,
    pub no_warnings: bool, pub include_nonuser_functions: bool, pub no_stats: bool,
    pub load: GlobalLoadFlags,              // #[arg(skip)], as VerifyArgs
}
pub(crate) fn run_decomp_dir(args: DecompDirArgs) -> anyhow::Result<()>;
fn file_args(run: &DecompDirArgs, file: &Path, out: &Path) -> OneShotArgs;
fn guard_panic(run: impl FnOnce() -> anyhow::Result<()>) -> anyhow::Result<()>;
fn build_hash() -> anyhow::Result<String>;            // SHA-256 of current_exe()
fn options_key(args: &DecompDirArgs) -> String;       // json, work limits as resolved, no_warnings,
                                                      // include_nonuser, no_stats, library and signature paths
```

`file_args` sets `decomp_all`; `project` for C or `json` for JSON; `output` to a temporary file next to the final one; and the flags above. The temporary file is renamed only for `ok` and `partial` rows and removed otherwise. `partial` means `failed > 0` or `timed_out > 0`.

Each file runs `execute_command_with` inside `guard_panic`, so a panic while loading, discovering or assembling fails that file only. The hooks' `diagnostic` prefixes every line with the relative path. An earlier `ok` row is reused only if its output file still exists.

`summary.json` is `{"results": [FileRow], "skipped": [{"path", "reason"}], "still_running": [{"path", "address"}]}`, written from the rows at the end. Text mode prints one `status  path  detail` line per file on stdout; `--json` prints the summary there instead and the lines on stderr. Any journal write error aborts the run. Without a contract the command errors only when `results` is non-empty and every row is `failed` or `crashed`. In `build_success_envelope`, for `decomp-dir`: count `data["results"]`, and a `partial` row triggers `partial_failure` under `--fail-on-partial`.

- [ ] **Step 1: Write the failing tests.** Every run sets `FISSION_BENCHMARK_NO_CACHE=1`. The shared folder holds `x86/typedb.so`, `win/fkb.exe` (from `tests/fixtures/`), `arm64/csel.so` (from `../fission-sleigh/fixtures/a64_csel_select.so`), `notes.txt`, `broken.so` (the first 64 bytes of `typedb.so`) and, on unix, a symlink to `x86/typedb.so`. Helpers: `run` spawns `CARGO_BIN_EXE_fission_cli`, `ok` asserts success, `row(out, rel)` reads that file's row from `summary.json`.

```rust
#[test]
fn each_output_equals_the_single_file_command() {
    let (folder, out) = (corpus(), TempDir::new().unwrap());
    ok(&run(&["decomp-dir", str(folder.path()), "-o", str(out.path())]));
    for rel in ["x86/typedb.so", "win/fkb.exe", "arm64/csel.so"] {
        let alone = out.path().join("alone.c");
        ok(&run(&["--no-db", "decomp", str(&folder.path().join(rel)), "--project", "-o", str(&alone)]));
        let batched = out.path().join("files").join(format!("{rel}.c"));
        assert_eq!(std::fs::read(batched).unwrap(), std::fs::read(&alone).unwrap(), "{rel}");
    }
}
```

Also:
- `json_output_equals_decomp_all_json` (both with `--no-stats`).
- `a_panic_becomes_that_files_error` (unit test of `guard_panic`).
- `skipped_and_failed_files_do_not_stop_the_rest`: exit 0; `notes.txt` and the link in `skipped`; `broken.so` is `failed` with a non-null `error`; three rows `ok` or `partial`.
- `out_inside_dir_is_refused`; `a_folder_with_no_program_succeeds`; `every_binary_failing_exits_nonzero`.
- `a_second_run_reuses_ok_results`: the output's mtime is unchanged; after appending a byte to the input it is rewritten; `--force` rewrites all.
- `contract_v1_counts_results_only`: `summary.total` is the number of rows; a folder of `broken.so` and `notes.txt` gives `all_items_failed`; one good and one broken with `--fail-on-partial` exits 4.
- `a_failing_journal_write_stops_the_run` (Linux): `journal.jsonl` is a symlink to `/dev/full`; non-zero exit, no `ok` line.

- [ ] **Step 2:** `cargo nextest run -p fission-cli decomp_dir_cli` fails on an unknown subcommand.
- [ ] **Step 3:** Implement the loop, rows, journal writes (`RunStart`, phase and function `Start`/`End` through a hooks implementation, `Result`, `RunEnd`) and registration.
- [ ] **Step 4:** `cargo nextest run -p fission-cli` passes, including `canonical_subcommands_match_the_parser`, `docs_command_drift_cli` and the capability tests.
- [ ] **Step 5: Commit** `cli: add decomp-dir`

---

### Task 6: Several binaries in flight

**Files:**
- Create: `oneshot/decomp_dir/scheduler.rs`
- Modify: `oneshot/decomp_dir/mod.rs`, `crates/fission-cli/Cargo.toml` (`rayon = "1.10"`), `crates/fission-decompiler/src/pipeline/rust_sleigh/arm_thumb_heuristic.rs` and its re-exports

**Interfaces (produces):**

```rust
pub(crate) const MAX_FILES_IN_FLIGHT: usize = 4;
pub(crate) fn schedule<W: Send, R: Send>(
    work: Vec<W>,
    gate: &Arc<RenderGate>,
    cap: usize,
    key: impl Fn(&W) -> String,            // the content hash
    stack_bytes: usize,
    run: impl Fn(&W) -> R + Send + Sync,
    tick: impl FnMut(),                    // called about every 200 ms
) -> Vec<R>;                               // in the order of `work`
pub fn forget_thumb_call_targets(binary_hash: &str); // fission-decompiler
```

A file starts when fewer than `cap` are running, no render is waiting on the gate, a permit is idle, and no running file has the same key. The same-key rule keeps identical files with different sidecar decisions out of each other's caches. Driver threads use `resolve_decomp_stack_size_bytes()`: the default 2 MB would overflow where the main thread does not. Work is ordered by size, largest first. The global Rayon pool is built with `jobs` threads before the first load. When a file finishes, call `forget_thumb_call_targets`.

- [ ] **Step 1: Write the failing tests**
  - `the_scheduler_never_exceeds_its_cap_or_runs_one_key_twice`: 20 works over 5 keys, `run` records the peak and the set of running keys.
  - `a_second_file_starts_while_the_first_has_not_rendered`: the first `run` blocks until the second has started.
  - `results_keep_the_order_of_the_work`.
  - In `fission-decompiler`: `forgotten_thumb_targets_are_gone` (record, forget, `known_direct_call_target_mode` is `None`).
  - In `decomp_dir_cli.rs`: `outputs_do_not_depend_on_jobs_or_neighbours`: the corpus plus `x86/copy.so`; `--jobs 1`, `--jobs 8`, and `--jobs 8` with `FISSION_DECOMP_DIR_TEST_ORDER=reverse` (read under `#[cfg(debug_assertions)]` only) give byte-identical `files/` trees, all equal to the single-file command.
- [ ] **Step 2:** `cargo nextest run -p fission-cli scheduler outputs_do_not_depend` and `cargo nextest run -p fission-decompiler forgotten` fail.
- [ ] **Step 3:** Implement and replace Task 5's loop with `schedule`.
- [ ] **Step 4:** Those pass, then `cargo nextest run -p fission-cli`. Run `outputs_do_not_depend_on_jobs_or_neighbours` 10 times; any difference is a shared-state bug to fix at its owner before going on.
- [ ] **Step 5: Commit** `cli: decompile several binaries at once in decomp-dir`

---

### Task 7: Find where it got stuck

**Files:**
- Create: `oneshot/decomp_dir/progress.rs`
- Modify: `oneshot/decomp_dir/mod.rs`, `interrupt.rs`, `docs/CLI.md`

**Interfaces:**
- Consumes: `History`, `schedule`, `DecompHooks::{includes, keeps_rows}`.
- Produces: `pub fn also_flag_on_terminate() -> io::Result<()>` in `interrupt.rs` (SIGTERM sets the flag given to `set_flag_on_interrupt`; no-op off unix); `fn progress_line(files_done: usize, files_total: usize, functions_done: u64, longest: Option<(&str, u64, &str, Duration)>) -> String`.

Behavior:
- **Probes come first, one at a time, gate of 1, journaled `solo: true`.** A function suspect: run its file with `includes` = that address only, `keeps_rows` false, output discarded. A phase suspect: run its file normally, alone.
- **Crashed units** are not run. A crashed phase makes the row `crashed`. A crashed function is left out through `includes`; the row is `partial` and lists it in `crashed_functions`. `reproduce` holds `fission_cli decomp <file> --project` and `fission_cli decomp <file> --addr 0x...` (the second may not reproduce: it builds fewer facts). Both rows carry `error`.
- **Ctrl-C or SIGTERM:** close the gate, print every unit in flight with its running time, append `RunEnd { Interrupted }`, exit 130.
- **Progress** every 10 s on stderr: `[files 3/214] [functions 1840] longest: lib/libx.so 0x4012a0 parse_header 94s`.
- **Test hooks**, compiled only under `#[cfg(debug_assertions)]`: `FISSION_DECOMP_DIR_TEST_ABORT=<rel>:<hex>` aborts right after that function's start record is written; `..._TEST_HANG` sleeps there.
- **Still running at the end:** abandoned functions whose threads have not exited fill `still_running` in the summary.

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn a_proven_crash_is_left_out_on_the_third_run() {
    let (folder, out) = (corpus(), TempDir::new().unwrap());
    let address = first_address(&folder.path().join("x86/typedb.so"));
    let go = || run_with_env(&["decomp-dir", str(folder.path()), "-o", str(out.path())],
        ("FISSION_DECOMP_DIR_TEST_ABORT", &format!("x86/typedb.so:{address}")));
    assert!(!go().status.success()); // dies
    assert!(!go().status.success()); // dies again, alone
    ok(&go());                       // finishes without it
    let row = row(out.path(), "x86/typedb.so");
    assert_eq!(row["status"], "partial");
    assert_eq!(row["crashed_functions"][0], address.as_str());
    assert!(row["reproduce"][0].as_str().unwrap().contains("fission_cli decomp"));
}
```

Also:
- `a_suspect_that_survives_alone_is_cleared`: write a journal with an unfinished non-solo start by hand, run once, the file is `ok`.
- `an_interrupt_condemns_nothing` (unix): start with `TEST_HANG`, wait for the start line in the journal, send SIGINT; exit 130, stderr names the file and address, and the next run without the variable is `ok`.
- `a_rebuilt_binary_forgets_crashes`: `replay` with another build hash returns nothing (unit test).
- `skip_leaves_a_file_out`: `--skip x86/typedb.so` lists it in `skipped`.
- `progress_line_names_the_longest_running`: the exact string above.

- [ ] **Step 2:** `cargo nextest run -p fission-cli crash suspect interrupt progress skip_leaves` fails.
- [ ] **Step 3:** Implement and document the recovery steps in `docs/CLI.md`.
- [ ] **Step 4:** `cargo nextest run -p fission-cli` passes.
- [ ] **Step 5: Commit** `cli: locate hangs and crashes in decomp-dir`

---

### Task 8: Measure again and report

**Files:**
- Modify: `docs/proposals/2026-12-28-decomp-dir.md` (`## Result`, status line)

- [ ] **Step 1:** On the same machine type with Task 1's folder, in one session, run Task 1's shell loop (base build) and `/usr/bin/time -v fission_cli decomp-dir <folder> -o <out>` (this branch), three times each with the cache off.
- [ ] **Step 2:** `diff -r` the C outputs against the loop outputs. Any difference stops the task.
- [ ] **Step 3:** Record wall, user+sys and max RSS beside the baseline. If wall time is not clearly lower, record where the cores idled (`--jobs` of 4, 8 and all) and say so; do not raise `MAX_FILES_IN_FLIGHT` without also raising the two 4-entry caches the spec names.
- [ ] **Step 4:** `cargo xtask preflight --fast`.
- [ ] **Step 5: Commit** `docs: record decomp-dir result`
