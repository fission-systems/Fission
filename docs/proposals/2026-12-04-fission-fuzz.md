# RFC: `fission-fuzz`, coverage-guided fuzzing inside the emulator

- **Status:** proposed (Phase 1). The MVP (Phase 2) is a separate PR.
- **Date:** 2026-12-04
- **Surface:** `fission_cli fuzz` (CLI JSON contract), behind the cargo feature `fuzz`.
- **Owner crate:** `crates/fission-fuzz` (new). It is dynamic-side only.

Every number below is labelled **MEASURED** (with the command that produced
it) or **ESTIMATED**. All measurements ran in a 4-core Linux cloud container,
not on the shared Mac. The build was `quick-release` unless the line says
`release`. The prototype the numbers come from is the Phase 2 PR.

**Not to be confused with `fuzz.yml`.** That workflow runs `cargo fuzz`
(libFuzzer) on Fission's own parsers (`crates/{fission-loader,fission-sleigh,
fission-decompiler}/fuzz/`) to find panics in Fission. `fission_cli fuzz`
fuzzes the *guest binary* inside the emulator. They share no code, and
neither replaces the other.

## 1. Why built in, and what it is not

Fuzzing needs per-execution access to emulator internals: restoring a
checkpoint in place, the block hook, comparison operands and the fault
record. A plugin sees none of these at the cost a hot loop allows.
`fission-fuzz` is therefore a workspace crate that drives
`fission-emulator` directly. Plugins come later, and only for data-shaped
extension points (§10).

Non-goals:

- **No host execution.** No guest byte runs natively: no fork server, no
  ptrace, no LD_PRELOAD harness. Every instruction runs in the emulator's
  interpreter (the JIT was removed in #1607).
- **No external fuzzers.** No LibAFL, libFuzzer, AFL or Unicorn, and no
  bindings. No new external dependencies: the crate uses `anyhow`, `serde`
  and `serde_json`, which the workspace already has.
- **No GUI or TUI.** The surface is one CLI command, its JSON report and an
  output directory.
- **No second execution engine.** Coverage, cmp-log and crash detection are
  observers and fields on the existing interpreter.
- **Wall-clock time never decides a result.** Timeouts are instruction
  budgets.

## 2. Harness model

Two harness kinds, both from one loaded image:

| Harness | Selected by | Input bound as | Ends when |
|---|---|---|---|
| Whole program | no `--addr` or `--name` | stdin (default), or the guest file `--file PATH` | the guest exits, faults, or spends its budget |
| One function | `--addr HEX` or `--name NAME` | a guest memory buffer; arguments from `--arg ptr\|len\|INT` (default `ptr len`) | the function returns to a sentinel address, faults, or spends its budget |

**Whole program.** The image is loaded the way `sandbox` loads it, with
`argv` from `--argv`. The Linux HLE runs an ELF from its entry point; the
Windows HLE runs a PE from its entry point, with `--argv` joined into the
command line.
The input is bound under HLE, not by patching the guest:

- **stdin:** the HLE's stdin buffer is seeded per execution, and host stdin is
  never read;
- **file:** the VFS `path_seeds` entry for the guest path is replaced per
  execution, so `open`/`read` of that path see the input;
- **argv:** fixed per run in the MVP. Fuzzing argv bytes is future work:
  argv lives on the initial stack, so it needs fixed-size placeholder slots
  written in place after restore.

`--snapshot-at ADDR` runs the program once to `ADDR` (for example, past
libc start-up) and checkpoints there.

**One function.** After the image is loaded, the harness maps an input
region. The page right after the input's last byte is left **unmapped**, so
a read one past the end faults (the guard-page trick). Each execution:

1. writes the input so that it ends at the guard page;
2. sets the integer arguments through the emulator's own calling-convention
   tables (`arch.cc`, `Emulator::set_call_frame`), with a return address
   that nothing maps;
3. runs to that sentinel.

The fuzzer hand-codes no ISA detail. Registers, argument slots, stack
alignment and the return-address convention come from cspec/SLEIGH-backed
`ArchInfo`, as in `fission_cli call`. `Harness::build` accepts any ELF
(Linux HLE) or PE (Windows HLE) whose architecture `ArchInfo` supports, and
refuses other formats. **Tested targets: ELF on x86-64, x86-32 and AArch64;
PE on x86-64 and x86-32.** Each is tested by a planted-bug fixture built
from the same source.

- AArch64 needed no harness code, only a fixture.
- x86-32 needed one fix: the function harness's return sentinel must fit
  the guest's pointer width (§12).
- PE needed the Windows image loader and one crash rule. The Windows HLE
  delivers no fault signals, so a fault that stops the run is a
  `memory_fault` crash (§12).

Other targets need a fixture of their own before being claimed (§11).

Typed arguments beyond integers (structs, a second buffer, a length that
must match a field) are a harness description: future work, and a plugin
point (§10).

## 3. Snapshot unit and restore cost

**Unit: the existing `ConcolicPathState`** (`fission-emulator`
`sym/state.rs`). It is not a new checkpoint type and not a `fission-ttd`
checkpoint. `ConcolicPathState` is already the emulator's whole-run
checkpoint: the `MachineState` (memory, page map, registers), the VFS, the
signal state, the heap cursor, the exit status and the OS task scheduler.
Concolic exploration already relies on it. A TTD checkpoint records a
trace for replay; a fuzzer needs a fast, repeated rewind, and keeps no
trace.

Memory is already copy-on-write: `MachineState` holds an `im::HashMap` of
`Arc`'d 4 KiB pages. Capturing a checkpoint is O(pages touched), and
restoring is a clone of the persistent map. What it lacked for fuzzing, and
Phase 2 adds:

1. **`ConcolicPathState::restore_keeping_translations`.** `restore()`
   flushes the decoded-block cache, so every execution re-decoded and
   re-lifted every block. The new restore keeps a block unless:
   - its page was written after it was decoded, by the existing
     self-modifying-code tracking (`BlockCache::note_exec_write`); or
   - its page was first decoded after the checkpoint and is not executable
     in the restored image (`BlockCache::drop_blocks_for_restore`).
2. **`MachineState::restore_from` and `SimVFS::restore_from`.** These restore
   into the existing buffers instead of reallocating:
   - the 32 KiB register file is copied in place;
   - the unique (temporary) space is kept, since a temporary never outlives
     an instruction;
   - `restore_from` destructures its source in full, so a field added to
     `MachineState` does not compile until it says how it is restored.

**MEASURED restore cost** (`cargo run --profile quick-release -p fission-fuzz
--example exec_cost -- 20000`, 3 runs). The fixture runs the whole program
(`planted_x64.elf`, 4-byte stdin) between restores; only the restore is
timed:

| Restore | ns per restore | ns per run after it |
|---|---|---|
| `restore()` (flushes the block cache) | 30,935 – 33,925 | 232,075 – 247,321 |
| `restore_keeping_translations()` | 6,333 – 6,669 | 23,169 – 24,311 |

Keeping translations makes the restore about 5x cheaper and the run after it
about 10x cheaper, because the run no longer re-lifts its blocks.

Known remaining costs (ESTIMATED: read off callgrind profiles taken during
development, with no profile data attached; not yet separated in a timed
run):

- the 32 KiB register-file copy;
- the Linux task scheduler capturing a thread context on the exit path.

## 4. Coverage

**Block-edge coverage from the decoded-block cache.** The emulator already
calls `Observer::on_block(pc)` on entry to every translation block when an
observer asks for blocks (`ObserveMask::block`). It decides this per block
at decode time, so a run without the observer pays nothing. `EdgeObserver`
hashes edges AFL-style into a 64 Ki map:

- `map[(h(cur) ^ prev) & mask]`, with `prev = h(cur) >> 1`;
- 8 hit-count buckets;
- a touched-index list, so clearing and classifying a run costs what the run
  touched, not the map size.

A translation block is at most 8 instructions and also ends at a branch.
So a block boundary is not always a CFG edge, but it is always a
deterministic function of the path, which is what feedback needs.

**MEASURED hook cost** (`exec_cost -- 20000`, 3 runs, per execution):

| Case | No observer | Edge coverage |
|---|---|---|
| `parse`, 4-byte input, 8 guest insns | 3.92 – 4.18 µs | 3.98 – 5.06 µs |
| `checksum`, 1 KiB input, 6,151 guest insns | 562 – 571 µs | 576 – 611 µs |
| whole program, 4-byte stdin, 26 guest insns | 36.5 – 38.6 µs | 35.2 – 36.0 µs |

On the 6,151-instruction loop that is about 2–7% (per run: +2.4%, +4.7%,
+6.9%). On the short runs the difference is inside run-to-run noise.

On the long loop the interpreter costs about 92 ns per guest instruction;
that, not coverage, bounds execs/s on long runs. Short runs are dominated by
fixed per-execution cost (restore, input write, HLE exit path): about 500 ns
per instruction for `parse` and 1.4 µs for the whole program.

**Cmp-log, optional, on by default.** A new `ObserveMask::cmp` and
`Observer::on_cmp(pc, size, a, b)` report the operands of integer comparison
p-code ops (`INT_EQUAL`, `INT_NOTEQUAL`, `INT_[S]LESS[EQUAL]`,
`INT_SBORROW`; width ≤ 8 bytes). Notes:

- **Placement.** The hook runs before the interpreter's dead-op skip. An x86
  `CMP` defines its flags through ops (the `INT_LESS` behind CF, for example)
  whose results the next branch often never reads, and those ops would
  otherwise be skipped.
- **Read at run time.** The interpreter reads the hook as it runs, not at
  block decode. Turning it on or off leaves decoded blocks valid, so a
  cmp-only mask change no longer flushes the cache (`recompute_observe_mask`).
- **Registered per run.** The observer is registered only for a cmp-log run
  and then removed (`Emulator::remove_observers`). An idle one cost 30–40% on
  the compare-heavy loop (**MEASURED**: `checksum` 799 – 818 µs with an
  idle cmp-log observer, against 576 – 611 µs without).

## 5. Mutation

- **Byte-level havoc.** A stack of 2, 4, 8 or 16 mutations from 13 kinds: bit flip;
  interesting 8/16/32-bit values; ±35 arithmetic; random byte; delete;
  insert; overwrite-with-copy; dictionary insert and overwrite; splice with
  another corpus entry. A uniform corpus parent is picked per execution.
- **Dictionary.** `--dict FILE`, plus an automatic dictionary of comparison
  operands seen by cmp-log (capped at 256 tokens).
- **Cmp-log input-to-state ("Redqueen-lite").** Run once on every input
  admitted to the corpus, bounded by `cmplog_execs` (256) per input and by
  the remaining budget. For each comparison `(a, b)` it records, wherever
  `a`'s bytes appear in the input (little and big endian, at most 8
  positions) it tries `b`, and vice versa. Candidates that reach new
  coverage are admitted and get their own cmp-log pass.
- **Solver: later, bounded, concolic only.** `fission-solver` is not in the
  MVP. The plan is to use it only on stuck branches: branches seen with only
  one outcome over the last N executions. It would solve the path
  constraint the existing concolic machinery (`sym/`) already collects, for
  the other side, under a fixed per-query conflict budget and a fixed
  per-campaign query count. A solver result is an input to try, never a
  finding. The cmp-log stage already covers the cheap case: direct
  comparisons against values the input carries.

## 6. Crash oracle

A finding is a guest fault, classified from emulator state, never from host
signals:

| `kind` | Emulator evidence |
|---|---|
| `memory_fault` | The Linux HLE delivered SIGSEGV/SIGBUS. Under the Windows HLE, which models no SEH dispatch, it is a fault that stopped the run, as an unhandled access violation ends the process. `last_fault` has the faulting PC, address, access (read/write/execute) and whether the page was mapped. |
| `abort` | SIGABRT: libc `abort`, `assert` failures and stack-protector failures, which raise it through `tkill`/`tgkill`. |
| `fatal_signal` | Any other signal that killed the guest. |
| `undecodable_instruction` | The run stopped on bytes SLEIGH cannot decode (`metrics.decode_errors` rose). |

Not findings:

- `timeout` (instruction budget spent), which is counted;
- `emulator_stop` (an HLE-unsupported syscall or an internal limit), which
  is counted with its reason. It says the emulator could not continue, not
  that the guest is wrong. A run that called a function the HLE does not
  model is one too, whatever it did next: the HLE answered the call with a
  synthetic 0, and a crash or hang after that may be the answer's doing
  (MEASURED on a fixture: a store through the 0 was a reproduced
  `memory_fault` before this rule).

Crashes are deduplicated by `(kind, pc)`. For each new one the report
records:

- the input;
- the minimized input, plus whether the minimized input **reproduces** the
  same `(kind, pc)` on replay;
- the fault record;
- the last 64 block-entry PCs;
- general registers and 16 stack words at the fault.

**Minimization** is deterministic and budget-bounded (`--minimize-execs`):

1. delete chunks, halving the chunk size down to 1 byte;
2. then replace bytes with zero;

keeping every step that still crashes with the same signature.

## 7. Timeouts and determinism

- **Timeouts.** A timeout is `--max-inst` guest instructions per execution.
  The emulator counts instructions it retires; wall-clock time is reported
  in `timing` and decides nothing.
- **Randomness.** One seeded xoshiro256\*\* (seeded by SplitMix64, Lemire
  bounded draws) makes every random choice.
- **Determinism.** Same binary, same flags and same `--seed` give the same
  corpus, the same crashes and the same minimized inputs: every report
  field but `timing`. A test (§12) checks this by comparing two runs'
  reports and corpus directories byte for byte.

## 8. Outputs

The JSON report is the payload of `fission_cli fuzz --json`, and of the
`--contract v1` envelope's `data`. Its schema is `fission.fuzz.v1`:

- `binary`, `harness`, `seed`, `feedback`, `cmplog`, `budget`;
- `execs`, `cmplog_execs`, `instructions`;
- `coverage` (`edges`, `map_size`);
- `corpus` (`entries`, `dir`);
- `crashes[]`;
- `timeouts`, `emulator_stops`, `first_crash_at_exec`;
- `timing` (`wall_seconds`, `execs_per_second`), measured and never compared.

With `--out DIR`:

- `DIR/corpus/<fnv1a-64 hex>`: every corpus entry;
- `DIR/crashes/<id>.input` and `.min`: each crash, as found and minimized;
- `DIR/report.json`.

A crash id is `crash-<n>-<kind>-<pc>`.

## 9. Boundaries

- **Dependencies.** `fission-fuzz` depends on `fission-emulator`,
  `fission-loader` and `fission-sleigh`. `fission-solver` and `fission-ttd`
  are allowed but not yet used. It must never depend on the decompiler or
  static side.
- **Artifacts only.** The static side reaches the fuzzer only through
  artifacts: a dictionary file, a seed corpus directory, an address or name
  on the command line, the report.
- **No check script on main.** The task named
  `scripts/check_no_fission_analysis_dependency.sh`; **it does not exist on
  `main`**. Phase 2 adds the check as a test instead:
  `crates/fission-fuzz/tests/integration/invariants/dependency_boundary.rs`. It reads the workspace
  manifests (normal and build path dependencies; dev-dependencies excluded)
  and fails if:
  - fission-fuzz names a direct dependency outside the allowlist;
  - any decompiler-side crate is reachable: `fission-pcode`,
    `fission-decompiler`, `fission-midend-{prehir,normalize,structuring}`,
    `fission-dir`, `fission-cli`, `fission-causal` or `fission-quotient`;
    since the leak below was removed, also `fission-static`,
    `fission-midend-core` or `fission-analysis-db`.

  It runs in the normal test lane whenever fission-fuzz or any of its
  dependencies change (CI selects reverse dependencies).
- **A leak that already exists.** `fission-emulator` depends on
  `fission-static` for one function, `decode_context_for_address` (the
  ARM/Thumb decode context of an address, `core.rs`, `Emulator::new`). That
  dependency pulls `fission-static`, `fission-cspec`, `fission-midend-core`
  and `fission-analysis-db` into everything that depends on the emulator,
  `fission-fuzz` included. The boundary test recorded these four as a
  ratchet. **Removed after the MVP:** the image facts the rule reads (Thumb
  image, Cortex-M vector table, known Thumb functions) moved to
  `fission-loader` (`LoadedBinary::decodes_in_low_bit_mode`), which the
  emulator applies directly. `fission-static` keeps
  `decode_context_for_address` as the static side's composition of that fact
  with the frontend's context override. The emulator no longer depends on
  `fission-static`.
- **Feature gate.** `fission_cli fuzz` is behind the non-default cargo
  feature `fuzz`, and the subcommand always parses. A build without the
  feature answers "Fuzzing support is not compiled into this build", as the
  debugger did before it became default. `schema --capabilities` lists the
  gate. Binary size, on and off, is in §12.

## 10. Plugin points (later)

Plugins come through `fission-plugin`, are data-shaped, and stay off the
per-execution hot path. (Update 2026-12-08: the in-tree `fission-plugin` crate
was removed after `v1.0.0`; a plugin point would now go through
[fission-plugin-api](https://github.com/fission-systems/fission-plugin-api),
the out-of-process extension protocol over the CLI contract.)

- **Custom mutators.** A plugin returns a batch of candidate inputs for a
  given corpus entry. The engine calls it once per scheduling round, not per
  execution, and the candidates run like any other input.
- **Harness descriptions.** A declarative file naming the target function,
  typed arguments (buffers, lengths tied to buffers, constants, struct
  layouts), a snapshot point and the input binding. It is data only; the
  built-in harness interprets it.
- **Crash oracles.** A plugin can promote an ordinary end to a finding by
  inspecting the end-of-run record: return value, exit code, written bytes,
  stdout. Example: "returned −1 on a valid input". It runs once per
  execution end, on a copied record, never inside the run.

## 11. Phasing

1. **This RFC.**
2. **MVP** (separate PR): x86-64 ELF, function and whole-program harnesses,
   checkpoint restore, edge coverage, havoc and dictionary, cmp-log, crash
   classification, minimization, JSON report, `fission_cli fuzz` behind
   `fuzz`. Tests:
   - the planted bug is found within a fixed seed and execution budget,
     through both harnesses;
   - the same seed gives the same corpus and crashes;
   - without coverage feedback the same budget finds nothing (this fails if
     feedback is disabled);
   - the emulator pieces each have a test that fails without them.
3. **Next.**
   - AArch64 ELF behind a planted-bug fixture built from source (done:
     `planted_aarch64.elf`, §12);
   - x86-32 ELF behind a planted-bug fixture (done: `planted_x86_32.elf`,
     §12);
   - PE behind planted-bug fixtures built from source (done:
     `planted_x64.exe`, `planted_x86_32.exe`, §12);
   - on PE, a `CreateFile`/`ReadFile` model that reads `--file` (done:
     `planted_file_x64.exe`, `tests/integration/pe_file.rs`);
   - on PE, a Windows HLE that dispatches faults to SEH handlers;
   - argv placeholders;
   - a harder fixture (a checksum-gated or word-compared magic) to evaluate
     mutation apart from cmp-log;
   - the bounded solver stage;
   - deciding whether `fuzz` joins the default features.

## 12. Measurement plan and Phase 2 measurements

The plan:

- **Execs/s** on the small checked-in fixtures.
- **Time to first crash**, in executions (not seconds), on a planted-bug
  fixture built from source in the repo (`crates/fission-fuzz/fixtures/src/
  planted.c`, rebuilt by `build.sh`). The fixture hides a store to an
  unmapped address behind a four-byte magic (`F Z ! 0x7f`) checked one byte
  at a time.
- **An honest baseline:** the same harness and budget with feedback off, and
  uniform random inputs.
- **No comparison with external fuzzers.**

**MEASURED time to first crash** (`fission_cli fuzz planted_x64.elf ...
--execs N --max-inst 10000 --max-len 64 --stop-on-crash --json`; seeds 0–19;
values are `found_at_exec`):

| Harness | Mode | Budget | Seeds that found it | Executions to the crash |
|---|---|---|---|---|
| function (`--name parse`) | coverage + cmp-log | 20,000 | 20/20 | 166 on every seed |
| whole program (`--stdin`) | coverage + cmp-log | 20,000 | 20/20 | 212 on every seed |
| function | coverage, `--no-cmplog` | 20,000 | 3/20 | 16,457; 16,994; 18,158 |
| whole program | coverage, `--no-cmplog` | 20,000 | 3/20 | 16,457; 16,994; 18,158 |
| both | seeds only or uniform random | 20,000 | 0/20 | — |
| function | coverage, `--no-cmplog` | 200,000 | 20/20 | median 33,074, mean ≈40,000 (16,457 – 81,837) |
| function | seeds only (`--feedback none`), with or without cmp-log | 200,000 | 0/20 | — |
| function | uniform random (`--feedback random`) | 200,000 | 0/20 | — |

The same execution count on every seed is most likely because, from the
16-byte zero seed input, the cmp-log chain reads each magic byte off its
comparison without drawing on the random generator (an inference from the
identical counts; not separately measured). So this fixture measures the
cmp-log stage and the coverage feedback that admits each step of it. It
does not measure havoc. On the function harness, coverage alone gets through
by havoc in tens of thousands of executions; the 200,000 baselines were run
on the function harness only. Without coverage feedback nothing is admitted, and
a uniform random input matches the magic with probability 2^-32 per try
(ESTIMATED: about 4.3 × 10^9 executions expected).

**MEASURED execs/s** (quick-release, from `exec_cost`): `parse`
239,000 – 255,000/s; whole program with 4-byte stdin 25,900 – 27,400/s.
During development the same `exec_cost` whole-program case measured about
208 µs per exec. That was before linear register-name scans on the exit path
were replaced with a direct lookup (`Emulator::register_location`); it is a
single development run and is not repeated here.

**MEASURED, `release` profile (fat LTO, stripped), whole engine** (mutation,
coverage, corpus; `fission_cli fuzz planted_x64.elf {--name parse|--stdin}
--seed 1 --execs 200000 --max-inst 10000 --max-len 64 --no-cmplog --json`,
`timing.execs_per_second`, 3 runs):

- function harness: 255,600 – 270,100 execs/s;
- whole program: 46,000 – 48,600 execs/s.

**AArch64, MEASURED.** `planted_aarch64.elf` is the same `planted.c`,
built by clang 18 and LLD 18 (`--target=aarch64-linux-gnu`, same flags;
`build.sh`). The acceptance tests in `tests/integration/planted.rs` run on both
fixtures. Time to first crash, with the same command and seeds 0–19 as the
x86-64 table:

| Harness | Mode | Budget | Seeds that found it | Executions to the crash |
|---|---|---|---|---|
| function (`--name parse`) | coverage + cmp-log | 20,000 | 20/20 | 131 on every seed |
| whole program (`--stdin`) | coverage + cmp-log | 20,000 | 20/20 | 774 on every seed |
| function | coverage, `--no-cmplog` | 20,000 | 3/20 | 16,457; 16,994; 18,158 |
| whole program | coverage, `--no-cmplog` | 20,000 | 2/20 | 11,703; 17,459 |
| both | seeds only or uniform random | 20,000 | 0/20 | — |

Execs/s, quick-release, `--seed 1 --execs 20000 --max-inst 10000 --max-len
64 --json`, 3 runs each, same 4-core container for both ISAs:

| Fixture | function harness | whole program |
|---|---|---|
| `planted_x64.elf` | 233,000 – 239,500 | 37,200 – 41,800 |
| `planted_aarch64.elf` | 298,700 – 316,300 | 10,500 – 11,100 |

The AArch64 whole program is slower because it runs more guest code, not
because of the harness. With `--feedback none --no-cmplog` it retires 118
instructions per execution against 26 on x86-64 (MEASURED, `instructions /
execs`). gcc drops the `checksum` call in `_start`, whose result is masked
with `& 0`; clang keeps it, and that loop runs over the bytes read (seen in
the disassembly).

**x86-32, MEASURED.** `planted_x86_32.elf` is the same `planted.c`, built
by the same gcc with `-m32` (`build.sh`). `parse` is cdecl, so both of its
arguments are on the stack: this fixture also tests stack-argument
placement. Writing it found a harness bug. The first return-sentinel
candidate, `0x7FF0_F155_0000`, does not fit a 4-byte pointer. Written
truncated to `0xF155_0000`, it sent `parse` back to an address the harness
was not waiting at. Every execution ended as an `undecodable_instruction`
crash at `0xf1550000`. The harness now skips candidates wider than the
guest's pointer. `Emulator::set_call_frame` now refuses a return address
that does not fit, instead of truncating it.

Same command and seeds as the tables above:

| Harness | Mode | Budget | Seeds that found it | Executions to the crash |
|---|---|---|---|---|
| function (`--name parse`) | coverage + cmp-log | 20,000 | 20/20 | 144 on every seed |
| whole program (`--stdin`) | coverage + cmp-log | 20,000 | 20/20 | 192 on every seed |
| function | coverage, `--no-cmplog` | 20,000 | 3/20 | 16,457; 16,994; 18,158 |
| whole program | coverage, `--no-cmplog` | 20,000 | 3/20 | 16,457; 16,994; 18,158 |
| both | seeds only or uniform random | 20,000 | 0/20 | — |

Execs/s, same command and machine as the AArch64 table, 3 runs: function
harness 234,600 – 236,600; whole program 39,100 – 42,700. With `--feedback
none --no-cmplog` the whole program retires 24 instructions per execution.
As on x86-64, gcc drops the `checksum` call.

**PE, MEASURED.** `planted_x64.exe` and `planted_x86_32.exe` are the same
`planted.c`, built by clang 18 and lld-link for `{x86_64,i686}-pc-windows-msvc`
with no CRT (`build.sh`). Their only imports are `GetStdHandle`, `ReadFile`
and `ExitProcess` from kernel32, linked through import libraries that
llvm-dlltool makes from `.def` files in the repo. Both rebuild
byte-for-byte. There is no symbol table, so `--addr` names `parse`.

Two harness changes:

- `Harness::build` loads a PE with the Windows HLE.
- A fault that stops the run with `last_fault` set is a `memory_fault`
  crash. Without that rule the planted fault was an emulator stop, and the
  guided run found nothing in 20,001 executions (MEASURED: the acceptance
  test with the rule disabled).

Same command and seeds as the tables above:

| Fixture | Harness | coverage + cmp-log | coverage, `--no-cmplog` | seeds only / random |
|---|---|---|---|---|
| `planted_x64.exe` | function (`--addr 0x140001000`) | 20/20, 166 every seed | 3/20 (16,457; 16,994; 18,158) | 0/20 |
| `planted_x64.exe` | whole program (`--stdin`) | 20/20, 774 every seed | 2/20 (11,703; 17,459) | 0/20 |
| `planted_x86_32.exe` | function (`--addr 0x401000`) | 20/20, 136 every seed | 3/20 (16,457; 16,994; 18,158) | 0/20 |
| `planted_x86_32.exe` | whole program (`--stdin`) | 20/20, 774 every seed | 0/20 | 0/20 |

Execs/s, same machine as the AArch64 table, 3 runs each:

| Fixture | function harness | whole program |
|---|---|---|
| `planted_x64.exe` | 279,400 – 280,400 | 23,000 – 25,300 |
| `planted_x86_32.exe` | 265,200 – 271,700 | 18,500 – 29,200 |

The whole-program runs retire 155 (x64) and 176 (x86-32) instructions per
execution with `--feedback none --no-cmplog`. Like the AArch64 build, clang
keeps the `checksum` call.

**PE file input, MEASURED.** `planted_file_x64.exe` is `planted.c` built
with `FISSION_FUZZ_INPUT_FILE` set to `input.bin`: it opens that file with
`CreateFileA` and reads it with `ReadFile`, and the planted store is at the
same address as in `planted_x64.exe`. With `--file input.bin` and the same
command and seeds it finds the planted store on 20/20 seeds at exec 774,
the same as `planted_x64.exe` on `--stdin`, with no emulator stops.
`tests/integration/pe_file.rs` checks that, and that the same budget on stdin or another
file name finds nothing.

**Word compares and a checksum, MEASURED.** `planted.c` checks its magic
one byte at a time, so coverage alone can climb it by havoc (the
`--no-cmplog` rows above). `gated.c` removes that ladder. It builds into
`gated_x64.elf` (gcc) and `gated_aarch64.elf` (clang), and `parse` has three
gates:

1. a 32-bit magic at bytes 0..4, one compare;
2. a second 32-bit magic at bytes 8..12, one compare;
3. at bytes 4..8, a checksum of bytes 8 to the end of the input (`sum * 31 +
   byte`), also one compare.

The disassembly shows each gate as a single word compare: `cmpl $imm,(%rdi)`,
`cmpl $imm,8(%rdi)` and `cmp 4(%rdi),%eax` on x86-64; `ldr w8` then `cmp` on
AArch64. No partial match opens an edge. The checksum's expected value is
computed, not a constant, and any change to the body breaks it again.

Same command as the tables above (`--execs N --max-inst 10000 --max-len 64
--stop-on-crash --json`, seeds 0–19), on the function harness (`--name
parse`) and the whole program (`--stdin`):

| Fixture | Mode | Budget | Function harness | Whole program |
|---|---|---|---|---|
| `gated_x64.elf` | coverage + cmp-log | 20,000 | 20/20, 243 every seed | 20/20, 277 every seed |
| `gated_aarch64.elf` | coverage + cmp-log | 20,000 | 20/20, 94 every seed | 20/20, 120 every seed |
| both | coverage, `--no-cmplog` | 20,000 | 0/20 (4 edges) | 0/20 (8 edges) |
| both | coverage, `--no-cmplog` | 200,000 | 0/20 (4 edges) | not run |
| both | seeds only (`--feedback none`), cmp-log on | 200,000 | 0/20 (6 edges) | not run |
| both | uniform random | 200,000 | 0/20 (4 edges) | not run |

So:

- On word-wide compares, havoc with coverage feedback made no progress at
  all: 200,000 executions never got past the first gate.
- The input-to-state stage reads all three values off the recorded
  comparisons, the computed checksum included.
- The stage needs coverage feedback to chain: with feedback off, it runs on
  the seeds only, and the input that passes the first word is never admitted
  for it to read the second off.
- With the stage limited to one-byte operands, the fuzzer no longer gets
  through; this was the acceptance test's negative control.

Minimization does not reach the 12-byte minimum here. The checksum ties
bytes 4..8 to the body's length, so no single deletion keeps the input
crashing. Minimization stopped at 16 bytes: `BUG!` followed by four zero
bytes, with the checksum of that body. The acceptance tests
(`tests/integration/gated.rs`) therefore check the minimized input against all three
gates rather than against one byte string.

**MEASURED binary size** (`cargo build -p fission-cli --release --locked`,
with and without `--features fuzz`, same tree):

| Build | `fission_cli` bytes |
|---|---|
| default features | 39,724,056 |
| `--features fuzz` | 39,961,688 (+237,632, +0.60%) |

## 13. Risks and open questions

- **A crash is an emulator-semantics finding.** The crash comes from the
  emulator's model of the guest: SLEIGH semantics plus the Linux or
  Windows HLE.
  Fission's emulator is the accepted execution oracle (AGENTS.md;
  ADR 0018/0021), and the host never runs the guest. Upstream SLEIGH specs
  and HLE models can still be wrong. Before calling a finding a bug in the
  target, check the faulting instruction's raw p-code against the
  architecture manual, and any syscall on the path against the HLE's model.
  `verify` and `call` remain the tools for decompiler correctness; `fuzz`
  does not feed them.
- **Run-time resources.** The fuzzer lifts with the `.sla` compiled from the
  spec source (`crates/fission-sleigh/specs/`, embedded in the binary),
  resolved through `PathConfig` (`--resource-root`). It adds no resource
  paths. Its test fixtures `planted_x64.elf` (9 KiB), `planted_x86_32.elf`
  (8.6 KiB), `planted_aarch64.elf` (1.4 KiB), `planted_x64.exe` (2.5 KiB) and
  `planted_x86_32.exe` (3 KiB), `gated_x64.elf` (9 KiB) and
  `gated_aarch64.elf` (1.4 KiB) are checked-in binaries, rebuilt from
  `testdata/src/planted.c` and `gated.c` (with `sys.h`) by `build.sh`.

- **Translation blocks vs CFG edges.** Block boundaries split basic blocks
  every 8 instructions. That adds edges; that it never loses path
  information is ESTIMATED (an edge between split halves is fixed by the
  block, so it should add no distinguishing power, but this is untested). If map pressure shows up on large targets, key edges on
  branch-target blocks only.
- **HLE coverage of real programs.** A whole-program harness stops at the
  first syscall or call the HLE does not model (`emulator_stop`, counted and
  never a finding). The report's stop count, with the reason, makes that
  visible. MEASURED on 42 programs from a Linux distribution, 2,000 execs
  each:
  - 25 busybox applets and a Go program, all static, ran with no stops.
  - Every dynamically linked glibc tool (16) stopped at startup, before
    reading input.
    - 15 stopped on a libc data object (`program_invocation_name`, `stderr`,
      `stdout`, `optind`). Until the emulator stopped there, these were false
      `memory_fault` crashes.
    - 1 stopped on unmodelled calls; it was a timeout before this rule.
- **Default feature.** Decided: `fuzz` is a default feature of
  `fission-cli`. The owner accepted the measured +0.60% binary size (§12).
  `--no-default-features` still builds without it, and CI checks that
  build.
