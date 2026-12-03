# The RE-friction loop

**The question:** where does `fission_cli` fail an agent that is actually trying
to reverse-engineer a binary? The loop answers it with evidence and turns each
answer into a gated, measurable fix:

1. **Test.** A low-cost agent tries to solve a crackme-style task with
   `fission_cli` as its only tool and files a report every time Fission was
   missing, wrong, slow, costly or confusing.
2. **Gate.** Every report carries two executable predicates. A machine replays
   them on one pinned build; only reports whose *probe* (the bad behaviour)
   passes and whose *acceptance* (the desired behaviour) fails survive.
3. **Cluster.** Survivors collapse deterministically into needs in
   [`re-needs/`](re-needs/README.md).
4. **Build** (phase 2). One need per session or PR; done means the acceptance
   flips from FAIL to PASS with every usual gate green.
5. **Verify.** Re-run the acceptance suite on merged `main`, close what
   flipped, and tell the next testers to attack what was fixed.

The design follows the RE-pipeline of Kuna (Noelo-Lab/kuna, read at `42d7de0`)
and is reimplemented here from that design, without its code. What Fission adds
is its verifier: where a report is about decompiled code being wrong, the
strongest predicate is a `fission_cli verify --tier ground-truth` verdict, which
compares the pseudocode with the machine code in the emulator. Kuna has no such
oracle; its "wrong" reports rest on text assertions. Each need records the
strongest evidence behind it (`verifier` > `emulator` > `static`).

Phase 1 (this document's scope) is run by hand, one round at a time. Nothing
schedules it, nothing loops, and every step that spends money needs an
explicit cap and `--confirm`.

## Layout

| Path | What |
|---|---|
| `scripts/repipe/repipe.py` | the CLI: `preflight`, `targets-check`, `round`, `gate`, `cluster`, `report`, `needs`, `brief` |
| `scripts/repipe/probe.py` | the predicate evaluator every other step reduces to |
| `scripts/repipe/gate.py`, `cluster.py`, `needs.py` | two-arm gate, deterministic clustering, need records |
| `scripts/repipe/arena.py`, `tester.py`, `grade.py` | containment, the tester runner, emulator grading |
| `scripts/repipe/tester_prompt.md`, `builder_prompt.md` | the two agent briefs |
| `scripts/repipe/targets/` | self-written C targets, their build script, pinned manifest, tasks and answer keys |
| `docs/re-needs/` | the durable backlog: one record per need, its probes, and every round's raw results |

All of it is standard-library Python. Tests:
`python3 -m unittest discover -s scripts/repipe -p 'test_*.py'` (run in CI's
Script Checks job).

## Targets

Thirteen programs written for this loop, not taken from any dataset. Round 1's
four: a license-key check (`serial_check`), a passphrase decrypted at run time
(`vault`), a framed protocol parser with a checksum and a command switch
(`frame_parser`), and a bytecode VM whose embedded program checks the input
(`tiny_vm`). Round 2 adds nine, each aimed at something real RE needs:

| Program | Exercises |
|---|---|
| `switch_router` | a 16-way dense `switch` lowered to a jump table, run over an accumulator |
| `dispatch_table` | a table of `{function pointer, constant}` records indexed by the input |
| `struct_union` | a `struct` overlaid on raw bytes through a `union`, validated by pointer: offsets, sizes, byte order |
| `float_gate` | `double` arithmetic, int/double conversions and tolerance compares (no libm) |
| `recursion` | three recursions (an iteration count, a bit count, gcd) that must agree |
| `strobf` | every string obfuscated (repeating XOR key, then a rolling subtract), plus a decoy that trips a trap |
| `crc_gate` | a CRC-8 whose table is generated at run time, over a salt plus the name |
| `state_machine` | a table-driven DFA with a side counter in the acceptance condition |
| `multi_fn` | `main` -> `check_credentials` -> `split`/`valid_user`/`parse_hex4`/`derive` -> `hash_user`/`stretch` -> `mix` -> `rotl16` |

Each has a task statement (`tasks.json`), an answer key with known-wrong inputs
(`answer.json`, written by `gen_data.py`, which also generates the embedded
tables) and is solved by static analysis plus Fission's emulator. Any input the
program accepts is a valid answer; the key's `accepts` entry is a witness.

### The build matrix

`scripts/repipe/targets/build.sh` cross-compiles with `zig cc` to stripped Linux
ELF and pins every sha256 in `manifest.json`:

- `<program>` (four entries): round 1's builds, x86-64, one optimization level
  each, byte-for-byte what they were. The needs in `docs/re-needs/` name them.
- `<program>.<opt>.<arch>` (78 entries): every program at `-O0`, `-O2` and `-Os`
  for `x86_64` and `aarch64` (Linux, glibc 2.28 ABI).

`build.sh --check` rebuilds all 82 and fails on any byte that differs. A probe
pointed at an entry whose sha256 no longer matches refuses to run. The matrix
flags add `-fno-sanitize=undefined` (zig turns UBSan on at `-O0`) and
`-Xclang -stack-protector -Xclang 0` (zig turns the stack protector on at `-O0`
and ignores `-fno-stack-protector`; on AArch64 the canary is read from
`__stack_chk_guard`, which the emulator does not provide, and every `-O0`
AArch64 program faulted 34 instructions in). The matrix varies optimization,
not those.

**Calibration.** `repipe.py targets-check` rebuilds, then runs every entry's
answer and every wrong input in the emulator: the right answer must be accepted
and each wrong input rejected, or the entry must be listed in
`targets/ungradeable.json` and still fail. The list is checked in both
directions, so an entry that starts to calibrate has to be taken off it.
Current result: 81 of 82 calibrate. The one that does not,
`crc_gate.O2.aarch64`, runs to a clean exit but the emulator rejects its right
answer: at `-O2` the
compiler vectorizes the CRC table fill into NEON code and the table stays zero
in the emulator, so it rejects the right answer. A round skips it unless given
`--include-ungradeable`.

Two emulator gaps surfaced while building the matrix and were routed around in
the targets, not fixed: `strchr` is an unimplemented HLE stub (it returns a
synthetic fallback, so a program using it is silently wrong in the emulator;
`multi_fn` scans for the colon by hand), and the AArch64 stack-protector canary
above. Both are Fission needs a tester that runs these programs may well report.

**ARMv7 is not in the matrix.** Grading is emulator-based, and `fission_cli
sandbox` refuses a 32-bit ELF (`Unsupported binary format for sandbox loader:
ELF32`); checked with `arm-linux-gnueabihf` builds of two programs. Adding
ARMv7 needs 32-bit ELF support in the sandbox loader first.

Adding a target: write the C file, add its name to `bases` in `build.sh`, its
data and answer key to `gen_data.py`, its task statement to `tasks.json`, then
run `build.sh` and `repipe.py targets-check`. External datasets need the user's
approval first.

## Containment

There is no `bwrap` on macOS, where this loop runs. Three layers replace it,
none of which relies on the prompt:

1. **The agent's tools.** A tester is `claude -p --restricted` with the arena as
   its working directory: file tools confined to the arena, Bash allowed only
   for `./fission`, writes only under `notes/`, no web tools, no MCP servers,
   `--permission-mode dontAsk` so anything else is denied rather than asked.
2. **The shim.** `./fission` in the arena accepts only allowlisted subcommands
   (no `debug`, which drives a native debugger, and no `patch`), refuses path
   arguments that resolve outside the arena, meters every call into
   `.meter/toolcalls.jsonl`, and runs the real `fission_cli` under
   `sandbox-exec` with no network, no writes outside the arena, no `exec` of
   anything except `fission_cli`, and no reads of `scripts/repipe/` or
   `docs/re-needs/`, where the sources and answer keys live.
3. **The targets.** They are Linux ELF files (x86-64 and AArch64); the macOS
   arm64 kernel cannot execute them: it runs Mach-O, not ELF, whatever the ISA,
   so an AArch64 Linux binary is no more runnable on an Apple Silicon host than
   an x86-64 one. `MatrixTests.test_no_target_can_run_natively_on_macos` checks
   every manifest entry's header (ELF magic, System V ABI byte, machine 62 or
   183) and that none carries a Mach-O, fat or PE magic; no Mach-O target may be
   added. "Never run a target natively" holds even if both layers above failed. Dynamic analysis runs in Fission's emulator (`sandbox`, `call`,
   `verify`), which interprets the target in-process, and grading does the same.

`arena.preflight` refuses a non-macOS host instead of running with less
containment than documented. A transcript tripwire also marks a tester
`contaminated` if any tool input mentions the sources or answer keys.

## Running a round

```bash
cargo build -p fission-cli --release
python3 scripts/repipe/repipe.py preflight
python3 scripts/repipe/repipe.py targets-check        # reproducible + every entry calibrated
python3 scripts/repipe/repipe.py round --round 1 --usd-per-tester 1.00
```

Without `--confirm`, `round` prints the plan -- the testers, model, auth mode,
the per-tester cap, the round total and the estimate -- and spends nothing. With
it, one tester per selected entry runs once (sequentially unless `--parallel N`;
N is 1 to 4 and anything else is refused), each capped by `--max-budget-usd` and
a wall-clock `--timeout`. The cap is hard-limited to USD 5 per tester in code.

Selection:

| Flag | Meaning |
|---|---|
| `--targets` | `all`, or a comma list of program names (`vault`) and/or matrix keys (`vault.O2.aarch64`). Default: round 1's four |
| `--variants` | `base` (round 1's builds, the default), `O0`, `O2`, `Os`, or `all` |
| `--arch` | `x86_64`, `aarch64` or `all`; default `x86_64` |
| `--include-ungradeable` | also select entries the emulator cannot grade |
| `--model` | default `haiku` |
| `--max-round-usd N` | a hard cap: the plan is refused if testers x `--usd-per-tester` exceeds it |

Then, on the same build:

```bash
python3 scripts/repipe/repipe.py gate    --round 1     # replay both arms
python3 scripts/repipe/repipe.py cluster --round 1     # admitted reports -> needs
python3 scripts/repipe/repipe.py report  --round 1     # rounds/001/README.md
```

Commit `docs/re-needs/` (records, probes, `rounds/<NNN>/`). Arenas and
transcripts stay in `~/.cache/fission-repipe` (`FISSION_REPIPE_STATE`) and are
not committed.

### Paying from an API key

`--auth login` (the default) is round 1's setup: the tester inherits HOME, so the
operator's `claude` login is used and the round is paid from that plan.

`--auth keychain` pays from a dedicated Anthropic API key and requires
`--max-round-usd`. Create the item yourself; this prompts for the value, which
never goes into a chat, a file or a shell history:

```bash
security add-generic-password -a "$USER" -s fission-repipe-anthropic -w
```

How the key is handled:

- `tester_env()` reads it with `security find-generic-password -s
  fission-repipe-anthropic -w` when a tester starts, and puts it as
  `ANTHROPIC_API_KEY` in that tester's subprocess environment only. The
  environment is built from scratch; the shim inside the arena builds its own
  and forwards nothing, so `fission_cli` never sees it either.
- The tester is run as `claude --bare`. Measured on `claude` 2.1.334 with no
  spend: under `--bare` Anthropic auth is strictly `ANTHROPIC_API_KEY`, and with
  the key unset the same command fails with "Not logged in" although the
  operator's login is present. A missing or wrong key can therefore never fall
  back to the login's bill. `--bare` also skips hooks, plugin sync, auto-memory
  and CLAUDE.md discovery, which a tester does not need.
- The key is not in the plan, `command_template`, `testers.json`, exception text
  or `stderr_tail`. Everything that can carry tool output is passed through
  `scrub()`, which removes the key and anything shaped like `sk-ant-...`, and the
  transcript is rewritten without it as defence in depth (`transcript_scrubbed`
  records that it had to be). `AuthTests.test_the_key_is_in_no_recorded_artifact`
  runs a fake `claude` that prints the key into its transcript and stderr and
  searches everything the run wrote.
- A dry run says `"auth": "keychain"` and whether the item exists
  (`keychain_item`, checked without reading the secret, so no prompt). With
  `--confirm`, a missing or empty item stops the round before any arena exists
  and prints the command above.
- Round-level spend is bounded by the caps, not the estimate: the plan is
  refused when testers x `--usd-per-tester` exceeds `--max-round-usd`.

### The report schema

A tester writes one `notes/obs-N.json` per report:

| Field | Meaning |
|---|---|
| `category` | `missing`, `wrong`, `slow`, `costly` (output too large to use) or `confusing` |
| `title`, `command`, `expectation`, `actual` | what happened, in the tester's words |
| `minutes_lost`, `hypothesis` | optional; the hypothesis is advisory and never binding |
| `probe` | predicate asserting the bad behaviour; must PASS today |
| `acceptance` | predicate asserting the desired behaviour; must FAIL today |

A predicate is a command (`cmd`, the argument list after `fission_cli`, with
the target written as `{{BIN}}`; optional `"contract": true` for
`--contract v1`) and a conjunction of clauses on exit status, JSON paths of
stdout (`[*]` maps over lists), stdout/stderr text, wall time or output size.
Each runs `repeat` times (default 2); repeats that disagree make it `flaky`,
which never counts as a pass. The full clause list is in `probe.py`'s docstring.

## The gate

| Verdict | Meaning |
|---|---|
| `admitted` | probe passes and acceptance fails: real and not already possible |
| `already-supported` | the acceptance already passes -- the tester was wrong |
| `not-reproducible` | the probe does not fire |
| `flaky` | repeats disagreed |
| `overspecified` | an assertion spells an auto-generated name (`uVar3`, `FUN_...`, `param_1`) |
| `unrunnable` | malformed, outside the allowlist, unknown target, or sha256 mismatch |
| `unprobeable` | no predicates; kept in the ledger, never built |

`already-supported` and `not-reproducible` are the gate working. A round in
which every report is admitted means the gate tested nothing. `overspecified`
comes from Kuna's measured failure: a probe that asserted
`secret_function(v2);` stopped matching when the fixed build printed the same
defect as `v3`, and the defect was reported fixed. A probe must assert the
property, never the spelling.

The gate refuses to run with uncommitted changes under `crates/` or in
`Cargo.lock` (`--allow-dirty` records it instead), and stores the git head and
the `fission_cli` sha256 with every verdict.

## Needs

`docs/re-needs/<need_id>.md` holds JSON-valued front matter (`status`,
`category`, `track`, `subcommand`, `evidence`, `instances`, `targets`,
`observations`, rounds, the gating build) and sections for the symptom, both
predicates, every instance and the advisory hypotheses. The predicates
themselves live in `docs/re-needs/probes/` so the builder, the verify step and
any later CI job run the exact bytes the gate ran.

The cluster key is `(category, subcommand, flag set, acceptance clause shape)`
with every literal elided, so the same gap reported against two targets is one
need; two reports that share a key but whose titles share no words are kept
apart. Re-clustering is idempotent and bumps an existing need's instances
across rounds.

Tracks: `tooling` (a missing or broken capability; output must not change),
`quality` (wrong pseudocode; the AGENTS.md Decompiler Quality Loop applies in
full), `perf` (`slow`/`costly`; before/after timing with a noise floor).

## Phase 2: one need per builder

```bash
python3 scripts/repipe/repipe.py brief --need <id>          # the builder's prompt
python3 scripts/repipe/repipe.py needs check --need <id>    # "flipped" == done
```

A builder gets one need, starts from `origin/main`, and is done when `needs
check` reports `"acceptance": "flipped"` on its release build with `cargo fmt`,
the touched crates' nextest suites and `cargo xtask preflight` green. It merges
through the existing rules: a PR, then
`gh pr merge <N> --merge --auto --match-head-commit <sha>` and the merge
queue's required checks. Changes that cross crate ownership, add a subsystem,
change an existing `--contract v1` payload or exceed roughly 400 lines stop at
a draft `[PROPOSAL]` PR for the user. `quality` needs additionally need the
measured evidence AGENTS.md requires; a flipped acceptance is necessary, not
sufficient.

## Verify

```bash
python3 scripts/repipe/repipe.py needs check            # every need, current build
python3 scripts/repipe/repipe.py needs check --write    # record transitions
```

On a fresh build of `main`: an open need whose acceptance passes and whose
probe no longer fires becomes `closed` (with the closing build recorded); a
closed need whose acceptance fails again becomes `regressed`. A need whose
acceptance passes while its probe still fires is reported as
`flipped-probe-still-fires` and left open for a person: one of its two
predicates is wrong. The next round's tester prompt lists the closed needs and
asks the testers to break them.

## Phase 3

Scheduling comes only after phases 1 and 2 have been shown to work, and only
with the user's agreement. Every tester run spends the user's usage.

## Round 1

Run 2026-12-02, recorded in [`re-needs/rounds/001/`](re-needs/rounds/001/README.md).

**Testers.** Four `haiku` testers, one per target, USD 1.00 cap each. All four
solved their task, and every answer was graded `emulator-accepts` with the
answer key's wrong inputs rejected by the same emulator. They spent **USD 0.084
in total** (USD 0.019–0.023 each, 14–33 turns, 4–5.5 minutes) and made 84
`fission_cli` calls. The transcript tripwire stayed clean. Each tester had one
or two tool calls denied, all ordinary shell habits: piping through
`grep`/`wc`, writing to `/tmp`, and one attempt to read a large tool output
that Claude Code had saved outside the arena. Solving is a secondary signal,
since these targets are small. The main output of a round is its gated reports.

**Gate.** 16 reports went in: 10 `admitted`, 5 `overspecified`, 1
`not-reproducible`, 0 `already-supported`. The 10 collapsed into 9 needs; the
two `sandbox --json` stderr-flood reports merged.

- The `not-reproducible` report claimed `list` omits `main`. In fact `list`
  shows the address and only the *name* is missing. A second tester's
  version of the same complaint, asserting the name, was admitted.
- Kuna's bar for a working gate is at least two `already-supported` rejections.
  Measured against that bar, this round **missed it**. The rejections came from
  `overspecified` and `not-reproducible` instead.

**Two gate rules were added after reading the admitted predicates.** The run
above is the re-gate under those rules, on the same `fission_cli` binary.

- Fission's address-derived global names (`tmp_1003a00`) were not in the
  auto-name list. A probe asserting one had been admitted. It is now
  `overspecified`.
- `serial_check`'s first report pairs a `decomp` spelling probe with a `verify`
  acceptance. On inspection, the verifier diverges for a *different* reason,
  the dropped call below. The gate now records `split_predicate` for any pair
  that runs different subcommands, and the need record warns the builder. This
  is Kuna's finding again: the symptom was real and the attached diagnosis was
  not.

**Checked by hand.** The strongest need is code loss in the decompiled
`main`, which drops the final `call puts`:

- In `vault`, the disassembly at `0x1001644` has the `call puts` and the
  pseudocode has no call.
- `verify --tier ground-truth` independently reports `serial_check`'s `main`
  as `diverged` with "machine call #0 at 0x100175d is missing from the tree".
  The prehir, HIR and emulator return values agree, so the divergence is the
  lost call alone.

This is the verifier giving evidence that a text assertion could not.

**Weak predicates that still got through** (left as filed, for the builder
to judge):

- The `disasm` truncation need's acceptance asks for more instructions by
  default, while the complaint is the missing truncation marker.
- The `sandbox` stdout need's acceptance asks for the decoded text in stdout.
- The mid-prologue `decomp` need is a downstream symptom of `list` reporting
  functions at interior addresses (`sleigh-scan-inferred`, size 0). The two
  reports that named that root cause were rejected for spelling the function
  as `sub_<addr>`. The tester prompt now shows how to assert on `[*].address`
  instead.

**Not built yet.** Phase 2 (builders) has not run. Every need is `open`.

## Round 2 plan

Not run; this is the dry run, and it spends nothing. Haiku across the whole
matrix, paid from the API key:

```bash
python3 scripts/repipe/repipe.py round --round 2 --usd-per-tester 0.10 --max-round-usd 8 \
  --targets all --variants O0,O2,Os --arch x86_64,aarch64 --model haiku --auth keychain --parallel 4
```

That selects 77 testers (13 programs x 3 levels x 2 ISAs, less the one entry the
emulator cannot grade). The worst case is the caps: 77 x USD 0.10 = USD 7.70.
The estimate is **USD 1.54**, which is round 1's measured cost (about USD 0.02
per haiku tester, USD 0.019-0.023 over four small x86-64 targets) times 77. The
new targets are harder and `-O0`/AArch64 code is longer, so expect it to run
above that; the USD 0.10 cap, 5x round 1's mean, is what bounds it. The same
solve-rate caveat as round 1 applies: the main output of a round is its gated
reports, and the first thing to look at is whether the harder targets and the
non-x86 rows produce reports that the gate admits.
