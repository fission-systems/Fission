# An independent lift check for the instructions `verify` is gated on

Status: proposal, 2026-12-08. Needs the owner's decision (section 11).
Stage 1 is prototyped in this PR as test code; stages 2 and 3 are designs
only.

## 1. The problem

`fission_cli verify` compares Fission against Fission. Every lane in
[the oracle dependency matrix](../VERIFY_ORACLE_CALIBRATION.md) except
`native_replay_fixture` starts from the same SLEIGH lift:

- `ground_truth_emulator` runs the lifted p-code in `fission-emulator` and
  compares it with the printed HIR, which was built from the same p-code;
- `concrete_prehir_hir` and `symbolic_prehir_hir` compare two trees built
  from that p-code.

A wrong SLEIGH semantic therefore produces the same wrong value on both sides
of every comparison, and `verify` reports Equivalent. This is not
hypothetical: the AArch64 FCVT{A,M,N,P} and FRINT bodies were wrong upstream
(#834, #838, ADR 0017), and neither Ghidra nor `verify` could see it.

**An external SMT solver does not close this gap.** The `symbolic` tier's
queries are built from PreHIR/HIR, which come from the lifted p-code; z3 in
`tests/differential_z3.rs` (and the SMT-LIB export) checks that
`fission-solver` answers those queries correctly. A correct solver answering
a question about the wrong p-code gives a correct answer about the wrong
program. Only an engine whose instruction semantics were not written from
SLEIGH can disagree with the lift.

## 2. What already exists

- **`native_differential`** (`crates/fission-emulator/tests/native_differential/`,
  ADR 0017 §2.1): single instructions run on the host CPU and in Fission's
  lift + interpreter from the same random state; every GPR, flag, vector
  register and a 16 KiB buffer are compared; undefined results are masked per
  instruction with the manual section cited; a baseline gates new
  divergences. Cases come from curated instructions, one encoding per SLEIGH
  constructor (directed search), and random byte strings. It runs on x86-64
  Linux and AArch64 Linux/macOS in CI.
- **`native_replay_fixture`** (`scripts/test/replay_fixture.py`,
  [VERIFY_REPLAY.md](../VERIFY_REPLAY.md)): a few fixed fixture functions run
  natively, in the emulator and as HIR, with a calibration matrix
  (`--calibrate`).

The gap is the link between them. `verify` gates on the functions in
`.github/verify-gate/manifest.txt`; nothing checks that the instruction
encodings those functions are built from (their operand sizes, registers,
prefixes, addressing forms) were ever compared with the CPU. The directed
search reaches one encoding per constructor, and an encoding's prefixes and
operands select sub-constructors and context bits that one encoding does not
exercise. Section 9 measures the overlap.

## 3. Candidate oracles

ADR 0017 decides what counts: native execution first, the manual second,
independent implementations as a lead only.
[`docs/plans/sleigh-spec-oracles-without-a-native-runner.md`](../plans/sleigh-spec-oracles-without-a-native-runner.md)
already ranked the options per ISA; this proposal follows it.

| Engine | Semantics written from | Role here |
|---|---|---|
| Host CPU (x86-64 Linux runner, AArch64 Linux/macOS runner) | the hardware | **the oracle** (ADR 0017 §2.1) |
| Unicorn / QEMU TCG | QEMU's hand-written translators, from the manuals | second opinion only: independent of SLEIGH, but agreement proves nothing and QEMU is known to differ from hardware in exactly the corners specs get wrong (flags, NaNs, rounding). **Unicorn is derived from QEMU**: the two are one source, never a pair of independent opinions |
| angr / VEX (pyvex) | Valgrind's VEX IR translators | second opinion only, same reasoning; VEX also leaves many flags lazily computed, so per-instruction flag comparison needs its own helper evaluation |
| Rosetta 2 (x86-64 on Apple silicon) | Apple's translator | second opinion only: a translator, not hardware; would let the Mac run x86-64 cases, labelled as such |
| Sail RISC-V, Arm ASL | the architecture owner's executable specification | the oracle for ISAs without a hardware runner, as offline vectors (the plan above); not needed for x86-64 |
| Ghidra's emulator, pypcode, anything that executes SLEIGH | SLEIGH | **rejected**: same input, same errors |

For x86-64 the hosted `ubuntu-24.04` runner is real hardware at no cost, so
the recommendation is the CPU, and nothing else is required.

## 4. Granularity: per instruction along `verify`'s own path

Two shapes were considered.

- **Function level** (what `verify` compares today): run the whole function
  natively from `verify`'s initial state with calls stubbed, compare the
  return value, the call sequence and the bytes stored outside the frame.
- **Instruction level**: compare the state after every instruction.

Instruction level is the stronger check and the more useful report. If every
instruction a run retires agrees with the CPU on the full compared state, from
the state Fission had before it, then by induction the native run from the
same initial state retires the same instructions with the same states, so the
function-level observables agree too. The converse fails: a function-level
agreement can hide a wrong lift whose effect is overwritten (a wrong flag
recomputed before any read, a wrong upper half later truncated) and that the
next input would expose. And a function-level divergence names a function,
while an instruction-level one names the instruction, its bytes and the
input state, which is what a SLEIGH fix needs (ADR 0017 §3).

The induction holds only over the state the harness captures. Anything it
does not carry (segment bases, x87 stack, AVX upper halves, memory outside the
mapped pages) is where a function-level run would add evidence; it is a
check of the harness's completeness, not a second lift oracle. It is listed
as a follow-up, not a stage.

## 5. Stages

### Stage 1 (prototyped here): the gate's encodings, from random states

A fourth case source in `native_differential` (`gate.rs`): read the
manifest rows of the harness's ISA, sweep each fixture's executable sections
with Fission's own decoder, and run every distinct encoding from
`FISSION_NATIVE_DIFF_GATE_STATES` (default 4) random states through the same
skip rules, masks, comparison and baseline as every other case. Case ids carry
the bytes (`g:<hex>#<state>`), so a reproducer needs no fixture. No fixture is
executed as a program: one instruction at a time, in the harness's own stub.

What it does not cover, by the harness's design:

- **control flow**: branches, calls and returns are skipped (the stub cannot
  follow them), so a wrong condition in a `jcc` lift is not seen;
- **RIP-relative and absolute addresses**: the instruction runs at the
  harness's code page, not at its address in the fixture, so an access to a
  global lands outside the shared buffer; Fission faults first and the CPU is
  not run ("Fission faulted outside the buffer");
- **`verify`'s values**: the states are random, not the ones `verify` ran.
  Random states exercise more values per encoding, but a lift error that
  needs a specific value (a shift count of 0, a divisor) is found only by
  chance.

### Stage 2 (design): replay `verify`'s own instruction trace

1. **Record.** During a `verify --tier ground-truth` run, a recording
   `Observer` (the hook exists: `fission_emulator::observe::Observer`,
   `on_insn_attempt` / `on_mem`) collects, per retired instruction: pc,
   bytes, the register file before it, and every memory read with the value
   read. Calls are stubbed as `verify` stubs them today; the stubbed call
   instruction itself is not a case.
2. **Export.** The cases go to a JSONL file (section 6), one line per
   distinct (encoding, pre-state) pair, with the fixture's identity.
3. **Run natively, out of process.** A runner process maps the pages the
   case touches **at their guest addresses** (`MAP_FIXED_NOREPLACE`; a page
   the runner itself occupies is a refusal, counted), places the instruction
   at its real pc with a trap at the fall-through address and at the branch
   target, loads the state, runs, and returns the state after it, which trap
   fired (the branch direction), and every byte of the mapped pages that
   changed.
4. **Compare** in Rust with the stage-1 masks, and report per instruction.

Running at the real address is what stage 2 adds: RIP-relative accesses,
absolute globals, and both directions of every conditional branch become
comparable, from exactly the states the gate relied on. A memory access
Fission did not record faults natively (the page is unmapped) and is itself a
divergence ("the CPU touched an address the lift did not"), not a skip.

The runner is out of process because it maps fixed guest addresses: in a
fresh child they are free, in a test process they collide with the test's
own heap and libraries. It is also what lets the export run on the Mac and
the native step run on an x86-64 runner.

### Stage 3 (optional): second-opinion runners

The same protocol lets a script under `scripts/` run the cases through
Unicorn or pyvex, for hosts without the ISA (the Mac for x86-64). Its output
is labelled "agrees with Unicorn 2.x" and never counted as a verdict
(section 7). Not proposed for CI.

## 6. The protocol (stage 2)

One JSON object per line; Fission writes cases, the runner writes results
with the same `id`. Fission links nothing and gains no dependency; the
runner is a separate program the gate can do without.

```json
{"v":1,"id":"<fixture-sha256>:<pc>#<n>","isa":"x86_64",
 "identity":{"fixture_sha256":"...","fission_revision":"...","sleigh_manifest_sha256":"..."},
 "pc":"0x401136","bytes":"480fafc1","len":4,
 "regs":{"rax":"0x...","rflags":"0x246","xmm0":"0x...","mxcsr":"0x1f80","fs_base":"0x..."},
 "pages":[{"addr":"0x7ffffffde000","bytes":"<4096 hex bytes>"}],
 "fallthrough":"0x40113a","branch_targets":["0x401150"],
 "fission":{"regs":{...},"next_pc":"0x40113a","writes":[{"addr":"0x...","bytes":"..."}]}}
```

```json
{"v":1,"id":"...","runner":{"kind":"native","cpu":"AMD EPYC 7763 ...","microcode":"0x..."},
 "status":"ok","regs":{...},"next_pc":"0x40113a","writes":[...]}
```

`status` is `ok`, `fault` (signal and address), `refused` (the runner
could not place a page or the instruction needs state it does not carry) or
`timeout`. A `refused` or `timeout` case is counted and never compared: a
case that did not run is not an agreement. Masks stay on the Fission side,
so every runner is judged by one table.

## 7. Trust model: the external side is evidence, not an oracle

Owner constraint (2026-12-08): the external engine must not be fully
trusted either. It is treated as ADR 0017 treats Ghidra: a reference whose
answers are evidence to be checked.

1. **A disagreement is a candidate, not a verdict.** Every difference between
   Fission and the runner is reported as a *lift-divergence candidate*. The
   lane never marks Fission wrong on one engine's word. Its output states
   are `agrees`, `candidate`, `refused`/`timeout`, and, after triage,
   `lift_defect`, `engine_defect` or `unresolved`.
2. **Blame needs a third, independent source**, recorded per case as
   `decided_by`, in this order of strength:
   1. native execution on hardware of that ISA (where the host allows it);
   2. the architecture manual for that instruction (Intel SDM, AMD APM, Arm
      ARM), cited by volume and section;
   3. a second engine that shares neither SLEIGH nor the first engine's
      source: VEX/pyvex against QEMU-family engines, never QEMU against
      Unicorn.

   A case the sources do not settle stays `unresolved`, which is reported
   and never counted as a Fission defect or as an agreement.
3. **Agreement is not proof.** Two implementations can share a misreading of
   the manual, and both can be silent where the ISA leaves a result
   undefined (the masks of section 8 exist because hardware is "silent" in
   its own way there). Agreement reads "agrees with <engine> <version> on N
   states", never "correct".
4. **Every engine is pinned.** A report names the runner: for the CPU, model
   and microcode revision (the stage-1 harness prints the host CPU); for a
   software engine, name, version and the SHA-256 of the binary or wheel that
   ran, as the replay witness records `fission_revision` and
   `sleigh_manifest_sha256`. A result from an unpinned engine is not
   citable.
5. **The hardware is not exempt either.** The CPU is ADR 0017's strongest
   source, not an infallible one: errata and model differences exist (the
   baseline's `@host` rows are cases where two runner CPUs disagreed with
   each other). A `lift_defect` decided by the CPU alone still gets a manual
   citation in its fix (ADR 0017 §3).
6. **Calibrate the runner side, not only the lift.** Besides corrupting the
   lift (section 10), stage 2/3 inject known-wrong results into the
   *runner*: a flipped defined flag, a wrong destination byte, a missing
   store, a forged `ok` for a faulting instruction. The lane must report each
   as a candidate and triage must land it on `engine_defect` (when the CPU or
   the manual sides with Fission) or `unresolved`, never on `lift_defect`. A
   lane that blames Fission for an injected engine error fails calibration.
7. **Known engine defects are kept, with citations.** Every
   `engine_defect` found while running the lane goes into a short list
   (engine, version, instruction, manual section, reproducer) beside the
   harness baseline, so the next run does not re-triage it and the engine's
   reliability on this workload is measured, not assumed.

What this means for stage 1: with the CPU as the only runner there is no
second engine to arbitrate, so stage 1 already behaves as a candidate
reporter. A new divergence fails CI and is triaged by a person against the
manual before it is baselined under an issue as a lift defect, or recorded
as a host difference (`@host`). Section 9 lists what the prototype found.

## 8. Undefined bits and verdict wording

- **Masks.** The harness masks, per instruction, what the manual leaves
  undefined, citing the section (`target_x86_64.rs::mask`, e.g. SDM 2
  MUL/IMUL: SF, ZF, AF, PF undefined; shifts by more than 1: OF undefined;
  BSF/BSR with a zero source: destination undefined). Stage 2 reuses the
  table unchanged. This PR adds `a_mask_hides_only_undefined_flags`: it
  negates each flag after `imul rax, rcx` in turn and requires that exactly
  the four undefined flags go unseen and every defined one (CF, OF, DF) is
  caught on all 8 states, so a mask that grows to cover a defined bit fails.
- **Wording.** A clean run reads "agrees with the host CPU on N states"
  (stage 1) or "agrees with the host CPU on the N instruction states the
  gate executed" (stage 2), with the CPU model. Never "proved" or
  "verified": the CPU decides only the states run, and hardware has errata
  and model differences (the baseline already has `@host` rows where two
  runner CPUs disagree with each other). A second-opinion engine's result
  reads "agrees with Unicorn 2.x" and its disagreement is a lead.

## 9. Measurements (stage 1 prototype)

Runs on 2026-12-08 at this PR's test code, default seed `0x5eedf15510a00001`,
4 states per gate encoding:

- x86-64: `cargo xtask remote --os linux nextest run -p fission-emulator
  --test native_differential --no-capture`, twice, on two runner CPUs (Intel
  Xeon 6975P-C, AMD EPYC 7763). Identical gate numbers on both.
- AArch64: the same on `--os macos` (Apple M1, virtual). The PR's own CI runs
  it on `ubuntu-24.04-arm`.

| | x86-64 | AArch64 |
|---|---:|---:|
| gate fixtures of the ISA | 15 | 6 |
| instructions swept (with repeats) | 4,241 | 529 |
| distinct encodings | 2,235 | 283 |
| of those, in no curated or directed case byte for byte | 2,220 | 282 |
| bytes the decoder rejected | 0 | 0 |
| cases run (4 states each) | 8,940 | 1,132 |
| **encodings compared with the CPU** | **991 (44.3%)** | **241 (85.2%)** |
| encodings that diverged | **0** | **0** |
| not compared: branch | 1,036 | 14 |
| not compared: call / return | 76 / 1 | 12 / 1 |
| not compared: Fission faulted outside the buffer (an absolute or PC-relative address) | 75 | 14 |
| not compared: both faulted | 50 | 0 |
| not compared: fs/gs segment, `syscall`, `swi` / `svc` | 4 + 1 + 1 | 1 |

Reading it:

- **No lift divergence was found.** Every gate encoding the harness can
  compare agreed with the CPU on all 4 states (x86-64: 991 encodings, 3,964
  states; AArch64: 241, 964). That is evidence about those states only, not
  a proof (section 8).
- **The overlap with the existing sources is near zero**: 2,220 of 2,235
  x86-64 gate encodings were not run by any curated or directed case before
  this source existed. Many will share a constructor with a directed case
  and differ only in registers, immediates, displacements or prefixes (not
  measured here), so this does not say their constructors were untested;
  it says these exact encodings were not.
- **Most of what is not compared is control flow.** 1,036 of the 1,244
  uncompared x86-64 encodings are branches; their count is inflated by
  displacements (each `jmp rel32` or `jcc` to a different target is a
  distinct encoding). Branches, calls,
  absolute and PC-relative accesses are exactly what stage 2 adds.
- **Cost.** The whole `native_differential` test, gate source included, took
  5.8 to 8.6 s on the hosted runners (not measured without the source).
- **Unrelated, found on the way:** on the `macos-15` runner (Apple M1)
  `native_differential` fails on `main`'s baseline as well: BFCVT, BFCVTN
  and BFCVTN2 raise SIGILL (no BF16 on M1), so their baseline rows (#1796)
  "no longer reproduce". CI runs only Linux, so the gate is not affected;
  those rows need `@host`.

## 10. Calibration

A check that cannot fail proves nothing. The negative controls:

- `a_corrupted_lift_is_caught` (existing): INT_ADD flipped to INT_SUB in a
  `lea`/`add` is caught on 8 of 8 states.
- `the_gate_source_catches_an_injected_lift_bug` (new): every INT_SLESS in
  the gate encodings' lift becomes INT_LESS (a signed compare lifted as
  unsigned, the kind of body error FCVT/FRINT were). Each state runs in
  Fission twice, clean and corrupted; where the two differ in a bit the mask
  leaves defined the corruption is *observable*, and since the clean run
  agreed with the CPU there, the corrupted one must diverge. The test
  requires caught = observable > 0. Measured: x86-64, 262 gate encodings with
  a signed compare compared on 2,003 states, observable on 490, caught on
  490; AArch64, 48 encodings, 384 states, observable on 19, caught on 19.
  The rest are equivalent mutants and are counted, not hidden: 86 x86-64
  and 41 AArch64 encodings where no state could observe the change (an
  `and`/`shr`/`xor reg,reg` whose result's sign bit is clear by
  construction, `add rsp`/`sub rsp` on a pointer the state generator keeps
  positive, and AArch64 non-flag-setting `add`, whose lift computes flag
  temporaries that nothing writes). A first version that asserted only
  "caught > 0" read 176 of 262 and 7 of 48 as a catch rate; it was the
  observability rate, which is why the test now separates the two.
  `verify` sees none of the 490: both sides of its comparison would run the
  same corrupted lift.
- **The controls fail when the check is broken.** With the comparison made
  blind (the CPU's state replaced by Fission's), all three controls fail on
  x86-64 for the stated reason: "every corrupted case must diverge", "CF is
  defined, so negating it must be caught on every state", and
  "observable corruptions the CPU comparison missed".
- `a_mask_hides_only_undefined_flags` (new): section 8.

For stage 2 the control is the same corruption injected into the recorded
trace's lift, plus the converse demonstration: the same corruption applied
to `verify --tier ground-truth` leaves its verdict Equivalent, which is the
blind spot this lane exists for.

## 11. Decisions for the owner

ADR 0021 §1 says native execution is allowed "only as the existing
instruction-level differential in `fission-emulator`'s tests, on single
generated instructions, never on corpus binaries", and "no Unicorn".

- **D1 (stage 1).** Stage 1 runs single instructions *taken from* the
  repository's own gate fixtures (built from checked-in sources), never the
  fixtures as programs. Recommended: accept, and amend ADR 0021 §1 to read
  "single instructions, generated or taken from the repository's own
  verify-gate fixtures". The source is on by default, so a new divergence
  it finds fails CI like any other source's.
- **D2 (stage 2).** Accept the trace-replay design: out-of-process runner,
  JSONL protocol, guest pages at their real addresses, x86-64 ELF first on
  the hosted runner, AArch64 next on the arm runner. It still runs single
  instructions from repository fixtures, so the same amendment covers it.
- **D3 (stage 3).** Recommended: not now. Unicorn/pyvex add no verdict for
  x86-64, which has a free hardware runner; revisit only if a Mac-local
  loop is wanted, as an optional script like ADR 0023's adapter, under
  section 7 (pinned, runner-side calibration, never a verdict alone).
- **D4 (function level).** Recommended: not a lane; at most a later check of
  the stage-2 harness's state capture.
- **D5 (trust model).** Accept section 7 for every runner, the CPU
  included: candidates not verdicts, a recorded third source for blame,
  pinned engines, runner-side negative controls, and a cited list of engine
  defects.

## 12. Scope and what stays open

- x86-64 ELF first; AArch64 comes with the same harness. The gate's RISC-V
  and i386 rows have no runner (the plan in section 3 covers RISC-V; i386
  needs the helper-process design that plan describes).
- The interpreter's block-level optimisations (`PreparedBlock` dead-value
  elimination) are not checked by single-instruction runs; that is an
  interpreter question, not a lift one.
- Decompiler output is unchanged by this PR.
