# P-code+ P0-2a: typed unanswered-userop policy (emulator)

Status: mechanism landed and the **default is now `Fail`**. The DIR harness
pins the legacy `ContinueAsZero` because it does its own accounting. Every
number below is measured on this revision unless it says "not measured".

## What was wrong (reproduced)

`Emulator::call_other` (`crates/fission-emulator/src/interp.rs`) set
`callother_result = 0` before dispatch. When no environment answered a userop
(`OsEnvironment::dispatch_userop` default, the Linux and Windows fall-through
arms, a vector op the vector layer recognises but cannot answer, or a handler
that returned `Err`), the dispatcher counted it in
`metrics.unhandled_userops`, returned `HleResult::Continue`, and the
interpreter then wrote that `0` to the userop's output varnode. The value is
invented; only a consumer that reads the counter afterwards (the DIR ground
truth tier does, via `unanswered_counts`) is protected from it.

Violated invariant: a value no model computed must not become guest state
without a typed signal that stops, or at least marks, the run.

## Change

| Piece | Owner | Notes |
|---|---|---|
| `UnansweredUseropPolicy::{ContinueAsZero, Fail}` | `fission-emulator/src/core.rs` | Same shape as the existing `SymbolicAddressPolicy`. Default is `Fail`. |
| `UnansweredUserop { pc, name, cause }`, `UnansweredUseropCause::{NoHandler, HandlerFailed}` | same | A distinct error type, **not** a `GuestTrap`. `fission-dir`'s `classify_machine_err` treats a `GuestTrap` as a real guest trap (evidence); an unsupported semantic must not be reachable as evidence. |
| `Emulator::note_unanswered_userop` / `settle_unanswered_userop` | same | The five sites that called `metrics.note_unhandled_userop` directly (default dispatch, Linux, Windows, vector layer, dispatch error) now go through one method, so the counter and the policy cannot drift. Counter keys are unchanged (`name`, `name (dispatch error)`). |
| Policy applied in `call_other` before `callother_result` is written, and in the vector branch | `fission-emulator/src/interp.rs` | Under `Fail` a userop with no output also stops: its effect is unmodeled. |

| EVM `stop` answered, EVM only | `fission-emulator/src/os/env.rs` (`answer_architecture_scoped_userop`) | `STOP` lifts to `stop(); return [0:4];`: the userop is a marker and the `return` carries the termination, so the correct answer is "nothing to do", not a halt. Keyed on the language, see below. |
| DIR harness pins `ContinueAsZero` | `fission-dir/src/emu_driver.rs` | It must run past the first miss to attribute `calls_before_unanswered` and to refuse a verdict after it. |

Not changed: the syscall dispatch error path (`note_hle_miss`, a separate
counter), the CLI, any JSON contract. Consumers that never read
`unhandled_userops` (CLI `sandbox`, `fission-fuzz`, `fission-sym`,
`fission-dynamic`) now get the typed error instead of a silent zero; the fuzz
harness already files an `Err` that is not a fault or a decode error as
`ExecStatus::EmulatorStop`, so it is not reported as a crash.

## Evidence

Mechanical (unit tests, not an oracle):

- 6 new tests in `interp::tests`: legacy writes the invented zero and counts;
  `Fail` stops with the typed error, leaves the output varnode untouched and
  still counts; failing handler is `HandlerFailed`; no-output userop stops; the
  vector path honours the policy; an answered userop (`segment_fs`) is
  untouched under `Fail` (over-trapping control).
- Negative control: with the `Fail` branch disabled, exactly the 4
  fail-policy tests fail (`panicked at ... expect`), the legacy and
  answered-userop controls still pass. Restored afterwards.
- `cargo test -p fission-emulator --no-fail-fast` at the shipped default:
  435 lib + 9 compatibility + 571 integration + 28 native_differential passed,
  0 failed. The 435 lib tests include the 6 new ones; the pre-change suite was
  not run separately (429 is 435 minus 6, not a measurement).
- `cargo clippy -p fission-emulator --locked --all-targets -- -D warnings -A
  clippy::style -A clippy::complexity` clean; `cargo fmt --all --check` clean;
  `cargo check --tests -p fission-sym -p fission-dir -p fission-fuzz` clean.

## Flipping the default (measured)

First attempt, before `stop` was modeled: 4 failures in `fission-emulator`, of
which 3 assumed the old default (2 new tests, and
`unanswered_dispatch_is_counted::a_userop_handler_that_fails_is_counted`) and 1
was real: `imported_elf_oracles::wave5_lm32_evm_65816_and_m6800_match_oracles`
with `unanswered userop 'stop' at 0x1015: no handler`. That oracle test had
passed only because the run continued past an unmodeled `stop` on a zero.

After modeling EVM `stop` and flipping:

- `cargo test -p fission-emulator --no-fail-fast`: 437 lib + 9 compatibility +
  572 integration + 28 native_differential passed, 0 failed. The EVM oracle
  test passes with `Returned`, unchanged.
- `cargo test -p fission-sym -p fission-dir -p fission-fuzz`: dir 190 + 178,
  fuzz 24 + 45, sym 31 passed, 0 failed.
- Control for the DIR pin: with the `set_unanswered_userop_policy` line removed,
  11 `fission-dir` integration tests fail (`ground_truth_unhandled_userop::*`,
  `ground_truth_admissibility::typed_call_rejects_unanswered_...`). Restored.
- Control for the EVM guard: with `starts_with("EVM:")` removed from the
  guard (name-only), `stop_is_not_answered_outside_the_evm` fails. Restored.
- Test changes: 2 tests that assumed the old default now set
  `ContinueAsZero` explicitly; new tests pin the default (`Fail`), the `stop`
  domain guard, and a failing handler stopping a run by default.

**Not measured:** `fission-cli`, `fission-script` and `fission-dynamic` test
suites and `sandbox` over real binaries locally (left to CI), and the FreshBench
corpus. Any real binary that reaches an unanswered userop will now stop with
`unanswered userop <name> at <pc>` instead of continuing; how many do is not
measured here.

## Name-only dispatch check (static, `crates/fission-sleigh/specs`)

`classify_processor_userop` matches by name. Cross-processor collisions
among the names it classifies, by `define pcodeop` and register declarations:

- `LOCK` is a **register** in M32R, a comment in Atmel AVR32: not a userop
  collision. The userop `LOCK`/`UNLOCK`/`XACQUIRE`/`XRELEASE` is x86 (and its
  WonderSwan/V30MZ derivative).
- `cpuid` in LoongArch and NiosII is a register/CSR name, not a pcodeop.
- `setISAMode` is a pcodeop in both ARM and MIPS. The handler
  (`Emulator::commit_isa_mode`) reads `ISAModeSwitch` and applies a
  context-field override discovered from the compiled layout
  (`LOW_BIT_CODE_CONTEXT_FIELDS`: `TMode`, `T`, `ISA_MODE`, `LowBitCodeMode`),
  so it is shared by design rather than ARM-only.

`stop` is the case that does collide: it is a pcodeop in about 20 processors
(RL78, HCS08, HCS12, 65816, S12Z, 78K0/78K0S, Z8, SAM8, 68000, Hexagon, CSKY,
M7700/M7900, R32C, SM83, Visium, uPD78xx, ...), mostly a low-power halt. The
EVM handler is therefore language-scoped and every other `stop` stays
unanswered.

No wrong-domain handler was confirmed among the pre-existing name-matched ones. This is a name-level static check, not
execution evidence; the absence of an architecture guard on
`answer_processor_userop` remains a structural gap for P0-3.

## Follow-ups (not in this PR)

1. Model the other processors' `stop`-class userops, driven by what the CI and
   a corpus run show reaching `unanswered userop` (not measured yet).
2. P0-3 backend capability contracts so the registry, not each handler, says
   what a backend answers.
