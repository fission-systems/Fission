# P-code+ P0-2a: typed unanswered-userop policy (emulator)

Status: mechanism landed, **default unchanged** (`ContinueAsZero`). Strict
mode is opt-in. Every number below is measured on this revision unless it says
"not measured".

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
| `UnansweredUseropPolicy::{ContinueAsZero, Fail}` | `fission-emulator/src/core.rs` | Same shape as the existing `SymbolicAddressPolicy`. Default is `ContinueAsZero`. |
| `UnansweredUserop { pc, name, cause }`, `UnansweredUseropCause::{NoHandler, HandlerFailed}` | same | A distinct error type, **not** a `GuestTrap`. `fission-dir`'s `classify_machine_err` treats a `GuestTrap` as a real guest trap (evidence); an unsupported semantic must not be reachable as evidence. |
| `Emulator::note_unanswered_userop` / `settle_unanswered_userop` | same | The five sites that called `metrics.note_unhandled_userop` directly (default dispatch, Linux, Windows, vector layer, dispatch error) now go through one method, so the counter and the policy cannot drift. Counter keys are unchanged (`name`, `name (dispatch error)`). |
| Policy applied in `call_other` before `callother_result` is written, and in the vector branch | `fission-emulator/src/interp.rs` | Under `Fail` a userop with no output also stops: its effect is unmodeled. |

Not changed: `fission-dir` (it already refuses a verdict after the first
unanswered value, `ground_truth_unhandled_userop.rs`), the syscall dispatch
error path (`note_hle_miss`, a separate counter), the CLI, any JSON contract.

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

## Blast radius of flipping the default (measured, then reverted)

With `#[default]` moved to `Fail`, `cargo test -p fission-emulator` had 4
failures:

| Test | Why it fails | Reading |
|---|---|---|
| `interp::tests::unanswered_userop_continue_policy_...`, `..._fail_policy_covers_the_vector_path` | These two assume the default | Expected; they set the policy explicitly in a flip PR |
| `unanswered_dispatch_is_counted::a_userop_handler_that_fails_is_counted` | Pins the legacy "swallow the error" behaviour | Expected; a flip PR sets `ContinueAsZero` explicitly or asserts the error |
| `imported_elf_oracles::wave5_lm32_evm_65816_and_m6800_match_oracles` | `EVM Cancun: unanswered userop 'stop' at 0x1015: no handler` | **Real finding.** EVM `STOP` is a halt; the emulator has no handler, and the oracle test passes only because the run continues past it on a zero. |

The default therefore cannot be flipped until EVM `stop` (and whatever else a
wider run finds) is modeled. **Not measured:** the effect of the flip on
`fission-sym`, `fission-dir` (verify gate), `fission-cli` and `fission-script`
test suites, on `sandbox` over real binaries, or on the FreshBench corpus.
That measurement belongs to the flip PR.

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

No wrong-domain handler was confirmed. This is a name-level static check, not
execution evidence; the absence of an architecture guard on
`answer_processor_userop` remains a structural gap for P0-3.

## Follow-ups (not in this PR)

1. Model EVM `stop` (halt) and re-run the flip measurement; flip the default
   with the three expected test changes.
2. Opt `fission-sym` into `Fail` so a concolic path never carries a fabricated
   value as a path constraint.
3. P0-3 backend capability contracts so the registry, not each handler, says
   what a backend answers.
