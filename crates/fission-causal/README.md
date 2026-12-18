# fission-causal

Experimental CSIC (RFC #1101, Track B): counterfactual interventions on
machine state, replayed in Fission's emulator. Given a program, a pinned
input stream and a sink predicate Φ, the runner records the incident, checks
that the replay is reproducible, slices backward from Φ for candidate
time-indexed locations, and for each one sets an alternative value at its
step and replays. A changed Φ that a fresh replay confirms is a
`CounterfactualWitness`: evidence that this location's value mattered in this
experiment, not an actual-cause or minimality claim.

**No production crate depends on it**, and it must not change decompiler
output. Rules, layout and commands: [`AGENTS.md`](AGENTS.md). P1/P2 report:
[`docs/proposals/2026-11-23-csic-p1-counterfactual-runner.md`](../../docs/proposals/2026-11-23-csic-p1-counterfactual-runner.md).

## What it owns

| Module | Role |
|---|---|
| `contract` | the sink Φ, locations, interventions, fingerprints and the verdict vocabulary |
| `machine` | `Program` (pinned binary and input), runs, exact `run_to_step` |
| `trace` | single-step recorder and sink monitor |
| `cfg`, `slice` | per-function CFG with control dependence; backward dynamic slice and value alternatives |
| `runner` | `run_case`: checkpoints, the tiered oracle, verification, solver and joint search, minimality |
| `symbolic` | symbolic replays and solver queries (every model is replayed before it is used) |
| `baseline`, `static_slice` | the taint and static-slice baselines CSIC is compared with |
| `eval` | the controlled cases over this crate's fixtures, and scoring |

## Fixtures

`fixtures/` holds the crate's own guests: x86-64 and AArch64 ELF builds of
the C sources in `fixtures/src/` (built by `fixtures/src/build.sh`), and
`fixtures/native/verify_native.py`, which checks a report's witnesses by
native execution. Other crates read some of them: `fission-cli`'s tests and
`scripts/ci/check_contract_schemas.py`, `fission-dir`'s ground-truth
regressions, and the verify gate (`.github/verify-gate/manifest.txt`, the
two static musl `-O2` builds).

## Testing

```bash
cargo nextest run -p fission-causal
cargo run --profile quick-release -p fission-causal --example csic_eval -- --out report.json
python3 crates/fission-causal/fixtures/native/verify_native.py report.json
```

Unit tests sit beside the code. `tests/integration.rs` runs CSIC on the
fixtures: each test pairs a positive control (a cause the runner must find, or
a valid intervention it must accept) with an adversarial negative control (a
byte a baseline wrongly blames, an intervention it must refuse, an experiment
it must not attribute). `examples/csic_eval.rs` is the evaluation harness.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-causal`, `cargo check` |
| L1 | unit tests in `src/`; `tests/integration.rs` (positive and negative controls) |
| L2 | `examples/csic_eval.rs` (oracle counts and timing per case) |
| L3 | not applicable: experimental, runs only on its own fixtures; no `unsafe` |
| L4 | native execution of the witnesses (`fixtures/native/verify_native.py`) |
