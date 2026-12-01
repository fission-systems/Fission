# Replay a verification difference

The repository fixture compares the same Linux x86-64 ELF natively, through
Fission's emulator, and by evaluating its printed HIR. The observations include
the 32-bit return value and a three-byte buffer around the narrow write. The
pure arithmetic fixture also checks a generated Python function. Comparisons
cover the recorded concrete inputs.

## Run and save a case

From the repository root on x86-64 Linux:

```bash
cargo build --locked -p fission-dir --example concrete_replay
python3 scripts/test/replay_fixture.py --runner target/debug/examples/concrete_replay \
  --python-out /tmp/fission-ported.py
```

The runner compiles the fixed checked-in source with `cc`. A different host can
supply an x86-64 Linux cross-compiler via `--cc` and execute the fixture with
`--linux-container <image>`.

For the diagnostic narrowing case, add `--function narrowing_store`. A
difference exits with code 1 and writes a JSON witness (default
`replay-witness.json`) containing the fixture identity, function, concrete
inputs, initial bytes, instruction budget, and each observation. Pass
`--replay replay-witness.json` to the same script to check that case. Use the
same compiler and fixture bytes. `--witness <path>` chooses a new output path.

### What a replay requires of the witness

A witness is replayed at whatever commit you have checked out, typically a
different one from the CI run that produced it: that is how a fix is
confirmed. So the identity fields split in two:

- **Hard requirements**: `fixture_sha256`, `source_sha256`, `compiler_flags`
  and `abi`. They define the program under test; a witness for a different
  fixture says nothing about this one, and `--replay` aborts on any
  difference.
- **Provenance**: `fission_revision` and `sleigh_manifest_sha256`. They record
  which build produced the witness. A difference does not abort the replay; it
  is recorded as `provenance_mismatches` in the `Replay result: {...}` line on
  agreement and in the JSON printed on a divergence.
  Read it as "this outcome was obtained with a different Fission/SLEIGH than
  the witness". Pass `--strict-revision` to abort on it instead.

Beyond being a well-formed version-1 case (`function`, `input`, `initial_bytes`),
nothing else is checked. In particular the observations stored in the witness
are not: replay recomputes them, and CI uploads a witness for every verdict that
is not agreement, including inconclusive ones (a runner crash, a truncated
trace, a witness from before the lane validation existed). Those are the cases
worth replaying after a fix. The stored observations' verdict is reported as
`recorded_verdict`, with the provenance, in the final `Replay result: {...}`
line on agreement and in the JSON printed on a divergence.

## Export one function

```bash
target/debug/examples/concrete_replay python <binary> <function> > ported.py
```

The generated module exposes `ported` with positional arguments. The exporter
supports single-return HIR functions using integer parameters, constants,
casts, basic arithmetic and bitwise expressions, and constant left shifts. It masks intermediate
values to their recovered widths and preserves the recovered signedness.
`replay_fixture.py` compares the resulting 32 bits with the fixture ABI.
Unsupported HIR forms produce an error.

For the oracle dependency matrix, common-mode blind spots, and offline fault-injection
calibration suite (`python3 scripts/test/replay_fixture.py --calibrate`), see
[VERIFY_ORACLE_CALIBRATION.md](VERIFY_ORACLE_CALIBRATION.md).
