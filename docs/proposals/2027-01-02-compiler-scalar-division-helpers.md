# RV64I scalar division helpers

## Reproduction and owner

At 2b18b124a the native compiler's private division routine returns
quotient in a0 and remainder in a1. The scalar call contract observes
only a0. Calling the generated helper for unsigned 23 % 5 in isolation
reports 4 instead of 3. On the rebuilt [entry and calls
example](2027-01-02-compiler-roundtrip-entry-calls.md) the next
decompilation loses the shift counts. Of 64 planned runs each, calc
(0x400000) diverges on 3 of 7 checked and signed_shift (0x4001ec) on 3 of
12. In a second program with signed and unsigned quotient and remainder,
both remainder wrappers diverge on 3 of 4 checked. A separate problem is
the signed wrapper's dependence on live temporary registers across a call.

## Contract

A native scalar division or remainder operation requests exactly one
result. Keep the existing pre-call traps for zero and signed overflow.
Generate a local leaf per used operation and signedness, sharing one
restoring-division generator. Its inputs are the two integer argument
registers. Return the requested value in the first and keep no private
register contract across helper calls. The remainder loop does not need
the quotient accumulator. Normalize signed operands as unsigned magnitudes
and restore only the requested sign. The existing SLEIGH templates
remain the sole source of instruction encodings.

## Validation and limits

Check helper and caller independently via the emulator, including mixed
operations, extremes and faults. Review both RV64I fixture diffs and
verify unchanged AArch64 bytes. Repeat ground-truth checks, compile the
project C at O0 and O2, and compare emulator results with integer oracles.
Record object sizes because using multiple operations can cost more code.
Compare frozen M2 samples. This changes only newly emitted objects. General
recognition of multi-register results in older binaries remains open.

## Local observations

| RV64I module | Object bytes before → after | Correct results per Clang level before → after |
| --- | ---: | ---: |
| calc and signed_shift | 1,768 → 1,752 | 41/128 → 128/128 |
| Four division and remainder wrappers | 1,728 → 1,960 | 128/256 → 256/256 |

Each row was checked separately at O0 and O2 with Clang C11, wrapping
arithmetic and no linker relaxation. The project translation unit for the
four wrappers references an external ebreak. A test-only trapping definition
satisfies the linker. The compared input pairs have nonzero divisors and
exclude signed overflow. Native fault tests cover those exceptions. Only
the Fission emulator executed guest code.

The new calc and signed_shift each agree on 64/64 ground-truth runs with
modeled calls. The four wrappers agree on 63/64 each with one interpreter
error per wrapper, so their verdicts are inconclusive. Each of the four
scalar leaf helpers agrees on 64/64 without modeled calls. The paired
machine executions above independently exercise the actual helpers.
