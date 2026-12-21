# FVI-16: Rust–Lean conformance for scalar P-code execution

**Date:** 2026-12-21
**Status:** approved by the owner (2026-12-21); this document records it
**Related:** [ADR 0034](../../adr/0034-formal-verification-of-core-algorithms.md),
[policy](../../architecture/FORMAL_VERIFICATION.md),
[FVI-15](../../../formal/README.md#fvi-15--p-code-execution-foundation) (#2790, this work is stacked on it)

## Intent

FVI-15 proves facts about a Lean model of COPY, INT_ADD, LOAD and STORE.
Nothing yet compares that model with the interpreter that runs guest code.
This work supplies that comparison (level F3 for the listed claims) and
records where the two do not agree.

## What the model and Rust do today (probed on `dd47611e`)

| Situation | Lean model | Rust |
| --- | --- | --- |
| Refused access | names the base of the range | names the first refused byte |
| Access past 2^64 | `overflow` fault | unmapped fault, or wraps to 0 when page checks are off |
| Width 0 or above 8 | `invalidWidth` fault | executes |
| Refused store across a page | no byte changes | no byte changes |

One defect turned up: a big-endian write whose varnode ends exactly at 2^64
overflows in `write_varnode_u64` and panics where overflow checks are on.

## Goals

- Run the same programs through the production interpreter, the `Evaluator`
  alone, the Lean model and an independent Python oracle. Compare the final
  bytes, the number of completed operations and the reason for stopping.
- Prove which byte the model refuses first, so fault addresses compare too.
- Keep the P-code claims in their own list. The solver inventory stays at
  221 targets and its F3 population stays at 44.
- One command and one CI step through the existing `cargo xtask formal`.

## Non-goals and anti-goals

- No claim about control flow, wide values, shadow state, demand paging,
  direct RAM varnodes, decoding, lifting or any ISA. No F4.
- The three disagreements above stay outside the compared domain. They are
  pinned by a Rust test and listed in the guide, never counted as agreement.
- The comparison must not be able to pass by observing nothing. An empty,
  short, reordered or malformed stream fails.

## Approaches

1. **Program vectors run by four evaluators (chosen).** One line per program,
   four answers, exact comparison. Matches FVI-05 and FVI-14.
2. Add the operations to the solver vectors. Less code, but it would mix two
   denominators and bind solver evidence to emulator sources.
3. Property tests inside Rust against a Rust copy of the model. No Lean
   involved, so it would say nothing about the proved definitions.

## Domain compared

Both byte orders, widths 1–8 bytes, register, temporary and constant
operands, constant RAM pointers, fixed page permissions with enforcement on.
Each slot lies on one side of the interpreter's flat register and temporary
stores. Families: values, operand overlap, page boundaries with every
permission pair, sequences that stop early, and seeded random programs.

## Evidence that the comparison can fail

Mutated oracles (ignored byte order, unchecked last byte, subtraction for
addition, a partial store before a fault, reads after the write, the base
instead of the refused byte) must each be told apart by the corpus. One real
mutation on each side, Rust and Lean, is run by hand and reported.
