# Measurement: first-definition vs reaching-definition return candidates (#1503)

Date: 2026-12-15. Build: branch `fix/def-scoped-type-joins-1503` at 135c8789d plus a
scratch diagnostic (branch `scratch/1503-return-diag`, not for merge), quick-release,
GitHub-hosted `ubuntu-24.04` runner via `cargo xtask remote` (runs 49439761364,
49449819203).

Corpus: every ELF/PE binary fixture under `crates/*/testdata/` larger than 2 KiB,
107 binaries; `fission_cli decomp <bin> --all --no-db`, 240 s cap per binary:
90 finished, 16 timed out, 1 exited 1. Not the FreshBench sample set: the VM was
in use by another session and the Mac load was 45–85 (ruling in the ledger).

For every `return <var>` that `rederive_return_type` sees (the function's return
type still `Unknown` at the pass), the diagnostic printed the first-definition
candidate the pass uses today and the phase 1 reaching-definition join at that
return, both with the declared binding types as fixed (current phase 1 policy)
and with no fixed types (isolates the reaching effect).

## Counts (distinct return sites, return type Unknown at the pass)

| | sites | functions | programs |
|---|---:|---:|---:|
| return sites seen | 9,603 | 6,041 | |
| reaching join resolves to a type | 6,358 | | |
| reaching join `Bottom` / `Conflict` / sign-mixed (fallback) | 2,325 / 770 / 150 | | |
| reaching type differs from first-definition type | 1,658 | 1,315 | 47 |
| of those, binding has more than one definition | 1,637 | 1,304 | 47 |

With declared types fixed, the declared type differs from the first-definition
type at 3,770 sites: that is a separate policy difference, not a reaching effect.

## Direction of the 1,637 multi-definition differences

| first-def -> reaching | sites | programs |
|---|---:|---:|
| int widened | 530 | 34 |
| signedness only | 231 | 34 |
| Unknown -> int | 230 | 20 |
| float -> int | 220 | 22 |
| float -> other float | 156 | 22 |
| int -> float | 137 | 23 |
| int narrowed | 49 | 24 |
| other | 84 | |

## Reading

The shape repeats far beyond the >=3 functions / 2 programs gate, but the
direction is mixed by inspection. Float-returning functions (`cos`, `floorf`,
`ldexp`, `__subhf3`) get an integer candidate because the definition that
reaches the return is a bit-pattern operation whose `expr_type` is its
operation default (an integer `and`/move into the float return register).
Integer-returning 32-bit helpers (`__clzti2`, `__subvsi3`) get a 64-bit
candidate from a full-register write. Some widenings match the
truncated-return class (#2145, #2076), where the reaching write is wider than
the first one. The reaching walk is right about *which* definitions reach; the
seeds it joins are operation types, not presentation types (#1236), so as a
return-type signal it is not better than the first definition on this corpus.

No `verify` was run: these are candidates, not final output; a switch's effect
on printed C and on `verify` verdicts is unmeasured.

## Decision

Pending the owner: Task 3 (switch the return candidate) is not started.
