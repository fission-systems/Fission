# P-code+ P0-3b: the Concrete capability column, from the oracle ledger

Status: data plus a guard. Nothing in production reads this column yet, so no output changes.

## What it is

`fission_emulator::concrete_capabilities` fills the `SemanticBackend::Concrete` column of
`BackendIntrinsicCapabilities` (P0-3a) with the userops the host-CPU oracle (P0-1E) checked on the
concrete interpreter: 96 names, all `Verified { backend: Concrete }`, filed under the exact
language id `x86:LE:64:default`. Every other backend, every other language id (including the
`x86` family and `x86:LE:32:default`) and every other name stays `DeclaredOnly`.

## Admission rule (stricter than the ledger's class A)

The ledger's class A had 100 names (agreed with the CPU and the zero answer differed at least once).
A name is admitted only if, in the same run:

1. every compared case agreed (`compared == agreed`),
2. the zero-answer variant was told apart at least once (`witnessed > 0`),
3. no case was unanswered (`unanswered == 0`), and
4. it has an output.

Four class-A names fail it and are **not** claimed:

| name | why |
|---|---|
| `dpps` | 28 compared, 25 agreed: three cases diverge from the CPU |
| `mpsadbw`, `pmulhuw`, `psignw` | one encoding form is checked, another has no handler (unanswered 4 each) |

The claim is per userop **name** under one language id, on the harness's curated, directed and
random states. It is not a proof for all inputs, and one name can cover several encodings.

## Guard against going stale

`tests/native_differential` re-checks every listed name against its own x86-64 run: a name that
was reached but no longer meets the rule (diverges, goes unanswered, loses its witness) fails the
run. A name the host never reached (a feature it lacks) is skipped and counted in the printed
summary, not passed. The run also asserts it lifted under the language id the list names. The
reverse is not enforced: a missing name is merely not claimed. Update the list only from a fresh
ledger (`FISSION_NATIVE_DIFF_USEROP_LEDGER=<path>`).

## Evidence (measured, local, x86-64 Xeon 2.30 GHz, default seed)

- Regenerated ledger: 218 reached, 100 class A, identical to P0-1E. Strict rule: 96.
- `cargo test -p fission-emulator --test native_differential`: 32 passed, 2 ignored; the run
  prints `96 entries re-checked, 0 not reached on this host`.
- Unit tests (`concrete_capabilities::tests`): sorted and unique; every entry is a userop of the
  x86-64 `.sla` table; the counter-evidence names (`dpps`, the three partial names, the four
  no-output ones, two no-handler ones) are not claimed; `Verified` on Concrete only, under the
  exact id only, and invisible to the other eight backends.
- Negative controls: adding `dpps` to the list fails the run (`compared 28 agreed 25`). Adding
  `blendvpd` (no handler) first **passed**, because an all-unanswered name has `compared == 0` and
  was mistaken for "not reached"; fixed (reached means compared or unanswered), after which it
  fails (`unanswered 4`). Both controls restored.

## What this does not change

- No registry entry is promoted: the typed declarations
  (`build_default_intrinsic_registry`: x86 `crc32`, `rdtsc`, `syscall`, `LOCK`, `UNLOCK`;
  AArch64 `crc32b`, `crc32w`, `CallSupervisor`, `DataMemoryBarrier`) do not overlap the 96
  vector userops. `LOCK`/`UNLOCK` have no output, and `crc32`, `rdtsc` and `syscall` were not
  reached by the oracle. So the typed contracts and the evidence are currently disjoint sets.
- `production_intrinsic_capabilities()` still verifies nothing, and the optimizer reads the
  `PcodeOptimizer` column, so dead-code elimination is unchanged. Concrete evidence does not
  authorize it.
- Symbolic, Abstract, Concolic, DIR and Solver stay empty. Nothing is lowered to `SymExpr`.
- Only x86-64. AArch64 evidence was not collected (needs the arm runner's ledger), so no AArch64
  entry exists.
