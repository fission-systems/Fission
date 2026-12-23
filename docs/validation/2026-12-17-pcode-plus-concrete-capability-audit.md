# P-code+ P0-1C: Concrete backend capability audit

P-code+ P0-1C maps the statically referenced UserOp rows from P0-1B to the
existing concrete backend dispatch paths in `fission-emulator` and
`fission-sleigh`. It is an audit tool only: it adds no IR, registry, crate,
runtime behavior, or semantic promotion. No backend code in `fission-emulator`
was changed.

The input is a P0-1B CALLOTHER reference report (schema version 1, produced by
`callother_reference_audit` at P0-1B revision
`eb52eb4ad0127567d0b488244639f889ca2d0604`). Every statically referenced row --
`(language_id, processor, entry, spec_version, userop_id)` -- is classified
against the current interpreter, vector, processor, OS, and default fallback
code. Unmatched names are left as explicit `zero_fallback` rows; a table name,
static reference, handler presence, and supported domain are never conflated.

## Input validation and recorded fields

Before classification, the tool verifies the input report against the embedded
manifest and the packaged `.sla` images in the current checkout:

- schema version, nonempty revision, and scope (`all_canonical_languages` or
  `selected_languages`);
- manifest summary equality (`177` processors, `394` entries, `449` canonical
  Language IDs, `381` pinned compiled entries) and exact Language
  ID/processor/entry/runtime-status mapping for every input language;
- `no_pinned_digest` vs pinned extraction status, and exact current
  `sla_spec_version_for_load_spec` fingerprint equality for every extracted
  language (436 extracted, 13 `no_pinned_digest`, 0 mismatches);
- current SLA table content via `try_userop_map_for_load_spec`: every table
  `userop_id` has an input row (no missing rows), each row's
  `table_userop_name` and `table_registered` match the current table exactly,
  and `referenced_only` rows are absent from the table with a name of `none`;
- current intrinsic registry via `intrinsic_registry_for_language`: every row's
  `typed_declaration` matches `registry.declaration(userop_id).is_some()`;
- input summary counts, zero table errors, zero unresolved `CALLOTHER`
  operands, row key language/entry/spec-version equality, duplicate UserOp key
  rejection, and `static_reference` internal consistency
  (`referenced == false` requires zero site/constructor counts; `referenced ==
  true` requires positive counts with `constructor_count <= site_count`);
- summary totals for referenced/both/table-only/referenced-only rows, total
  site count, and languages with CALLOTHER references.

The report records the input revision, scope, SHA-256 digest of the input
report bytes, embedded specs id, and these validation counts in
`input_integrity`. Static construct-template site membership and counts are
not re-extracted by P0-1C; they are inherited from the P0-1B artifact
identified by `input_revision` and `input_report_digest`, and the report records
that trust boundary explicitly in `static_reference_integrity`.

Each output row keeps the P0-1B identity and static reference counts, then adds:

- `implementation_status`: per-row source mapping combined across the three
  built-in environments (`full`, `partial`, `zero_fallback`, `unsupported`,
  `architectural_trap`, `unknown`).
- `verification_status`: always `unverified` in this audit. This is separate
  from implementation capability and is recorded both at row level and in each
  environment record (so future rows can differ by environment); there is no
  runtime or independent oracle verification yet (`runtime_observed` is null,
  `oracle_verified_rows` is 0).
- `handler_present`: a concrete handler path is selected for this name and row
  metadata in at least one environment. A guarded arm that rejects the row's
  processor/language is not present. This is independent of
  `implementation_status`: an unsupported name-based handler can still be
  present.
- `fallback_reachability`: an evidence level, not a boolean:
  `observed`, `proven`, `potential`, `excluded`, or `unknown`.
- `runtime_observed`: always `null`. This audit executes no guest code; `null`
  means unmeasured, not observed-false.
- `supported_domain`: row-specific constraints (processor/ISA, language
  variant, endianness/width, selected syscall ABI, vector writeback contract,
  guarded operands, and whether the row matches). It is not a name-only claim.
- `environments`: independent `linux`, `windows`, and `bare_metal` records,
  each with its own `implementation_status`, `verification_status`,
  `handler_present`, `fallback_reachability`, `dispatch_paths`, `conditions`,
  `limitations`, and source/test `evidence`.
- `dispatch_paths`, `handler_conditions`, `evidence`, `limitations`, and
  `dir_effect`: row-level unions plus the expected effect on `fission-dir`'s
  unanswered-count guard.

Status and evidence meanings are recorded in the report's `field_semantics`:

- `implementation_status`:
  - `full`: concrete handler implements the userop's exact modeled semantics
    within the emulator execution model over the row's declared supported
    domain with no known partial component. This is not ISA-wide completeness
    and not verification.
  - `partial`: concrete handler applies in-domain, but known model limits,
    abstractions (for example timing-free no-ops or synthetic counters),
    guarded operands, or unproven operand/width admission remain.
  - `zero_fallback`: no applicable concrete handler; execution reaches the
    default zero/unhandled/HLE-miss path and increments an unanswered counter.
  - `unsupported`: a concrete handler exists by name, but the row's
    processor/language/ABI/width/endian domain is outside its supported
    semantics. Handler presence does not imply support.
  - `architectural_trap`: the interpreter raises an explicit architectural trap
    before semantic dispatch (`GuestTrap::InvalidInstruction`); distinct from
    unsupported handler semantics and from zero fallback.
  - `unknown`: no capability claim is made (for example an index with no table
    name).
- `verification_status`: `unverified` for all rows; `runtime_observed` and
  `oracle_verified` are reserved values and unused here.
- `fallback_reachability`:
  - `observed`: fallback was observed in runtime execution (none here).
  - `proven`: source guarantees fallback for every dispatch of this row in this
    environment given row metadata. This is conditional on the UserOp being
    dispatched and does not prove constructor selection, operand shape, or
    runtime reachability.
  - `potential`: source can reach fallback for some runtime operand,
    configuration, shape, or unknown syscall number, but the static row does
    not establish that condition.
  - `excluded`: the source dispatch path for this row's environment/domain
    cannot reach an unanswered/zero fallback (handler answers or traps/errors
    before fallback).
  - `unknown`: fallback reachability cannot be determined from static evidence.

The catalog records the actual precedence in `Emulator::call_other` and
`StepResult::CallOther`: vector dispatch first, then interpreter special cases
(`invalidInstructionException`, `x87CheckPending`), the supervisor-call router,
OS `dispatch_userop` (Linux/Windows segment and `swi` arms, processor dispatch,
unhandled fallback), or the default `OsEnvironment::dispatch_userop`.

## Run

From a clean tracked checkout, after generating a P0-1B report:

```sh
cargo run --locked -p fission-emulator --example \
  userop_concrete_capability_audit -- \
  --references /path/to/callother_refs.json \
  --output /path/to/concrete_capabilities.json
```

Without `--output`, the JSON report is written to stdout. `--language` takes an
exact canonical Language ID and may be repeated; the report records the
selected scope. Resource-root overrides (`FISSION_SLEIGH_SPEC_DIR`,
`FISSION_RESOURCE_ROOT`) are refused for a canonical audit.

Bounded smoke run:

```sh
cargo run --locked -p fission-emulator --example \
  userop_concrete_capability_audit -- \
  --references /path/to/callother_refs.json \
  --language x86:LE:64:default \
  --output /tmp/concrete_x86_64.json
```

The tool refuses a dirty tracked tree and records its own HEAD revision as
`audit_revision`. Input validation loads the packaged `.sla` fingerprints and
UserOp tables plus the intrinsic registry for all extracted languages; the
full baseline run takes about 70-90 seconds locally.

## All-language baseline (audit revision `233e494b5`)

Input: P0-1B report at `eb52eb4ad`, SHA-256
`91d0070fde505fe96b3fcebd2d34137075839704f92e4534a2665bd1cd1069ae`,
scope `all_canonical_languages`, 52,752 union rows across 449 canonical
language IDs. Validation passed: manifest exact, 449 language mappings exact,
436 extracted SLA fingerprints matched, 13 `no_pinned_digest`, 52,752 table
IDs and 52,752 rows verified against current SLA tables with 0 missing rows,
0 name/registration mismatches, 50 typed-declaration rows verified against the
current registry with 0 mismatches, 0 duplicate keys, 0 table errors, 0
unresolved `CALLOTHER` operands, and all static-reference summary totals
consistent (static template sites themselves are inherited from P0-1B under the
recorded digest trust boundary). The full output is about 222 MB (49,115 rows
with per-environment evidence) and is intentionally not checked in; regenerate
it with the command above.

| Metric | Result |
| --- | ---: |
| Input rows | 52,752 |
| Table-only rows skipped (no static reference) | 3,637 |
| Statically referenced rows classified | 49,115 |
| `implementation_status = full` | 54 (0.11%) |
| `implementation_status = partial` | 3,207 (6.53%) |
| `implementation_status = unsupported` | 387 (0.79%) |
| `implementation_status = architectural_trap` | 6 (0.01%) |
| `implementation_status = zero_fallback` | 45,461 (92.56%) |
| `verification_status = unverified` | 49,115 (100%) |
| `handler_present` rows | 3,654 (7.44%) |
| `fallback_reachability = proven` | 45,719 (93.09%) |
| `fallback_reachability = potential` | 2,885 (5.87%) |
| `fallback_reachability = excluded` | 511 (1.04%) |
| `fallback_reachability = observed` / `unknown` | 0 / 0 |
| Runtime-observed / oracle-verified rows | 0 / 0 |

Per-environment status and fallback-level counts show why row status is not
the Linux status:

| Environment | full | partial | unsupported | architectural_trap | zero_fallback |
| --- | ---: | ---: | ---: | ---: | ---: |
| Linux | 54 | 3,207 | 387 | 6 | 45,461 |
| Windows | 54 | 3,174 | 256 | 6 | 45,625 |
| Bare metal | 54 | 3,168 | 246 | 6 | 45,641 |

| Environment | excluded | potential | proven |
| --- | ---: | ---: | ---: |
| Linux | 527 | 3,049 | 45,539 |
| Windows | 527 | 3,047 | 45,541 |
| Bare metal | 511 | 2,885 | 45,719 |

Bare-metal has no OS segment/swi overrides, and Windows has no syscall HLE;
rows handled by those OS paths lose Linux-only support in the other
environments and combine to `partial` or `unsupported` at row level.

### Initial observations

- **The concrete handler surface is small and mostly partial.**
  3,654 of 49,115 referenced rows (7.44%) select any concrete handler path;
  45,461 (92.56%) are unmatched names reaching the default zero/unhandled
  fallback. Of handler-present rows, 3,207 are `partial`, 387 are
  `unsupported` for the row's domain, 54 are source-mapped `full`, and 6 are
  explicit `architectural_trap` rows. All 49,115 rows remain
  `verification_status = unverified`.
- **`full` is restricted to 54 pure Cortex-M state operations.** The earlier
  214 `full` rows included modeled abstractions: single-processor exclusive
  monitor no-ops (38 rows), timing-free hint no-ops (72 rows), shared
  ARM/MIPS `setISAMode` (44 rows; no MIPS runtime witness), and the synthetic
  instruction-count `rdtsc` counter (6 rows). Those 160 rows are now `partial`
  with their limitations explicit. The remaining 54 `full` rows are
  Cortex-M `Cortex`/`v8-m` stack-pointer, priority, and mode state operations
  within the emulator's state model; `verification_status` is still
  `unverified`.
- **Syscall name routing is not architecture support.** 162 rows across seven
  names (`syscall`, `software_interrupt`, `syscallVectored`, `sysenter`,
  `syscall_error`, `CallSupervisor`, `fsyscall`) match the shared
  supervisor-call router. Only 31 rows have Linux in-domain ABI selection and
  are `partial` (Linux-only; Windows and bare-metal remain `zero_fallback`):
  `syscall` 5 (LoongArch 4 and x86-64 default 1 of 93 rows), `sysenter` 3 of 6
  (two 16-bit variants fail `ArchInfo` resolution and `compat32` is unverified),
  `CallSupervisor` 3 of 5 (the two AArch64 ILP32 rows are 32-bit languages that
  `ArchInfo` resolves to 64-bit pointer size), and `software_interrupt` 20 of
  43 (arm32 variants). The other 131 rows are `unsupported`: `SyscallAbi::for_arch`
  falls back to an x86 ABI for processors without an architecture-specific ABI,
  the language width mismatches `ArchInfo`, or `ArchInfo::from_language_id`
  fails. The audit marks those rows unsupported even though the interpreter
  would route and answer them by name.
- **Vector handlers cover 2,861 rows but domain/width admission is narrow.**
  2,775 are in-domain `partial` (x86 2,658; little-endian AArch64 117) and 86
  are `unsupported`: 78 big-endian AArch64 vector rows (the handler returns
  `Ok(false)` on non-little-endian state; fallback `proven`) and 8 non-x86 rows
  whose names collide with x86 vector handlers (`crc32` on tricore/xCORE,
  `aesimc` on Rabbit; fallback `potential`). `describe_vector_op` exposes a
  writeback contract for 2,439 rows; 422 handler-matched rows have no contract
  entry and are recorded as handler-only rather than treated as absent. Static
  P0-1B rows do not carry per-site operand/output widths, so all 2,775
  in-domain vector rows have `fallback_reachability = potential` and
  `static_width_admission = "unproven"`.
- **Processor domains expose name-only interception hazards.** 601 rows match
  `classify_processor_userop`: 54 `full`, 387 `partial`, 160 `unsupported`.
  Cortex-M-restricted names account for 242 rows: 54 `full`, 28 `partial`, and
  160 `unsupported` for non-`Cortex`/`v8-m` ARM variants even though the
  runtime classifier is name-based. All 160 unsupported processor rows have
  `fallback_reachability = excluded`: the handler intercepts by name without
  an unanswered-counter path, so `fission-dir`'s unanswered guard cannot reject
  that answer. The 6 `invalidInstructionException` rows are now
  `architectural_trap` with fallback `excluded` and are not counted in this
  160-row silent-answer risk set.
- **Generic `segment` and guarded `swi` are not promoted across processors.**
  `segment` has 16 referenced rows: 6 x86 rows are `partial` (the Linux/Windows
  handlers apply an FS/GS base heuristic without a descriptor-table model; bare
  metal is `proven` zero fallback), while 10 rows for HCS12, RL78,
  WonderSwan, XA, and Sparc are `unsupported` because the OS handlers match the
  name and would apply the x86 heuristic anyway. `swi` has 11 rows: only 2
  x86:LE:32 rows (`default`, SMM) have the guarded Linux handler and stay
  `partial` with Linux fallback `potential` because the `inputs[0] == 0x80`
  guard is unproven; 9 rows (x86:LE:16/64 and 5 non-x86 processors) are
  explicit `zero_fallback` with fallback `proven`.
- **Interpreter special cases stay separate from zero fallback and traps.**
  `invalidInstructionException` is `architectural_trap` (6 x86 rows; explicit
  `GuestTrap::InvalidInstruction`, fallback `excluded`). `x87CheckPending` is
  `partial` with fallback `excluded` (6 x86 rows; only the pending-bit 0x80
  check and invalid-shape error are modeled). `rdtsc` is 6 `partial` rows with
  the synthetic instruction-count counter documented; `cpuid*` leaves are 102
  `partial` rows with `fallback_reachability = potential` from the scratch
  failure path; `DC_ZVA` is 5 `partial` AArch64 rows with fallback `excluded`
  because write faults go through `record_memory_fault` rather than a handler
  error.
- **Verification propagation is only reliable where a counter fires.**
  `fission-dir::emu_driver::unanswered_counts` merges `unhandled_userops`,
  `hle_misses`, and `unknown_syscalls`, and `ground_truth` turns a run that
  reached an unanswered operation into a non-verdict. That covers the 45,461
  zero-fallback rows and 2,885 `potential` rows, plus the 39 supported-handler
  rows whose fallback is proven/possible; the 511 `excluded` rows include 160
  unsupported processor handlers and 6 explicit traps where the unanswered
  guard does not fire, and the per-row `dir_effect` records this distinction.

## Limitations and next stages

- Static P0-1B references are template presence, not decision-tree reachability
  or execution; this audit adds source dispatch mapping only. P0-1C validates
  static-reference row/summary consistency but does not re-extract construct
  templates; those counts remain within the P0-1B artifact trust boundary
  identified by input digest and revision. `proven` fallback reachability is
  conditional on the UserOp being dispatched and does not prove runtime
  reachability.
- No runtime observation or independent oracle evidence is produced here; all
  rows remain `unverified`. P0-1D must map symbolic/abstract consumers without
  inheriting concrete status, and P0-1E must add independent evidence before
  claiming semantic correctness.
- Classification covers the built-in Linux, Windows, and BareMetal environments.
  A third-party `OsEnvironment` can replace `dispatch_userop`/`dispatch_hle`.
- Apart from syscall ABI selection through `ArchInfo`, this audit does not
  assess loader/format support for every language; rows are classified at the
  concrete handler source level.
- `zero_fallback` documents current behavior, not a semantic implementation.
  P0-2 must remove default zero fallback and close the name-based unsupported
  paths rather than counting them as support.

## Validation

Run on audit revision `233e494b5`:

```sh
cargo fmt --all --check
cargo test --locked -p fission-emulator --example userop_concrete_capability_audit
cargo clippy --locked -p fission-emulator --example userop_concrete_capability_audit -- \
  -D warnings -A clippy::style -A clippy::complexity
cargo run --locked -p fission-emulator --example \
  userop_concrete_capability_audit -- \
  --references /tmp/callother_refs.json \
  --output /tmp/callother_concrete.json
```

Results: formatting check passed; 11 example unit tests passed; clippy passed
with warnings denied; the full audit completed at revision `233e494b5` against
the P0-1B report at `eb52eb4ad` (49,115 referenced rows, 222 MB output).
Input integrity validation verified all 449 language mappings, 436 extracted
SLA fingerprints, 52,752 table IDs/rows and 50 typed-declaration rows against
current SLA tables and intrinsic registries, with 0 missing rows, 0
name/registration mismatches, 0 typed-declaration mismatches, and 0 duplicate
keys. The bounded `--language x86:LE:64:default` smoke run classified 1,694
referenced rows from 1,715 input rows (`architectural_trap` 1, `partial` 469,
`zero_fallback` 1,224; fallback `excluded` 7, `potential` 460, `proven` 1,227;
`unverified` 1,694; input validation verified the full 52,752-row source report).
Full-workspace nextest/doctest and FreshBench sweeps were not run for this
audit-only change.
