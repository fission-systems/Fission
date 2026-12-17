# P-code+ P0-1C: Concrete backend capability audit

P-code+ P0-1C maps the statically referenced UserOp rows from P0-1B to the
existing concrete backend dispatch paths in `fission-emulator` and
`fission-sleigh`. It is an audit tool only: it adds no IR, registry, crate,
runtime behavior, or semantic promotion. No backend code in `fission-emulator`
was changed.

The input is a P0-1B CALLOTHER reference report (schema version 1, produced by
`callother_reference_audit` at P0-1B revision
`eb52eb4ad0127567d0b488244639f889ca2d0604`). Each statically referenced row --
`(language_id, processor, entry, spec_version, userop_id)` -- is classified
against the current interpreter, vector, processor, OS, and default fallback
code. Unmatched names are left as explicit `zero_fallback` rows; a table name,
static reference, handler presence, and supported domain are never conflated.

## Recorded fields

Each output row keeps the P0-1B identity and static reference counts, then adds:

- `status`: row-level summary (`full`, `partial`, `zero_fallback`,
  `unsupported`, `unknown`) combined across the three built-in environments.
- `handler_present`: a concrete handler path is selected for this name and row
  metadata in at least one environment. A guarded arm that rejects the row's
  processor/language is not present. This is independent of `status`: an
  unsupported name-based handler can still be present.
- `fallback_reachable`: an unhandled, default-zero, HLE-miss, or
  unknown-syscall path can be reached from this row in at least one
  environment under some modeled condition.
- `runtime_observed`: always `null`. This audit executes no guest code; `null`
  means unmeasured, not observed-false.
- `supported_domain`: row-specific constraints (processor/ISA, language
  variant, endianness/width, selected syscall ABI, vector writeback contract,
  guarded operands, and whether the row matches). It is not a name-only claim.
- `environments`: independent `linux`, `windows`, and `bare_metal` records,
  each with its own `status`, `handler_present`, `fallback_reachable`,
  `dispatch_paths`, `conditions`, `limitations`, and source/test `evidence`.
- `dispatch_paths`, `handler_conditions`, `evidence`, `limitations`, and
  `dir_effect`: row-level unions plus the expected effect on `fission-dir`'s
  unanswered-count guard.

Status meanings are recorded in the report's `field_semantics`:

- `full`: a concrete handler implements the userop's modeled semantics over
  the row's declared supported domain with no reachable fallback path. This is
  static source mapping, not independent runtime or oracle evidence.
- `partial`: a concrete handler applies in-domain, but limitations, guarded
  operands, or unproven operand/width admission remain and fallback may be
  reachable.
- `zero_fallback`: no applicable concrete handler; execution reaches the
  default zero/unhandled/HLE-miss path and increments an unanswered counter.
- `unsupported`: a concrete handler or explicit trap exists, but the row's
  processor/language/ABI/width/endian domain is outside its supported
  semantics, or the behavior is an explicit non-semantic trap.
- `unknown`: no capability claim is made (an index with no table name).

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
selected scope.

Bounded smoke run:

```sh
cargo run --locked -p fission-emulator --example \
  userop_concrete_capability_audit -- \
  --references /path/to/callother_refs.json \
  --language x86:LE:64:default \
  --output /tmp/concrete_x86_64.json
```

The tool refuses a dirty tracked tree, validates the P0-1B schema/revision and
nonempty rows, and records its own HEAD revision as `audit_revision`.

## All-language baseline (audit revision `2fef60eea`)

Input: P0-1B report at `eb52eb4ad`, 52,752 union rows across 449 canonical
language IDs. The full output is about 209 MB (49,115 rows with per-environment
evidence) and is intentionally not checked in; regenerate it with the command
above.

| Metric | Result |
| --- | ---: |
| Input rows | 52,752 |
| Table-only rows skipped (no static reference) | 3,637 |
| Statically referenced rows classified | 49,115 |
| Runtime-observed rows | 0 |
| `full` rows | 214 (0.44%) |
| `partial` rows | 3,047 (6.20%) |
| `unsupported` rows | 393 (0.80%) |
| `zero_fallback` rows | 45,461 (92.56%) |
| `handler_present` rows | 3,654 (7.44%) |
| `fallback_reachable` rows | 48,604 |

Per-environment status counts show why row status is not the Linux status:

| Environment | `full` | `partial` | `unsupported` | `zero_fallback` |
| --- | ---: | ---: | ---: | ---: |
| Linux | 214 | 3,047 | 393 | 45,461 |
| Windows | 214 | 3,014 | 262 | 45,625 |
| Bare metal | 214 | 3,008 | 252 | 45,641 |

Bare-metal has no OS segment/swi overrides, and Windows has no syscall HLE;
rows handled by those OS paths therefore lose Linux-only support in the other
environments and are combined to `partial` or `unsupported` at row level.

### Initial observations

- **The concrete handler surface is small and mostly partial.**
  3,654 of 49,115 referenced rows (7.44%) select any concrete handler path;
  45,461 (92.56%) are unmatched names reaching the default zero/unhandled
  fallback. Of the handler-present rows, 214 are source-mapped `full`, 3,047
  are `partial`, and 393 are `unsupported` for the row's domain. `full` here is
  only source mapping over a declared domain; P0-1E still needs independent
  evidence.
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
  `Ok(false)` on non-little-endian state) and 8 non-x86 rows whose names collide
  with x86 vector handlers (`crc32` on tricore/xCORE, `aesimc` on Rabbit).
  `describe_vector_op` exposes a writeback contract for 2,439 rows; 422
  handler-matched rows have no contract entry and are recorded as handler-only
  rather than treated as absent. Static P0-1B rows do not carry per-site
  operand/output widths, so all 2,775 in-domain vector rows keep
  `fallback_reachable: true` and `static_width_admission: "unproven"`.
- **Processor domains expose name-only interception hazards.** 601 rows match
  `classify_processor_userop`: 214 `full`, 227 `partial`, 160 `unsupported`.
  `setISAMode` is genuinely shared by ARM and MIPS (44 rows `full`). The
  Cortex-M system-register names are restricted in this audit to `Cortex` and
  `v8-m` language variants: 44 `full`, 28 `partial`, and 144 `unsupported` for
  other ARM variants even though the runtime classifier is name-based. The 160
  unsupported processor rows have `fallback_reachable: false`: the handler
  intercepts by name without an unanswered-counter path, so `fission-dir`'s
  unanswered guard cannot reject that answer. Together with the 6
  `invalidInstructionException` rows (explicit trap, unsupported), these 166
  rows are the main silent-answer risk for P0-2.
- **Generic `segment` and guarded `swi` are not promoted across processors.**
  `segment` has 16 referenced rows: 6 x86 rows are `partial` (the Linux/Windows
  handlers apply an FS/GS base heuristic without a descriptor-table model;
  bare-metal reaches zero fallback), while 10 rows for HCS12, RL78, WonderSwan,
  XA, and Sparc are `unsupported` because the OS handlers match the name and
  would apply the x86 heuristic anyway. `swi` has 11 rows: only 2 x86:LE:32
  rows (`default`, SMM) have the guarded Linux handler and stay `partial` with
  `fallback_reachable` because the `inputs[0] == 0x80` guard is unproven; 9
  rows (x86:LE:16/64 and 5 non-x86 processors) are explicit `zero_fallback`.
- **Interpreter special cases stay separate from zero fallback.**
  `invalidInstructionException` is `unsupported` (6 x86 rows; explicit
  `GuestTrap::InvalidInstruction`, no fallback). `x87CheckPending` is `partial`
  with `fallback_reachable: false` (6 x86 rows; only the pending-bit 0x80 check
  and invalid-shape error are modeled). `rdtsc` is 6 `full` rows with the
  synthetic instruction-count counter documented; `cpuid*` leaves are
  `partial` with a scratch-failure fallback; `DC_ZVA` is 5 `partial` AArch64
  rows because write faults go through `record_memory_fault` rather than a
  handler error.
- **Verification propagation is only reliable where a counter fires.**
  `fission-dir::emu_driver::unanswered_counts` merges `unhandled_userops`,
  `hle_misses`, and `unknown_syscalls`, and `ground_truth` turns a run that
  reached an unanswered operation into a non-verdict. That covers the 45,461
  `zero_fallback` rows and fallback paths recorded on 48,604 rows, but not the
  166 unsupported handler/trap rows with `fallback_reachable: false`; the
  per-row `dir_effect` records this distinction.

## Limitations and next stages

- Static P0-1B references are template presence, not decision-tree reachability
  or execution; this audit adds source dispatch mapping only.
- No runtime observation or independent oracle evidence is produced here. P0-1D
  must map symbolic/abstract consumers, and P0-1E must add independent evidence
  before claiming semantic correctness.
- Classification covers the built-in Linux, Windows, and BareMetal environments.
  A third-party `OsEnvironment` can replace `dispatch_userop`/`dispatch_hle`.
- Apart from syscall ABI selection through `ArchInfo`, this audit does not
  assess loader/format support for every language; rows are classified at the
  concrete handler source level.
- `zero_fallback` documents current behavior, not a semantic implementation.
  P0-2 must remove default zero fallback and close the name-based unsupported
  paths rather than counting them as support.

## Validation

Run on audit revision `2fef60eea`:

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

Results: formatting check passed; 8 example unit tests passed; clippy passed
with warnings denied; the full audit completed at revision `2fef60eea` against
the P0-1B report at `eb52eb4ad` (49,115 referenced rows, 209 MB output). The
bounded `--language x86:LE:64:default` smoke run classified 1,694 referenced
rows (`full` 1, `partial` 468, `unsupported` 1, `zero_fallback` 1,224) from
1,715 input rows. Full-workspace nextest/doctest and FreshBench sweeps were not
run for this audit-only change.
