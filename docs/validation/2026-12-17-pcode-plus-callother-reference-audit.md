# P-code+ P0-1B: Compiled SLA CALLOTHER reference audit

P-code+ P0-1B extends the P0-1A UserOp table inventory with a static scan of
the compiled `.sla` ConstructTpl templates. It answers a narrower question
than handler support: for each canonical Language ID, which table-registered
UserOps are referenced by at least one constructor template, and which
template sites contain them?

No new IR, registry, or runtime semantic is introduced. The audit uses the
existing packaged `.sla` image, `load_construct_templates_from_sla_bytes`,
`SLA` template decoding, and the existing intrinsic registry only to annotate
the declaration status.

## What is recorded

Each report row is keyed by `(language_id, processor, entry, spec_version,
userop_id)`, and records:

- `table_userop_name` and `table_registered` from the SLA UserOp table;
- `typed_declaration` from the existing `fission-pcode-ir` intrinsic
  registry;
- `static_reference`: `referenced`, `site_count`, distinct
  `constructor_count`, and sites with subtable, constructor id/slot, source
  file/line, template section (`main` or `named:<index>`) and op index;
- `runtime_observation`: deliberately separate from static reference, initialized
  to `unknown` with no observed call-site count or evidence.

The tool scans both main constructor templates and named pcode sections.
It counts a template op with a missing, non-constant, or out-of-range UserOp
operand as `unresolved_callother_ops` rather than treating it as absent.

## Run

From a clean tracked checkout, with normal packaged resources:

```sh
cargo run --locked -p fission-sleigh --example callother_reference_audit -- \
  > /tmp/callother_refs.json
```

Bounded smoke run:

```sh
cargo run --locked -p fission-sleigh --example callother_reference_audit -- \
  --language x86:LE:64:default > /tmp/callother_refs_x86.json
```

`--language` takes exact canonical Language IDs; aliases are not separate
audit identities. The audit refuses a dirty tracked tree and canonical-audit
resource-root overrides, and records the HEAD revision in the report.

## All-language baseline (revision `eb52eb4ad`)

| Metric | Result |
| --- | ---: |
| Processors / manifest entries | 177 / 394 |
| Canonical Language IDs / aliases | 449 / 6 |
| Languages selected | 449 |
| `.sla` tables extracted | 436 |
| Languages without pinned digest (`Toy`) | 13 |
| Table / decode errors | 0 |
| Languages with at least one static `CALLOTHER` reference | 402 |
| Extracted languages with zero static references | 34 |
| UserOp union rows | 52,752 |
| Table-registered rows | 52,752 |
| Statically referenced rows | 49,115 |
| Both table-registered and statically referenced | 49,115 |
| Table-registered only (no template reference) | 3,637 |
| Referenced only (not in table) | 0 |
| Static reference sites | 179,180 |
| Unresolved `CALLOTHER` template ops | 0 |
| Distinct referenced UserOp names | 13,377 |
| Typed declaration rows / statically referenced | 50 / 46 |

The full JSON report is approximately 83 MB and is intentionally not checked
in; the command above regenerates it at the target revision.

### Initial observations

- The 52,752 union rows are exactly the P0-1A table rows: no `.sla` template
  referenced a userop index absent from its own table in this snapshot.
- 3,637 table-registered rows have no static ConstructTpl reference. By
  processor, the largest table-only groups are PowerPC (1,933), ARM (737),
  x86 (158), Dalvik (101), and MIPS (90).
- Of the 50 typed declaration rows, 46 have a static template reference. The
  four exceptions are the x86 16-bit/32-bit variants' `syscall` table rows;
  x86-64 variants do reference `syscall`.
- Static references include constructors that may not be selected by the
  decision tree and do not establish execution. P0-1C/D/E must add concrete,
  symbolic/abstract handler mapping and independent evidence separately.

## Validation

```sh
cargo fmt --all --check
cargo test --locked -p fission-sleigh --example callother_reference_audit
cargo clippy --locked -p fission-sleigh --example callother_reference_audit -- \
  -D warnings -A clippy::style -A clippy::complexity
cargo run --locked -p fission-sleigh --example callother_reference_audit
```
