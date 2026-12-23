# Knowledge-base ablation (diagnostic)

`scripts/ci/kb_ablation.py` measures what Fission's knowledge sources change:
the legacy FunctionDB/TypeDB, the Fission Knowledge Base (FKB) generation, and
both together. It runs four configurations of one `fission_cli` on the same
corpus, function set, jobs, timeouts and scorer.

The results are **Fission-internal diagnostics**. They are not FreshBench
results, never a ranking, and never a quality claim on their own
([`BENCHMARK_FRESHBENCH.md`](BENCHMARK_FRESHBENCH.md) has the evidence rules).
The runner came from FreshBench pull request
[fission-systems/freshbench#246](https://github.com/fission-systems/freshbench/pull/246). It moved here because
FreshBench is an independent benchmark and keeps no decompiler-specific run
paths or parsing.

| variant | resource root | FKB environment |
|---|---|---|
| `baseline` | clean staged root (empty `databases/functions`, `databases/types`, `signatures/fid`) | unset |
| `legacy` | staged root with the legacy FunctionDB/TypeDB as `databases/{functions,types}`, and the legacy root's whole `signatures/` tree | unset |
| `fkb` | clean staged root | `FISSION_FKB_GENERATION=<generation>` |
| `combined` | staged legacy root | `FISSION_FKB_GENERATION=<generation>` |
| `combined-prov-off` | same as `combined` | also `FISSION_KNOWLEDGE_PROVENANCE=0` |

The legacy databases come from the legacy root's `databases/<kind>`, or from
its `signatures/<kind>` when it has no `databases/<kind>`, which is the order
Fission resolves them in.

The last row is a control, not a fifth arm. It measures the cost of collecting
provenance, and it checks that turning provenance off leaves every output and
score unchanged.

## Running it

FreshBench is an external tool here: Fission depends on FreshBench, never the
other way round. Build `freshbench` at the commit `scripts/ci/freshbench_corpus.py`
pins (`FRESHBENCH_COMMIT`), and fetch and verify the corpus as
[`BENCHMARK_FRESHBENCH.md`](BENCHMARK_FRESHBENCH.md) describes.

```bash
python3 scripts/ci/kb_ablation.py run <corpus-root> \
  --freshbench <freshbench> --freshbench-repo <freshbench checkout> \
  --cli target/release/fission_cli --label <name> --runs runs \
  --legacy-resource-root <legacy resource root> \
  --fkb-generation <generation directory holding generation.json> \
  [--builds ... --only ... --jobs ... --budget ... --force] \
  [--skip-provenance-overhead]

# rebuild ablation.json and ablation.md from a finished directory
python3 scripts/ci/kb_ablation.py report runs/<name>
```

Each variant is one `freshbench sweep run` with `--resource-root` set to the
variant's staged root. FreshBench starts `fission_cli` with the environment it
was started with, so the runner sets each variant's variables in the
environment it starts `freshbench` with:
- It removes ambient Fission resource and knowledge settings:
  `FISSION_RESOURCE_ROOT`, `FISSION_SIGNATURE_PATH`, `FISSION_ROOT`,
  `FISSION_SLEIGH_SPEC_DIR`, `FISSION_GHIDRA_DATA_DIR`, `FISSION_CONFIG`,
  `FISSION_FKB_GENERATION`, `FISSION_KNOWLEDGE_PROVENANCE` and
  `FISSION_KNOWLEDGE_PROVENANCE_LEGACY`.
- It sets `FISSION_KNOWLEDGE_PROVENANCE` and
  `FISSION_KNOWLEDGE_PROVENANCE_LEGACY` to `1` (`0` in the control), and
  `FISSION_FKB_GENERATION` for `fkb` and `combined`.
- It refuses to start while `FRESHBENCH_SENTRY`, `FISSION_SENTRY` or
  `SENTRY_DSN` is set, as FreshBench does, and never sets them.

Everything goes under `<runs>/<name>/`:

| path | what |
|---|---|
| `<variant>/` | FreshBench's run: checkpoints, `rows.jsonl`, `meta.json`, `timing.jsonl` |
| `reports/<variant>.json` | `freshbench sweep report --json` of that run |
| `capture/<variant>/` | fission_cli's stdout for every call, with its arguments and exit status |
| `inputs/<variant>.json` | staged root fingerprint, environment, fission_cli and freshbench hashes |
| `resources/{empty,legacy}/` | the staged resource roots |
| `shim/fission_cli` | the capture shim |
| `config.json`, `ablation.json`, `ablation.md` | run configuration and results |

A variant whose `inputs/<variant>.json` differs from the current one (other
resources, environment, fission_cli or freshbench) is refused on resume. Use
another `--label`, or `--force` to decompile everything again.

### The capture shim

FreshBench reads `code` and evidence from fission_cli's answer and drops the
rest, `knowledge_provenance` included. So `--cli` is a small shell script.
It runs the real fission_cli with the same arguments and environment, keeps
a copy of its stdout, prints that stdout unchanged and exits with the same
status. Its bytes are the same for every variant, so FreshBench's `cli_sha256`
(the shim's hash) is equal across variants. The runner records the real
fission_cli's sha256, and the run is void if that binary changes before the
run ends.

Each record in FreshBench's checkpoints is tied to the captured answer that
produced it. Three things must match: the captured binary's sha256 is the
record's stripped binary, the address is the record's (a Thumb record at
`address | 1` also matches the even address), and the code is the record's
code byte for byte. The `Capture` table reports records that no answer
produced (`unmatched`) and records whose matching answers disagree on name or
provenance (`inconsistent`). It also reports malformed provenance, and calls
that failed, were cut short or printed no list of results. A variant with any unmatched,
inconsistent or malformed record, or any unreadable call, is marked
`PARTIAL`: its knowledge metrics do not cover every function.

## Metrics

Decompiler metrics come from FreshBench's own report of each run: rows, scored
rows, GED-perfect rows, type-perfect rows, total and mean GED, CPU ms per
function, decompile wall time and peak RSS. They are FreshBench's numbers;
this runner does not rescore anything.

Knowledge metrics come from fission_cli's `knowledge_provenance` array. They
are computed over every record of the run, failures included:

- **application rate**: functions with at least one `applied` event / all
  functions.
- **knowledge precision**: correct checked `applied` events / checked
  `applied` events.
  - A function name is correct when it equals the target function's name and
    fission_cli printed that name.
  - A prototype is compared with the source definition's signature, using
    parameter names, parameter types at the applied indices, and the return
    type, with C scalar spellings made canonical (`unsigned int` equals
    `unsigned`). Every source parameter must be covered, and the output must
    have as many parameters as the source. A typedef or tag the comparison
    cannot resolve leaves the event unchecked rather than wrong. Callback
    signatures are not compared: a function-pointer parameter against a
    built-in type is wrong, and against another function pointer or a typedef
    it is unchecked.
    When neither definition can be parsed, the check falls back to the
    parameter count FreshBench scored against DWARF.
  - A struct layout is correct when at least one applied field name appears
    as an identifier in the output.
  - Other kinds are unchecked.
- **knowledge recall**: distinct (function, kind, name) items that are
  `eligible` and correctly applied / distinct `eligible` items.
- **attribution accuracy**: `applied` events whose source, target address,
  location, final name (function names) and NIR/HIR application sites
  (prototypes and struct layouts) resolve to the claimed source / `applied`
  events. An FKB event needs its entity, record, claims and generation
  manifest digest; a legacy event needs a `legacy_*` source.
- **conflict rate**: functions with an `ambiguous` event, or a `superseded`
  or `rejected` event whose reason names a conflict / functions with
  knowledge events. `ablation.json` also has the event-level rate.
- **trace completeness**: events with a complete chain / all knowledge
  events. A complete chain has the generation (id and manifest digest),
  entity, record, original shard claims (dataset, record, claim, record and
  shard-manifest digests, attestations), evidence, attestation, target
  context and trust decision. Applied prototype and struct events also need
  their structural claim. Legacy records carry no FKB claim chain, so their
  completeness is expected to be lower.
- **wrong-knowledge rate**: `1 - precision` over checked applied events.
- **provenance overhead**: `combined` against `combined-prov-off`. It reports
  CPU per function, wall time and peak RSS, and whether rows and outputs are
  identical.

A rate with an empty denominator is reported as `-`, never as a perfect score.
Missing provenance is not a perfect score either.

FreshBench's type score deliberately does not resolve C typedefs. On a library
whose prototypes use typedef aliases, its `types perfect` rate can move when
fission_cli prints those aliases. That is why prototype precision uses the
source definition and not that score.

### Differences from fission-systems/freshbench#246

The definitions are that pull request's, with three changes:
- **Items are per function.** The original runner identified recall items and duplicate
  events by address alone, so two binaries with a function at the same
  address shared one item. Now an item belongs to its function.
- **Recall counts only eligible items.** Its numerator is the eligible items
  that were applied correctly. Before, an item applied without an `eligible`
  event could push recall above 1.
- **Signatures come from a small lexical parser** in the script (standard
  library only), not from FreshBench's tree-sitter grammar. A definition it
  cannot read (old-style parameters, a function returning a function
  pointer, an ambiguous name) is not guessed. The prototype check then falls
  back to the scored parameter count, or leaves the event unchecked.

## Limitations

- Cost figures include the capture shim: one `sh` process and one copy of
  stdout per fission_cli call. The copy grows with output size, so it adds
  a little to the provenance-on side of the overhead comparison.
- The legacy root's `signatures/` tree is staged whole, as in the original
  runner. If it holds FID packs, they are part of the `legacy` and `combined`
  arms. The staged root's fingerprint is recorded in `inputs/<variant>.json`.
- The FKB consumer fails closed outside Linux x86-64 ELF C targets
  (`crates/fission-knowledge/README.md`), so other builds show no FKB
  application.
- A corpus built from the same pinned source and toolchain as the KB is
  contaminated. It validates the pipeline and the metrics, not knowledge
  quality or generalisation. FreshBench evaluation data is never imported
  into any KB.
- Timing comes from single runs. Repeat a comparison on a quiet machine
  before reading a CPU or RSS difference.
