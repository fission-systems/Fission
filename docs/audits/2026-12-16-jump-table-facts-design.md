# Jump-table targets in static facts and xrefs: design

Status: implemented (this branch). Results below.

## Observed problem

Measured on gcc `-O1`/`-O2` builds of one three-function switch sample
(non-PIE absolute tables and PIE relative tables; 12 function builds), objdump
table contents as truth:

- `fission_cli list --facts`: `control_flow_facts.indirect_targets` is empty for
  every switch (recall 0). The field only holds relocation-derived targets.
- `fission_cli xrefs`: the table dispatch (`notrack jmp *tbl(,%rdi,8)`) has no
  outgoing record; a case body has no incoming one, so it looks unreferenced.
- `fission_cli decomp` recovers the same tables, and so does the existing
  300-entry fixture test. The recovery exists only inside the lifter
  (`DecodedPcodeFunction::inferred_indirect_edges`, built by
  `infer_branchind_jump_table_targets`), not in anything static analysis exposes.

VSA is not the owner: `Load` results are Top by design, so a table read can
never resolve there.

## Why not just feed it into control-flow facts

`ControlFlowFacts` is an input of decoding: `decode_context_for` hands its
`jump_table_targets`, `flow_edges` and `block_entry_hints` to the lifter, and the
facts cache is built under a `OnceLock`. Computing jump tables needs a decode, a
decode needs the facts, and a decode called from inside `assemble` re-enters the
cache slot (the noreturn pass documents the same recursion). So:

1. The new pass must not read `ControlFlowFacts`. It decodes each function with a
   memory context built from the loader only: `relative_address_bases` and the
   read-only data windows (`readonly_windows_for`), exactly what the lifter's
   table reader needs.
2. Its result must not be written back into the cached facts. It is added at the
   *output* of `function_control_flow_facts_batch` and
   `ControlFlowFacts::facts_for_function`, whose only consumers are CLI
   emitters. The decompiler's decode inputs are unchanged, so decompiled output
   cannot move because of this change.

## Design

- New module `fission-static::analysis::jump_tables`:
  `jump_table_edges_for(binary) -> Arc<BTreeMap<site, Vec<target>>>`, one row per
  dispatching instruction, targets sorted and deduplicated. Computed once per
  `(binary.hash, function-list digest)` and cached with a storage token, like
  `no_return_functions_for`. Decoding reuses the noreturn pass's bounded scoped
  worker queue.
- No ISA-specific logic: the lifter already infers targets from p-code
  (`BranchInd` + readable table); this only collects them.
- xrefs: `XrefKind::Jump` records, source = the dispatch instruction, target =
  each case, evidence layer `jump_table` (new `XrefSourceLayer` and
  `XrefAnalysisLayer` values, additive), with its own coverage entry in
  `analysis.layers` (functions decoded / omitted). Emitted with the default
  disassembly build, not behind `--pcode`.
- facts: the per-function `indirect_targets` include the targets whose dispatch
  site lies in the function's extent.
- Call graph: unchanged rule. A table target that is the exact entry of another
  function is a tail call and appears as one through the existing tail-call
  logic, because the new records are unconditional jumps.

## Risks and limits

- Cost: one extra decode per function. Measured and reported with the change.
- The lifter's inference is the oracle-free part: a wrong table read is a wrong
  xref. Only tables the lifter already accepts for decompilation are exposed,
  and the measurement compares against the table bytes in the image.
- Bounded by the lifter's own limits (instruction budget, 4 GiB-free window
  size); functions that exceed them are counted as omitted in coverage, not
  guessed at.
- Out of scope: indirect calls through function-pointer tables, computed jumps
  without a bounded table, and any change to decompiler decode inputs.

## Acceptance

- `indirect_targets` / jump xrefs recall on the 12 switch builds vs table
  contents (truth), precision against the same.
- Existing `fission-static` and `fission-cli` suites unchanged except for the
  additive layer entry.
- Decompiled output of the switch sample byte-identical before/after.

## Results

Table contents in the image are the truth; every number is one small corpus,
so diagnostic only.

| Sample | Truth | Facts `indirect_targets` | xref `jump_table` records |
|---|---|---|---|
| 3-switch C sample, gcc -O1/-O2, non-PIE and PIE (12 builds) | 7/8/8/7 cases | before 0 -> after recall 1.0, 0 extra | recall 1.0, 0 extra |
| `x64_jump_table.elf` (asm fixture, 4 cases) | 4 | 4 | 4 |
| glibc-static `-O2` binary, relative-table dispatches in objdump | 85 dispatches / 3,385 targets | n/a | 66 dispatches found, target recall 2,900/3,385 (0.857), 0 targets outside the table |

- Decompiled output of the switch sample is byte-identical before/after.
- Cost on the 750 KB static binary: `xrefs --json` median 0.74 s -> 1.22 s (3
  runs). Small binaries: no measurable change.
- 19 of the 85 dispatches in the static binary are not resolved. They are the
  lifter's limits (the decompiler uses the same resolver), not a result of this
  wiring; a follow-up can look at which shape they are.
- Known duplication: the decode/analyse fixed point (bounded rounds, then
  `confirm_cfg_dependent_dispatches`) now exists in the decompiler and in
  `fission-static::jump_tables`. It should move into one function in
  `fission-sleigh` that both call; not done here because the decompiler's
  copy carries cancellation and last-good handling.
- Still to check: other ISAs (the pass is ISA-neutral by construction, only
  x86-64 was measured).
