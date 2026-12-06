---
need_id: "decomp-dispatcher-shows-function-pointer-ffc06e"
title: "decomp of dispatcher shows the function-pointer table as raw arithmetic instead of resolving table entries"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 2
targets: ["dispatch_table.O0.x86_64", "dispatch_table.Os.aarch64"]
observations: ["r003-dispatch_table.O0.x86_64-1", "r003-dispatch_table.Os.aarch64-1"]
first_round: 3
last_round: 3
cluster_key: "ffc06ef882"
probe: "probes/decomp-dispatcher-shows-function-pointer-ffc06e.probe.json"
acceptance: "probes/decomp-dispatcher-shows-function-pointer-ffc06e.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of dispatcher shows the function-pointer table as raw arithmetic instead of resolving table entries

## Symptom

**Expected:** Indirect call through a 16-byte {handler*, uint constant} table at 0x1002890 should be resolved or at least annotated: entries, handler names/addresses, and the constant field, so the handler per digit is visible.

**Actual:** Output is `((unsigned long long (*)())(*(unsigned long long *)(16787600 + (idx << 4))))(...)` with the table base as a bare decimal literal and the 8-byte constant read as `*(uint *)(xVar127 + 8)`. Handler identities are not shown; the agent had to dump .data.rel.ro by hand and map each pointer to a function manually. Also the entry-stride and the extra unused args are not explained.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10015f0"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "16787600"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Acceptance — desired behaviour (FAILS at filing; a fix flips it)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10015f0"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "16787600"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-dispatch_table.O0.x86_64-1` (dispatch_table.O0.x86_64) — `./fission decomp challenge.elf --addr 0x10015f0`: decomp of dispatcher shows the function-pointer table as raw arithmetic instead of resolving table entries
- `r003-dispatch_table.Os.aarch64-1` (dispatch_table.Os.aarch64) — `./fission decomp challenge.elf --addr 0x10105ac`: Decompiler drops the second argument of an indirect call loaded from a function-pointer table

## Hypothesis (advisory, not binding on the builder)

- Indirect calls through data-section tables are not resolved to the relocated/pointer contents in .data.rel.ro; table base printed as integer rather than as a symbol like table_1002890[idx].
- The w1 load before blr is not treated as a call argument; the callee signature is inferred as () and the argument register is dropped at the indirect call site.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-dispatch_table.O0.x86_64-1` admitted at `e8e36012b6ac`
- round 3: `r003-dispatch_table.Os.aarch64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-dispatch_table.O0.x86_64-1` admitted at `e8e36012b6ac`", "round 3: `r003-dispatch_table.Os.aarch64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output is `((unsigned long long (*)())(*(unsigned long long *)(16787600 + (idx << 4))))(...)` with the table base as a bare decimal literal and the 8-byte constant read as `*(uint *)(xVar127 + 8)`. Handler identities are not shown; the agent had to dump .data.rel.ro by hand and map each pointer to a function manually. Also the entry-stride and the extra unused args are not explained.", "command": "./fission decomp challenge.elf --addr 0x10015f0", "expectation": "Indirect call through a 16-byte {handler*, uint constant} table at 0x1002890 should be resolved or at least annotated: entries, handler names/addresses, and the constant field, so the handler per digit is visible.", "hypothesis": "Indirect calls through data-section tables are not resolved to the relocated/pointer contents in .data.rel.ro; table base printed as integer rather than as a symbol like table_1002890[idx].", "id": "r003-dispatch_table.O0.x86_64-1", "target": "dispatch_table.O0.x86_64", "title": "decomp of dispatcher shows the function-pointer table as raw arithmetic instead of resolving table entries"}, {"actual": "Output is `x0 = ((unsigned long long (*)())(x9))();` - the handler is called with no arguments, although the machine code sets w1 from the table entry right before blr x9. Reader cannot see which constant each handler gets without going to the raw table.", "command": "./fission decomp challenge.elf --addr 0x10105ac", "expectation": "The blr through the table (fn ptr at [x8], int argument at [x8,#8] loaded into w1) should decompile to a call passing that argument, e.g. f(acc, arg).", "hypothesis": "The w1 load before blr is not treated as a call argument; the callee signature is inferred as () and the argument register is dropped at the indirect call site.", "id": "r003-dispatch_table.Os.aarch64-1", "target": "dispatch_table.Os.aarch64", "title": "Decompiler drops the second argument of an indirect call loaded from a function-pointer table"}]} -->
