---
need_id: "aarch64-decompile-hex-parsing-main-8798d3"
title: "AArch64 decompile of a hex-parsing main drops the per-char offset constants and mis-renders letter/digit paths"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["struct_union.O2.aarch64"]
observations: ["r003-struct_union.O2.aarch64-2"]
first_round: 3
last_round: 3
cluster_key: "8798d334ca"
probe: "probes/aarch64-decompile-hex-parsing-main-8798d3.probe.json"
acceptance: "probes/aarch64-decompile-hex-parsing-main-8798d3.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# AArch64 decompile of a hex-parsing main drops the per-char offset constants and mis-renders letter/digit paths

## Symptom

**Expected:** Each ldrb-then-classify block shows a single nibble value (c-'0' or c-'a'+10) and flows into the byte-combine logic; no dangling undefined registers

**Actual:** Output declares int w23/w27 that are never assigned, every nibble is shown as (c-48) even on the a-f path (where the real value is c-87), and the 0xd0/0xa9 phi constants vanish. The return-value logic is recoverable only by reading the disassembly. Also 'xVar' / 'ptr' names change on every decode.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1010544",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "w23"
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
    "0x1010544",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "w23"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-struct_union.O2.aarch64-2` (struct_union.O2.aarch64) — `./fission decomp challenge.elf --addr 0x1010544`: AArch64 decompile of a hex-parsing main drops the per-char offset constants and mis-renders letter/digit paths

## Hypothesis (advisory, not binding on the builder)

- Register phi/merge for w9/w11/... across the digit vs letter branches is lost; w23/w27 are defined on one predecessor only and the decompiler does not emit the merge.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-struct_union.O2.aarch64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-struct_union.O2.aarch64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output declares int w23/w27 that are never assigned, every nibble is shown as (c-48) even on the a-f path (where the real value is c-87), and the 0xd0/0xa9 phi constants vanish. The return-value logic is recoverable only by reading the disassembly. Also 'xVar' / 'ptr' names change on every decode.", "command": "./fission decomp challenge.elf --addr 0x1010544", "expectation": "Each ldrb-then-classify block shows a single nibble value (c-'0' or c-'a'+10) and flows into the byte-combine logic; no dangling undefined registers", "hypothesis": "Register phi/merge for w9/w11/... across the digit vs letter branches is lost; w23/w27 are defined on one predecessor only and the decompiler does not emit the merge.", "id": "r003-struct_union.O2.aarch64-2", "target": "struct_union.O2.aarch64", "title": "AArch64 decompile of a hex-parsing main drops the per-char offset constants and mis-renders letter/digit paths"}]} -->
