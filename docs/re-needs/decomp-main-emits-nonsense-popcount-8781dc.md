---
need_id: "decomp-main-emits-nonsense-popcount-8781dc"
title: "decomp of main emits nonsense (__popcount of argc, rsp % 256, dead iVar/xVar locals) for a simple hex-parsing main"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["struct_union.O2.x86_64"]
observations: ["r003-struct_union.O2.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "8781dcda43"
probe: "probes/decomp-main-emits-nonsense-popcount-8781dc.probe.json"
acceptance: "probes/decomp-main-emits-nonsense-popcount-8781dc.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of main emits nonsense (__popcount of argc, rsp % 256, dead iVar/xVar locals) for a simple hex-parsing main

## Symptom

**Expected:** Pseudocode for main that reflects the real control flow: argc check, strlen==16, per-char hex decode, byte combination, magic compare; no invented intrinsics or stack-pointer arithmetic.

**Actual:** Output contains 'extern uchar __popcount', 'iVar63 = rsp % 256', 'xVar65 = __popcount(iVar63 % 256)' and 'rax = 1; iVar63 = rsp % 256; xVar1270 = __popcount(iVar63);' before return 1. Dozens of unused iVarNNN/uVarNNN declarations. The real logic had to be recovered from disasm by hand.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001510"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "__popcount"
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
    "0x1001510"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "__popcount"
    },
    {
      "stdout": "not_contains",
      "value": "rsp % 256"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-struct_union.O2.x86_64-1` (struct_union.O2.x86_64) — `./fission decomp challenge.elf --addr 0x1001510`: decomp of main emits nonsense (__popcount of argc, rsp % 256, dead iVar/xVar locals) for a simple hex-parsing main

## Hypothesis (advisory, not binding on the builder)

- Register-level lifting of partial-register (CL/AL/SIL/R8B) and flag-setting code is turned into junk intrinsics; the stack-pointer and popcount artifacts suggest a lifter/recovery bug around the sub/cmp/jc sequences, and the duplicated per-width temporaries are not being folded.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-struct_union.O2.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-struct_union.O2.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output contains 'extern uchar __popcount', 'iVar63 = rsp % 256', 'xVar65 = __popcount(iVar63 % 256)' and 'rax = 1; iVar63 = rsp % 256; xVar1270 = __popcount(iVar63);' before return 1. Dozens of unused iVarNNN/uVarNNN declarations. The real logic had to be recovered from disasm by hand.", "command": "./fission decomp challenge.elf --addr 0x1001510", "expectation": "Pseudocode for main that reflects the real control flow: argc check, strlen==16, per-char hex decode, byte combination, magic compare; no invented intrinsics or stack-pointer arithmetic.", "hypothesis": "Register-level lifting of partial-register (CL/AL/SIL/R8B) and flag-setting code is turned into junk intrinsics; the stack-pointer and popcount artifacts suggest a lifter/recovery bug around the sub/cmp/jc sequences, and the duplicated per-width temporaries are not being folded.", "id": "r003-struct_union.O2.x86_64-1", "target": "struct_union.O2.x86_64", "title": "decomp of main emits nonsense (__popcount of argc, rsp % 256, dead iVar/xVar locals) for a simple hex-parsing main"}]} -->
