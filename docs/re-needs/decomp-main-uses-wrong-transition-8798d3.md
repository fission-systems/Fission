---
need_id: "decomp-main-uses-wrong-transition-8798d3"
title: "decomp of main uses wrong transition-table base (0x1000400 instead of 0x1000440)"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 2
targets: ["state_machine.O2.x86_64", "strobf.O0.x86_64"]
observations: ["r003-state_machine.O2.x86_64-1", "r003-strobf.O0.x86_64-3"]
first_round: 3
last_round: 3
cluster_key: "8798d334ca"
probe: "probes/decomp-main-uses-wrong-transition-8798d3.probe.json"
acceptance: "probes/decomp-main-uses-wrong-transition-8798d3.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of main uses wrong transition-table base (0x1000400 instead of 0x1000440)

## Symptom

**Expected:** Table lookup base should be 0x1000440 (lea RCX,[0x1000440] feeds the movzx at 0x1001572); decompiled line xVar20 = 16778304 is the address of the string 'door stays shut' and is not the table.

**Actual:** Decompiler sets xVar20 = 16778304 (0x1000400), taking the lea RDI,[0x1000400] value that is only used for the 'door' string. The real table starts at 0x1000440 (rows of 4 bytes, states 0..7), so the reconstructed table is off by 0x40 and the transition logic it implies is wrong.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001510",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "16778304"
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
    "0x1001510",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "16778304"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-state_machine.O2.x86_64-1` (state_machine.O2.x86_64) — `./fission decomp challenge.elf --addr 0x1001510`: decomp of main uses wrong transition-table base (0x1000400 instead of 0x1000440)
- `r003-strobf.O0.x86_64-3` (strobf.O0.x86_64) — `./fission decomp challenge.elf --addr 0x10016e0 --json`: decomp of decoder loop leaves the key table as a raw integer offset (16778453) instead of a rodata reference

## Hypothesis (advisory, not binding on the builder)

- Register-to-variable merging conflated RDI (string pointer, reassigned at 0x15a9/0x159b) with RCX (table base) or picked the most recent lea of a rodata address instead of the one feeding the indexed load.
- The decompiler does not treat constant addresses into .rodata as data symbols, so it never types the global; the duplicate uVar69 assignment suggests a phi/copy artifact.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-state_machine.O2.x86_64-1` admitted at `e8e36012b6ac`
- round 3: `r003-strobf.O0.x86_64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-state_machine.O2.x86_64-1` admitted at `e8e36012b6ac`", "round 3: `r003-strobf.O0.x86_64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Decompiler sets xVar20 = 16778304 (0x1000400), taking the lea RDI,[0x1000400] value that is only used for the 'door' string. The real table starts at 0x1000440 (rows of 4 bytes, states 0..7), so the reconstructed table is off by 0x40 and the transition logic it implies is wrong.", "command": "./fission decomp challenge.elf --addr 0x1001510", "expectation": "Table lookup base should be 0x1000440 (lea RCX,[0x1000440] feeds the movzx at 0x1001572); decompiled line xVar20 = 16778304 is the address of the string 'door stays shut' and is not the table.", "hypothesis": "Register-to-variable merging conflated RDI (string pointer, reassigned at 0x15a9/0x159b) with RCX (table base) or picked the most recent lea of a rodata address instead of the one feeding the indexed load.", "id": "r003-state_machine.O2.x86_64-1", "target": "state_machine.O2.x86_64", "title": "decomp of main uses wrong transition-table base (0x1000400 instead of 0x1000440)"}, {"actual": "The pseudocode reads '*(uchar *)(16778453 + ...)' - the key table address is an unresolved immediate, and the loop has a dead shadow variable (uVar69 assigned twice). Reading the key needed a separate hex dump.", "command": "./fission decomp challenge.elf --addr 0x10016e0 --json", "expectation": "The byte read from 0x10004d5 (the 4-byte XOR key table in .rodata) should be shown as a named/typed data reference or array, not as a bare integer added to a pointer.", "hypothesis": "The decompiler does not treat constant addresses into .rodata as data symbols, so it never types the global; the duplicate uVar69 assignment suggests a phi/copy artifact.", "id": "r003-strobf.O0.x86_64-3", "target": "strobf.O0.x86_64", "title": "decomp of decoder loop leaves the key table as a raw integer offset (16778453) instead of a rodata reference"}]} -->
