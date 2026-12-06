---
need_id: "unsigned-length-bound-b-hi-ccc982"
title: "Unsigned length bound 'b.hi' (len > 24) decompiled as '>= 24 && != 24'"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["state_machine.O2.aarch64"]
observations: ["r003-state_machine.O2.aarch64-2"]
first_round: 3
last_round: 3
cluster_key: "ccc98258d5"
probe: "probes/unsigned-length-bound-b-hi-ccc982.probe.json"
acceptance: "probes/unsigned-length-bound-b-hi-ccc982.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# Unsigned length bound 'b.hi' (len > 24) decompiled as '>= 24 && != 24'

## Symptom

**Expected:** cmp x0, #0x18; b.hi means reject when length > 24 (unsigned), so lengths 0..24 proceed; the pseudocode should say > 24.

**Actual:** Pseudocode reads 'if ((unsigned long long)x0 >= 24 && x0 - 24)', which rejects everything except exactly 24 and inverts the reachable-input range.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x101052c"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": ">= 24"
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
    "0x101052c"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "> 24"
    },
    {
      "stdout": "not_contains",
      "value": ">= 24"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-state_machine.O2.aarch64-2` (state_machine.O2.aarch64) — `./fission decomp challenge.elf --addr 0x101052c`: Unsigned length bound 'b.hi' (len > 24) decompiled as '>= 24 && != 24'

## Hypothesis (advisory, not binding on the builder)

- Condition-code mapping for HI (unsigned >) after SUBS/CMP is lowered incorrectly as a combination of >= and !=.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-state_machine.O2.aarch64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-state_machine.O2.aarch64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Pseudocode reads 'if ((unsigned long long)x0 >= 24 && x0 - 24)', which rejects everything except exactly 24 and inverts the reachable-input range.", "command": "./fission decomp challenge.elf --addr 0x101052c", "expectation": "cmp x0, #0x18; b.hi means reject when length > 24 (unsigned), so lengths 0..24 proceed; the pseudocode should say > 24.", "hypothesis": "Condition-code mapping for HI (unsigned >) after SUBS/CMP is lowered incorrectly as a combination of >= and !=.", "id": "r003-state_machine.O2.aarch64-2", "target": "state_machine.O2.aarch64", "title": "Unsigned length bound 'b.hi' (len > 24) decompiled as '>= 24 && != 24'"}]} -->
