---
need_id: "decomp-renders-cvttsd2si-range-checks-ffc06e"
title: "decomp renders cvttsd2si range checks as huge magic integer constants"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["float_gate.Os.x86_64"]
observations: ["r003-float_gate.Os.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "ffc06ef882"
probe: "probes/decomp-renders-cvttsd2si-range-checks-ffc06e.probe.json"
acceptance: "probes/decomp-renders-cvttsd2si-range-checks-ffc06e.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp renders cvttsd2si range checks as huge magic integer constants

## Symptom

**Expected:** float-to-int truncation and the 0<x comparison shown as plain float comparisons (e.g. (int)(x*8) == 60, x > 0)

**Actual:** pseudocode contains bit-pattern integers like -4476578029604175872 and 4746794007248502784 and a bogus (int)(...) & mask chain instead of the simple comparison

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10014ec"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "4746794007248502784"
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
    "0x10014ec"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "4746794007248502784"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-float_gate.Os.x86_64-1` (float_gate.Os.x86_64) — `./fission decomp challenge.elf --addr 0x10014ec`: decomp renders cvttsd2si range checks as huge magic integer constants

## Hypothesis (advisory, not binding on the builder)

- ucomisd/cvttsd2si lifting produces int-of-double bit-casts; the range guard for out-of-range truncation is not simplified

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-float_gate.Os.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-float_gate.Os.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "pseudocode contains bit-pattern integers like -4476578029604175872 and 4746794007248502784 and a bogus (int)(...) & mask chain instead of the simple comparison", "command": "./fission decomp challenge.elf --addr 0x10014ec", "expectation": "float-to-int truncation and the 0<x comparison shown as plain float comparisons (e.g. (int)(x*8) == 60, x > 0)", "hypothesis": "ucomisd/cvttsd2si lifting produces int-of-double bit-casts; the range guard for out-of-range truncation is not simplified", "id": "r003-float_gate.Os.x86_64-1", "target": "float_gate.Os.x86_64", "title": "decomp renders cvttsd2si range checks as huge magic integer constants"}]} -->
