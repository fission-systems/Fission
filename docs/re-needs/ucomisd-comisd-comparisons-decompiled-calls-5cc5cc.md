---
need_id: "ucomisd-comisd-comparisons-decompiled-calls-5cc5cc"
title: "ucomisd/comisd comparisons decompiled as calls to __isnan with no arguments"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["float_gate.Os.x86_64"]
observations: ["r003-float_gate.Os.x86_64-3"]
first_round: 3
last_round: 3
cluster_key: "5cc5cc26ce"
probe: "probes/ucomisd-comisd-comparisons-decompiled-calls-5cc5cc.probe.json"
acceptance: "probes/ucomisd-comisd-comparisons-decompiled-calls-5cc5cc.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# ucomisd/comisd comparisons decompiled as calls to __isnan with no arguments

## Symptom

**Expected:** NaN-aware ordered/unordered float compares rendered as <, <=, == on doubles (or at least without a fake __isnan call)

**Actual:** bVar117 = __isnan(tmp_10003e8) style calls appear for every ucomisd; the extern __isnan is a guess and the real comparison is buried in boolean soup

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
      "value": "__isnan"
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
      "value": "__isnan"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-float_gate.Os.x86_64-3` (float_gate.Os.x86_64) — `./fission decomp challenge.elf --addr 0x10014ec`: ucomisd/comisd comparisons decompiled as calls to __isnan with no arguments

## Hypothesis (advisory, not binding on the builder)

- parity flag (PF) from ucomisd is lifted and the NaN test is recognised as a library call instead of a flag expression

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-float_gate.Os.x86_64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-float_gate.Os.x86_64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "bVar117 = __isnan(tmp_10003e8) style calls appear for every ucomisd; the extern __isnan is a guess and the real comparison is buried in boolean soup", "command": "./fission decomp challenge.elf --addr 0x10014ec", "expectation": "NaN-aware ordered/unordered float compares rendered as <, <=, == on doubles (or at least without a fake __isnan call)", "hypothesis": "parity flag (PF) from ucomisd is lifted and the NaN test is recognised as a library call instead of a flag expression", "id": "r003-float_gate.Os.x86_64-3", "target": "float_gate.Os.x86_64", "title": "ucomisd/comisd comparisons decompiled as calls to __isnan with no arguments"}]} -->
