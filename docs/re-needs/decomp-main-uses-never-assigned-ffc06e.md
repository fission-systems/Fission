---
need_id: "decomp-main-uses-never-assigned-ffc06e"
title: "decomp of main uses a never-assigned 'char rdx' as loop state in the tail loops"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["strobf.O2.x86_64"]
observations: ["r003-strobf.O2.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "ffc06ef882"
probe: "probes/decomp-main-uses-never-assigned-ffc06e.probe.json"
acceptance: "probes/decomp-main-uses-never-assigned-ffc06e.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of main uses a never-assigned 'char rdx' as loop state in the tail loops

## Symptom

**Expected:** Loop-carried value (the key-recurrence accumulator that was set to 92 before the loops) is represented by the variable it actually lives in, not an uninitialized register-named char 'rdx'.

**Actual:** The final two do/while loops (and the 0x1000460/0x1000480 stage) subtract and multiply a declared 'char rdx' that is never assigned anywhere in main, while the surrounding code carries the same recurrence in xVar185/xVar160. Reading the pseudocode literally gives an undefined-value algorithm; I had to hand-trace the machine code to recover the recurrence.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001550"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "rdx"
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
    "0x1001550"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "- rdx)"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-strobf.O2.x86_64-1` (strobf.O2.x86_64) — `./fission decomp challenge.elf --addr 0x1001550`: decomp of main uses a never-assigned 'char rdx' as loop state in the tail loops

## Hypothesis (advisory, not binding on the builder)

- Register-level SSA merge across the goto/loop back-edge loses the phi for rdx (the value is defined on a path the structurer didn't connect), so the decompiler falls back to the declared-but-unset register.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-strobf.O2.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-strobf.O2.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "The final two do/while loops (and the 0x1000460/0x1000480 stage) subtract and multiply a declared 'char rdx' that is never assigned anywhere in main, while the surrounding code carries the same recurrence in xVar185/xVar160. Reading the pseudocode literally gives an undefined-value algorithm; I had to hand-trace the machine code to recover the recurrence.", "command": "./fission decomp challenge.elf --addr 0x1001550", "expectation": "Loop-carried value (the key-recurrence accumulator that was set to 92 before the loops) is represented by the variable it actually lives in, not an uninitialized register-named char 'rdx'.", "hypothesis": "Register-level SSA merge across the goto/loop back-edge loses the phi for rdx (the value is defined on a path the structurer didn't connect), so the decompiler falls back to the declared-but-unset register.", "id": "r003-strobf.O2.x86_64-1", "target": "strobf.O2.x86_64", "title": "decomp of main uses a never-assigned 'char rdx' as loop state in the tail loops"}]} -->
