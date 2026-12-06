---
need_id: "decompiled-main-uses-raw-register-5cc5cc"
title: "decompiled main uses raw register names (xVar282, x29, sp + 64) instead of stack locals and argv names"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["strobf.O2.aarch64"]
observations: ["r003-strobf.O2.aarch64-5"]
first_round: 3
last_round: 3
cluster_key: "5cc5cc26ce"
probe: "probes/decompiled-main-uses-raw-register-5cc5cc.probe.json"
acceptance: "probes/decompiled-main-uses-raw-register-5cc5cc.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decompiled main uses raw register names (xVar282, x29, sp + 64) instead of stack locals and argv names

## Symptom

**Expected:** Stack buffers shown as local arrays (local_40[15]), argv shown as argv[1], and loop-carried w11 shown as a named variable, so the decoding is readable at a glance.

**Actual:** Buffers appear as 'sp + 64', 'sp', '&local_20 - 64', argv as xVar282, and the decode loop is split across xVar97/xVar1/w11 copies; the 2-of-N argc check is 'param_1 - 2'. Recovering the algorithm took manual tracing of the disassembly.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x101055c"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "sp + 64"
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
    "0x101055c"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "sp + 64"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-strobf.O2.aarch64-5` (strobf.O2.aarch64) — `./fission decomp challenge.elf --addr 0x101055c`: decompiled main uses raw register names (xVar282, x29, sp + 64) instead of stack locals and argv names

## Hypothesis (advisory, not binding on the builder)

- Stack pointer is not modelled as a frame base, so locals are emitted as raw sp offsets and register-carried values get per-register temp names.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-strobf.O2.aarch64-5` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-strobf.O2.aarch64-5` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Buffers appear as 'sp + 64', 'sp', '&local_20 - 64', argv as xVar282, and the decode loop is split across xVar97/xVar1/w11 copies; the 2-of-N argc check is 'param_1 - 2'. Recovering the algorithm took manual tracing of the disassembly.", "command": "./fission decomp challenge.elf --addr 0x101055c", "expectation": "Stack buffers shown as local arrays (local_40[15]), argv shown as argv[1], and loop-carried w11 shown as a named variable, so the decoding is readable at a glance.", "hypothesis": "Stack pointer is not modelled as a frame base, so locals are emitted as raw sp offsets and register-carried values get per-register temp names.", "id": "r003-strobf.O2.aarch64-5", "target": "strobf.O2.aarch64", "title": "decompiled main uses raw register names (xVar282, x29, sp + 64) instead of stack locals and argv names"}]} -->
