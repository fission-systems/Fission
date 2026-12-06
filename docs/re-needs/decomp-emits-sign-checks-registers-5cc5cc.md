---
need_id: "decomp-emits-sign-checks-registers-5cc5cc"
title: "decomp emits sign checks on registers r12-r15 and argv that were never assigned in main"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["serial_check.O2.x86_64"]
observations: ["r003-serial_check.O2.x86_64-2"]
first_round: 3
last_round: 3
cluster_key: "5cc5cc26ce"
probe: "probes/decomp-emits-sign-checks-registers-5cc5cc.probe.json"
acceptance: "probes/decomp-emits-sign-checks-registers-5cc5cc.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp emits sign checks on registers r12-r15 and argv that were never assigned in main

## Symptom

**Expected:** Checks like 'if ((int)r14 < 0) return 1;' should refer to the digit values they actually test (the -1 invalid-hex sentinel), or be named.

**Actual:** Output contains if ((int)r14 < 0), if ((int)r15 < 0), if ((int)r13 < 0), if ((int)(unsigned long long)argv < 0), if ((int)param_6 < 0), if ((int)param_5 < 0). These look like meaningless checks against unrelated registers; the real test is on the per-digit hex parse result. I had to infer from the disassembly that these are invalid-digit guards. Also the variable declarations (r12..r15, xVar*, iVar106..iVar709) are noisy.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001520"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "(int)r14 < 0"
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
    "0x1001520"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "(int)r14 < 0"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-serial_check.O2.x86_64-2` (serial_check.O2.x86_64) — `./fission decomp challenge.elf --addr 0x1001520`: decomp emits sign checks on registers r12-r15 and argv that were never assigned in main

## Hypothesis (advisory, not binding on the builder)

- Register liveness/SSA naming loses the link between the digit-value phi nodes and the sign test after the cmov sequence; the sign test is decompiled against the wrong SSA name.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-serial_check.O2.x86_64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-serial_check.O2.x86_64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output contains if ((int)r14 < 0), if ((int)r15 < 0), if ((int)r13 < 0), if ((int)(unsigned long long)argv < 0), if ((int)param_6 < 0), if ((int)param_5 < 0). These look like meaningless checks against unrelated registers; the real test is on the per-digit hex parse result. I had to infer from the disassembly that these are invalid-digit guards. Also the variable declarations (r12..r15, xVar*, iVar106..iVar709) are noisy.", "command": "./fission decomp challenge.elf --addr 0x1001520", "expectation": "Checks like 'if ((int)r14 < 0) return 1;' should refer to the digit values they actually test (the -1 invalid-hex sentinel), or be named.", "hypothesis": "Register liveness/SSA naming loses the link between the digit-value phi nodes and the sign test after the cmov sequence; the sign test is decompiled against the wrong SSA name.", "id": "r003-serial_check.O2.x86_64-2", "target": "serial_check.O2.x86_64", "title": "decomp emits sign checks on registers r12-r15 and argv that were never assigned in main"}]} -->
