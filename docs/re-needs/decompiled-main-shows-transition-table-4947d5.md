---
need_id: "decompiled-main-shows-transition-table-4947d5"
title: "Decompiled main shows the transition table as a raw integer offset with no data annotation"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["state_machine.O0.x86_64"]
observations: ["r003-state_machine.O0.x86_64-3"]
first_round: 3
last_round: 3
cluster_key: "4947d5875e"
probe: "probes/decompiled-main-shows-transition-table-4947d5.probe.json"
acceptance: "probes/decompiled-main-shows-transition-table-4947d5.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# Decompiled main shows the transition table as a raw integer offset with no data annotation

## Symptom

**Expected:** Reads from .rodata (the 4x8 transition table at 0x1000480) are shown as a named/annotated data reference or the bytes are summarised, so the table can be recovered from decompiler output alone.

**Actual:** Expression is '16778368 + (state << 2) + letter' in decimal; I had to convert 16778368 to 0x1000480 by hand and run hex separately to read the table.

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
      "value": "16778368"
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
      "stdout": "contains",
      "value": "0x1000480"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-state_machine.O0.x86_64-3` (state_machine.O0.x86_64) — `./fission decomp challenge.elf --addr 0x1001550`: Decompiled main shows the transition table as a raw integer offset with no data annotation

## Hypothesis (advisory, not binding on the builder)

- Constant-pointer loads from read-only sections are not symbolised or printed in hex.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-state_machine.O0.x86_64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-state_machine.O0.x86_64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Expression is '16778368 + (state << 2) + letter' in decimal; I had to convert 16778368 to 0x1000480 by hand and run hex separately to read the table.", "command": "./fission decomp challenge.elf --addr 0x1001550", "expectation": "Reads from .rodata (the 4x8 transition table at 0x1000480) are shown as a named/annotated data reference or the bytes are summarised, so the table can be recovered from decompiler output alone.", "hypothesis": "Constant-pointer loads from read-only sections are not symbolised or printed in hex.", "id": "r003-state_machine.O0.x86_64-3", "target": "state_machine.O0.x86_64", "title": "Decompiled main shows the transition table as a raw integer offset with no data annotation"}]} -->
