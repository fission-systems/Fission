---
need_id: "hex-refuses-addresses-inside-pt-c9d1a3"
title: "hex refuses addresses inside a PT_LOAD segment that has no section header (.bss-like runtime table)"
status: "open"
category: "missing"
track: "tooling"
subcommand: "hex"
evidence: "static"
split_predicate: false
instances: 1
targets: ["crc_gate.O0.x86_64"]
observations: ["r003-crc_gate.O0.x86_64-2"]
first_round: 3
last_round: 3
cluster_key: "c9d1a313ca"
probe: "probes/hex-refuses-addresses-inside-pt-c9d1a3.probe.json"
acceptance: "probes/hex-refuses-addresses-inside-pt-c9d1a3.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# hex refuses addresses inside a PT_LOAD segment that has no section header (.bss-like runtime table)

## Symptom

**Expected:** Bytes of the loaded image at that address (the segment 0x1003AD0..0x1003BE0 is mapped with prot RW per the sandbox loader), or zeros for zero-initialised memory.

**Actual:** Exit 1: '0x1003ae0 is not inside any mapped section'. hex only consults section headers, while the loader maps the PT_LOAD range.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "hex",
    "{{BIN}}",
    "--addr",
    "0x1003AE0",
    "--count",
    "16"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 1
    },
    {
      "stderr": "contains",
      "value": "not inside any mapped section"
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
    "hex",
    "{{BIN}}",
    "--addr",
    "0x1003AE0",
    "--count",
    "16"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-crc_gate.O0.x86_64-2` (crc_gate.O0.x86_64) — `./fission hex challenge.elf --addr 0x1003AE0 --count 256`: hex refuses addresses inside a PT_LOAD segment that has no section header (.bss-like runtime table)

## Hypothesis (advisory, not binding on the builder)

- hex resolves addresses via sections rather than program headers / loaded segments.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-crc_gate.O0.x86_64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-crc_gate.O0.x86_64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Exit 1: '0x1003ae0 is not inside any mapped section'. hex only consults section headers, while the loader maps the PT_LOAD range.", "command": "./fission hex challenge.elf --addr 0x1003AE0 --count 256", "expectation": "Bytes of the loaded image at that address (the segment 0x1003AD0..0x1003BE0 is mapped with prot RW per the sandbox loader), or zeros for zero-initialised memory.", "hypothesis": "hex resolves addresses via sections rather than program headers / loaded segments.", "id": "r003-crc_gate.O0.x86_64-2", "target": "crc_gate.O0.x86_64", "title": "hex refuses addresses inside a PT_LOAD segment that has no section header (.bss-like runtime table)"}]} -->
