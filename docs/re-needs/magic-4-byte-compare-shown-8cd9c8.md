---
need_id: "magic-4-byte-compare-shown-8cd9c8"
title: "Magic 4-byte compare is shown as decimal 760107846 instead of the 'FSN-' string"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["serial_check.Os.x86_64"]
observations: ["r003-serial_check.Os.x86_64-2"]
first_round: 3
last_round: 3
cluster_key: "8cd9c862fc"
probe: "probes/magic-4-byte-compare-shown-8cd9c8.probe.json"
acceptance: "probes/magic-4-byte-compare-shown-8cd9c8.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# Magic 4-byte compare is shown as decimal 760107846 instead of the 'FSN-' string

## Symptom

**Expected:** A 4-byte constant compared against bytes of argv[1] is rendered as a char literal or string ('FSN-'), since the bytes are printable ASCII

**Actual:** uVar50 != 760107846 — the reader must hand-convert to little-endian bytes 46 53 4E 2D to learn the required prefix

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10014ec",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "760107846"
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
    "0x10014ec",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "FSN-"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-serial_check.Os.x86_64-2` (serial_check.Os.x86_64) — `./fission decomp challenge.elf --addr 0x10014ec`: Magic 4-byte compare is shown as decimal 760107846 instead of the 'FSN-' string

## Hypothesis (advisory, not binding on the builder)

- Constants are printed as integers without a printable-bytes heuristic for 32-bit compares.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-serial_check.Os.x86_64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-serial_check.Os.x86_64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "uVar50 != 760107846 \u2014 the reader must hand-convert to little-endian bytes 46 53 4E 2D to learn the required prefix", "command": "./fission decomp challenge.elf --addr 0x10014ec", "expectation": "A 4-byte constant compared against bytes of argv[1] is rendered as a char literal or string ('FSN-'), since the bytes are printable ASCII", "hypothesis": "Constants are printed as integers without a printable-bytes heuristic for 32-bit compares.", "id": "r003-serial_check.Os.x86_64-2", "target": "serial_check.Os.x86_64", "title": "Magic 4-byte compare is shown as decimal 760107846 instead of the 'FSN-' string"}]} -->
