---
need_id: "list-shows-named-function-main-54130b"
title: "list shows no named function for main (0x10104c4); only an unnamed eh_frame entry, and main is only discoverable by reading _start's adr operands"
status: "open"
category: "missing"
track: "tooling"
subcommand: "list"
evidence: "static"
split_predicate: false
instances: 1
targets: ["multi_fn.O2.aarch64"]
observations: ["r003-multi_fn.O2.aarch64-3"]
first_round: 3
last_round: 3
cluster_key: "54130bb657"
probe: "probes/list-shows-named-function-main-54130b.probe.json"
acceptance: "probes/list-shows-named-function-main-54130b.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# list shows no named function for main (0x10104c4); only an unnamed eh_frame entry, and main is only discoverable by reading _start's adr operands

## Symptom

**Expected:** main, passed to __libc_start_main from _start, is recognised as a function (or at least named/typed as main) in the function list

**Actual:** list returns _start, an eh_frame entry at 0x10104c4 with empty name, and sub_10106dc as sleigh-scan-inferred. No main; I had to disassemble _start to learn main=0x10104c4 and init=0x10106dc.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "list",
    "{{BIN}}",
    "--json"
  ],
  "contract": true,
  "expect": [
    {
      "exit": 0
    },
    {
      "op": "contains",
      "path": "data[*].address",
      "value": "0x10104c4"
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
    "list",
    "{{BIN}}",
    "--json"
  ],
  "contract": true,
  "expect": [
    {
      "exit": 0
    },
    {
      "op": "not_contains",
      "path": "data[*].kind",
      "value": "eh_frame"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-multi_fn.O2.aarch64-3` (multi_fn.O2.aarch64) — `./fission list challenge.elf --json`: list shows no named function for main (0x10104c4); only an unnamed eh_frame entry, and main is only discoverable by reading _start's adr operands

## Hypothesis (advisory, not binding on the builder)

- Function discovery does not follow the libc_start_main argument pointer from the entry stub; eh_frame entries with empty names are not promoted to functions

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-multi_fn.O2.aarch64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-multi_fn.O2.aarch64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "list returns _start, an eh_frame entry at 0x10104c4 with empty name, and sub_10106dc as sleigh-scan-inferred. No main; I had to disassemble _start to learn main=0x10104c4 and init=0x10106dc.", "command": "./fission list challenge.elf --json", "expectation": "main, passed to __libc_start_main from _start, is recognised as a function (or at least named/typed as main) in the function list", "hypothesis": "Function discovery does not follow the libc_start_main argument pointer from the entry stub; eh_frame entries with empty names are not promoted to functions", "id": "r003-multi_fn.O2.aarch64-3", "target": "multi_fn.O2.aarch64", "title": "list shows no named function for main (0x10104c4); only an unnamed eh_frame entry, and main is only discoverable by reading _start's adr operands"}]} -->
