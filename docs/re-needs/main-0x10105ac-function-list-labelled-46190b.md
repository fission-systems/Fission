---
need_id: "main-0x10105ac-function-list-labelled-46190b"
title: "main at 0x10105ac is not a function in the list; it is labelled as eh_frame data"
status: "open"
category: "wrong"
track: "tooling"
subcommand: "list"
evidence: "static"
split_predicate: false
instances: 1
targets: ["dispatch_table.Os.aarch64"]
observations: ["r003-dispatch_table.Os.aarch64-2"]
first_round: 3
last_round: 3
cluster_key: "46190be7c6"
probe: "probes/main-0x10105ac-function-list-labelled-46190b.probe.json"
acceptance: "probes/main-0x10105ac-function-list-labelled-46190b.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# main at 0x10105ac is not a function in the list; it is labelled as eh_frame data

## Symptom

**Expected:** The function passed to __libc_start_main from _start (0x10105ac, which takes argc/argv) should be listed as a function and be the callee in _start, not a data global.

**Actual:** list shows 0x10105ac only as kind eh_frame, size 224, name empty; decomp of _start declares `unsigned long long sub_10105ac;` as a data variable and passes &sub_10105ac to sub_1010750. info reports 8 functions and main is absent. Only the explicit --addr decomp reveals it.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "list",
    "{{BIN}}",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "op": "contains",
      "path": "[*].kind",
      "value": "eh_frame"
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
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "eh_frame"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-dispatch_table.Os.aarch64-2` (dispatch_table.Os.aarch64) — `./fission list challenge.elf --json`: main at 0x10105ac is not a function in the list; it is labelled as eh_frame data

## Hypothesis (advisory, not binding on the builder)

- The .eh_frame FDE range covering 0x10105ac is taken as a data/unwind region and blocks function discovery; the main address extracted from __libc_start_main's first argument is not used as a function seed.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-dispatch_table.Os.aarch64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-dispatch_table.Os.aarch64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "list shows 0x10105ac only as kind eh_frame, size 224, name empty; decomp of _start declares `unsigned long long sub_10105ac;` as a data variable and passes &sub_10105ac to sub_1010750. info reports 8 functions and main is absent. Only the explicit --addr decomp reveals it.", "command": "./fission list challenge.elf --json", "expectation": "The function passed to __libc_start_main from _start (0x10105ac, which takes argc/argv) should be listed as a function and be the callee in _start, not a data global.", "hypothesis": "The .eh_frame FDE range covering 0x10105ac is taken as a data/unwind region and blocks function discovery; the main address extracted from __libc_start_main's first argument is not used as a function seed.", "id": "r003-dispatch_table.Os.aarch64-2", "target": "dispatch_table.Os.aarch64", "title": "main at 0x10105ac is not a function in the list; it is labelled as eh_frame data"}]} -->
