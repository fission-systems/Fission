---
need_id: "list-report-real-main-function-59a276"
title: "list does not report the real main function (0x100157c); only eh_frame fragments with empty names and size-0 sub_ stubs appear"
status: "open"
category: "missing"
track: "tooling"
subcommand: "list"
evidence: "static"
split_predicate: false
instances: 1
targets: ["frame_parser.Os.x86_64"]
observations: ["r003-frame_parser.Os.x86_64-2"]
first_round: 3
last_round: 3
cluster_key: "59a2766667"
probe: "probes/list-report-real-main-function-59a276.probe.json"
acceptance: "probes/list-report-real-main-function-59a276.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# list does not report the real main function (0x100157c); only eh_frame fragments with empty names and size-0 sub_ stubs appear

## Symptom

**Expected:** Function discovery finds the function that the entry's __libc_start_main call passes as main (0x100157c, 441 bytes), with a size and a name, so it can be decompiled by --name.

**Actual:** Output lists 7 entries: two unnamed eh_frame records (0x1001550, 0x100157c with size 43 and 441) and five sub_ entries at 0x1001738..0x1001793 with size 0 that are mid-function or misaligned addresses. info reports functions: 7. main is not named and the sub_ stubs are noise.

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
      "stdout": "not_contains",
      "value": "\"name\": \"main\""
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
      "stdout": "contains",
      "value": "\"name\": \"main\""
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-frame_parser.Os.x86_64-2` (frame_parser.Os.x86_64) — `./fission list challenge.elf --json`: list does not report the real main function (0x100157c); only eh_frame fragments with empty names and size-0 sub_ stubs appear

## Hypothesis (advisory, not binding on the builder)

- eh_frame FDE records are not promoted to named functions, and the sleigh-scan inference creates stubs inside existing function bodies instead of merging them.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-frame_parser.Os.x86_64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-frame_parser.Os.x86_64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output lists 7 entries: two unnamed eh_frame records (0x1001550, 0x100157c with size 43 and 441) and five sub_ entries at 0x1001738..0x1001793 with size 0 that are mid-function or misaligned addresses. info reports functions: 7. main is not named and the sub_ stubs are noise.", "command": "./fission list challenge.elf --json", "expectation": "Function discovery finds the function that the entry's __libc_start_main call passes as main (0x100157c, 441 bytes), with a size and a name, so it can be decompiled by --name.", "hypothesis": "eh_frame FDE records are not promoted to named functions, and the sleigh-scan inference creates stubs inside existing function bodies instead of merging them.", "id": "r003-frame_parser.Os.x86_64-2", "target": "frame_parser.Os.x86_64", "title": "list does not report the real main function (0x100157c); only eh_frame fragments with empty names and size-0 sub_ stubs appear"}]} -->
