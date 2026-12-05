---
need_id: "list-reports-real-main-entry-e05236"
title: "list reports the real main (entry's argument, 0x10104c4) as kind eh_frame with no function kind"
status: "open"
category: "wrong"
track: "tooling"
subcommand: "list"
evidence: "static"
split_predicate: false
instances: 1
targets: ["recursion.O2.aarch64"]
observations: ["r003-recursion.O2.aarch64-4"]
first_round: 3
last_round: 3
cluster_key: "e05236b5d7"
probe: "probes/list-reports-real-main-entry-e05236.probe.json"
acceptance: "probes/list-reports-real-main-entry-e05236.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# list reports the real main (entry's argument, 0x10104c4) as kind eh_frame with no function kind

## Symptom

**Expected:** The function that _start passes to __libc_start_main (0x10104c4, argc==2 check, decimal parse) is listed as a function.

**Actual:** Only _start, an eh_frame entry at 0x10104c4 (size 320, the FDE bytes range) and a sleigh-inferred sub at 0x1010604 are listed; the code at 0x10104c4 is never a function, so decomp of it shows a 'sub_10104c4' only when addressed manually.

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
      "op": "not_contains",
      "path": "[*].kind",
      "value": "eh_frame"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-recursion.O2.aarch64-4` (recursion.O2.aarch64) — `./fission list challenge.elf --json`: list reports the real main (entry's argument, 0x10104c4) as kind eh_frame with no function kind

## Hypothesis (advisory, not binding on the builder)

- eh_frame range is taken as data while the same address is code; function discovery does not follow the _start -> __libc_start_main argument.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-recursion.O2.aarch64-4` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-recursion.O2.aarch64-4` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Only _start, an eh_frame entry at 0x10104c4 (size 320, the FDE bytes range) and a sleigh-inferred sub at 0x1010604 are listed; the code at 0x10104c4 is never a function, so decomp of it shows a 'sub_10104c4' only when addressed manually.", "command": "./fission list challenge.elf --json", "expectation": "The function that _start passes to __libc_start_main (0x10104c4, argc==2 check, decimal parse) is listed as a function.", "hypothesis": "eh_frame range is taken as data while the same address is code; function discovery does not follow the _start -> __libc_start_main argument.", "id": "r003-recursion.O2.aarch64-4", "target": "recursion.O2.aarch64", "title": "list reports the real main (entry's argument, 0x10104c4) as kind eh_frame with no function kind"}]} -->
