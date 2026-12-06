---
need_id: "entry-decompile-shows-main-bogus-685621"
title: "Entry decompile shows main as a bogus global and main is never named in list"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "list"
evidence: "static"
split_predicate: false
instances: 1
targets: ["frame_parser.O0.x86_64"]
observations: ["r003-frame_parser.O0.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "6856215474"
probe: "probes/entry-decompile-shows-main-bogus-685621.probe.json"
acceptance: "probes/entry-decompile-shows-main-bogus-685621.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# Entry decompile shows main as a bogus global and main is never named in list

## Symptom

**Expected:** The __libc_start_main call should reference the real main function (0x10015f0), named and decompiled as a function.

**Actual:** Output declares 'unsigned long long sub_10015f0;' as a global variable and passes &sub_10015f0 to __libc_start_main. The list subcommand only shows 0x10015f0 as an unnamed eh_frame entry (kind eh_frame, name empty); no function kind entry exists for main, nor for the parsers at 0x1001690, 0x10017c0, 0x10018e0.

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
      "op": "contains",
      "path": "[*].kind",
      "value": "function"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-frame_parser.O0.x86_64-1` (frame_parser.O0.x86_64) — `./fission decomp challenge.elf --addr 0x10015c0`: Entry decompile shows main as a bogus global and main is never named in list

## Hypothesis (advisory, not binding on the builder)

- main is only reachable via the __libc_start_main argument in a stripped binary; the entry-point analysis does not propagate the callback pointer into function discovery, so it stays an eh_frame-only region.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-frame_parser.O0.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-frame_parser.O0.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output declares 'unsigned long long sub_10015f0;' as a global variable and passes &sub_10015f0 to __libc_start_main. The list subcommand only shows 0x10015f0 as an unnamed eh_frame entry (kind eh_frame, name empty); no function kind entry exists for main, nor for the parsers at 0x1001690, 0x10017c0, 0x10018e0.", "command": "./fission decomp challenge.elf --addr 0x10015c0", "expectation": "The __libc_start_main call should reference the real main function (0x10015f0), named and decompiled as a function.", "hypothesis": "main is only reachable via the __libc_start_main argument in a stripped binary; the entry-point analysis does not propagate the callback pointer into function discovery, so it stays an eh_frame-only region.", "id": "r003-frame_parser.O0.x86_64-1", "target": "frame_parser.O0.x86_64", "title": "Entry decompile shows main as a bogus global and main is never named in list"}]} -->
