---
need_id: "disasm-addr-function-start-defaults-d3dc37"
title: "disasm --addr on a function start defaults to 20 instructions, silently truncating; the function size is only shown with --function"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "disasm"
evidence: "static"
split_predicate: false
instances: 3
targets: ["frame_parser.O2.x86_64", "serial_check.O2.aarch64", "strobf.Os.x86_64"]
observations: ["r003-frame_parser.O2.x86_64-3", "r003-serial_check.O2.aarch64-3", "r003-strobf.Os.x86_64-3"]
first_round: 3
last_round: 3
cluster_key: "d3dc371acf"
probe: "probes/disasm-addr-function-start-defaults-d3dc37.probe.json"
acceptance: "probes/disasm-addr-function-start-defaults-d3dc37.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# disasm --addr on a function start defaults to 20 instructions, silently truncating; the function size is only shown with --function

## Symptom

**Expected:** Disassembling a function start shows the whole function, or at least says it was truncated and how many instructions remain.

**Actual:** Output shows only the first 20 instructions and gives no hint that the function is 575 bytes; the full view needed a second, undiscovered flag --function.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "disasm",
    "{{BIN}}",
    "--addr",
    "0x1001590"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "Total instructions"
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
    "disasm",
    "{{BIN}}",
    "--addr",
    "0x1001590"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "truncated"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-frame_parser.O2.x86_64-3` (frame_parser.O2.x86_64) — `./fission disasm challenge.elf --addr 0x1001590`: disasm --addr on a function start defaults to 20 instructions, silently truncating; the function size is only shown with --function
- `r003-serial_check.O2.aarch64-3` (serial_check.O2.aarch64) — `./fission disasm challenge.elf --addr 0x1010544`: disasm defaults to 20 instructions and silently truncates long functions; --function flag is not the default
- `r003-strobf.Os.x86_64-3` (strobf.Os.x86_64) — `./fission disasm challenge.elf --addr 0x100154c`: disasm without --function silently stops at 20 instructions, cutting through the middle of main

## Hypothesis (advisory, not binding on the builder)

- Default -n 20 is applied even when a function is known at the address.
- Default count of 20 is applied without a trailer message.
- The default is a fixed instruction count (-n default 20), and the CLI does not report that it stopped early.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-frame_parser.O2.x86_64-3` admitted at `e8e36012b6ac`
- round 3: `r003-serial_check.O2.aarch64-3` admitted at `e8e36012b6ac`
- round 3: `r003-strobf.Os.x86_64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-frame_parser.O2.x86_64-3` admitted at `e8e36012b6ac`", "round 3: `r003-serial_check.O2.aarch64-3` admitted at `e8e36012b6ac`", "round 3: `r003-strobf.Os.x86_64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output shows only the first 20 instructions and gives no hint that the function is 575 bytes; the full view needed a second, undiscovered flag --function.", "command": "./fission disasm challenge.elf --addr 0x1001590", "expectation": "Disassembling a function start shows the whole function, or at least says it was truncated and how many instructions remain.", "hypothesis": "Default -n 20 is applied even when a function is known at the address.", "id": "r003-frame_parser.O2.x86_64-3", "target": "frame_parser.O2.x86_64", "title": "disasm --addr on a function start defaults to 20 instructions, silently truncating; the function size is only shown with --function"}, {"actual": "Output stops after 20 instructions with no truncation notice, so I had to page manually with --addr/-n in several calls to read the 200-instruction main. The hidden --function flag would have given the whole function in one call, but nothing in the default output points to it.", "command": "./fission disasm challenge.elf --addr 0x1010544", "expectation": "Either the full function (the help says --function disassembles the whole function) or a clear 'truncated, N more instructions' marker.", "hypothesis": "Default count of 20 is applied without a trailer message.", "id": "r003-serial_check.O2.aarch64-3", "target": "serial_check.O2.aarch64", "title": "disasm defaults to 20 instructions and silently truncates long functions; --function flag is not the default"}, {"actual": "Output ends after 20 instructions with no truncation notice. I only noticed that the output was cut when the decompiled branch targets (0x1001670, 0x16b4) did not appear; I then had to pass -n 130 with a manual cut to read the rest. --function works well but is not the default and is not mentioned in the default output.", "command": "./fission disasm challenge.elf --addr 0x100154c", "expectation": "Either disassemble the whole function by default, or print a clear 'truncated: N more instructions, use --function or -n' notice.", "hypothesis": "The default is a fixed instruction count (-n default 20), and the CLI does not report that it stopped early.", "id": "r003-strobf.Os.x86_64-3", "target": "strobf.Os.x86_64", "title": "disasm without --function silently stops at 20 instructions, cutting through the middle of main"}]} -->
