---
need_id: "disasm-addr-silently-stops-after-1bff8f"
title: "disasm --addr silently stops after 20 instructions with no truncation marker"
status: "open"
category: "costly"
track: "perf"
subcommand: "disasm"
evidence: "static"
split_predicate: false
instances: 1
targets: ["frame_parser"]
observations: ["r001-frame_parser-4"]
first_round: 1
last_round: 1
cluster_key: "1bff8f2326"
probe: "probes/disasm-addr-silently-stops-after-1bff8f.probe.json"
acceptance: "probes/disasm-addr-silently-stops-after-1bff8f.acceptance.json"
gated_at: {"cli_sha256": "b4ca7840a6601f800c42aaedf101f047cddf7cc7eab005ccba6103b7f3d6ce8d", "git_dirty": false, "git_head": "b6c5a4a7474080f44f4c75c93b1157fa9bc500cf"}
---

# disasm --addr silently stops after 20 instructions with no truncation marker

## Symptom

**Expected:** the whole function body of main (through its ret) is listed, or the output says how many instructions were omitted and how to get the rest

**Actual:** exactly 20 instructions are printed (0x1001590 .. 0x10015df), then the listing ends with no indicator. Each further chunk had to be requested by hand with a new --addr, which is how I read main in four pieces.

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
      "value": "0x000001001631"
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
      "value": "0x000001001631"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r001-frame_parser-4` (frame_parser) — `./fission disasm challenge.elf --addr 0x1001590`: disasm --addr silently stops after 20 instructions with no truncation marker

## Hypothesis (advisory, not binding on the builder)

- A fixed instruction cap in the disassembly printer without a --function or --count option; --function exists in the help but was not used here.

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 1: `r001-frame_parser-4` admitted at `b6c5a4a74740`

<!-- repipe-state {"history": ["round 1: `r001-frame_parser-4` admitted at `b6c5a4a74740`"], "instances": [{"actual": "exactly 20 instructions are printed (0x1001590 .. 0x10015df), then the listing ends with no indicator. Each further chunk had to be requested by hand with a new --addr, which is how I read main in four pieces.", "command": "./fission disasm challenge.elf --addr 0x1001590", "expectation": "the whole function body of main (through its ret) is listed, or the output says how many instructions were omitted and how to get the rest", "hypothesis": "A fixed instruction cap in the disassembly printer without a --function or --count option; --function exists in the help but was not used here.", "id": "r001-frame_parser-4", "target": "frame_parser", "title": "disasm --addr silently stops after 20 instructions with no truncation marker"}]} -->
