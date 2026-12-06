---
need_id: "disasm-silently-stops-after-20-aa629f"
title: "disasm silently stops after 20 instructions by default, truncating function listings"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "disasm"
evidence: "static"
split_predicate: false
instances: 1
targets: ["multi_fn.O2.x86_64"]
observations: ["r003-multi_fn.O2.x86_64-3"]
first_round: 3
last_round: 3
cluster_key: "aa629fa370"
probe: "probes/disasm-silently-stops-after-20-aa629f.probe.json"
acceptance: "probes/disasm-silently-stops-after-20-aa629f.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# disasm silently stops after 20 instructions by default, truncating function listings

## Symptom

**Expected:** Disassembling a function's start address should show the function, or at least say the output was truncated at the default count of 20.

**Actual:** Only 20 instructions printed, with no truncation notice; the rest of main (up to 0x10017ab) was missing until I passed -n 150 and then -n 200 at other addresses. Easy to misread a partial listing as the whole function.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "disasm",
    "{{BIN}}",
    "--addr",
    "0x10014b0",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "0x0000010017e0"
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
    "0x10014b0",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "0x000001001603"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-multi_fn.O2.x86_64-3` (multi_fn.O2.x86_64) — `./fission disasm challenge.elf --addr 0x10014b0`: disasm silently stops after 20 instructions by default, truncating function listings

## Hypothesis (advisory, not binding on the builder)

- Default -n 20 is applied even when the address is a function entry; --function exists but is not mentioned in the usage line.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-multi_fn.O2.x86_64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-multi_fn.O2.x86_64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Only 20 instructions printed, with no truncation notice; the rest of main (up to 0x10017ab) was missing until I passed -n 150 and then -n 200 at other addresses. Easy to misread a partial listing as the whole function.", "command": "./fission disasm challenge.elf --addr 0x10014b0", "expectation": "Disassembling a function's start address should show the function, or at least say the output was truncated at the default count of 20.", "hypothesis": "Default -n 20 is applied even when the address is a function entry; --function exists but is not mentioned in the usage line.", "id": "r003-multi_fn.O2.x86_64-3", "target": "multi_fn.O2.x86_64", "title": "disasm silently stops after 20 instructions by default, truncating function listings"}]} -->
