---
need_id: "hex-count-rejects-hexadecimal-literals-b93632"
title: "hex --count rejects hexadecimal literals such as 0xE0 that --addr accepts"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "hex"
evidence: "static"
split_predicate: false
instances: 1
targets: ["tiny_vm.O2.x86_64"]
observations: ["r003-tiny_vm.O2.x86_64-3"]
first_round: 3
last_round: 3
cluster_key: "b9363253ea"
probe: "probes/hex-count-rejects-hexadecimal-literals-b93632.probe.json"
acceptance: "probes/hex-count-rejects-hexadecimal-literals-b93632.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# hex --count rejects hexadecimal literals such as 0xE0 that --addr accepts

## Symptom

**Expected:** --count accepts the same 0x-prefixed numbers as --addr, or the help says it is decimal-only

**Actual:** error: invalid value '0xE0' for '--count <COUNT>': invalid digit found in string (exit 2); I had to convert to decimal 224

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "hex",
    "{{BIN}}",
    "--addr",
    "0x1000400",
    "--count",
    "0xE0"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 2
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
    "0x1000400",
    "--count",
    "0xE0"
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

- `r003-tiny_vm.O2.x86_64-3` (tiny_vm.O2.x86_64) — `./fission hex challenge.elf --addr 0x1000400 --count 0xE0`: hex --count rejects hexadecimal literals such as 0xE0 that --addr accepts

## Hypothesis (advisory, not binding on the builder)

- --count is parsed as plain usize while --addr goes through an address parser that accepts 0x

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-tiny_vm.O2.x86_64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-tiny_vm.O2.x86_64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "error: invalid value '0xE0' for '--count <COUNT>': invalid digit found in string (exit 2); I had to convert to decimal 224", "command": "./fission hex challenge.elf --addr 0x1000400 --count 0xE0", "expectation": "--count accepts the same 0x-prefixed numbers as --addr, or the help says it is decimal-only", "hypothesis": "--count is parsed as plain usize while --addr goes through an address parser that accepts 0x", "id": "r003-tiny_vm.O2.x86_64-3", "target": "tiny_vm.O2.x86_64", "title": "hex --count rejects hexadecimal literals such as 0xE0 that --addr accepts"}]} -->
