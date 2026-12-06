---
need_id: "sandbox-coverage-reports-block-addresses-79b778"
title: "sandbox --coverage reports block addresses as bare decimal integers, and ttd_state registers are decimal too"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "sandbox"
evidence: "emulator"
split_predicate: false
instances: 1
targets: ["multi_fn.Os.aarch64"]
observations: ["r003-multi_fn.Os.aarch64-4"]
first_round: 3
last_round: 3
cluster_key: "79b778db50"
probe: "probes/sandbox-coverage-reports-block-addresses-79b778.probe.json"
acceptance: "probes/sandbox-coverage-reports-block-addresses-79b778.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# sandbox --coverage reports block addresses as bare decimal integers, and ttd_state registers are decimal too

## Symptom

**Expected:** coverage blocks as hex addresses (matching disasm/decomp output), so they can be compared with code addresses without arithmetic

**Actual:** coverage.blocks is a list like 16844296; I had to convert by hand (minus 0x1000000) to see that 0x1010608 was reached and 0x1010610 was not. ttd_state.registers are also decimal, with no hint that they are unsigned 64-bit.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "sandbox",
    "{{BIN}}",
    "--json",
    "--coverage",
    "--",
    "bob:1b3a"
  ],
  "contract": false,
  "expect": [
    {
      "exit_in": [
        0,
        1
      ]
    },
    {
      "stdout": "contains",
      "value": "blocks_executed"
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
    "sandbox",
    "{{BIN}}",
    "--json",
    "--coverage",
    "--",
    "bob:1b3a"
  ],
  "contract": false,
  "expect": [
    {
      "exit_in": [
        0,
        1
      ]
    },
    {
      "stdout": "contains",
      "value": "0x1010608"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-multi_fn.Os.aarch64-4` (multi_fn.Os.aarch64) — `./fission sandbox challenge.elf --json --coverage -- bob:1b3a`: sandbox --coverage reports block addresses as bare decimal integers, and ttd_state registers are decimal too

## Hypothesis (advisory, not binding on the builder)

- Raw JSON integers were passed through without the hex formatting used elsewhere in the CLI.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-multi_fn.Os.aarch64-4` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-multi_fn.Os.aarch64-4` admitted at `e8e36012b6ac`"], "instances": [{"actual": "coverage.blocks is a list like 16844296; I had to convert by hand (minus 0x1000000) to see that 0x1010608 was reached and 0x1010610 was not. ttd_state.registers are also decimal, with no hint that they are unsigned 64-bit.", "command": "./fission sandbox challenge.elf --json --coverage -- bob:1b3a", "expectation": "coverage blocks as hex addresses (matching disasm/decomp output), so they can be compared with code addresses without arithmetic", "hypothesis": "Raw JSON integers were passed through without the hex formatting used elsewhere in the CLI.", "id": "r003-multi_fn.Os.aarch64-4", "target": "multi_fn.Os.aarch64", "title": "sandbox --coverage reports block addresses as bare decimal integers, and ttd_state registers are decimal too"}]} -->
