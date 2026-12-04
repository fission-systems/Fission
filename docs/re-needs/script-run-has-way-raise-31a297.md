---
need_id: "script-run-has-way-raise-31a297"
title: "script run has no way to raise the Rhai operation limit, so a 17^4 meet-in-the-middle search aborts with 'Too many operations'"
status: "open"
category: "missing"
track: "tooling"
subcommand: "script"
evidence: "static"
split_predicate: false
instances: 1
targets: ["switch_router.Os.aarch64"]
observations: ["r003-switch_router.Os.aarch64-1"]
first_round: 3
last_round: 3
cluster_key: "31a2970ec6"
probe: "probes/script-run-has-way-raise-31a297.probe.json"
acceptance: "probes/script-run-has-way-raise-31a297.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# script run has no way to raise the Rhai operation limit, so a 17^4 meet-in-the-middle search aborts with 'Too many operations'

## Symptom

**Expected:** A Rhai script doing ~100k-iteration search loops over integers should either finish or expose an option (e.g. --max-operations) to raise the budget.

**Actual:** Forward table build (17^4 iterations) completed, then the backward nested loops failed with '[error] Too many operations (line 62, position 26)' and status Error, findings 0. No CLI flag in script run --help controls the limit (only --timeout-ms, which is wall-clock).

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "script",
    "run",
    "{{BIN}}",
    "--script",
    "notes/solve.rhai"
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
      "stdout": "not_contains",
      "value": "Too many operations"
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
    "script",
    "run",
    "{{BIN}}",
    "--script",
    "notes/solve.rhai"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "solutions"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-switch_router.Os.aarch64-1` (switch_router.Os.aarch64) — `./fission script run challenge.elf --script notes/solve.rhai`: script run has no way to raise the Rhai operation limit, so a 17^4 meet-in-the-middle search aborts with 'Too many operations'

## Hypothesis (advisory, not binding on the builder)

- Rhai engine is built with a fixed max_operations cap; it is not exposed in the script run options.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-switch_router.Os.aarch64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-switch_router.Os.aarch64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Forward table build (17^4 iterations) completed, then the backward nested loops failed with '[error] Too many operations (line 62, position 26)' and status Error, findings 0. No CLI flag in script run --help controls the limit (only --timeout-ms, which is wall-clock).", "command": "./fission script run challenge.elf --script notes/solve.rhai", "expectation": "A Rhai script doing ~100k-iteration search loops over integers should either finish or expose an option (e.g. --max-operations) to raise the budget.", "hypothesis": "Rhai engine is built with a fixed max_operations cap; it is not exposed in the script run options.", "id": "r003-switch_router.Os.aarch64-1", "target": "switch_router.Os.aarch64", "title": "script run has no way to raise the Rhai operation limit, so a 17^4 meet-in-the-middle search aborts with 'Too many operations'"}]} -->
