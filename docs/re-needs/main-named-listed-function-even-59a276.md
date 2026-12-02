---
need_id: "main-named-listed-function-even-59a276"
title: "main is not named or listed as a function, even though __libc_start_main is called with it (0x1001600)"
status: "open"
category: "missing"
track: "tooling"
subcommand: "list"
evidence: "static"
split_predicate: false
instances: 1
targets: ["tiny_vm"]
observations: ["r001-tiny_vm-3"]
first_round: 1
last_round: 1
cluster_key: "59a2766667"
probe: "probes/main-named-listed-function-even-59a276.probe.json"
acceptance: "probes/main-named-listed-function-even-59a276.acceptance.json"
gated_at: {"cli_sha256": "b4ca7840a6601f800c42aaedf101f047cddf7cc7eab005ccba6103b7f3d6ce8d", "git_dirty": false, "git_head": "b6c5a4a7474080f44f4c75c93b1157fa9bc500cf"}
---

# main is not named or listed as a function, even though __libc_start_main is called with it (0x1001600)

## Symptom

**Expected:** The function passed as main to __libc_start_main (sandbox raw_args shows 16782848 = 0x1001600) should be recognised and named main, so that decomp --name main works.

**Actual:** list has no entry named main; 0x1001600 appears only as an unnamed eh_frame entry. decomp --name main is therefore unusable, and the real VM dispatcher is found only by hand-picking the address.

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
      "value": "\"main\""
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
      "value": "\"main\""
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r001-tiny_vm-3` (tiny_vm) — `./fission list challenge.elf --json`: main is not named or listed as a function, even though __libc_start_main is called with it (0x1001600)

## Hypothesis (advisory, not binding on the builder)

- The loader does not follow the argument of the __libc_start_main call from _start to name the program's main.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 1: `r001-tiny_vm-3` admitted at `b6c5a4a74740`

<!-- repipe-state {"history": ["round 1: `r001-tiny_vm-3` admitted at `b6c5a4a74740`"], "instances": [{"actual": "list has no entry named main; 0x1001600 appears only as an unnamed eh_frame entry. decomp --name main is therefore unusable, and the real VM dispatcher is found only by hand-picking the address.", "command": "./fission list challenge.elf --json", "expectation": "The function passed as main to __libc_start_main (sandbox raw_args shows 16782848 = 0x1001600) should be recognised and named main, so that decomp --name main works.", "hypothesis": "The loader does not follow the argument of the __libc_start_main call from _start to name the program's main.", "id": "r001-tiny_vm-3", "target": "tiny_vm", "title": "main is not named or listed as a function, even though __libc_start_main is called with it (0x1001600)"}]} -->
