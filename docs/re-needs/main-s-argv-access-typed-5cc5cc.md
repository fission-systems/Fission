---
need_id: "main-s-argv-access-typed-5cc5cc"
title: "main's argv access is typed as integer arithmetic on a long long pointer slot"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["vault.O0.x86_64"]
observations: ["r003-vault.O0.x86_64-4"]
first_round: 3
last_round: 3
cluster_key: "5cc5cc26ce"
probe: "probes/main-s-argv-access-typed-5cc5cc.probe.json"
acceptance: "probes/main-s-argv-access-typed-5cc5cc.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# main's argv access is typed as integer arithmetic on a long long pointer slot

## Symptom

**Expected:** argv[1] shown as argv[1] / a char** index, with the stack slot holding argv typed as a pointer.

**Actual:** Output is '*(unsigned long long *)(*slot_50 + 8)' where slot_50 is long long*, so argv is dereferenced as an integer plus 8 bytes; the argument check and the strlen call are hard to read, and argc is shown as 'int * slot_58'.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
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
      "value": "*slot_50 + 8"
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
    "decomp",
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
      "value": "*slot_50 + 8"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-vault.O0.x86_64-4` (vault.O0.x86_64) — `./fission decomp challenge.elf --addr 0x1001590`: main's argv access is typed as integer arithmetic on a long long pointer slot

## Hypothesis (advisory, not binding on the builder)

- Stack-slot type recovery does not propagate the char** parameter type from main's signature to the stored copy of argv.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-vault.O0.x86_64-4` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-vault.O0.x86_64-4` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output is '*(unsigned long long *)(*slot_50 + 8)' where slot_50 is long long*, so argv is dereferenced as an integer plus 8 bytes; the argument check and the strlen call are hard to read, and argc is shown as 'int * slot_58'.", "command": "./fission decomp challenge.elf --addr 0x1001590", "expectation": "argv[1] shown as argv[1] / a char** index, with the stack slot holding argv typed as a pointer.", "hypothesis": "Stack-slot type recovery does not propagate the char** parameter type from main's signature to the stored copy of argv.", "id": "r003-vault.O0.x86_64-4", "target": "vault.O0.x86_64", "title": "main's argv access is typed as integer arithmetic on a long long pointer slot"}]} -->
