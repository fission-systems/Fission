---
need_id: "decompile-main-renders-data-rel-a3795c"
title: "decompile of main renders the .data.rel.ro dispatch table as raw address arithmetic (16910368 + i<<4)"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["dispatch_table.O2.aarch64"]
observations: ["r003-dispatch_table.O2.aarch64-3"]
first_round: 3
last_round: 3
cluster_key: "a3795c4720"
probe: "probes/decompile-main-renders-data-rel-a3795c.probe.json"
acceptance: "probes/decompile-main-renders-data-rel-a3795c.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decompile of main renders the .data.rel.ro dispatch table as raw address arithmetic (16910368 + i<<4)

## Symptom

**Expected:** Table at 0x1020820 recognised as a 16-byte-stride struct array (fn ptr + int arg) and named/typed, so the calls read as table[idx].fn(x, table[idx].arg).

**Actual:** Each lookup is written as *(ulong*)(16910368 + ((idx) << 4)) and the 4-byte arg is a field of an anonymous packed struct s12; the table contents are never shown, so the handler identities and constants are only recoverable by hand-decoding bytes with hex.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10105ac"
  ],
  "contract": false,
  "expect": [
    {
      "exit_in": [
        0
      ]
    },
    {
      "stdout": "contains",
      "value": "16910368"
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
    "0x10105ac"
  ],
  "contract": false,
  "expect": [
    {
      "exit_in": [
        0
      ]
    },
    {
      "stdout": "not_contains",
      "value": "16910368"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-dispatch_table.O2.aarch64-3` (dispatch_table.O2.aarch64) — `./fission decomp challenge.elf --addr 0x10105ac`: decompile of main renders the .data.rel.ro dispatch table as raw address arithmetic (16910368 + i<<4)

## Hypothesis (advisory, not binding on the builder)

- No automatic or user-supplied data-table typing; the .data.rel.ro pointers are not resolved to function symbols (they are not even listed as functions).

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-dispatch_table.O2.aarch64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-dispatch_table.O2.aarch64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Each lookup is written as *(ulong*)(16910368 + ((idx) << 4)) and the 4-byte arg is a field of an anonymous packed struct s12; the table contents are never shown, so the handler identities and constants are only recoverable by hand-decoding bytes with hex.", "command": "./fission decomp challenge.elf --addr 0x10105ac", "expectation": "Table at 0x1020820 recognised as a 16-byte-stride struct array (fn ptr + int arg) and named/typed, so the calls read as table[idx].fn(x, table[idx].arg).", "hypothesis": "No automatic or user-supplied data-table typing; the .data.rel.ro pointers are not resolved to function symbols (they are not even listed as functions).", "id": "r003-dispatch_table.O2.aarch64-3", "target": "dispatch_table.O2.aarch64", "title": "decompile of main renders the .data.rel.ro dispatch table as raw address arithmetic (16910368 + i<<4)"}]} -->
