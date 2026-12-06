---
need_id: "decompile-key-checker-treats-4-ffc06e"
title: "Decompile of key checker treats 4-byte dword load at param as struct field access (param_1->field_0) and casts bytes oddly"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["serial_check.O0.x86_64"]
observations: ["r003-serial_check.O0.x86_64-2"]
first_round: 3
last_round: 3
cluster_key: "ffc06ef882"
probe: "probes/decompile-key-checker-treats-4-ffc06e.probe.json"
acceptance: "probes/decompile-key-checker-treats-4-ffc06e.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# Decompile of key checker treats 4-byte dword load at param as struct field access (param_1->field_0) and casts bytes oddly

## Symptom

**Expected:** Compare of a 32-bit little-endian dword load against 0x2d4e5346 ("FSN-") rendered as a dword/memcmp-style comparison on the char* buffer, with no invented struct

**Actual:** Output invents struct s14 and renders 'param_1->field_0 - 760107846 == 0' on a char* parameter; the 'FSN-' prefix check is only recognisable from the magic constant, and a struct with padding is fabricated

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001640"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "field_0"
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
    "0x1001640"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "->field_0"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-serial_check.O0.x86_64-2` (serial_check.O0.x86_64) — `./fission decomp challenge.elf --addr 0x1001640`: Decompile of key checker treats 4-byte dword load at param as struct field access (param_1->field_0) and casts bytes oddly

## Hypothesis (advisory, not binding on the builder)

- Struct-recovery pass promotes repeated offset accesses on the argument into a packed struct and then uses it for the comparison, mixing stack-based and pointer-based typing

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-serial_check.O0.x86_64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-serial_check.O0.x86_64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output invents struct s14 and renders 'param_1->field_0 - 760107846 == 0' on a char* parameter; the 'FSN-' prefix check is only recognisable from the magic constant, and a struct with padding is fabricated", "command": "./fission decomp challenge.elf --addr 0x1001640", "expectation": "Compare of a 32-bit little-endian dword load against 0x2d4e5346 (\"FSN-\") rendered as a dword/memcmp-style comparison on the char* buffer, with no invented struct", "hypothesis": "Struct-recovery pass promotes repeated offset accesses on the argument into a packed struct and then uses it for the comparison, mixing stack-based and pointer-based typing", "id": "r003-serial_check.O0.x86_64-2", "target": "serial_check.O0.x86_64", "title": "Decompile of key checker treats 4-byte dword load at param as struct field access (param_1->field_0) and casts bytes oddly"}]} -->
