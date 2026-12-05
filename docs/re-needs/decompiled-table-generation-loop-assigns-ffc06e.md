---
need_id: "decompiled-table-generation-loop-assigns-ffc06e"
title: "Decompiled table-generation loop assigns x15 (never set) instead of the computed w15 value"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["crc_gate.Os.aarch64"]
observations: ["r003-crc_gate.Os.aarch64-2"]
first_round: 3
last_round: 3
cluster_key: "ffc06ef882"
probe: "probes/decompiled-table-generation-loop-assigns-ffc06e.probe.json"
acceptance: "probes/decompiled-table-generation-loop-assigns-ffc06e.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# Decompiled table-generation loop assigns x15 (never set) instead of the computed w15 value

## Symptom

**Expected:** CRC table fill stores the computed value (w15 after 8 shift/xor steps) into the table: '*(uchar *)(x11 + x12) = (uchar)w15;' or equivalent

**Actual:** output has '*(uchar *)(x11 + x12) = (uchar)x15;' while x15 is never assigned in the function; the inner 8-iteration loop's result (w15) is dropped, so the table looks like zeros/undefined. Also the loop bound/termination of the final name loop (x9 - 1 - 1) is hard to follow. The disassembly shows strb w15,[x11,x12] clearly.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x101054c"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "(uchar)x15"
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
    "0x101054c"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "(uchar)x15"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-crc_gate.Os.aarch64-2` (crc_gate.Os.aarch64) — `./fission decomp challenge.elf --addr 0x101054c`: Decompiled table-generation loop assigns x15 (never set) instead of the computed w15 value

## Hypothesis (advisory, not binding on the builder)

- Register-width aliasing: w15 is written by csel into the low 32 bits of x15 but the store uses x15 as the 64-bit source; the decompiler picks a different varnode than the one defined in the loop.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-crc_gate.Os.aarch64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-crc_gate.Os.aarch64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "output has '*(uchar *)(x11 + x12) = (uchar)x15;' while x15 is never assigned in the function; the inner 8-iteration loop's result (w15) is dropped, so the table looks like zeros/undefined. Also the loop bound/termination of the final name loop (x9 - 1 - 1) is hard to follow. The disassembly shows strb w15,[x11,x12] clearly.", "command": "./fission decomp challenge.elf --addr 0x101054c", "expectation": "CRC table fill stores the computed value (w15 after 8 shift/xor steps) into the table: '*(uchar *)(x11 + x12) = (uchar)w15;' or equivalent", "hypothesis": "Register-width aliasing: w15 is written by csel into the low 32 bits of x15 but the store uses x15 as the 64-bit source; the decompiler picks a different varnode than the one defined in the loop.", "id": "r003-crc_gate.Os.aarch64-2", "target": "crc_gate.Os.aarch64", "title": "Decompiled table-generation loop assigns x15 (never set) instead of the computed w15 value"}]} -->
