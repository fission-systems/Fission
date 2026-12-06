---
need_id: "decomp-crc-table-builder-drops-aabd55"
title: "decomp of CRC-table builder drops the store into the global table and returns an uninitialised value"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["crc_gate.O0.x86_64"]
observations: ["r003-crc_gate.O0.x86_64-3"]
first_round: 3
last_round: 3
cluster_key: "aabd55c4d9"
probe: "probes/decomp-crc-table-builder-drops-aabd55.probe.json"
acceptance: "probes/decomp-crc-table-builder-drops-aabd55.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of CRC-table builder drops the store into the global table and returns an uninitialised value

## Symptom

**Expected:** Pseudocode showing a byte store of the computed entry into the global table at 0x1003ae0 (indexed by the loop counter), since the disassembly does lea RAX,[0x1003ae0]; mov byte ptr [RAX+RCX],DL.

**Actual:** Output has no memory write at all; the loop only updates a local and the function returns an undefined 'rax'. Consumers of the table (sub_1001840 reads from 16792288 = 0x1003ae0) look like a table lookup of an unknown constant, making the CRC algorithm hard to recover from decompilation.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10017b0"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "1003ae0"
    },
    {
      "stdout": "not_contains",
      "value": "16792288"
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
    "0x10017b0"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout_bytes": "ge",
      "value": 1
    },
    {
      "stdout": "matches",
      "value": "16792288|0x1003ae0|1003ae0"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-crc_gate.O0.x86_64-3` (crc_gate.O0.x86_64) — `./fission decomp challenge.elf --addr 0x10017b0`: decomp of CRC-table builder drops the store into the global table and returns an uninitialised value

## Hypothesis (advisory, not binding on the builder)

- The byte store through a lea-computed base plus RCX index is treated as a dead local write; RAX is never tracked as the store base.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-crc_gate.O0.x86_64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-crc_gate.O0.x86_64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output has no memory write at all; the loop only updates a local and the function returns an undefined 'rax'. Consumers of the table (sub_1001840 reads from 16792288 = 0x1003ae0) look like a table lookup of an unknown constant, making the CRC algorithm hard to recover from decompilation.", "command": "./fission decomp challenge.elf --addr 0x10017b0", "expectation": "Pseudocode showing a byte store of the computed entry into the global table at 0x1003ae0 (indexed by the loop counter), since the disassembly does lea RAX,[0x1003ae0]; mov byte ptr [RAX+RCX],DL.", "hypothesis": "The byte store through a lea-computed base plus RCX index is treated as a dead local write; RAX is never tracked as the store base.", "id": "r003-crc_gate.O0.x86_64-3", "target": "crc_gate.O0.x86_64", "title": "decomp of CRC-table builder drops the store into the global table and returns an uninitialised value"}]} -->
