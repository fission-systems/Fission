---
need_id: "decomp-main-0x10104bc-garbled-undefined-ffc06e"
title: "decomp of main (0x10104bc) is garbled: undefined loop variables, goto spaghetti, and a hex-digit expression that is not the digit value"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["multi_fn.Os.aarch64"]
observations: ["r003-multi_fn.Os.aarch64-3"]
first_round: 3
last_round: 3
cluster_key: "ffc06ef882"
probe: "probes/decomp-main-0x10104bc-garbled-undefined-ffc06e.probe.json"
acceptance: "probes/decomp-main-0x10104bc-garbled-undefined-ffc06e.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of main (0x10104bc) is garbled: undefined loop variables, goto spaghetti, and a hex-digit expression that is not the digit value

## Symptom

**Expected:** readable control flow for the string scan, the hex parse (digit = c-'0' or c-'a'+10, shifted into an accumulator) and the mixing loops

**Actual:** variables such as xVar75 are read before any assignment, the hex parse uses (x15 + c) instead of the digit value, and the body is a web of goto block_ labels. Only the disassembly made the algorithm recoverable.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10104bc"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "goto block_"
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
    "0x10104bc"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "goto block_"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-multi_fn.Os.aarch64-3` (multi_fn.Os.aarch64) — `./fission decomp challenge.elf --addr 0x10104bc`: decomp of main (0x10104bc) is garbled: undefined loop variables, goto spaghetti, and a hex-digit expression that is not the digit value

## Hypothesis (advisory, not binding on the builder)

- Loop/phi recovery fails on this optimized AArch64 code (csinc, cmn-carry tests, post-indexed loads), so the register-to-variable mapping is wrong across loop back-edges.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-multi_fn.Os.aarch64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-multi_fn.Os.aarch64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "variables such as xVar75 are read before any assignment, the hex parse uses (x15 + c) instead of the digit value, and the body is a web of goto block_ labels. Only the disassembly made the algorithm recoverable.", "command": "./fission decomp challenge.elf --addr 0x10104bc", "expectation": "readable control flow for the string scan, the hex parse (digit = c-'0' or c-'a'+10, shifted into an accumulator) and the mixing loops", "hypothesis": "Loop/phi recovery fails on this optimized AArch64 code (csinc, cmn-carry tests, post-indexed loads), so the register-to-variable mapping is wrong across loop back-edges.", "id": "r003-multi_fn.Os.aarch64-3", "target": "multi_fn.Os.aarch64", "title": "decomp of main (0x10104bc) is garbled: undefined loop variables, goto spaghetti, and a hex-digit expression that is not the digit value"}]} -->
