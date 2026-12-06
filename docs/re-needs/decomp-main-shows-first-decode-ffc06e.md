---
need_id: "decomp-main-shows-first-decode-ffc06e"
title: "decomp of main shows first decode loop as constant subtract 92, but the machine code updates the subtrahend each iteration (w11 = 5*w11+3)"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["strobf.Os.aarch64"]
observations: ["r003-strobf.Os.aarch64-1"]
first_round: 3
last_round: 3
cluster_key: "ffc06ef882"
probe: "probes/decomp-main-shows-first-decode-ffc06e.probe.json"
acceptance: "probes/decomp-main-shows-first-decode-ffc06e.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of main shows first decode loop as constant subtract 92, but the machine code updates the subtrahend each iteration (w11 = 5*w11+3)

## Symptom

**Expected:** Decoding loops at 0x1010560/0x10105d4/0x1010628/0x1010688 should show the running subtrahend c = 5*c+3 (mod 256) that the asm does (mul-by-5 via add LSL#2, then +3), not a literal 92 and an unrelated 463 reset.

**Actual:** Loop body shows '- 92' literal for the first 15-byte loop and later loops use 'w11 = (w11 + (w11<<2)) + 3' with a 463 assignment and mislabelled sp-relative names (sp undefined, xVar1/xVar280 aliasing). Following the pseudocode gives the wrong first decoded character set; only the disassembly reveals that the first loop also uses the recurrence (mov w11,#0x5c then add w11,w11,w11,LSL#2; add w11,#3).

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
      "value": "- 92"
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
      "value": "- 92)"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-strobf.Os.aarch64-1` (strobf.Os.aarch64) — `./fission decomp challenge.elf --addr 0x101054c`: decomp of main shows first decode loop as constant subtract 92, but the machine code updates the subtrahend each iteration (w11 = 5*w11+3)

## Hypothesis (advisory, not binding on the builder)

- The decompiler's loop recovery treats the first loop's accumulator as a constant because the register is reset to 0x5c before the loop and the recurrence is folded through a 32-bit temp; SSA/copy-propagation loses the loop-carried value.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-strobf.Os.aarch64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-strobf.Os.aarch64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Loop body shows '- 92' literal for the first 15-byte loop and later loops use 'w11 = (w11 + (w11<<2)) + 3' with a 463 assignment and mislabelled sp-relative names (sp undefined, xVar1/xVar280 aliasing). Following the pseudocode gives the wrong first decoded character set; only the disassembly reveals that the first loop also uses the recurrence (mov w11,#0x5c then add w11,w11,w11,LSL#2; add w11,#3).", "command": "./fission decomp challenge.elf --addr 0x101054c", "expectation": "Decoding loops at 0x1010560/0x10105d4/0x1010628/0x1010688 should show the running subtrahend c = 5*c+3 (mod 256) that the asm does (mul-by-5 via add LSL#2, then +3), not a literal 92 and an unrelated 463 reset.", "hypothesis": "The decompiler's loop recovery treats the first loop's accumulator as a constant because the register is reset to 0x5c before the loop and the recurrence is folded through a 32-bit temp; SSA/copy-propagation loses the loop-carried value.", "id": "r003-strobf.Os.aarch64-1", "target": "strobf.Os.aarch64", "title": "decomp of main shows first decode loop as constant subtract 92, but the machine code updates the subtrahend each iteration (w11 = 5*w11+3)"}]} -->
