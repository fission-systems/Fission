---
need_id: "decomp-main-drops-final-puts-addc15"
title: "decomp of main drops the final puts call and its string; control flow of the Collatz and digit-parse loops is garbled"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["recursion.Os.aarch64"]
observations: ["r003-recursion.Os.aarch64-2"]
first_round: 3
last_round: 3
cluster_key: "addc15e316"
probe: "probes/decomp-main-drops-final-puts-addc15.probe.json"
acceptance: "probes/decomp-main-drops-final-puts-addc15.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of main drops the final puts call and its string; control flow of the Collatz and digit-parse loops is garbled

## Symptom

**Expected:** Pseudocode that includes the call at 0x10105e0 (bl 0x10106a0 -> puts) with the 'fixed point found' / 'rejected' argument, and a readable while-loop for the n = 3n+1 / n/2 iteration

**Actual:** Output ends after the rejection branch with no print call and no 'fixed point found' string. Loops appear as uninitialized temporaries (xVar26 used before set, x12_low, cy), and 'if (param_1 - 2) return 2' is inverted relative to the cmp/b.ne. Only the disassembly made the logic recoverable.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10104bc",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "fixed point found"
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
    "0x10104bc",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "fixed point found"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-recursion.Os.aarch64-2` (recursion.Os.aarch64) — `./fission decomp challenge.elf --addr 0x10104bc`: decomp of main drops the final puts call and its string; control flow of the Collatz and digit-parse loops is garbled

## Hypothesis (advisory, not binding on the builder)

- Tail block that calls a noreturn-looking PLT/HLE stub (0x10106a0) at the join point is treated as dead; csinc/udiv/msub register-level forms are not being lifted to clean loops.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-recursion.Os.aarch64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-recursion.Os.aarch64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output ends after the rejection branch with no print call and no 'fixed point found' string. Loops appear as uninitialized temporaries (xVar26 used before set, x12_low, cy), and 'if (param_1 - 2) return 2' is inverted relative to the cmp/b.ne. Only the disassembly made the logic recoverable.", "command": "./fission decomp challenge.elf --addr 0x10104bc", "expectation": "Pseudocode that includes the call at 0x10105e0 (bl 0x10106a0 -> puts) with the 'fixed point found' / 'rejected' argument, and a readable while-loop for the n = 3n+1 / n/2 iteration", "hypothesis": "Tail block that calls a noreturn-looking PLT/HLE stub (0x10106a0) at the join point is treated as dead; csinc/udiv/msub register-level forms are not being lifted to clean loops.", "id": "r003-recursion.Os.aarch64-2", "target": "recursion.Os.aarch64", "title": "decomp of main drops the final puts call and its string; control flow of the Collatz and digit-parse loops is garbled"}]} -->
