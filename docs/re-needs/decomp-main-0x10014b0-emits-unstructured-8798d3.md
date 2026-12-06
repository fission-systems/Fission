---
need_id: "decomp-main-0x10014b0-emits-unstructured-8798d3"
title: "decomp of main (0x10014b0) emits unstructured goto-style control flow with uninitialized variables; the Collatz loop and the gcd loop are not recovered"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["recursion.O2.x86_64"]
observations: ["r003-recursion.O2.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "8798d334ca"
probe: "probes/decomp-main-0x10014b0-emits-unstructured-8798d3.probe.json"
acceptance: "probes/decomp-main-0x10014b0-emits-unstructured-8798d3.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of main (0x10014b0) emits unstructured goto-style control flow with uninitialized variables; the Collatz loop and the gcd loop are not recovered

## Symptom

**Expected:** A readable main: argv parse loop, a while loop computing Collatz steps (3n+1 / n/2), a popcount loop, a Euclid gcd loop with 1071, and the comparisons against 111, 4 and 9 with the puts calls.

**Actual:** Output has broken flow: `goto block_1001581;` jumps into a label emitted from inside a `while(1)` break, variables read before being set (uVar162, uVar45 used as initial values), `rax` used as a loop counter, and `rax = (uint8_t *)(rax) + 2` style nonsense. The control flow for the multiply-by-3 Collatz step (cmovz) is dropped, so the logic is not recoverable from the pseudocode without reading the disassembly.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10014b0",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "goto"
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
    "0x10014b0",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "goto"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-recursion.O2.x86_64-1` (recursion.O2.x86_64) — `./fission decomp challenge.elf --addr 0x10014b0`: decomp of main (0x10014b0) emits unstructured goto-style control flow with uninitialized variables; the Collatz loop and the gcd loop are not recovered

## Hypothesis (advisory, not binding on the builder)

- cmov lowering and the shared exit block (0x1581 reached from three predecessors with different EDX values) are not being structured; the phi-like EDX/EAX merge is turned into undefined variables.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-recursion.O2.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-recursion.O2.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output has broken flow: `goto block_1001581;` jumps into a label emitted from inside a `while(1)` break, variables read before being set (uVar162, uVar45 used as initial values), `rax` used as a loop counter, and `rax = (uint8_t *)(rax) + 2` style nonsense. The control flow for the multiply-by-3 Collatz step (cmovz) is dropped, so the logic is not recoverable from the pseudocode without reading the disassembly.", "command": "./fission decomp challenge.elf --addr 0x10014b0", "expectation": "A readable main: argv parse loop, a while loop computing Collatz steps (3n+1 / n/2), a popcount loop, a Euclid gcd loop with 1071, and the comparisons against 111, 4 and 9 with the puts calls.", "hypothesis": "cmov lowering and the shared exit block (0x1581 reached from three predecessors with different EDX values) are not being structured; the phi-like EDX/EAX merge is turned into undefined variables.", "id": "r003-recursion.O2.x86_64-1", "target": "recursion.O2.x86_64", "title": "decomp of main (0x10014b0) emits unstructured goto-style control flow with uninitialized variables; the Collatz loop and the gcd loop are not recovered"}]} -->
