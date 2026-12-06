---
need_id: "decomp-sub-1001a10-uses-wrong-64d591"
title: "decomp of sub_1001a10 uses wrong constant multiplier (s+1 instead of k+1); verify diverges"
status: "open"
category: "wrong"
track: "quality"
subcommand: "verify"
evidence: "verifier"
split_predicate: true
instances: 1
targets: ["multi_fn.O0.x86_64"]
observations: ["r003-multi_fn.O0.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "64d5919609"
probe: "probes/decomp-sub-1001a10-uses-wrong-64d591.probe.json"
acceptance: "probes/decomp-sub-1001a10-uses-wrong-64d591.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of sub_1001a10 uses wrong constant multiplier (s+1 instead of k+1); verify diverges

## Symptom

**Expected:** Pseudocode matching machine code: result = (rol16(p1,p2+2) ^ (p1*257) ^ ((p2+1)*933)) % 65536

**Actual:** Decomp shows local_20_sub32 = param_2+2, then ++ before the *933 term, i.e. (p2+3)*933. Emulator gives (p2+1)*933: call 0x1001a10(0,0) returns 0x3a5 (933), decomp model predicts 2799. verify --tier ground-truth reports Diverged on 3 runs.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001a10",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "param_2_sub32 + 2"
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
    "verify",
    "{{BIN}}",
    "--addr",
    "0x1001a10",
    "--tier",
    "ground-truth",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "stdout": "not_contains",
      "value": "Diverged"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-multi_fn.O0.x86_64-1` (multi_fn.O0.x86_64) — `./fission decomp challenge.elf --addr 0x1001a10`: decomp of sub_1001a10 uses wrong constant multiplier (s+1 instead of k+1); verify diverges

## Hypothesis (advisory, not binding on the builder)

- Post-increment of a variable aliased to the parameter-derived temp is modeled as a separate increment; the register/stack slot reuse is mis-modeled.

> **Split predicate:** the probe and the acceptance run different subcommands, so each can be true about a *different* defect. Confirm that the acceptance fails for the reason in the symptom before building against it.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-multi_fn.O0.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-multi_fn.O0.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Decomp shows local_20_sub32 = param_2+2, then ++ before the *933 term, i.e. (p2+3)*933. Emulator gives (p2+1)*933: call 0x1001a10(0,0) returns 0x3a5 (933), decomp model predicts 2799. verify --tier ground-truth reports Diverged on 3 runs.", "command": "./fission decomp challenge.elf --addr 0x1001a10", "expectation": "Pseudocode matching machine code: result = (rol16(p1,p2+2) ^ (p1*257) ^ ((p2+1)*933)) % 65536", "hypothesis": "Post-increment of a variable aliased to the parameter-derived temp is modeled as a separate increment; the register/stack slot reuse is mis-modeled.", "id": "r003-multi_fn.O0.x86_64-1", "target": "multi_fn.O0.x86_64", "title": "decomp of sub_1001a10 uses wrong constant multiplier (s+1 instead of k+1); verify diverges"}]} -->
