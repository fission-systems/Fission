---
need_id: "decomp-main-misstates-polynomial-mulsd-5786b5"
title: "decomp of main misstates the polynomial: mulsd by x emitted where asm multiplies 2.5 by x only (x*x*2.5 instead of 2.5*x)"
status: "open"
category: "wrong"
track: "quality"
subcommand: "verify"
evidence: "verifier"
split_predicate: false
instances: 1
targets: ["float_gate.O0.x86_64"]
observations: ["r003-float_gate.O0.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "5786b568cc"
probe: "probes/decomp-main-misstates-polynomial-mulsd-5786b5.probe.json"
acceptance: "probes/decomp-main-misstates-polynomial-mulsd-5786b5.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of main misstates the polynomial: mulsd by x emitted where asm multiplies 2.5 by x only (x*x*2.5 instead of 2.5*x)

## Symptom

**Expected:** Pseudocode matches machine code: v = x*x + (-(2.5*x)) - 37.5 (asm: movsd XMM1=[0x1000418]; mulsd XMM1,x; sign-flip xor; addsd).

**Actual:** Decompiled as xVar34 = -(xmm1_qa * local_18) where xmm1_qa = tmp_1000418 * local_18 is used as a product with local_18 again, giving -(2.5*x*x); the verifier then reports divergence in main.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "verify",
    "{{BIN}}",
    "--addr",
    "0x1001570",
    "--tier",
    "ground-truth",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit_in": [
        0,
        1
      ]
    },
    {
      "stdout": "contains",
      "value": "Diverged"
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
    "0x1001570",
    "--tier",
    "ground-truth",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit_in": [
        0,
        1
      ]
    },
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

- `r003-float_gate.O0.x86_64-1` (float_gate.O0.x86_64) — `./fission decomp challenge.elf --addr 0x1001570 --json`: decomp of main misstates the polynomial: mulsd by x emitted where asm multiplies 2.5 by x only (x*x*2.5 instead of 2.5*x)

## Hypothesis (advisory, not binding on the builder)

- Register reuse of XMM1 across mulsd/xor/addsd is not propagated correctly; the xmm1_qa temporary is re-multiplied by local_18 in the expression tree.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-float_gate.O0.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-float_gate.O0.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Decompiled as xVar34 = -(xmm1_qa * local_18) where xmm1_qa = tmp_1000418 * local_18 is used as a product with local_18 again, giving -(2.5*x*x); the verifier then reports divergence in main.", "command": "./fission decomp challenge.elf --addr 0x1001570 --json", "expectation": "Pseudocode matches machine code: v = x*x + (-(2.5*x)) - 37.5 (asm: movsd XMM1=[0x1000418]; mulsd XMM1,x; sign-flip xor; addsd).", "hypothesis": "Register reuse of XMM1 across mulsd/xor/addsd is not propagated correctly; the xmm1_qa temporary is re-multiplied by local_18 in the expression tree.", "id": "r003-float_gate.O0.x86_64-1", "target": "float_gate.O0.x86_64", "title": "decomp of main misstates the polynomial: mulsd by x emitted where asm multiplies 2.5 by x only (x*x*2.5 instead of 2.5*x)"}]} -->
