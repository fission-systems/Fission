---
need_id: "aarch64-decompile-drops-state-feedback-de04d8"
title: "AArch64 decompile drops state feedback: x9 (loop state) is never updated from the ldrb w9 result"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["state_machine.O2.aarch64"]
observations: ["r003-state_machine.O2.aarch64-1"]
first_round: 3
last_round: 3
cluster_key: "de04d84150"
probe: "probes/aarch64-decompile-drops-state-feedback-de04d8.probe.json"
acceptance: "probes/aarch64-decompile-drops-state-feedback-de04d8.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# AArch64 decompile drops state feedback: x9 (loop state) is never updated from the ldrb w9 result

## Symptom

**Expected:** The DFA loop should show the table load result feeding the next iteration's table index (x9 = loaded byte, aliasing x9/w9), i.e. the state is carried across iterations.

**Actual:** Output shows x9 = 0 once before the loop and w9 = *(x12 + (x9 << 2) + sym) with x9 never reassigned, so the transition function looks like a single-state lookup. The asm does 'add x9, x12, x9, LSL #2' then 'ldrb w9, [x9, w11, UXTW]', so w9 writes back into x9 each iteration.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x101052c"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "x9 = 0"
    },
    {
      "stdout": "not_matches",
      "value": "x9 = [^;]*w9"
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
    "0x101052c"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "matches",
      "value": "x9 = [^;]*w9"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-state_machine.O2.aarch64-1` (state_machine.O2.aarch64) — `./fission decomp challenge.elf --addr 0x101052c`: AArch64 decompile drops state feedback: x9 (loop state) is never updated from the ldrb w9 result

## Hypothesis (advisory, not binding on the builder)

- W-register writes (ldrb w9) are not modelled as aliasing the X-register x9 of the same index, so the write to w9 is lost for the next iteration's read of x9.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-state_machine.O2.aarch64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-state_machine.O2.aarch64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output shows x9 = 0 once before the loop and w9 = *(x12 + (x9 << 2) + sym) with x9 never reassigned, so the transition function looks like a single-state lookup. The asm does 'add x9, x12, x9, LSL #2' then 'ldrb w9, [x9, w11, UXTW]', so w9 writes back into x9 each iteration.", "command": "./fission decomp challenge.elf --addr 0x101052c", "expectation": "The DFA loop should show the table load result feeding the next iteration's table index (x9 = loaded byte, aliasing x9/w9), i.e. the state is carried across iterations.", "hypothesis": "W-register writes (ldrb w9) are not modelled as aliasing the X-register x9 of the same index, so the write to w9 is lost for the next iteration's read of x9.", "id": "r003-state_machine.O2.aarch64-1", "target": "state_machine.O2.aarch64", "title": "AArch64 decompile drops state feedback: x9 (loop state) is never updated from the ldrb w9 result"}]} -->
