---
need_id: "decompiler-emits-tautological-ternary-0-ffc06e"
title: "Decompiler emits tautological ternary '? 0 : 0' for a two-way return"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["tiny_vm.O0.x86_64"]
observations: ["r003-tiny_vm.O0.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "ffc06ef882"
probe: "probes/decompiler-emits-tautological-ternary-0-ffc06e.probe.json"
acceptance: "probes/decompiler-emits-tautological-ternary-0-ffc06e.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# Decompiler emits tautological ternary '? 0 : 0' for a two-way return

## Symptom

**Expected:** A conditional whose both arms return the same constant should be simplified to a plain return 0 (or the dead branch removed), not printed as a ternary with identical arms.

**Actual:** Tail of the VM function prints 'return !uVar620 ? 0 : 0;' - a no-op condition with identical arms, which obscures that opcode 0x7f just returns 0.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001650"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "? 0 : 0"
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
    "0x1001650"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "? 0 : 0"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-tiny_vm.O0.x86_64-1` (tiny_vm.O0.x86_64) — `./fission decomp challenge.elf --addr 0x1001650`: Decompiler emits tautological ternary '? 0 : 0' for a two-way return

## Hypothesis (advisory, not binding on the builder)

- Switch/if-chain recovery emits a compare-and-select whose two arms were both constant-folded to 0 without a follow-up simplification pass.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-tiny_vm.O0.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-tiny_vm.O0.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Tail of the VM function prints 'return !uVar620 ? 0 : 0;' - a no-op condition with identical arms, which obscures that opcode 0x7f just returns 0.", "command": "./fission decomp challenge.elf --addr 0x1001650", "expectation": "A conditional whose both arms return the same constant should be simplified to a plain return 0 (or the dead branch removed), not printed as a ternary with identical arms.", "hypothesis": "Switch/if-chain recovery emits a compare-and-select whose two arms were both constant-folded to 0 without a follow-up simplification pass.", "id": "r003-tiny_vm.O0.x86_64-1", "target": "tiny_vm.O0.x86_64", "title": "Decompiler emits tautological ternary '? 0 : 0' for a two-way return"}]} -->
