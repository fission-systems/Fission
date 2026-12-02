---
need_id: "verify-ground-truth-reports-diverged-5786b5"
title: "verify ground-truth reports Diverged for main because a machine call at its epilogue is missing from the HIR tree, even though all three runs return the same value"
status: "open"
category: "wrong"
track: "quality"
subcommand: "verify"
evidence: "verifier"
split_predicate: false
instances: 1
targets: ["serial_check"]
observations: ["r001-serial_check-2"]
first_round: 1
last_round: 1
cluster_key: "5786b568cc"
probe: "probes/verify-ground-truth-reports-diverged-5786b5.probe.json"
acceptance: "probes/verify-ground-truth-reports-diverged-5786b5.acceptance.json"
gated_at: {"cli_sha256": "b4ca7840a6601f800c42aaedf101f047cddf7cc7eab005ccba6103b7f3d6ce8d", "git_dirty": false, "git_head": "b6c5a4a7474080f44f4c75c93b1157fa9bc500cf"}
---

# verify ground-truth reports Diverged for main because a machine call at its epilogue is missing from the HIR tree, even though all three runs return the same value

## Symptom

**Expected:** A verdict of verified (or at least no divergence) for a function whose prehir, hir and emulator results all agree (all return 2 in every run).

**Actual:** verdict category 'diverged' with 3 counterexamples, each detail 'hir: machine call #0 at 0x100175d is missing from the tree', while prehir_result, hir_result and emulator_result are all 2. The missing call is the tail call to the puts-like helper at 0x10018e0 on the final path, so the reported divergence is about call bookkeeping, not return values.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "verify",
    "{{BIN}}",
    "--addr",
    "0x1001520",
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
      "value": "missing from the tree"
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
    "0x1001520",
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
      "value": "missing from the tree"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r001-serial_check-2` (serial_check) — `./fission verify challenge.elf --addr 0x1001520 --tier ground-truth --json`: verify ground-truth reports Diverged for main because a machine call at its epilogue is missing from the HIR tree, even though all three runs return the same value

## Hypothesis (advisory, not binding on the builder)

- The HIR lift drops the call node when the call is the last instruction before a shared exit block (0x100175d is reached by jmp from two paths), so the verifier's call-matching finds zero calls on that path.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 1: `r001-serial_check-2` admitted at `b6c5a4a74740`

<!-- repipe-state {"history": ["round 1: `r001-serial_check-2` admitted at `b6c5a4a74740`"], "instances": [{"actual": "verdict category 'diverged' with 3 counterexamples, each detail 'hir: machine call #0 at 0x100175d is missing from the tree', while prehir_result, hir_result and emulator_result are all 2. The missing call is the tail call to the puts-like helper at 0x10018e0 on the final path, so the reported divergence is about call bookkeeping, not return values.", "command": "./fission verify challenge.elf --addr 0x1001520 --tier ground-truth --json", "expectation": "A verdict of verified (or at least no divergence) for a function whose prehir, hir and emulator results all agree (all return 2 in every run).", "hypothesis": "The HIR lift drops the call node when the call is the last instruction before a shared exit block (0x100175d is reached by jmp from two paths), so the verifier's call-matching finds zero calls on that path.", "id": "r001-serial_check-2", "target": "serial_check", "title": "verify ground-truth reports Diverged for main because a machine call at its epilogue is missing from the HIR tree, even though all three runs return the same value"}]} -->
