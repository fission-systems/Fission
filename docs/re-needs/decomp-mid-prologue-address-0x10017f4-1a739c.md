---
need_id: "decomp-mid-prologue-address-0x10017f4-1a739c"
title: "decomp of the mid-prologue address 0x10017f4 returns an empty body with no instructions lifted"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["tiny_vm"]
observations: ["r001-tiny_vm-2"]
first_round: 1
last_round: 1
cluster_key: "1a739c4c3c"
probe: "probes/decomp-mid-prologue-address-0x10017f4-1a739c.probe.json"
acceptance: "probes/decomp-mid-prologue-address-0x10017f4-1a739c.acceptance.json"
gated_at: {"cli_sha256": "b4ca7840a6601f800c42aaedf101f047cddf7cc7eab005ccba6103b7f3d6ce8d", "git_dirty": false, "git_head": "b6c5a4a7474080f44f4c75c93b1157fa9bc500cf"}
---

# decomp of the mid-prologue address 0x10017f4 returns an empty body with no instructions lifted

## Symptom

**Expected:** Either decompile the enclosing function starting at 0x10017f0, or refuse with a clear error that 0x10017f4 is not a function start. It should not silently emit a body that does not match the machine code.

**Actual:** Emitted 'long long sub_10017f4(...) { long long rax; int local_30; local_30 = rax; return rax; }'. The machine code at that address is push R15 / push R14 / ... with no reference to rax before use; the pseudocode is nonsense and hides the real function body.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10017f4",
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
      "value": "return rax"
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
    "0x10017f4",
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
      "value": "return rax"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r001-tiny_vm-2` (tiny_vm) — `./fission decomp challenge.elf --addr 0x10017f4`: decomp of the mid-prologue address 0x10017f4 returns an empty body with no instructions lifted

## Hypothesis (advisory, not binding on the builder)

- Decompiler accepts any address as a function entry and does not pick up the containing function from the eh_frame/prologue at 0x10017f0.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 1: `r001-tiny_vm-2` admitted at `b6c5a4a74740`

<!-- repipe-state {"history": ["round 1: `r001-tiny_vm-2` admitted at `b6c5a4a74740`"], "instances": [{"actual": "Emitted 'long long sub_10017f4(...) { long long rax; int local_30; local_30 = rax; return rax; }'. The machine code at that address is push R15 / push R14 / ... with no reference to rax before use; the pseudocode is nonsense and hides the real function body.", "command": "./fission decomp challenge.elf --addr 0x10017f4", "expectation": "Either decompile the enclosing function starting at 0x10017f0, or refuse with a clear error that 0x10017f4 is not a function start. It should not silently emit a body that does not match the machine code.", "hypothesis": "Decompiler accepts any address as a function entry and does not pick up the containing function from the eh_frame/prologue at 0x10017f0.", "id": "r001-tiny_vm-2", "target": "tiny_vm", "title": "decomp of the mid-prologue address 0x10017f4 returns an empty body with no instructions lifted"}]} -->
