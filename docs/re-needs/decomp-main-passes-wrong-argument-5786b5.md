---
need_id: "decomp-main-passes-wrong-argument-5786b5"
title: "decomp of main passes the wrong argument to puts: string literal addresses are replaced by a register value"
status: "open"
category: "wrong"
track: "quality"
subcommand: "verify"
evidence: "verifier"
split_predicate: false
instances: 1
targets: ["frame_parser.O2.x86_64"]
observations: ["r003-frame_parser.O2.x86_64-2"]
first_round: 3
last_round: 3
cluster_key: "5786b568cc"
probe: "probes/decomp-main-passes-wrong-argument-5786b5.probe.json"
acceptance: "probes/decomp-main-passes-wrong-argument-5786b5.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of main passes the wrong argument to puts: string literal addresses are replaced by a register value

## Symptom

**Expected:** Verifier agrees with machine code: every puts() call receives the rodata address of its literal (e.g. 0x1000484 'malformed', 0x100048e 'unlocked').

**Actual:** Verdict is Suspect: 'hir: call #0 (puts) argument 0 is 0xe1, machine passed 0x1000484'. The pseudocode writes puts((uint)iVar255) where the machine passes lea RDI,[0x1000484].

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "verify",
    "{{BIN}}",
    "--addr",
    "0x1001590",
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
      "value": "Suspect"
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
    "0x1001590",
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
      "value": "Suspect"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-frame_parser.O2.x86_64-2` (frame_parser.O2.x86_64) — `./fission verify challenge.elf --addr 0x1001590 --tier ground-truth --json`: decomp of main passes the wrong argument to puts: string literal addresses are replaced by a register value

## Hypothesis (advisory, not binding on the builder)

- Constant-pointer propagation through a switch/shared exit block loses the lea-to-rodata constant when the block is reached from multiple predecessors; the printed variable is a stale phi of an unrelated byte.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-frame_parser.O2.x86_64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-frame_parser.O2.x86_64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Verdict is Suspect: 'hir: call #0 (puts) argument 0 is 0xe1, machine passed 0x1000484'. The pseudocode writes puts((uint)iVar255) where the machine passes lea RDI,[0x1000484].", "command": "./fission verify challenge.elf --addr 0x1001590 --tier ground-truth --json", "expectation": "Verifier agrees with machine code: every puts() call receives the rodata address of its literal (e.g. 0x1000484 'malformed', 0x100048e 'unlocked').", "hypothesis": "Constant-pointer propagation through a switch/shared exit block loses the lea-to-rodata constant when the block is reached from multiple predecessors; the printed variable is a stale phi of an unrelated byte.", "id": "r003-frame_parser.O2.x86_64-2", "target": "frame_parser.O2.x86_64", "title": "decomp of main passes the wrong argument to puts: string literal addresses are replaced by a register value"}]} -->
