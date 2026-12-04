---
need_id: "decomp-main-drops-8-byte-8798d3"
title: "decomp of main drops the 8-byte hex-decode loop and invents a do/while around puts()"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["struct_union.Os.x86_64"]
observations: ["r003-struct_union.Os.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "8798d334ca"
probe: "probes/decomp-main-drops-8-byte-8798d3.probe.json"
acceptance: "probes/decomp-main-drops-8-byte-8798d3.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of main drops the 8-byte hex-decode loop and invents a do/while around puts()

## Symptom

**Expected:** Pseudocode for the containing function (main at 0x10014fc) should show the loop that reads 16 hex chars two at a time (nibble combine, a-f/0-9 checks, store to a stack byte array) and the 'packet malformed' path on bad digits.

**Actual:** Output shows 'do { puts(); rax = 1; return 1; } while (rax != 8);' where the real code is a loop over 8 byte positions decoding hex digits (machine code 0x1534-0x1585). The stack-byte-array stores are missing, so the field checks read an unrelated stack_frame and the logic is misrepresented.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001500",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "puts"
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
    "0x1001500",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "do {"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-struct_union.Os.x86_64-1` (struct_union.Os.x86_64) — `./fission decomp challenge.elf --addr 0x1001500 --json`: decomp of main drops the 8-byte hex-decode loop and invents a do/while around puts()

## Hypothesis (advisory, not binding on the builder)

- Loop with two-step index (RCX = base + RAX*2, DL toggle flag) is structured wrongly; the body that stores SIL into the stack frame is lost and the loop exit condition is taken from the wrong block.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-struct_union.Os.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-struct_union.Os.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output shows 'do { puts(); rax = 1; return 1; } while (rax != 8);' where the real code is a loop over 8 byte positions decoding hex digits (machine code 0x1534-0x1585). The stack-byte-array stores are missing, so the field checks read an unrelated stack_frame and the logic is misrepresented.", "command": "./fission decomp challenge.elf --addr 0x1001500 --json", "expectation": "Pseudocode for the containing function (main at 0x10014fc) should show the loop that reads 16 hex chars two at a time (nibble combine, a-f/0-9 checks, store to a stack byte array) and the 'packet malformed' path on bad digits.", "hypothesis": "Loop with two-step index (RCX = base + RAX*2, DL toggle flag) is structured wrongly; the body that stores SIL into the stack frame is lost and the loop exit condition is taken from the wrong block.", "id": "r003-struct_union.Os.x86_64-1", "target": "struct_union.Os.x86_64", "title": "decomp of main drops the 8-byte hex-decode loop and invents a do/while around puts()"}]} -->
