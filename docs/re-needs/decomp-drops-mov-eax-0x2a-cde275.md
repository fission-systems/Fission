---
need_id: "decomp-drops-mov-eax-0x2a-cde275"
title: "decomp drops the mov EAX,0x2a that seeds the accumulator in main; uses strlen result instead"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["dispatch_table.Os.x86_64"]
observations: ["r003-dispatch_table.Os.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "cde2759b41"
probe: "probes/decomp-drops-mov-eax-0x2a-cde275.probe.json"
acceptance: "probes/decomp-drops-mov-eax-0x2a-cde275.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp drops the mov EAX,0x2a that seeds the accumulator in main; uses strlen result instead

## Symptom

**Expected:** Decompiled main should show the accumulator initialised to 0x2a (42) after the length check, since disasm has `mov EAX,0x2a` at 0x1001600 between the cmp RAX,6 and the loop.

**Actual:** Pseudocode sets `rax = strlen(argv[1])` and uses rax (6) as the initial first argument of the table calls. The initial value 42 is silently lost, so every candidate computed from the pseudocode is wrong (it made the search find no solutions until I re-read the disassembly).

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10015cc",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "strlen"
    },
    {
      "stdout": "not_contains",
      "value": "0x2a"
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
    "0x10015cc",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "matches",
      "value": "(0x2a|= 42|= 42;)"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-dispatch_table.Os.x86_64-1` (dispatch_table.Os.x86_64) — `./fission decomp challenge.elf --addr 0x10015cc`: decomp drops the mov EAX,0x2a that seeds the accumulator in main; uses strlen result instead

## Hypothesis (advisory, not binding on the builder)

- The strlen return value and the later mov EAX,0x2a both live in RAX/EAX; the decompiler merged them and kept the earlier definition, probably because the mov writes EAX (32-bit) while the length compare uses RAX (64-bit) and the subregister write is not modelled as a kill of the RAX value.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-dispatch_table.Os.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-dispatch_table.Os.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Pseudocode sets `rax = strlen(argv[1])` and uses rax (6) as the initial first argument of the table calls. The initial value 42 is silently lost, so every candidate computed from the pseudocode is wrong (it made the search find no solutions until I re-read the disassembly).", "command": "./fission decomp challenge.elf --addr 0x10015cc", "expectation": "Decompiled main should show the accumulator initialised to 0x2a (42) after the length check, since disasm has `mov EAX,0x2a` at 0x1001600 between the cmp RAX,6 and the loop.", "hypothesis": "The strlen return value and the later mov EAX,0x2a both live in RAX/EAX; the decompiler merged them and kept the earlier definition, probably because the mov writes EAX (32-bit) while the length compare uses RAX (64-bit) and the subregister write is not modelled as a kill of the RAX value.", "id": "r003-dispatch_table.Os.x86_64-1", "target": "dispatch_table.Os.x86_64", "title": "decomp drops the mov EAX,0x2a that seeds the accumulator in main; uses strlen result instead"}]} -->
