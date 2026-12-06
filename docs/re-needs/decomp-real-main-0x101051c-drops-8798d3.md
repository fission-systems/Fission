---
need_id: "decomp-real-main-0x101051c-drops-8798d3"
title: "decomp of the real main (0x101051c) drops the 0x17 jump-table bounds check and the per-letter switch, emitting __fission_branchind with a raw table expression"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 2
targets: ["switch_router.Os.aarch64", "switch_router.Os.x86_64"]
observations: ["r003-switch_router.Os.aarch64-2", "r003-switch_router.Os.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "8798d334ca"
probe: "probes/decomp-real-main-0x101051c-drops-8798d3.probe.json"
acceptance: "probes/decomp-real-main-0x101051c-drops-8798d3.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of the real main (0x101051c) drops the 0x17 jump-table bounds check and the per-letter switch, emitting __fission_branchind with a raw table expression

## Symptom

**Expected:** A switch over (letter - 'a') with a 16-entry byte-offset table (base 0x1000440) and cases that are simple 32-bit ALU ops on w11, plus the default case orr #0x80000000 for letters above 'p'.

**Actual:** Output contains 'return __fission_branchind(16844164 + (*(uchar *)(x12 + xVar26) << 2));' with the default-case branch merged into the same return, the w11 updates all collapsed to 'w11 = x11 | -2147483648', and the 0x1010584 handler table never expanded. The dispatch is unreadable without hand-decoding the disassembly.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x101051c",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "__fission_branchind"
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
    "0x101051c",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "__fission_branchind"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-switch_router.Os.aarch64-2` (switch_router.Os.aarch64) — `./fission decomp challenge.elf --addr 0x101051c`: decomp of the real main (0x101051c) drops the 0x17 jump-table bounds check and the per-letter switch, emitting __fission_branchind with a raw table expression
- `r003-switch_router.Os.x86_64-1` (switch_router.Os.x86_64) — `./fission decomp challenge.elf --addr 0x100152c`: decomp renders a jump-table switch dispatch as an indirect function call and drops every case body

## Hypothesis (advisory, not binding on the builder)

- br-to-table (ldrb + adr + add + br) is recognised only as an indirect branch, not resolved into a jump table with its case targets; the bounds check (cmp w15,#0xf; b.hi) is lost.
- Jump-table recovery finds the table but treats the indirect jmp as a tail call; case targets are inside the same function and their blocks are not decompiled as switch arms.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-switch_router.Os.aarch64-2` admitted at `e8e36012b6ac`
- round 3: `r003-switch_router.Os.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-switch_router.Os.aarch64-2` admitted at `e8e36012b6ac`", "round 3: `r003-switch_router.Os.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output contains 'return __fission_branchind(16844164 + (*(uchar *)(x12 + xVar26) << 2));' with the default-case branch merged into the same return, the w11 updates all collapsed to 'w11 = x11 | -2147483648', and the 0x1010584 handler table never expanded. The dispatch is unreadable without hand-decoding the disassembly.", "command": "./fission decomp challenge.elf --addr 0x101051c", "expectation": "A switch over (letter - 'a') with a 16-entry byte-offset table (base 0x1000440) and cases that are simple 32-bit ALU ops on w11, plus the default case orr #0x80000000 for letters above 'p'.", "hypothesis": "br-to-table (ldrb + adr + add + br) is recognised only as an indirect branch, not resolved into a jump table with its case targets; the bounds check (cmp w15,#0xf; b.hi) is lost.", "id": "r003-switch_router.Os.aarch64-2", "target": "switch_router.Os.aarch64", "title": "decomp of the real main (0x101051c) drops the 0x17 jump-table bounds check and the per-letter switch, emitting __fission_branchind with a raw table expression"}, {"actual": "The loop body is emitted as `return ((unsigned long long (*)())((long long)(int)*(uint *)(xVar5 + uVar42 * 4) + xVar5))();` i.e. the jump-table target is treated as a function to call and returns its result. The case blocks (jmp 0x10015df back into the loop) are never shown, so the 8-round accumulator logic is lost and the main result is wrong.", "command": "./fission decomp challenge.elf --addr 0x100152c", "expectation": "The 16-way switch on (c-'a') via a rodata jump table (movsxd/add/jmp R8) should appear as a switch with the per-case arithmetic on the accumulator (add 0x11, xor 0x5a, lea x3, rol 3, ... or 0x80000000), not as a call through a function pointer.", "hypothesis": "Jump-table recovery finds the table but treats the indirect jmp as a tail call; case targets are inside the same function and their blocks are not decompiled as switch arms.", "id": "r003-switch_router.Os.x86_64-1", "target": "switch_router.Os.x86_64", "title": "decomp renders a jump-table switch dispatch as an indirect function call and drops every case body"}]} -->
