---
need_id: "decomp-vm-dispatcher-0x101055c-goto-1a739c"
title: "decomp of the VM dispatcher at 0x101055c is goto-spaghetti and drops the pc-advance / jump-target assignments, so the bytecode semantics cannot be read"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["tiny_vm.O2.aarch64"]
observations: ["r003-tiny_vm.O2.aarch64-2"]
first_round: 3
last_round: 3
cluster_key: "1a739c4c3c"
probe: "probes/decomp-vm-dispatcher-0x101055c-goto-1a739c.probe.json"
acceptance: "probes/decomp-vm-dispatcher-0x101055c-goto-1a739c.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of the VM dispatcher at 0x101055c is goto-spaghetti and drops the pc-advance / jump-target assignments, so the bytecode semantics cannot be read

## Symptom

**Expected:** Structured pseudocode in which the dispatch loop is a while/switch on the opcode byte, with pc += 2 on normal paths and pc = pc + rel8 on the 0x40 branch; x11 (next pc) set on every handler.

**Actual:** Output has ~40 gotos and sborrow-based flag arithmetic; the variable x11 (next pc) is read in block_10105d8 but never assigned on the normal path, and the 0x40 conditional-jump handler's non-jump case is missing. Opcode meanings had to be recovered by hand from the disassembly.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x101055c",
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
      "value": "goto"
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
    "0x101055c",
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
      "value": "__sborrow"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-tiny_vm.O2.aarch64-2` (tiny_vm.O2.aarch64) — `./fission decomp challenge.elf --addr 0x101055c`: decomp of the VM dispatcher at 0x101055c is goto-spaghetti and drops the pc-advance / jump-target assignments, so the bytecode semantics cannot be read

## Hypothesis (advisory, not binding on the builder)

- Flag-based compare lowering (__sborrow chains for a 'switch' on w13) is not recovered into a switch; the 'next pc' phi is lost during structuring.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-tiny_vm.O2.aarch64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-tiny_vm.O2.aarch64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output has ~40 gotos and sborrow-based flag arithmetic; the variable x11 (next pc) is read in block_10105d8 but never assigned on the normal path, and the 0x40 conditional-jump handler's non-jump case is missing. Opcode meanings had to be recovered by hand from the disassembly.", "command": "./fission decomp challenge.elf --addr 0x101055c", "expectation": "Structured pseudocode in which the dispatch loop is a while/switch on the opcode byte, with pc += 2 on normal paths and pc = pc + rel8 on the 0x40 branch; x11 (next pc) set on every handler.", "hypothesis": "Flag-based compare lowering (__sborrow chains for a 'switch' on w13) is not recovered into a switch; the 'next pc' phi is lost during structuring.", "id": "r003-tiny_vm.O2.aarch64-2", "target": "tiny_vm.O2.aarch64", "title": "decomp of the VM dispatcher at 0x101055c is goto-spaghetti and drops the pc-advance / jump-target assignments, so the bytecode semantics cannot be read"}]} -->
