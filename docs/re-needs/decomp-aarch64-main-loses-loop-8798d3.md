---
need_id: "decomp-aarch64-main-loses-loop-8798d3"
title: "decomp of AArch64 main loses the loop-carried state: x9 is shown as never reassigned, so table lookup looks stateless"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 2
targets: ["state_machine.Os.aarch64", "tiny_vm.O2.x86_64"]
observations: ["r003-state_machine.Os.aarch64-1", "r003-tiny_vm.O2.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "8798d334ca"
probe: "probes/decomp-aarch64-main-loses-loop-8798d3.probe.json"
acceptance: "probes/decomp-aarch64-main-loses-loop-8798d3.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of AArch64 main loses the loop-carried state: x9 is shown as never reassigned, so table lookup looks stateless

## Symptom

**Expected:** The DFA loop should show the state register updated each iteration: w9 = table[(prev_state<<2)+idx], with prev_state being the previous w9 (the register is reused as the state).

**Actual:** Output declares x9 as long long, sets x9=0 before the loop, and uses w9 = *(x12 + (x9<<2) + idx) inside the loop without ever assigning x9 again. Reading it literally, the machine is stateless (always row 0), which is not what the disassembly does (add x9, x12, x9, LSL #2; ldrb w9, [x9, w11, UXTW] makes w9 the next state). The code is an 8-state DFA, and the decompiled form is wrong about it.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1010524",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "x9"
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
    "0x1010524",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "x9 = 0"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-state_machine.Os.aarch64-1` (state_machine.Os.aarch64) — `./fission decomp challenge.elf --addr 0x1010524`: decomp of AArch64 main loses the loop-carried state: x9 is shown as never reassigned, so table lookup looks stateless
- `r003-tiny_vm.O2.x86_64-1` (tiny_vm.O2.x86_64) — `./fission decomp challenge.elf --addr 0x1001600 --json`: decomp of main drops the jump-table bytecode interpreter; dispatch shown as __fission_callind_opaque

## Hypothesis (advisory, not binding on the builder)

- Register-coalescing: the same physical register (x9/w9) holds both the state and the loaded byte; the decompiler splits them into separate variables and drops the write-back.
- Indirect jmp through a relative (table-based, movsxd+add) jump table is not recognised as a switch, so the tail-jump is lowered as an opaque call and the loop blocks behind it are not structured

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-state_machine.Os.aarch64-1` admitted at `e8e36012b6ac`
- round 3: `r003-tiny_vm.O2.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-state_machine.Os.aarch64-1` admitted at `e8e36012b6ac`", "round 3: `r003-tiny_vm.O2.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output declares x9 as long long, sets x9=0 before the loop, and uses w9 = *(x12 + (x9<<2) + idx) inside the loop without ever assigning x9 again. Reading it literally, the machine is stateless (always row 0), which is not what the disassembly does (add x9, x12, x9, LSL #2; ldrb w9, [x9, w11, UXTW] makes w9 the next state). The code is an 8-state DFA, and the decompiled form is wrong about it.", "command": "./fission decomp challenge.elf --addr 0x1010524", "expectation": "The DFA loop should show the state register updated each iteration: w9 = table[(prev_state<<2)+idx], with prev_state being the previous w9 (the register is reused as the state).", "hypothesis": "Register-coalescing: the same physical register (x9/w9) holds both the state and the loaded byte; the decompiler splits them into separate variables and drops the write-back.", "id": "r003-state_machine.Os.aarch64-1", "target": "state_machine.Os.aarch64", "title": "decomp of AArch64 main loses the loop-carried state: x9 is shown as never reassigned, so table lookup looks stateless"}, {"actual": "Only the argc/strlen prologue is shown; the 0x1000400 jump-table dispatch is emitted as a call through a computed pointer (__fission_callind_opaque(...)) and the entire interpreter loop at 0x1001650-0x10017c4 is missing from the output", "command": "./fission decomp challenge.elf --addr 0x1001600 --json", "expectation": "main's switch over the opcode byte (jump table at 0x1000400, bytecode at 0x10004d0) recovered as a switch / VM loop, with the opcode handlers (push, load, add, xor, mul, sub, eq, and, jz) visible", "hypothesis": "Indirect jmp through a relative (table-based, movsxd+add) jump table is not recognised as a switch, so the tail-jump is lowered as an opaque call and the loop blocks behind it are not structured", "id": "r003-tiny_vm.O2.x86_64-1", "target": "tiny_vm.O2.x86_64", "title": "decomp of main drops the jump-table bytecode interpreter; dispatch shown as __fission_callind_opaque"}]} -->
