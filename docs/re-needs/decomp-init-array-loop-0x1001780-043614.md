---
need_id: "decomp-init-array-loop-0x1001780-043614"
title: "decomp of the init-array loop at 0x1001780 is a 2-line stub that drops the loop and indirect calls"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 3
targets: ["dispatch_table.O2.x86_64", "multi_fn.Os.aarch64", "vault.Os.x86_64"]
observations: ["r003-dispatch_table.O2.x86_64-4", "r003-multi_fn.Os.aarch64-2", "r003-vault.Os.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "043614d639"
probe: "probes/decomp-init-array-loop-0x1001780-043614.probe.json"
acceptance: "probes/decomp-init-array-loop-0x1001780-043614.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of the init-array loop at 0x1001780 is a 2-line stub that drops the loop and indirect calls

## Symptom

**Expected:** A loop over the .init_array range (from the sar/cmp/adc sequence) calling each function pointer with (argc, argv, envp).

**Actual:** Output is 'long long sub_1001780(uint, ull, ull) { long long rax; int local_38; local_38 = rax; return rax; }' -- no loop, no indirect call, and the three parameters are fake. The disassembly at 0x1001780 clearly has 'call qword ptr [R12]' in a loop bounded by sar R13,3.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001780"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "return rax;"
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
    "0x1001780"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "while"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-dispatch_table.O2.x86_64-4` (dispatch_table.O2.x86_64) — `./fission decomp challenge.elf --addr 0x1001780`: decomp of the init-array loop at 0x1001780 is a 2-line stub that drops the loop and indirect calls
- `r003-multi_fn.Os.aarch64-2` (multi_fn.Os.aarch64) — `./fission decomp challenge.elf --addr 0x1010620`: decomp of 0x1010620 (init-array loop, arm64) collapses to a single return of its first argument
- `r003-vault.Os.x86_64-1` (vault.Os.x86_64) — `./fission decomp challenge.elf --addr 0x100150c`: decomp of main drops the loop-carried state update (rdx) in the first key-schedule loop

## Hypothesis (advisory, not binding on the builder)

- Function boundary at 0x1001780 is inferred from a sleigh scan with size 0; the body decompiles with its callee-saved pushes treated as return-value setup and the loop back-edge is lost.
- Function body recovery stops at the first block or misreads the stp/ldr post-index loop; the function is also left unnamed while sleigh-scan inferred it.
- Instructions that write a register via a sub-register (mov EDX,ESI after add SIL) or a multi-instruction chain feeding a loop-carried variable are dropped by dead-code/SSA cleanup because the value is treated as unused across the back-edge.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-dispatch_table.O2.x86_64-4` admitted at `e8e36012b6ac`
- round 3: `r003-multi_fn.Os.aarch64-2` admitted at `e8e36012b6ac`
- round 3: `r003-vault.Os.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-dispatch_table.O2.x86_64-4` admitted at `e8e36012b6ac`", "round 3: `r003-multi_fn.Os.aarch64-2` admitted at `e8e36012b6ac`", "round 3: `r003-vault.Os.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output is 'long long sub_1001780(uint, ull, ull) { long long rax; int local_38; local_38 = rax; return rax; }' -- no loop, no indirect call, and the three parameters are fake. The disassembly at 0x1001780 clearly has 'call qword ptr [R12]' in a loop bounded by sar R13,3.", "command": "./fission decomp challenge.elf --addr 0x1001780", "expectation": "A loop over the .init_array range (from the sar/cmp/adc sequence) calling each function pointer with (argc, argv, envp).", "hypothesis": "Function boundary at 0x1001780 is inferred from a sleigh scan with size 0; the body decompiles with its callee-saved pushes treated as return-value setup and the loop back-edge is lost.", "id": "r003-dispatch_table.O2.x86_64-4", "target": "dispatch_table.O2.x86_64", "title": "decomp of the init-array loop at 0x1001780 is a 2-line stub that drops the loop and indirect calls"}, {"actual": "uint sub_1010620(...) { return param_1; } - the loop and the indirect calls are dropped entirely", "command": "./fission decomp challenge.elf --addr 0x1010620", "expectation": "a loop over the .init_array entries (adrp/adr bounds, subs, blr through x8 per entry), as the disassembly shows", "hypothesis": "Function body recovery stops at the first block or misreads the stp/ldr post-index loop; the function is also left unnamed while sleigh-scan inferred it.", "id": "r003-multi_fn.Os.aarch64-2", "target": "multi_fn.Os.aarch64", "title": "decomp of 0x1010620 (init-array loop, arm64) collapses to a single return of its first argument"}, {"actual": "Loop body shows only `*(uchar *)(&stack_frame + i) = rdx ^ *(uchar *)(i + 16778304);` and `i++`; the rdx update instructions at 0x100153d-0x1001550 are missing, and rdx is never assigned. The output is semantically wrong and makes the check look like a fixed XOR table.", "command": "./fission decomp challenge.elf --addr 0x100150c", "expectation": "The first loop should show the register state being updated each iteration (rdx = 33*rdx + i + 0x11 style update, from lea/shl/add/add SIL,0x11/mov EDX,ESI), since stack_frame[i] depends on it.", "hypothesis": "Instructions that write a register via a sub-register (mov EDX,ESI after add SIL) or a multi-instruction chain feeding a loop-carried variable are dropped by dead-code/SSA cleanup because the value is treated as unused across the back-edge.", "id": "r003-vault.Os.x86_64-1", "target": "vault.Os.x86_64", "title": "decomp of main drops the loop-carried state update (rdx) in the first key-schedule loop"}]} -->
