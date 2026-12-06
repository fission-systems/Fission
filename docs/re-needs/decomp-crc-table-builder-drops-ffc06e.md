---
need_id: "decomp-crc-table-builder-drops-ffc06e"
title: "decomp of CRC table builder drops the 0x2f polynomial XOR and the 8-iteration bit loop"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 5
targets: ["crc_gate.Os.x86_64", "serial_check.O2.x86_64", "switch_router.O2.aarch64", "switch_router.O2.x86_64", "tiny_vm.Os.x86_64"]
observations: ["r003-crc_gate.Os.x86_64-1", "r003-serial_check.O2.x86_64-1", "r003-switch_router.O2.aarch64-1", "r003-switch_router.O2.x86_64-2", "r003-tiny_vm.Os.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "ffc06ef882"
probe: "probes/decomp-crc-table-builder-drops-ffc06e.probe.json"
acceptance: "probes/decomp-crc-table-builder-drops-ffc06e.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of CRC table builder drops the 0x2f polynomial XOR and the 8-iteration bit loop

## Symptom

**Expected:** table init loop at 0x1001603-0x100163a shows 8 iterations of CRC-8 shift with conditional xor 0x2f (msb-test via cmovns)

**Actual:** decompiled as '*(uchar *)(j + 16791744) = (uchar)((uint)r9 + r9);' with an empty countdown loop 'r8--' and no xor 0x2f; the hex-digit parse also collapses to an empty if-block and a 'iVar175 > 15' check that does not match the disassembly (which maps a-f to 10-15 and rejects others with 99)

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x100152c"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "r9 + r9"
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
    "0x100152c"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "(uint)r9 + r9"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-crc_gate.Os.x86_64-1` (crc_gate.Os.x86_64) — `./fission decomp challenge.elf --addr 0x100152c`: decomp of CRC table builder drops the 0x2f polynomial XOR and the 8-iteration bit loop
- `r003-serial_check.O2.x86_64-1` (serial_check.O2.x86_64) — `./fission decomp challenge.elf --addr 0x1001520`: decomp drops 16-bit masking of a rotate-left idiom (rol16 shown as (A<<5)|(A/2048) on a uint)
- `r003-switch_router.O2.aarch64-1` (switch_router.O2.aarch64) — `./fission decomp challenge.elf --addr 0x1010524`: decomp leaves a byte-indexed jump table unresolved (__fission_branchind) in the dispatch loop of an AArch64 function
- `r003-switch_router.O2.x86_64-2` (switch_router.O2.x86_64) — `./fission decomp challenge.elf --addr 0x1001530`: decomp of main renders the 16-way indirect jmp table dispatch as an indirect CALL through a function pointer and loses the loop structure
- `r003-tiny_vm.Os.x86_64-1` (tiny_vm.Os.x86_64) — `./fission decomp challenge.elf --addr 0x100153c --json`: Jump-table switch in bytecode VM main is decompiled as an indirect function call returning the call result

## Hypothesis (advisory, not binding on the builder)

- the cmovns (conditional move on sign flag from test R9B,R9B) is not lifted to a select; the loop body is collapsed to its first op
- Rotate idiom (shl | shr with complementary shift amounts on a 16-bit operand) is not pattern-matched to a rotate, and the ushort truncation of the OR result is lost in the cast-propagation pass.
- AArch64 adr+ldrb+add+br sequence is not recognised as a switch table, so the indirect branch is left as __fission_branchind and the case blocks are not linked.
- Jump-table recovery fails for a table of 32-bit relative offsets (movsxd + add base + jmp R8) and the fallback emits a call; the handler blocks are not split out.
- Jump table with 32-bit relative offsets (movsxd + add base, jmp reg) is not recognised as a switch; the indirect jmp is modelled as a call with no return-to-fallthrough.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-crc_gate.Os.x86_64-1` admitted at `e8e36012b6ac`
- round 3: `r003-serial_check.O2.x86_64-1` admitted at `e8e36012b6ac`
- round 3: `r003-switch_router.O2.aarch64-1` admitted at `e8e36012b6ac`
- round 3: `r003-switch_router.O2.x86_64-2` admitted at `e8e36012b6ac`
- round 3: `r003-tiny_vm.Os.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-crc_gate.Os.x86_64-1` admitted at `e8e36012b6ac`", "round 3: `r003-serial_check.O2.x86_64-1` admitted at `e8e36012b6ac`", "round 3: `r003-switch_router.O2.aarch64-1` admitted at `e8e36012b6ac`", "round 3: `r003-switch_router.O2.x86_64-2` admitted at `e8e36012b6ac`", "round 3: `r003-tiny_vm.Os.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "decompiled as '*(uchar *)(j + 16791744) = (uchar)((uint)r9 + r9);' with an empty countdown loop 'r8--' and no xor 0x2f; the hex-digit parse also collapses to an empty if-block and a 'iVar175 > 15' check that does not match the disassembly (which maps a-f to 10-15 and rejects others with 99)", "command": "./fission decomp challenge.elf --addr 0x100152c", "expectation": "table init loop at 0x1001603-0x100163a shows 8 iterations of CRC-8 shift with conditional xor 0x2f (msb-test via cmovns)", "hypothesis": "the cmovns (conditional move on sign flag from test R9B,R9B) is not lifted to a select; the loop body is collapsed to its first op", "id": "r003-crc_gate.Os.x86_64-1", "target": "crc_gate.Os.x86_64", "title": "decomp of CRC table builder drops the 0x2f polynomial XOR and the 8-iteration bit loop"}, {"actual": "Output is: if ((((uint)iVar506 << 5 | (uint)(ushort)iVar506 / 2048) ^ ((uint)local_40 | ...)) != 7996). The (ushort) cast applies only to the divisor, the result is not masked to 16 bits, and the rotate is not recognized. Reading it literally gives an unsatisfiable constraint (A must be >=4096 and bits 11-15 must be zero), so I had to re-derive the rotate by hand from the disassembly (0x1001798-0x1001820 region) to get the right semantics; the emulator confirmed it.", "command": "./fission decomp challenge.elf --addr 0x1001520", "expectation": "The check ((A<<5)|(A>>11)) on a ushort-derived value should be rendered with the 16-bit mask/rotate semantics, so the constraint is readable.", "hypothesis": "Rotate idiom (shl | shr with complementary shift amounts on a 16-bit operand) is not pattern-matched to a rotate, and the ushort truncation of the OR result is lost in the cast-propagation pass.", "id": "r003-serial_check.O2.x86_64-1", "target": "serial_check.O2.x86_64", "title": "decomp drops 16-bit masking of a rotate-left idiom (rol16 shown as (A<<5)|(A/2048) on a uint)"}, {"actual": "Output contains `return __fission_branchind(16844168 + (*(uchar *)(x12 + xVar24) << 2));` and none of the 16 case bodies are reachable in the pseudocode; the case bodies only appear in the disassembly.", "command": "./fission decomp challenge.elf --addr 0x1010524", "expectation": "The 16-way switch (ldrb from table at 0x1000440, adr base + (entry<<2), br x16) recovered as a switch / jump table, so each letter's case body is visible in pseudocode.", "hypothesis": "AArch64 adr+ldrb+add+br sequence is not recognised as a switch table, so the indirect branch is left as __fission_branchind and the case blocks are not linked.", "id": "r003-switch_router.O2.aarch64-1", "target": "switch_router.O2.aarch64", "title": "decomp leaves a byte-indexed jump table unresolved (__fission_branchind) in the dispatch loop of an AArch64 function"}, {"actual": "Output has 'return ((unsigned long long (*)())((long long)(int)*(uint *)(xVar5 + uVar54 * 4) + xVar5))();' i.e. a call, the table entries are not decoded into cases, the handler bodies (add 0x11, xor 0x5a, rol 3, ...) are absent, and locals are junk (local_18 = rax, rax/rdx/rsp used as variables). The real semantics required reading raw disasm at 0x100159f plus the table bytes by hand.", "command": "./fission decomp challenge.elf --addr 0x1001530", "expectation": "The 'jmp R8' computed jump through the table at 0x1000400 (16 cases, a..p) recovered as a switch statement (or at least as case blocks) with the xor/add/rotate handler bodies visible; no function-pointer call.", "hypothesis": "Jump-table recovery fails for a table of 32-bit relative offsets (movsxd + add base + jmp R8) and the fallback emits a call; the handler blocks are not split out.", "id": "r003-switch_router.O2.x86_64-2", "target": "switch_router.O2.x86_64", "title": "decomp of main renders the 16-way indirect jmp table dispatch as an indirect CALL through a function pointer and loses the loop structure"}, {"actual": "The dispatch appears as `return ((unsigned long long (*)())((long long)(int)*(uint *)(xVar6 + iVar254 * 4) + xVar6))();` so the case handlers (ADD/XOR/MUL/SUB) are lost and the code looks like it calls into data. Other handlers also show as goto blocks with no semantics.", "command": "./fission decomp challenge.elf --addr 0x100153c --json", "expectation": "A switch dispatched through a 4-entry relative jump table (table at 0x1000400, indexed by opcode-32) should be recovered as a switch statement with case bodies, not as `return ((fn*)(table[idx]+base))();`", "hypothesis": "Jump table with 32-bit relative offsets (movsxd + add base, jmp reg) is not recognised as a switch; the indirect jmp is modelled as a call with no return-to-fallthrough.", "id": "r003-tiny_vm.Os.x86_64-1", "target": "tiny_vm.Os.x86_64", "title": "Jump-table switch in bytecode VM main is decompiled as an indirect function call returning the call result"}]} -->
