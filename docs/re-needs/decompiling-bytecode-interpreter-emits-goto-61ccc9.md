---
need_id: "decompiling-bytecode-interpreter-emits-goto-61ccc9"
title: "Decompiling the bytecode interpreter emits a goto-spaghetti dispatch with dozens of duplicated temporaries"
status: "open"
category: "costly"
track: "perf"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 2
targets: ["tiny_vm.O0.x86_64", "tiny_vm.Os.aarch64"]
observations: ["r003-tiny_vm.O0.x86_64-3", "r003-tiny_vm.Os.aarch64-3"]
first_round: 3
last_round: 3
cluster_key: "61ccc95b7b"
probe: "probes/decompiling-bytecode-interpreter-emits-goto-61ccc9.probe.json"
acceptance: "probes/decompiling-bytecode-interpreter-emits-goto-61ccc9.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# Decompiling the bytecode interpreter emits a goto-spaghetti dispatch with dozens of duplicated temporaries

## Symptom

**Expected:** An opcode dispatch chain (compare-and-branch on one byte, repeated ~12 times) should be recovered as a switch with one declaration per live variable, not ~60 unused temporaries and ~20 goto labels.

**Actual:** Output is about 400 lines: ~60 declared temporaries that are each used once, a repeated if-chain re-entered from each opcode block via goto, and stack ops rewritten as index arithmetic on a local array. Reading the instruction set required manual reconstruction from this output.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001650"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "goto block_"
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
    "0x1001650"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "goto block_"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-tiny_vm.O0.x86_64-3` (tiny_vm.O0.x86_64) — `./fission decomp challenge.elf --addr 0x1001650`: Decompiling the bytecode interpreter emits a goto-spaghetti dispatch with dozens of duplicated temporaries
- `r003-tiny_vm.Os.aarch64-3` (tiny_vm.Os.aarch64) — `./fission decomp challenge.elf --addr 0x1010554`: decomp of the bytecode interpreter (main, 133 insns) is goto-soup; the dispatch chain is unreadable

## Hypothesis (advisory, not binding on the builder)

- No switch/jump-table recovery for compare chains, and no SSA-coalescing of temporaries in the printed output for O0 code.
- the structuring pass does not recover the multi-way compare chain (cmp/b.cond tree) into a switch; the flags-based subtract lift also yields __sborrow noise

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 3: `r003-tiny_vm.O0.x86_64-3` admitted at `e8e36012b6ac`
- round 3: `r003-tiny_vm.Os.aarch64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-tiny_vm.O0.x86_64-3` admitted at `e8e36012b6ac`", "round 3: `r003-tiny_vm.Os.aarch64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output is about 400 lines: ~60 declared temporaries that are each used once, a repeated if-chain re-entered from each opcode block via goto, and stack ops rewritten as index arithmetic on a local array. Reading the instruction set required manual reconstruction from this output.", "command": "./fission decomp challenge.elf --addr 0x1001650", "expectation": "An opcode dispatch chain (compare-and-branch on one byte, repeated ~12 times) should be recovered as a switch with one declaration per live variable, not ~60 unused temporaries and ~20 goto labels.", "hypothesis": "No switch/jump-table recovery for compare chains, and no SSA-coalescing of temporaries in the printed output for O0 code.", "id": "r003-tiny_vm.O0.x86_64-3", "target": "tiny_vm.O0.x86_64", "title": "Decompiling the bytecode interpreter emits a goto-spaghetti dispatch with dozens of duplicated temporaries"}, {"actual": "output is a flat set of labelled blocks ('block_101059c:', 'goto block_10106d8;') with every opcode comparison as a separate if on w13-N and borrow helpers (__sborrow); recovering the opcode table required hand-decoding the raw disassembly instead", "command": "./fission decomp challenge.elf --addr 0x1010554", "expectation": "an if/else or switch-style dispatch over the opcode byte, with recovered stack-machine operations, so the VM semantics can be read directly", "hypothesis": "the structuring pass does not recover the multi-way compare chain (cmp/b.cond tree) into a switch; the flags-based subtract lift also yields __sborrow noise", "id": "r003-tiny_vm.Os.aarch64-3", "target": "tiny_vm.Os.aarch64", "title": "decomp of the bytecode interpreter (main, 133 insns) is goto-soup; the dispatch chain is unreadable"}]} -->
