---
need_id: "aarch64-decompile-renders-fp-constant-ffc06e"
title: "AArch64 decompile renders FP constant loads (adrp+ldr d / fmov) as string literals, garbling the comparison logic"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["float_gate.Os.aarch64"]
observations: ["r003-float_gate.Os.aarch64-1"]
first_round: 3
last_round: 3
cluster_key: "ffc06ef882"
probe: "probes/aarch64-decompile-renders-fp-constant-ffc06e.probe.json"
acceptance: "probes/aarch64-decompile-renders-fp-constant-ffc06e.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# AArch64 decompile renders FP constant loads (adrp+ldr d / fmov) as string literals, garbling the comparison logic

## Symptom

**Expected:** Constants loaded from .rodata via adrp+ldr d (0x10003f8 = 0.1, 0x1000400 = -37.5, 0x1000408 = 0.0005) shown as double literals used in the arithmetic (x*x - 2.5*x + C, fabs, compare against tolerance)

**Actual:** Decompiled as 'xVar273 = "\u{fffd}\u{fffd}\u{fffd}\u{fffd}Mb@?not a number"' and comparisons against that string; the 2.5 and polynomial are rendered as 'xVar255 = -4628222673309138944' integer bit patterns; the fcvtzs(#3) conversion becomes a nested sign/overflow expression. Control flow is right but the arithmetic is unreadable without re-deriving it from disassembly.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10104dc"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "not a number"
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
    "0x10104dc"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "not a number"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-float_gate.Os.aarch64-1` (float_gate.Os.aarch64) — `./fission decomp challenge.elf --addr 0x10104dc`: AArch64 decompile renders FP constant loads (adrp+ldr d / fmov) as string literals, garbling the comparison logic

## Hypothesis (advisory, not binding on the builder)

- The FP register-load from a pc-relative/adrp address is treated as a pointer to a string (the bytes happen to be printable, neighbouring .rodata contains 'not a number') instead of a typed double constant; fmov/fcmp-with-zero and fcvtzs with fbits are lowered to raw integer ops.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-float_gate.Os.aarch64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-float_gate.Os.aarch64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Decompiled as 'xVar273 = \"\\u{fffd}\\u{fffd}\\u{fffd}\\u{fffd}Mb@?not a number\"' and comparisons against that string; the 2.5 and polynomial are rendered as 'xVar255 = -4628222673309138944' integer bit patterns; the fcvtzs(#3) conversion becomes a nested sign/overflow expression. Control flow is right but the arithmetic is unreadable without re-deriving it from disassembly.", "command": "./fission decomp challenge.elf --addr 0x10104dc", "expectation": "Constants loaded from .rodata via adrp+ldr d (0x10003f8 = 0.1, 0x1000400 = -37.5, 0x1000408 = 0.0005) shown as double literals used in the arithmetic (x*x - 2.5*x + C, fabs, compare against tolerance)", "hypothesis": "The FP register-load from a pc-relative/adrp address is treated as a pointer to a string (the bytes happen to be printable, neighbouring .rodata contains 'not a number') instead of a typed double constant; fmov/fcmp-with-zero and fcvtzs with fbits are lowered to raw integer ops.", "id": "r003-float_gate.Os.aarch64-1", "target": "float_gate.Os.aarch64", "title": "AArch64 decompile renders FP constant loads (adrp+ldr d / fmov) as string literals, garbling the comparison logic"}]} -->
