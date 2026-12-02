---
need_id: "decomp-license-check-drops-16-bcd75b"
title: "decomp of the license check drops 16-bit truncation and invents register-width and sign checks, so the arithmetic reads as unsatisfiable"
status: "open"
category: "wrong"
track: "quality"
subcommand: "verify"
evidence: "verifier"
split_predicate: true
instances: 1
targets: ["serial_check"]
observations: ["r001-serial_check-1"]
first_round: 1
last_round: 1
cluster_key: "bcd75b9515"
probe: "probes/decomp-license-check-drops-16-bcd75b.probe.json"
acceptance: "probes/decomp-license-check-drops-16-bcd75b.acceptance.json"
gated_at: {"cli_sha256": "b4ca7840a6601f800c42aaedf101f047cddf7cc7eab005ccba6103b7f3d6ce8d", "git_dirty": false, "git_head": "b6c5a4a7474080f44f4c75c93b1157fa9bc500cf"}
---

# decomp of the license check drops 16-bit truncation and invents register-width and sign checks, so the arithmetic reads as unsatisfiable

## Symptom

**Expected:** Pseudocode that matches the machine code: 'movzx ECX,CX' at 0x1001716 truncates (X<<5) to 16 bits before the XOR with the second group; the key constraints (((X<<5)&0xFFFF)|(X>>11)) ^ Y == 0x1F3C and Z == (7*(X+Y))&0xFFFF are then satisfiable and easy to read off.

**Actual:** The XOR test is rendered as ((uint)iVar506 << 5 | (ushort)iVar506 / 2048) ^ (...) != 7996 with no 16-bit mask on the shifted value, which makes the condition look impossible for X >= 0x1000. The body also contains checks on undeclared register variables (r12..r15 used without definition), sign tests on param_5/param_6 and argv (e.g. (int)(unsigned long long)argv < 0) that have no counterpart in the asm, and hex-digit conversions whose invalid-digit branch is inverted. Output is 291 lines, with dozens of unused iVar/uVar/xVar declarations.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001520",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "(ushort)"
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
    "0x1001520",
    "--tier",
    "ground-truth",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "Diverged"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r001-serial_check-1` (serial_check) — `./fission decomp challenge.elf --addr 0x1001520 --json`: decomp of the license check drops 16-bit truncation and invents register-width and sign checks, so the arithmetic reads as unsatisfiable

## Hypothesis (advisory, not binding on the builder)

- Register-to-variable recovery (SSA/copy propagation) loses the movzx zero-extension and the cmov-based digit parsing, so the decompiler emits the pre-truncation value and spurious sign tests from dead register reads.

> **Split predicate:** the probe and the acceptance run different subcommands, so each can be true about a *different* defect. Confirm that the acceptance fails for the reason in the symptom before building against it.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 1: `r001-serial_check-1` admitted at `b6c5a4a74740`

<!-- repipe-state {"history": ["round 1: `r001-serial_check-1` admitted at `b6c5a4a74740`"], "instances": [{"actual": "The XOR test is rendered as ((uint)iVar506 << 5 | (ushort)iVar506 / 2048) ^ (...) != 7996 with no 16-bit mask on the shifted value, which makes the condition look impossible for X >= 0x1000. The body also contains checks on undeclared register variables (r12..r15 used without definition), sign tests on param_5/param_6 and argv (e.g. (int)(unsigned long long)argv < 0) that have no counterpart in the asm, and hex-digit conversions whose invalid-digit branch is inverted. Output is 291 lines, with dozens of unused iVar/uVar/xVar declarations.", "command": "./fission decomp challenge.elf --addr 0x1001520 --json", "expectation": "Pseudocode that matches the machine code: 'movzx ECX,CX' at 0x1001716 truncates (X<<5) to 16 bits before the XOR with the second group; the key constraints (((X<<5)&0xFFFF)|(X>>11)) ^ Y == 0x1F3C and Z == (7*(X+Y))&0xFFFF are then satisfiable and easy to read off.", "hypothesis": "Register-to-variable recovery (SSA/copy propagation) loses the movzx zero-extension and the cmov-based digit parsing, so the decompiler emits the pre-truncation value and spurious sign tests from dead register reads.", "id": "r001-serial_check-1", "target": "serial_check", "title": "decomp of the license check drops 16-bit truncation and invents register-width and sign checks, so the arithmetic reads as unsatisfiable"}]} -->
