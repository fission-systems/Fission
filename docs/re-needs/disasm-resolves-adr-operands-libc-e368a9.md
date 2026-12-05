---
need_id: "disasm-resolves-adr-operands-libc-e368a9"
title: "disasm resolves the adr operands of __libc_csu_init-style init_array loop to 0x1000000 (both bounds identical)"
status: "open"
category: "wrong"
track: "tooling"
subcommand: "disasm"
evidence: "static"
split_predicate: false
instances: 1
targets: ["recursion.O2.aarch64"]
observations: ["r003-recursion.O2.aarch64-2"]
first_round: 3
last_round: 3
cluster_key: "e368a9acd5"
probe: "probes/disasm-resolves-adr-operands-libc-e368a9.probe.json"
acceptance: "probes/disasm-resolves-adr-operands-libc-e368a9.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# disasm resolves the adr operands of __libc_csu_init-style init_array loop to 0x1000000 (both bounds identical)

## Symptom

**Expected:** adr x22 / adr x8 resolve to the real .init_array start and end (pc-relative, in the RW segment near 0x10206d0), which differ.

**Actual:** Both adr instructions print target 0x1000000, so the loop's subs gives zero and the init_array calls look like they never run. The PC-relative decode looks wrong (adr with negative immhi).

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "disasm",
    "{{BIN}}",
    "--addr",
    "0x101061c",
    "--count",
    "4"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "adr x22, 0x1000000"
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
    "disasm",
    "{{BIN}}",
    "--addr",
    "0x101061c",
    "--count",
    "4"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "adr x22, 0x1000000"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-recursion.O2.aarch64-2` (recursion.O2.aarch64) — `./fission disasm challenge.elf --addr 0x101061c --count 4`: disasm resolves the adr operands of __libc_csu_init-style init_array loop to 0x1000000 (both bounds identical)

## Hypothesis (advisory, not binding on the builder)

- adr sign-extension of the 19-bit immhi is dropped or the target is clamped to the image base; adrp works fine (adrp x0 + add gave correct .rodata string addresses).

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-recursion.O2.aarch64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-recursion.O2.aarch64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Both adr instructions print target 0x1000000, so the loop's subs gives zero and the init_array calls look like they never run. The PC-relative decode looks wrong (adr with negative immhi).", "command": "./fission disasm challenge.elf --addr 0x101061c --count 4", "expectation": "adr x22 / adr x8 resolve to the real .init_array start and end (pc-relative, in the RW segment near 0x10206d0), which differ.", "hypothesis": "adr sign-extension of the 19-bit immhi is dropped or the target is clamped to the image base; adrp works fine (adrp x0 + add gave correct .rodata string addresses).", "id": "r003-recursion.O2.aarch64-2", "target": "recursion.O2.aarch64", "title": "disasm resolves the adr operands of __libc_csu_init-style init_array loop to 0x1000000 (both bounds identical)"}]} -->
