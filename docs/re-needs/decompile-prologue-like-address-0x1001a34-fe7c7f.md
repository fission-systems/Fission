---
need_id: "decompile-prologue-like-address-0x1001a34-fe7c7f"
title: "Decompile of prologue-like address 0x1001a34 yields an empty body with an undefined read"
status: "open"
category: "wrong"
track: "tooling"
subcommand: "list"
evidence: "static"
split_predicate: true
instances: 1
targets: ["frame_parser.O0.x86_64"]
observations: ["r003-frame_parser.O0.x86_64-2"]
first_round: 3
last_round: 3
cluster_key: "fe7c7f26c6"
probe: "probes/decompile-prologue-like-address-0x1001a34-fe7c7f.probe.json"
acceptance: "probes/decompile-prologue-like-address-0x1001a34-fe7c7f.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# Decompile of prologue-like address 0x1001a34 yields an empty body with an undefined read

## Symptom

**Expected:** Either no function is reported at a mid-function/prologue address, or the body reflects the push sequence at that address (bytes AWAVAUATSPL = push r15..push rbx/rax).

**Actual:** Output is 'long long sub_1001a34(...) { long long rax; int local_30; local_30 = rax; return rax; }': it reads an uninitialised register and returns it. sleigh-scan-inferred functions at 0x1001a30/34/36/38 are listed with size 0, so this is a spurious function split inside the tail of the previous function.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001a34"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "return rax"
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
    "list",
    "{{BIN}}",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "op": "not_contains",
      "path": "[*].size",
      "value": 0
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-frame_parser.O0.x86_64-2` (frame_parser.O0.x86_64) — `./fission decomp challenge.elf --addr 0x1001a34`: Decompile of prologue-like address 0x1001a34 yields an empty body with an undefined read

## Hypothesis (advisory, not binding on the builder)

- Sleigh scan inferred entry points on bytes that are pushes in the middle of a function body (or in the tail after a ret), and the decompiler lifted them in isolation with no defined inputs.

> **Split predicate:** the probe and the acceptance run different subcommands, so each can be true about a *different* defect. Confirm that the acceptance fails for the reason in the symptom before building against it.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-frame_parser.O0.x86_64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-frame_parser.O0.x86_64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output is 'long long sub_1001a34(...) { long long rax; int local_30; local_30 = rax; return rax; }': it reads an uninitialised register and returns it. sleigh-scan-inferred functions at 0x1001a30/34/36/38 are listed with size 0, so this is a spurious function split inside the tail of the previous function.", "command": "./fission decomp challenge.elf --addr 0x1001a34", "expectation": "Either no function is reported at a mid-function/prologue address, or the body reflects the push sequence at that address (bytes AWAVAUATSPL = push r15..push rbx/rax).", "hypothesis": "Sleigh scan inferred entry points on bytes that are pushes in the middle of a function body (or in the tail after a ret), and the decompiler lifted them in isolation with no defined inputs.", "id": "r003-frame_parser.O0.x86_64-2", "target": "frame_parser.O0.x86_64", "title": "Decompile of prologue-like address 0x1001a34 yields an empty body with an undefined read"}]} -->
