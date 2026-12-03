---
need_id: "hex-digit-helper-decompile-full-61ccc9"
title: "Hex-digit helper decompile is full of decompiler temporaries (__gvn_join_*, uVar25/uVar35/uVar47) that obscure a simple range mapping"
status: "open"
category: "costly"
track: "perf"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["serial_check.O0.x86_64"]
observations: ["r003-serial_check.O0.x86_64-3"]
first_round: 3
last_round: 3
cluster_key: "61ccc95b7b"
probe: "probes/hex-digit-helper-decompile-full-61ccc9.probe.json"
acceptance: "probes/hex-digit-helper-decompile-full-61ccc9.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# Hex-digit helper decompile is full of decompiler temporaries (__gvn_join_*, uVar25/uVar35/uVar47) that obscure a simple range mapping

## Symptom

**Expected:** Clean if/else returning -1 for non-hex and value-48 for 0-9, value-55 for A-F

**Actual:** Dozens of redundant temporaries and duplicated branches (__gvn_join_7, uVar25 = uVar25 etc.); I had to reason through the copies to be sure uppercase-only was enforced

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001820"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "__gvn_join"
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
    "0x1001820"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "__gvn_join"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-serial_check.O0.x86_64-3` (serial_check.O0.x86_64) — `./fission decomp challenge.elf --addr 0x1001820`: Hex-digit helper decompile is full of decompiler temporaries (__gvn_join_*, uVar25/uVar35/uVar47) that obscure a simple range mapping

## Hypothesis (advisory, not binding on the builder)

- GVN/join-variable cleanup pass is not run or its copy-propagation is disabled for this function; redundant copies are not folded

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 3: `r003-serial_check.O0.x86_64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-serial_check.O0.x86_64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Dozens of redundant temporaries and duplicated branches (__gvn_join_7, uVar25 = uVar25 etc.); I had to reason through the copies to be sure uppercase-only was enforced", "command": "./fission decomp challenge.elf --addr 0x1001820", "expectation": "Clean if/else returning -1 for non-hex and value-48 for 0-9, value-55 for A-F", "hypothesis": "GVN/join-variable cleanup pass is not run or its copy-propagation is disabled for this function; redundant copies are not folded", "id": "r003-serial_check.O0.x86_64-3", "target": "serial_check.O0.x86_64", "title": "Hex-digit helper decompile is full of decompiler temporaries (__gvn_join_*, uVar25/uVar35/uVar47) that obscure a simple range mapping"}]} -->
