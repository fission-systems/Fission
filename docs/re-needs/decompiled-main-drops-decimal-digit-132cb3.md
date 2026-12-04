---
need_id: "decompiled-main-drops-decimal-digit-132cb3"
title: "Decompiled main drops the decimal digit accumulation loop (accumulator never updated)"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["float_gate.O2.aarch64"]
observations: ["r003-float_gate.O2.aarch64-2"]
first_round: 3
last_round: 3
cluster_key: "132cb31ff3"
probe: "probes/decompiled-main-drops-decimal-digit-132cb3.probe.json"
acceptance: "probes/decompiled-main-drops-decimal-digit-132cb3.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# Decompiled main drops the decimal digit accumulation loop (accumulator never updated)

## Symptom

**Expected:** Loop over argv[1] that builds the value: integer digits do v = v*10 + d, digits after '.' add d*scale with scale *= 0.1, and rejects a second '.' or any other char; then the polynomial/tolerance check on the result

**Actual:** Loop body only tracks the digit count and sets a variable that is never assigned (__value stays 0); fcsel/fmadd chains are rendered as nested ternaries with __isnan guards and xVar names, so the real polynomial x*x - 2.5*x - 37.5 and the fcvtzs #3 (x*8 truncation to 60) are not recognizable. Output is misleading as a source of truth.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10104dc",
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
      "stdout": "not_matches",
      "value": "\\* 10\\b"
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
    "0x10104dc",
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
      "stdout": "matches",
      "value": "\\* 10"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-float_gate.O2.aarch64-2` (float_gate.O2.aarch64) — `./fission decomp challenge.elf --addr 0x10104dc`: Decompiled main drops the decimal digit accumulation loop (accumulator never updated)

## Hypothesis (advisory, not binding on the builder)

- Decompiler loses the FP selects (fcsel with ne/mi conditions) feeding a loop-carried double, so the phi for the accumulator is dropped; NaN-guard expansion of fcmp obscures the logic.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-float_gate.O2.aarch64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-float_gate.O2.aarch64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Loop body only tracks the digit count and sets a variable that is never assigned (__value stays 0); fcsel/fmadd chains are rendered as nested ternaries with __isnan guards and xVar names, so the real polynomial x*x - 2.5*x - 37.5 and the fcvtzs #3 (x*8 truncation to 60) are not recognizable. Output is misleading as a source of truth.", "command": "./fission decomp challenge.elf --addr 0x10104dc", "expectation": "Loop over argv[1] that builds the value: integer digits do v = v*10 + d, digits after '.' add d*scale with scale *= 0.1, and rejects a second '.' or any other char; then the polynomial/tolerance check on the result", "hypothesis": "Decompiler loses the FP selects (fcsel with ne/mi conditions) feeding a loop-carried double, so the phi for the accumulator is dropped; NaN-guard expansion of fcmp obscures the logic.", "id": "r003-float_gate.O2.aarch64-2", "target": "float_gate.O2.aarch64", "title": "Decompiled main drops the decimal digit accumulation loop (accumulator never updated)"}]} -->
