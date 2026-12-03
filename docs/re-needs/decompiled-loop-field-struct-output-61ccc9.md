---
need_id: "decompiled-loop-field-struct-output-61ccc9"
title: "Decompiled loop/field struct output hides the frame layout; no way to name struct fields"
status: "open"
category: "costly"
track: "perf"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["frame_parser.O0.x86_64"]
observations: ["r003-frame_parser.O0.x86_64-3"]
first_round: 3
last_round: 3
cluster_key: "61ccc95b7b"
probe: "probes/decompiled-loop-field-struct-output-61ccc9.probe.json"
acceptance: "probes/decompiled-loop-field-struct-output-61ccc9.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# Decompiled loop/field struct output hides the frame layout; no way to name struct fields

## Symptom

**Expected:** Frame parser fields (magic, version, type, command, length, payload, checksum) should be nameable so the struct reads as a frame header rather than struct s6 field_0..field_5 with magic numbers like 245, 16, 92.

**Actual:** Struct s6/s16 fields are auto-named field_N, the checksum loop is emitted as local_21 = (uchar)(local_21 + *p ^ 92) with an odd uVar51/uVar118 chain, and the magic 245/92 are bare constants. Recovering the layout required manually re-reading each offset. Also 'if (!(param_2 < 7))' is shown instead of 'len >= 7'.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10017c0"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "field_0"
    },
    {
      "stdout": "contains",
      "value": "245"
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
    "0x10017c0"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "field_0 == 245"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-frame_parser.O0.x86_64-3` (frame_parser.O0.x86_64) — `./fission decomp challenge.elf --addr 0x10017c0`: Decompiled loop/field struct output hides the frame layout; no way to name struct fields

## Hypothesis (advisory, not binding on the builder)

- No interface exists to supply field names or a struct type for a parameter; decompiler types are inferred only from offsets.

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 3: `r003-frame_parser.O0.x86_64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-frame_parser.O0.x86_64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Struct s6/s16 fields are auto-named field_N, the checksum loop is emitted as local_21 = (uchar)(local_21 + *p ^ 92) with an odd uVar51/uVar118 chain, and the magic 245/92 are bare constants. Recovering the layout required manually re-reading each offset. Also 'if (!(param_2 < 7))' is shown instead of 'len >= 7'.", "command": "./fission decomp challenge.elf --addr 0x10017c0", "expectation": "Frame parser fields (magic, version, type, command, length, payload, checksum) should be nameable so the struct reads as a frame header rather than struct s6 field_0..field_5 with magic numbers like 245, 16, 92.", "hypothesis": "No interface exists to supply field names or a struct type for a parameter; decompiler types are inferred only from offsets.", "id": "r003-frame_parser.O0.x86_64-3", "target": "frame_parser.O0.x86_64", "title": "Decompiled loop/field struct output hides the frame layout; no way to name struct fields"}]} -->
