---
need_id: "decomp-address-below-image-base-4444e6"
title: "decomp on an address below the image base gives 'unable to read bytes' with no hint to add the 0x1000000 image base"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["struct_union.O0.x86_64"]
observations: ["r003-struct_union.O0.x86_64-3"]
first_round: 3
last_round: 3
cluster_key: "4444e615b9"
probe: "probes/decomp-address-below-image-base-4444e6.probe.json"
acceptance: "probes/decomp-address-below-image-base-4444e6.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp on an address below the image base gives 'unable to read bytes' with no hint to add the 0x1000000 image base

## Symptom

**Expected:** Either resolve the offset against the image base, or an error that says the address is outside the loaded image and suggests the valid range (0x1000000..0x100057c / .text 0x1001580..0x10018a6).

**Actual:** Output: 'Error decompiling sub_15b0 (0x15b0): Decompiler error: rust_sleigh: unable to read bytes at 0x15b0 for sub_15b0'. The name sub_15b0 was also invented for an address that does not exist in the image.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x15b0"
  ],
  "contract": false,
  "expect": [
    {
      "stdout": "contains",
      "value": "unable to read bytes"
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
    "0x15b0"
  ],
  "contract": false,
  "expect": [
    {
      "stdout_bytes": "le",
      "value": 0
    },
    {
      "stdout": "not_contains",
      "value": "unable to read bytes"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-struct_union.O0.x86_64-3` (struct_union.O0.x86_64) — `./fission decomp challenge.elf --addr 0x15b0`: decomp on an address below the image base gives 'unable to read bytes' with no hint to add the 0x1000000 image base

## Hypothesis (advisory, not binding on the builder)

- Address is passed straight to the loader memory map; no range validation before the decompiler is invoked.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-struct_union.O0.x86_64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-struct_union.O0.x86_64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output: 'Error decompiling sub_15b0 (0x15b0): Decompiler error: rust_sleigh: unable to read bytes at 0x15b0 for sub_15b0'. The name sub_15b0 was also invented for an address that does not exist in the image.", "command": "./fission decomp challenge.elf --addr 0x15b0", "expectation": "Either resolve the offset against the image base, or an error that says the address is outside the loaded image and suggests the valid range (0x1000000..0x100057c / .text 0x1001580..0x10018a6).", "hypothesis": "Address is passed straight to the loader memory map; no range validation before the decompiler is invoked.", "id": "r003-struct_union.O0.x86_64-3", "target": "struct_union.O0.x86_64", "title": "decomp on an address below the image base gives 'unable to read bytes' with no hint to add the 0x1000000 image base"}]} -->
