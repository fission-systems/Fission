---
need_id: "decomp-frame-parser-main-goto-5cc5cc"
title: "decomp of frame_parser main is goto-soup with a bogus struct s2 for the byte buffer; hex decode and checksum logic are hard to recover"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["frame_parser.Os.aarch64"]
observations: ["r003-frame_parser.Os.aarch64-3"]
first_round: 3
last_round: 3
cluster_key: "5cc5cc26ce"
probe: "probes/decomp-frame-parser-main-goto-5cc5cc.probe.json"
acceptance: "probes/decomp-frame-parser-main-goto-5cc5cc.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of frame_parser main is goto-soup with a bogus struct s2 for the byte buffer; hex decode and checksum logic are hard to recover

## Symptom

**Expected:** readable control flow: a byte buffer (uint8_t[]) indexed by offset, a hex-nibble loop, and if/else chains for the dispatch on the command byte

**Actual:** ~150 lines with block_1010590 / block_10106c4 / block_10106dc labels, 'struct s2 *' casts on the buffer, mixed x8/x9/xVar273 names, and 'sub_1010830()' calls with no names for puts/printf (PLT stubs). The checksum fold and the length compare were only recoverable by reading raw disassembly.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x101056c"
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
    "0x101056c"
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

- `r003-frame_parser.Os.aarch64-3` (frame_parser.Os.aarch64) — `./fission decomp challenge.elf --addr 0x101056c`: decomp of frame_parser main is goto-soup with a bogus struct s2 for the byte buffer; hex decode and checksum logic are hard to recover

## Hypothesis (advisory, not binding on the builder)

- structuring fails on the nibble loop (multiple exits into shared blocks) and the PLT stubs are not named puts/printf, so the call sites lose their meaning

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-frame_parser.Os.aarch64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-frame_parser.Os.aarch64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "~150 lines with block_1010590 / block_10106c4 / block_10106dc labels, 'struct s2 *' casts on the buffer, mixed x8/x9/xVar273 names, and 'sub_1010830()' calls with no names for puts/printf (PLT stubs). The checksum fold and the length compare were only recoverable by reading raw disassembly.", "command": "./fission decomp challenge.elf --addr 0x101056c", "expectation": "readable control flow: a byte buffer (uint8_t[]) indexed by offset, a hex-nibble loop, and if/else chains for the dispatch on the command byte", "hypothesis": "structuring fails on the nibble loop (multiple exits into shared blocks) and the PLT stubs are not named puts/printf, so the call sites lose their meaning", "id": "r003-frame_parser.Os.aarch64-3", "target": "frame_parser.Os.aarch64", "title": "decomp of frame_parser main is goto-soup with a bogus struct s2 for the byte buffer; hex decode and checksum logic are hard to recover"}]} -->
