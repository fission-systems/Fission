---
need_id: "xrefs-pcode-dumps-61kb-json-0fe34e"
title: "xrefs --pcode dumps ~61KB of JSON with no filter or per-address option"
status: "open"
category: "costly"
track: "perf"
subcommand: "xrefs"
evidence: "static"
split_predicate: false
instances: 1
targets: ["frame_parser.O2.aarch64"]
observations: ["r003-frame_parser.O2.aarch64-4"]
first_round: 3
last_round: 3
cluster_key: "0fe34e838b"
probe: "probes/xrefs-pcode-dumps-61kb-json-0fe34e.probe.json"
acceptance: "probes/xrefs-pcode-dumps-61kb-json-0fe34e.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# xrefs --pcode dumps ~61KB of JSON with no filter or per-address option

## Symptom

**Expected:** A way to query references for one address (or a bounded summary) without loading the full table into context; the help has no --addr option, so an address query fails with 'unexpected argument'.

**Actual:** Full 61KB output was saved to a file for me to page through; searching it for the 'unlocked' string reference cost several steps.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "xrefs",
    "{{BIN}}",
    "--pcode",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout_bytes": "ge",
      "value": 50000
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
    "xrefs",
    "{{BIN}}",
    "--addr",
    "0x10004a2",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout_bytes": "le",
      "value": 5000
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-frame_parser.O2.aarch64-4` (frame_parser.O2.aarch64) — `./fission xrefs challenge.elf --pcode --json`: xrefs --pcode dumps ~61KB of JSON with no filter or per-address option

## Hypothesis (advisory, not binding on the builder)

- xrefs has no target filter; --addr exists for disasm/decomp but not xrefs.

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 3: `r003-frame_parser.O2.aarch64-4` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-frame_parser.O2.aarch64-4` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Full 61KB output was saved to a file for me to page through; searching it for the 'unlocked' string reference cost several steps.", "command": "./fission xrefs challenge.elf --pcode --json", "expectation": "A way to query references for one address (or a bounded summary) without loading the full table into context; the help has no --addr option, so an address query fails with 'unexpected argument'.", "hypothesis": "xrefs has no target filter; --addr exists for disasm/decomp but not xrefs.", "id": "r003-frame_parser.O2.aarch64-4", "target": "frame_parser.O2.aarch64", "title": "xrefs --pcode dumps ~61KB of JSON with no filter or per-address option"}]} -->
