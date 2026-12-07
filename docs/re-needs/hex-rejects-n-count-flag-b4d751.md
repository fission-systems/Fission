---
need_id: "hex-rejects-n-count-flag-b4d751"
title: "hex rejects -n (count flag is --count) while disasm takes -n; no hint in the error"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "hex"
evidence: "static"
split_predicate: false
instances: 1
targets: ["strobf.O2.aarch64"]
observations: ["r003-strobf.O2.aarch64-3"]
first_round: 3
last_round: 3
cluster_key: "b4d751340d"
probe: "probes/hex-rejects-n-count-flag-b4d751.probe.json"
acceptance: "probes/hex-rejects-n-count-flag-b4d751.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# hex rejects -n (count flag is --count) while disasm takes -n; no hint in the error

## Symptom

**Expected:** Same count flag across byte/instruction dumps, or at least -n accepted as alias for --count.

**Actual:** error: unexpected argument '-n' found; the tip only suggests '-- -n'. Needed --help to find --count.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "hex",
    "{{BIN}}",
    "--addr",
    "0x1000450",
    "-n",
    "16"
  ],
  "contract": false,
  "expect": [
    {
      "exit_in": [
        1,
        2
      ]
    },
    {
      "stderr": "contains",
      "value": "unexpected argument"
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
    "hex",
    "{{BIN}}",
    "--addr",
    "0x1000450",
    "-n",
    "16"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-strobf.O2.aarch64-3` (strobf.O2.aarch64) — `./fission hex challenge.elf --addr 0x1000450 -n 128`: hex rejects -n (count flag is --count) while disasm takes -n; no hint in the error

## Hypothesis (advisory, not binding on the builder)

- disasm uses -n/--count short flag; hex only defines the long --count option.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-strobf.O2.aarch64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-strobf.O2.aarch64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "error: unexpected argument '-n' found; the tip only suggests '-- -n'. Needed --help to find --count.", "command": "./fission hex challenge.elf --addr 0x1000450 -n 128", "expectation": "Same count flag across byte/instruction dumps, or at least -n accepted as alias for --count.", "hypothesis": "disasm uses -n/--count short flag; hex only defines the long --count option.", "id": "r003-strobf.O2.aarch64-3", "target": "strobf.O2.aarch64", "title": "hex rejects -n (count flag is --count) while disasm takes -n; no hint in the error"}]} -->
