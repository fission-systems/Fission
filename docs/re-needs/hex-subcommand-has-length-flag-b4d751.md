---
need_id: "hex-subcommand-has-length-flag-b4d751"
title: "hex subcommand has no length flag named -n/--offset; sandbox prints INFO/DEBUG logs to stdout-ish stream before JSON"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "hex"
evidence: "static"
split_predicate: false
instances: 1
targets: ["vault.O2.aarch64"]
observations: ["r003-vault.O2.aarch64-3"]
first_round: 3
last_round: 3
cluster_key: "b4d751340d"
probe: "probes/hex-subcommand-has-length-flag-b4d751.probe.json"
acceptance: "probes/hex-subcommand-has-length-flag-b4d751.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# hex subcommand has no length flag named -n/--offset; sandbox prints INFO/DEBUG logs to stdout-ish stream before JSON

## Symptom

**Expected:** A consistent count flag across disasm (-n/--count) and hex, and sandbox --json producing clean JSON on stdout.

**Actual:** hex rejects -n ('unexpected argument') and only accepts --count; disasm uses -n. Separately, sandbox --json output is preceded by tracing INFO/DEBUG lines (ANSI-coloured) that break naive JSON parsing; I had to filter with 2>/dev/null and grep.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "hex",
    "{{BIN}}",
    "--addr",
    "0x1000473",
    "-n",
    "26"
  ],
  "contract": false,
  "expect": [
    {
      "exit_in": [
        2
      ]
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
    "0x1000473",
    "-n",
    "26"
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

- `r003-vault.O2.aarch64-3` (vault.O2.aarch64) — `./fission hex challenge.elf --addr 0x1000473 -n 26`: hex subcommand has no length flag named -n/--offset; sandbox prints INFO/DEBUG logs to stdout-ish stream before JSON

## Hypothesis (advisory, not binding on the builder)

- Subcommands were written independently; log output goes to the same stream as the JSON payload.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-vault.O2.aarch64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-vault.O2.aarch64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "hex rejects -n ('unexpected argument') and only accepts --count; disasm uses -n. Separately, sandbox --json output is preceded by tracing INFO/DEBUG lines (ANSI-coloured) that break naive JSON parsing; I had to filter with 2>/dev/null and grep.", "command": "./fission hex challenge.elf --addr 0x1000473 -n 26", "expectation": "A consistent count flag across disasm (-n/--count) and hex, and sandbox --json producing clean JSON on stdout.", "hypothesis": "Subcommands were written independently; log output goes to the same stream as the JSON payload.", "id": "r003-vault.O2.aarch64-3", "target": "vault.O2.aarch64", "title": "hex subcommand has no length flag named -n/--offset; sandbox prints INFO/DEBUG logs to stdout-ish stream before JSON"}]} -->
