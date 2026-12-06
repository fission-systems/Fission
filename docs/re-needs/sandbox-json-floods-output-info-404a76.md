---
need_id: "sandbox-json-floods-output-info-404a76"
title: "sandbox --json floods output with INFO/DEBUG trace lines (one per executed instruction) before the JSON"
status: "open"
category: "costly"
track: "perf"
subcommand: "sandbox"
evidence: "emulator"
split_predicate: false
instances: 1
targets: ["dispatch_table.O0.aarch64"]
observations: ["r003-dispatch_table.O0.aarch64-3"]
first_round: 3
last_round: 3
cluster_key: "404a7666e1"
probe: "probes/sandbox-json-floods-output-info-404a76.probe.json"
acceptance: "probes/sandbox-json-floods-output-info-404a76.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# sandbox --json floods output with INFO/DEBUG trace lines (one per executed instruction) before the JSON

## Symptom

**Expected:** Machine-readable run output with trace logging quiet by default (or logs kept off stdout/stderr unless asked with a verbosity flag). One run should cost a few hundred tokens.

**Actual:** Each run printed ~300 'Executing PC=...' DEBUG lines and INFO startup lines (several KB) ahead of the JSON document, four times over for four candidates. The JSON itself is small; the log text dominated my context.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "sandbox",
    "{{BIN}}",
    "--json",
    "--",
    "304127"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stderr": "contains",
      "value": "Executing PC="
    },
    {
      "stdout": "contains",
      "value": "guest_output"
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
    "sandbox",
    "{{BIN}}",
    "--json",
    "--",
    "304127"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stderr": "not_contains",
      "value": "Executing PC="
    },
    {
      "stdout": "contains",
      "value": "guest_output"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-dispatch_table.O0.aarch64-3` (dispatch_table.O0.aarch64) — `./fission sandbox challenge.elf --json -- 304127`: sandbox --json floods output with INFO/DEBUG trace lines (one per executed instruction) before the JSON

## Hypothesis (advisory, not binding on the builder)

- Tracing subscriber writes to the same stream as the JSON and defaults to DEBUG for the emulator crate.

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 3: `r003-dispatch_table.O0.aarch64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-dispatch_table.O0.aarch64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Each run printed ~300 'Executing PC=...' DEBUG lines and INFO startup lines (several KB) ahead of the JSON document, four times over for four candidates. The JSON itself is small; the log text dominated my context.", "command": "./fission sandbox challenge.elf --json -- 304127", "expectation": "Machine-readable run output with trace logging quiet by default (or logs kept off stdout/stderr unless asked with a verbosity flag). One run should cost a few hundred tokens.", "hypothesis": "Tracing subscriber writes to the same stream as the JSON and defaults to DEBUG for the emulator crate.", "id": "r003-dispatch_table.O0.aarch64-3", "target": "dispatch_table.O0.aarch64", "title": "sandbox --json floods output with INFO/DEBUG trace lines (one per executed instruction) before the JSON"}]} -->
