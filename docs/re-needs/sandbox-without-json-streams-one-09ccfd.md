---
need_id: "sandbox-without-json-streams-one-09ccfd"
title: "sandbox without --json streams one DEBUG line per executed instruction to stderr, flooding the output (~120 lines per run)"
status: "open"
category: "costly"
track: "perf"
subcommand: "sandbox"
evidence: "emulator"
split_predicate: false
instances: 1
targets: ["float_gate.O2.x86_64"]
observations: ["r003-float_gate.O2.x86_64-4"]
first_round: 3
last_round: 3
cluster_key: "09ccfd2faa"
probe: "probes/sandbox-without-json-streams-one-09ccfd.probe.json"
acceptance: "probes/sandbox-without-json-streams-one-09ccfd.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# sandbox without --json streams one DEBUG line per executed instruction to stderr, flooding the output (~120 lines per run)

## Symptom

**Expected:** Plain sandbox output shows the guest stdout and exit code, with trace detail behind a verbosity flag (-v) rather than on by default.

**Actual:** Each run prints ~130 lines of INFO/DEBUG tracing ('Executing PC=...', section loads, PLT patches) before the result. The JSON form is clean on stdout, but the non-JSON form cost a large share of my context per run.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "sandbox",
    "{{BIN}}",
    "--json",
    "--",
    "7.5"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stderr": "contains",
      "value": "Executing PC"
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
    "--",
    "7.5"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stderr": "not_contains",
      "value": "Executing PC"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-float_gate.O2.x86_64-4` (float_gate.O2.x86_64) — `./fission sandbox challenge.elf -- 7.5`: sandbox without --json streams one DEBUG line per executed instruction to stderr, flooding the output (~120 lines per run)

## Hypothesis (advisory, not binding on the builder)

- Default tracing level is DEBUG for the emulator crate and is not reduced when --json is absent.

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 3: `r003-float_gate.O2.x86_64-4` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-float_gate.O2.x86_64-4` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Each run prints ~130 lines of INFO/DEBUG tracing ('Executing PC=...', section loads, PLT patches) before the result. The JSON form is clean on stdout, but the non-JSON form cost a large share of my context per run.", "command": "./fission sandbox challenge.elf -- 7.5", "expectation": "Plain sandbox output shows the guest stdout and exit code, with trace detail behind a verbosity flag (-v) rather than on by default.", "hypothesis": "Default tracing level is DEBUG for the emulator crate and is not reduced when --json is absent.", "id": "r003-float_gate.O2.x86_64-4", "target": "float_gate.O2.x86_64", "title": "sandbox without --json streams one DEBUG line per executed instruction to stderr, flooding the output (~120 lines per run)"}]} -->
