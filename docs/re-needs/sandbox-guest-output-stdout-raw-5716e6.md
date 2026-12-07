---
need_id: "sandbox-guest-output-stdout-raw-5716e6"
title: "sandbox guest_output.stdout is a raw byte array and the event log is very large for a one-line program"
status: "open"
category: "costly"
track: "perf"
subcommand: "sandbox"
evidence: "emulator"
split_predicate: false
instances: 1
targets: ["strobf.Os.aarch64"]
observations: ["r003-strobf.Os.aarch64-3"]
first_round: 3
last_round: 3
cluster_key: "5716e644a5"
probe: "probes/sandbox-guest-output-stdout-raw-5716e6.probe.json"
acceptance: "probes/sandbox-guest-output-stdout-raw-5716e6.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# sandbox guest_output.stdout is a raw byte array and the event log is very large for a one-line program

## Symptom

**Expected:** A decoded text view of guest stdout (e.g. stdout_text) next to the byte array, and a compact default event log, so the program's message is readable without manual ASCII conversion.

**Actual:** stdout came back as a list of decimal bytes (115,116,114,...); decoding it by hand was needed. The run emitted hundreds of lines of JSON events (hle, syscalls, metrics) which cost a lot of context. Python/jq were not available to post-process it.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "sandbox",
    "{{BIN}}",
    "--json",
    "--",
    "n0-w4y-b4ck-0ut"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "op": "exists",
      "path": "guest_output.stdout"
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
    "n0-w4y-b4ck-0ut"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "op": "exists",
      "path": "guest_output.stdout_text"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-strobf.Os.aarch64-3` (strobf.Os.aarch64) — `./fission sandbox challenge.elf --json -- n0-w4y-b4ck-0ut`: sandbox guest_output.stdout is a raw byte array and the event log is very large for a one-line program

## Hypothesis (advisory, not binding on the builder)

- Sandbox JSON is designed for machine consumers and only exposes bytes; no text field or --summary flag.

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 3: `r003-strobf.Os.aarch64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-strobf.Os.aarch64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "stdout came back as a list of decimal bytes (115,116,114,...); decoding it by hand was needed. The run emitted hundreds of lines of JSON events (hle, syscalls, metrics) which cost a lot of context. Python/jq were not available to post-process it.", "command": "./fission sandbox challenge.elf --json -- n0-w4y-b4ck-0ut", "expectation": "A decoded text view of guest stdout (e.g. stdout_text) next to the byte array, and a compact default event log, so the program's message is readable without manual ASCII conversion.", "hypothesis": "Sandbox JSON is designed for machine consumers and only exposes bytes; no text field or --summary flag.", "id": "r003-strobf.Os.aarch64-3", "target": "strobf.Os.aarch64", "title": "sandbox guest_output.stdout is a raw byte array and the event log is very large for a one-line program"}]} -->
