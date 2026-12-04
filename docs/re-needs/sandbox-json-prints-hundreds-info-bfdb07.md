---
need_id: "sandbox-json-prints-hundreds-info-bfdb07"
title: "sandbox --json prints hundreds of INFO/DEBUG log lines and a huge event trace; guest stdout is a byte array"
status: "open"
category: "costly"
track: "perf"
subcommand: "sandbox"
evidence: "emulator"
split_predicate: false
instances: 2
targets: ["float_gate.O0.aarch64", "state_machine.O0.x86_64"]
observations: ["r003-float_gate.O0.aarch64-3", "r003-state_machine.O0.x86_64-4"]
first_round: 3
last_round: 3
cluster_key: "bfdb072b7c"
probe: "probes/sandbox-json-prints-hundreds-info-bfdb07.probe.json"
acceptance: "probes/sandbox-json-prints-hundreds-info-bfdb07.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# sandbox --json prints hundreds of INFO/DEBUG log lines and a huge event trace; guest stdout is a byte array

## Symptom

**Expected:** A compact result with exit_code and guest stdout as text (or a --quiet/--no-trace option), so the verdict is readable in one screen.

**Actual:** Stderr carries ~60 DEBUG section-load lines per run and stdout carries the full behavior event trace (hle events with raw_args) plus metrics before guest_output, which is a byte array (103,97,116,...) rather than text. Reading the verdict required tail -c, and I could not grep it without the shell.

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
    "7.5"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "gate open"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-float_gate.O0.aarch64-3` (float_gate.O0.aarch64) — `./fission sandbox challenge.elf --json -- 7.5`: sandbox --json prints hundreds of INFO/DEBUG log lines and a huge event trace; guest stdout is a byte array
- `r003-state_machine.O0.x86_64-4` (state_machine.O0.x86_64) — `./fission sandbox challenge.elf --json -- cadcbdcadca`: sandbox --json returns guest stdout only as a byte-number array plus a very large event/metrics dump

## Hypothesis (advisory, not binding on the builder)

- No log-level or field-selection flag on sandbox; guest_output is serialised as Vec<u8> without a text form.
- Sandbox JSON mirrors raw internal structs; no text convenience field.

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 3: `r003-float_gate.O0.aarch64-3` admitted at `e8e36012b6ac`
- round 3: `r003-state_machine.O0.x86_64-4` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-float_gate.O0.aarch64-3` admitted at `e8e36012b6ac`", "round 3: `r003-state_machine.O0.x86_64-4` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Stderr carries ~60 DEBUG section-load lines per run and stdout carries the full behavior event trace (hle events with raw_args) plus metrics before guest_output, which is a byte array (103,97,116,...) rather than text. Reading the verdict required tail -c, and I could not grep it without the shell.", "command": "./fission sandbox challenge.elf --json -- 7.5", "expectation": "A compact result with exit_code and guest stdout as text (or a --quiet/--no-trace option), so the verdict is readable in one screen.", "hypothesis": "No log-level or field-selection flag on sandbox; guest_output is serialised as Vec<u8> without a text form.", "id": "r003-float_gate.O0.aarch64-3", "target": "float_gate.O0.aarch64", "title": "sandbox --json prints hundreds of INFO/DEBUG log lines and a huge event trace; guest stdout is a byte array"}, {"actual": "stdout was [100,111,111,114,...] byte array; the JSON printed ~100+ lines of hle/event records before it; INFO/DEBUG logs go to stderr interleaved. Decoding needed manual work since no python/shell was allowed.", "command": "./fission sandbox challenge.elf --json -- cadcbdcadca", "expectation": "A compact guest_output with stdout as text (or a stdout_text field) and exit_code near the top, without a long events trace by default.", "hypothesis": "Sandbox JSON mirrors raw internal structs; no text convenience field.", "id": "r003-state_machine.O0.x86_64-4", "target": "state_machine.O0.x86_64", "title": "sandbox --json returns guest stdout only as a byte-number array plus a very large event/metrics dump"}]} -->
