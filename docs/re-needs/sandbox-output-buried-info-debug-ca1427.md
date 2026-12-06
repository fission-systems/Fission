---
need_id: "sandbox-output-buried-info-debug-ca1427"
title: "sandbox output is buried in INFO/DEBUG log lines on stderr and --json stdout is the only clean channel"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "sandbox"
evidence: "emulator"
split_predicate: false
instances: 1
targets: ["serial_check.Os.aarch64"]
observations: ["r003-serial_check.Os.aarch64-3"]
first_round: 3
last_round: 3
cluster_key: "ca14276e52"
probe: "probes/sandbox-output-buried-info-debug-ca1427.probe.json"
acceptance: "probes/sandbox-output-buried-info-debug-ca1427.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# sandbox output is buried in INFO/DEBUG log lines on stderr and --json stdout is the only clean channel

## Symptom

**Expected:** A concise result line (exit_code and guest stdout text) without needing to discard stderr; the 'license accepted' text is only in guest_output.stdout as a byte array of 17 integers.

**Actual:** Stdout is a full JSON of metrics and behavior events with guest output as decimal byte codes (108,105,99,...), so the verdict has to be decoded by hand; piping to filter tools was refused in this environment, so the byte array had to be read directly.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "sandbox",
    "{{BIN}}",
    "--json",
    "--",
    "FSN-4000-1F34-9A6C"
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
    "FSN-4000-1F34-9A6C"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "license accepted"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-serial_check.Os.aarch64-3` (serial_check.Os.aarch64) — `./fission sandbox challenge.elf --json -- FSN-4000-1F34-9A6C`: sandbox output is buried in INFO/DEBUG log lines on stderr and --json stdout is the only clean channel

## Hypothesis (advisory, not binding on the builder)

- Byte-array encoding of guest_output was designed for binary safety; no text field is provided alongside it.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-serial_check.Os.aarch64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-serial_check.Os.aarch64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Stdout is a full JSON of metrics and behavior events with guest output as decimal byte codes (108,105,99,...), so the verdict has to be decoded by hand; piping to filter tools was refused in this environment, so the byte array had to be read directly.", "command": "./fission sandbox challenge.elf --json -- FSN-4000-1F34-9A6C", "expectation": "A concise result line (exit_code and guest stdout text) without needing to discard stderr; the 'license accepted' text is only in guest_output.stdout as a byte array of 17 integers.", "hypothesis": "Byte-array encoding of guest_output was designed for binary safety; no text field is provided alongside it.", "id": "r003-serial_check.Os.aarch64-3", "target": "serial_check.Os.aarch64", "title": "sandbox output is buried in INFO/DEBUG log lines on stderr and --json stdout is the only clean channel"}]} -->
