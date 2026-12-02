---
need_id: "sandbox-json-writes-megabytes-debug-e4bb8b"
title: "sandbox --json writes megabytes of DEBUG/INFO logs to stderr for a single run, which floods the tool output"
status: "open"
category: "costly"
track: "perf"
subcommand: "sandbox"
evidence: "emulator"
split_predicate: false
instances: 2
targets: ["serial_check", "tiny_vm"]
observations: ["r001-serial_check-3", "r001-tiny_vm-4"]
first_round: 1
last_round: 1
cluster_key: "e4bb8b0c5b"
probe: "probes/sandbox-json-writes-megabytes-debug-e4bb8b.probe.json"
acceptance: "probes/sandbox-json-writes-megabytes-debug-e4bb8b.acceptance.json"
gated_at: {"cli_sha256": "b4ca7840a6601f800c42aaedf101f047cddf7cc7eab005ccba6103b7f3d6ce8d", "git_dirty": false, "git_head": "b6c5a4a7474080f44f4c75c93b1157fa9bc500cf"}
---

# sandbox --json writes megabytes of DEBUG/INFO logs to stderr for a single run, which floods the tool output

## Symptom

**Expected:** With --json, stderr is quiet (or logs are opt-in via a flag), so the caller sees only the small JSON result (about 2.8 KB on stdout).

**Actual:** stdout is about 2.8 KB of JSON, but stderr carries every PT_LOAD and section DEBUG line plus per-HLE trace lines; the combined tool output was about 947 KB and was persisted to a file instead of shown inline. The log level cannot be found from the --json help, so I had no quick way to silence it other than discarding stderr.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "sandbox",
    "{{BIN}}",
    "--json",
    "--",
    "FSN-1000-1F3E-4AB2"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stderr": "contains",
      "value": "DEBUG"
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
    "FSN-1000-1F3E-4AB2"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stderr": "not_contains",
      "value": "DEBUG"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r001-serial_check-3` (serial_check) — `./fission sandbox challenge.elf --json -- FSN-1000-1F3E-4AB2`: sandbox --json writes megabytes of DEBUG/INFO logs to stderr for a single run, which floods the tool output
- `r001-tiny_vm-4` (tiny_vm) — `./fission sandbox challenge.elf --json -- v1rtu4`: sandbox --json writes ~450 KB of INFO/DEBUG log lines to stderr, flooding context when not redirected

## Hypothesis (advisory, not binding on the builder)

- Logging is initialised at DEBUG for the sandbox subcommand regardless of --json, and --json only changes stdout.
- Tracing defaults to DEBUG level and is written to stderr without respecting --json.

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 1: `r001-serial_check-3` admitted at `b6c5a4a74740`
- round 1: `r001-tiny_vm-4` admitted at `b6c5a4a74740`

<!-- repipe-state {"history": ["round 1: `r001-serial_check-3` admitted at `b6c5a4a74740`", "round 1: `r001-tiny_vm-4` admitted at `b6c5a4a74740`"], "instances": [{"actual": "stdout is about 2.8 KB of JSON, but stderr carries every PT_LOAD and section DEBUG line plus per-HLE trace lines; the combined tool output was about 947 KB and was persisted to a file instead of shown inline. The log level cannot be found from the --json help, so I had no quick way to silence it other than discarding stderr.", "command": "./fission sandbox challenge.elf --json -- FSN-1000-1F3E-4AB2", "expectation": "With --json, stderr is quiet (or logs are opt-in via a flag), so the caller sees only the small JSON result (about 2.8 KB on stdout).", "hypothesis": "Logging is initialised at DEBUG for the sandbox subcommand regardless of --json, and --json only changes stdout.", "id": "r001-serial_check-3", "target": "serial_check", "title": "sandbox --json writes megabytes of DEBUG/INFO logs to stderr for a single run, which floods the tool output"}, {"actual": "Tool output was persisted to a file at 446.9 KB; most of it is per-section DEBUG PT_LOAD/section lines on stderr, before the JSON. The result I needed (exit_code, guest_output.stdout) is at the end.", "command": "./fission sandbox challenge.elf --json -- v1rtu4", "expectation": "Logs should be off by default (or behind --verbose), so the JSON result is the only sizeable output. A single run should cost a few KB of context.", "hypothesis": "Tracing defaults to DEBUG level and is written to stderr without respecting --json.", "id": "r001-tiny_vm-4", "target": "tiny_vm", "title": "sandbox --json writes ~450 KB of INFO/DEBUG log lines to stderr, flooding context when not redirected"}]} -->
