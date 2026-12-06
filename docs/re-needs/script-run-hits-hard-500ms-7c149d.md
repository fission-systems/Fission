---
need_id: "script-run-hits-hard-500ms-7c149d"
title: "script run hits a hard 500ms / 1M-operation limit on a 262k-iteration search with no partial output or documented budget flag"
status: "open"
category: "slow"
track: "perf"
subcommand: "script"
evidence: "static"
split_predicate: false
instances: 1
targets: ["dispatch_table.O0.x86_64"]
observations: ["r003-dispatch_table.O0.x86_64-4"]
first_round: 3
last_round: 3
cluster_key: "7c149df0ee"
probe: "probes/script-run-hits-hard-500ms-7c149d.probe.json"
acceptance: "probes/script-run-hits-hard-500ms-7c149d.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# script run hits a hard 500ms / 1M-operation limit on a 262k-iteration search with no partial output or documented budget flag

## Symptom

**Expected:** A brute-force loop over 8^6 digit strings (262144 iterations with small function calls) either completes, or the limit is documented and adjustable from the CLI, with a clear error saying which budget was exceeded.

**Actual:** Run ended with 'script exceeded wall-clock limit' / status Timeout and findings 0. The JSON envelope reports max_operations 1000000 and max_runtime_ms 500, but neither is settable from `script run --help` (only --timeout-ms exists and its help text talks about emulator runs). The agent had to rewrite as meet-in-the-middle to fit.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "script",
    "run",
    "{{BIN}}",
    "--help"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "timeout-ms"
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
    "script",
    "run",
    "{{BIN}}",
    "--help"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "max-operations"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-dispatch_table.O0.x86_64-4` (dispatch_table.O0.x86_64) — `./fission script run challenge.elf --script notes/search.rhai`: script run hits a hard 500ms / 1M-operation limit on a 262k-iteration search with no partial output or documented budget flag

## Hypothesis (advisory, not binding on the builder)

- script run default budget is tuned for inventory reads; --timeout-ms is not wired through to the Rhai max_runtime_ms limit.

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 3: `r003-dispatch_table.O0.x86_64-4` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-dispatch_table.O0.x86_64-4` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Run ended with 'script exceeded wall-clock limit' / status Timeout and findings 0. The JSON envelope reports max_operations 1000000 and max_runtime_ms 500, but neither is settable from `script run --help` (only --timeout-ms exists and its help text talks about emulator runs). The agent had to rewrite as meet-in-the-middle to fit.", "command": "./fission script run challenge.elf --script notes/search.rhai", "expectation": "A brute-force loop over 8^6 digit strings (262144 iterations with small function calls) either completes, or the limit is documented and adjustable from the CLI, with a clear error saying which budget was exceeded.", "hypothesis": "script run default budget is tuned for inventory reads; --timeout-ms is not wired through to the Rhai max_runtime_ms limit.", "id": "r003-dispatch_table.O0.x86_64-4", "target": "dispatch_table.O0.x86_64", "title": "script run hits a hard 500ms / 1M-operation limit on a 262k-iteration search with no partial output or documented budget flag"}]} -->
