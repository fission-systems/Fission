---
need_id: "sandbox-json-guest-stdout-byte-adf2bd"
title: "sandbox --json: guest stdout is a byte array of integers and the envelope is dominated by a per-instruction trace, so the answer is buried"
status: "open"
category: "costly"
track: "perf"
subcommand: "sandbox"
evidence: "emulator"
split_predicate: false
instances: 1
targets: ["recursion.O2.x86_64"]
observations: ["r003-recursion.O2.x86_64-3"]
first_round: 3
last_round: 3
cluster_key: "adf2bd3955"
probe: "probes/sandbox-json-guest-stdout-byte-adf2bd.probe.json"
acceptance: "probes/sandbox-json-guest-stdout-byte-adf2bd.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# sandbox --json: guest stdout is a byte array of integers and the envelope is dominated by a per-instruction trace, so the answer is buried

## Symptom

**Expected:** guest_output.stdout as text (or at least a stdout_text field) and the trace summarized or behind a flag, so the verdict is readable in a few lines.

**Actual:** guest_output.stdout is [102,105,120,...] (bytes as ints, 18 numbers for 'fixed point found\n'), and the output begins with a long trace of modeled_guest events plus INFO/DEBUG log lines on stderr-like output interleaved with JSON. Reading the verdict needed tail -c, since head shows only the loader log.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "sandbox",
    "{{BIN}}",
    "--json",
    "--",
    "27"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "modeled_guest"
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
    "27"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "modeled_guest"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-recursion.O2.x86_64-3` (recursion.O2.x86_64) — `./fission sandbox challenge.elf --json -- 27`: sandbox --json: guest stdout is a byte array of integers and the envelope is dominated by a per-instruction trace, so the answer is buried

## Hypothesis (advisory, not binding on the builder)

- JSON contract was designed for machines; no text rendering or --no-trace option was offered in the help I read.

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 3: `r003-recursion.O2.x86_64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-recursion.O2.x86_64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "guest_output.stdout is [102,105,120,...] (bytes as ints, 18 numbers for 'fixed point found\\n'), and the output begins with a long trace of modeled_guest events plus INFO/DEBUG log lines on stderr-like output interleaved with JSON. Reading the verdict needed tail -c, since head shows only the loader log.", "command": "./fission sandbox challenge.elf --json -- 27", "expectation": "guest_output.stdout as text (or at least a stdout_text field) and the trace summarized or behind a flag, so the verdict is readable in a few lines.", "hypothesis": "JSON contract was designed for machines; no text rendering or --no-trace option was offered in the help I read.", "id": "r003-recursion.O2.x86_64-3", "target": "recursion.O2.x86_64", "title": "sandbox --json: guest stdout is a byte array of integers and the envelope is dominated by a per-instruction trace, so the answer is buried"}]} -->
