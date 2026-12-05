---
need_id: "script-run-discards-script-s-63420c"
title: "script run discards the script's final expression value and has no documented output call; emit() is unknown"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "script"
evidence: "static"
split_predicate: false
instances: 2
targets: ["crc_gate.O0.x86_64", "dispatch_table.Os.x86_64"]
observations: ["r003-crc_gate.O0.x86_64-4", "r003-dispatch_table.Os.x86_64-2"]
first_round: 3
last_round: 3
cluster_key: "63420cb4c2"
probe: "probes/script-run-discards-script-s-63420c.probe.json"
acceptance: "probes/script-run-discards-script-s-63420c.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# script run discards the script's final expression value and has no documented output call; emit() is unknown

## Symptom

**Expected:** The value of the script's last expression, or the output of an emit(...) call, shown in findings or stdout so a script can compute something.

**Actual:** With --json: status ok, findings [] and the computed string is absent. emit(...) fails with 'Function not found: emit'. Only a thrown error ('throw "..."') showed the value, as a runtime error. Also Rhai to_char() is missing and closures cannot see outer variables.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "script",
    "run",
    "--script",
    "notes/crc.rhai",
    "{{BIN}}",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit_in": [
        0,
        1
      ]
    },
    {
      "stdout": "not_contains",
      "value": "abcd-98"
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
    "--script",
    "notes/crc.rhai",
    "{{BIN}}",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "abcd-98"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-crc_gate.O0.x86_64-4` (crc_gate.O0.x86_64) — `./fission script run --script notes/crc.rhai challenge.elf --json`: script run discards the script's final expression value and has no documented output call; emit() is unknown
- `r003-dispatch_table.Os.x86_64-2` (dispatch_table.Os.x86_64) — `./fission script run challenge.elf --script notes/brute.rhai --json`: script run --json silently drops print() output; only emit(#{kind,value}) reaches findings, and its signature is undocumented

## Hypothesis (advisory, not binding on the builder)

- Script output channels are only findings produced by binary.* API calls; undocumented in --help and not explained by script --help.
- print is wired to stdout of the host process which the JSON envelope does not include; emit's signature is only defined in code.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-crc_gate.O0.x86_64-4` admitted at `e8e36012b6ac`
- round 3: `r003-dispatch_table.Os.x86_64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-crc_gate.O0.x86_64-4` admitted at `e8e36012b6ac`", "round 3: `r003-dispatch_table.Os.x86_64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "With --json: status ok, findings [] and the computed string is absent. emit(...) fails with 'Function not found: emit'. Only a thrown error ('throw \"...\"') showed the value, as a runtime error. Also Rhai to_char() is missing and closures cannot see outer variables.", "command": "./fission script run --script notes/crc.rhai challenge.elf --json", "expectation": "The value of the script's last expression, or the output of an emit(...) call, shown in findings or stdout so a script can compute something.", "hypothesis": "Script output channels are only findings produced by binary.* API calls; undocumented in --help and not explained by script --help.", "id": "r003-crc_gate.O0.x86_64-4", "target": "crc_gate.O0.x86_64", "title": "script run discards the script's final expression value and has no documented output call; emit() is unknown"}, {"actual": "print() calls produced no output and no diagnostic; the script 'finished ok, findings: 0'. emit('string') fails with 'Function not found: emit (&str | ImmutableString | String)'. emit(#{kind: ..., value: ...}) works. Loops of about 32k iterations hit 'Too many operations' with no hint of the limit in --help.", "command": "./fission script run challenge.elf --script notes/brute.rhai --json", "expectation": "print() output, or at least a hint that print is discarded, and documentation of emit's argument shape and the operation/runtime limits (max_operations 1000000, max_runtime_ms 500).", "hypothesis": "print is wired to stdout of the host process which the JSON envelope does not include; emit's signature is only defined in code.", "id": "r003-dispatch_table.Os.x86_64-2", "target": "dispatch_table.Os.x86_64", "title": "script run --json silently drops print() output; only emit(#{kind,value}) reaches findings, and its signature is undocumented"}]} -->
