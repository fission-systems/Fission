---
need_id: "list-omits-real-main-function-a0dd7c"
title: "list omits the real main function; _start's __libc_start_main main pointer is not followed, so main appears only as an eh_frame entry with no name"
status: "open"
category: "wrong"
track: "tooling"
subcommand: "list"
evidence: "static"
split_predicate: false
instances: 1
targets: ["frame_parser.O0.aarch64"]
observations: ["r003-frame_parser.O0.aarch64-1"]
first_round: 3
last_round: 3
cluster_key: "a0dd7c58e8"
probe: "probes/list-omits-real-main-function-a0dd7c.probe.json"
acceptance: "probes/list-omits-real-main-function-a0dd7c.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# list omits the real main function; _start's __libc_start_main main pointer is not followed, so main appears only as an eh_frame entry with no name

## Symptom

**Expected:** A function at 0x10105f4 (passed as main to __libc_start_main from _start) is listed as a named function, e.g. main.

**Actual:** Only _start, several eh_frame ranges and sub_1010b70 are listed. 0x10105f4 appears with kind eh_frame and an empty name. Decompiling _start prints the main pointer as a global variable declaration 'unsigned long long sub_10105f4;' instead of a call-site function reference.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "list",
    "{{BIN}}",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "op": "not_contains",
      "path": "[*].name",
      "value": "main"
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
    "list",
    "{{BIN}}",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "op": "contains",
      "path": "[*].name",
      "value": "main"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-frame_parser.O0.aarch64-1` (frame_parser.O0.aarch64) — `./fission list challenge.elf --json`: list omits the real main function; _start's __libc_start_main main pointer is not followed, so main appears only as an eh_frame entry with no name

## Hypothesis (advisory, not binding on the builder)

- Function discovery does not seed from the __libc_start_main argument in _start (AArch64 adr x0 pattern), so main is never promoted to a function entry; the entry-point heuristic only handles the ELF entry.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-frame_parser.O0.aarch64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-frame_parser.O0.aarch64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Only _start, several eh_frame ranges and sub_1010b70 are listed. 0x10105f4 appears with kind eh_frame and an empty name. Decompiling _start prints the main pointer as a global variable declaration 'unsigned long long sub_10105f4;' instead of a call-site function reference.", "command": "./fission list challenge.elf --json", "expectation": "A function at 0x10105f4 (passed as main to __libc_start_main from _start) is listed as a named function, e.g. main.", "hypothesis": "Function discovery does not seed from the __libc_start_main argument in _start (AArch64 adr x0 pattern), so main is never promoted to a function entry; the entry-point heuristic only handles the ELF entry.", "id": "r003-frame_parser.O0.aarch64-1", "target": "frame_parser.O0.aarch64", "title": "list omits the real main function; _start's __libc_start_main main pointer is not followed, so main appears only as an eh_frame entry with no name"}]} -->
