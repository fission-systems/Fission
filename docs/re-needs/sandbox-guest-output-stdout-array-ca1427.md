---
need_id: "sandbox-guest-output-stdout-array-ca1427"
title: "sandbox guest_output.stdout is an array of byte integers, not text, so the program's message has to be decoded by hand"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "sandbox"
evidence: "emulator"
split_predicate: false
instances: 1
targets: ["serial_check"]
observations: ["r001-serial_check-5"]
first_round: 1
last_round: 1
cluster_key: "ca14276e52"
probe: "probes/sandbox-guest-output-stdout-array-ca1427.probe.json"
acceptance: "probes/sandbox-guest-output-stdout-array-ca1427.acceptance.json"
gated_at: {"cli_sha256": "b4ca7840a6601f800c42aaedf101f047cddf7cc7eab005ccba6103b7f3d6ce8d", "git_dirty": false, "git_head": "b6c5a4a7474080f44f4c75c93b1157fa9bc500cf"}
---

# sandbox guest_output.stdout is an array of byte integers, not text, so the program's message has to be decoded by hand

## Symptom

**Expected:** A text field (for example guest_output.stdout_text or a lossy UTF-8 string) next to the raw bytes, so a valid key's 'license accepted' message is readable directly.

**Actual:** guest_output.stdout is [108,105,99,101,110,115,101,32,...,10], which decodes to 'license accepted\n' only after manual conversion. The same applies to stderr. It is correct but slow to read, and the JSON on stdout does not contain the literal text.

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
    "FSN-1000-1F3E-4AB2"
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

- `r001-serial_check-5` (serial_check) — `./fission sandbox challenge.elf --json -- FSN-1000-1F3E-4AB2`: sandbox guest_output.stdout is an array of byte integers, not text, so the program's message has to be decoded by hand

## Hypothesis (advisory, not binding on the builder)

- Guest output is serialised as the raw Vec<u8> of the emulator buffer with no text rendering in the JSON schema.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 1: `r001-serial_check-5` admitted at `b6c5a4a74740`

<!-- repipe-state {"history": ["round 1: `r001-serial_check-5` admitted at `b6c5a4a74740`"], "instances": [{"actual": "guest_output.stdout is [108,105,99,101,110,115,101,32,...,10], which decodes to 'license accepted\\n' only after manual conversion. The same applies to stderr. It is correct but slow to read, and the JSON on stdout does not contain the literal text.", "command": "./fission sandbox challenge.elf --json -- FSN-1000-1F3E-4AB2", "expectation": "A text field (for example guest_output.stdout_text or a lossy UTF-8 string) next to the raw bytes, so a valid key's 'license accepted' message is readable directly.", "hypothesis": "Guest output is serialised as the raw Vec<u8> of the emulator buffer with no text rendering in the JSON schema.", "id": "r001-serial_check-5", "target": "serial_check", "title": "sandbox guest_output.stdout is an array of byte integers, not text, so the program's message has to be decoded by hand"}]} -->
