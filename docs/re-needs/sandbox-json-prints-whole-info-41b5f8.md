---
need_id: "sandbox-json-prints-whole-info-41b5f8"
title: "sandbox --json prints the whole INFO/DEBUG loader log and returns guest stdout as a byte array"
status: "open"
category: "costly"
track: "perf"
subcommand: "sandbox"
evidence: "emulator"
split_predicate: false
instances: 4
targets: ["multi_fn.Os.x86_64", "strobf.Os.x86_64", "switch_router.O2.aarch64", "tiny_vm.O0.aarch64"]
observations: ["r003-multi_fn.Os.x86_64-4", "r003-strobf.Os.x86_64-2", "r003-switch_router.O2.aarch64-5", "r003-tiny_vm.O0.aarch64-5"]
first_round: 3
last_round: 3
cluster_key: "41b5f81bca"
probe: "probes/sandbox-json-prints-whole-info-41b5f8.probe.json"
acceptance: "probes/sandbox-json-prints-whole-info-41b5f8.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# sandbox --json prints the whole INFO/DEBUG loader log and returns guest stdout as a byte array

## Symptom

**Expected:** A compact verdict: exit_code plus stdout as decoded text, with the emulator trace kept behind a flag.

**Actual:** stderr carries hundreds of DEBUG/INFO lines per run, and stdout is a JSON array of decimal bytes (115,101,115,...) so the 'session granted' message must be decoded by hand. The 252-instruction metrics and full behavior event list dominate the output.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "sandbox",
    "{{BIN}}",
    "--json",
    "--",
    "aaa:6899"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "op": "eq",
      "path": "exit_code",
      "value": 0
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
    "aaa:6899"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "op": "contains",
      "path": "guest_output.stdout_text",
      "value": "session granted"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-multi_fn.Os.x86_64-4` (multi_fn.Os.x86_64) — `./fission sandbox challenge.elf --json -- aaa:6899`: sandbox --json prints the whole INFO/DEBUG loader log and returns guest stdout as a byte array
- `r003-strobf.Os.x86_64-2` (strobf.Os.x86_64) — `./fission sandbox challenge.elf --json -- n0-w4y-b4ck-0ut`: sandbox guest_output.stdout is only a decimal byte array; no decoded text field
- `r003-switch_router.O2.aarch64-5` (switch_router.O2.aarch64) — `./fission sandbox challenge.elf --json -- aadkecmb`: sandbox --json returns guest stdout as a decimal byte array and buries it after a long events trace
- `r003-tiny_vm.O0.aarch64-5` (tiny_vm.O0.aarch64) — `./fission sandbox challenge.elf --json -- v1rtu4`: sandbox --json dumps the whole event log and metrics; guest stdout is a raw byte array with no text or stdout-only option

## Hypothesis (advisory, not binding on the builder)

- Sandbox serializes raw bytes; no text field or quiet mode in the default JSON path.
- guest_output stores raw bytes and only the JSON layer serialises them as integers; no lossy UTF-8 companion field exists.
- Stdout is serialised as raw bytes without a utf8 text companion; the events array is always included.
- sandbox JSON is designed for behavior tracing; there is no compact result view for CTF-style stdout checks.

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 3: `r003-multi_fn.Os.x86_64-4` admitted at `e8e36012b6ac`
- round 3: `r003-strobf.Os.x86_64-2` admitted at `e8e36012b6ac`
- round 3: `r003-switch_router.O2.aarch64-5` admitted at `e8e36012b6ac`
- round 3: `r003-tiny_vm.O0.aarch64-5` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-multi_fn.Os.x86_64-4` admitted at `e8e36012b6ac`", "round 3: `r003-strobf.Os.x86_64-2` admitted at `e8e36012b6ac`", "round 3: `r003-switch_router.O2.aarch64-5` admitted at `e8e36012b6ac`", "round 3: `r003-tiny_vm.O0.aarch64-5` admitted at `e8e36012b6ac`"], "instances": [{"actual": "stderr carries hundreds of DEBUG/INFO lines per run, and stdout is a JSON array of decimal bytes (115,101,115,...) so the 'session granted' message must be decoded by hand. The 252-instruction metrics and full behavior event list dominate the output.", "command": "./fission sandbox challenge.elf --json -- aaa:6899", "expectation": "A compact verdict: exit_code plus stdout as decoded text, with the emulator trace kept behind a flag.", "hypothesis": "Sandbox serializes raw bytes; no text field or quiet mode in the default JSON path.", "id": "r003-multi_fn.Os.x86_64-4", "target": "multi_fn.Os.x86_64", "title": "sandbox --json prints the whole INFO/DEBUG loader log and returns guest stdout as a byte array"}, {"actual": "stdout came back as [115,116,114,111,...] and stderr as []. I had to convert the numbers by hand to read the success message. Also the JSON mixes in ~100 lines of DEBUG/INFO logs on stderr before the envelope, which is noisy unless 2>/dev/null is used.", "command": "./fission sandbox challenge.elf --json -- n0-w4y-b4ck-0ut", "expectation": "A text rendering of guest stdout (e.g. guest_output.stdout_text) so the message is readable without decoding 25 numbers by hand.", "hypothesis": "guest_output stores raw bytes and only the JSON layer serialises them as integers; no lossy UTF-8 companion field exists.", "id": "r003-strobf.Os.x86_64-2", "target": "strobf.Os.x86_64", "title": "sandbox guest_output.stdout is only a decimal byte array; no decoded text field"}, {"actual": "guest_output.stdout is a list of 15 decimal integers (114,111,117,...), and the JSON is preceded by a long hle/event trace, so the verdict needs tail -n plus mental ASCII decoding.", "command": "./fission sandbox challenge.elf --json -- aadkecmb", "expectation": "A readable stdout string (or a text field next to the bytes) and a short default output, so checking 'route accepted' costs little context.", "hypothesis": "Stdout is serialised as raw bytes without a utf8 text companion; the events array is always included.", "id": "r003-switch_router.O2.aarch64-5", "target": "switch_router.O2.aarch64", "title": "sandbox --json returns guest stdout as a decimal byte array and buries it after a long events trace"}, {"actual": "Output was several hundred lines (metrics, behavior.events with raw_args for every hle call); the actual 'accepted\\n' message is only available as decimal bytes [97,99,99,...,10] at the end of the JSON.", "command": "./fission sandbox challenge.elf --json -- v1rtu4", "expectation": "A way to get just exit_code and guest stdout as text (e.g. a --stdout-only flag, or guest_output.stdout_text), without ~2900 instructions of event/metric JSON.", "hypothesis": "sandbox JSON is designed for behavior tracing; there is no compact result view for CTF-style stdout checks.", "id": "r003-tiny_vm.O0.aarch64-5", "target": "tiny_vm.O0.aarch64", "title": "sandbox --json dumps the whole event log and metrics; guest stdout is a raw byte array with no text or stdout-only option"}]} -->
