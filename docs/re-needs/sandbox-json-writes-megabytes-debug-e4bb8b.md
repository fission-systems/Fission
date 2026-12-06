---
need_id: "sandbox-json-writes-megabytes-debug-e4bb8b"
title: "sandbox --json writes megabytes of DEBUG/INFO logs to stderr for a single run, which floods the tool output"
status: "open"
category: "costly"
track: "perf"
subcommand: "sandbox"
evidence: "emulator"
split_predicate: false
instances: 10
targets: ["float_gate.O0.x86_64", "float_gate.Os.aarch64", "frame_parser.O0.aarch64", "multi_fn.O0.aarch64", "recursion.O2.aarch64", "serial_check", "state_machine.O2.x86_64", "struct_union.O2.aarch64", "tiny_vm", "tiny_vm.O2.x86_64"]
observations: ["r001-serial_check-3", "r001-tiny_vm-4", "r003-float_gate.O0.x86_64-3", "r003-float_gate.Os.aarch64-3", "r003-frame_parser.O0.aarch64-3", "r003-multi_fn.O0.aarch64-4", "r003-recursion.O2.aarch64-1", "r003-state_machine.O2.x86_64-3", "r003-struct_union.O2.aarch64-3", "r003-tiny_vm.O2.x86_64-2"]
first_round: 1
last_round: 3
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
- `r003-float_gate.O0.x86_64-3` (float_gate.O0.x86_64) — `./fission sandbox challenge.elf --json -- 7.5`: sandbox prints ~200 INFO/DEBUG trace lines per run into the tool output even with --json
- `r003-float_gate.Os.aarch64-3` (float_gate.Os.aarch64) — `./fission sandbox challenge.elf --json -- 7.5`: sandbox run floods stderr with per-instruction DEBUG trace lines, burying the program output
- `r003-frame_parser.O0.aarch64-3` (frame_parser.O0.aarch64) — `./fission sandbox challenge.elf --json -- f510020b0400df5eb7c2b6`: sandbox --json prints per-ELF-segment DEBUG logs on stderr (~76KB for one run), flooding context
- `r003-multi_fn.O0.aarch64-4` (multi_fn.O0.aarch64) — `./fission sandbox challenge.elf --json -- abc:fb8f`: sandbox prints a long INFO/DEBUG trace on stderr (one line per executed PC) for every run
- `r003-recursion.O2.aarch64-1` (recursion.O2.aarch64) — `./fission sandbox challenge.elf --json -- 27`: sandbox --json dumps tens of KB of DEBUG section/trace logs on stderr before the result
- `r003-state_machine.O2.x86_64-3` (state_machine.O2.x86_64) — `./fission sandbox challenge.elf --json -- cadacadca`: sandbox --json writes INFO/DEBUG log lines to stderr for every run, drowning useful output
- `r003-struct_union.O2.aarch64-3` (struct_union.O2.aarch64) — `./fission sandbox challenge.elf --json -- 06018503ef4981a5`: sandbox --json writes ~12KB of INFO/DEBUG per-instruction trace to stderr on every run
- `r003-tiny_vm.O2.x86_64-2` (tiny_vm.O2.x86_64) — `./fission sandbox challenge.elf --json -- v1rtu4`: sandbox --json floods stderr with INFO/DEBUG loader logs (about 44KB per run)

## Hypothesis (advisory, not binding on the builder)

- Logging is initialised at DEBUG for the sandbox subcommand regardless of --json, and --json only changes stdout.
- Tracing defaults to DEBUG level and is written to stderr without respecting --json.
- Log level defaults to DEBUG for the emulator crate and is not gated by --json or --contract.
- Tracing subscriber defaults to DEBUG for the emulator crates regardless of --json/--verbose; guest_output.stdout is returned as raw bytes rather than text when it is printable.
- Loader tracing is unconditionally logged at DEBUG level to stderr; --json does not suppress logging and no --quiet flag exists.
- Tracing subscriber defaults to DEBUG for the emulator crate and writes to stderr regardless of --json.
- Logging goes to stderr at DEBUG level by default for sandbox; --json only changes the final payload.
- Tracing subscriber defaults to DEBUG for the sandbox path even when --json is set.
- Tracing subscriber defaults to DEBUG and is not gated by --json or by a log-level flag.
- Tracing subscriber defaults to DEBUG for the sandbox crate and is not gated by --json

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 1: `r001-serial_check-3` admitted at `b6c5a4a74740`
- round 1: `r001-tiny_vm-4` admitted at `b6c5a4a74740`
- round 3: `r003-float_gate.O0.x86_64-3` admitted at `e8e36012b6ac`
- round 3: `r003-float_gate.Os.aarch64-3` admitted at `e8e36012b6ac`
- round 3: `r003-frame_parser.O0.aarch64-3` admitted at `e8e36012b6ac`
- round 3: `r003-multi_fn.O0.aarch64-4` admitted at `e8e36012b6ac`
- round 3: `r003-recursion.O2.aarch64-1` admitted at `e8e36012b6ac`
- round 3: `r003-state_machine.O2.x86_64-3` admitted at `e8e36012b6ac`
- round 3: `r003-struct_union.O2.aarch64-3` admitted at `e8e36012b6ac`
- round 3: `r003-tiny_vm.O2.x86_64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 1: `r001-serial_check-3` admitted at `b6c5a4a74740`", "round 1: `r001-tiny_vm-4` admitted at `b6c5a4a74740`", "round 3: `r003-float_gate.O0.x86_64-3` admitted at `e8e36012b6ac`", "round 3: `r003-float_gate.Os.aarch64-3` admitted at `e8e36012b6ac`", "round 3: `r003-frame_parser.O0.aarch64-3` admitted at `e8e36012b6ac`", "round 3: `r003-multi_fn.O0.aarch64-4` admitted at `e8e36012b6ac`", "round 3: `r003-recursion.O2.aarch64-1` admitted at `e8e36012b6ac`", "round 3: `r003-state_machine.O2.x86_64-3` admitted at `e8e36012b6ac`", "round 3: `r003-struct_union.O2.aarch64-3` admitted at `e8e36012b6ac`", "round 3: `r003-tiny_vm.O2.x86_64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "stdout is about 2.8 KB of JSON, but stderr carries every PT_LOAD and section DEBUG line plus per-HLE trace lines; the combined tool output was about 947 KB and was persisted to a file instead of shown inline. The log level cannot be found from the --json help, so I had no quick way to silence it other than discarding stderr.", "command": "./fission sandbox challenge.elf --json -- FSN-1000-1F3E-4AB2", "expectation": "With --json, stderr is quiet (or logs are opt-in via a flag), so the caller sees only the small JSON result (about 2.8 KB on stdout).", "hypothesis": "Logging is initialised at DEBUG for the sandbox subcommand regardless of --json, and --json only changes stdout.", "id": "r001-serial_check-3", "target": "serial_check", "title": "sandbox --json writes megabytes of DEBUG/INFO logs to stderr for a single run, which floods the tool output"}, {"actual": "Tool output was persisted to a file at 446.9 KB; most of it is per-section DEBUG PT_LOAD/section lines on stderr, before the JSON. The result I needed (exit_code, guest_output.stdout) is at the end.", "command": "./fission sandbox challenge.elf --json -- v1rtu4", "expectation": "Logs should be off by default (or behind --verbose), so the JSON result is the only sizeable output. A single run should cost a few KB of context.", "hypothesis": "Tracing defaults to DEBUG level and is written to stderr without respecting --json.", "id": "r001-tiny_vm-4", "target": "tiny_vm", "title": "sandbox --json writes ~450 KB of INFO/DEBUG log lines to stderr, flooding context when not redirected"}, {"actual": "Each run emits per-PC 'Executing PC=...' DEBUG lines and section dumps (stderr) before the ~2KB JSON, costing a lot of context per run; there was no obvious flag in --help to lower it.", "command": "./fission sandbox challenge.elf --json -- 7.5", "expectation": "A quiet run (or --json keeping logs off the captured output) yields only the JSON result; the per-instruction DEBUG trace is opt-in via a verbosity flag.", "hypothesis": "Log level defaults to DEBUG for the emulator crate and is not gated by --json or --contract.", "id": "r003-float_gate.O0.x86_64-3", "target": "float_gate.O0.x86_64", "title": "sandbox prints ~200 INFO/DEBUG trace lines per run into the tool output even with --json"}, {"actual": "Roughly 100 'Executing PC=...' DEBUG lines plus PT_LOAD/section dumps and INFO lines are printed for each run (~6-8 KB per run) before the JSON; the one useful line ('gate open') is in guest_output.stdout as a byte array, not text.", "command": "./fission sandbox challenge.elf --json -- 7.5", "expectation": "With --json, the trace/log noise is suppressed or only emitted with -v; the JSON envelope and guest stdout are the only meaningful output", "hypothesis": "Tracing subscriber defaults to DEBUG for the emulator crates regardless of --json/--verbose; guest_output.stdout is returned as raw bytes rather than text when it is printable.", "id": "r003-float_gate.Os.aarch64-3", "target": "float_gate.Os.aarch64", "title": "sandbox run floods stderr with per-instruction DEBUG trace lines, burying the program output"}, {"actual": "stderr contains dozens of 'DEBUG PT_LOAD ... section ...' lines and INFO lines; the tool output was ~76KB and had to be persisted to a file. The guest's answer ('unlocked') is only visible by grepping guest_output.stdout as byte values.", "command": "./fission sandbox challenge.elf --json -- f510020b0400df5eb7c2b6", "expectation": "A quiet run: the JSON result on stdout and no DEBUG loader spam on stderr (or an opt-in flag such as --verbose/--quiet to enable it).", "hypothesis": "Loader tracing is unconditionally logged at DEBUG level to stderr; --json does not suppress logging and no --quiet flag exists.", "id": "r003-frame_parser.O0.aarch64-3", "target": "frame_parser.O0.aarch64", "title": "sandbox --json prints per-ELF-segment DEBUG logs on stderr (~76KB for one run), flooding context"}, {"actual": "Several hundred 'Executing PC=...' DEBUG lines (about 800 instructions) flood the tool output before the JSON. The JSON itself is ~2.3 KB. Only redirecting 2>/dev/null avoids it, and --help does not mention a log-level flag.", "command": "./fission sandbox challenge.elf --json -- abc:fb8f", "expectation": "A quiet run, or at least an option to suppress the per-instruction DEBUG trace, so the result JSON is the only thing that reaches the transcript.", "hypothesis": "Tracing subscriber defaults to DEBUG for the emulator crate and writes to stderr regardless of --json.", "id": "r003-multi_fn.O0.aarch64-4", "target": "multi_fn.O0.aarch64", "title": "sandbox prints a long INFO/DEBUG trace on stderr (one line per executed PC) for every run"}, {"actual": "About 51KB of INFO/DEBUG lines (PT_LOAD, every section, trace events) precede the JSON; the tool result was persisted to a file and I had to re-run with 2>/dev/null to see the stdout.", "command": "./fission sandbox challenge.elf --json -- 27", "expectation": "Only the JSON result (exit_code, guest_output) is printed; logs suppressed or behind --verbose.", "hypothesis": "Logging goes to stderr at DEBUG level by default for sandbox; --json only changes the final payload.", "id": "r003-recursion.O2.aarch64-1", "target": "recursion.O2.aarch64", "title": "sandbox --json dumps tens of KB of DEBUG section/trace logs on stderr before the result"}, {"actual": "Each run prints ~60 DEBUG/INFO lines (PT_LOAD, section table, dynlink warnings) to stderr before the JSON; the result is 180+ lines of noise unless stderr is discarded.", "command": "./fission sandbox challenge.elf --json -- cadacadca", "expectation": "With --json, stderr should be quiet (or logs gated behind a flag) so that the JSON envelope and any diagnostics are easy to read.", "hypothesis": "Tracing subscriber defaults to DEBUG for the sandbox path even when --json is set.", "id": "r003-state_machine.O2.x86_64-3", "target": "state_machine.O2.x86_64", "title": "sandbox --json writes INFO/DEBUG log lines to stderr for every run, drowning useful output"}, {"actual": "stderr carries ~11.8KB of log lines (one 'Executing PC=' line per guest instruction plus loader/DEBUG section dumps) while stdout JSON is ~2.7KB. It floods the transcript and costs context on every candidate test.", "command": "./fission sandbox challenge.elf --json -- 06018503ef4981a5", "expectation": "With --json, stderr is quiet (or only warnings); the JSON on stdout is the only thing a caller reads", "hypothesis": "Tracing subscriber defaults to DEBUG and is not gated by --json or by a log-level flag.", "id": "r003-struct_union.O2.aarch64-3", "target": "struct_union.O2.aarch64", "title": "sandbox --json writes ~12KB of INFO/DEBUG per-instruction trace to stderr on every run"}, {"actual": "Every run prints PT_LOAD and per-section DEBUG lines (one per ELF section) to stderr before the JSON, consuming ~44KB of context for a single run that returns exit_code 0", "command": "./fission sandbox challenge.elf --json -- v1rtu4", "expectation": "Quiet by default: only the JSON result (exit_code, guest_output) on stdout and no per-section DEBUG spam; logs behind a flag such as --verbose", "hypothesis": "Tracing subscriber defaults to DEBUG for the sandbox crate and is not gated by --json", "id": "r003-tiny_vm.O2.x86_64-2", "target": "tiny_vm.O2.x86_64", "title": "sandbox --json floods stderr with INFO/DEBUG loader logs (about 44KB per run)"}]} -->
