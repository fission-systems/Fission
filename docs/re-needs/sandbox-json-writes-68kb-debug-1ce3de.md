---
need_id: "sandbox-json-writes-68kb-debug-1ce3de"
title: "sandbox --json writes ~68KB of DEBUG/INFO logs to the terminal, burying the result"
status: "open"
category: "costly"
track: "perf"
subcommand: "sandbox"
evidence: "emulator"
split_predicate: false
instances: 5
targets: ["recursion.O0.x86_64", "serial_check.O2.x86_64", "state_machine.O0.aarch64", "strobf.O2.x86_64", "struct_union.O0.aarch64"]
observations: ["r003-recursion.O0.x86_64-3", "r003-serial_check.O2.x86_64-3", "r003-state_machine.O0.aarch64-3", "r003-strobf.O2.x86_64-2", "r003-struct_union.O0.aarch64-4"]
first_round: 3
last_round: 3
cluster_key: "1ce3de3d6f"
probe: "probes/sandbox-json-writes-68kb-debug-1ce3de.probe.json"
acceptance: "probes/sandbox-json-writes-68kb-debug-1ce3de.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# sandbox --json writes ~68KB of DEBUG/INFO logs to the terminal, burying the result

## Symptom

**Expected:** With --json, the run's result (exit_code, guest_output) is the only thing shown; logs go to stderr or are suppressed unless asked for

**Actual:** Combined output was 68KB, mostly PT_LOAD/section DEBUG lines and per-instruction metrics; it was persisted to a file and the guest_output was buried. Stdout alone is clean JSON (2.3KB), so the logs seem to be on stderr, but the tool shows both streams together with no hint to redirect.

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
      "exit_in": [
        0,
        1
      ]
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
    "27"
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

- `r003-recursion.O0.x86_64-3` (recursion.O0.x86_64) — `./fission sandbox challenge.elf --json -- 27`: sandbox --json writes ~68KB of DEBUG/INFO logs to the terminal, burying the result
- `r003-serial_check.O2.x86_64-3` (serial_check.O2.x86_64) — `./fission sandbox challenge.elf --json -- FSN-1234-59BE-F39E`: sandbox prints ~230 lines of INFO/DEBUG logs to stderr before the JSON, with no quiet option
- `r003-state_machine.O0.aarch64-3` (state_machine.O0.aarch64) — `./fission sandbox challenge.elf --json -- cbbbbbbbbbbbbbbbbbbbbbab`: sandbox dumps hundreds of DEBUG/INFO lines per run to stderr, flooding context unless redirected
- `r003-strobf.O2.x86_64-2` (strobf.O2.x86_64) — `./fission sandbox challenge.elf --json -- n0-w4y-b4ck-0ut`: sandbox prints ~250 lines of INFO/DEBUG trace per run, including per-instruction 'Executing PC' lines, with no quiet option
- `r003-struct_union.O0.aarch64-4` (struct_union.O0.aarch64) — `./fission sandbox challenge.elf --json -- 06018503ef4981a5`: sandbox --json dumps ~50 lines of INFO/DEBUG logs (PT_LOAD, section list) to stderr on every run

## Hypothesis (advisory, not binding on the builder)

- Logging defaults to DEBUG on the same console; --json does not raise the log level; guest_output.stdout is a byte array of decimal values, which is hard to read without a decoder.
- Tracing is written to stderr at DEBUG level by default; --json only changes stdout.
- Tracing defaults to DEBUG on stderr; --json does not silence it.
- Logging is initialised at DEBUG by default for the sandbox subcommand and the per-instruction trace is not gated behind a flag.
- Logging defaults to DEBUG for the emulator crate and is not gated by --json.

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 3: `r003-recursion.O0.x86_64-3` admitted at `e8e36012b6ac`
- round 3: `r003-serial_check.O2.x86_64-3` admitted at `e8e36012b6ac`
- round 3: `r003-state_machine.O0.aarch64-3` admitted at `e8e36012b6ac`
- round 3: `r003-strobf.O2.x86_64-2` admitted at `e8e36012b6ac`
- round 3: `r003-struct_union.O0.aarch64-4` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-recursion.O0.x86_64-3` admitted at `e8e36012b6ac`", "round 3: `r003-serial_check.O2.x86_64-3` admitted at `e8e36012b6ac`", "round 3: `r003-state_machine.O0.aarch64-3` admitted at `e8e36012b6ac`", "round 3: `r003-strobf.O2.x86_64-2` admitted at `e8e36012b6ac`", "round 3: `r003-struct_union.O0.aarch64-4` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Combined output was 68KB, mostly PT_LOAD/section DEBUG lines and per-instruction metrics; it was persisted to a file and the guest_output was buried. Stdout alone is clean JSON (2.3KB), so the logs seem to be on stderr, but the tool shows both streams together with no hint to redirect.", "command": "./fission sandbox challenge.elf --json -- 27", "expectation": "With --json, the run's result (exit_code, guest_output) is the only thing shown; logs go to stderr or are suppressed unless asked for", "hypothesis": "Logging defaults to DEBUG on the same console; --json does not raise the log level; guest_output.stdout is a byte array of decimal values, which is hard to read without a decoder.", "id": "r003-recursion.O0.x86_64-3", "target": "recursion.O0.x86_64", "title": "sandbox --json writes ~68KB of DEBUG/INFO logs to the terminal, burying the result"}, {"actual": "Every PT_LOAD, section, Executing PC= line, and SimProcedure trace is printed with ANSI color codes, costing a lot of context before the JSON payload. The useful fields (exit_code, guest_output.stdout) are at the end of a huge output. The raw_args for puts also leaked the intermediate values (27634, 4660, 7996, 62352, 62366), which was useful but buried.", "command": "./fission sandbox challenge.elf --json -- FSN-1234-59BE-F39E", "expectation": "With --json, only the JSON result (or logs gated behind a verbosity flag) should be emitted, so the verdict is cheap to read.", "hypothesis": "Tracing is written to stderr at DEBUG level by default; --json only changes stdout.", "id": "r003-serial_check.O2.x86_64-3", "target": "serial_check.O2.x86_64", "title": "sandbox prints ~230 lines of INFO/DEBUG logs to stderr before the JSON, with no quiet option"}, {"actual": "Each run printed ~700 'Executing PC=...' DEBUG lines plus section/PLT logs before the JSON, costing a large chunk of context per call. Only 2>/dev/null avoided it, and that is not discoverable from --help.", "command": "./fission sandbox challenge.elf --json -- cbbbbbbbbbbbbbbbbbbbbbab", "expectation": "With --json, the sandbox result should be the only output, or logs should be gated behind a flag/log-level option (default warn).", "hypothesis": "Tracing defaults to DEBUG on stderr; --json does not silence it.", "id": "r003-state_machine.O0.aarch64-3", "target": "state_machine.O0.aarch64", "title": "sandbox dumps hundreds of DEBUG/INFO lines per run to stderr, flooding context unless redirected"}, {"actual": "Every run dumps hundreds of DEBUG lines ('Executing PC=0x...', section tables, PLT patch lines) before the JSON. They go to stderr, so 2>/dev/null works, but the default tool capture is flooded and I had to re-run to discover it. --help lists no log-level or quiet flag; only --dump-trace and --indirect-trace-out exist.", "command": "./fission sandbox challenge.elf --json -- n0-w4y-b4ck-0ut", "expectation": "A short run of a 600-instruction program yields only the JSON result (or a --quiet/log-level flag exists and is documented in sandbox --help).", "hypothesis": "Logging is initialised at DEBUG by default for the sandbox subcommand and the per-instruction trace is not gated behind a flag.", "id": "r003-strobf.O2.x86_64-2", "target": "strobf.O2.x86_64", "title": "sandbox prints ~250 lines of INFO/DEBUG trace per run, including per-instruction 'Executing PC' lines, with no quiet option"}, {"actual": "Every run prints a long stderr log of PT_LOAD and section mappings plus Sleigh/userop loading before the result. Had to redirect 2>/dev/null to keep context usable. The stdout JSON also repeats the whole trace with per-instruction events, making the result large.", "command": "./fission sandbox challenge.elf --json -- 06018503ef4981a5", "expectation": "Quiet by default, or logs only with a verbosity flag; the JSON result on stdout is the only output.", "hypothesis": "Logging defaults to DEBUG for the emulator crate and is not gated by --json.", "id": "r003-struct_union.O0.aarch64-4", "target": "struct_union.O0.aarch64", "title": "sandbox --json dumps ~50 lines of INFO/DEBUG logs (PT_LOAD, section list) to stderr on every run"}]} -->
