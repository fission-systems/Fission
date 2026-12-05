---
need_id: "disasm-addr-silently-stops-after-1bff8f"
title: "disasm --addr silently stops after 20 instructions with no truncation marker"
status: "open"
category: "costly"
track: "perf"
subcommand: "disasm"
evidence: "static"
split_predicate: false
instances: 4
targets: ["float_gate.O2.x86_64", "frame_parser", "multi_fn.Os.x86_64", "struct_union.Os.aarch64"]
observations: ["r001-frame_parser-4", "r003-float_gate.O2.x86_64-3", "r003-multi_fn.Os.x86_64-3", "r003-struct_union.Os.aarch64-3"]
first_round: 1
last_round: 3
cluster_key: "1bff8f2326"
probe: "probes/disasm-addr-silently-stops-after-1bff8f.probe.json"
acceptance: "probes/disasm-addr-silently-stops-after-1bff8f.acceptance.json"
gated_at: {"cli_sha256": "b4ca7840a6601f800c42aaedf101f047cddf7cc7eab005ccba6103b7f3d6ce8d", "git_dirty": false, "git_head": "b6c5a4a7474080f44f4c75c93b1157fa9bc500cf"}
---

# disasm --addr silently stops after 20 instructions with no truncation marker

## Symptom

**Expected:** the whole function body of main (through its ret) is listed, or the output says how many instructions were omitted and how to get the rest

**Actual:** exactly 20 instructions are printed (0x1001590 .. 0x10015df), then the listing ends with no indicator. Each further chunk had to be requested by hand with a new --addr, which is how I read main in four pieces.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "disasm",
    "{{BIN}}",
    "--addr",
    "0x1001590"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "0x000001001631"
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
    "disasm",
    "{{BIN}}",
    "--addr",
    "0x1001590"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "0x000001001631"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r001-frame_parser-4` (frame_parser) — `./fission disasm challenge.elf --addr 0x1001590`: disasm --addr silently stops after 20 instructions with no truncation marker
- `r003-float_gate.O2.x86_64-3` (float_gate.O2.x86_64) — `./fission disasm challenge.elf --addr 0x10014f0`: disasm --addr on a function silently truncates at the default 20 instructions; the --function flag that returns the whole body is easy to miss
- `r003-multi_fn.Os.x86_64-3` (multi_fn.Os.x86_64) — `./fission disasm challenge.elf --addr 0x10014de`: disasm silently stops after 20 instructions by default, and the first 90-line dumps hid the rest of main
- `r003-struct_union.Os.aarch64-3` (struct_union.Os.aarch64) — `./fission disasm challenge.elf --addr 0x101051c`: disasm --addr prints only 20 instructions by default with no truncation notice; a function-sized view needs --function

## Hypothesis (advisory, not binding on the builder)

- A fixed instruction cap in the disassembly printer without a --function or --count option; --function exists in the help but was not used here.
- --count default is 20 regardless of whether --addr is a function start; no truncation footer is printed.
- Fixed default instruction count; no 'more instructions follow' footer.
- Default -n 20 is applied without a note; the --function flag is not mentioned in the usage line.

## Track notes

Too slow or too costly. Before/after timing on the same build configuration with a stated noise floor; output must stay byte-identical unless the need says otherwise.

## History

- round 1: `r001-frame_parser-4` admitted at `b6c5a4a74740`
- round 3: `r003-float_gate.O2.x86_64-3` admitted at `e8e36012b6ac`
- round 3: `r003-multi_fn.Os.x86_64-3` admitted at `e8e36012b6ac`
- round 3: `r003-struct_union.Os.aarch64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 1: `r001-frame_parser-4` admitted at `b6c5a4a74740`", "round 3: `r003-float_gate.O2.x86_64-3` admitted at `e8e36012b6ac`", "round 3: `r003-multi_fn.Os.x86_64-3` admitted at `e8e36012b6ac`", "round 3: `r003-struct_union.Os.aarch64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "exactly 20 instructions are printed (0x1001590 .. 0x10015df), then the listing ends with no indicator. Each further chunk had to be requested by hand with a new --addr, which is how I read main in four pieces.", "command": "./fission disasm challenge.elf --addr 0x1001590", "expectation": "the whole function body of main (through its ret) is listed, or the output says how many instructions were omitted and how to get the rest", "hypothesis": "A fixed instruction cap in the disassembly printer without a --function or --count option; --function exists in the help but was not used here.", "id": "r001-frame_parser-4", "target": "frame_parser", "title": "disasm --addr silently stops after 20 instructions with no truncation marker"}, {"actual": "Output ends after 20 instructions (through 'jnz 0x1001551') with no truncation notice; I had to notice the cut-off and re-run with --count 200 and later --function (which gives 89 lines) to see the loop and the compare block.", "command": "./fission disasm challenge.elf --addr 0x10014f0", "expectation": "Either the full function is shown by default for a function-entry address, or the output clearly says it was truncated at 20 instructions and points to --function.", "hypothesis": "--count default is 20 regardless of whether --addr is a function start; no truncation footer is printed.", "id": "r003-float_gate.O2.x86_64-3", "target": "float_gate.O2.x86_64", "title": "disasm --addr on a function silently truncates at the default 20 instructions; the --function flag that returns the whole body is easy to miss"}, {"actual": "Output ends after 20 instructions with no truncation marker in the non-JSON form; I only discovered the rest of main by re-running with -n 90. The help text says the default is 20 but nothing in the output says more exists.", "command": "./fission disasm challenge.elf --addr 0x10014de", "expectation": "Either a notice that output was truncated at the default count, or a default that covers a basic-block/function range; the truncation should be obvious in the output.", "hypothesis": "Fixed default instruction count; no 'more instructions follow' footer.", "id": "r003-multi_fn.Os.x86_64-3", "target": "multi_fn.Os.x86_64", "title": "disasm silently stops after 20 instructions by default, and the first 90-line dumps hid the rest of main"}, {"actual": "Output silently stops at 0x1010568 (20 instructions). I wasted a call with head -150 before realising; --function gives the full 89 instructions with the 'Total instructions' line.", "command": "./fission disasm challenge.elf --addr 0x101051c", "expectation": "Either the output says it was truncated at 20 instructions, or the default covers the function containing the address, since the address is a function start.", "hypothesis": "Default -n 20 is applied without a note; the --function flag is not mentioned in the usage line.", "id": "r003-struct_union.Os.aarch64-3", "target": "struct_union.Os.aarch64", "title": "disasm --addr prints only 20 instructions by default with no truncation notice; a function-sized view needs --function"}]} -->
