---
need_id: "disasm-arch-single-arch-elf-715a96"
title: "disasm --arch on a single-arch ELF fails with a universal-binary error instead of accepting or checking the arch"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "disasm"
evidence: "static"
split_predicate: false
instances: 1
targets: ["frame_parser.Os.aarch64"]
observations: ["r003-frame_parser.Os.aarch64-5"]
first_round: 3
last_round: 3
cluster_key: "715a96fec7"
probe: "probes/disasm-arch-single-arch-elf-715a96.probe.json"
acceptance: "probes/disasm-arch-single-arch-elf-715a96.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# disasm --arch on a single-arch ELF fails with a universal-binary error instead of accepting or checking the arch

## Symptom

**Expected:** --arch arm64 matches the ELF's AArch64 architecture and is accepted (or a clear 'arch mismatch' error if it is wrong)

**Actual:** error: 'challenge.elf is not a universal binary; --arch has nothing to choose from'. Reads as if the flag is meaningless for ELF, and the function header then printed an empty name ('Function:  at 0x101056c')

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "disasm",
    "{{BIN}}",
    "--addr",
    "0x101056c",
    "--function",
    "--arch",
    "arm64"
  ],
  "contract": false,
  "expect": [
    {
      "exit_in": [
        1,
        2
      ]
    },
    {
      "stderr": "contains",
      "value": "universal binary"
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
    "0x101056c",
    "--function",
    "--arch",
    "arm64"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "0x00000101056c"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-frame_parser.Os.aarch64-5` (frame_parser.Os.aarch64) — `./fission disasm challenge.elf --addr 0x101056c --function --arch arm64`: disasm --arch on a single-arch ELF fails with a universal-binary error instead of accepting or checking the arch

## Hypothesis (advisory, not binding on the builder)

- --arch is only wired for Mach-O fat binaries; the error path for ELF is a generic message

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-frame_parser.Os.aarch64-5` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-frame_parser.Os.aarch64-5` admitted at `e8e36012b6ac`"], "instances": [{"actual": "error: 'challenge.elf is not a universal binary; --arch has nothing to choose from'. Reads as if the flag is meaningless for ELF, and the function header then printed an empty name ('Function:  at 0x101056c')", "command": "./fission disasm challenge.elf --addr 0x101056c --function --arch arm64", "expectation": "--arch arm64 matches the ELF's AArch64 architecture and is accepted (or a clear 'arch mismatch' error if it is wrong)", "hypothesis": "--arch is only wired for Mach-O fat binaries; the error path for ELF is a generic message", "id": "r003-frame_parser.Os.aarch64-5", "target": "frame_parser.Os.aarch64", "title": "disasm --arch on a single-arch ELF fails with a universal-binary error instead of accepting or checking the arch"}]} -->
