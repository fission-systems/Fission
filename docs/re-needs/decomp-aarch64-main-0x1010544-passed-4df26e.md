---
need_id: "decomp-aarch64-main-0x1010544-passed-4df26e"
title: "decomp of AArch64 main (0x1010544, passed to __libc_start_main) collapses the whole body to 'return 1/2'"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["serial_check.O2.aarch64"]
observations: ["r003-serial_check.O2.aarch64-1"]
first_round: 3
last_round: 3
cluster_key: "4df26e5b5a"
probe: "probes/decomp-aarch64-main-0x1010544-passed-4df26e.probe.json"
acceptance: "probes/decomp-aarch64-main-0x1010544-passed-4df26e.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of AArch64 main (0x1010544, passed to __libc_start_main) collapses the whole body to 'return 1/2'

## Symptom

**Expected:** Pseudocode for main showing argc check, strlen(argv[1]) == 18 check, the 'FSN-' prefix compare, per-nibble hex parsing, the call to the 4-hex helper at 0x1010780, and the arithmetic checks, or at least the calls to puts.

**Actual:** Output is a 15-line function: iVar11 = param_1 - 2; if (!iVar11) { x0 = sub_10108f0(...); return 1; } else return 2; The strlen/prefix/hex/arithmetic/puts logic (~150 instructions after 0x1010568) is silently dropped, and the 'return 1' is not even the real return value (w0 is set from w19 at 0x1010760). Output is not usable to recover the key rule; I had to read the raw disassembly.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1010544",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "return 1"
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
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1010544",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "return 2"
    },
    {
      "stdout": "contains",
      "value": "0x1000450"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-serial_check.O2.aarch64-1` (serial_check.O2.aarch64) — `./fission decomp challenge.elf --addr 0x1010544`: decomp of AArch64 main (0x1010544, passed to __libc_start_main) collapses the whole body to 'return 1/2'

## Hypothesis (advisory, not binding on the builder)

- Decompiler appears to stop after the first conditional branch / mis-handles the b.ne to a far block and the stp/ldp prologue with pre-index writeback; the x19-callee-saved register flow is not propagated, so the rest of the CFG is lost.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-serial_check.O2.aarch64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-serial_check.O2.aarch64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output is a 15-line function: iVar11 = param_1 - 2; if (!iVar11) { x0 = sub_10108f0(...); return 1; } else return 2; The strlen/prefix/hex/arithmetic/puts logic (~150 instructions after 0x1010568) is silently dropped, and the 'return 1' is not even the real return value (w0 is set from w19 at 0x1010760). Output is not usable to recover the key rule; I had to read the raw disassembly.", "command": "./fission decomp challenge.elf --addr 0x1010544", "expectation": "Pseudocode for main showing argc check, strlen(argv[1]) == 18 check, the 'FSN-' prefix compare, per-nibble hex parsing, the call to the 4-hex helper at 0x1010780, and the arithmetic checks, or at least the calls to puts.", "hypothesis": "Decompiler appears to stop after the first conditional branch / mis-handles the b.ne to a far block and the stp/ldp prologue with pre-index writeback; the x19-callee-saved register flow is not propagated, so the rest of the CFG is lost.", "id": "r003-serial_check.O2.aarch64-1", "target": "serial_check.O2.aarch64", "title": "decomp of AArch64 main (0x1010544, passed to __libc_start_main) collapses the whole body to 'return 1/2'"}]} -->
