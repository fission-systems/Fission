---
need_id: "list-info-find-only-3-20de89"
title: "list/info find only 3 functions: the real main at 0x101051c (passed to __libc_start_main) is not discovered, and the 'function' at 0x1010664 is actually __libc_csu_init-style code"
status: "open"
category: "missing"
track: "tooling"
subcommand: "list"
evidence: "static"
split_predicate: false
instances: 1
targets: ["switch_router.Os.aarch64"]
observations: ["r003-switch_router.Os.aarch64-3"]
first_round: 3
last_round: 3
cluster_key: "20de896a50"
probe: "probes/list-info-find-only-3-20de89.probe.json"
acceptance: "probes/list-info-find-only-3-20de89.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# list/info find only 3 functions: the real main at 0x101051c (passed to __libc_start_main) is not discovered, and the 'function' at 0x1010664 is actually __libc_csu_init-style code

## Symptom

**Expected:** main (0x101051c, referenced as the first argument of __libc_start_main via adr in _start) listed as a function with a sensible size.

**Actual:** list returns _start, an eh_frame entry at 0x101051c with size 328 and kind eh_frame, and sub_1010664 (size 0, sleigh-scan-inferred). The decompile of sub_1010664 is just 'return param_1;' though its body is a loop of blr calls over an init-array. main only appears as an eh_frame region, so decomp needs --addr to be guessed by hand.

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
      "op": "contains",
      "path": "[*].address",
      "value": "0x101051c"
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
      "path": "[*].kind",
      "value": "main"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-switch_router.Os.aarch64-3` (switch_router.Os.aarch64) — `./fission list challenge.elf --json`: list/info find only 3 functions: the real main at 0x101051c (passed to __libc_start_main) is not discovered, and the 'function' at 0x1010664 is actually __libc_csu_init-style code

## Hypothesis (advisory, not binding on the builder)

- Function discovery does not use the __libc_start_main main argument (adr x0 in _start) as an entry seed; eh_frame ranges are reported in place of functions.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-switch_router.Os.aarch64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-switch_router.Os.aarch64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "list returns _start, an eh_frame entry at 0x101051c with size 328 and kind eh_frame, and sub_1010664 (size 0, sleigh-scan-inferred). The decompile of sub_1010664 is just 'return param_1;' though its body is a loop of blr calls over an init-array. main only appears as an eh_frame region, so decomp needs --addr to be guessed by hand.", "command": "./fission list challenge.elf --json", "expectation": "main (0x101051c, referenced as the first argument of __libc_start_main via adr in _start) listed as a function with a sensible size.", "hypothesis": "Function discovery does not use the __libc_start_main main argument (adr x0 in _start) as an entry seed; eh_frame ranges are reported in place of functions.", "id": "r003-switch_router.Os.aarch64-3", "target": "switch_router.Os.aarch64", "title": "list/info find only 3 functions: the real main at 0x101051c (passed to __libc_start_main) is not discovered, and the 'function' at 0x1010664 is actually __libc_csu_init-style code"}]} -->
