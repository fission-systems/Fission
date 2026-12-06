---
need_id: "function-discovery-reports-bogus-sub-4a7c3a"
title: "Function discovery reports bogus sub_ entries at mid-instruction addresses (0x10015b8, 0x10015bc, 0x10015be...), and the real main is only found via eh_frame"
status: "open"
category: "wrong"
track: "tooling"
subcommand: "list"
evidence: "static"
split_predicate: false
instances: 1
targets: ["vault.Os.x86_64"]
observations: ["r003-vault.Os.x86_64-2"]
first_round: 3
last_round: 3
cluster_key: "4a7c3a32f3"
probe: "probes/function-discovery-reports-bogus-sub-4a7c3a.probe.json"
acceptance: "probes/function-discovery-reports-bogus-sub-4a7c3a.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# Function discovery reports bogus sub_ entries at mid-instruction addresses (0x10015b8, 0x10015bc, 0x10015be...), and the real main is only found via eh_frame

## Symptom

**Expected:** Only real function starts are listed; main (0x100150c, the __libc_start_main callback) should appear as a named function, not as an eh_frame anonymous entry.

**Actual:** list shows sleigh-scan-inferred sub_10015bc, sub_10015be, sub_10015c0, sub_1001613 with size 0, starting in the middle of instructions (0x10015bc is inside the 0x10015aa/0x10015af sequence region). Decompiling sub_10015bc yields a bogus 3-line function. main is only reachable as sub_100150c via the entry's __libc_start_main argument and is shown with no name.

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
      "value": "0x10015bc"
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
      "op": "not_contains",
      "path": "[*].address",
      "value": "0x10015bc"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-vault.Os.x86_64-2` (vault.Os.x86_64) — `./fission list challenge.elf --json`: Function discovery reports bogus sub_ entries at mid-instruction addresses (0x10015b8, 0x10015bc, 0x10015be...), and the real main is only found via eh_frame

## Hypothesis (advisory, not binding on the builder)

- Sleigh-based scan treats byte-string fragments (e.g. the 'AWAVAUATSPL' string at 0x10015bc, which lives in .text) as code starts.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-vault.Os.x86_64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-vault.Os.x86_64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "list shows sleigh-scan-inferred sub_10015bc, sub_10015be, sub_10015c0, sub_1001613 with size 0, starting in the middle of instructions (0x10015bc is inside the 0x10015aa/0x10015af sequence region). Decompiling sub_10015bc yields a bogus 3-line function. main is only reachable as sub_100150c via the entry's __libc_start_main argument and is shown with no name.", "command": "./fission list challenge.elf --json", "expectation": "Only real function starts are listed; main (0x100150c, the __libc_start_main callback) should appear as a named function, not as an eh_frame anonymous entry.", "hypothesis": "Sleigh-based scan treats byte-string fragments (e.g. the 'AWAVAUATSPL' string at 0x10015bc, which lives in .text) as code starts.", "id": "r003-vault.Os.x86_64-2", "target": "vault.Os.x86_64", "title": "Function discovery reports bogus sub_ entries at mid-instruction addresses (0x10015b8, 0x10015bc, 0x10015be...), and the real main is only found via eh_frame"}]} -->
