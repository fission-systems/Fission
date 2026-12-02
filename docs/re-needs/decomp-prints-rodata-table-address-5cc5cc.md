---
need_id: "decomp-prints-rodata-table-address-5cc5cc"
title: "decomp prints the rodata table address as a bare decimal (16778304) instead of 0x1000440"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["vault"]
observations: ["r001-vault-3"]
first_round: 1
last_round: 1
cluster_key: "5cc5cc26ce"
probe: "probes/decomp-prints-rodata-table-address-5cc5cc.probe.json"
acceptance: "probes/decomp-prints-rodata-table-address-5cc5cc.acceptance.json"
gated_at: {"cli_sha256": "b4ca7840a6601f800c42aaedf101f047cddf7cc7eab005ccba6103b7f3d6ce8d", "git_dirty": false, "git_head": "b6c5a4a7474080f44f4c75c93b1157fa9bc500cf"}
---

# decomp prints the rodata table address as a bare decimal (16778304) instead of 0x1000440

## Symptom

**Expected:** Pointers into .rodata are shown as addresses or named data symbols, e.g. a hex address or a labeled table, so the key/table lookup is obvious.

**Actual:** The loop reads `uVar162 = 16778304;` and then indexes `*(uchar *)(rax + uVar162)`. The disassembly shows `lea RDX,[0x1000440]`. The decimal number hides that this is a 26-byte table in .rodata, and I had to convert it myself (16778304 = 0x1000440) before I could dump the table with hex.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x1001510"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "16778304"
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
    "0x1001510"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "not_contains",
      "value": "16778304"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r001-vault-3` (vault) — `./fission decomp challenge.elf --addr 0x1001510`: decomp prints the rodata table address as a bare decimal (16778304) instead of 0x1000440

## Hypothesis (advisory, not binding on the builder)

- Constants that are typed as integers (not pointers) in the lifted code are printed in decimal without the address/section annotation that is used for string references elsewhere.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 1: `r001-vault-3` admitted at `b6c5a4a74740`

<!-- repipe-state {"history": ["round 1: `r001-vault-3` admitted at `b6c5a4a74740`"], "instances": [{"actual": "The loop reads `uVar162 = 16778304;` and then indexes `*(uchar *)(rax + uVar162)`. The disassembly shows `lea RDX,[0x1000440]`. The decimal number hides that this is a 26-byte table in .rodata, and I had to convert it myself (16778304 = 0x1000440) before I could dump the table with hex.", "command": "./fission decomp challenge.elf --addr 0x1001510", "expectation": "Pointers into .rodata are shown as addresses or named data symbols, e.g. a hex address or a labeled table, so the key/table lookup is obvious.", "hypothesis": "Constants that are typed as integers (not pointers) in the lifted code are printed in decimal without the address/section annotation that is used for string references elsewhere.", "id": "r001-vault-3", "target": "vault", "title": "decomp prints the rodata table address as a bare decimal (16778304) instead of 0x1000440"}]} -->
