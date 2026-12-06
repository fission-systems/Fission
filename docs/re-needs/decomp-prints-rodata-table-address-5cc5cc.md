---
need_id: "decomp-prints-rodata-table-address-5cc5cc"
title: "decomp prints the rodata table address as a bare decimal (16778304) instead of 0x1000440"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 3
targets: ["state_machine.Os.x86_64", "tiny_vm.O0.x86_64", "vault"]
observations: ["r001-vault-3", "r003-state_machine.Os.x86_64-2", "r003-tiny_vm.O0.x86_64-2"]
first_round: 1
last_round: 3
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
- `r003-state_machine.Os.x86_64-2` (state_machine.Os.x86_64) — `./fission decomp challenge.elf --addr 0x100150c`: decomp of main shows jump/transition table lookup as raw decimal address with no data symbol or typed array
- `r003-tiny_vm.O0.x86_64-2` (tiny_vm.O0.x86_64) — `./fission decomp challenge.elf --addr 0x1001650`: Bytecode table in .rodata is shown as a raw integer address, not a named data object

## Hypothesis (advisory, not binding on the builder)

- Constants that are typed as integers (not pointers) in the lifted code are printed in decimal without the address/section annotation that is used for string references elsewhere.
- no data-symbol / array inference for constant-base byte loads inside decompiled loops
- Constant pointers into read-only sections are not promoted to data symbols/typed globals during decompilation; the rodata section is known but not used for labeling.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 1: `r001-vault-3` admitted at `b6c5a4a74740`
- round 3: `r003-state_machine.Os.x86_64-2` admitted at `e8e36012b6ac`
- round 3: `r003-tiny_vm.O0.x86_64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 1: `r001-vault-3` admitted at `b6c5a4a74740`", "round 3: `r003-state_machine.Os.x86_64-2` admitted at `e8e36012b6ac`", "round 3: `r003-tiny_vm.O0.x86_64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "The loop reads `uVar162 = 16778304;` and then indexes `*(uchar *)(rax + uVar162)`. The disassembly shows `lea RDX,[0x1000440]`. The decimal number hides that this is a 26-byte table in .rodata, and I had to convert it myself (16778304 = 0x1000440) before I could dump the table with hex.", "command": "./fission decomp challenge.elf --addr 0x1001510", "expectation": "Pointers into .rodata are shown as addresses or named data symbols, e.g. a hex address or a labeled table, so the key/table lookup is obvious.", "hypothesis": "Constants that are typed as integers (not pointers) in the lifted code are printed in decimal without the address/section annotation that is used for string references elsewhere.", "id": "r001-vault-3", "target": "vault", "title": "decomp prints the rodata table address as a bare decimal (16778304) instead of 0x1000440"}, {"actual": "pseudocode assigns a bare decimal constant 16778304 to a local and indexes *(uchar*)(base + iVar18*4 + c); the 4-byte-stride table has no name, no type, and reading it required manual conversion of decimal to 0x1000440 and a separate hex dump. Also the variable types are mangled (uchar xVar47, int iVar18 holding a byte, xVar5 unsigned long long used as return int).", "command": "./fission decomp challenge.elf --addr 0x100150c", "expectation": "the table base used in the indexing expression (xVar17 = 16778304 = 0x1000440, a 16-entry byte table in .rodata) is labelled or rendered as a const uint8_t table, so the state transition indexing reads as table[state*4 + ch]", "hypothesis": "no data-symbol / array inference for constant-base byte loads inside decompiled loops", "id": "r003-state_machine.Os.x86_64-2", "target": "state_machine.Os.x86_64", "title": "decomp of main shows jump/transition table lookup as raw decimal address with no data symbol or typed array"}, {"actual": "The bytecode base appears as the literal decimal 16778352 in every fetch (e.g. '(uchar *)(16778352 + ...)'), with no data label, and the blob is not offered as a typed byte array, so the embedded program must be cross-read by hand with hex.", "command": "./fission decomp challenge.elf --addr 0x1001650", "expectation": "Reads from the constant byte table (file offset 0x470, VA 0x1000470) should reference a data symbol or typed array (e.g. DAT_01000470 / a byte[90] object) so the VM's program is visible as data.", "hypothesis": "Constant pointers into read-only sections are not promoted to data symbols/typed globals during decompilation; the rodata section is known but not used for labeling.", "id": "r003-tiny_vm.O0.x86_64-2", "target": "tiny_vm.O0.x86_64", "title": "Bytecode table in .rodata is shown as a raw integer address, not a named data object"}]} -->
