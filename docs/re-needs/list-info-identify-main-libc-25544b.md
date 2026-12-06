---
need_id: "list-info-identify-main-libc-25544b"
title: "list/info do not identify main; __libc_start_main's main argument is not surfaced as a function"
status: "open"
category: "missing"
track: "tooling"
subcommand: "list"
evidence: "static"
split_predicate: false
instances: 8
targets: ["serial_check.O2.aarch64", "state_machine.O0.x86_64", "state_machine.Os.x86_64", "strobf.O0.x86_64", "struct_union.O2.x86_64", "switch_router.O0.x86_64", "tiny_vm.O0.aarch64", "vault.O2.aarch64"]
observations: ["r003-serial_check.O2.aarch64-2", "r003-state_machine.O0.x86_64-1", "r003-state_machine.Os.x86_64-1", "r003-strobf.O0.x86_64-2", "r003-struct_union.O2.x86_64-2", "r003-switch_router.O0.x86_64-3", "r003-tiny_vm.O0.aarch64-3", "r003-vault.O2.aarch64-2"]
first_round: 3
last_round: 3
cluster_key: "25544b938f"
probe: "probes/list-info-identify-main-libc-25544b.probe.json"
acceptance: "probes/list-info-identify-main-libc-25544b.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# list/info do not identify main; __libc_start_main's main argument is not surfaced as a function

## Symptom

**Expected:** A function entry for main (0x1010544, the first argument of the __libc_start_main call in _start, visible in the emulator trace as main=0x1010544) named main or flagged as main.

**Actual:** list returns only _start, two eh_frame entries (0x1010544 with size 572 and 0x1010780 with size 180, unnamed) and sub_1010834 (sleigh-scan-inferred). Nothing says which is main. I had to infer main from the sandbox trace and the _start disassembly. The 0x1010834 'function' decompiles to 'return param_1', which is actually the __libc_csu-style init table, not user code.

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
      "value": "0x1010544"
    },
    {
      "op": "not_contains",
      "path": "[*].name",
      "value": "main"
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
      "path": "[*].name",
      "value": "main"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-serial_check.O2.aarch64-2` (serial_check.O2.aarch64) — `./fission list challenge.elf --json`: list/info do not identify main; __libc_start_main's main argument is not surfaced as a function
- `r003-state_machine.O0.x86_64-1` (state_machine.O0.x86_64) — `./fission list challenge.elf --json`: main is not identified in function list; entry's __libc_start_main main argument is not followed
- `r003-state_machine.Os.x86_64-1` (state_machine.Os.x86_64) — `./fission list challenge.elf --json`: list/info never surface main: real main at 0x100150c is only reachable via __libc_start_main arg in entry stub
- `r003-strobf.O0.x86_64-2` (strobf.O0.x86_64) — `./fission list challenge.elf --json`: list does not name main (0x10015b0); only eh_frame and sub_ names appear
- `r003-struct_union.O2.x86_64-2` (struct_union.O2.x86_64) — `./fission list challenge.elf --json`: Entry point's __libc_start_main call target is not identified as main; main is left as sub_1001510 with no name
- `r003-switch_router.O0.x86_64-3` (switch_router.O0.x86_64) — `./fission list challenge.elf --json`: main is not recovered as a named function; it appears only as an unnamed eh_frame entry
- `r003-tiny_vm.O0.aarch64-3` (tiny_vm.O0.aarch64) — `./fission list challenge.elf --json`: main is not identified: _start passes it to __libc_start_main but no 'main' symbol is recovered
- `r003-vault.O2.aarch64-2` (vault.O2.aarch64) — `./fission list challenge.elf --json`: main is not identified: __libc_start_main's first argument is never named, and list shows it as an eh_frame entry

## Hypothesis (advisory, not binding on the builder)

- Main is only recovered from .eh_frame FDE ranges and never linked to the libc start-main argument during the ELF analysis pass.
- Function discovery uses .eh_frame ranges and sleigh scan but does not follow the libc_start_main main-pointer argument for x86-64 ELF entry stubs.
- main name recovery from __libc_start_main call args happens only in decomp, not in the function table that list reads
- Main recovery from the __libc_start_main call in _start is not run for this stripped ELF, so the entry point's argument is never typed as main.
- Name recovery does not follow the __libc_start_main(main,...) argument in _start (it is a lea of the main address before a call through the GOT), so only eh_frame-derived names are used.
- Entry-point-based recovery follows _start only as far as __libc_start_main, which is an import, so main is not seeded; eh_frame FDEs become function stubs without symbol names.
- Fission does not propagate the __libc_start_main(main) argument (adr x0 before bl) into a function name; a glibc-start idiom recognizer would fix it.
- Function discovery trusts the .eh_frame FDE start but does not recognise callee targets of the libc start stub; no entry-point-argument heuristic is applied.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-serial_check.O2.aarch64-2` admitted at `e8e36012b6ac`
- round 3: `r003-state_machine.O0.x86_64-1` admitted at `e8e36012b6ac`
- round 3: `r003-state_machine.Os.x86_64-1` admitted at `e8e36012b6ac`
- round 3: `r003-strobf.O0.x86_64-2` admitted at `e8e36012b6ac`
- round 3: `r003-struct_union.O2.x86_64-2` admitted at `e8e36012b6ac`
- round 3: `r003-switch_router.O0.x86_64-3` admitted at `e8e36012b6ac`
- round 3: `r003-tiny_vm.O0.aarch64-3` admitted at `e8e36012b6ac`
- round 3: `r003-vault.O2.aarch64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-serial_check.O2.aarch64-2` admitted at `e8e36012b6ac`", "round 3: `r003-state_machine.O0.x86_64-1` admitted at `e8e36012b6ac`", "round 3: `r003-state_machine.Os.x86_64-1` admitted at `e8e36012b6ac`", "round 3: `r003-strobf.O0.x86_64-2` admitted at `e8e36012b6ac`", "round 3: `r003-struct_union.O2.x86_64-2` admitted at `e8e36012b6ac`", "round 3: `r003-switch_router.O0.x86_64-3` admitted at `e8e36012b6ac`", "round 3: `r003-tiny_vm.O0.aarch64-3` admitted at `e8e36012b6ac`", "round 3: `r003-vault.O2.aarch64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "list returns only _start, two eh_frame entries (0x1010544 with size 572 and 0x1010780 with size 180, unnamed) and sub_1010834 (sleigh-scan-inferred). Nothing says which is main. I had to infer main from the sandbox trace and the _start disassembly. The 0x1010834 'function' decompiles to 'return param_1', which is actually the __libc_csu-style init table, not user code.", "command": "./fission list challenge.elf --json", "expectation": "A function entry for main (0x1010544, the first argument of the __libc_start_main call in _start, visible in the emulator trace as main=0x1010544) named main or flagged as main.", "hypothesis": "Main is only recovered from .eh_frame FDE ranges and never linked to the libc start-main argument during the ELF analysis pass.", "id": "r003-serial_check.O2.aarch64-2", "target": "serial_check.O2.aarch64", "title": "list/info do not identify main; __libc_start_main's main argument is not surfaced as a function"}, {"actual": "List shows 0x1001550 only as an unnamed eh_frame entry (name empty); no function named main. Entry 0x1001520 decompiles to a call to __libc_start_main(&sub_1001550, ...) so the real main was only found by hand.", "command": "./fission list challenge.elf --json", "expectation": "A function named main (or at least a function entry at 0x1001550 with a name) appears in the function list, since the entry point passes it to __libc_start_main as the main callback.", "hypothesis": "Function discovery uses .eh_frame ranges and sleigh scan but does not follow the libc_start_main main-pointer argument for x86-64 ELF entry stubs.", "id": "r003-state_machine.O0.x86_64-1", "target": "state_machine.O0.x86_64", "title": "main is not identified in function list; entry's __libc_start_main main argument is not followed"}, {"actual": "list shows only eh_frame entries at 0x10014e0/0x100150c with empty names and sleigh-scan-inferred sub_10015a8.. entries; no 'main'. Decomp of 0x100150c does print 'int main(int argc, char ** argv)', so the name exists internally but is not exposed by list/info (info says functions: 7).", "command": "./fission list challenge.elf --json", "expectation": "main (0x100150c, passed as first arg to __libc_start_main from _start at 0x10014e0) appears as a named function in list output, not only as sub_100150c-style inferred entries", "hypothesis": "main name recovery from __libc_start_main call args happens only in decomp, not in the function table that list reads", "id": "r003-state_machine.Os.x86_64-1", "target": "state_machine.Os.x86_64", "title": "list/info never surface main: real main at 0x100150c is only reachable via __libc_start_main arg in entry stub"}, {"actual": "list shows 8 functions: 3 unnamed eh_frame entries and sub_* names. main only appears when decompiling 0x10015b0 directly, and the entry point's call to main is not followed.", "command": "./fission list challenge.elf --json", "expectation": "main is identified by name (it is the function __libc_start_main calls from _start, and it calls strcmp/puts), so list should show a 'main' entry at 0x10015b0.", "hypothesis": "Main recovery from the __libc_start_main call in _start is not run for this stripped ELF, so the entry point's argument is never typed as main.", "id": "r003-strobf.O0.x86_64-2", "target": "strobf.O0.x86_64", "title": "list does not name main (0x10015b0); only eh_frame and sub_ names appear"}, {"actual": "list shows 7 functions: entry 0x10014e0 (size 43, unnamed, kind eh_frame), 0x1001510 (size 948, unnamed), and sub_ stubs at 0x10018d0/d4/d6/d8/0x1001940. No 'main' and no xref/callgraph link from entry to the real main was surfaced; I had to disassemble _start by hand to find that main is at 0x1001510.", "command": "./fission list challenge.elf --json", "expectation": "The function passed to __libc_start_main from _start (entry 0x10014e0) is named main (or at least reported as the program entry-called function), so analysts can start at main.", "hypothesis": "Name recovery does not follow the __libc_start_main(main,...) argument in _start (it is a lea of the main address before a call through the GOT), so only eh_frame-derived names are used.", "id": "r003-struct_union.O2.x86_64-2", "target": "struct_union.O2.x86_64", "title": "Entry point's __libc_start_main call target is not identified as main; main is left as sub_1001510 with no name"}, {"actual": "list reports 0x10015b0 with name '' and kind 'eh_frame'; 0x1001800-0x1001870 are sleigh-scan-inferred sub_ names with size 0. Only decomp of the address reveals it is main. The agent must guess addresses from the eh_frame table.", "command": "./fission list challenge.elf --json", "expectation": "The function that calls strlen/puts and takes argc/argv (entry at 0x10015b0, reached from __libc_start_main via _start) is listed as main", "hypothesis": "Entry-point-based recovery follows _start only as far as __libc_start_main, which is an import, so main is not seeded; eh_frame FDEs become function stubs without symbol names.", "id": "r003-switch_router.O0.x86_64-3", "target": "switch_router.O0.x86_64", "title": "main is not recovered as a named function; it appears only as an unnamed eh_frame entry"}, {"actual": "Listed only as an unnamed eh_frame entry at 0x10105ac; the entry-point analysis does not follow the __libc_start_main argument, so the real main is anonymous and the decompiler shows sub_10105ac.", "command": "./fission list challenge.elf --json", "expectation": "The function at 0x10105ac, which _start hands to __libc_start_main as main (adr x0 in _start, argc check 'usage: tiny_vm <input>'), should be listed as main (or at least named from the libc_start_main argument).", "hypothesis": "Fission does not propagate the __libc_start_main(main) argument (adr x0 before bl) into a function name; a glibc-start idiom recognizer would fix it.", "id": "r003-tiny_vm.O0.aarch64-3", "target": "tiny_vm.O0.aarch64", "title": "main is not identified: _start passes it to __libc_start_main but no 'main' symbol is recovered"}, {"actual": "list returns _start, an eh_frame record at 0x1010524 (size 272, no name) and sub_1010634 (size 0, sleigh-scan-inferred, actually the __libc_csu_init-style loop). _start's decomp shows the call with `&sub_1010524` as a data reference, and the decomp of 0x1010524 is then the only way to find main. Nothing says which one is main.", "command": "./fission list challenge.elf --json", "expectation": "The function passed as main to __libc_start_main (from _start, x0 = 0x1010524) is listed as a function (e.g. main or sub_1010524) with a real size, rather than only as an eh_frame record of size 272 with empty name.", "hypothesis": "Function discovery trusts the .eh_frame FDE start but does not recognise callee targets of the libc start stub; no entry-point-argument heuristic is applied.", "id": "r003-vault.O2.aarch64-2", "target": "vault.O2.aarch64", "title": "main is not identified: __libc_start_main's first argument is never named, and list shows it as an eh_frame entry"}]} -->
