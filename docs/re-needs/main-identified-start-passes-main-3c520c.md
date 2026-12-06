---
need_id: "main-identified-start-passes-main-3c520c"
title: "main is not identified: _start passes main as a literal address, list shows only sub_10105b4 and a bogus global"
status: "open"
category: "confusing"
track: "tooling"
subcommand: "list"
evidence: "static"
split_predicate: false
instances: 7
targets: ["crc_gate.O0.aarch64", "crc_gate.Os.x86_64", "state_machine.O2.x86_64", "strobf.O2.x86_64", "struct_union.Os.aarch64", "switch_router.O0.aarch64", "switch_router.O2.x86_64"]
observations: ["r003-crc_gate.O0.aarch64-3", "r003-crc_gate.Os.x86_64-3", "r003-state_machine.O2.x86_64-2", "r003-strobf.O2.x86_64-3", "r003-struct_union.Os.aarch64-2", "r003-switch_router.O0.aarch64-2", "r003-switch_router.O2.x86_64-3"]
first_round: 3
last_round: 3
cluster_key: "3c520c133a"
probe: "probes/main-identified-start-passes-main-3c520c.probe.json"
acceptance: "probes/main-identified-start-passes-main-3c520c.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# main is not identified: _start passes main as a literal address, list shows only sub_10105b4 and a bogus global

## Symptom

**Expected:** main (0x10105b4, the first argument to __libc_start_main in _start) named main, and _start's call shown as __libc_start_main(main, ...)

**Actual:** list has no function named main; _start decompiles to 'unsigned long long sub_10105b4;' (a data global) plus sub_1010a40(&sub_10105b4, ...), and the init/fini pointers are shown as raw numbers. The real main is only reachable by guessing the address.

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
      "value": "0x10105b4"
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

- `r003-crc_gate.O0.aarch64-3` (crc_gate.O0.aarch64) — `./fission list challenge.elf --json ; ./fission decomp challenge.elf --addr 0x101057c`: main is not identified: _start passes main as a literal address, list shows only sub_10105b4 and a bogus global
- `r003-crc_gate.Os.x86_64-3` (crc_gate.Os.x86_64) — `./fission list challenge.elf --json`: list only reports eh_frame FDE stubs for main; the real main (0x100152c) is not a named function
- `r003-state_machine.O2.x86_64-2` (state_machine.O2.x86_64) — `./fission list challenge.elf --json`: main is not named or listed as a function; list shows only unnamed eh_frame entries
- `r003-strobf.O2.x86_64-3` (strobf.O2.x86_64) — `./fission list challenge.elf --json`: main is not discovered: list shows only sub_ names and the entry stub decompiles main's address as a global variable
- `r003-struct_union.Os.aarch64-2` (struct_union.Os.aarch64) — `./fission list challenge.elf --json`: main (address passed to __libc_start_main) is listed as an unnamed eh_frame entry, not as a function named main
- `r003-switch_router.O0.aarch64-2` (switch_router.O0.aarch64) — `./fission list challenge.elf --json`: list/info never names main; the real main (passed to __libc_start_main from _start) is an unnamed eh_frame entry
- `r003-switch_router.O2.x86_64-3` (switch_router.O2.x86_64) — `./fission list challenge.elf`: list shows main (0x1001530) as an unnamed eh_frame stub while decomp names the same address main

## Hypothesis (advisory, not binding on the builder)

- Import-stub recognition for __libc_start_main is missing, so its argument pointer is not treated as a code reference and main is never seeded as a function name.
- function discovery takes eh_frame ranges without propagating names from the __libc_start_main argument
- Stripped binary; main is recovered from the __libc_start_main call argument, which was not followed for the name.
- The libc_start_main call-argument recovery does not treat the first argument as a code pointer, so the address is typed as data.
- Function discovery takes .eh_frame FDE ranges as the only source; libc-start-main argument recovery is not used for naming.
- Recovery of main from libc start-up call pattern (adr x0 -> __libc_start_main) is not done for AArch64 ELF; sub_10108c4 is mis-classified as a function from an adr reference.
- Naming from the __libc_start_main call site is applied in decomp but not persisted into the function table used by list.

## Track notes

A missing or broken capability of the CLI surface. Fix at the owning crate; emitted pseudocode must not change. Done when the acceptance flips to PASS (`scripts/repipe/repipe.py needs check --need <id>`) with all gates green.

## History

- round 3: `r003-crc_gate.O0.aarch64-3` admitted at `e8e36012b6ac`
- round 3: `r003-crc_gate.Os.x86_64-3` admitted at `e8e36012b6ac`
- round 3: `r003-state_machine.O2.x86_64-2` admitted at `e8e36012b6ac`
- round 3: `r003-strobf.O2.x86_64-3` admitted at `e8e36012b6ac`
- round 3: `r003-struct_union.Os.aarch64-2` admitted at `e8e36012b6ac`
- round 3: `r003-switch_router.O0.aarch64-2` admitted at `e8e36012b6ac`
- round 3: `r003-switch_router.O2.x86_64-3` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-crc_gate.O0.aarch64-3` admitted at `e8e36012b6ac`", "round 3: `r003-crc_gate.Os.x86_64-3` admitted at `e8e36012b6ac`", "round 3: `r003-state_machine.O2.x86_64-2` admitted at `e8e36012b6ac`", "round 3: `r003-strobf.O2.x86_64-3` admitted at `e8e36012b6ac`", "round 3: `r003-struct_union.Os.aarch64-2` admitted at `e8e36012b6ac`", "round 3: `r003-switch_router.O0.aarch64-2` admitted at `e8e36012b6ac`", "round 3: `r003-switch_router.O2.x86_64-3` admitted at `e8e36012b6ac`"], "instances": [{"actual": "list has no function named main; _start decompiles to 'unsigned long long sub_10105b4;' (a data global) plus sub_1010a40(&sub_10105b4, ...), and the init/fini pointers are shown as raw numbers. The real main is only reachable by guessing the address.", "command": "./fission list challenge.elf --json ; ./fission decomp challenge.elf --addr 0x101057c", "expectation": "main (0x10105b4, the first argument to __libc_start_main in _start) named main, and _start's call shown as __libc_start_main(main, ...)", "hypothesis": "Import-stub recognition for __libc_start_main is missing, so its argument pointer is not treated as a code reference and main is never seeded as a function name.", "id": "r003-crc_gate.O0.aarch64-3", "target": "crc_gate.O0.aarch64", "title": "main is not identified: _start passes main as a literal address, list shows only sub_10105b4 and a bogus global"}, {"actual": "list shows 0x1001500 (size 43), 0x100152c (eh_frame, size 379, unnamed) and several sleigh-scan-inferred sub_ stubs of size 0; no name or main marker, so finding the checker required reading the entry disassembly by hand", "command": "./fission list challenge.elf --json", "expectation": "function list including the entry-point callee main at 0x100152c (it is the argument of __libc_start_main from _start)", "hypothesis": "function discovery takes eh_frame ranges without propagating names from the __libc_start_main argument", "id": "r003-crc_gate.Os.x86_64-3", "target": "crc_gate.Os.x86_64", "title": "list only reports eh_frame FDE stubs for main; the real main (0x100152c) is not a named function"}, {"actual": "list reports 7 entries; 0x1001510 appears only as an unnamed eh_frame entry with size 172, and the decompiler then names it sub_1001510 while its body is main(argc, argv). Entry _start (0x10014e0) is also unnamed.", "command": "./fission list challenge.elf --json", "expectation": "The real main (0x1001510, called from _start) should appear in the function list, ideally named main or with a recognized entry-point role.", "hypothesis": "Stripped binary; main is recovered from the __libc_start_main call argument, which was not followed for the name.", "id": "r003-state_machine.O2.x86_64-2", "target": "state_machine.O2.x86_64", "title": "main is not named or listed as a function; list shows only unnamed eh_frame entries"}, {"actual": "list returns 7 entries, none named main; 0x1001550 appears only as an eh_frame entry. The entry decompile shows 'unsigned long long sub_1001550;' as a global data variable and passes it to __libc_start_main, so the reader must guess main from the call site.", "command": "./fission list challenge.elf --json", "expectation": "The function passed to __libc_start_main (0x1001550, the real main with argc/argv) is listed as a function, ideally named main, and the entry decompile calls it as a function pointer.", "hypothesis": "The libc_start_main call-argument recovery does not treat the first argument as a code pointer, so the address is typed as data.", "id": "r003-strobf.O2.x86_64-3", "target": "strobf.O2.x86_64", "title": "main is not discovered: list shows only sub_ names and the entry stub decompiles main's address as a global variable"}, {"actual": "list shows 0x101051c with kind 'eh_frame', empty name, size 356; decomp names it sub_101051c. The real main is only inferable from the adr in _start's call to __libc_start_main, and the list does not say so.", "command": "./fission list challenge.elf --json", "expectation": "The function whose address _start passes to __libc_start_main (0x101051c, the program's main) is listed with a name or a kind that marks it as main/user code; the decompiler output for _start also treats it as an opaque sub_101051c.", "hypothesis": "Function discovery takes .eh_frame FDE ranges as the only source; libc-start-main argument recovery is not used for naming.", "id": "r003-struct_union.Os.aarch64-2", "target": "struct_union.Os.aarch64", "title": "main (address passed to __libc_start_main) is listed as an unnamed eh_frame entry, not as a function named main"}, {"actual": "Only _start, four unnamed .eh_frame entries and sub_10108c4 (the adr-taken fini/init address, decompiles to `return param_1`) appear. main at 0x10105dc is only visible as an eh_frame entry with no name; to find it I had to read _start's disassembly and the adr x0 argument by hand.", "command": "./fission list challenge.elf --json", "expectation": "A function named main (or at least a function derived from the __libc_start_main main argument in _start) appears in the function list.", "hypothesis": "Recovery of main from libc start-up call pattern (adr x0 -> __libc_start_main) is not done for AArch64 ELF; sub_10108c4 is mis-classified as a function from an adr reference.", "id": "r003-switch_router.O0.aarch64-2", "target": "switch_router.O0.aarch64", "title": "list/info never names main; the real main (passed to __libc_start_main from _start) is an unnamed eh_frame entry"}, {"actual": "list prints 0x1001530 with an empty name, size 301, kind eh_frame, source .eh_frame; decomp of the same address prints 'int main(int argc, char ** argv)'. Only 0x1001660..0x10016d0 get sub_ names. An agent has no way to tell from list which entry is the program's main.", "command": "./fission list challenge.elf", "expectation": "The function at 0x1001530 (the one decomp calls main(argc, argv)) appears in list with a name, or list at least reports it as the same entity decomp uses.", "hypothesis": "Naming from the __libc_start_main call site is applied in decomp but not persisted into the function table used by list.", "id": "r003-switch_router.O2.x86_64-3", "target": "switch_router.O2.x86_64", "title": "list shows main (0x1001530) as an unnamed eh_frame stub while decomp names the same address main"}]} -->
