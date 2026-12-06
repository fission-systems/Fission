---
need_id: "aarch64-decompile-main-drops-whole-addc15"
title: "AArch64 decompile of main drops the whole FP-arithmetic and the 'gate open' branch"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 3
targets: ["float_gate.O0.aarch64", "recursion.O0.aarch64", "serial_check.Os.x86_64"]
observations: ["r003-float_gate.O0.aarch64-1", "r003-recursion.O0.aarch64-1", "r003-serial_check.Os.x86_64-1"]
first_round: 3
last_round: 3
cluster_key: "addc15e316"
probe: "probes/aarch64-decompile-main-drops-whole-addc15.probe.json"
acceptance: "probes/aarch64-decompile-main-drops-whole-addc15.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# AArch64 decompile of main drops the whole FP-arithmetic and the 'gate open' branch

## Symptom

**Expected:** Pseudocode showing x*x - 2.5*x - 37.5 (FNMSUB operand order Rn*Rm - Ra), fabs, compare to 0.001, and the fcvtzs(x*8)==60 check leading to the 'gate open' string.

**Actual:** Output calls sub_10107d0(4590645763918266368) with a raw constant instead of the computed value, uses a fabs-call on a literal, and only has the 'gate closed' path. The fmul/fnmsub/fsub chain, the fcvtzs(x*8) == 60 test and the 'gate open' puts are absent, so the decompiled function misrepresents the program logic.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x101055c",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "gate closed"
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
    "0x101055c",
    "--json"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "gate open"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-float_gate.O0.aarch64-1` (float_gate.O0.aarch64) — `./fission decomp challenge.elf --addr 0x101055c --json`: AArch64 decompile of main drops the whole FP-arithmetic and the 'gate open' branch
- `r003-recursion.O0.aarch64-1` (recursion.O0.aarch64) — `./fission decomp challenge.elf --addr 0x101058c`: decomp of main (AArch64) drops the whole check body: recursive calls and 'fixed point found' path are missing
- `r003-serial_check.Os.x86_64-1` (serial_check.Os.x86_64) — `./fission decomp challenge.elf --addr 0x10014ec`: Hex-digit decode in main drops the A-F branch: letters reuse previous digit value

## Hypothesis (advisory, not binding on the builder)

- FNMSUB and fcvtzs (float->int) are likely not lifted into the P-code/NIR path, or the constant folding replaced the d0 temporaries with stale values; the branch on the fcvtzs result was dropped during structuring.
- Structuring or the block-following for the later basic blocks (0x10106a4..0x10106e0) is dropped, possibly because the conditional chains ending in b.ne to a shared reject block are not followed.
- Select/cmov lowering of the digit ternary is mis-recovered: the else arm (c-55) is lost, and the variable keeps its prior SSA value.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-float_gate.O0.aarch64-1` admitted at `e8e36012b6ac`
- round 3: `r003-recursion.O0.aarch64-1` admitted at `e8e36012b6ac`
- round 3: `r003-serial_check.Os.x86_64-1` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-float_gate.O0.aarch64-1` admitted at `e8e36012b6ac`", "round 3: `r003-recursion.O0.aarch64-1` admitted at `e8e36012b6ac`", "round 3: `r003-serial_check.Os.x86_64-1` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output calls sub_10107d0(4590645763918266368) with a raw constant instead of the computed value, uses a fabs-call on a literal, and only has the 'gate closed' path. The fmul/fnmsub/fsub chain, the fcvtzs(x*8) == 60 test and the 'gate open' puts are absent, so the decompiled function misrepresents the program logic.", "command": "./fission decomp challenge.elf --addr 0x101055c --json", "expectation": "Pseudocode showing x*x - 2.5*x - 37.5 (FNMSUB operand order Rn*Rm - Ra), fabs, compare to 0.001, and the fcvtzs(x*8)==60 check leading to the 'gate open' string.", "hypothesis": "FNMSUB and fcvtzs (float->int) are likely not lifted into the P-code/NIR path, or the constant folding replaced the d0 temporaries with stale values; the branch on the fcvtzs result was dropped during structuring.", "id": "r003-float_gate.O0.aarch64-1", "target": "float_gate.O0.aarch64", "title": "AArch64 decompile of main drops the whole FP-arithmetic and the 'gate open' branch"}, {"actual": "Output ends right after the parse loop and the '< 20' reject; it never calls the helpers and never mentions the 'fixed point found' string. The disassembly at 0x101058c shows bl 0x101070c / 0x10107b8 / 0x1010818 and adrp/add to the string at 0x1000434. The decompiler emitted a shortened body with no trace of those branches, so it silently misreports what main does.", "command": "./fission decomp challenge.elf --addr 0x101058c", "expectation": "Pseudocode for main should include the digit-parse, the range check, the calls to the three recursive helpers (0x101070c, 0x10107b8, 0x1010818) with their comparisons, and the 'fixed point found' print branch.", "hypothesis": "Structuring or the block-following for the later basic blocks (0x10106a4..0x10106e0) is dropped, possibly because the conditional chains ending in b.ne to a shared reject block are not followed.", "id": "r003-recursion.O0.aarch64-1", "target": "recursion.O0.aarch64", "title": "decomp of main (AArch64) drops the whole check body: recursive calls and 'fixed point found' path are missing"}, {"actual": "Pseudocode computes iVar86 = c-55 but never uses it; the digit variable is only assigned in the c-48<10 branch, so an uppercase letter (e.g. 'F','E','B') keeps the previous digit (or -1 at the first position). The emulator accepts FSN-1000-1F3E-4AB2 (letters decoded correctly), so the pseudocode contradicts the machine code.", "command": "./fission decomp challenge.elf --addr 0x10014ec", "expectation": "Each key character is decoded as a hex digit: '0'-'9' -> value, 'A'-'F' -> value-55; the computed c-55 value is used for letters", "hypothesis": "Select/cmov lowering of the digit ternary is mis-recovered: the else arm (c-55) is lost, and the variable keeps its prior SSA value.", "id": "r003-serial_check.Os.x86_64-1", "target": "serial_check.Os.x86_64", "title": "Hex-digit decode in main drops the A-F branch: letters reuse previous digit value"}]} -->
