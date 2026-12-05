---
need_id: "decomp-main-drops-strcmp-match-440a1c"
title: "decomp of main drops the strcmp-match branches, so two of the five decoded strings never appear"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 2
targets: ["strobf.O0.aarch64", "struct_union.O0.aarch64"]
observations: ["r003-strobf.O0.aarch64-1", "r003-struct_union.O0.aarch64-2"]
first_round: 3
last_round: 3
cluster_key: "440a1cd9b2"
probe: "probes/decomp-main-drops-strcmp-match-440a1c.probe.json"
acceptance: "probes/decomp-main-drops-strcmp-match-440a1c.acceptance.json"
gated_at: {"cli_sha256": "97f23b034a7d4137e8bcf3c7575d90a588ff7460f5fcb92c9ab97c5b442b26a6", "git_dirty": false, "git_head": "e8e36012b6ac6ffa280d73c7384789dbc86c6edd"}
---

# decomp of main drops the strcmp-match branches, so two of the five decoded strings never appear

## Symptom

**Expected:** All code paths of main are rendered: the strcmp(argv[1], S1)==0 branch (decodes 24 bytes at 0x4a6 and puts it) and the strcmp(argv[1], S2)==0 branch (decodes 22 bytes at 0x4cd and puts it) should both appear, with their own return values.

**Actual:** Output only has `if ((uint)x0) { ... }` nesting with the three decrypt calls for 0x497, 0x4be, 0x4e3. The match-side blocks (ADR 0x4a6 len 0x18, ADR 0x4cd len 0x16, both followed by puts) are missing entirely, and the 'match' return paths are lost. Result: the decompiled program suggests the success path is an unconditional `return 1`-style fallthrough and the real accepted string is not identifiable from the pseudocode. I had to read the disassembly (cbnz at 0x1010618 / 0x1010674) to recover the real control flow.

## Probe — current bad behaviour (PASSES at filing)

```json
{
  "cmd": [
    "decomp",
    "{{BIN}}",
    "--addr",
    "0x10105ac"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "16778391"
    },
    {
      "stdout": "not_contains",
      "value": "16778406"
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
    "0x10105ac"
  ],
  "contract": false,
  "expect": [
    {
      "exit": 0
    },
    {
      "stdout": "contains",
      "value": "16778406"
    },
    {
      "stdout": "contains",
      "value": "16778445"
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r003-strobf.O0.aarch64-1` (strobf.O0.aarch64) — `./fission decomp challenge.elf --addr 0x10105ac`: decomp of main drops the strcmp-match branches, so two of the five decoded strings never appear
- `r003-struct_union.O0.aarch64-2` (struct_union.O0.aarch64) — `./fission decomp challenge.elf --addr 0x10105d4`: decomp of main (0x10105d4) drops the 'packet malformed' branch and the 0x10108dc validator call

## Hypothesis (advisory, not binding on the builder)

- Branch structure from cbnz/cbz-on-w0 after a bl to a PLT stub returning int is being collapsed; the else/fallthrough arm after a `cbnz w0` is dropped when its body contains a second call with an adr-computed string argument.
- Control-flow structuring loses blocks reached through unconditional 'b' jumps to the next instruction (the b 0x101062c / b 0x1010654 chains), so the else/continue blocks are dropped.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 3: `r003-strobf.O0.aarch64-1` admitted at `e8e36012b6ac`
- round 3: `r003-struct_union.O0.aarch64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 3: `r003-strobf.O0.aarch64-1` admitted at `e8e36012b6ac`", "round 3: `r003-struct_union.O0.aarch64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "Output only has `if ((uint)x0) { ... }` nesting with the three decrypt calls for 0x497, 0x4be, 0x4e3. The match-side blocks (ADR 0x4a6 len 0x18, ADR 0x4cd len 0x16, both followed by puts) are missing entirely, and the 'match' return paths are lost. Result: the decompiled program suggests the success path is an unconditional `return 1`-style fallthrough and the real accepted string is not identifiable from the pseudocode. I had to read the disassembly (cbnz at 0x1010618 / 0x1010674) to recover the real control flow.", "command": "./fission decomp challenge.elf --addr 0x10105ac", "expectation": "All code paths of main are rendered: the strcmp(argv[1], S1)==0 branch (decodes 24 bytes at 0x4a6 and puts it) and the strcmp(argv[1], S2)==0 branch (decodes 22 bytes at 0x4cd and puts it) should both appear, with their own return values.", "hypothesis": "Branch structure from cbnz/cbz-on-w0 after a bl to a PLT stub returning int is being collapsed; the else/fallthrough arm after a `cbnz w0` is dropped when its body contains a second call with an adr-computed string argument.", "id": "r003-strobf.O0.aarch64-1", "target": "strobf.O0.aarch64", "title": "decomp of main drops the strcmp-match branches, so two of the five decoded strings never appear"}, {"actual": "Output has only 'if (x0) { x0 = sub_1010808(sp + 8); if (!x0) puts(invalid) }'. The 'packet malformed' message, the call to sub_10108dc and the 'packet valid' path are all missing, and the branch condition is inverted relative to the disassembly (cbnz w0 -> valid path). Also sp is used as an undeclared local.", "command": "./fission decomp challenge.elf --addr 0x10105d4", "expectation": "Pseudocode shows: parser call result test -> on failure print 'packet malformed' and return 1; otherwise call validator 0x1010808, then validator 0x10108dc, and print 'packet valid' on success. The 'packet malformed' string and the second validator call should appear.", "hypothesis": "Control-flow structuring loses blocks reached through unconditional 'b' jumps to the next instruction (the b 0x101062c / b 0x1010654 chains), so the else/continue blocks are dropped.", "id": "r003-struct_union.O0.aarch64-2", "target": "struct_union.O0.aarch64", "title": "decomp of main (0x10105d4) drops the 'packet malformed' branch and the 0x10108dc validator call"}]} -->
