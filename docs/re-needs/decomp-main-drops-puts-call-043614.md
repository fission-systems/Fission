---
need_id: "decomp-main-drops-puts-call-043614"
title: "decomp of main drops the puts() call that prints the verdict, and the 26-byte compare is garbled"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 1
targets: ["vault"]
observations: ["r001-vault-1"]
first_round: 1
last_round: 1
cluster_key: "043614d639"
probe: "probes/decomp-main-drops-puts-call-043614.probe.json"
acceptance: "probes/decomp-main-drops-puts-call-043614.acceptance.json"
gated_at: {"cli_sha256": "b4ca7840a6601f800c42aaedf101f047cddf7cc7eab005ccba6103b7f3d6ce8d", "git_dirty": false, "git_head": "b6c5a4a7474080f44f4c75c93b1157fa9bc500cf"}
---

# decomp of main drops the puts() call that prints the verdict, and the 26-byte compare is garbled

## Symptom

**Expected:** Pseudocode for main shows the result message being printed via puts(...) (disasm shows call 0x1001700 ; puts on both paths) and a readable comparison of the input against the 26-byte stack buffer.

**Actual:** The output ends with `rax = (unsigned long long)("access denied"); return (uint)rbx | 0;`. The puts call is missing entirely, so the success path ('vault open') is never shown. The comparison is written with a 16-byte unaligned read `*(fission_agg16 *)((uint8_t *)(&stack_frame) + 16)` that runs past the 26-byte buffer, plus a `xVar222 | xVar222` self-OR, which makes the check hard to read. Reading the disassembly was needed to recover the real check.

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
      "value": "strlen"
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
      "stdout": "contains",
      "value": "puts("
    }
  ],
  "repeat": 2,
  "schema": "fission-repipe/probe/v1",
  "timeout_s": 120
}
```

## Instances

- `r001-vault-1` (vault) — `./fission decomp challenge.elf --addr 0x1001510`: decomp of main drops the puts() call that prints the verdict, and the 26-byte compare is garbled

## Hypothesis (advisory, not binding on the builder)

- Call return for puts (a noreturn-like tail into a shared block at 0x1001644) is not lifted into the structured output, and the SSE pxor/por/movd sequence is lifted as wide integer ops without simplification.

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 1: `r001-vault-1` admitted at `b6c5a4a74740`

<!-- repipe-state {"history": ["round 1: `r001-vault-1` admitted at `b6c5a4a74740`"], "instances": [{"actual": "The output ends with `rax = (unsigned long long)(\"access denied\"); return (uint)rbx | 0;`. The puts call is missing entirely, so the success path ('vault open') is never shown. The comparison is written with a 16-byte unaligned read `*(fission_agg16 *)((uint8_t *)(&stack_frame) + 16)` that runs past the 26-byte buffer, plus a `xVar222 | xVar222` self-OR, which makes the check hard to read. Reading the disassembly was needed to recover the real check.", "command": "./fission decomp challenge.elf --addr 0x1001510", "expectation": "Pseudocode for main shows the result message being printed via puts(...) (disasm shows call 0x1001700 ; puts on both paths) and a readable comparison of the input against the 26-byte stack buffer.", "hypothesis": "Call return for puts (a noreturn-like tail into a shared block at 0x1001644) is not lifted into the structured output, and the SSE pxor/por/movd sequence is lifted as wide integer ops without simplification.", "id": "r001-vault-1", "target": "vault", "title": "decomp of main drops the puts() call that prints the verdict, and the 26-byte compare is garbled"}]} -->
