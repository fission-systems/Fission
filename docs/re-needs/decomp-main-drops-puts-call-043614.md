---
need_id: "decomp-main-drops-puts-call-043614"
title: "decomp of main drops the puts() call that prints the verdict, and the 26-byte compare is garbled"
status: "open"
category: "wrong"
track: "quality"
subcommand: "decomp"
evidence: "static"
split_predicate: false
instances: 5
targets: ["dispatch_table.O0.aarch64", "dispatch_table.O2.x86_64", "frame_parser.O2.x86_64", "vault", "vault.Os.aarch64"]
observations: ["r001-vault-1", "r003-dispatch_table.O0.aarch64-2", "r003-dispatch_table.O2.x86_64-1", "r003-frame_parser.O2.x86_64-1", "r003-vault.Os.aarch64-2"]
first_round: 1
last_round: 3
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
- `r003-dispatch_table.O0.aarch64-2` (dispatch_table.O0.aarch64) — `./fission decomp challenge.elf --addr 0x10105f4`: decomp of main silently drops the 'dispatch accepted' branch (first-vs-last byte check and puts call)
- `r003-dispatch_table.O2.x86_64-1` (dispatch_table.O2.x86_64) — `./fission decomp challenge.elf --addr 0x10015d0`: decomp of main drops the puts() accept/refuse message path and returns a bare value
- `r003-frame_parser.O2.x86_64-1` (frame_parser.O2.x86_64) — `./fission decomp challenge.elf --addr 0x1001590`: decomp of main drops the XOR-0x5c running checksum and compares the wrong variable against the frame's last byte
- `r003-vault.Os.aarch64-2` (vault.Os.aarch64) — `./fission decomp challenge.elf --addr 0x101051c`: decomp of main drops the initial value of the rolling-hash accumulator (mov w11,#0xa7) and declares it uninitialized

## Hypothesis (advisory, not binding on the builder)

- Call return for puts (a noreturn-like tail into a shared block at 0x1001644) is not lifted into the structured output, and the SSE pxor/por/movd sequence is lifted as wide integer ops without simplification.
- Structuring/ data-flow for the nested conditional on loaded bytes from param_2[1] is dropped (possibly treated as dead since the branch target is a fallthrough into a block that is only reached via 'b.eq' to the refused block).
- The shared tail block that loads RDI with one of two string pointers and calls puts is merged/cut by the structurer; the string-argument is lost and the join node is emitted as a call with no args.
- The unrolled 4-byte loop plus the tail loop (add DL,[..]; xor DL,0x5c) are collapsed/dropped by the structurer or by dead-register elimination; the accumulator DL (low byte of RDX) is not tracked as a live value into the compare, so the compare falls back to a stale register.
- The register-to-variable merge at the loop header picks the back-edge definition and loses the pre-loop mov into w11 (a 32-bit write to a w-register that is a sub-register of x11).

## Track notes

The emitted pseudocode is wrong or unreadable. AGENTS.md's Decompiler Quality Loop applies in full: a measured row anchor, an ADR 0006 change proposal, the owner-native invariant, and a before/after FreshBench run. A flipped acceptance is necessary, not sufficient; a correctness claim needs correctness evidence (`verify --tier ground-truth`, native replay).

## History

- round 1: `r001-vault-1` admitted at `b6c5a4a74740`
- round 3: `r003-dispatch_table.O0.aarch64-2` admitted at `e8e36012b6ac`
- round 3: `r003-dispatch_table.O2.x86_64-1` admitted at `e8e36012b6ac`
- round 3: `r003-frame_parser.O2.x86_64-1` admitted at `e8e36012b6ac`
- round 3: `r003-vault.Os.aarch64-2` admitted at `e8e36012b6ac`

<!-- repipe-state {"history": ["round 1: `r001-vault-1` admitted at `b6c5a4a74740`", "round 3: `r003-dispatch_table.O0.aarch64-2` admitted at `e8e36012b6ac`", "round 3: `r003-dispatch_table.O2.x86_64-1` admitted at `e8e36012b6ac`", "round 3: `r003-frame_parser.O2.x86_64-1` admitted at `e8e36012b6ac`", "round 3: `r003-vault.Os.aarch64-2` admitted at `e8e36012b6ac`"], "instances": [{"actual": "The output ends with `rax = (unsigned long long)(\"access denied\"); return (uint)rbx | 0;`. The puts call is missing entirely, so the success path ('vault open') is never shown. The comparison is written with a 16-byte unaligned read `*(fission_agg16 *)((uint8_t *)(&stack_frame) + 16)` that runs past the 26-byte buffer, plus a `xVar222 | xVar222` self-OR, which makes the check hard to read. Reading the disassembly was needed to recover the real check.", "command": "./fission decomp challenge.elf --addr 0x1001510", "expectation": "Pseudocode for main shows the result message being printed via puts(...) (disasm shows call 0x1001700 ; puts on both paths) and a readable comparison of the input against the 26-byte stack buffer.", "hypothesis": "Call return for puts (a noreturn-like tail into a shared block at 0x1001644) is not lifted into the structured output, and the SSE pxor/por/movd sequence is lifted as wide integer ops without simplification.", "id": "r001-vault-1", "target": "vault", "title": "decomp of main drops the puts() call that prints the verdict, and the 26-byte compare is garbled"}, {"actual": "Output only contains `if (local_24 - 85786624) { puts refused }` and `return local_4;`. The accepted string and the argv[1][0]!=argv[1][5] check are absent, so the pseudocode suggests the program accepts whenever the final value matches and never prints success.", "command": "./fission decomp challenge.elf --addr 0x10105f4", "expectation": "Pseudocode should include the branch that prints 'dispatch accepted' (disasm 0x1010714-0x1010748: compares argv[1][0] with argv[1][5], then calls puts on the accepted string). The string 'dispatch accepted' is referenced at 0x1010740.", "hypothesis": "Structuring/ data-flow for the nested conditional on loaded bytes from param_2[1] is dropped (possibly treated as dead since the branch target is a fallthrough into a block that is only reached via 'b.eq' to the refused block).", "id": "r003-dispatch_table.O0.aarch64-2", "target": "dispatch_table.O0.aarch64", "title": "decomp of main silently drops the 'dispatch accepted' branch (first-vs-last byte check and puts call)"}, {"actual": "Output ends with a bare 'puts();' with no argument after nested returns, so the accept path looks unreachable and the string constants 0x1000400/0x1000412 are never attached. Disassembly shows the 'accepted' string is loaded at 0x1001718 and printed at 0x1001708 via a shared tail call.", "command": "./fission decomp challenge.elf --addr 0x10015d0", "expectation": "Pseudocode for main shows the final branch that prints 'dispatch accepted' or 'dispatch refused' via puts with the string argument, and the return value 0/1/2 on each path.", "hypothesis": "The shared tail block that loads RDI with one of two string pointers and calls puts is merged/cut by the structurer; the string-argument is lost and the join node is emitted as a call with no args.", "id": "r003-dispatch_table.O2.x86_64-1", "target": "dispatch_table.O2.x86_64", "title": "decomp of main drops the puts() accept/refuse message path and returns a bare value"}, {"actual": "The pseudocode has no 0x5c loop at all. The check before dispatch is `if (!((uchar)iVar431 != xVar167))` where iVar431 was assigned tmp_1003a05 (the length high byte), so the frame checksum appears to be a length comparison. Disassembly at 0x1001720 shows cmp DL, byte[n-1] where DL is the accumulator from the 4-way unrolled loop at 0x10016c0-0x1001710.", "command": "./fission decomp challenge.elf --addr 0x1001590", "expectation": "The checksum loop (acc = (acc + payload_byte) ^ 0x5c over payload bytes, compared with the last frame byte) appears in the pseudocode; the compare at the block after the hex decode uses the accumulator, not the length/cmd byte.", "hypothesis": "The unrolled 4-byte loop plus the tail loop (add DL,[..]; xor DL,0x5c) are collapsed/dropped by the structurer or by dead-register elimination; the accumulator DL (low byte of RDX) is not tracked as a live value into the compare, so the compare falls back to a stale register.", "id": "r003-frame_parser.O2.x86_64-1", "target": "frame_parser.O2.x86_64", "title": "decomp of main drops the XOR-0x5c running checksum and compares the wrong variable against the frame's last byte"}, {"actual": "Output declares 'int w11;' with no initialiser and the loop reads it on the first iteration; the constant store is lost, so the key derivation looks like it uses an undefined value.", "command": "./fission decomp challenge.elf --addr 0x101051c", "expectation": "The pseudocode should show the accumulator being initialised to the constant 0xa7 before the first loop iteration, as the machine code does at 0x101054c.", "hypothesis": "The register-to-variable merge at the loop header picks the back-edge definition and loses the pre-loop mov into w11 (a 32-bit write to a w-register that is a sub-register of x11).", "id": "r003-vault.Os.aarch64-2", "target": "vault.Os.aarch64", "title": "decomp of main drops the initial value of the rolling-hash accumulator (mov w11,#0xa7) and declares it uninitialized"}]} -->
