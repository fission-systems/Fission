# Preserve segment-relative loads outside the Windows TEB

## Baseline and owner

Family A of [#1549](https://github.com/fission-systems/Fission/issues/1549)
includes `___errno_location` in two static x86-64 ELF fixtures. On
`c2e4e66da26f6d450490082dcbddb2c488de8422`, CLI SHA-256
`6b7005f787671a1057681bd410ab5992c958b4303dc095ab1779431b4ec96500`,
the measured gate reports both as ground-truth divergences with 3/256
checked. The entries are `x64_rfc_auth_o2.elf` at `0x10019c2` and
`x64_xor_gate_o2.elf` at `0x10019a2`.

In both, disassembly shows `mov rax, qword ptr fs:[0]`, then
`add rax, 0x34` and `ret`. The raw lift carries a register-based
memory load. PreHIR already replaces it with a read of
`teb_ExceptionList`. HIR preserves that name, and ground-truth witnesses
report an undeclared variable. The first wrong stage is
`fission-pcode`'s builder memory lowering in
`builder/memory/stack_slots.rs`. The implementation treats three
register offsets as interchangeable TEB roots without platform evidence.

A controlled cross-format probe with x86-64 loads of FS:0 and GS:0 showed
both ELF functions and both PE functions printed `teb_ExceptionList`.
Each assembly body has a segment-relative load and a return. The ELF
probes exercise storage with no Windows TEB evidence. The PE FS probe
tests a different segment from the ABI-designated GS root.

## Invariant and ownership

The TEB and PEB paths require a PE target and the exact segment-base
register designated by the selected Windows ABI. Other segment bases
keep the ordinary p-code load and its original address expression.
Use the existing target-format profile and register identity model.
There is no change to SLEIGH, field offsets, or definition lookup.

The existing PE field projection uses a display name as a variable
and carries no general effect model for Windows TEB storage. This
change scopes that projection. A future design for verification of
named Windows fields should preserve the address and load effect in
the IR.

## Validation matrix

1. Exercise ELF FS/GS, PE x86-64 FS/GS and PE x86 FS/GS at the builder.
   Require the named projection only for the designated Windows root.
2. Rerun the two fixture addresses on the changed CLI with cache disabled.
   Compare machine witnesses, PreHIR and HIR. Remove their baseline entries
   only when ground truth verifies the same behavior.
3. Confirm raw p-code parity, run affected Rust tests, compare the complete
   verification gate and rerun the 13-fixture mutation sweep.
4. Run FreshBench M1 before making any corpus-level output quality claim.

No external or cross-model review was used.
