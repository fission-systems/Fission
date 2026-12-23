# Multi-architecture x86 parity and zero x86 fallback: design

Status: approved by the owner on 2026-12-21 (scope A below). Stacks on the open
multi-arch series #2716 -> #2746 -> #2747 -> #2749 -> #2751.

## Intent

A non-x86 binary must never be decompiled, emulated or verified under x86
assumptions without saying so. Today some shared code still hands non-x86
targets x86 register names, x86 struct layouts or an x86-only code path, and
the output is silently wrong. The owner's goal is to remove every such x86
fallback and to bring the Linux-capable non-mainstream CPUs up to the support
level x86 has.

Where an architecture has no data for a fact (no cspec entry, no syscall ABI
table row), the answer is an explicit refusal (`Unsupported` / `None` with a
reason), never the x86 value.

## Evidence that motivated it (MEASURED, 2026-12-21)

Binary: a `quick-release` `fission_cli` built 05:41 in the shared worktree,
whose tree then carried the uncommitted work later committed as 731305687
(not independently confirmed; phase-1 PRs re-measure). Fixtures built with `zig cc 0.15.2 -O2 -ffreestanding -fno-inline -fno-pic
-fno-stack-protector -nostdlib -static -Wl,-e,_start`.

A six-argument call `callee6(x, x+1, ..., x+5)` decompiled with
`fission_cli decomp <elf> --name caller`:

| Target | Output |
|---|---|
| x86 (i386), PPC32 | `callee6(x, x + 1, x + 2, x + 3, x + 4, x + 5)` (correct) |
| ARM32 | args 5 and 6 stored to dead locals; `callee6(x, x + 1, x + 2, x + 3)` |
| MIPS32 | `callee6(x, x + 1, x + 2, x + 3)`; returns `4294967294 & ra` |
| RISC-V32 | `((unsigned long long (*)())(callee6))()`: every argument lost |

Root cause of the ARM/MIPS loss: the only 32-bit outgoing stack-argument path
is the `X86_32` one (`crates/fission-pcode/src/midend/builder/calls/call_recovery.rs:1115`,
`crates/fission-pcode/src/midend/abi.rs:250`). The RISC-V32 shape is a separate
lead (indirect-call recovery), to be triaged in phase 1.

The same `multi_arch_core.c` fixture under `verify --tier ground-truth --runs 64`
(non-`_start` functions, Equivalent count): x86-64 2 (plus 1 Diverged),
i386 1, AArch64 3, SPARC64 3, MIPS32 2, PPC64 BE 2, PPC32 0. The gap to x86 is
mostly in shared ABI handling (the 32-bit return-register pair is unresolved on
i386 as well), not in per-ISA features.

## Scope (owner decision: option A)

- **Set A, raised to x86 level:** MIPS (O32 and N64, BE and LE), PowerPC
  (32 and 64 BE; 64 LE is already gated), SPARC (32 and 64), s390x, Hexagon,
  and finishing the already started ARM32, Thumb, RISC-V32 and LoongArch
  (32/64). m68k, C-SKY and ARC are Linux-capable but zig 0.15.2 cannot build
  them; they get the fallback removal and ABI tables, and their verify
  fixtures wait for a pinned toolchain.
- **Every other SLEIGH processor (about 180, mostly firmware/MCU):** fallback
  removal only. They get cspec-driven behavior or an explicit refusal. No
  syscall, PLT or dynamic-link work: those concepts do not exist there.

Option B (every processor to x86 level) was rejected: firmware targets have no
OS or dynamic linking, most have no available compiler, and it multiplies the
scope without serving the goal.

## Goals

1. Zero x86 fallbacks in production code, enforced by CI.
2. For set A, the x86 support checklist complete per architecture:
   dedicated ABI contract (callee-saved set, stack-argument placement,
   return-register pair), Linux syscall ABI with per-ABI constants and struct
   layouts, PLT decoding, ELF dynamic-link relocation, DWARF register map,
   function-start patterns, and a verify-gate fixture.
3. "x86 level" is a measurement, not a claim: the same C sources built for
   x86-64 and for each set-A target, run through `verify --tier ground-truth`;
   a target passes when it has zero Diverged and at least as many Equivalent
   functions as x86-64 on the same source. The table is generated and
   checked in.

## Non-goals

- An independent CPU oracle for ISAs without a native runner (tracked by
  `docs/proposals/2026-12-08-independent-lift-oracle-for-verify.md` and
  `docs/plans/sleigh-spec-oracles-without-a-native-runner.md`; owner decision).
- FreshBench quality claims for non-x86 (no non-x86 corpus exists).
- New verify tiers.

## Anti-goals (would be a failure even if it "works")

- Replacing one hardcoded list with a longer hardcoded list in shared code
  (ADR 0009: ISA data lives in cspec / register namer / CC tables / SLEIGH).
- Per-ISA copies of a shared rule (one x86 copy, one MIPS copy, ...).
- Making a non-x86 target "pass" by weakening a verify check.
- Any regression of x86/x86-64 output or verify results (x86 stays the
  product priority).

## Constraints

- AGENTS.md rules: fix at the canonical owner; no name/address branches;
  targeted-test gate for midend/render changes; owner-boundary and
  pass-gate lints; PHASES.md anchors; a test must fail without its fix.
- Builder/normalize changes carry a filled
  `docs/templates/DECOMPILER_CHANGE_PROPOSAL.md` in their PR.
- Fixtures: checked-in sources, built with the pinned zig, never executed
  natively; the ground-truth tier runs them in Fission's emulator only.
- The shared dev Mac: heavy runs go to `cargo xtask remote` or the Azure VM;
  this work lives in its own worktree with its own target dir.
- Branch workflow: stack on #2751, merge (never rebase) to update.

## Approaches considered

1. **Per-site patching** (add the missing names to each list): fastest, but
   it is the anti-goal above and leaves the next ISA broken the same way.
2. **Owner-driven contracts with fail-closed defaults (chosen):** every site
   reads its fact from the existing owner (register namer predicates such as
   `is_stack_pointer_varnode`, cspec `<unaffected>` / stack-argument base /
   `extrapop`, the emulator's per-ABI syscall tables). Missing data refuses.
   One shared code path per rule.
3. **A new per-ISA "arch profile" crate** holding every table: cleaner on
   paper, but duplicates what cspec, the register namer and the emulator ABI
   tables already own (AGENTS.md: extend the owner, no parallel crate).

## Design

### Phase 1: remove x86 fallbacks (all architectures)

Fix order follows output damage. Each item is its own small PR with a test
that fails before the fix and a before/after `decomp`/`verify` run on the
cross-built fixtures.

1. 32-bit outgoing stack arguments: one cspec-driven path for every 32-bit
   convention (`call_recovery.rs:1115`, `abi.rs:250`); triage the RISC-V32
   all-arguments-lost shape alongside.
2. Stack/frame pointer and callee-saved recognition: replace name lists with
   register-namer predicates and the CC/cspec callee-saved set
   (`builder/entry_analysis.rs` SP/FP checks, `stack_slots.rs`,
   `terminator.rs`, `materialize/terminators.rs`,
   `fission-midend-normalize/src/idioms/prologue.rs` `CALLEE_SAVED_REGS`,
   `memory/slots.rs:445`, `cleanup/utils.rs:17`,
   `cleanup/temp_var/binding_recovery.rs:36`).
3. Verify harness argument extension: per-ABI rule for 32-bit arguments in
   64-bit slots (PPC64, s390x, SPARC64 missing from
   `fission-dir/src/initial_state.rs` `abi_sign_extends_32bit_in_64`).
4. Emulator Linux personality: per-ABI tables for errno numbers, `mmap`
   flags and `mmap2` number, `TCGETS`/ioctl numbers, `O_*` flags, signal
   numbers, `struct stat` and `sigaction` layouts, `uname().machine`, signal
   frame and `siginfo` (link-register return, endianness); SPARC `segment`
   userop must not take the x86 FS path.
5. Remaining narrower sites: `__chkstk`/alloca-probe gate keyed on `X86_32`
   not `!is_64bit`; PDB CodeView register decoding keyed on machine type;
   `TargetProfile` PE labels; `crc32` userop name match keyed on x86;
   Windows TEB/thread pointer for ARM/ARM64 PE; latent unkeyed
   `unique_x86_register_name` calls and `#[default] WindowsX64`.
6. CI lint: a ratchet check over builder, normalize, structuring,
   presentation, decompiler, fission-dir and the emulator's shared Linux code
   that fails on a new x86 register-name string literal outside the owner
   files (register model, CC tables, emulator arch/ and os/windows/), with a
   baseline each fix shrinks. (`scripts/audit/arch_isolation_scan.py` stays
   advisory: it skips string literals, which is where these lists live.)

### Phase 2: set A to x86 level

Per architecture, fill the checklist (goal 2). Known gaps today: dynamic-link
relocators for MIPS, PowerPC, SPARC and s390x (dynamic ELFs do not load);
Hexagon ELF parsing fails on a zig-built binary (`failed to parse binary`,
FDE parse errors); return-register pair missing for SPARC32. Fixtures grow
from `multi_arch_core.c` with call-shape sources: stack arguments, variadic
calls, struct return, float arguments.

### Measurement

A script (in `scripts/`) builds the shared C sources for x86-64 and each
set-A target with the pinned zig, runs `verify --all --tier ground-truth`,
and writes the parity table. Each phase-1 PR quotes the before/after rows it
touches. The verify gate (`.github/verify-gate/`) receives each fixture once
it has zero Diverged.

## Inventory of x86 fallbacks (2026-12-21)

From a read-through of production code; seven entries were re-checked by
hand (marked *). Every entry is re-verified before its fix.

Decompiler pipeline:
`idioms/prologue.rs:44` CALLEE_SAVED_REGS*; `builder/entry_analysis.rs` SP/FP
by name*; alloca-probe gate on `!is_64bit`; `call_recovery.rs:1115` and
`abi.rs:250` 32-bit stack args*; `pdb_registers.rs:67` / `pdb_sidecar.rs`
CodeView by `is_64bit`; `options.rs:469` PE target labels;
`memory/slots.rs:445`; `cleanup/utils.rs:17`; `binding_recovery.rs:36`;
latent: unkeyed `unique_x86_register_name`, `#[default] WindowsX64`,
`path_config.rs` FID fallthrough (mitigated).

Emulator and verify:
`core.rs:1344` signal frame; `core.rs:1913` siginfo; `os/linux/abi.rs:65`
stat layout*; `syscall.rs:1180` sigaction; `syscall.rs:832` mmap2;
`syscall.rs:1013` uname*; MAP_/TCGETS/O_/errno constants; `signal.rs:20`
signal numbers; `os/linux/mod.rs:787` SPARC segment userop;
`arch/vector/mod.rs:37` crc32 by name; Windows TEB for ARM PE;
`fission-dir/src/initial_state.rs:282` 64-bit extension list*;
`core.rs:2586` LE stack-argument diagnostics; `rr/trace.rs:150` (unreachable);
`windows/hle.rs:2654` setjmp (fails loudly).

## Left to the builder

- Exact PR boundaries inside each numbered item.
- Names of new helpers and test files (following ADR 0029 test purposes).
- Whether the parity script is Python or an `xtask` subcommand (prefer the
  existing convention for fixture tooling).
