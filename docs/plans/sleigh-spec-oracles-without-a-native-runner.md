# SLEIGH spec oracles for ISAs without a native runner

Status: proposal, 2026-12-04. Nothing here is implemented.

The native differential (`crates/fission-emulator/tests/native_differential/`)
judges x86-64 and AArch64 lifts against a real CPU, which ADR 0017 accepts as
an oracle. ARM32/Thumb, MIPS, PowerPC and RISC-V have no such runner, so
their lifts are checked only by lift tests written from the manual. The
template lints (`lints.rs`) run on any ISA's frontend, but they check a few
invariant classes, not semantics. This note compares the oracles that could
fill the gap and recommends one per ISA group.

## What counts as an oracle

ADR 0017: native execution, the architecture manual, or source ground truth.
Ghidra is not one, and neither is any other implementation of the same
manual. A model the architecture owner publishes as its executable
specification is the manual in executable form, so it qualifies; an emulator
does not.

| Candidate | What it is | Oracle? |
|---|---|---|
| Real CPU (a cloud VM or a board) | the hardware | yes |
| Arm ASL (Machine Readable Architecture), run by an ASL interpreter | Arm's own pseudocode for A64, A32 and T32, the text the Arm ARM prints | yes, for what the pseudocode defines; the interpreter is a second implementation of the ASL language, so its own bugs need the usual controls |
| Sail RISC-V | the RISC-V International golden model, executable (compiles to a C simulator) | yes |
| Sail MIPS, Sail Power | research models (REMS/CHERI, IBM-derived), partial ISA coverage | partial: only for the instructions they model, and less maintained |
| QEMU user mode | an emulator, written from the manuals like Fission's specs | no: a second opinion only; agreement with QEMU proves nothing, a disagreement is a lead |

## Recommendation

**ARM32/Thumb: a real CPU, through the existing harness.** ARMv7 is the one
ISA without a runner that FreshBench M1 scores, so it matters most. Arm
Neoverse N1 cores (Ampere Altra: Azure Dpsv5/Dplsv5, AWS Graviton2) execute
AArch32 at EL0, so a 32-bit Linux process on such a VM runs A32 and T32
natively. That makes ARM32/Thumb the same problem the harness already solves,
with the same oracle, instead of a model with its own failure modes.

- Check first: the CPU behind `ubuntu-24.04-arm` (Azure Cobalt 100, Neoverse
  N2) and Apple M-series are documented as AArch64-only; confirm on the
  runner (`lscpu` op-modes, or run one `armhf` binary) before ruling it out,
  since a hosted runner would cost nothing.
- Work: a `target_arm32.rs` (R0-R12, SP, LR, the APSR flags and GE, D0-D31,
  FPSCR; curated A32/T32 cases; a Thumb-2 aware random generator; the
  constructor-directed search already handles any frontend). The native side
  cannot run in the 64-bit test process: a 64-bit process cannot switch to
  AArch32, so it needs a small `armv7-unknown-linux-gnueabihf` helper process
  that runs one instruction and returns the state over a pipe. Estimate: 3-4
  days, most of it the helper and the state masks.
- Cost: a D2ps_v5-class VM at roughly USD 0.08/h list price (check the
  region), up for the nightly minute plus build time; well under USD 5 a
  month nightly. Not a hosted runner, so it needs `fission-vm`-style start/stop
  or a self-hosted runner registration.

**RISC-V: Sail RISC-V, offline, as checked-in test vectors.** No cheap
hosted RISC-V hardware runs CI today, and the golden model is the
specification. Run it once per spec change, in a container on a CI runner, to
produce `(instruction bytes, input state, output state)` vectors for every
constructor the directed search reaches in Fission's RISC-V frontends; check
the vectors in; a Fission test lifts and interprets each and compares. No
runtime or build dependency: the Sail toolchain (OCaml, opam, Z3) exists only
in the generator container. Estimate: 4-5 days (container, a state
marshaller for the Sail simulator, the comparison test, CSR/privileged
exclusions as the x86 harness has them). Vectors: tens of MB at a few states
per constructor, so compress or keep them in a release asset.

**Later, by demand: MIPS and PowerPC.** Neither is in M1. Their Sail models
cover only part of each ISA; when one of them matters, reuse the RISC-V
vector pipeline for the modelled instructions and keep QEMU as the second
opinion for the rest, labelled as such.

**Arm features the M-series host cannot run (SVE, SME, MTE):** the same
offline-vector pipeline driven by Arm's ASL is the model route; an SVE-capable
hosted runner (Neoverse N2 implements SVE2) is the hardware route, once the
harness carries the Z and P registers.

**x86-32 (i686, in M1):** not in the list above but in the same position:
the x86-64 runner can execute 32-bit processes (IA-32 compatibility mode), so
the ARM32 helper-process design applies with an `i686-unknown-linux-gnu`
helper and the `x86.sla` frontend, on the hosted runner, at no VM cost.

## Not recommended

- QEMU as the reference: it disagrees with hardware in exactly the corners
  where Ghidra's specs are wrong (flags, NaN propagation, rounding), and two
  implementations that agree prove nothing (ADR 0017).
- Linking a model into Fission or its tests: AGENTS.md keeps `vendor/` and
  external models out of the build. Vectors are data, so the model stays a
  generator.
