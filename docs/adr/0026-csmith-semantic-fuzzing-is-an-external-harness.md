# ADR 0026: Csmith semantic fuzzing is an external, sandboxed harness

**Status:** Proposed, 2026-12-11. Needs the owner's acceptance: it carves a
second, narrow exception out of ADR 0021's rule on native execution.
**Last verified:** 2026-12-11, against `origin/main` at `a6c342abb`
**Related:** [ADR 0016](0016-ci-signal-integrity.md) (fuzzing reports, it
does not gate), [ADR 0017](0017-ghidra-is-not-an-oracle.md) (correctness comes
from native execution and manuals), [ADR 0018](0018-decbench-is-not-a-correctness-oracle.md),
[ADR 0021](0021-dir-is-a-verification-tool.md) (DIR and `verify` are the
semantic-equivalence target; native execution limits),
[`docs/VERIFY_REPLAY.md`](../VERIFY_REPLAY.md) (the existing native fixture
replay), [`docs/SEMANTIC_FUZZ.md`](../SEMANTIC_FUZZ.md) (how to run it)

## Title

Test the decompiler end to end with Csmith programs in an **external harness**
(`cargo xtask semantic-fuzz`): decompile a generated program's functions,
recompile the printed C in their place, run both programs natively **inside a
sandbox**, and compare their behavior. Keep its verdicts apart from `verify`'s.

## Context

`fission_cli verify` checks the HIR and PreHIR against Fission's own emulator
and solver (ADR 0021). Nothing checks the last step a user sees: that the C
Fission prints, compiled by a C compiler, does what the binary did. A defect
in C emission, prototype recovery or type recovery that `verify` cannot see,
or that `verify` shares with the code it checks, reaches users unseen.

Csmith generates closed, deterministic, UB-free C programs that print a
checksum of their global state. Compiling one, decompiling its functions and
recompiling the result is the classic end-to-end differential test for
compilers and decompilers. It needs two things ADR 0021 restricts:

- native execution of whole programs, not single generated instructions;
- an oracle outside Fission (the original program's own behavior).

A prototype on 340 cases (x86-64, gcc and clang, -O0 to -Os, the `scalar`
profile) found 14 cases whose recompiled program printed a different checksum.
`verify --tier ground-truth` independently reported the functions the harness
localized as `Diverged` at the HIR stage. It also found that most cases do not
recompile at all (an `__sborrow` intrinsic with no C definition, prototypes
whose arity disagrees with their call sites).

## Decision

1. **An external harness, not a verifier tier.** The harness lives in `xtask`
   (`xtask/src/semantic_fuzz/`), outside every shipped crate and outside
   `fission-dir`. It drives the released CLI (`fission_cli decomp --project`,
   and `verify` for localization only). It adds no dependency to the
   workspace (xtask is std-only) and no output surface: the printed C is the
   existing `decomp --project` translation unit.

2. **Native execution only of generated programs, only in a sandbox.** This
   is a second exception to ADR 0021's native-execution rule, as narrow as
   the first (VERIFY_REPLAY's fixed fixtures): it covers Csmith programs and
   their reconstructions, never corpus binaries or user input. Every
   execution runs under bubblewrap with every namespace unshared (no network
   but `lo`, own PID namespace), only `/usr` mounted read-only, a sized tmpfs,
   cleared environment, `prlimit` limits on address space, CPU, file size and
   descriptors, no core files, a wall-clock limit that kills the process
   group, and a stdout cap. The sandbox proves itself on start (a probe must
   see only `lo` and a low PID) and the harness refuses to run otherwise; an
   ignored test checks the file-system, limit and kill claims on a real
   sandbox. A sandbox that fails to start a program is an
   `InfrastructureFailure`, never the program's behavior. The trusted tools
   (Csmith, compilers, binutils, `fission_cli`) run unsandboxed.
   Hosts without the backend (macOS, the M4 Pro dev machine included) refuse
   rather than execute on the host.

3. **The external verdict never depends on Fission's engines.** Both sides
   run as native code; the comparison is exit status and every byte of
   stdout. `verify` is consulted only after a difference, on the functions it
   is localized to, and its verdict is recorded beside the external one,
   never merged into it.

4. **No repair of the printed C.** The decompiled translation unit is
   compiled exactly as printed. The reconstruction contract is fixed and
   recorded in every case: `-O0 -w -fwrapv -fno-strict-aliasing -fcommon`
   (Fission prints machine arithmetic and untyped memory), linked with the
   original program minus its generated functions (`-Dstatic=` gives them
   external linkage so they can be replaced at link time). An undefined
   intrinsic or a wrong prototype is a `RecompilationFailure`, not something
   the harness defines or patches.

5. **Ten verdicts, and only `Equivalent` is success.** `SemanticMismatch`,
   `ReconstructedExecutionFailure` and `Timeout` are behavioral defects;
   `DecompilationFailure` and `RecompilationFailure` are capability gaps;
   `OriginalExecutionFailure`, `InvalidTestCase`, `Unsupported` and
   `InfrastructureFailure` are excluded from the denominators and counted
   apart. A reconstruction that times out is run once more before `Timeout`
   is kept, so load from parallel workers is not reported as a defect. A run that reports a rate prints its numerator, denominator and
   exclusions, and says that sampled equivalence is not a proof.

6. **Every case is its own recipe.** A case id
   (`<profile>-<seed>-<compiler>-<opt>-<arch>-<stripped|unstripped>`)
   rebuilds its program with one command (`semantic-fuzz reproduce --case
   ID`); tool versions are pinned in `xtask/semantic-fuzz-tools.lock` and
   recorded with the Fission commit and binary hash in every run. The options
   that can change a verdict (`--recompile-opt`, `--timeout-s`, `--mem-mb`)
   are recorded in each case and carried in its reproduce command when they
   are not the defaults.

7. **Not a gate (ADR 0016).** A weekly scheduled job
   (`semantic-fuzz.yml`) runs a bounded campaign and replays a regression
   corpus of minimized cases (`xtask/semantic-fuzz-corpus`), and reports
   through `reusable-report-red.yml`; neither blocks merges. In the corpus,
   only an entry that used to round-trip and no longer does fails the
   replay; a recorded defect that changes is reported, not failed.

8. **Start narrow.** Supported now: x86-64 Linux, unstripped, gcc and clang,
   -O0 to -Os. `Unsupported` is reported, never skipped silently, for
   stripped binaries (substitution needs symbol names) and for any
   architecture without an execution environment (AArch64 needs a cross
   toolchain and a runner; no claim is made until it runs).

## Consequences

- Fission gains an oracle that is independent of its own emulator and
  solver, and a way to find defects that only show after C emission.
- Mutation testing of the harness (`semantic-fuzz self-test`) measures what
  it can miss: Csmith programs discard many intermediate values, so a single
  checksum catches a minority of seeded edits (17% in the first
  measurement). A run with no difference is weak evidence; this is printed
  with every result.
- Two native-execution paths now exist (VERIFY_REPLAY and this harness);
  both are limited to programs the repository generates or checks in, and
  this one only runs inside the sandbox.
- Follow-up work: `--pointers`
  and `default` profiles at scale; stripped binaries via address-based
  substitution; AArch64 through a cross toolchain and an emulated runner
  (P2).
